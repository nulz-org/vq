"""SDK 1.6 ``RomBuilderProvider`` wrapping Layer-0 ``vq_rom_builder`` and ``patch-pack``.

Thread-safe (``threading.RLock``), toolkit-free, zero external build toolchains
or stock ``.bin`` files required.
"""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import (
    RomBuilderCancelledError,
    RomBuilderCapabilities,
    RomBuilderDiagnostic,
    RomBuilderInspection,
    RomBuilderPlan,
    RomBuilderProgress,
    RomBuilderRequest,
    RomBuilderResult,
    RomBuilderUnsupportedImageError,
    RomImageResolution,
)

from .data_pack import VqDataPack, discover_default_data_pack
from .rom_builder_budget import build_feature_specs, build_window_specs
from .rom_builder_exec import (
    execute_layout_build,
    import_vq_rom_builder,
    raise_for_invalid_plan,
    sdk_supersession_from_rule,
)
from .rom_builder_meta import (
    build_calibration_variant_payload,
    build_stock_or_patched_payload,
    build_superseded_payload,
    inspection_metadata_kwargs,
    sanitize_variant_resolution,
)
from .rom_builder_ops import plan_layout_build

if TYPE_CHECKING:
    from types import ModuleType

    from nulz_studio_sdk import (
        MemoryWindowSpec,
        RomBuilderCancelCheck,
        RomBuilderProgressCallback,
    )

    from .rom_resolver import VqRomImageResolver

VQ_ROM_BUILDER_PROVIDER_ID = "nulz.vq.rom_builder"
_HITACHI_FLASH_SIZES = frozenset({0x100000, 0x180000})


class _BuilderPackState:
    """Atomic per-data-pack cache snapshot guarded by its own ``RLock``."""

    def __init__(self, data_pack: VqDataPack) -> None:
        self.lock = threading.RLock()
        self.data_pack: VqDataPack = data_pack
        self.catalog_loaded: bool = False
        self.catalog: Any = None
        self.patch_pack_index_loaded: bool = False
        self.patch_pack_index: dict[str, Any] | None = None
        self.template_bundle: Any = None
        self.layout_shards: dict[str, dict[str, Any]] = {}
        self.layout_specs: dict[str, Any] = {}
        self.rom_id_cache: dict[str, dict[str, Any]] = {}
        self.loaded_rom_id_shards: set[str] = set()
        self.window_specs_cache: dict[
            str, tuple[tuple[MemoryWindowSpec, ...], tuple[MemoryWindowSpec, ...]]
        ] = {}


class VqRomBuilderProvider:
    """Thread-safe SDK 1.6 ``RomBuilderProvider`` for Nissan VQ HR / Hitachi ECUs."""

    provider_id: str = VQ_ROM_BUILDER_PROVIDER_ID
    display_name: str = "Nissan VQ HR / Hitachi Custom ROM Builder"
    priority: int = 50

    def __init__(
        self,
        *,
        data_pack: VqDataPack | None = None,
        resolver: VqRomImageResolver | None = None,
    ) -> None:
        self._resolver: VqRomImageResolver | None = resolver
        self._state: _BuilderPackState = _BuilderPackState(
            data_pack or discover_default_data_pack()
        )

    def set_data_pack(self, data_pack: VqDataPack) -> None:
        self._state = _BuilderPackState(data_pack)

    def capabilities(self) -> RomBuilderCapabilities:
        return RomBuilderCapabilities(
            supports_plan=True,
            supports_build=True,
            supports_rebuild=True,
            supports_rollback_to_stock=True,
            supports_superseded_upgrade=True,
            supports_feature_options=True,
            supports_patch_settings_transfer=False,
            supported_match_kinds=(
                "known_stock",
                "calibration_variant",
                "patched",
                "superseded",
            ),
            notes=(
                "Layer-0 stdlib SH7058/SH7059 modular ROM builder. "
                "v1 clean-defaults policy: all patch tables and options start from clean defaults "
                "(Maps 2..5 seeded from Map 1)."
            ),
        )

    @staticmethod
    def _ensure_index_and_catalog(
        state: _BuilderPackState, vqrb: ModuleType
    ) -> tuple[dict[str, Any] | None, Any]:
        with state.lock:
            if not state.patch_pack_index_loaded:
                state.patch_pack_index = state.data_pack.load_patch_pack_index()
                state.patch_pack_index_loaded = True
            if not state.catalog_loaded:
                rom_defs_index = state.data_pack.load_rom_defs_index()
                if rom_defs_index is not None and "code_layouts" in rom_defs_index:
                    supersessions = state.data_pack.load_supersessions()
                    overlay_idx = (
                        vqrb.extract_overlay_index_for_identify(state.patch_pack_index)
                        if state.patch_pack_index is not None
                        else None
                    )
                    state.catalog = vqrb.catalog_from_dicts(
                        rom_defs_index,
                        supersessions_doc=supersessions,
                        patch_overlays_index=overlay_idx,
                    )
                state.catalog_loaded = True
            return state.patch_pack_index, state.catalog

    @staticmethod
    def _ensure_bundle(
        state: _BuilderPackState, vqrb: ModuleType, index_doc: Mapping[str, Any]
    ) -> Any:  # noqa: ANN401
        with state.lock:
            if state.template_bundle is None:
                state.template_bundle = vqrb.extract_template_bundle(index_doc)
            return state.template_bundle

    @staticmethod
    def _ensure_rom_id_metadata(
        state: _BuilderPackState,
        xmlid: str,
        *,
        shard_file: str,
    ) -> dict[str, Any] | None:
        key = xmlid.strip().upper()
        if not key:
            return None
        with state.lock:
            cached = state.rom_id_cache.get(key)
            if cached is not None:
                return cached
            if shard_file and shard_file not in state.loaded_rom_id_shards:
                loaded = state.data_pack.load_shard_rom_ids(shard_file)
                if loaded is not None:
                    state.rom_id_cache.update(loaded)
                state.loaded_rom_id_shards.add(shard_file)
            return state.rom_id_cache.get(key)

    @staticmethod
    def _load_layout_bundle(
        state: _BuilderPackState,
        layout_id: str,
        vqrb: ModuleType,
        index_doc: Mapping[str, Any],
    ) -> tuple[dict[str, Any], Any, tuple[MemoryWindowSpec, ...], tuple[MemoryWindowSpec, ...]]:
        lid = layout_id.strip().lower()
        with state.lock:
            shard = state.layout_shards.get(lid)
            if shard is None:
                shard = state.data_pack.load_patch_pack_shard(lid, index_doc=index_doc)
                if shard is None:
                    raise RomBuilderUnsupportedImageError(
                        f"Patch-pack shard missing for layout '{lid}'."
                    )
                state.layout_shards[lid] = shard
            spec = state.layout_specs.get(lid)
            if spec is None:
                spec = vqrb.build_layout_spec_from_patch_pack(lid, index_doc, shard)
                state.layout_specs[lid] = spec
            wins = state.window_specs_cache.get(lid)
            if wins is None:
                mand_ram = shard.get("mandatory_ram_exclusions") or ()
                f_wins = build_window_specs(spec, space="flash")
                r_wins = build_window_specs(spec, space="ram", mandatory_ram_exclusions=mand_ram)
                wins = (f_wins, r_wins)
                state.window_specs_cache[lid] = wins
            return shard, spec, wins[0], wins[1]

    def _resolution_from_classification(
        self,
        cls: Any,  # noqa: ANN401
        raw: bytes,
        *,
        resolution: RomImageResolution | None,
        base_definition: Any,  # noqa: ANN401
    ) -> RomImageResolution | None:
        if resolution is not None:
            return resolution
        if cls.match_kind == "unsupported_code":
            return None
        if cls.match_kind == "patched" and self._resolver is not None:
            return self._resolver.resolve_image(raw, base_definition=base_definition)
        if cls.match_kind == "superseded":
            sup_meta = cls.supersession or cls.details or {}
            details: dict[str, Any] = dict(sup_meta)
            details.setdefault("source_rom_id", str(cls.embedded_rom_id or ""))
            details.setdefault("target_rom_id", str(cls.base_xmlid or ""))
            details["requires_full_write"] = True
            details["required_write_mode"] = "full"
            details["flash_command"] = "34 82"
            if cls.embedded_rom_id:
                details["embedded_rom_id"] = cls.embedded_rom_id
            return RomImageResolution(
                match_kind="superseded",
                code_layout_id=cls.code_layout_id,
                checksum_layout_id=cls.checksum_layout_id,
                base_definition=base_definition,
                base_xmlid="" if base_definition is not None else cls.base_xmlid,
                overlay=None,
                warnings=cls.warnings,
                details=details,
            )
        details = {"resolver_id": self.provider_id}
        if cls.embedded_rom_id:
            details["embedded_rom_id"] = cls.embedded_rom_id
        return RomImageResolution(
            match_kind=cls.match_kind,
            code_layout_id=cls.code_layout_id,
            checksum_layout_id=cls.checksum_layout_id,
            base_definition=base_definition,
            base_xmlid="" if base_definition is not None else cls.base_xmlid,
            overlay=None,
            warnings=cls.warnings,
            details=details,
        )

    def _reject_inspection(  # noqa: PLR0913
        self,
        *,
        source_sha256: str,
        image_size: int,
        code: str,
        reason: str,
        resolution: RomImageResolution | None = None,
        rom_id: str = "",
        code_layout_id: str = "",
        checksum_layout_id: str = "",
        patch_format: str = "",
        available_version: str = "",
        details: Mapping[str, Any] | None = None,
    ) -> RomBuilderInspection:
        return RomBuilderInspection(
            provider_id=self.provider_id,
            supported=False,
            resolution=resolution,
            source_sha256=source_sha256,
            image_size=image_size,
            rom_id=rom_id,
            code_layout_id=code_layout_id,
            checksum_layout_id=checksum_layout_id,
            can_rebuild_in_place=False,
            patch_format=patch_format,
            available_patch_pack_version=available_version,
            unsupported_reason=reason,
            diagnostics=(RomBuilderDiagnostic(code=code, message=reason, severity="error"),),
            details=details or MappingProxyType({}),
        )

    def _unsupported_from_classification(
        self,
        cls: Any,  # noqa: ANN401
        *,
        source_sha256: str,
        image_size: int,
        available_version: str,
    ) -> RomBuilderInspection:
        reject = str(cls.reject_reason or "unsupported_code")
        emb = str(cls.embedded_rom_id or "")
        lid = str(cls.code_layout_id or "")
        if reject == "unqualified_1ux0e_image" or lid == "6gg0c":
            return self._reject_inspection(
                source_sha256=source_sha256,
                image_size=image_size,
                code="unqualified_1ux0e_image",
                reason=(
                    "Layout '6gg0c' (1UX0E) is unqualified and blocked fail-closed "
                    "from ROM building."
                ),
                rom_id=emb,
                code_layout_id=lid or "6gg0c",
                available_version=available_version,
                details={"reject_reason": "unqualified_1ux0e_image"},
            )
        if reject == "synthetic_donor_prefix":
            return self._reject_inspection(
                source_sha256=source_sha256,
                image_size=image_size,
                code="synthetic_donor_prefix",
                reason=(
                    "Synthetic donor prefix (.dat) image rejected fail-closed; "
                    "provide a genuine ECU readback or full factory .bin."
                ),
                rom_id=emb,
                code_layout_id=lid,
                available_version=available_version,
                details={"reject_reason": "synthetic_donor_prefix"},
            )
        if reject == "corrupt_vq_build_header":
            return self._reject_inspection(
                source_sha256=source_sha256,
                image_size=image_size,
                code="corrupt_vqbh",
                reason=(
                    "Corrupt VQ build-header (VQBH) detected; cannot safely roll back "
                    "or rebuild this image."
                ),
                rom_id=emb,
                code_layout_id=lid,
                patch_format="corrupt_vq_build_header",
                available_version=available_version,
                details={"reject_reason": "corrupt_vq_build_header"},
            )
        msg = f"Unsupported Hitachi image ({reject}): no qualified code layout matches this binary."
        if cls.warnings:
            msg = f"{msg} {' '.join(cls.warnings)}"
        return self._reject_inspection(
            source_sha256=source_sha256,
            image_size=image_size,
            code=reject,
            reason=msg,
            rom_id=emb,
            code_layout_id=lid,
            available_version=available_version,
            details={"reject_reason": reject},
        )

    def _inspect_superseded(  # noqa: PLR0913
        self,
        cls: Any,  # noqa: ANN401
        *,
        state: _BuilderPackState,
        vqrb: ModuleType,
        index_doc: Mapping[str, Any],
        catalog: Any,  # noqa: ANN401
        source_sha256: str,
        image_size: int,
        resolution: RomImageResolution | None,
    ) -> RomBuilderInspection:
        sup_meta = cls.supersession or cls.details or {}
        src_id = str(sup_meta.get("source_rom_id") or cls.embedded_rom_id or "").upper()
        rule = catalog.supersessions.get(src_id)
        avail_ver = str(index_doc["pack_version"])
        if rule is None:
            return self._reject_inspection(
                source_sha256=source_sha256,
                image_size=image_size,
                code="unsupported_supersession",
                reason="Superseded ROM matched without an active supersession rule.",
                resolution=resolution,
                rom_id=str(cls.embedded_rom_id or ""),
                available_version=avail_ver,
            )
        target_lid = str(cls.code_layout_id or "")
        idx_lay = index_doc["layouts"].get(target_lid)
        if not isinstance(idx_lay, Mapping) or idx_lay.get("status") != "ready":
            return self._reject_inspection(
                source_sha256=source_sha256,
                image_size=image_size,
                code="target_layout_not_ready",
                reason=f"Target layout '{target_lid}' for upgrade to '{rule.target}' is not ready.",
                resolution=resolution,
                rom_id=rule.source,
                code_layout_id=target_lid,
                available_version=avail_ver,
            )
        shard, spec, f_wins, r_wins = self._load_layout_bundle(state, target_lid, vqrb, index_doc)
        can_only_roms = {str(r).upper() for r in shard.get("can_telemetry_only_roms") or ()}
        hw_verified = frozenset(idx_lay.get("hardware_verified_features") or ())
        features = build_feature_specs(
            spec,
            vqrb=vqrb,
            feature_order=vqrb.FEATURE_ORDER,
            hardware_verified=hw_verified,
            installed=frozenset(),
            can_telemetry_only_rom=rule.target.upper() in can_only_roms,
            default_select_installed=False,
        )
        sdk_sup = sdk_supersession_from_rule(rule)
        target_fp = str((idx_lay.get("fingerprint") or {}).get("code_fingerprint_sha256") or "")
        target_layout_entry = catalog.code_layouts.get(target_lid)
        target_shard = str(getattr(target_layout_entry, "shard_file", "") or "")
        target_rid = self._ensure_rom_id_metadata(state, rule.target, shard_file=target_shard)
        src_veh, src_flags, tgt_veh, tgt_flags = build_superseded_payload(
            rule,
            target_rom_id=target_rid,
            target_layout_entry=target_layout_entry,
        )
        meta_kwargs = inspection_metadata_kwargs(
            vehicle=src_veh,
            factory_config=src_flags,
            target_vehicle=tgt_veh,
            target_factory_config=tgt_flags,
        )
        return RomBuilderInspection(
            provider_id=self.provider_id,
            supported=True,
            resolution=resolution,
            source_sha256=source_sha256,
            image_size=image_size,
            rom_id=rule.source,
            code_layout_id=target_lid,
            checksum_layout_id=str(cls.checksum_layout_id or spec.checksum_layout_id),
            features=features,
            flash_windows=f_wins,
            ram_windows=r_wins,
            supersession=sdk_sup,
            requires_target_base_image=True,
            can_rebuild_in_place=False,
            patch_format="superseded",
            available_patch_pack_version=avail_ver,
            diagnostics=(
                RomBuilderDiagnostic(
                    code="superseded_upgrade",
                    severity="info",
                    message=(
                        f"ROM {rule.source} is superseded by {rule.target}. Supply a verified "
                        f"{rule.target} base .bin to preserve bootloader [0x0000..0x8200) and "
                        "upgrade via Full Write (34 82)."
                    ),
                ),
            ),
            details={
                "source_rom_id": rule.source,
                "target_rom_id": rule.target,
                "target_code_layout_id": target_lid,
                "target_code_fingerprint_sha256": target_fp,
                "splice_offset": rule.splice_offset,
            },
            **meta_kwargs,
        )

    def _reject_non_vqbh_patched(  # noqa: PLR0913
        self,
        cls: Any,  # noqa: ANN401
        *,
        source_sha256: str,
        image_size: int,
        resolution: RomImageResolution | None,
        rom_id: str,
        lid: str,
        available_version: str,
    ) -> RomBuilderInspection:
        if cls.patch_format == "corrupt_vq_build_header":
            return self._reject_inspection(
                source_sha256=source_sha256,
                image_size=image_size,
                code="corrupt_vqbh",
                reason=(
                    "Corrupt VQ build-header (VQBH) detected; cannot safely roll back "
                    "or rebuild this image."
                ),
                resolution=resolution,
                rom_id=rom_id,
                code_layout_id=lid,
                checksum_layout_id=str(cls.checksum_layout_id or ""),
                patch_format="corrupt_vq_build_header",
                available_version=available_version,
            )
        return self._reject_inspection(
            source_sha256=source_sha256,
            image_size=image_size,
            code="legacy_non_vqbh_patched",
            reason=(
                "Legacy pre-VQBH patched image detected; stockless rollback is not possible. "
                "Open a clean stock .bin or a VQBH-built image to rebuild."
            ),
            resolution=resolution,
            rom_id=rom_id,
            code_layout_id=lid,
            checksum_layout_id=str(cls.checksum_layout_id or ""),
            patch_format=str(cls.patch_format or "legacy_vq_magic"),
            available_version=available_version,
            details={"detected_features": list(cls.detected_features)},
        )

    def _build_live_metadata_kwargs(  # noqa: PLR0913
        self,
        state: _BuilderPackState,
        raw: bytes,
        lid: str,
        *,
        is_variant: bool,
        rom_id: str,
        layout_entry: Any,  # noqa: ANN401
        vqrb: ModuleType,
        index_doc: Mapping[str, Any],
        base_definition: Any,  # noqa: ANN401
    ) -> dict[str, Any]:
        decoded_cfg = vqrb.decode_factory_config_for_layout(raw, lid, index_doc)
        if is_variant:
            veh_fields, flag_dicts = build_calibration_variant_payload(
                layout_entry=layout_entry,
                decoded=decoded_cfg,
            )
        else:
            shard_file = str(getattr(layout_entry, "shard_file", "") or "")
            rid_dict = self._ensure_rom_id_metadata(state, rom_id, shard_file=shard_file)
            veh_fields, flag_dicts = build_stock_or_patched_payload(
                rom_id=rom_id,
                rom_id_dict=rid_dict,
                layout_entry=layout_entry,
                decoded=decoded_cfg,
                base_definition=base_definition,
            )
        return inspection_metadata_kwargs(
            vehicle=veh_fields,
            factory_config=flag_dicts,
        )

    def _inspect_with_state(  # noqa: PLR0911
        self,
        state: _BuilderPackState,
        raw: bytes,
        *,
        resolution: RomImageResolution | None = None,
        base_definition: Any = None,  # noqa: ANN401
    ) -> RomBuilderInspection | None:
        if not raw or len(raw) not in _HITACHI_FLASH_SIZES:
            return None
        vqrb = import_vq_rom_builder()
        index_doc, catalog = self._ensure_index_and_catalog(state, vqrb)
        if index_doc is None or catalog is None:
            return None

        source_sha256 = hashlib.sha256(raw).hexdigest()
        avail_ver = str(index_doc["pack_version"])
        cls = vqrb.classify_rom_image(raw, catalog)

        if cls.match_kind == "unsupported_code":
            return self._unsupported_from_classification(
                cls,
                source_sha256=source_sha256,
                image_size=len(raw),
                available_version=avail_ver,
            )

        resolved = self._resolution_from_classification(
            cls, raw, resolution=resolution, base_definition=base_definition
        )
        if cls.match_kind == "superseded":
            return self._inspect_superseded(
                cls,
                state=state,
                vqrb=vqrb,
                index_doc=index_doc,
                catalog=catalog,
                source_sha256=source_sha256,
                image_size=len(raw),
                resolution=resolved,
            )

        lid = str(cls.code_layout_id or "")
        layout_entry = catalog.code_layouts.get(lid)
        embedded_id = str(cls.embedded_rom_id or "").upper()
        known_roms = getattr(layout_entry, "rom_checksum_layouts", ()) or ()
        is_known_rom = bool(embedded_id and embedded_id in known_roms)
        is_variant = cls.match_kind == "calibration_variant" or not is_known_rom
        rom_id = embedded_id
        resolved = sanitize_variant_resolution(
            resolved, match_kind=cls.match_kind, is_known_rom=is_known_rom
        )
        if lid == "6gg0c" or lid in index_doc.get("deferred_layouts", {}):
            return self._reject_inspection(
                source_sha256=source_sha256,
                image_size=len(raw),
                code="unqualified_1ux0e_image" if lid == "6gg0c" else "deferred_layout",
                reason=f"Layout '{lid}' is deferred/unqualified and blocked fail-closed.",
                resolution=resolved,
                rom_id=rom_id,
                code_layout_id=lid,
                available_version=avail_ver,
            )

        idx_lay = index_doc["layouts"].get(lid)
        if not isinstance(idx_lay, Mapping) or idx_lay.get("status") != "ready":
            return self._reject_inspection(
                source_sha256=source_sha256,
                image_size=len(raw),
                code="layout_not_ready",
                reason=f"Layout '{lid}' is not ready for modular ROM building.",
                resolution=resolved,
                rom_id=rom_id,
                code_layout_id=lid,
                available_version=avail_ver,
            )

        if cls.match_kind == "patched" and cls.patch_format != "vq_build_header":
            return self._reject_non_vqbh_patched(
                cls,
                source_sha256=source_sha256,
                image_size=len(raw),
                resolution=resolved,
                rom_id=rom_id,
                lid=lid,
                available_version=avail_ver,
            )

        shard, spec, f_wins, r_wins = self._load_layout_bundle(state, lid, vqrb, index_doc)
        installed: frozenset[str] = frozenset()
        installed_ver = ""
        patch_format = ""
        if cls.match_kind == "patched":
            patch_format = "vq_build_header"
            try:
                rb = vqrb.rollback_vqbh_with_spec(raw, spec, require_fingerprint=True)
            except vqrb.RollbackError as err:
                return self._reject_inspection(
                    source_sha256=source_sha256,
                    image_size=len(raw),
                    code="rollback_failed",
                    reason=f"Fail-closed VQBH rollback verification failed: {err}",
                    resolution=resolved,
                    rom_id=rom_id,
                    code_layout_id=lid,
                    checksum_layout_id=str(cls.checksum_layout_id or spec.checksum_layout_id),
                    patch_format="vq_build_header",
                    available_version=avail_ver,
                )
            installed = frozenset(rb.header.features)
            installed_ver = rb.header.patch_pack_version

        can_only_roms = {str(r).upper() for r in shard.get("can_telemetry_only_roms") or ()}
        hw_verified = frozenset(idx_lay.get("hardware_verified_features") or ())
        features = build_feature_specs(
            spec,
            vqrb=vqrb,
            feature_order=vqrb.FEATURE_ORDER,
            hardware_verified=hw_verified,
            installed=installed,
            can_telemetry_only_rom=rom_id in can_only_roms,
            default_select_installed=cls.match_kind == "patched",
        )
        meta_kwargs = self._build_live_metadata_kwargs(
            state,
            raw,
            lid,
            is_variant=is_variant,
            rom_id=rom_id,
            layout_entry=layout_entry,
            vqrb=vqrb,
            index_doc=index_doc,
            base_definition=base_definition,
        )
        return RomBuilderInspection(
            provider_id=self.provider_id,
            supported=True,
            resolution=resolved,
            source_sha256=source_sha256,
            image_size=len(raw),
            rom_id=rom_id,
            code_layout_id=lid,
            checksum_layout_id=str(cls.checksum_layout_id or spec.checksum_layout_id),
            features=features,
            flash_windows=f_wins,
            ram_windows=r_wins,
            requires_target_base_image=False,
            can_rebuild_in_place=cls.match_kind == "patched",
            patch_format=patch_format,
            installed_patch_pack_version=installed_ver,
            available_patch_pack_version=avail_ver,
            details={"can_telemetry_only_rom": rom_id in can_only_roms},
            **meta_kwargs,
        )

    def inspect(
        self,
        image: bytes,
        /,
        *,
        resolution: RomImageResolution | None = None,
        base_definition: Any = None,  # noqa: ANN401
    ) -> RomBuilderInspection | None:
        return self._inspect_with_state(
            self._state,
            bytes(image),
            resolution=resolution,
            base_definition=base_definition,
        )

    def _plan_internal(
        self,
        raw: bytes,
        request: RomBuilderRequest,
        *,
        resolution: RomImageResolution | None,
        base_definition: Any,  # noqa: ANN401
    ) -> tuple[RomBuilderPlan, dict[str, Any]]:
        state = self._state
        vqrb = import_vq_rom_builder()
        insp = self._inspect_with_state(
            state, raw, resolution=resolution, base_definition=base_definition
        )
        index_doc, _catalog = self._ensure_index_and_catalog(state, vqrb)
        bundle = None
        layout_bundle = None
        if insp is not None and insp.supported and index_doc is not None:
            bundle = self._ensure_bundle(state, vqrb, index_doc)
            layout_bundle = self._load_layout_bundle(state, insp.code_layout_id, vqrb, index_doc)
        return plan_layout_build(
            provider_id=self.provider_id,
            raw=raw,
            request=request,
            insp=insp,
            vqrb=vqrb,
            index_doc=index_doc,
            bundle=bundle,
            layout_bundle=layout_bundle,
        )

    def plan(
        self,
        image: bytes,
        request: RomBuilderRequest,
        /,
        *,
        resolution: RomImageResolution | None = None,
        base_definition: Any = None,  # noqa: ANN401
    ) -> RomBuilderPlan:
        sdk_plan, _ctx = self._plan_internal(
            bytes(image), request, resolution=resolution, base_definition=base_definition
        )
        return sdk_plan

    def build(  # noqa: PLR0913
        self,
        image: bytes,
        request: RomBuilderRequest,
        /,
        *,
        resolution: RomImageResolution | None = None,
        base_definition: Any = None,  # noqa: ANN401
        on_progress: RomBuilderProgressCallback | None = None,
        is_cancelled: RomBuilderCancelCheck | None = None,
    ) -> RomBuilderResult:
        if is_cancelled is not None and is_cancelled():
            raise RomBuilderCancelledError
        if on_progress is not None:
            on_progress(
                RomBuilderProgress(
                    stage="plan",
                    fraction=0.1,
                    message="Inspecting source ROM and planning layout...",
                    step_index=0,
                    step_total=5,
                )
            )
        raw = bytes(image)
        sdk_plan, ctx = self._plan_internal(
            raw, request, resolution=resolution, base_definition=base_definition
        )
        if not sdk_plan.valid:
            raise_for_invalid_plan(sdk_plan)

        vqrb = import_vq_rom_builder()

        def _resolve_out(out_bytes: bytes) -> RomImageResolution | None:
            if self._resolver is not None:
                return self._resolver.resolve_image(out_bytes)
            return None

        return execute_layout_build(
            provider_id=self.provider_id,
            raw=raw,
            sdk_plan=sdk_plan,
            ctx=ctx,
            vqrb=vqrb,
            resolve_output=_resolve_out,
            on_progress=on_progress,
            is_cancelled=is_cancelled,
        )
