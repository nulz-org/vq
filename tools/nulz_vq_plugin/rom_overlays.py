"""Self-contained ``RomDefinitionOverlayProvider`` for Nissan VQ HR patch features.

Inspects ``VQ build-header`` (VQBH) and committed sharded ``patch-pack/``
descriptors across all 33 qualified ECM layouts (including ``legacy_probes``
detection for non-VQBH patched images). Stock ROMs return
``match_kind="known_stock"`` with ``overlay=None`` and never load
ROM-definition or patch-pack layout shards.
"""

from __future__ import annotations

import importlib
import threading
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import (
    LiveTuningRomMeta,
    LiveTuningTableMeta,
    OverlayTableSpec,
    RomDefinitionOverlay,
    RomFeatureInfo,
    RomImageResolution,
)

from .data_pack import VqDataPack, discover_default_data_pack
from .data_pack_patch import (
    build_index_from_patch_pack,
    materialize_overlay_shard_from_patch_pack,
    patch_pack_layout_needs_stock_tables,
)

if TYPE_CHECKING:
    from types import ModuleType

VQ_OVERLAY_PROVIDER_ID = "nulz.vq.patch_overlays"
VQ_OVERLAY_PROVIDER_NAME = "Nissan VQ HR Patch Overlays"

_FEATURE_ORDER: tuple[str, ...] = (
    "map_switching",
    "launch_control",
    "can_telemetry",
    "rotational_idle",
    "live_tuning",
)


def _import_rom_builder_module(submodule: str) -> ModuleType:
    """Resolve a bundled ``vq_rom_builder`` submodule cleanly in zip, dir, or repo mode."""
    pkg = __package__ if (__package__ is not None and __package__) else ""
    candidates = (
        *((f"{pkg}.vq_rom_builder.{submodule}",) if pkg else ()),
        f"vq_rom_builder.{submodule}",
        f"tools.rom_builder.{submodule}",
    )
    for mod_name in candidates:
        try:
            return importlib.import_module(mod_name)
        except ImportError:
            continue
    raise RuntimeError(
        f"vq_rom_builder.{submodule} module is not bundled or installed; "
        "rebuild the nulz.vq plugin archive"
    )


def _import_rom_vqbh() -> ModuleType:
    """Resolve the bundled ``vqbh`` module cleanly in zip, dir, or repo mode."""
    return _import_rom_builder_module("vqbh")


def _eval_probe_clause(
    image: bytes,
    clause: Mapping[str, Any],
    sections: Mapping[str, Mapping[str, int]],
) -> bool:
    if "section_id" in clause:
        sec_id = str(clause["section_id"])
        sec = sections.get(sec_id)
        if sec is None:
            return False
        addr = int(sec["base"]) + int(clause["offset"])
    else:
        addr = int(clause["address"])
    if addr < 0:
        return False
    if "any_of" in clause:
        for raw_hex in clause["any_of"]:
            expected = bytes.fromhex(str(raw_hex))
            if (
                addr + len(expected) <= len(image)
                and image[addr : addr + len(expected)] == expected
            ):
                return True
        return False
    expected = bytes.fromhex(str(clause["hex"]))
    return addr + len(expected) <= len(image) and image[addr : addr + len(expected)] == expected


def _probe_matches(
    image: bytes,
    probe: Mapping[str, Any],
    sections: Mapping[str, Mapping[str, int]],
) -> bool:
    clauses = probe.get("all_of") or ()
    return bool(clauses) and all(_eval_probe_clause(image, clause, sections) for clause in clauses)


def _detect_features(
    image: bytes,
    layout_entry: Mapping[str, Any],
) -> tuple[list[str], dict[str, set[str]]]:
    sections = layout_entry["sections"]
    probes = layout_entry["probes"]
    active: list[str] = []
    sub_features: dict[str, set[str]] = {}
    ordered_keys = [k for k in _FEATURE_ORDER if k in probes] + [
        k for k in sorted(probes) if k not in _FEATURE_ORDER
    ]
    for feat_id in ordered_keys:
        probe = probes[feat_id]
        if not isinstance(probe, Mapping):
            continue
        if not _probe_matches(image, probe, sections):
            continue
        active.append(feat_id)
        raw_sub = probe.get("sub_probes")
        if isinstance(raw_sub, Mapping):
            matched_subs = {
                str(sub_id)
                for sub_id, sub_probe in raw_sub.items()
                if isinstance(sub_probe, Mapping) and _probe_matches(image, sub_probe, sections)
            }
            if matched_subs:
                sub_features[feat_id] = matched_subs
    return active, sub_features


def _resolve_section_address(
    sections: Mapping[str, Mapping[str, int]],
    section_id: str,
    offset: int,
) -> int:
    sec = sections.get(section_id)
    if sec is None:
        raise ValueError(f"overlay references unknown section {section_id!r}")
    base = int(sec["base"])
    size = int(sec["size"])
    if not (0 <= offset < size):
        raise ValueError(f"overlay offset {offset:#x} outside section {section_id!r} ({size}B)")
    return base + offset


def _build_added_tables(
    shard: Mapping[str, Any],
    active_set: frozenset[str],
    sub_features: Mapping[str, set[str]],
    *,
    sections: Mapping[str, Mapping[str, int]] | None = None,
) -> tuple[OverlayTableSpec, ...]:
    eff_sections = shard["sections"] if sections is None else sections
    specs: list[OverlayTableSpec] = []
    for raw_tbl in shard.get("tables") or ():
        feat_id = str(raw_tbl.get("feature_id") or "")
        if feat_id not in active_set:
            continue
        sub_feat = raw_tbl.get("sub_feature")
        if sub_feat is not None and str(sub_feat) not in sub_features.get(feat_id, ()):
            continue
        sec_id = str(raw_tbl["section_id"])
        if sec_id not in eff_sections:
            continue
        offset = int(raw_tbl["offset"])
        abs_addr = _resolve_section_address(eff_sections, sec_id, offset)
        table_dict = {
            k: v for k, v in raw_tbl.items() if k not in ("section_id", "offset", "sub_feature")
        }
        table_dict["address"] = abs_addr
        specs.append(
            OverlayTableSpec.from_dict(
                table_dict,
                feature_id=feat_id,
                compare_base_table_id=raw_tbl.get("compare_base_table_id"),
            )
        )
    return tuple(specs)


def _build_live_tuning_table_meta(raw: Mapping[str, Any]) -> LiveTuningTableMeta:
    return LiveTuningTableMeta(
        live_tunable=bool(raw.get("live_tunable", False)),
        mode=str(raw.get("mode") or "flash_only"),
        axis_mono=str(raw["axis_mono"]) if raw.get("axis_mono") is not None else None,
        context_selector=raw.get("context_selector") or {},
        protocol_meta=raw.get("protocol_meta") or {},
    )


def _resolve_lt_windows_and_caps(
    lt_doc: Mapping[str, Any],
    sections: Mapping[str, Mapping[str, int]],
    active_set: frozenset[str],
) -> tuple[tuple[tuple[int, int], ...], frozenset[str]]:
    windows: list[tuple[int, int]] = [
        (int(lo), int(hi)) for lo, hi in (lt_doc.get("base_allowed_windows") or ())
    ]
    for feat_id, sec_wins in (lt_doc.get("feature_allowed_windows") or {}).items():
        if feat_id not in active_set:
            continue
        for item in sec_wins or ():
            sec_id = str(item["section_id"])
            if sec_id not in sections:
                continue
            start = _resolve_section_address(sections, sec_id, int(item["offset"]))
            windows.append((start, start + int(item["size"])))
    windows.sort()
    merged_windows: list[tuple[int, int]] = []
    for lo, hi in windows:
        if lo >= hi:
            continue
        if merged_windows and lo < merged_windows[-1][1]:
            prev_lo, prev_hi = merged_windows[-1]
            merged_windows[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged_windows.append((lo, hi))

    caps: set[str] = {str(c) for c in (lt_doc.get("base_capabilities") or ())}
    for feat_id, feat_caps in (lt_doc.get("feature_capabilities") or {}).items():
        if feat_id in active_set:
            caps.update(str(c) for c in (feat_caps or ()))
    return tuple(merged_windows), frozenset(caps)


def _build_live_tuning_overlay_parts(
    shard: Mapping[str, Any],
    active_set: frozenset[str],
    *,
    sections: Mapping[str, Mapping[str, int]] | None = None,
    vqbh_header: Any = None,  # noqa: ANN401
) -> tuple[
    LiveTuningRomMeta | None,
    dict[str, LiveTuningTableMeta],
    dict[tuple[str, str], LiveTuningTableMeta],
]:
    if "live_tuning" not in active_set:
        return None, {}, {}
    lt_doc = shard.get("live_tuning")
    if not isinstance(lt_doc, Mapping):
        return None, {}, {}

    eff_sections = shard["sections"] if sections is None else sections
    windows, caps = _resolve_lt_windows_and_caps(lt_doc, eff_sections, active_set)

    raw_pm = dict(lt_doc.get("protocol_meta") or {})
    cfg_sec = str(raw_pm.pop("config_section_id"))
    cfg_off = int(raw_pm.pop("config_offset", 0))
    raw_pm["config_addr"] = _resolve_section_address(eff_sections, cfg_sec, cfg_off)
    if vqbh_header is not None:
        is_v2 = int(getattr(vqbh_header, "header_version", 0)) >= 2
        lt_pool_base = int(getattr(vqbh_header, "lt_pool_ram_base", 0) or 0)
        lt_pool_size = int(getattr(vqbh_header, "lt_pool_size", 0) or 0)
        base_can_id = int(getattr(vqbh_header, "base_can_id", 0) or 0)
        if is_v2 or lt_pool_base > 0:
            raw_pm["pool_base"] = lt_pool_base
        if is_v2 or lt_pool_size > 0:
            raw_pm["pool_size"] = lt_pool_size
        if base_can_id > 0:
            raw_pm["base_can_id"] = base_can_id

    ms_active = "map_switching" in active_set
    raw_scalars = raw_pm.get("direct_scalars") or ()
    raw_pm["direct_scalars"] = [
        dict(scalar)
        for scalar in raw_scalars
        if not bool(scalar.get("requires_mscf", False)) or ms_active
    ]

    rom_meta = LiveTuningRomMeta(
        protocol=str(lt_doc.get("protocol") or ""),
        allowed_windows=windows,
        capabilities=caps,
        bus_coexistence=str(lt_doc.get("bus_coexistence") or "shared_can_control"),
        safety_semantics=tuple(str(s) for s in (lt_doc.get("safety_semantics") or ())),
        protocol_meta=raw_pm,
    )

    table_lt = {
        str(tid): _build_live_tuning_table_meta(meta_dict)
        for tid, meta_dict in (lt_doc.get("table_live_tuning") or {}).items()
        if meta_dict.get("requires_feature") is None
        or str(meta_dict["requires_feature"]) in active_set
    }
    axis_lt = {
        (str(ax_entry["table_id"]), str(ax_entry["axis"]).lower()): _build_live_tuning_table_meta(
            ax_entry
        )
        for ax_entry in (lt_doc.get("axis_live_tuning") or ())
        if ax_entry.get("requires_feature") is None
        or str(ax_entry["requires_feature"]) in active_set
    }
    return rom_meta, table_lt, axis_lt


def _build_detected_feature_infos(
    active_features: list[str],
    sub_features: Mapping[str, set[str]],
    feature_catalog: Mapping[str, Mapping[str, Any]],
    *,
    layout_id: str,
    provider_id: str,
) -> tuple[RomFeatureInfo, ...]:
    detected: list[RomFeatureInfo] = []
    for feat_id in active_features:
        meta = feature_catalog.get(feat_id) or {}
        label = str(meta.get("label") or feat_id)
        details: dict[str, Any] = {"layout_id": layout_id}
        if feat_id == "map_switching":
            details["mspe"] = "mspe" in sub_features.get("map_switching", ())
        detected.append(
            RomFeatureInfo(id=feat_id, label=label, source=provider_id, details=details)
        )
    return tuple(detected)


def _collect_table_renames(
    shard: Mapping[str, Any],
    active_features: list[str],
) -> dict[str, str]:
    table_renames: dict[str, str] = {}
    raw_renames = shard.get("table_renames") or {}
    for feat_id in active_features:
        feat_renames = raw_renames.get(feat_id)
        if isinstance(feat_renames, Mapping):
            for stock_id, display_name in feat_renames.items():
                table_renames[str(stock_id)] = str(display_name)
    return table_renames


class _OverlayPackState:
    """Atomic per-data-pack cache snapshot guarded by its own ``RLock``."""

    def __init__(self, data_pack: VqDataPack) -> None:
        self.lock = threading.RLock()
        self.data_pack: VqDataPack = data_pack
        self.index_loaded: bool = False
        self.index_doc: dict[str, Any] | None = None
        self.patch_pack_index: dict[str, Any] | None = None
        self.patch_pack_shards: dict[str, dict[str, Any]] = {}
        self.rom_to_layout: dict[str, dict[str, Any]] = {}
        self.rom_def_tables_cache: dict[str, dict[str, dict[str, Any]]] = {}


class VqRomDefinitionOverlayProvider:
    """``RomDefinitionOverlayProvider`` serving binary-detected VQ HR patch overlays."""

    provider_id: str = VQ_OVERLAY_PROVIDER_ID
    display_name: str = VQ_OVERLAY_PROVIDER_NAME
    priority: int = 100

    def __init__(self, *, data_pack: VqDataPack | None = None) -> None:
        self._state: _OverlayPackState = _OverlayPackState(
            data_pack or discover_default_data_pack()
        )

    def set_data_pack(self, data_pack: VqDataPack) -> None:
        self._state = _OverlayPackState(data_pack)

    def _ensure_index(self, *, state: _OverlayPackState | None = None) -> dict[str, Any] | None:
        st = self._state if state is None else state
        with st.lock:
            if not st.index_loaded:
                patch_pack_index = st.data_pack.load_patch_pack_index()
                index_doc: dict[str, Any] | None = (
                    build_index_from_patch_pack(patch_pack_index)
                    if patch_pack_index is not None
                    else None
                )
                rom_to_layout: dict[str, dict[str, Any]] = {}
                if index_doc is not None:
                    for entry in index_doc["layouts"]:
                        for rom in entry["roms"]:
                            rom_to_layout[str(rom).upper()] = entry
                st.patch_pack_index = patch_pack_index
                st.index_doc = index_doc
                st.rom_to_layout = rom_to_layout
                st.index_loaded = True
            return st.index_doc

    def _load_patch_pack_shard(
        self, layout_id: str, *, state: _OverlayPackState | None = None
    ) -> dict[str, Any]:
        st = self._state if state is None else state
        with st.lock:
            cached = st.patch_pack_shards.get(layout_id)
            if cached is not None:
                return cached
            loaded = st.data_pack.load_patch_pack_shard(layout_id, index_doc=st.patch_pack_index)
            if loaded is None:
                raise FileNotFoundError(f"patch-pack shard for layout {layout_id!r} is unavailable")
            st.patch_pack_shards[layout_id] = loaded
            return loaded

    @staticmethod
    def _stock_tables_for_rom(state: _OverlayPackState, xmlid: str) -> dict[str, dict[str, Any]]:
        key = xmlid.strip().upper()
        with state.lock:
            cached = state.rom_def_tables_cache.get(key)
            if cached is not None:
                return cached
            entry = state.data_pack.load_rom_def_entry(xmlid)
            if entry is None:
                raise FileNotFoundError(
                    f"stock rom-def entry for {key!r} is unavailable for patch-pack map slots"
                )
            by_id: dict[str, dict[str, Any]] = {}
            for tbl in entry.get("tables") or ():
                if isinstance(tbl, Mapping) and tbl.get("id"):
                    by_id[str(tbl["id"])] = dict(tbl)
            state.rom_def_tables_cache[key] = by_id
            return by_id

    def _materialize_layout_shard(
        self,
        state: _OverlayPackState,
        *,
        layout_id: str,
        xmlid: str,
        active_features: list[str],
    ) -> dict[str, Any]:
        with state.lock:
            if state.patch_pack_index is None:
                raise FileNotFoundError("patch-pack index is unavailable")
            pp_shard = self._load_patch_pack_shard(layout_id, state=state)
            stock_tables = (
                self._stock_tables_for_rom(state, xmlid)
                if patch_pack_layout_needs_stock_tables(
                    state.patch_pack_index, layout_id, active_features, shard=pp_shard
                )
                else None
            )
            return materialize_overlay_shard_from_patch_pack(
                state.patch_pack_index,
                layout_id,
                active_features=active_features,
                stock_tables_by_id=stock_tables,
                shard=pp_shard,
            )

    def _corrupt_vqbh_resolution(
        self,
        *,
        layout_id: str,
        cs_layout_id: str,
        xmlid: str,
        anchor: int,
        reason: str,
    ) -> RomImageResolution:
        return RomImageResolution(
            match_kind="patched",
            code_layout_id=layout_id,
            checksum_layout_id=cs_layout_id,
            base_xmlid=xmlid,
            overlay=None,
            warnings=(f"Corrupt or mismatched VQBH at 0x{anchor:06X}: {reason}",),
            details={
                "provider_id": self.provider_id,
                "layout_id": layout_id,
                "patch_format": "corrupt_vq_build_header",
                "vq_build_header": None,
            },
        )

    def _resolve_vqbh_overlay(  # noqa: PLR0913
        self,
        raw: bytes,
        *,
        state: _OverlayPackState,
        index_doc: Mapping[str, Any],
        layout_id: str,
        cs_layout_id: str,
        xmlid: str,
        anchor: int,
        vqbh_mod: ModuleType,
    ) -> RomImageResolution:
        rb_errors = _import_rom_builder_module("errors")
        try:
            hdr, v1_extra = vqbh_mod.parse_vqbh_with_extra(raw, anchor)
        except rb_errors.RomBuilderError as exc:
            return self._corrupt_vqbh_resolution(
                layout_id=layout_id,
                cs_layout_id=cs_layout_id,
                xmlid=xmlid,
                anchor=anchor,
                reason=str(exc),
            )
        if hdr is None or hdr.code_layout_id != layout_id:
            got = hdr.code_layout_id if hdr is not None else None
            return self._corrupt_vqbh_resolution(
                layout_id=layout_id,
                cs_layout_id=cs_layout_id,
                xmlid=xmlid,
                anchor=anchor,
                reason=f"expected code_layout_id {layout_id!r}, got {got!r}",
            )

        if (
            hdr.header_version == vqbh_mod.VQ_BUILD_HEADER_V1
            and isinstance(v1_extra, Mapping)
            and isinstance(v1_extra.get("features"), list)
            and v1_extra["features"]
        ):
            all_hdr_features = tuple(str(f) for f in v1_extra["features"])
        else:
            all_hdr_features = tuple(hdr.features)
        active_features = [f for f in _FEATURE_ORDER if f in all_hdr_features]
        sub_features: dict[str, set[str]] = (
            {"map_switching": {"mspe"}}
            if ("map_switching" in active_features and hdr.has_mspe)
            else {}
        )
        hdr_dict = vqbh_mod.vqbh_to_dict(hdr, raw_v1_extra=v1_extra)
        details: dict[str, Any] = {
            "provider_id": self.provider_id,
            "layout_id": layout_id,
            "features": tuple(active_features),
            "vqbh_features": all_hdr_features,
            "patch_format": "vq_build_header",
            "vq_build_header": hdr_dict,
        }
        if not active_features:
            return RomImageResolution(
                match_kind="patched",
                code_layout_id=layout_id,
                checksum_layout_id=cs_layout_id,
                base_xmlid=xmlid,
                overlay=None,
                details=details,
            )

        shard = self._materialize_layout_shard(
            state,
            layout_id=layout_id,
            xmlid=xmlid,
            active_features=active_features,
        )
        if hdr.sections:
            effective_sections: Mapping[str, Mapping[str, int]] = {
                str(sec.section_id): {"base": int(sec.flash_addr), "size": int(sec.size)}
                for sec in hdr.sections
            }
        elif hdr.header_version == vqbh_mod.VQ_BUILD_HEADER_V1:
            effective_sections = shard["sections"]
        else:
            effective_sections = {}

        active_set = frozenset(active_features)
        try:
            if "live_tuning" in active_set and "LT_CFG" not in effective_sections:
                raise ValueError("live_tuning feature enabled without LT_CFG section")  # noqa: TRY301
            detected_infos = _build_detected_feature_infos(
                active_features,
                sub_features,
                index_doc["features"],
                layout_id=layout_id,
                provider_id=self.provider_id,
            )
            table_renames = _collect_table_renames(shard, active_features)
            added_tables = _build_added_tables(
                shard, active_set, sub_features, sections=effective_sections
            )
            lt_rom, table_lt, axis_lt = _build_live_tuning_overlay_parts(
                shard, active_set, sections=effective_sections, vqbh_header=hdr
            )
        except ValueError as exc:
            return self._corrupt_vqbh_resolution(
                layout_id=layout_id,
                cs_layout_id=cs_layout_id,
                xmlid=xmlid,
                anchor=anchor,
                reason=str(exc),
            )

        overlay = RomDefinitionOverlay(
            detected_features=tuple(detected_infos),
            table_renames=table_renames,
            added_tables=added_tables,
            live_tuning=lt_rom,
            table_live_tuning=table_lt,
            axis_live_tuning=axis_lt,
        )
        return RomImageResolution(
            match_kind="patched",
            code_layout_id=layout_id,
            checksum_layout_id=cs_layout_id,
            base_xmlid=xmlid,
            overlay=overlay,
            details=details,
        )

    def _resolve_legacy_overlay(  # noqa: PLR0913
        self,
        raw: bytes,
        *,
        state: _OverlayPackState,
        layout_entry: Mapping[str, Any],
        index_doc: Mapping[str, Any],
        layout_id: str,
        cs_layout_id: str,
        xmlid: str,
    ) -> RomImageResolution:
        active_features, sub_features = _detect_features(raw, layout_entry)
        if not active_features:
            return RomImageResolution(
                match_kind="known_stock",
                code_layout_id=layout_id,
                checksum_layout_id=cs_layout_id,
                base_xmlid=xmlid,
                overlay=None,
            )

        shard = self._materialize_layout_shard(
            state,
            layout_id=layout_id,
            xmlid=xmlid,
            active_features=active_features,
        )
        active_set = frozenset(active_features)
        detected_infos = _build_detected_feature_infos(
            active_features,
            sub_features,
            index_doc["features"],
            layout_id=layout_id,
            provider_id=self.provider_id,
        )
        table_renames = _collect_table_renames(shard, active_features)
        added_tables = _build_added_tables(shard, active_set, sub_features)
        lt_rom, table_lt, axis_lt = _build_live_tuning_overlay_parts(shard, active_set)

        overlay = RomDefinitionOverlay(
            detected_features=tuple(detected_infos),
            table_renames=table_renames,
            added_tables=added_tables,
            live_tuning=lt_rom,
            table_live_tuning=table_lt,
            axis_live_tuning=axis_lt,
        )
        return RomImageResolution(
            match_kind="patched",
            code_layout_id=layout_id,
            checksum_layout_id=cs_layout_id,
            base_xmlid=xmlid,
            overlay=overlay,
            details={
                "provider_id": self.provider_id,
                "layout_id": layout_id,
                "features": tuple(active_features),
                "patch_format": "legacy_vq_magic",
                "vq_build_header": None,
            },
        )

    def resolve_overlay_at_anchor(
        self,
        image: bytes,
        base_definition: Any,  # noqa: ANN401
        *,
        anchor_addr: int | None = None,
    ) -> RomImageResolution | None:
        """Detect installed VQ HR patch features using optional explicit VQBH ``anchor_addr``."""
        rom_id = getattr(base_definition, "rom_id", None)
        xmlid = str(getattr(rom_id, "xmlid", "") or "").strip()
        state = self._state
        with state.lock:
            index_doc = self._ensure_index(state=state) if xmlid else None
            layout_entry = state.rom_to_layout.get(xmlid.upper()) if index_doc is not None else None
        if index_doc is None or layout_entry is None:
            return None

        layout_id = str(layout_entry["layout_id"])
        default_cs_layout_id = str(layout_entry.get("checksum_layout_id") or "")
        cs_by_rom = layout_entry.get("checksum_layout_by_rom")
        if isinstance(cs_by_rom, Mapping):
            cs_layout_id = str(
                cs_by_rom.get(xmlid) or cs_by_rom.get(xmlid.upper()) or default_cs_layout_id
            )
        else:
            cs_layout_id = default_cs_layout_id
        flash_size = int(layout_entry["flash_size"])
        raw = bytes(image)
        if len(raw) != flash_size:
            return RomImageResolution(
                match_kind="known_stock",
                code_layout_id=layout_id,
                checksum_layout_id=cs_layout_id,
                base_xmlid=xmlid,
                overlay=None,
                warnings=(
                    (
                        f"Image length {len(raw)} bytes does not match expected {layout_id} "
                        f"flash size {flash_size}; patch overlay detection skipped."
                    ),
                ),
            )

        vqbh_mod = _import_rom_vqbh()
        if anchor_addr is not None:
            anchor = int(anchor_addr)
        else:
            raw_anchor = layout_entry.get("header_anchor_addr")
            anchor = (
                int(raw_anchor)
                if isinstance(raw_anchor, int) and not isinstance(raw_anchor, bool)
                else int(vqbh_mod.default_header_anchor_addr(layout_id, flash_size))
            )

        if (
            0 <= anchor <= len(raw) - 4
            and raw[anchor : anchor + 4] == vqbh_mod.VQ_BUILD_HEADER_MAGIC
        ):
            return self._resolve_vqbh_overlay(
                raw,
                state=state,
                index_doc=index_doc,
                layout_id=layout_id,
                cs_layout_id=cs_layout_id,
                xmlid=xmlid,
                anchor=anchor,
                vqbh_mod=vqbh_mod,
            )

        return self._resolve_legacy_overlay(
            raw,
            state=state,
            layout_entry=layout_entry,
            index_doc=index_doc,
            layout_id=layout_id,
            cs_layout_id=cs_layout_id,
            xmlid=xmlid,
        )

    def resolve_overlay(
        self,
        image: bytes,
        base_definition: Any,  # noqa: ANN401
        /,
    ) -> RomImageResolution | None:
        """Detect installed VQ HR patch features in ``image`` and return an additive overlay."""
        return self.resolve_overlay_at_anchor(image, base_definition)


__all__ = [
    "VQ_OVERLAY_PROVIDER_ID",
    "VQ_OVERLAY_PROVIDER_NAME",
    "VqRomDefinitionOverlayProvider",
]
