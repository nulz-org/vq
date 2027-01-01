"""Self-contained ``RomImageResolver`` for Nissan VQ HR fingerprint & layout matching.

Classifies Hitachi SH7058/SH7059 ROM images via the bundled Layer-0
``vq_rom_builder.identify`` engine using only ``rom-defs/index.json``,
``supersessions.romdef.json``, and ``patch-pack/index.json`` without requiring
stock ``.bin`` dumps or eager loading of ROM definition or patch-pack layout
shards.
"""

from __future__ import annotations

import importlib
import threading
import types
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import RomImageResolution

from .data_pack import VqDataPack, discover_default_data_pack
from .data_pack_patch import import_rom_builder_patch_pack
from .rom_overlays import VqRomDefinitionOverlayProvider

if TYPE_CHECKING:
    from types import ModuleType

VQ_ROM_RESOLVER_ID = "nulz.vq.rom_resolver"
VQ_ROM_RESOLVER_NAME = "Nissan VQ HR Identify & Match Resolver"


def _import_rom_identify() -> ModuleType:
    """Resolve the bundled ``identify`` module cleanly in zip, dir, or repo mode."""
    pkg = __package__ if (__package__ is not None and __package__) else ""
    candidates = (
        *((f"{pkg}.vq_rom_builder.identify",) if pkg else ()),
        "vq_rom_builder.identify",
        "tools.rom_builder.identify",
    )
    for mod_name in candidates:
        try:
            return importlib.import_module(mod_name)
        except ImportError:
            continue
    raise RuntimeError(
        "vq_rom_builder.identify module is not bundled or installed; "
        "rebuild the nulz.vq plugin archive"
    )


def _matching_base_definition(base_definition: Any, base_xmlid: str) -> Any:  # noqa: ANN401
    if base_definition is None or not base_xmlid:
        return None
    rom_id = getattr(base_definition, "rom_id", None)
    def_xmlid = str(getattr(rom_id, "xmlid", "") or "").strip()
    if def_xmlid and def_xmlid.upper() == base_xmlid.upper():
        return base_definition
    return None


class VqRomImageResolver:
    """``RomImageResolver`` performing fail-closed code-fingerprint & supersession matching."""

    resolver_id: str = VQ_ROM_RESOLVER_ID
    display_name: str = VQ_ROM_RESOLVER_NAME

    def __init__(
        self,
        *,
        data_pack: VqDataPack | None = None,
        overlay_provider: VqRomDefinitionOverlayProvider | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._data_pack: VqDataPack = data_pack or discover_default_data_pack()
        self._owns_overlay_provider: bool = overlay_provider is None
        self._overlay_provider: VqRomDefinitionOverlayProvider = (
            overlay_provider
            if overlay_provider is not None
            else VqRomDefinitionOverlayProvider(data_pack=self._data_pack)
        )
        self._catalog_loaded: bool = False
        self._catalog: Any = None

    def set_data_pack(self, data_pack: VqDataPack) -> None:
        with self._lock:
            self._data_pack = data_pack
            self._catalog_loaded = False
            self._catalog = None
        if self._owns_overlay_provider:
            self._overlay_provider.set_data_pack(data_pack)

    def _ensure_catalog(self) -> Any:  # noqa: ANN401
        with self._lock:
            if not self._catalog_loaded:
                rom_defs_index = self._data_pack.load_rom_defs_index()
                if rom_defs_index is None or "code_layouts" not in rom_defs_index:
                    self._catalog = None
                    self._catalog_loaded = True
                    return None
                supersessions = self._data_pack.load_supersessions()
                patch_pack_index = self._data_pack.load_patch_pack_index()
                overlays_index = (
                    import_rom_builder_patch_pack().extract_overlay_index_for_identify(
                        patch_pack_index
                    )
                    if patch_pack_index is not None
                    else None
                )
                ident = _import_rom_identify()
                catalog = ident.catalog_from_dicts(
                    rom_defs_index,
                    supersessions_doc=supersessions,
                    patch_overlays_index=overlays_index,
                )
                self._catalog = catalog
                self._catalog_loaded = True
            return self._catalog

    @staticmethod
    def _resolve_superseded(
        result: Any,  # noqa: ANN401
        catalog: Any,  # noqa: ANN401
        matched_base: Any,  # noqa: ANN401
        details: dict[str, Any],
    ) -> RomImageResolution:
        details["requires_full_write"] = True
        details["required_write_mode"] = "full"
        details["flash_command"] = "34 82"
        sup_meta = result.supersession or result.details or {}
        src_id = str(sup_meta.get("source_rom_id") or result.embedded_rom_id or "").upper()
        rule = catalog.supersessions.get(src_id)
        if rule is not None:
            details["splice_offset"] = rule.splice_offset
            if rule.evidence:
                details["evidence"] = rule.evidence
        return RomImageResolution(
            match_kind="superseded",
            code_layout_id=result.code_layout_id,
            checksum_layout_id=result.checksum_layout_id,
            base_definition=matched_base,
            base_xmlid=result.base_xmlid,
            overlay=None,
            warnings=result.warnings,
            details=details,
        )

    def resolve_image(
        self,
        image: bytes,
        /,
        *,
        base_definition: Any = None,  # noqa: ANN401
        pack: Any = None,  # noqa: ANN401
    ) -> RomImageResolution | None:
        """Identify ``image`` by code fingerprint, patch header/probes, or supersession."""
        _ = pack
        catalog = self._ensure_catalog()
        if catalog is None:
            return None
        ident = _import_rom_identify()
        raw = bytes(image)
        result = ident.classify_rom_image(raw, catalog)
        if result.match_kind == "unsupported_code":
            return None

        matched_base = _matching_base_definition(base_definition, result.base_xmlid)
        details: dict[str, Any] = dict(result.details)
        details["resolver_id"] = self.resolver_id
        if result.embedded_rom_id is not None:
            details.setdefault("embedded_rom_id", result.embedded_rom_id)

        if result.match_kind == "patched":
            return self._resolve_patched(raw, result, matched_base, details)
        if result.match_kind == "superseded":
            return self._resolve_superseded(result, catalog, matched_base, details)

        return RomImageResolution(
            match_kind=result.match_kind,
            code_layout_id=result.code_layout_id,
            checksum_layout_id=result.checksum_layout_id,
            base_definition=matched_base,
            base_xmlid=result.base_xmlid,
            overlay=None,
            warnings=result.warnings,
            details=details,
        )

    def _resolve_patched(
        self,
        raw: bytes,
        result: Any,  # noqa: ANN401
        matched_base: Any,  # noqa: ANN401
        details: dict[str, Any],
    ) -> RomImageResolution:
        stub = (
            matched_base
            if matched_base is not None
            else types.SimpleNamespace(rom_id=types.SimpleNamespace(xmlid=result.base_xmlid))
        )
        anchor_val = result.details.get("anchor_addr")
        resolve_at_anchor = getattr(self._overlay_provider, "resolve_overlay_at_anchor", None)
        if (
            result.patch_format == "vq_build_header"
            and isinstance(anchor_val, int)
            and not isinstance(anchor_val, bool)
            and callable(resolve_at_anchor)
        ):
            ov_res = resolve_at_anchor(raw, stub, anchor_addr=anchor_val)
        else:
            ov_res = self._overlay_provider.resolve_overlay(raw, stub)
        overlay = ov_res.overlay if ov_res is not None else None
        warnings = tuple(result.warnings) + (tuple(ov_res.warnings) if ov_res is not None else ())
        details["patch_format"] = result.patch_format
        details["vq_build_header"] = (
            dict(result.vq_build_header) if result.vq_build_header is not None else None
        )
        if result.detected_features:
            details["features"] = result.detected_features
        elif ov_res is not None and ov_res.overlay is not None:
            details["features"] = tuple(f.id for f in ov_res.overlay.detected_features)
        return RomImageResolution(
            match_kind="patched",
            code_layout_id=result.code_layout_id,
            checksum_layout_id=result.checksum_layout_id,
            base_definition=matched_base,
            base_xmlid=result.base_xmlid,
            overlay=overlay,
            warnings=warnings,
            details=details,
        )


__all__ = [
    "VQ_ROM_RESOLVER_ID",
    "VQ_ROM_RESOLVER_NAME",
    "VqRomImageResolver",
]
