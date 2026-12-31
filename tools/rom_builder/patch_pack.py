"""Layer-0 stdlib-only ``patch-pack`` (``patch-pack-v1``) validator, loader, and adapter.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/patch_pack.py``. Contains
zero runtime imports from ``tools.*``, ``romcore``, ``patches``, ``kb``, or
third-party packages.

A committed ``defs/patch-pack.json`` (~350-500 KiB) bundles:
- ``archetype_templates``: relocatable SH-2E ELF templates + relocations,
- ``checksum_schemas``: all 36 ROM checksum schemas,
- ``feature_graph``: declarative Feature Graph + VQBH section/anchor metadata,
- ``layouts``: declarative layout specs for all 33 qualified ECM layouts
  (with ``6gg0c`` explicitly tracked in ``deferred_layouts``),
- ``fused_live_tuning_callsites``: grouped fused call-site tables keyed by
  interpolator address + ABI class (``exp2d`` / ``exp1d`` / ``r4``),
- ``overlay_descriptors``: address-independent logical patch-table descriptors
  (``table.id``, ``compare_base_table_id``, ``(section_id, offset)``) across
  all 5 features including ``can_telemetry`` (``CAN_CFG``).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .errors import RomBuilderError
from .relocator import TemplateBundle, bundle_from_dict

__all__ = [
    "EXPECTED_CHECKSUM_SCHEMA_COUNT",
    "MAX_PATCH_PACK_BYTES",
    "PATCH_PACK_FORMAT",
    "PATCH_PACK_SCHEMA_VERSION",
    "VALID_FUSED_ABI_CLASSES",
    "decode_fused_callsite_sites",
    "decode_overlay_map_slot",
    "expand_live_tuning_doc",
    "extract_overlay_index_for_identify",
    "extract_template_bundle",
    "load_patch_pack",
    "loads_patch_pack",
    "validate_patch_pack_doc",
]

PATCH_PACK_SCHEMA_VERSION = 1
PATCH_PACK_FORMAT = "patch-pack-v1"
# 1.5 MiB hard ceiling covering all 33 qualified ECM layouts (~20 KiB/layout + base pack).
MAX_PATCH_PACK_BYTES = 1536 * 1024
EXPECTED_CHECKSUM_SCHEMA_COUNT = 36
VALID_FUSED_ABI_CLASSES: frozenset[str] = frozenset({"exp2d", "exp1d", "r4"})

_REQUIRED_TOP_KEYS: tuple[str, ...] = (
    "schema_version",
    "pack_format",
    "generated_by",
    "pack_version",
    "archetype_templates",
    "checksum_schemas",
    "feature_graph",
    "deferred_layouts",
    "layouts",
    "fused_live_tuning_callsites",
    "overlay_descriptors",
)


def _require_mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise RomBuilderError(f"{label} must be a JSON object")
    return value


def _require_list(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise RomBuilderError(f"{label} must be a JSON list")
    return value


def _require_int(value: object, label: str) -> int:
    if type(value) is not int:
        raise RomBuilderError(f"{label} must be an integer, got {type(value).__name__}")
    return value


def _require_str(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RomBuilderError(f"{label} must be a non-empty string")
    return value


def decode_fused_callsite_sites(
    grp: Mapping[str, Any],
    *,
    label: str = "fused_callsite_group",
) -> tuple[int, ...]:
    """Decode ``sites_wdelta`` (4-byte word delta) or plain ``sites`` into sorted addresses."""
    if "sites_wdelta" in grp:
        raw = _require_list(grp["sites_wdelta"], f"{label}.sites_wdelta")
        if not raw:
            return ()
        base = _require_int(raw[0], f"{label}.sites_wdelta[0]")
        if base < 0x20000 or base % 4 != 0:
            raise RomBuilderError(
                f"{label}: fused call-site base {base:#x} must be 4-byte aligned >= 0x20000"
            )
        addrs = [base]
        cur = base
        for idx, delta in enumerate(raw[1:], start=1):
            d = _require_int(delta, f"{label}.sites_wdelta[{idx}]")
            if d <= 0:
                raise RomBuilderError(f"{label}: non-positive word delta {d} at index {idx}")
            cur += d * 4
            addrs.append(cur)
        return tuple(addrs)
    raw_sites = _require_list(grp.get("sites"), f"{label}.sites")
    out: list[int] = []
    for s in raw_sites:
        addr = _require_int(s, f"{label}.sites[]")
        if addr < 0x20000 or addr % 4 != 0:
            raise RomBuilderError(
                f"{label}: fused call-site {addr:#x} must be 4-byte aligned >= 0x20000"
            )
        out.append(addr)
    return tuple(out)


def decode_overlay_map_slot(
    raw_slot: object,
    *,
    label: str = "map_slot",
) -> dict[str, Any]:
    """Decode compact list or dict ``map_slot`` into canonical address-independent mapping."""
    if isinstance(raw_slot, list):
        if len(raw_slot) not in (5, 6):
            raise RomBuilderError(f"{label}: compact map_slot must have 5 or 6 items")
        tid = _require_str(raw_slot[0], f"{label}[0].id")
        name = _require_str(raw_slot[1], f"{label}[1].name")
        base_id = _require_str(raw_slot[2], f"{label}[2].compare_base_table_id")
        sec_id = _require_str(raw_slot[3], f"{label}[3].section_id")
        off = _require_int(raw_slot[4], f"{label}[4].offset")
        feat_id = (
            _require_str(raw_slot[5], f"{label}[5].feature_id")
            if len(raw_slot) == 6
            else "map_switching"
        )
    else:
        slot = _require_mapping(raw_slot, label)
        if "address" in slot:
            raise RomBuilderError(
                f"{label}: map_slot {slot.get('id')!r} must be address-independent"
            )
        tid = _require_str(slot.get("id"), f"{label}.id")
        name = _require_str(slot.get("name"), f"{label}.name")
        base_id = _require_str(slot.get("compare_base_table_id"), f"{label}.compare_base_table_id")
        sec_id = _require_str(slot.get("section_id"), f"{label}.section_id")
        off = _require_int(slot.get("offset"), f"{label}.offset")
        feat_id = _require_str(slot.get("feature_id", "map_switching"), f"{label}.feature_id")
    if off < 0:
        raise RomBuilderError(f"{label}: map_slot {tid!r} has negative offset {off}")
    return {
        "id": tid,
        "name": name,
        "feature_id": feat_id,
        "compare_base_table_id": base_id,
        "section_id": sec_id,
        "offset": off,
    }


def expand_live_tuning_doc(
    lt_doc: Mapping[str, Any],
    *,
    label: str = "live_tuning",
) -> dict[str, Any]:
    """Expand preset-indexed ``live_tuning`` overlay metadata into full dict/list form."""
    presets = lt_doc.get("meta_presets")
    if presets is None:
        return dict(lt_doc)
    preset_list = _require_list(presets, f"{label}.meta_presets")
    out = {k: v for k, v in lt_doc.items() if k != "meta_presets"}

    raw_tbl_lt = _require_mapping(
        lt_doc.get("table_live_tuning") or {}, f"{label}.table_live_tuning"
    )
    expanded_tbl: dict[str, dict[str, Any]] = {}
    for tid, val in raw_tbl_lt.items():
        if type(val) is int:
            if not (0 <= val < len(preset_list)):
                raise RomBuilderError(f"{label}: preset index {val} out of range for {tid!r}")
            expanded_tbl[str(tid)] = dict(
                _require_mapping(preset_list[val], f"{label}.preset[{val}]")
            )
        else:
            expanded_tbl[str(tid)] = dict(
                _require_mapping(val, f"{label}.table_live_tuning[{tid}]")
            )
    out["table_live_tuning"] = expanded_tbl

    raw_ax_lt = _require_list(lt_doc.get("axis_live_tuning") or [], f"{label}.axis_live_tuning")
    expanded_ax: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_ax_lt):
        if isinstance(item, list):
            if len(item) != 3:
                raise RomBuilderError(
                    f"{label}.axis_live_tuning[{idx}] must be [table_id, axis, preset]"
                )
            tid = _require_str(item[0], f"{label}.axis[{idx}].table_id")
            axis = _require_str(item[1], f"{label}.axis[{idx}].axis")
            p_idx = _require_int(item[2], f"{label}.axis[{idx}].preset")
            if not (0 <= p_idx < len(preset_list)):
                raise RomBuilderError(f"{label}.axis[{idx}]: preset index {p_idx} out of range")
            entry = dict(_require_mapping(preset_list[p_idx], f"{label}.preset[{p_idx}]"))
            entry["table_id"] = tid
            entry["axis"] = axis
            expanded_ax.append(entry)
        else:
            expanded_ax.append(dict(_require_mapping(item, f"{label}.axis_live_tuning[{idx}]")))
    out["axis_live_tuning"] = expanded_ax
    return out


def _validate_shared_tables(
    shared_tables: list[Any],
    features: Mapping[str, Any],
    label: str,
) -> None:
    if not shared_tables:
        raise RomBuilderError(f"{label}.overlay_descriptors.shared_tables must not be empty")
    seen_shared: set[str] = set()
    has_can_cfg_table = False
    for idx, raw_tbl in enumerate(shared_tables):
        tbl = _require_mapping(raw_tbl, f"{label}.shared_tables[{idx}]")
        if "address" in tbl:
            raise RomBuilderError(
                f"{label}.shared_tables[{idx}] must be address-independent (found 'address')"
            )
        tid = _require_str(tbl.get("id"), f"{label}.shared_tables[{idx}].id")
        if not tid.startswith("patch:"):
            raise RomBuilderError(f"{label}.shared_tables[{idx}].id must start with 'patch:'")
        if tid in seen_shared:
            raise RomBuilderError(f"{label}: duplicate shared table id {tid!r}")
        seen_shared.add(tid)
        feat_id = _require_str(tbl.get("feature_id"), f"{label}.shared_tables[{idx}].feature_id")
        if feat_id not in features:
            raise RomBuilderError(
                f"{label}: shared table {tid!r} references unknown feature {feat_id!r}"
            )
        sec_id = _require_str(tbl.get("section_id"), f"{label}.shared_tables[{idx}].section_id")
        off = _require_int(tbl.get("offset"), f"{label}.shared_tables[{idx}].offset")
        if off < 0:
            raise RomBuilderError(f"{label}: shared table {tid!r} has negative offset {off}")
        if feat_id == "can_telemetry" and sec_id == "CAN_CFG":
            has_can_cfg_table = True
    if not has_can_cfg_table:
        raise RomBuilderError(
            f"{label}.overlay_descriptors.shared_tables missing can_telemetry/CAN_CFG descriptor"
        )


def _validate_overlay_descriptors(
    ov_doc: Mapping[str, Any],
    *,
    qualified_layouts: set[str],
    label: str,
) -> None:
    features = _require_mapping(ov_doc.get("features"), f"{label}.overlay_descriptors.features")
    for req_feat in (
        "map_switching",
        "can_telemetry",
        "launch_control",
        "rotational_idle",
        "live_tuning",
    ):
        if req_feat not in features:
            raise RomBuilderError(
                f"{label}.overlay_descriptors.features missing required feature {req_feat!r}"
            )
    shared_tables = _require_list(
        ov_doc.get("shared_tables"), f"{label}.overlay_descriptors.shared_tables"
    )
    _validate_shared_tables(shared_tables, features, label)

    ov_layouts = _require_mapping(ov_doc.get("layouts"), f"{label}.overlay_descriptors.layouts")
    for lid, raw_entry in ov_layouts.items():
        if lid not in qualified_layouts:
            raise RomBuilderError(
                f"{label}.overlay_descriptors.layouts references unknown/deferred layout {lid!r}"
            )
        entry = _require_mapping(raw_entry, f"{label}.overlay_descriptors.layouts[{lid}]")
        slots = _require_list(
            entry.get("map_slots", []), f"{label}.overlay_descriptors.layouts[{lid}].map_slots"
        )
        for s_idx, raw_slot in enumerate(slots):
            decode_overlay_map_slot(
                raw_slot, label=f"{label}.overlay_descriptors.layouts[{lid}].map_slots[{s_idx}]"
            )
        if "live_tuning" in entry and entry["live_tuning"] is not None:
            expand_live_tuning_doc(
                _require_mapping(entry["live_tuning"], f"{label}.layouts[{lid}].live_tuning"),
                label=f"{label}.layouts[{lid}].live_tuning",
            )


def _validate_fused_callsites(
    callsites_doc: Mapping[str, Any],
    *,
    qualified_layouts: set[str],
    label: str,
) -> None:
    for lid, raw_groups in callsites_doc.items():
        if lid not in qualified_layouts:
            raise RomBuilderError(
                f"{label}.fused_live_tuning_callsites references unknown/deferred layout {lid!r}"
            )
        groups = _require_list(raw_groups, f"{label}.fused_live_tuning_callsites[{lid}]")
        for g_idx, raw_grp in enumerate(groups):
            grp = _require_mapping(raw_grp, f"{label}.callsites[{lid}][{g_idx}]")
            interp = _require_int(grp.get("interp"), f"{label}.callsites[{lid}][{g_idx}].interp")
            if interp <= 0:
                raise RomBuilderError(f"{label}: invalid interpolator address {interp}")
            abi = _require_str(grp.get("abi"), f"{label}.callsites[{lid}][{g_idx}].abi")
            if abi not in VALID_FUSED_ABI_CLASSES:
                raise RomBuilderError(f"{label}: invalid fused ABI class {abi!r}")
            decode_fused_callsite_sites(grp, label=f"{label}.callsites[{lid}][{g_idx}]")


def _validate_layout_roms(
    lid: str,
    lay: Mapping[str, Any],
    *,
    cs_schemas: Mapping[str, Any],
    seen_roms: set[str],
    source_label: str,
) -> None:
    canonical_rom = _require_str(
        lay.get("canonical_rom"), f"{source_label}.layouts[{lid}].canonical_rom"
    )
    cs_layout_id = _require_str(
        lay.get("checksum_layout_id"), f"{source_label}.layouts[{lid}].checksum_layout_id"
    )
    if cs_layout_id not in cs_schemas:
        raise RomBuilderError(
            f"{source_label}: layout {lid!r} references unknown checksum_layout_id {cs_layout_id!r}"
        )
    roms = _require_list(lay.get("roms"), f"{source_label}.layouts[{lid}].roms")
    if not roms:
        raise RomBuilderError(f"{source_label}.layouts[{lid}].roms must not be empty")
    cs_by_rom = _require_mapping(
        lay.get("checksum_layout_by_rom"),
        f"{source_label}.layouts[{lid}].checksum_layout_by_rom",
    )
    layout_roms: set[str] = set()
    for rom in roms:
        rom_s = _require_str(rom, f"{source_label}.layouts[{lid}].roms[]")
        rom_u = rom_s.upper()
        if rom_u in seen_roms:
            raise RomBuilderError(f"{source_label}: duplicate ROM {rom_u!r} across layouts")
        seen_roms.add(rom_u)
        layout_roms.add(rom_s)
        cs_key = cs_by_rom.get(rom_s)
        if not isinstance(cs_key, str) or cs_key not in cs_schemas:
            raise RomBuilderError(
                f"{source_label}: layout {lid!r} ROM {rom_s!r} references "
                f"unknown checksum schema {cs_key!r}"
            )
    if canonical_rom not in layout_roms:
        raise RomBuilderError(
            f"{source_label}: layout {lid!r} canonical_rom {canonical_rom!r} is missing from roms"
        )
    if cs_by_rom.get(canonical_rom) != cs_layout_id:
        raise RomBuilderError(
            f"{source_label}: layout {lid!r} checksum_layout_id {cs_layout_id!r} "
            f"differs from checksum_layout_by_rom[{canonical_rom!r}]="
            f"{cs_by_rom.get(canonical_rom)!r}"
        )


def _validate_one_layout_entry(
    lid: str,
    raw_lay: object,
    *,
    cs_schemas: Mapping[str, Any],
    seen_roms: set[str],
    source_label: str,
) -> None:
    lay = _require_mapping(raw_lay, f"{source_label}.layouts[{lid}]")
    if _require_str(lay.get("layout_id"), f"{source_label}.layouts[{lid}].layout_id") != lid:
        raise RomBuilderError(f"{source_label}: mismatched layout_id for {lid!r}")
    flash_size = _require_int(lay.get("flash_size"), f"{source_label}.layouts[{lid}].flash_size")
    if flash_size not in (0x100000, 0x180000):
        raise RomBuilderError(f"{source_label}: unexpected flash_size {flash_size:#x} for {lid!r}")
    anchor = _require_int(
        lay.get("header_anchor_addr"), f"{source_label}.layouts[{lid}].header_anchor_addr"
    )
    if not (0x8200 <= anchor < flash_size):
        raise RomBuilderError(f"{source_label}: invalid header_anchor_addr {anchor:#x} for {lid!r}")
    _validate_layout_roms(
        lid,
        lay,
        cs_schemas=cs_schemas,
        seen_roms=seen_roms,
        source_label=source_label,
    )
    if "runtime_spec" in lay and lay["runtime_spec"] is not None:
        rspec = _require_mapping(lay["runtime_spec"], f"{source_label}.layouts[{lid}].runtime_spec")
        if (
            "live_tuning_standalone_can" in rspec
            and type(rspec["live_tuning_standalone_can"]) is not bool
        ):
            raise RomBuilderError(
                f"{source_label}.layouts[{lid}].runtime_spec.live_tuning_standalone_can "
                "must be a boolean"
            )


def _validate_layout_entries(
    layouts_map: Mapping[str, Any],
    *,
    deferred: Mapping[str, Any],
    cs_schemas: Mapping[str, Any],
    source_label: str,
) -> set[str]:
    if not layouts_map:
        raise RomBuilderError(f"{source_label}.layouts must not be empty")
    seen_roms: set[str] = set()
    qualified_layouts: set[str] = set()
    for lid, raw_lay in layouts_map.items():
        if lid in deferred:
            raise RomBuilderError(
                f"{source_label}: deferred layout {lid!r} must not appear in layouts"
            )
        _validate_one_layout_entry(
            lid, raw_lay, cs_schemas=cs_schemas, seen_roms=seen_roms, source_label=source_label
        )
        qualified_layouts.add(lid)
    return qualified_layouts


def validate_patch_pack_doc(
    doc: object,
    *,
    source_label: str = "patch-pack.json",
) -> dict[str, Any]:
    """Fail-closed validation of a decoded ``patch-pack-v1`` JSON object."""
    root = _require_mapping(doc, source_label)
    for key in _REQUIRED_TOP_KEYS:
        if key not in root:
            raise RomBuilderError(f"{source_label}: missing required top-level key {key!r}")
    if (
        _require_int(root["schema_version"], f"{source_label}.schema_version")
        != PATCH_PACK_SCHEMA_VERSION
    ):
        raise RomBuilderError(
            f"{source_label}: unsupported schema_version {root['schema_version']!r}"
        )
    if _require_str(root["pack_format"], f"{source_label}.pack_format") != PATCH_PACK_FORMAT:
        raise RomBuilderError(f"{source_label}: unsupported pack_format {root['pack_format']!r}")
    _require_str(root["generated_by"], f"{source_label}.generated_by")
    _require_str(root["pack_version"], f"{source_label}.pack_version")

    bundle_from_dict(
        dict(_require_mapping(root["archetype_templates"], f"{source_label}.archetype_templates"))
    )
    cs_schemas = _require_mapping(root["checksum_schemas"], f"{source_label}.checksum_schemas")
    if len(cs_schemas) != EXPECTED_CHECKSUM_SCHEMA_COUNT:
        raise RomBuilderError(
            f"{source_label}.checksum_schemas has {len(cs_schemas)} schemas, "
            f"expected {EXPECTED_CHECKSUM_SCHEMA_COUNT}"
        )
    fg = _require_mapping(root["feature_graph"], f"{source_label}.feature_graph")
    for fg_key in ("feature_order", "feature_bits", "chain_hook_points", "section_codes"):
        if fg_key not in fg:
            raise RomBuilderError(f"{source_label}.feature_graph missing {fg_key!r}")

    deferred = _require_mapping(root["deferred_layouts"], f"{source_label}.deferred_layouts")
    layouts_map = _require_mapping(root["layouts"], f"{source_label}.layouts")
    qualified_layouts = _validate_layout_entries(
        layouts_map, deferred=deferred, cs_schemas=cs_schemas, source_label=source_label
    )
    _validate_fused_callsites(
        _require_mapping(
            root["fused_live_tuning_callsites"], f"{source_label}.fused_live_tuning_callsites"
        ),
        qualified_layouts=qualified_layouts,
        label=source_label,
    )
    _validate_overlay_descriptors(
        _require_mapping(root["overlay_descriptors"], f"{source_label}.overlay_descriptors"),
        qualified_layouts=qualified_layouts,
        label=source_label,
    )
    return dict(root)


def loads_patch_pack(raw: str | bytes, *, source_label: str = "patch-pack.json") -> dict[str, Any]:
    """Decode and strictly validate a ``patch-pack-v1`` JSON payload."""
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    if len(raw_bytes) > MAX_PATCH_PACK_BYTES:
        raise RomBuilderError(
            f"{source_label} is {len(raw_bytes)} bytes, exceeding MAX_PATCH_PACK_BYTES "
            f"({MAX_PATCH_PACK_BYTES})"
        )
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RomBuilderError(f"{source_label}: invalid JSON: {exc}") from exc
    return validate_patch_pack_doc(parsed, source_label=source_label)


def load_patch_pack(path: Path | str) -> dict[str, Any]:
    """Read and validate a ``patch-pack-v1`` JSON file from disk."""
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise RomBuilderError(f"patch-pack file unavailable: {target}")
    return loads_patch_pack(target.read_bytes(), source_label=str(target))


def extract_template_bundle(pack: Mapping[str, Any]) -> TemplateBundle:
    """Materialize the Layer-0 ``TemplateBundle`` embedded in a validated ``patch-pack``."""
    return bundle_from_dict(
        dict(_require_mapping(pack["archetype_templates"], "archetype_templates"))
    )


def extract_overlay_index_for_identify(pack: Mapping[str, Any]) -> dict[str, Any]:
    """Build an ``identify.catalog_from_dicts``-compatible overlay index from ``patch-pack``."""
    ov_layouts = pack.get("overlay_descriptors", {}).get("layouts") or {}
    entries: list[dict[str, Any]] = []
    for lid in sorted(pack["layouts"]):
        lay = pack["layouts"][lid]
        ov_entry = ov_layouts.get(lid) or {}
        entries.append(
            {
                "layout_id": lid,
                "canonical_rom": lay["canonical_rom"],
                "roms": list(lay["roms"]),
                "flash_size": int(lay["flash_size"]),
                "checksum_layout_id": lay["checksum_layout_id"],
                "checksum_layout_by_rom": dict(lay["checksum_layout_by_rom"]),
                "header_anchor_addr": int(lay["header_anchor_addr"]),
                "sections": dict(ov_entry.get("sections") or {}),
                "probes": dict(ov_entry.get("legacy_probes") or {}),
            }
        )
    return {
        "schema_version": 1,
        "pack_format": PATCH_PACK_FORMAT,
        "layouts": entries,
    }
