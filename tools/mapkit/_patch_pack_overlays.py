"""In-memory overlay descriptor compiler for ``defs/patch-pack/`` (offline, zero Memgraph).

Compiles per-layout patch sections, legacy binary detection probes, Map Switching
slot copies and renames, ``MSCF``/``MSPE`` configuration controls, ``CAN_CFG``
telemetry controls, Launch Control (``LCCF``), Rotational Idle (``RICF``), and
two-level Live Tuning (``LTCF``) metadata directly into ``defs/patch-pack/``
in memory without Memgraph.
"""

from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from romcore import rom_defs_pack

from patches import launch_control as lc_patch
from patches import live_tuning as lt_patch
from patches import rom_address_profiles, runtime_targets
from patches import rotational_idle as ri_patch
from patches._layout_build_spec_ms import partition_map_families
from tools.mapkit import (
    calibrator_descriptions,
    definition_model,
    map_switching_config,
)
from tools.mapkit import launch_control as lc_def
from tools.mapkit import rotational_idle as ri_def
from tools.mapkit._patch_pack_overlays_live import build_live_tuning_overlay
from tools.mapkit._patch_pack_overlays_validate import validate_overlay_tables
from tools.mapkit.build_rom_defs_sharding import load_rom_layout_map
from tools.rom_builder import vqbh

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping

ROOT = Path(__file__).resolve().parents[2]

FEATURE_OVERLAY_CATALOG: dict[str, dict[str, str]] = {
    "map_switching": {
        "id": "map_switching",
        "label": "Map Switching (5-Slot)",
        "description": (
            "Five-slot runtime map switching with MSCF selector configuration "
            "and optional MSPE EEPROM persistence."
        ),
    },
    "launch_control": {
        "id": "launch_control",
        "label": "Launch Control (LCCF v1)",
        "description": "Stationary two-step and rolling launch control configuration.",
    },
    "can_telemetry": {
        "id": "can_telemetry",
        "label": "CAN Telemetry v3 (CAN_CFG)",
        "description": (
            "Multi-ID HCAN1 telemetry stream configuration (autostart enable flag "
            "and tick divisor)."
        ),
    },
    "rotational_idle": {
        "id": "rotational_idle",
        "label": "Rotational Idle (RICF v2)",
        "description": "Per-map rotating cylinder fuel-cut idle controller configuration.",
    },
    "live_tuning": {
        "id": "live_tuning",
        "label": "Dynamic RamTune (LTCF v1)",
        "description": "Real-time CAN RAM overlay and direct-scalar live tuning.",
    },
}

# Declarative address-independent CAN_CFG (16 B) overlay descriptors matching
# patches/can_telemetry/can_telemetry.py (>H6BHHI wire layout).
CAN_CFG_SHARED_TABLES: tuple[dict[str, Any], ...] = (
    {
        "id": "patch:can_telemetry:enabled",
        "type": "Switch",
        "name": "CAN Telemetry v3 Autostart Enable",
        "category": "CAN Telemetry / Configuration",
        "description": (
            "Enables automatic CAN Telemetry v3 streaming on ignition-on when set to 1; "
            "0 keeps streaming fail-closed disabled until a CAN START command is received."
        ),
        "feature_id": "can_telemetry",
        "compare_base_table_id": None,
        "section_id": "CAN_CFG",
        "offset": 3,
        "storage_type": "uint8",
        "endian": "big",
        "size_x": 1,
        "size_y": 1,
        "bit_mask": None,
        "scaling": None,
        "x_axis": None,
        "y_axis": None,
        "states": [
            {"name": "Disabled (Wait for START)", "data": "00"},
            {"name": "Enabled (Autostart)", "data": "01"},
        ],
        "bits": None,
    },
    {
        "id": "patch:can_telemetry:tick_divisor",
        "type": "1D",
        "name": "CAN Telemetry v3 Tick Divisor",
        "category": "CAN Telemetry / Configuration",
        "description": (
            "10 ms scheduler decimation divisor (1..255). 1 streams at full 100 Hz "
            "staggered cadence; 2 halves the capture rate to 50 Hz."
        ),
        "feature_id": "can_telemetry",
        "compare_base_table_id": None,
        "section_id": "CAN_CFG",
        "offset": 6,
        "storage_type": "uint8",
        "endian": "big",
        "size_x": 1,
        "size_y": 1,
        "bit_mask": None,
        "scaling": {
            "units": "ticks",
            "expression": "x",
            "to_raw": "x",
            "format": "0",
            "fine": 1.0,
            "coarse": 5.0,
        },
        "x_axis": None,
        "y_axis": None,
        "states": None,
        "bits": None,
    },
)

# Binary probe signatures matching patches/map_switching, launch_control,
# rotational_idle, and live_tuning wire contracts.
_MSCF_HEADER_HEX = "4D53434602"
_MSCF_SENTINEL_OFF = 0x1C
_MSCF_SENTINEL_HEX = "A55A5AA5"
_MSPE_HEADER_HEX = "4D53504501"
_MSPE_SENTINEL_OFF = 0x0C
_MSPE_SENTINEL_HEX = "5AA5A55A"


@dataclass(frozen=True)
class _LayoutTarget:
    layout_id: str
    canonical_rom: str
    roms: tuple[str, ...]


def _patched_layout_targets() -> tuple[_LayoutTarget, ...]:
    """Group ``runtime_targets.SUPPORTED_ROMS`` into deterministic layout targets."""
    rom_to_layout = load_rom_layout_map(module="ecm")
    exact_families = definition_model.load_exact_code_families()
    grouped: dict[str, list[str]] = {}
    for rom in runtime_targets.SUPPORTED_ROMS:
        lid = rom_to_layout.get(rom)
        if lid is None or not lid:
            raise ValueError(f"supported runtime ROM {rom!r} has no ECM layout in homology.toml")
        grouped.setdefault(lid, []).append(rom)

    targets: list[_LayoutTarget] = []
    for lid in sorted(grouped):
        members = tuple(sorted(grouped[lid]))
        fam_info = exact_families.get(members[0])
        canonical = fam_info[1] if fam_info is not None and fam_info[1] in members else members[0]
        targets.append(_LayoutTarget(layout_id=lid, canonical_rom=canonical, roms=members))
    return tuple(targets)


def _build_sections(
    target: runtime_targets.RuntimeTarget,
    addr_profile: rom_address_profiles.AddressProfile,
) -> dict[str, dict[str, int]]:
    ml = target.map_layout
    sections: dict[str, dict[str, int]] = {
        sec.section_id: {"base": sec.canonical_base, "size": sec.size}
        for sec in partition_map_families(ml, addr_profile)
    }
    optional_spans = (
        ("MS_CFG", ml.cruise_free.config if ml.cruise_free is not None else None),
        ("MS_PE", ml.eeprom_persistence.config if ml.eeprom_persistence is not None else None),
        (
            "CAN_CFG",
            target.telemetry_layout.configuration if target.telemetry_layout is not None else None,
        ),
        (
            "LC_CFG",
            target.launch_control_layout.configuration
            if target.launch_control_layout is not None
            else None,
        ),
        (
            "RI_CFG",
            target.rotational_idle_layout.configuration
            if target.rotational_idle_layout is not None
            else None,
        ),
        (
            "LT_CFG",
            target.live_tuning_layout.configuration
            if target.live_tuning_layout is not None
            else None,
        ),
    )
    for sec_id, span in optional_spans:
        if span is not None:
            sections[sec_id] = {"base": span.start, "size": span.size}
    return sections


def _selector_hook_probe(target: runtime_targets.RuntimeTarget) -> dict[str, Any]:
    sel_hook = next(
        (hook for hook in target.map_layout.hooks if hook.key == "selector_host_call"),
        None,
    )
    if sel_hook is None:
        raise ValueError(f"{target.rom}: map_layout missing selector_host_call hook")
    words: list[int] = [sel_hook.replacement]
    for layout in (
        target.launch_control_layout,
        target.rotational_idle_layout,
        target.live_tuning_layout,
    ):
        if layout is None:
            continue
        for hook in layout.hooks:
            if hook.address == sel_hook.address and hook.replacement not in words:
                words.append(hook.replacement)
    width_hex = sel_hook.width * 2
    return {
        "address": sel_hook.address,
        "any_of": [f"{word:0{width_hex}X}" for word in words],
    }


def _build_probes(
    target: runtime_targets.RuntimeTarget,
    sections: Mapping[str, Mapping[str, int]],
) -> dict[str, Any]:
    ms_checks: list[dict[str, Any]] = [_selector_hook_probe(target)]
    if "MS_CFG" in sections:
        ms_checks.extend(
            (
                {"section_id": "MS_CFG", "offset": 0, "hex": _MSCF_HEADER_HEX},
                {
                    "section_id": "MS_CFG",
                    "offset": _MSCF_SENTINEL_OFF,
                    "hex": _MSCF_SENTINEL_HEX,
                },
            )
        )
    ms_probe: dict[str, Any] = {"all_of": ms_checks}
    if "MS_PE" in sections:
        ms_probe["sub_probes"] = {
            "mspe": {
                "all_of": [
                    {"section_id": "MS_PE", "offset": 0, "hex": _MSPE_HEADER_HEX},
                    {
                        "section_id": "MS_PE",
                        "offset": _MSPE_SENTINEL_OFF,
                        "hex": _MSPE_SENTINEL_HEX,
                    },
                ]
            }
        }
    probes: dict[str, Any] = {"map_switching": ms_probe}

    if "LC_CFG" in sections:
        lc_header = (lc_patch.CONFIG_MAGIC + bytes((lc_patch.CONFIG_SCHEMA_VERSION,))).hex().upper()
        lc_sentinel = f"{lc_patch.CONFIG_SENTINEL:04X}"
        probes["launch_control"] = {
            "all_of": [
                {"section_id": "LC_CFG", "offset": 0, "hex": lc_header},
                {"section_id": "LC_CFG", "offset": 0x2E, "hex": lc_sentinel},
                {"section_id": "LC_CFG", "offset": lc_patch.CONFIG_SIZE - 2, "hex": lc_sentinel},
            ]
        }

    if "RI_CFG" in sections:
        ri_header = (ri_patch.MAGIC + bytes((ri_patch.SCHEMA_VERSION,))).hex().upper()
        ri_sentinel = f"{ri_patch.SENTINEL:04X}"
        probes["rotational_idle"] = {
            "all_of": [
                {"section_id": "RI_CFG", "offset": 0, "hex": ri_header},
                {
                    "section_id": "RI_CFG",
                    "offset": ri_patch.HEAD_SENTINEL_OFFSET,
                    "hex": ri_sentinel,
                },
                {
                    "section_id": "RI_CFG",
                    "offset": ri_patch.TAIL_SENTINEL_OFFSET,
                    "hex": ri_sentinel,
                },
            ]
        }

    if "LT_CFG" in sections:
        probes["live_tuning"] = {
            "all_of": [
                {"section_id": "LT_CFG", "offset": 0, "hex": lt_patch.CONFIG_MAGIC.hex().upper()},
                {
                    "section_id": "LT_CFG",
                    "offset": 0x14,
                    "hex": lt_patch.CONFIG_INTEGRITY.hex().upper(),
                },
            ]
        }
    return probes


def _eval_probe_clause(
    image: bytes,
    clause: Mapping[str, Any],
    sections: Mapping[str, Mapping[str, int]],
) -> bool:
    if "section_id" in clause:
        base = int(sections[str(clause["section_id"])]["base"])
        addr = base + int(clause["offset"])
    else:
        addr = int(clause["address"])
    if "any_of" in clause:
        candidates = [bytes.fromhex(str(item)) for item in clause["any_of"]]
        return any(
            addr >= 0 and addr + len(raw) <= len(image) and image[addr : addr + len(raw)] == raw
            for raw in candidates
        )
    expected = bytes.fromhex(str(clause["hex"]))
    return (
        addr >= 0
        and addr + len(expected) <= len(image)
        and image[addr : addr + len(expected)] == expected
    )


def _probe_matches(
    image: bytes,
    probe: Mapping[str, Any],
    sections: Mapping[str, Mapping[str, int]],
) -> bool:
    clauses = probe.get("all_of") or ()
    return bool(clauses) and all(_eval_probe_clause(image, clause, sections) for clause in clauses)


def _validate_stock_probes_negative(
    target: runtime_targets.RuntimeTarget,
    probes: Mapping[str, Mapping[str, Any]],
    sections: Mapping[str, Mapping[str, int]],
) -> None:
    stock_bytes = target.stock_image.data
    for feat_id, probe in probes.items():
        if _probe_matches(stock_bytes, probe, sections):
            raise ValueError(f"{target.rom}: binary probe for {feat_id!r} matched stock ROM image!")


def build_ms_config_tables(sections: Mapping[str, Mapping[str, int]]) -> list[dict[str, Any]]:
    tables: list[dict[str, Any]] = []
    if "MS_CFG" in sections:
        flags_spec = map_switching_config.MSCF_FLAGS_SWITCH
        tables.append(
            map_switching_config.serialize_config_bitwise(
                flags_spec,
                table_id=f"patch:map_switching:mscf:{flags_spec.key}",
                description=calibrator_descriptions.switch_description(
                    flags_spec.name, strict=True
                ),
            )
        )
        tables.extend(
            map_switching_config.serialize_config_scalar(
                ctrl,
                table_id=f"patch:map_switching:mscf:{ctrl.key}",
                description=calibrator_descriptions.table_description(ctrl.name, strict=True),
            )
            for ctrl in map_switching_config.MSCF_SCALARS
        )
    if "MS_PE" in sections:
        pe_flags = map_switching_config.MSPE_FLAGS_SWITCH
        tables.append(
            map_switching_config.serialize_config_bitwise(
                pe_flags,
                table_id=f"patch:map_switching:mspe:{pe_flags.key}",
                description=calibrator_descriptions.switch_description(pe_flags.name, strict=True),
            )
        )
        tables.extend(
            map_switching_config.serialize_config_scalar(
                ctrl,
                table_id=f"patch:map_switching:mspe:{ctrl.key}",
                description=calibrator_descriptions.table_description(ctrl.name, strict=True),
            )
            for ctrl in map_switching_config.MSPE_SCALARS
        )
    return tables


def _build_map_switching_tables(
    target: runtime_targets.RuntimeTarget,
    stock_entry: Mapping[str, Any],
    sections: Mapping[str, Mapping[str, int]],
    addr_profile: rom_address_profiles.AddressProfile,
) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Build Map 1 table renames, Map 2..5 slot copies, MSCF controls, and MSPE controls."""
    stock_by_addr: dict[int, list[dict[str, Any]]] = {}
    for tbl in stock_entry["tables"]:
        addr = tbl.get("address")
        if addr is not None and tbl["type"] in ("1D", "2D", "3D"):
            stock_by_addr.setdefault(int(addr), []).append(tbl)

    section_by_family: dict[str, str] = {
        fam.key: sec.section_id
        for sec in partition_map_families(target.map_layout, addr_profile)
        for fam in sec.families
    }
    renames: dict[str, str] = {}
    tables: list[dict[str, Any]] = []

    for fam in target.map_layout.families:
        canon_tables = stock_by_addr.get(fam.canonical_address)
        if canon_tables is None or not canon_tables:
            raise ValueError(
                f"{target.rom}: map_switching family {fam.key!r} canonical address "
                f"{fam.canonical_address:#x} not found in stock rom-defs"
            )
        for stock_tbl in canon_tables:
            renames[str(stock_tbl["id"])] = f"Map 1 - {stock_tbl['name']}"

    for slot_index in range(2, target.map_layout.slot_count + 1):
        for fam in target.map_layout.families:
            sec_id = section_by_family[fam.key]
            offset = fam.copies[slot_index - 2] - int(sections[sec_id]["base"])
            for stock_tbl in stock_by_addr[fam.canonical_address]:
                stock_id = str(stock_tbl["id"])
                slot_name = f"Map {slot_index} - {stock_tbl['name']}"
                slot_tbl = deepcopy(stock_tbl)
                slot_tbl.pop("address", None)
                slot_tbl.pop("mirrors", None)
                slot_tbl.pop("live_tuning", None)
                slot_tbl["id"] = f"patch:map_switching:slot{slot_index}:{stock_id}"
                slot_tbl["name"] = slot_name
                slot_tbl["description"] = calibrator_descriptions.table_description(
                    slot_name, strict=True
                )
                slot_tbl["feature_id"] = "map_switching"
                slot_tbl["compare_base_table_id"] = stock_id
                slot_tbl["section_id"] = sec_id
                slot_tbl["offset"] = offset
                tables.append(slot_tbl)

    tables.extend(build_ms_config_tables(sections))
    return renames, tables


def _serialize_1d_control(
    ctrl: lc_def.Control | ri_def.Control,
    *,
    feature_id: str,
    section_id: str,
) -> dict[str, Any]:
    return {
        "id": f"patch:{feature_id}:{ctrl.key}",
        "type": "1D",
        "name": ctrl.name,
        "category": ctrl.category,
        "description": calibrator_descriptions.table_description(ctrl.name, strict=True),
        "feature_id": feature_id,
        "compare_base_table_id": None,
        "section_id": section_id,
        "offset": ctrl.offset,
        "storage_type": ctrl.storagetype,
        "endian": "big",
        "size_x": 1,
        "size_y": 1,
        "bit_mask": None,
        "scaling": {
            "units": ctrl.units,
            "expression": ctrl.scale_expr,
            "to_raw": ctrl.to_byte,
            "format": ctrl.fmt,
            "fine": float(ctrl.fine),
            "coarse": float(ctrl.coarse),
        },
        "x_axis": None,
        "y_axis": None,
        "states": None,
        "bits": None,
    }


def _serialize_map_enable_bitwise(  # noqa: PLR0913
    *,
    table_id: str,
    name: str,
    category: str,
    canonical_rom: str,
    feature_id: str,
    section_id: str,
    offset: int,
    bit_label: str,
    slot_count: int,
) -> dict[str, Any]:
    return {
        "id": table_id,
        "type": "BitwiseSwitch",
        "name": name,
        "category": category,
        "description": calibrator_descriptions.switch_description(
            name, target_rom=canonical_rom, strict=True
        ),
        "feature_id": feature_id,
        "compare_base_table_id": None,
        "section_id": section_id,
        "offset": offset,
        "storage_type": "uint8",
        "endian": "big",
        "size_x": 1,
        "size_y": 1,
        "bit_mask": None,
        "scaling": None,
        "x_axis": None,
        "y_axis": None,
        "states": None,
        "bits": [
            {"name": f"Map {slot} - {bit_label}", "position": slot - 1}
            for slot in range(1, slot_count + 1)
        ],
    }


def build_launch_control_tables(canonical_rom: str) -> list[dict[str, Any]]:
    """Build section-relative ``LC_CFG`` tables and map-enable bitwise switches."""
    tables: list[dict[str, Any]] = [
        _serialize_map_enable_bitwise(
            table_id=f"patch:launch_control:{key}",
            name=f"Launch Control {branch} Enable by Map",
            category="Launch Control / Map Enable",
            canonical_rom=canonical_rom,
            feature_id="launch_control",
            section_id="LC_CFG",
            offset=offset,
            bit_label=f"{branch} Launch Enable",
            slot_count=lc_patch.SLOT_COUNT,
        )
        for key, offset, branch in (
            ("stationary_enable_mask", lc_def.STATIONARY_ENABLE_MASK_OFFSET, "Stationary"),
            ("rolling_enable_mask", lc_def.ROLLING_ENABLE_MASK_OFFSET, "Rolling"),
        )
    ]
    tables.extend(
        _serialize_1d_control(ctrl, feature_id="launch_control", section_id="LC_CFG")
        for ctrl in sorted(lc_def.ALL_CONTROLS, key=lambda item: (item.order, item.offset))
    )
    return tables


def build_rotational_idle_tables(canonical_rom: str) -> list[dict[str, Any]]:
    """Build section-relative ``RI_CFG`` tables and map-enable bitwise switch."""
    tables: list[dict[str, Any]] = [
        _serialize_map_enable_bitwise(
            table_id="patch:rotational_idle:enable_mask",
            name="Rotational Idle Enable by Map",
            category="Rotational Idle / Map Enable",
            canonical_rom=canonical_rom,
            feature_id="rotational_idle",
            section_id="RI_CFG",
            offset=ri_def.ENABLE_MASK_OFFSET,
            bit_label="Rotational Idle Enable",
            slot_count=ri_patch.SLOT_COUNT,
        )
    ]
    tables.extend(
        _serialize_1d_control(ctrl, feature_id="rotational_idle", section_id="RI_CFG")
        for ctrl in sorted(ri_def.ALL_CONTROLS, key=lambda item: (item.order, item.offset))
    )
    return tables


def _strip_none_fields(table: dict[str, Any]) -> dict[str, Any]:
    """Keep canonical table schema keys while omitting redundant null fields and ``address``."""
    return {k: v for k, v in table.items() if k != "address" and v is not None}


def _compact_live_tuning_doc(raw_lt: dict[str, Any]) -> dict[str, Any]:
    """Deduplicate repeated table/axis ``LiveTuningTableMeta`` objects into indexed presets."""
    presets: list[dict[str, Any]] = []
    preset_index: dict[str, int] = {}

    def _intern(meta: dict[str, Any]) -> int:
        key = json.dumps(meta, separators=(",", ":"), sort_keys=True)
        idx = preset_index.get(key)
        if idx is None:
            idx = len(presets)
            preset_index[key] = idx
            presets.append(meta)
        return idx

    compact_tbl: dict[str, int] = {}
    for tid, meta_dict in sorted((raw_lt.get("table_live_tuning") or {}).items()):
        compact_tbl[str(tid)] = _intern(dict(meta_dict))

    compact_ax: list[str | list[Any]] = []
    for ax_entry in raw_lt.get("axis_live_tuning") or ():
        tid = str(ax_entry["table_id"])
        axis = str(ax_entry["axis"])
        meta_only = {k: v for k, v in ax_entry.items() if k not in ("table_id", "axis")}
        p_idx = _intern(meta_only)
        compact_ax.append(
            [tid, axis, p_idx] if "|" in tid or "|" in axis else f"{tid}|{axis}|{p_idx}"
        )

    out = {k: v for k, v in raw_lt.items() if k not in ("table_live_tuning", "axis_live_tuning")}
    out["meta_presets"] = presets
    out["table_live_tuning"] = compact_tbl
    out["axis_live_tuning"] = compact_ax
    return out


def _partition_overlay_tables(
    overlay_tables: list[dict[str, Any]],
) -> tuple[list[str], list[dict[str, Any]]]:
    map_slots: list[str] = []
    shared_candidates: list[dict[str, Any]] = []
    for raw_tbl in overlay_tables:
        base_id = raw_tbl.get("compare_base_table_id")
        if base_id is None:
            shared_candidates.append(_strip_none_fields(dict(raw_tbl)))
            continue
        feat_id = str(raw_tbl["feature_id"])
        fields = [
            str(raw_tbl["id"]),
            str(raw_tbl["name"]),
            str(base_id),
            str(raw_tbl["section_id"]),
            f"{int(raw_tbl['offset']):x}",
        ]
        if feat_id != "map_switching":
            fields.append(feat_id)
        if any("|" in part for part in fields):
            raise ValueError(f"map_slot field contains '|': {fields!r}")
        map_slots.append("|".join(fields))
    return map_slots, shared_candidates


def _compile_layout_overlay(
    layout_target: _LayoutTarget,
    *,
    stock_pack: Mapping[str, Any],
    root: Path,
    census_cache: dict[tuple[str, str], dict[int, dict[str, Any]]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    canonical_rom = layout_target.canonical_rom
    target = runtime_targets.load_runtime_target(canonical_rom)
    addr_profile = rom_address_profiles.profile_for_rom(canonical_rom)
    expected_anchor = vqbh.default_header_anchor_addr(
        layout_target.layout_id, len(target.stock_image.data)
    )
    if addr_profile.header_anchor_addr != expected_anchor:
        raise ValueError(
            f"{canonical_rom}: header_anchor_addr {addr_profile.header_anchor_addr:#08x} != "
            f"default {expected_anchor:#08x}"
        )

    raw_stock = stock_pack.get(canonical_rom)
    if raw_stock is None:
        raise ValueError(f"{canonical_rom}: missing stock entry in defs/rom-defs/")
    stock_entry = rom_defs_pack.unfreeze(raw_stock)

    sections = _build_sections(target, addr_profile)
    probes = _build_probes(target, sections)
    _validate_stock_probes_negative(target, probes, sections)

    ms_renames, overlay_tables = _build_map_switching_tables(
        target, stock_entry, sections, addr_profile
    )
    if target.launch_control_layout is not None:
        overlay_tables.extend(build_launch_control_tables(canonical_rom))
    if target.rotational_idle_layout is not None:
        overlay_tables.extend(build_rotational_idle_tables(canonical_rom))
    if "CAN_CFG" in sections:
        overlay_tables.extend(deepcopy(tbl) for tbl in CAN_CFG_SHARED_TABLES)

    lt_overlay = build_live_tuning_overlay(
        canonical_rom,
        layout_target.layout_id,
        stock_entry,
        overlay_tables,
        sections,
        root=root,
        census_cache=census_cache,
    )

    shard_for_validation: dict[str, Any] = {
        "sections": sections,
        "table_renames": {"map_switching": ms_renames},
        "tables": overlay_tables,
    }
    if lt_overlay is not None:
        shard_for_validation["live_tuning"] = lt_overlay
    validate_overlay_tables(canonical_rom, stock_entry, shard_for_validation, sections)

    map_slots, shared_candidates = _partition_overlay_tables(overlay_tables)

    lay_ov: dict[str, Any] = {
        "sections": sections,
        "table_renames": {"map_switching": ms_renames},
        "map_slots": map_slots,
        "legacy_probes": probes,
    }
    if lt_overlay is not None:
        lay_ov["live_tuning"] = _compact_live_tuning_doc(lt_overlay)
    return lay_ov, shared_candidates


def build_overlay_descriptors(
    root: Path = ROOT,
    *,
    layout_ids: Collection[str] | None = None,
) -> dict[str, Any]:
    """Build address-independent shared config tables + compact per-layout overlay descriptors.

    Compiles all patched layout overlays (or only the subset in ``layout_ids``
    when provided) directly in memory from ``defs/rom-defs/``, runtime targets,
    address profiles, and offline L0 accessor censuses without Memgraph.
    """
    selected: frozenset[str] | None = (
        frozenset(lid.strip().lower() for lid in layout_ids) if layout_ids is not None else None
    )
    targets = tuple(
        lt
        for lt in _patched_layout_targets()
        if selected is None or lt.layout_id.lower() in selected
    )
    stock_pack: Mapping[str, Any] = (
        rom_defs_pack.load_resolved_pack(root / "defs" / "rom-defs") if targets else {}
    )
    census_cache: dict[tuple[str, str], dict[int, dict[str, Any]]] = {}

    shared_by_id: dict[str, dict[str, Any]] = {}
    layouts_out: dict[str, Any] = {}
    for lt in targets:
        lay_ov, shared_candidates = _compile_layout_overlay(
            lt,
            stock_pack=stock_pack,
            root=root,
            census_cache=census_cache,
        )
        layouts_out[lt.layout_id] = lay_ov
        for tbl in shared_candidates:
            tid = str(tbl["id"])
            existing = shared_by_id.get(tid)
            if existing is None:
                shared_by_id[tid] = tbl
            elif existing != tbl:
                raise ValueError(
                    f"layout {lt.layout_id!r} shared overlay table {tid!r} diverges across layouts"
                )

    if selected is not None:
        for raw_tbl in CAN_CFG_SHARED_TABLES:
            stripped = _strip_none_fields(deepcopy(raw_tbl))
            shared_by_id.setdefault(str(stripped["id"]), stripped)

    shared_tables = sorted(
        shared_by_id.values(),
        key=lambda t: (str(t["feature_id"]), str(t["section_id"]), int(t["offset"]), str(t["id"])),
    )

    return {
        "features": {k: dict(v) for k, v in FEATURE_OVERLAY_CATALOG.items()},
        "shared_tables": shared_tables,
        "layouts": layouts_out,
    }


__all__ = [
    "CAN_CFG_SHARED_TABLES",
    "FEATURE_OVERLAY_CATALOG",
    "build_launch_control_tables",
    "build_ms_config_tables",
    "build_overlay_descriptors",
    "build_rotational_idle_tables",
]
