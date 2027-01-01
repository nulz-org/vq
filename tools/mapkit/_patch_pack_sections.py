"""Section builders for committed ``defs/patch-pack.json`` (offline, zero Docker/Memgraph).

Compiles:
- All 36 ROM checksum schemas from ``patches/checksum-layouts.toml``,
- Declarative Feature Graph & VQBH metadata from ``tools/rom_builder/``,
- Address-independent shared patch-table overlay descriptors (``MS_CFG``,
  ``MS_PE``, ``CAN_CFG``, ``LC_CFG``, ``RI_CFG``),
- Compact per-layout overlay descriptors (``sections``, ``table_renames``,
  ``map_slots`` referencing stock ``compare_base_table_id``, ``live_tuning``
  two-level metadata, and historical 7-donor ``legacy_probes``).
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

from patches import registry, rom_address_profiles
from tools.rom_builder import (
    CHAIN_HOOK_POINTS,
    DEFAULT_SH7058_ANCHOR,
    DEFAULT_SH7059_ANCHOR,
    FEATURE_BIT_BY_ID,
    FEATURE_ORDER,
    LAYOUT_ANCHOR_OVERRIDES,
    LIVE_TUNING_DEFAULT_POOL_ALIGN,
    LIVE_TUNING_FIXED_RAM_SIZE,
    LIVE_TUNING_MAX_POOL_SIZE,
    LIVE_TUNING_MIN_POOL_SIZE,
    MSCF_ADAPTER_TARGET_SYMBOLS,
    NEXT_HOOK_SYMBOL_BY_POINT,
    SECTION_CODE_BY_ID,
    VQBH_SLOT_SIZE,
)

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
            {"name": "Disabled (Wait for START)", "value": 0},
            {"name": "Enabled (Autostart)", "value": 1},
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
            "to_expr": "x",
            "from_expr": "x",
            "format": "%.0f",
            "min": 1.0,
            "max": 255.0,
            "increment": 1.0,
        },
        "x_axis": None,
        "y_axis": None,
        "states": None,
        "bits": None,
    },
)


def build_checksum_schemas(root: Path = ROOT) -> dict[str, Any]:
    """Serialize all 36 checksum schemas from ``patches/checksum-layouts.toml``."""
    doc = tomllib.loads((root / "patches" / "checksum-layouts.toml").read_text(encoding="utf-8"))
    layouts = doc.get("layout") or {}
    out: dict[str, Any] = {}
    for key in sorted(layouts):
        raw = layouts[key]
        entry: dict[str, Any] = {
            "rom_size": int(raw["rom_size"]),
            "roms": sorted(str(r) for r in raw["roms"]),
            "recalculation_order": [str(d) for d in raw["recalculation_order"]],
            "domains": {},
        }
        if "build_stock_prefix" in raw:
            bsp = raw["build_stock_prefix"]
            entry["build_stock_prefix"] = {
                "end": int(bsp["end"]),
                "retained_sum16": str(bsp["retained_sum16"]),
            }
        for d_name, d_tbl in sorted((raw.get("domains") or {}).items()):
            d_out: dict[str, Any] = {"kind": str(d_tbl["kind"])}
            for int_field in (
                "start",
                "end",
                "field",
                "sum_field",
                "xor_field",
                "step",
            ):
                if int_field in d_tbl:
                    d_out[int_field] = int(d_tbl[int_field])
            if "exclusions" in d_tbl:
                d_out["exclusions"] = [[int(a), int(b)] for a, b in d_tbl["exclusions"]]
            if "byte_order" in d_tbl:
                d_out["byte_order"] = str(d_tbl["byte_order"])
            entry["domains"][d_name] = d_out
        out[key] = entry
    return out


def build_feature_graph_metadata(root: Path = ROOT) -> dict[str, Any]:
    """Serialize Layer-0 Feature Graph, dependencies, hook chains, and VQBH defaults."""
    features_toml = tomllib.loads((root / "patches" / "features.toml").read_text(encoding="utf-8"))
    feature_registry = [
        {
            "id": str(item["key"]),
            "order": idx,
        }
        for idx, item in enumerate(features_toml.get("feature") or ())
    ]
    return {
        "feature_order": list(FEATURE_ORDER),
        "feature_bits": {k: int(v) for k, v in FEATURE_BIT_BY_ID.items()},
        "feature_registry": feature_registry,
        "default_dependencies": {
            "map_switching": [],
            "launch_control": [],
            "can_telemetry": [],
            "rotational_idle": [],
            "live_tuning": [],
        },
        "chain_hook_points": list(CHAIN_HOOK_POINTS),
        "next_hook_symbols": dict(NEXT_HOOK_SYMBOL_BY_POINT),
        "mscf_adapter_target_symbols": list(MSCF_ADAPTER_TARGET_SYMBOLS),
        "section_codes": {k: int(v) for k, v in SECTION_CODE_BY_ID.items()},
        "vqbh_slot_size": VQBH_SLOT_SIZE,
        "default_anchors": {
            "SH7058": DEFAULT_SH7058_ANCHOR,
            "SH7059": DEFAULT_SH7059_ANCHOR,
        },
        "layout_anchor_overrides": {k: int(v) for k, v in LAYOUT_ANCHOR_OVERRIDES.items()},
        "live_tuning_pool_limits": {
            "fixed_ram_size": LIVE_TUNING_FIXED_RAM_SIZE,
            "min_pool_size": LIVE_TUNING_MIN_POOL_SIZE,
            "max_pool_size": LIVE_TUNING_MAX_POOL_SIZE,
            "default_align": LIVE_TUNING_DEFAULT_POOL_ALIGN,
        },
    }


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

    compact_ax: list[list[Any]] = []
    for ax_entry in raw_lt.get("axis_live_tuning") or ():
        meta_only = {k: v for k, v in ax_entry.items() if k not in ("table_id", "axis")}
        compact_ax.append([str(ax_entry["table_id"]), str(ax_entry["axis"]), _intern(meta_only)])

    out = {k: v for k, v in raw_lt.items() if k not in ("table_live_tuning", "axis_live_tuning")}
    out["meta_presets"] = presets
    out["table_live_tuning"] = compact_tbl
    out["axis_live_tuning"] = compact_ax
    return out


def build_overlay_descriptors(root: Path = ROOT) -> dict[str, Any]:
    """Build address-independent shared config tables + compact per-layout overlay descriptors.

    Reads the canonical 7-donor shards from ``defs/patch-overlays/`` without requiring
    Memgraph, deduplicating shared ``MS_CFG``/``MS_PE``/``LC_CFG``/``RI_CFG`` tables once,
    adding ``CAN_CFG`` (``can_telemetry``) descriptors, and compressing Map 2..5 slots to
    compact ``compare_base_table_id`` + ``(section_id, offset)`` tuples.
    """
    ov_dir = root / "defs" / "patch-overlays"
    ov_index = json.loads((ov_dir / "index.json").read_text(encoding="utf-8"))

    # Collect shared config tables once from 7mfk (which carries MS_CFG, MS_PE, LC_CFG, RI_CFG).
    shard_7mfk = json.loads((ov_dir / "7mfk.overlay.json").read_text(encoding="utf-8"))
    shared_tables: list[dict[str, Any]] = []
    seen_shared: set[str] = set()
    for raw_tbl in shard_7mfk["tables"]:
        if raw_tbl.get("compare_base_table_id") is not None:
            continue
        tid = str(raw_tbl["id"])
        if tid in seen_shared:
            continue
        seen_shared.add(tid)
        shared_tables.append(_strip_none_fields(dict(raw_tbl)))

    # Add declarative CAN_CFG tables for can_telemetry.
    shared_tables.extend(_strip_none_fields(dict(can_tbl)) for can_tbl in CAN_CFG_SHARED_TABLES)

    shared_tables.sort(
        key=lambda t: (str(t["feature_id"]), str(t["section_id"]), int(t["offset"]), str(t["id"]))
    )

    layouts_out: dict[str, Any] = {}
    for entry in sorted(ov_index["layouts"], key=lambda item: str(item["layout_id"])):
        lid = str(entry["layout_id"])
        shard = json.loads((ov_dir / str(entry["file"])).read_text(encoding="utf-8"))
        map_slots: list[list[Any]] = []
        for raw_tbl in shard["tables"]:
            base_id = raw_tbl.get("compare_base_table_id")
            if base_id is None:
                continue
            feat_id = str(raw_tbl["feature_id"])
            slot: list[Any] = [
                str(raw_tbl["id"]),
                str(raw_tbl["name"]),
                str(base_id),
                str(raw_tbl["section_id"]),
                int(raw_tbl["offset"]),
            ]
            if feat_id != "map_switching":
                slot.append(feat_id)
            map_slots.append(slot)
        lay_ov: dict[str, Any] = {
            "sections": dict(shard["sections"]),
            "table_renames": dict(shard["table_renames"]),
            "map_slots": map_slots,
            "legacy_probes": dict(entry.get("probes") or {}),
        }
        if "live_tuning" in shard:
            lay_ov["live_tuning"] = _compact_live_tuning_doc(dict(shard["live_tuning"]))
        layouts_out[lid] = lay_ov

    return {
        "features": {k: dict(v) for k, v in FEATURE_OVERLAY_CATALOG.items()},
        "shared_tables": shared_tables,
        "layouts": layouts_out,
    }


def build_donor_runtime_spec(layout_id: str) -> dict[str, Any]:
    """Serialize declarative runtime bindings for one ported donor layout."""
    p = rom_address_profiles.profile_for_layout(layout_id)
    lt_feat = registry.feature("live_tuning")
    lt_standalone_can = bool(
        lt_feat.supports_rom(p.canonical_rom, profile=p)
        and getattr(lt_feat.load_layout(p.canonical_rom), "standalone_can", False)
    )
    out: dict[str, Any] = {
        "mcu": p.mcu,
        "cvtc_model": p.cvtc_model,
        "ignition_coordinator": p.ignition_coordinator,
        "interp_model": p.interp_model,
        "telemetry_completion": p.telemetry_completion,
        "sh7059_ram_test_audited": p.sh7059_ram_test_audited,
        "throttle_container_unaligned": p.throttle_container_unaligned,
        "cf_rpm_coarse_16bit": p.cf_rpm_coarse_16bit,
        "ms_feedback_preserve_stock_mil": p.ms_feedback_preserve_stock_mil,
        "live_tuning_standalone_can": lt_standalone_can,
        "capabilities": {
            "map_switching": p.capabilities.map_switching,
            "rolling_launch": p.capabilities.rolling_launch,
            "can_telemetry": p.capabilities.can_telemetry,
        },
        "map_families": dict(p.map_families),
        "map_hooks": {h.key: {"address": h.address, "stock": h.stock} for h in p.map_hooks},
        "map_symbols": dict(p.map_symbols),
        "can_hooks": {h.key: {"address": h.address, "stock": h.stock} for h in p.can_hooks},
        "can_symbols": dict(p.can_symbols),
    }
    if p.live_tuning_pool_size is not None:
        out["live_tuning_pool_size"] = p.live_tuning_pool_size
    if p.cruise_free is not None:
        cf = p.cruise_free
        out["cruise_free"] = {
            "brake_mask": cf.brake_mask,
            "port_ready_mask": cf.port_ready_mask,
            "hcan1_init_mask": cf.hcan1_init_mask,
            "rx_new_frame_mask": cf.rx_new_frame_mask,
            "mil_mask": cf.mil_mask,
        }
    if p.eeprom_persistence is not None:
        ee = p.eeprom_persistence
        out["eeprom_persistence"] = {
            "page_a_address": ee.page_a_address,
            "page_b_address": ee.page_b_address,
            "pcdr_cs_mask": ee.pcdr_cs_mask,
            "pldr_ig_mask": ee.pldr_ig_mask,
            "ig_on_mask": ee.ig_on_mask,
            "start_mask": ee.start_mask,
            "shutdown_req_mask": ee.shutdown_req_mask,
            "vbat_min_raw": ee.vbat_min_raw,
            "startup_cold_return_pc": ee.startup_cold_return_pc,
            "startup_warm_return_pc": ee.startup_warm_return_pc,
            "startup_shared_pointer": ee.startup_shared_pointer,
        }
    return out
