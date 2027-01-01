"""Section builders for committed sharded ``defs/patch-pack/`` (offline, zero Docker/Memgraph).

Compiles:
- All 36 ROM checksum schemas from ``patches/checksum-layouts.toml``,
- Declarative Feature Graph & VQBH metadata from ``tools/rom_builder/``,
- Address-independent shared patch-table overlay descriptors (``MS_CFG``,
  ``MS_PE``, ``CAN_CFG``, ``LC_CFG``, ``RI_CFG``),
- Compact per-layout overlay descriptors (``sections``, ``table_renames``,
  ``map_slots`` referencing stock ``compare_base_table_id``, ``live_tuning``
  two-level metadata, and ``legacy_probes``).
"""

from __future__ import annotations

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
