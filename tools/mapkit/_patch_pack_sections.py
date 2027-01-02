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

from patches import can_telemetry, registry, rom_address_profiles
from tools.mapkit._patch_pack_build_spec import serialize_layout_build_spec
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
    LayoutBuildSpec,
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
            "sum16": [
                {
                    "key": str(d["key"]),
                    "field": int(d["field"]),
                    "start": int(d["start"]),
                    "end": int(d["end"]),
                    "exclusions": [int(x) for x in d.get("exclusions", ())],
                }
                for d in raw.get("sum16", ())
            ],
            "runtime32": [
                {
                    "key": str(d["key"]),
                    "xor_field": int(d["xor_field"]),
                    "sum_field": int(d["sum_field"]),
                    "start": int(d["start"]),
                    "end": int(d["end"]),
                    "exclusions": [int(x) for x in d.get("exclusions", ())],
                }
                for d in raw.get("runtime32", ())
            ],
        }
        if "build_stock_prefix" in raw:
            bsp = raw["build_stock_prefix"]
            entry["build_stock_prefix"] = {
                "end": int(bsp["end"]),
                "sha256": str(bsp["sha256"]).lower(),
                "retained_sum16": str(bsp["retained_sum16"]),
            }
        out[key] = entry
    return out


def build_can_telemetry_manifest() -> dict[str, Any]:
    """Serialize the shared CAN Telemetry v3 manifest for Layer-0 ``can_tables`` generation."""
    manifest = can_telemetry.load_manifest()
    return {
        "protocol_version": int(manifest.protocol_version),
        "schema_crc16": int(manifest.schema_crc16),
        "candidate_can_id": int(manifest.candidate_can_id),
        "control_can_id_offset": int(manifest.control_can_id_offset),
        "configuration_address": int(manifest.configuration_address),
        "state_address": int(manifest.state_address),
        "frames": [
            {
                "frame": int(fr.frame),
                "name": str(fr.name),
                "rate_div": int(fr.rate_div),
                "phase": int(fr.phase),
            }
            for fr in manifest.frames
        ],
        "fields": [
            {
                "name": str(fld.name),
                "frame": int(fld.frame),
                "offset": int(fld.offset),
                "width": int(fld.width),
                "source": int(fld.source),
                "kind": str(fld.kind),
                "signed": bool(fld.signed),
            }
            for fld in manifest.fields
        ],
    }


_HW_SECTION_TO_FEATURE: dict[str, str] = {
    "map_switching": "map_switching",
    "can_telemetry": "can_telemetry",
    "launch_control": "launch_control",
    "rolling_launch": "launch_control",
    "rotational_idle": "rotational_idle",
    "live_tuning": "live_tuning",
}
_HW_STACK_FEATURE_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("map_switching", ("mscf", "map switching")),
    ("launch_control", ("lccf", "launch control", "rolling launch")),
    ("can_telemetry", ("can telemetry v3", "can telemetry")),
    ("rotational_idle", ("ricf", "rotational idle")),
    ("live_tuning", ("ltcf", "live tuning")),
)


def _is_passing_hardware_status(status: object) -> bool:
    if not isinstance(status, str):
        return False
    norm = status.strip().lower()
    return norm.startswith(("pass", "bench_pass", "functional_pass"))


def _resolve_hw_record_layout(
    record: dict[str, Any],
    rom_to_layout: dict[str, str],
) -> str | None:
    source_rom = str(record.get("source_rom") or "").strip().upper()
    if source_rom and source_rom in rom_to_layout:
        return rom_to_layout[source_rom]
    target_ecu = str(record.get("target_ecu") or "").strip().upper()
    if "-" in target_ecu:
        rom_suffix = target_ecu.rsplit("-", 1)[-1]
        # Historical JK00D donor PCB entries carried JK08A (7mfk) images without
        # explicit source_rom; do not misattribute them to jk00d.
        if rom_suffix != "JK00D" and rom_suffix in rom_to_layout:
            return rom_to_layout[rom_suffix]
    return None


def _features_from_stack_text(text: str) -> set[str]:
    lower = text.lower()
    found: set[str] = set()
    for fid, markers in _HW_STACK_FEATURE_MARKERS:
        if any(marker in lower for marker in markers):
            found.add(fid)
    return found


def build_hardware_verified_by_layout(
    root: Path,
    *,
    rom_to_layout: dict[str, str],
    supported_by_layout: dict[str, list[str]],
) -> dict[str, list[str]]:
    """Derive per-layout ``hardware_verified_features`` from ``patches/hardware-results.toml``."""
    doc = tomllib.loads((root / "patches" / "hardware-results.toml").read_text(encoding="utf-8"))
    verified: dict[str, set[str]] = {lid: set() for lid in supported_by_layout}
    for section_name, section_val in doc.items():
        if not isinstance(section_val, dict):
            continue
        direct_feat = _HW_SECTION_TO_FEATURE.get(section_name)
        for rec in section_val.values():
            if not isinstance(rec, dict) or not _is_passing_hardware_status(
                rec.get("hardware_status")
            ):
                continue
            lid = _resolve_hw_record_layout(rec, rom_to_layout)
            if lid is None or lid not in verified:
                continue
            if direct_feat is not None:
                verified[lid].add(direct_feat)
            for stack_key in ("stack", "built_image_stack"):
                raw_stack = rec.get(stack_key)
                if isinstance(raw_stack, str) and raw_stack.strip():
                    verified[lid].update(_features_from_stack_text(raw_stack))
    order_idx = {fid: idx for idx, fid in enumerate(FEATURE_ORDER)}
    return {
        lid: sorted(
            (fid for fid in verified[lid] if fid in supported_by_layout[lid]),
            key=lambda fid: order_idx.get(fid, 999),
        )
        for lid in sorted(supported_by_layout)
    }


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
        "can_telemetry_manifest": build_can_telemetry_manifest(),
    }


def build_donor_runtime_spec(
    layout_id: str,
    *,
    build_spec_obj: LayoutBuildSpec | None = None,
) -> dict[str, Any]:
    """Serialize declarative runtime bindings for one ported donor layout."""
    p = rom_address_profiles.profile_for_layout(layout_id)
    if build_spec_obj is not None:
        lt_standalone_can = bool(build_spec_obj.live_tuning_standalone_can)
    else:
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
    if build_spec_obj is not None:
        out["build_spec"] = serialize_layout_build_spec(build_spec_obj, p)
    return out
