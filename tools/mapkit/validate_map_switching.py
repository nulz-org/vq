"""Validate stock ``defs/rom-defs/`` and sharded ``defs/patch-pack/`` models."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from romcore import rom as romkit
from romcore import rom_checksums, rom_defs_pack

from patches import launch_control, map_switching, rom_address_profiles
from tools.mapkit import (
    build_rom_defs,
    definition_model,
    map_switching_config,
    rom_entry_invariants,
)
from tools.mapkit import launch_control as launch_projection
from tools.mapkit import rotational_idle as ri_projection
from tools.rom_builder import (
    PATCH_PACK_INDEX_FORMAT,
    expand_live_tuning_doc,
    load_patch_pack_index,
    load_patch_pack_shard,
    materialize_overlay_tables,
)

ROOT = Path(__file__).resolve().parents[2]


def _validate_materialized_slots(
    layout: map_switching.Layout,
    image: romkit.Image,
) -> None:
    materialized = map_switching.materialize_calibration_copies(layout, image)
    for family in layout.families:
        source = materialized[
            family.canonical_address : family.canonical_address + family.byte_length
        ]
        for address in family.all_slot_addresses:
            if materialized[address : address + family.byte_length] != source:
                raise ValueError(f"{family.key}: slot at {address:#x} differs from map 1")


def _validate_ms_slot_views_and_configs(
    layout: map_switching.Layout,
    projection: definition_model.AppliedDefinitionProjections,
    stock_json: dict[str, Any],
    renames: dict[str, str],
    overlay_by_name: dict[str, dict[str, Any]],
) -> None:
    slot_tables = [
        t
        for t in overlay_by_name.values()
        if t.get("feature_id") == "map_switching"
        and str(t.get("section_id") or "").startswith("MS_SLOTS")
    ]
    if len(slot_tables) != 56:
        raise ValueError(f"7mfk overlay expected 56 Map 2..5 slot views, got {len(slot_tables)}")
    if any(t["category"].startswith("Map Switching") for t in slot_tables):
        raise ValueError("Map 2..5 slot copies must stay in canonical functional categories")

    combined = {
        (renames.get(t["id"], t["name"]), t["address"], t["category"])
        for t in stock_json["tables"]
        if t.get("address") is not None
    } | {
        (t["name"], t["address"], t["category"])
        for t in slot_tables
        if t.get("address") is not None
    }
    for family in layout.families:
        for address in family.all_slot_addresses:
            key = f"{address:08x}"
            name = projection.overrides["table"][key]["name"]
            category = projection.overrides["table"][key]["category"]
            if (name, address, category) not in combined:
                raise ValueError(f"stock + overlay lacks {name} at {address:#x}")

    mscf_tables = [t for t in overlay_by_name.values() if t.get("section_id") == "MS_CFG"]
    mspe_tables = [t for t in overlay_by_name.values() if t.get("section_id") == "MS_PE"]
    if len(mscf_tables) != 1 + len(map_switching_config.MSCF_SCALARS):
        raise ValueError(f"unexpected MSCF control count: {len(mscf_tables)}")
    if len(mspe_tables) != 1 + len(map_switching_config.MSPE_SCALARS):
        raise ValueError(f"unexpected MSPE control count: {len(mspe_tables)}")


def _validate_map_switching_overlay(
    layout: map_switching.Layout,
    projection: definition_model.AppliedDefinitionProjections,
    stock_json: dict[str, Any],
    shard: dict[str, Any],
    overlay_by_name: dict[str, dict[str, Any]],
) -> None:
    if projection.slot_editor_view_count != 70:
        raise ValueError("runtime does not expose 70 slot-specific editor views")
    renames = shard["table_renames"]["map_switching"]
    if len(renames) != 14:
        raise ValueError(f"7mfk overlay expected 14 Map 1 table_renames, got {len(renames)}")
    stock_by_id = {t["id"]: t for t in stock_json["tables"]}
    for stock_id, renamed in renames.items():
        if stock_id not in stock_by_id:
            raise ValueError(f"overlay table_rename references unknown stock id {stock_id!r}")
        if renamed != f"Map 1 - {stock_by_id[stock_id]['name']}":
            raise ValueError(f"unexpected Map 1 rename {renamed!r} for {stock_id!r}")

    if "Map 5 - Exhaust CVTC Target - Main" not in overlay_by_name:
        raise ValueError("overlay lacks Map 5 exhaust CVTC target")
    if (
        overlay_by_name["Map 5 - Exhaust CVTC Target - Main"]["category"]
        != "Variable Valve Timing / Exhaust Cam"
    ):
        raise ValueError("overlay lacks the exhaust CVTC group")
    _validate_ms_slot_views_and_configs(layout, projection, stock_json, renames, overlay_by_name)


def _validate_launch_addresses(
    launch: launch_projection.DefinitionProjection,
    configuration: int,
) -> dict[str, tuple[str, int]]:
    if (
        launch.stationary_enable_mask_address
        != f"{configuration + launch_projection.STATIONARY_ENABLE_MASK_OFFSET:08x}"
    ):
        raise ValueError("Launch Control stationary enable mask address differs")
    if (
        launch.rolling_enable_mask_address
        != f"{configuration + launch_projection.ROLLING_ENABLE_MASK_OFFSET:08x}"
    ):
        raise ValueError("Launch Control rolling enable mask address differs")
    if (
        launch.pedal_requirement_address
        != f"{configuration + launch_projection.ROLLING_PEDAL_REQUIREMENT_OFFSET:08x}"
    ):
        raise ValueError("Launch Control pedal_requirement_address differs")
    expected_controls = {
        control.key: (control.name, configuration + control.offset)
        for control in launch_projection.ALL_CONTROLS
    }
    if dict(launch.control_addresses) != {
        key: f"{address:08x}" for key, (_name, address) in expected_controls.items()
    }:
        raise ValueError("Launch Control control addresses differ")
    return expected_controls


def _validate_launch_control(
    launch: launch_projection.DefinitionProjection,
    overlay_by_name: dict[str, dict[str, Any]],
) -> None:
    configuration = launch_control.load_layout().configuration.start
    expected_controls = _validate_launch_addresses(launch, configuration)
    if launch.masked_view_count != 0:
        raise ValueError("Launch Control still exposes masked table views")
    if launch.table_count != len(expected_controls) or launch.switch_count != 0:
        raise ValueError(
            "runtime does not expose one table per Launch Control control and "
            "zero legacy pedal switches"
        )
    if launch.bitwise_switch_count != 2 or launch.enable_bit_count != 10:
        raise ValueError("runtime does not expose two five-bit map-enable switches")
    for name, address in expected_controls.values():
        entry = overlay_by_name.get(name)
        if entry is None or entry["address"] != address:
            raise ValueError(f"overlay lacks {name} at {address:#x}")
        if (
            entry["type"] != "1D"
            or entry.get("x_axis") is not None
            or entry.get("y_axis") is not None
        ):
            raise ValueError(f"overlay does not emit {name} as a native 1D scalar")


def _validate_bitwise_and_rotational_idle(
    ri: ri_projection.DefinitionProjection,
    overlay_tables: list[dict[str, Any]],
    overlay_by_name: dict[str, dict[str, Any]],
) -> None:
    bitwise_json = [
        t
        for t in overlay_tables
        if t["type"] == "BitwiseSwitch"
        and t["name"].startswith(("Launch Control ", "Rotational Idle "))
    ]
    if len(bitwise_json) != 3:
        raise ValueError("overlay lacks the expected three LC/RI bitwise switches")
    all_bit_names = {bit["name"] for sw in bitwise_json for bit in (sw["bits"] or ())}
    if len(all_bit_names) != 15:
        raise ValueError("overlay LC/RI bitwise switches do not contain fifteen bits")
    for slot in range(1, 6):
        for branch_label in ("Stationary", "Rolling"):
            bit_name = f"Map {slot} - {branch_label} Launch Enable"
            if bit_name not in all_bit_names:
                raise ValueError(f"overlay bitwise switch lacks {bit_name}")
        ri_bit = f"Map {slot} - Rotational Idle Enable"
        if ri_bit not in all_bit_names:
            raise ValueError(f"overlay bitwise switch lacks {ri_bit}")
    if ri.table_count != 18 or ri.bitwise_switch_count != 1 or ri.enable_bit_count != 5:
        raise ValueError("Rotational Idle projection counts differ")
    for name in (
        "Rotational Idle Maximum Cut Fraction (Engineering)",
        "Rotational Idle Map 1 Target RPM",
        "Rotational Idle Map 5 Fixed Ignition Timing",
    ):
        entry = overlay_by_name.get(name)
        if entry is None or entry["type"] != "1D" or entry.get("x_axis") is not None:
            raise ValueError(f"overlay lacks native 1D scalar {name}")


def _validate_tracked_pack_and_overlays(
    rom: str,
    stock_json: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    pack_path = ROOT / "defs" / "rom-defs"
    pack = rom_defs_pack.load_resolved_pack(pack_path)
    if "JK08A-MS5" in pack:
        raise ValueError("JSON definition pack contains a separate MS5 identity")
    tracked_rom = pack.get(rom)
    if tracked_rom is None or rom_defs_pack.unfreeze(tracked_rom) != stock_json:
        raise ValueError("tracked defs/rom-defs JK08A entry differs from strictly stock build")
    rom_entry_invariants.verify_stock_rom_entry_invariants(rom, stock_json)

    patch_pack_dir = ROOT / "defs" / "patch-pack"
    index_doc = load_patch_pack_index(patch_pack_dir)
    if index_doc.get("pack_format") != PATCH_PACK_INDEX_FORMAT:
        raise ValueError("invalid defs/patch-pack/index.json pack_format")
    expected_layouts = sorted(rom_address_profiles.load_layout_registry())
    actual_layouts = sorted(
        lid for lid, entry in index_doc["layouts"].items() if entry.get("status") == "ready"
    )
    if actual_layouts != expected_layouts:
        raise ValueError(
            "defs/patch-pack/index.json must cover all patched layouts: "
            f"expected {len(expected_layouts)}, got {len(actual_layouts)}"
        )
    for lid in expected_layouts:
        idx_entry = index_doc["layouts"][lid]
        if not idx_entry.get("sections") or not idx_entry.get("legacy_probes"):
            raise ValueError(f"defs/patch-pack/index.json layout {lid!r} lacks sections/probes")

    shard_path = patch_pack_dir / "7mfk.json"
    shard = load_patch_pack_shard(
        shard_path,
        expected_layout_id="7mfk",
        index_doc=index_doc,
        verify_hash=True,
    )
    ov_desc = shard.get("overlay_descriptor")
    if not isinstance(ov_desc, dict):
        raise TypeError("defs/patch-pack/7mfk.json is missing overlay_descriptor")
    if not isinstance(ov_desc.get("live_tuning"), dict):
        raise TypeError("defs/patch-pack/7mfk.json is missing live_tuning overlay metadata")
    expanded_lt = expand_live_tuning_doc(ov_desc["live_tuning"])
    if not expanded_lt.get("table_live_tuning") or not expanded_lt.get("axis_live_tuning"):
        raise ValueError("defs/patch-pack/7mfk.json live_tuning expansion is empty")
    stock_by_id = {str(t["id"]): t for t in stock_json["tables"]}
    return ov_desc, materialize_overlay_tables(
        index_doc,
        ov_desc,
        layout_id="7mfk",
        stock_tables_by_id=stock_by_id,
        resolve_addresses=True,
    )


def validate() -> dict[str, int]:
    layout = map_switching.load_layout()
    image = map_switching.validate_image(layout)
    stock_model = definition_model.build_target_model(layout.rom, include_patch_projections=False)
    projected_model = definition_model.build_target_model(
        layout.rom, include_patch_projections=True
    )
    projection = projected_model.definition_projection
    if projection is None or projection.map_switching is None:
        raise ValueError("projected JK08A definition disables map switching")
    if projection.rolling_launch is None:
        raise ValueError("projected JK08A definition disables Rolling Launch controls")
    if not isinstance(projection.rolling_launch, launch_projection.DefinitionProjection):
        raise TypeError("unexpected Rolling Launch projection type")
    if projection.rotational_idle is None:
        raise ValueError("projected JK08A definition disables Rotational Idle controls")
    if not isinstance(projection.rotational_idle, ri_projection.DefinitionProjection):
        raise TypeError("unexpected Rotational Idle projection type")

    stock_json = build_rom_defs.build_rom_entry(
        stock_model,
        checksum_layout=rom_checksums.layout_for_rom(layout.rom, for_build=False),
    )
    shard, overlay_tables = _validate_tracked_pack_and_overlays(layout.rom, stock_json)
    overlay_by_name = {t["name"]: t for t in overlay_tables}

    _validate_materialized_slots(layout, image)
    _validate_map_switching_overlay(layout, projection, stock_json, shard, overlay_by_name)
    _validate_launch_control(projection.rolling_launch, overlay_by_name)
    _validate_bitwise_and_rotational_idle(
        projection.rotational_idle, overlay_tables, overlay_by_name
    )

    return {
        "canonical_graph_maps": stock_model.catalog_map_count,
        "stock_json_tables": len(stock_json["tables"]),
        "overlay_tables": len(overlay_tables),
        "slot_tables": projection.slot_table_count,
        "slot_masked_views": projection.slot_masked_view_count,
        "slot_editor_views": projection.slot_editor_view_count,
        "rolling_launch_tables": projection.rolling_launch.table_count,
        "rolling_launch_bitwise_switches": projection.rolling_launch.bitwise_switch_count,
        "rotational_idle_tables": projection.rotational_idle.table_count,
        "rotational_idle_bitwise_switches": projection.rotational_idle.bitwise_switch_count,
    }


def main() -> None:
    stats = validate()
    print(
        "map-switching definition model: "
        + ", ".join(f"{key}={value}" for key, value in stats.items())
    )
    print("status=PASS; stock rom-defs and patch-pack matched; no ROM file was written")


if __name__ == "__main__":
    main()
