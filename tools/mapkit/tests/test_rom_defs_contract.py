"""Contract checks for the project-native JSON ROM definition pack."""

from pathlib import Path

import pytest
from romcore import rom_defs_pack

from tools import rom_supersessions
from tools.mapkit import (
    definition_targets,
    editor_ranges,
    rom_entry_invariants,
    tcm_definitions,
)

ROOT = Path(__file__).resolve().parents[3]
DEFS = ROOT / "defs"
ROMS = sorted(definition_targets.registered_targets())
TCM_ROMS = sorted(tcm_definitions.TCM_REGISTERED_TARGETS)
CAL_TYPES = {"1D", "2D", "3D"}


@pytest.fixture(scope="module")
def rom_defs_document():
    return rom_defs_pack.load_pack_document(DEFS / "rom-defs")


@pytest.fixture(scope="module")
def rom_defs_resolved():
    return rom_defs_pack.load_resolved_pack(DEFS / "rom-defs")


def test_json_pack_projects_supersessions(rom_defs_document):
    assert rom_defs_document["schema_version"] == 1
    assert isinstance(rom_defs_document["supersessions"], dict)
    expected = rom_supersessions.export_json(rom_supersessions.load_registry())
    assert rom_defs_document["supersessions"] == expected


def test_json_pack_covers_every_registered_rom(rom_defs_resolved):
    assert sorted(rom_defs_resolved) == sorted([*ROMS, *TCM_ROMS])


@pytest.mark.parametrize("rom", [*ROMS, *TCM_ROMS])
def test_rom_defs_are_strictly_stock_without_patch_or_live_tuning_metadata(rom, rom_defs_resolved):
    rom_entry = rom_defs_resolved[rom]
    rom_entry_invariants.verify_stock_rom_entry_invariants(rom, rom_entry)
    if rom in ROMS:
        editor_ranges.require_json_coverage(
            rom,
            rom_entry,
            ranges=editor_ranges.stock_writable_ranges(rom),
        )


@pytest.mark.parametrize("rom", ROMS)
def test_dbw_validation_pairs_are_folded_into_synchronized_mirrors(rom, rom_defs_resolved):
    by_name = {table["name"]: table for table in rom_defs_resolved[rom]["tables"]}
    for table in rom_defs_resolved[rom]["tables"]:
        if table["type"] in CAL_TYPES:
            assert not table["name"].endswith(" - Validation Copy"), (rom, table["name"])
            assert ", Second Copy" not in table["name"], (rom, table["name"])

    qh0 = by_name["Requested Torque Conversion by QH0"]
    assert len(qh0.get("mirrors", ())) == 1
    assert len(qh0["x_axis"].get("mirrors", ())) == 1
    assert len(qh0["y_axis"].get("mirrors", ())) == 1

    throttle = by_name["Throttle Angle-to-Area Conversion"]
    assert len(throttle.get("mirrors", ())) == 1
    assert len(throttle["x_axis"].get("mirrors", ())) == 1


@pytest.mark.parametrize("rom", ROMS)
def test_scalar_parameters_emit_as_native_1d_without_synthetic_axes(rom, rom_defs_resolved):
    rom_entry = rom_defs_resolved[rom]
    scalars = [
        table
        for table in rom_entry["tables"]
        if table["type"] in CAL_TYPES and table["size_x"] == 1 and table["size_y"] == 1
    ]
    assert scalars, f"{rom}: expected at least one 1x1 calibration scalar"
    for table in scalars:
        assert table["type"] == "1D", f"{rom}: {table['name']} should be 1D"
        assert table["x_axis"] is None, f"{rom}: {table['name']} has synthetic x_axis"
        assert table["y_axis"] is None, f"{rom}: {table['name']} has synthetic y_axis"


@pytest.mark.parametrize("rom", ROMS)
def test_json_dtc_switches_are_native_group_enable_bitwise_switches(rom, rom_defs_resolved):
    legacy_dtc_switches = [
        table
        for table in rom_defs_resolved[rom]["tables"]
        if table["type"] == "Switch" and table["category"] == "Diagnostics / DTC"
    ]
    assert legacy_dtc_switches == [], f"{rom}: retired DTC Switch still present"
    dtc_tables = [
        table
        for table in rom_defs_resolved[rom]["tables"]
        if table["type"] == "BitwiseSwitch" and table["category"] == "Diagnostics / DTC"
    ]
    assert dtc_tables, f"{rom}: expected semantic group_enable DTC BitwiseSwitch entries"
    names = [table["name"] for table in dtc_tables]
    assert len(names) == len(set(names)), f"{rom}: duplicate DTC BitwiseSwitch titles"
    seen_coords: set[tuple[int, int]] = set()
    for table in dtc_tables:
        assert "+0x" not in table["name"], f"{rom}: raw byte offset in {table['name']}"
        assert table["storage_type"] == "uint8"
        assert table["size_x"] == 1 and table["size_y"] == 1
        assert table["bit_mask"] is None
        bits = table["bits"]
        assert isinstance(bits, (list, tuple)) and bits
        distinct_addrs = {b["address"] for b in bits}
        if len(distinct_addrs) > 1:
            assert "address" not in table, (
                f"{rom}: multi-address BitwiseSwitch {table['name']!r} must omit top-level address"
            )
        else:
            assert table.get("address") == next(iter(distinct_addrs))
        bit_names = [b["name"] for b in bits]
        assert len(bit_names) == len(set(bit_names)), f"{rom}: duplicate bit in {table['name']}"
        for bit in bits:
            assert isinstance(bit.get("address"), int), f"{rom}: missing bit address in {bit}"
            assert isinstance(bit.get("description"), str) and bit["description"]
            coord = (bit["address"], bit["position"])
            assert coord not in seen_coords, f"{rom}: duplicate DTC bit coord {coord}"
            seen_coords.add(coord)
            if bit["name"].startswith("P1217 "):
                assert "CAUTION: disables overheat fuel-cut" in bit["name"]
