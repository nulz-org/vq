"""Tests for calibrator-oriented descriptions across all generated ROM definitions."""

from __future__ import annotations

from pathlib import Path

import pytest

from patches import rom_address_profiles
from tools.mapkit import calibrator_descriptions

ROOT = Path(__file__).resolve().parents[3]
DEFS = ROOT / "defs"


def test_catalog_loads_cleanly_and_passes_hygiene():
    catalog = calibrator_descriptions.load_catalog()
    assert len(catalog.tables) > 100
    assert len(catalog.switches) >= 5
    assert len(catalog.axes) > 50


@pytest.mark.parametrize(
    ("bad_text", "expected"),
    [
        ("Writes to 0xFFFF122A every 10 ms.", "hex address"),
        ("Reads ffff2466.bit6 on entry.", "RAM address"),
        ("Looked up by FUN_0004afdc.", "function symbol"),
        ("Reads ROM8[0x8a27] directly.", "raw ROM read"),
        ("Compare uint16[ffff10be] against threshold.", "raw RAM cast"),
        ("Uses the target-local operand at 0000a2ac.", "relocation boilerplate"),
    ],
)
def test_hygiene_gate_rejects_reverse_engineering_proof_tokens(bad_text, expected):
    violations = calibrator_descriptions.find_hygiene_violations(bad_text)
    assert any(expected in item for item in violations), violations


def test_every_json_table_parameter_and_axis_has_clean_calibrator_description():
    from romcore import rom_defs_pack

    pack = rom_defs_pack.load_resolved_pack(DEFS / "rom-defs")
    roms = list(pack.values())
    assert len(roms) > 0
    for rdef in roms:
        rid = rdef["rom_id"]["xmlid"]
        for tbl in rdef.get("tables") or []:
            tname = tbl["name"]
            tdesc = tbl.get("description") or ""
            assert tdesc.strip(), f"{rid}: {tname} has empty description"
            violations = calibrator_descriptions.find_hygiene_violations(tdesc)
            assert not violations, f"{rid}: {tname}: {violations} ({tdesc!r})"
            for axis_name in ("x_axis", "y_axis"):
                ax = tbl.get(axis_name)
                if ax is None:
                    continue
                aname = ax["name"]
                adesc = ax.get("description") or ""
                assert adesc.strip(), f"{rid}: {tname} {axis_name} ({aname}) has empty description"
                ax_violations = calibrator_descriptions.find_hygiene_violations(adesc)
                assert not ax_violations, f"{rid}: {tname} {axis_name} ({aname}): {ax_violations}"


def test_every_patch_overlay_table_and_axis_has_clean_calibrator_description():
    from romcore import rom_defs_pack

    from tools.rom_builder import patch_pack

    pp_dir = DEFS / "patch-pack"
    index_doc = patch_pack.load_patch_pack_index(pp_dir)
    expected_layouts = sorted(rom_address_profiles.load_layout_registry())
    assert sorted(index_doc["layouts"]) == expected_layouts
    assert len(expected_layouts) >= 31

    rom_pack = rom_defs_pack.load_resolved_pack(DEFS / "rom-defs")
    for lid, entry in sorted(index_doc["layouts"].items()):
        shard = patch_pack.load_patch_pack_shard(
            pp_dir / entry["file"],
            expected_layout_id=lid,
            index_doc=index_doc,
            verify_hash=True,
        )
        stock_by_id = {t["id"]: t for t in rom_pack[entry["canonical_rom"]]["tables"]}
        resolved_tables = patch_pack.materialize_overlay_tables(
            index_doc,
            shard["overlay_descriptor"],
            layout_id=lid,
            stock_tables_by_id=stock_by_id,
            resolve_addresses=True,
        )
        for tbl in resolved_tables:
            tname = tbl["name"]
            tdesc = tbl.get("description") or ""
            assert tdesc.strip(), f"{lid}: {tname} has empty description"
            violations = calibrator_descriptions.find_hygiene_violations(tdesc)
            assert not violations, f"{lid}: {tname}: {violations} ({tdesc!r})"
            for axis_name in ("x_axis", "y_axis"):
                ax = tbl.get(axis_name)
                if ax is None:
                    continue
                aname = ax["name"]
                adesc = ax.get("description") or ""
                assert adesc.strip(), f"{lid}: {tname} {axis_name} ({aname}) has empty description"
                ax_violations = calibrator_descriptions.find_hygiene_violations(adesc)
                assert not ax_violations, f"{lid}: {tname} {axis_name} ({aname}): {ax_violations}"
