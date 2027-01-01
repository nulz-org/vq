"""Unit and contract tests for Layer-0 ``patch-pack`` codec and offline generator."""

from __future__ import annotations

import ast
import copy
import json
from pathlib import Path

import pytest

from tools.mapkit import build_patch_pack
from tools.rom_builder import (
    EXPECTED_CHECKSUM_SCHEMA_COUNT,
    MAX_PATCH_PACK_BYTES,
    PATCH_PACK_FORMAT,
    PATCH_PACK_SCHEMA_VERSION,
    RomBuilderError,
    decode_fused_callsite_sites,
    decode_overlay_map_slot,
    expand_live_tuning_doc,
    extract_overlay_index_for_identify,
    extract_template_bundle,
    load_patch_pack,
    loads_patch_pack,
    validate_patch_pack_doc,
)

ROOT = Path(__file__).resolve().parents[2]
PATCH_PACK_PATH = ROOT / "defs" / "patch-pack.json"
FORBIDDEN_LAYER0_IMPORTS = frozenset({"tools", "romcore", "patches", "kb", "nulz_studio_sdk"})


def test_patch_pack_module_is_layer0_stdlib_only() -> None:
    src_path = ROOT / "tools" / "rom_builder" / "patch_pack.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".", 1)[0] not in FORBIDDEN_LAYER0_IMPORTS
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module is not None:
            assert node.module.split(".", 1)[0] not in FORBIDDEN_LAYER0_IMPORTS


def test_committed_patch_pack_validates_and_meets_size_and_coverage_contract() -> None:
    assert PATCH_PACK_PATH.is_file()
    raw = PATCH_PACK_PATH.read_bytes()
    assert 500 * 1024 <= len(raw) <= MAX_PATCH_PACK_BYTES, (
        f"unexpected patch-pack size: {len(raw)} B"
    )
    assert build_patch_pack.check_bundle_limits(raw, ROOT) == []

    pack = load_patch_pack(PATCH_PACK_PATH)
    expected_formatted = (
        json.dumps(pack, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode("utf-8")
    assert raw == expected_formatted, "defs/patch-pack.json must be pretty-printed (indent=2)"
    assert pack["schema_version"] == PATCH_PACK_SCHEMA_VERSION
    assert pack["pack_format"] == PATCH_PACK_FORMAT
    assert pack["pack_version"].startswith("v1-")

    # 33 qualified ECM layouts, 6gg0c explicitly deferred.
    assert len(pack["layouts"]) == 33
    assert "6gg0c" not in pack["layouts"]
    assert pack["deferred_layouts"] == {"6gg0c": "unqualified_1ux0e_image"}

    # All 36 checksum schemas embedded.
    assert len(pack["checksum_schemas"]) == EXPECTED_CHECKSUM_SCHEMA_COUNT

    # Embedded archetype template bundle decodes cleanly via Layer-0 relocator.
    bundle = extract_template_bundle(pack)
    assert len(bundle.templates) >= 65

    # Fused call-site tables cover all 15 fused SH7059 layouts with 39 groups each
    # (37 *.interp.csv kernels + 2 floor functions) and match 1me3b exact 619 sites.
    fused = pack["fused_live_tuning_callsites"]
    assert len(fused) == 15
    assert all(len(grps) == 39 for grps in fused.values())
    me3b_sites = [addr for grp in fused["1me3b"] for addr in decode_fused_callsite_sites(grp)]
    assert len(me3b_sites) == 619
    assert len(set(me3b_sites)) == 619

    # Address-independent overlay descriptors cover all 5 features including can_telemetry/CAN_CFG.
    # base_can_id is intentionally omitted from editable overlays so changes go through ROM Builder.
    ov = pack["overlay_descriptors"]
    assert set(ov["features"]) == {
        "map_switching",
        "launch_control",
        "can_telemetry",
        "rotational_idle",
        "live_tuning",
    }
    can_tables = [t for t in ov["shared_tables"] if t["feature_id"] == "can_telemetry"]
    assert {t["id"] for t in can_tables} == {
        "patch:can_telemetry:enabled",
        "patch:can_telemetry:tick_divisor",
    }
    assert "patch:can_telemetry:base_can_id" not in {t["id"] for t in ov["shared_tables"]}
    assert all("address" not in t and t["section_id"] == "CAN_CFG" for t in can_tables)

    # Compact map slots and live_tuning presets expand losslessly.
    ov_7mfk = ov["layouts"]["7mfk"]
    assert ov_7mfk["map_slots"]
    first_slot = decode_overlay_map_slot(ov_7mfk["map_slots"][0])
    assert first_slot["compare_base_table_id"]
    assert first_slot["section_id"] in {"MS_SLOTS", "MS_SLOTS_ALT"}
    expanded_lt = expand_live_tuning_doc(ov_7mfk["live_tuning"])
    assert expanded_lt["table_live_tuning"]
    assert expanded_lt["axis_live_tuning"]

    # Identify adapter exposes all 33 qualified layouts.
    ident_ov = extract_overlay_index_for_identify(pack)
    assert len(ident_ov["layouts"]) == 33


def test_patch_pack_validator_fails_closed_on_mutations() -> None:
    pack = load_patch_pack(PATCH_PACK_PATH)

    bad_schema = copy.deepcopy(pack)
    bad_schema["schema_version"] = 99
    with pytest.raises(RomBuilderError, match="schema_version"):
        validate_patch_pack_doc(bad_schema)

    bad_deferred = copy.deepcopy(pack)
    bad_deferred["layouts"]["6gg0c"] = copy.deepcopy(pack["layouts"]["7mfk"])
    bad_deferred["layouts"]["6gg0c"]["layout_id"] = "6gg0c"
    with pytest.raises(RomBuilderError, match="deferred layout"):
        validate_patch_pack_doc(bad_deferred)

    bad_addr = copy.deepcopy(pack)
    bad_addr["overlay_descriptors"]["shared_tables"][0]["address"] = 0x10000
    with pytest.raises(RomBuilderError, match="address-independent"):
        validate_patch_pack_doc(bad_addr)

    bad_can = copy.deepcopy(pack)
    bad_can["overlay_descriptors"]["shared_tables"] = [
        t
        for t in bad_can["overlay_descriptors"]["shared_tables"]
        if t["feature_id"] != "can_telemetry"
    ]
    with pytest.raises(RomBuilderError, match="can_telemetry/CAN_CFG"):
        validate_patch_pack_doc(bad_can)

    bad_cs = copy.deepcopy(pack)
    bad_cs["checksum_schemas"].pop(next(iter(bad_cs["checksum_schemas"])))
    with pytest.raises(RomBuilderError, match="checksum_schemas"):
        validate_patch_pack_doc(bad_cs)

    missing_cs_id = copy.deepcopy(pack)
    missing_cs_id["layouts"]["7mfk"].pop("checksum_layout_id")
    with pytest.raises(RomBuilderError, match="checksum_layout_id"):
        validate_patch_pack_doc(missing_cs_id)

    unknown_cs_id = copy.deepcopy(pack)
    unknown_cs_id["layouts"]["7mfk"]["checksum_layout_id"] = "nonexistent_schema"
    with pytest.raises(RomBuilderError, match="unknown checksum_layout_id"):
        validate_patch_pack_doc(unknown_cs_id)

    mismatched_cs_id = copy.deepcopy(pack)
    other_schema = next(
        k
        for k in mismatched_cs_id["checksum_schemas"]
        if k != mismatched_cs_id["layouts"]["7mfk"]["checksum_layout_id"]
    )
    mismatched_cs_id["layouts"]["7mfk"]["checksum_layout_id"] = other_schema
    with pytest.raises(RomBuilderError, match="differs from checksum_layout_by_rom"):
        validate_patch_pack_doc(mismatched_cs_id)

    missing_canon = copy.deepcopy(pack)
    missing_canon["layouts"]["7mfk"]["canonical_rom"] = "ZZ99Z"
    with pytest.raises(RomBuilderError, match="missing from roms"):
        validate_patch_pack_doc(missing_canon)

    with pytest.raises(RomBuilderError, match="invalid JSON"):
        loads_patch_pack(b"{broken json")

    # Non-positive delta in fused callsites fails closed.
    with pytest.raises(RomBuilderError, match="non-positive word delta"):
        decode_fused_callsite_sites(
            {"interp": 0x28000, "abi": "exp2d", "sites_wdelta": [0x21000, 0]}
        )


def test_build_patch_pack_cli_check_passes_offline() -> None:
    assert build_patch_pack.main(["--check"]) == 0
    raw = PATCH_PACK_PATH.read_bytes()
    doc = json.loads(raw.decode("utf-8"))
    # All 4 zero-table-free ICC ROMs are recorded under their layouts.
    icc_roms = {
        rom for lay in doc["layouts"].values() for rom in lay.get("can_telemetry_only_roms", ())
    }
    assert icc_roms == {"1BF2A", "1CA5A", "1CJ1A", "1CJ1B"}
