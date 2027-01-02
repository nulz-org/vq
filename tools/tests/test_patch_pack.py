"""Unit and contract tests for Layer-0 sharded ``patch-pack`` codec and offline generator."""

from __future__ import annotations

import ast
import copy
import json
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from romcore import rom_defs_pack, rom_homology

from patches import layout_build_spec, runtime_targets
from tools.mapkit import build_patch_pack
from tools.rom_builder import (
    EXPECTED_CHECKSUM_SCHEMA_COUNT,
    MAX_PATCH_PACK_BYTES,
    MAX_PATCH_PACK_INDEX_BYTES,
    MAX_PATCH_PACK_SHARD_BYTES,
    PATCH_PACK_FORMAT,
    PATCH_PACK_INDEX_FILENAME,
    PATCH_PACK_INDEX_FORMAT,
    PATCH_PACK_SCHEMA_VERSION,
    PATCH_PACK_SHARD_FORMAT,
    BuildPlanError,
    BuildRequest,
    RollbackError,
    RomBuilderError,
    assemble_patch_pack_doc,
    build_layout_spec_from_patch_pack,
    build_rom,
    canonical_json_sha256,
    compute_patch_pack_version,
    decode_fused_callsite_sites,
    decode_overlay_map_slot,
    expand_live_tuning_doc,
    extract_overlay_index_for_identify,
    extract_template_bundle,
    load_patch_pack,
    load_patch_pack_index,
    load_patch_pack_shard,
    loads_patch_pack,
    loads_patch_pack_index,
    loads_patch_pack_shard,
    rollback_vqbh_with_spec,
    validate_patch_pack_doc,
    validate_patch_pack_index_doc,
    validate_patch_pack_shard_doc,
)

ROOT = Path(__file__).resolve().parents[2]
PATCH_PACK_DIR = ROOT / "defs" / "patch-pack"
LEGACY_MONOLITHIC_PATH = ROOT / "defs" / "patch-pack.json"
FORBIDDEN_LAYER0_IMPORTS = frozenset({"tools", "romcore", "patches", "kb", "nulz_studio_sdk"})


def test_patch_pack_module_is_layer0_stdlib_only_and_isolated_python_compatible() -> None:
    for fname in (
        "factory_flags.py",
        "patch_pack.py",
        "_patch_pack_validate.py",
        "_patch_pack_build_validate.py",
        "checksums.py",
        "codecs.py",
        "spec_loader.py",
        "verify.py",
        "_verify_compat.py",
        "_verify_features.py",
        "_vqbh_rollback.py",
        "__main__.py",
        "_cli_common.py",
        "_cli_ops.py",
        "_cli_devkit.py",
    ):
        src_path = ROOT / "tools" / "rom_builder" / fname
        tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".", 1)[0] not in FORBIDDEN_LAYER0_IMPORTS
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module is not None:
                assert node.module.split(".", 1)[0] not in FORBIDDEN_LAYER0_IMPORTS

    # Verify stdlib-only compatibility under ``python -I -S`` (no site-packages, no user site).
    probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "from rom_builder import checksums, codecs, factory_flags, patch_pack, "
                "spec_loader, verify; "
                "idx = patch_pack.load_patch_pack_index(sys.argv[2]); "
                "shard = patch_pack.load_patch_pack_shard("
                "f'{sys.argv[2]}/7mfk.json', expected_layout_id='7mfk', index_doc=idx); "
                "full = patch_pack.load_patch_pack(sys.argv[2]); "
                "spec = spec_loader.build_layout_spec_from_patch_pack('7mfk', idx, shard); "
                "assert idx['pack_version'] == full['pack_version']; "
                "assert len(idx['factory_config_layouts']) == 34; "
                "assert '6gg0c' in idx['factory_config_layouts']; "
                "assert callable(factory_flags.decode_factory_config); "
                "assert shard['layout_id'] == '7mfk'; "
                "assert spec.code_layout_id == '7mfk'; "
                "assert callable(codecs.recalculate_hitachi_checksums); "
                "assert callable(checksums.verify_checksum_layout); "
                "assert callable(verify.verify_rom_image); "
                "assert len(full['layouts']) == 33"
            ),
            str(ROOT / "tools"),
            str(PATCH_PACK_DIR),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr


def test_committed_patch_pack_validates_and_meets_size_and_coverage_contract() -> None:
    assert not LEGACY_MONOLITHIC_PATH.exists()
    assert PATCH_PACK_DIR.is_dir()
    index_path = PATCH_PACK_DIR / PATCH_PACK_INDEX_FILENAME
    assert index_path.is_file()

    all_files = sorted(PATCH_PACK_DIR.glob("*.json"))
    assert len(all_files) == 34  # index.json + 33 qualified layouts
    rendered_bytes: dict[str, bytes] = {}
    for path in all_files:
        raw_text = path.read_text(encoding="utf-8")
        assert raw_text.count("\n") > 1, f"{path} must be multi-line pretty-printed JSON"
        parsed = json.loads(raw_text)
        expected_text = json.dumps(parsed, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        assert raw_text == expected_text, f"{path} must be indent=2 sort_keys=True ASCII JSON"
        raw = raw_text.encode("utf-8")
        rendered_bytes[path.name] = raw
        if path.name == PATCH_PACK_INDEX_FILENAME:
            assert len(raw) <= MAX_PATCH_PACK_INDEX_BYTES
        else:
            assert len(raw) <= MAX_PATCH_PACK_SHARD_BYTES

    total_bytes = sum(len(b) for b in rendered_bytes.values())
    assert 500 * 1024 <= total_bytes <= MAX_PATCH_PACK_BYTES, (
        f"unexpected aggregate patch-pack size: {total_bytes} B"
    )
    assert build_patch_pack.check_bundle_limits(rendered_bytes, ROOT) == []

    index_doc = load_patch_pack_index(PATCH_PACK_DIR)
    assert index_doc["schema_version"] == PATCH_PACK_SCHEMA_VERSION
    assert index_doc["pack_format"] == PATCH_PACK_INDEX_FORMAT
    assert index_doc["pack_version"].startswith("v1-")
    assert len(index_doc["layouts"]) == 33

    pack = load_patch_pack(PATCH_PACK_DIR)
    assert pack == load_patch_pack(index_path)
    assert pack["schema_version"] == PATCH_PACK_SCHEMA_VERSION
    assert pack["pack_format"] == PATCH_PACK_FORMAT
    assert pack["pack_version"] == index_doc["pack_version"]
    assert pack["pack_version"] == compute_patch_pack_version(pack)

    # 33 qualified ECM layouts, 6gg0c explicitly deferred; factory_config_layouts covers all 34.
    assert len(pack["layouts"]) == 33
    assert "6gg0c" not in pack["layouts"]
    assert pack["deferred_layouts"] == {"6gg0c": "unqualified_1ux0e_image"}
    assert len(pack["factory_config_layouts"]) == 34
    assert "6gg0c" in pack["factory_config_layouts"]
    assert index_doc["factory_config_layouts"] == pack["factory_config_layouts"]

    # All 36 checksum schemas embedded.
    assert len(pack["checksum_schemas"]) == EXPECTED_CHECKSUM_SCHEMA_COUNT

    # Embedded archetype template bundle decodes cleanly via Layer-0 relocator.
    bundle = extract_template_bundle(pack)
    assert len(bundle.templates) >= 65
    assert extract_template_bundle(index_doc) == bundle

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
    can_tables = {t["id"]: t for t in ov["shared_tables"] if t["feature_id"] == "can_telemetry"}
    assert set(can_tables) == {
        "patch:can_telemetry:enabled",
        "patch:can_telemetry:tick_divisor",
    }
    assert "patch:can_telemetry:base_can_id" not in {t["id"] for t in ov["shared_tables"]}
    assert all("address" not in t and t["section_id"] == "CAN_CFG" for t in can_tables.values())

    can_en = can_tables["patch:can_telemetry:enabled"]
    assert can_en["type"] == "Switch"
    assert can_en["storage_type"] == "uint8"
    assert can_en["states"] == [
        {"name": "Disabled (Wait for START)", "data": "00"},
        {"name": "Enabled (Autostart)", "data": "01"},
    ]

    can_div = can_tables["patch:can_telemetry:tick_divisor"]
    assert can_div["type"] == "1D"
    assert can_div["storage_type"] == "uint8"
    assert can_div["scaling"] == {
        "units": "ticks",
        "expression": "x",
        "to_raw": "x",
        "format": "0",
        "fine": 1.0,
        "coarse": 5.0,
    }

    # Compact map slots and live_tuning presets expand losslessly.
    ov_7mfk = ov["layouts"]["7mfk"]
    assert ov_7mfk["map_slots"]
    first_slot = decode_overlay_map_slot(ov_7mfk["map_slots"][0])
    assert first_slot["compare_base_table_id"]
    assert first_slot["section_id"] in {"MS_SLOTS", "MS_SLOTS_ALT"}
    expanded_lt = expand_live_tuning_doc(ov_7mfk["live_tuning"])
    assert expanded_lt["table_live_tuning"]
    assert expanded_lt["axis_live_tuning"]

    # Identify adapter exposes all 33 qualified layouts identically from index or full pack.
    ident_ov_full = extract_overlay_index_for_identify(pack)
    ident_ov_idx = extract_overlay_index_for_identify(index_doc)
    assert len(ident_ov_full["layouts"]) == 33
    assert ident_ov_idx == ident_ov_full


def test_patch_pack_validator_fails_closed_on_mutations() -> None:
    pack = load_patch_pack(PATCH_PACK_DIR)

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

    bad_switch_legacy = copy.deepcopy(pack)
    for tbl in bad_switch_legacy["overlay_descriptors"]["shared_tables"]:
        if tbl["id"] == "patch:can_telemetry:enabled":
            tbl["states"] = [{"name": "Off", "value": 0}, {"name": "On", "value": 1}]
    with pytest.raises(RomBuilderError, match="unsupported switch state key"):
        validate_patch_pack_doc(bad_switch_legacy)

    bad_switch_len = copy.deepcopy(pack)
    for tbl in bad_switch_len["overlay_descriptors"]["shared_tables"]:
        if tbl["id"] == "patch:can_telemetry:enabled":
            tbl["states"] = [{"name": "Off", "data": "00 00"}, {"name": "On", "data": "00 01"}]
    with pytest.raises(RomBuilderError, match="switch state byte length"):
        validate_patch_pack_doc(bad_switch_len)

    bad_scaling_legacy = copy.deepcopy(pack)
    for tbl in bad_scaling_legacy["overlay_descriptors"]["shared_tables"]:
        if tbl["id"] == "patch:can_telemetry:tick_divisor":
            tbl["scaling"] = {
                "units": "ticks",
                "to_expr": "x",
                "from_expr": "x",
                "format": "%.0f",
                "increment": 1.0,
            }
    with pytest.raises(RomBuilderError, match="unsupported scaling key"):
        validate_patch_pack_doc(bad_scaling_legacy)

    bad_scaling_printf = copy.deepcopy(pack)
    for tbl in bad_scaling_printf["overlay_descriptors"]["shared_tables"]:
        if tbl["id"] == "patch:can_telemetry:tick_divisor":
            tbl["scaling"]["format"] = "%.0f"
    with pytest.raises(RomBuilderError, match="Studio DecimalFormat"):
        validate_patch_pack_doc(bad_scaling_printf)

    # Strict address-independence and Studio def_parsing parity on shared_tables.
    bad_segments = copy.deepcopy(pack)
    for tbl in bad_segments["overlay_descriptors"]["shared_tables"]:
        if tbl["id"] == "patch:can_telemetry:enabled":
            tbl["states"] = [{"name": "Off", "segments": [{"address": 0x12340, "data": "00"}]}]
    with pytest.raises(RomBuilderError, match="unsupported switch state key"):
        validate_patch_pack_doc(bad_segments)

    bad_bit_addr = copy.deepcopy(pack)
    for tbl in bad_bit_addr["overlay_descriptors"]["shared_tables"]:
        if tbl["type"] == "BitwiseSwitch":
            tbl["bits"][0]["address"] = 0x12340
            break
    with pytest.raises(RomBuilderError, match="unsupported bit key"):
        validate_patch_pack_doc(bad_bit_addr)

    bad_rom_axis = copy.deepcopy(pack)
    bad_rom_axis["overlay_descriptors"]["shared_tables"][0]["x_axis"] = {
        "kind": "rom",
        "address": 0x12340,
    }
    with pytest.raises(RomBuilderError, match="must be 'static'"):
        validate_patch_pack_doc(bad_rom_axis)

    bad_axis_missing_kind = copy.deepcopy(pack)
    bad_axis_missing_kind["overlay_descriptors"]["shared_tables"][0]["x_axis"] = {"name": "Axis"}
    with pytest.raises(RomBuilderError, match=r"x_axis\.kind"):
        validate_patch_pack_doc(bad_axis_missing_kind)

    bad_missing_name = copy.deepcopy(pack)
    bad_missing_name["overlay_descriptors"]["shared_tables"][0].pop("name")
    with pytest.raises(RomBuilderError, match=r"\.name"):
        validate_patch_pack_doc(bad_missing_name)

    bad_1d_size_y = copy.deepcopy(pack)
    for tbl in bad_1d_size_y["overlay_descriptors"]["shared_tables"]:
        if tbl["type"] == "1D":
            tbl["size_y"] = 2
            break
    with pytest.raises(RomBuilderError, match="must have size_y == 1"):
        validate_patch_pack_doc(bad_1d_size_y)

    bad_endian = copy.deepcopy(pack)
    bad_endian["overlay_descriptors"]["shared_tables"][0]["endian"] = "middle"
    with pytest.raises(RomBuilderError, match="unsupported endian"):
        validate_patch_pack_doc(bad_endian)

    bad_scalings_list = copy.deepcopy(pack)
    for tbl in bad_scalings_list["overlay_descriptors"]["shared_tables"]:
        if tbl["id"] == "patch:can_telemetry:tick_divisor":
            tbl["scalings"] = [{"units": "ticks", "to_expr": "x", "format": "%.0f"}]
    with pytest.raises(RomBuilderError, match="unsupported scaling key"):
        validate_patch_pack_doc(bad_scalings_list)

    bad_1d_states = copy.deepcopy(pack)
    for tbl in bad_1d_states["overlay_descriptors"]["shared_tables"]:
        if tbl["type"] == "1D":
            tbl["states"] = [{"name": "Off", "data": "00"}]
            break
    with pytest.raises(RomBuilderError, match="must not define states"):
        validate_patch_pack_doc(bad_1d_states)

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

    missing_mb = copy.deepcopy(pack)
    missing_mb["layouts"]["7mfk"].pop("hcan1_mailbox_table")
    with pytest.raises(RomBuilderError, match="hcan1_mailbox_table"):
        validate_patch_pack_doc(missing_mb)

    missing_wins = copy.deepcopy(pack)
    missing_wins["layouts"]["7mfk"].pop("free_rom_windows")
    with pytest.raises(RomBuilderError, match="free_rom_windows"):
        validate_patch_pack_doc(missing_wins)

    with pytest.raises(RomBuilderError, match="invalid JSON"):
        loads_patch_pack(b"{broken json")
    with pytest.raises(RomBuilderError, match="invalid JSON"):
        loads_patch_pack_index(b"{broken json")
    with pytest.raises(RomBuilderError, match="invalid JSON"):
        loads_patch_pack_shard(b"{broken json")

    # Non-positive delta in fused callsites fails closed (both legacy list and compact hex-CSV).
    with pytest.raises(RomBuilderError, match="non-positive word delta"):
        decode_fused_callsite_sites(
            {"interp": 0x28000, "abi": "exp2d", "sites_wdelta": [0x21000, 0]}
        )
    with pytest.raises(RomBuilderError, match="non-positive word delta"):
        decode_fused_callsite_sites({"interp": 0x28000, "abi": "exp2d", "sites_wdelta": "21000,0"})
    assert decode_fused_callsite_sites(
        {"interp": 0x28000, "abi": "exp2d", "sites_wdelta": "21000,1,a"}
    ) == (0x21000, 0x21004, 0x2102C)

    # Checksum schema domains must be non-empty and well-formed.
    bad_cs_domains = copy.deepcopy(pack)
    bad_cs_domains["checksum_schemas"]["sh7058_7mfkavn86"]["sum16"] = []
    with pytest.raises(RomBuilderError, match="non-empty sum16 and runtime32"):
        validate_patch_pack_doc(bad_cs_domains)

    # CAN telemetry manifest is mandatory under feature_graph.
    bad_can_manifest = copy.deepcopy(pack)
    bad_can_manifest["feature_graph"].pop("can_telemetry_manifest")
    with pytest.raises(RomBuilderError, match="can_telemetry_manifest"):
        validate_patch_pack_doc(bad_can_manifest)

    # Tampered build_spec fails closed.
    bad_bspec = copy.deepcopy(pack)
    bad_bspec["layouts"]["7mfk"]["runtime_spec"]["build_spec"]["static_hooks"] = ["bad_entry"]
    with pytest.raises(RomBuilderError, match="static_hooks"):
        validate_patch_pack_doc(bad_bspec)

    # Unknown hardware_verified_features fails closed.
    bad_hw = copy.deepcopy(pack)
    bad_hw["layouts"]["7mfk"]["hardware_verified_features"] = ["nonexistent_feature"]
    with pytest.raises(RomBuilderError, match="hardware_verified_features"):
        validate_patch_pack_doc(bad_hw)


def test_sharded_patch_pack_cross_references_hashes_and_layout_isolation() -> None:
    index_doc = load_patch_pack_index(PATCH_PACK_DIR)
    shard_7mfk = load_patch_pack_shard(
        PATCH_PACK_DIR / "7mfk.json", expected_layout_id="7mfk", index_doc=index_doc
    )
    assert shard_7mfk["pack_format"] == PATCH_PACK_SHARD_FORMAT
    assert canonical_json_sha256(shard_7mfk) == index_doc["layouts"]["7mfk"]["shard_sha256"]

    # Index rejects path traversal or mismatched shard filename.
    bad_file_idx = copy.deepcopy(index_doc)
    bad_file_idx["layouts"]["7mfk"]["file"] = "../7mfk.json"
    with pytest.raises(RomBuilderError, match="invalid shard filename"):
        validate_patch_pack_index_doc(bad_file_idx)

    wrong_file_idx = copy.deepcopy(index_doc)
    wrong_file_idx["layouts"]["7mfk"]["file"] = "other.json"
    with pytest.raises(RomBuilderError, match="must match '7mfk.json'"):
        validate_patch_pack_index_doc(wrong_file_idx)

    # Index rejects embedded shard-only runtime_spec or overlay layouts.
    bloated_idx = copy.deepcopy(index_doc)
    bloated_idx["layouts"]["7mfk"]["runtime_spec"] = {}
    with pytest.raises(RomBuilderError, match="sharded index must not embed"):
        validate_patch_pack_index_doc(bloated_idx)

    bloated_ov_idx = copy.deepcopy(index_doc)
    bloated_ov_idx["overlay_descriptors"]["layouts"] = {}
    with pytest.raises(RomBuilderError, match="must not embed layouts"):
        validate_patch_pack_index_doc(bloated_ov_idx)

    # Shard rejects layout_id mismatch, tampered hash, and index cross-ref drift.
    with pytest.raises(RomBuilderError, match="does not match expected"):
        validate_patch_pack_shard_doc(shard_7mfk, expected_layout_id="1me3b", index_doc=index_doc)

    tampered_shard = copy.deepcopy(shard_7mfk)
    tampered_shard["hcan1_mailbox_table"]["mailbox_record_count"] += 1
    with pytest.raises(RomBuilderError, match="shard_sha256 mismatch"):
        validate_patch_pack_shard_doc(
            tampered_shard, expected_layout_id="7mfk", index_doc=index_doc, verify_hash=True
        )

    drifted_secs = copy.deepcopy(shard_7mfk)
    drifted_secs["overlay_descriptor"]["sections"]["MS_CFG"]["base"] += 4
    with pytest.raises(RomBuilderError, match="overlay_descriptor.sections differs"):
        validate_patch_pack_shard_doc(
            drifted_secs, expected_layout_id="7mfk", index_doc=index_doc, verify_hash=False
        )

    missing_rspec = copy.deepcopy(shard_7mfk)
    missing_rspec.pop("runtime_spec")
    with pytest.raises(RomBuilderError, match="ready layout '7mfk' requires runtime_spec"):
        validate_patch_pack_shard_doc(
            missing_rspec, expected_layout_id="7mfk", index_doc=index_doc, verify_hash=False
        )

    # Assembly rejects missing shard and mismatched pack_version.
    all_shards = {
        lid: load_patch_pack_shard(
            PATCH_PACK_DIR / f"{lid}.json", expected_layout_id=lid, index_doc=index_doc
        )
        for lid in index_doc["layouts"]
    }
    incomplete = {k: v for k, v in all_shards.items() if k != "7mfk"}
    with pytest.raises(RomBuilderError, match="shard layout set mismatch"):
        assemble_patch_pack_doc(index_doc, incomplete)

    bad_ver_idx = copy.deepcopy(index_doc)
    bad_ver_idx["pack_version"] = "v1-000000000000"
    with pytest.raises(RomBuilderError, match="pack_version mismatch"):
        assemble_patch_pack_doc(bad_ver_idx, all_shards, verify_hashes=True)

    # Single-layout edit isolation: modifying 7mfk touches ONLY index.json and 7mfk.json.
    doc = load_patch_pack(PATCH_PACK_DIR)
    files_v1 = build_patch_pack.shard_patch_pack_doc(doc)
    doc_v2 = copy.deepcopy(doc)
    doc_v2["layouts"]["7mfk"]["free_ram_windows"][0]["name"] = "edited_window"
    doc_v2["pack_version"] = compute_patch_pack_version(doc_v2)
    files_v2 = build_patch_pack.shard_patch_pack_doc(doc_v2)
    changed = sorted(name for name in files_v2 if files_v2[name] != files_v1.get(name))
    assert changed == ["7mfk.json", "index.json"]


def test_build_patch_pack_cli_check_passes_offline() -> None:
    assert not (ROOT / "defs" / "patch-overlays").exists()
    assert build_patch_pack.main(["--check"]) == 0
    doc = load_patch_pack(PATCH_PACK_DIR)
    # All 4 zero-table-free ICC ROMs are recorded under their layouts.
    icc_roms = {
        rom for lay in doc["layouts"].values() for rom in lay.get("can_telemetry_only_roms", ())
    }
    assert icc_roms == {"1BF2A", "1CA5A", "1CJ1A", "1CJ1B"}


def test_flash_window_literal_exclusion_invariant_fails_closed() -> None:
    doc = load_patch_pack(PATCH_PACK_DIR)
    # Subset check across layouts carrying exclusions and machine-verified allowlist proofs.
    audited_ids = ("1me3b", "1nd", "jk71b", "jk75c", "7mfk", "jk00c", "jk00d")
    subset = {lid: copy.deepcopy(doc["layouts"][lid]) for lid in audited_ids}
    assert build_patch_pack.check_declared_flash_window_literal_exclusions(subset, root=ROOT) == []

    # Removing an exclusion on an explicitly-excluded layout fails closed.
    for lid, expected_hex in (
        ("1nd", "0x1312d0"),
        ("7mfk", "0x0f4240"),
        ("jk00c", "0x0fb61c"),
    ):
        mutated = {lid: copy.deepcopy(doc["layouts"][lid])}
        mutated[lid]["free_rom_windows"][0].pop("exclusions", None)
        failures = build_patch_pack.check_declared_flash_window_literal_exclusions(
            mutated, root=ROOT
        )
        assert failures, f"{lid}: expected uncovered stock literal failure"
        assert any(expected_hex in msg for msg in failures), failures

    # Clearing the allowlist fails closed on layouts relying on instruction-verified proofs.
    for lid, expected_hex in (
        ("1me3b", "0x13ffec"),
        ("1me3b", "0x140104"),
        ("jk71b", "0x01e30c"),
        ("jk75c", "0x01e30c"),
    ):
        failures = build_patch_pack.check_declared_flash_window_literal_exclusions(
            {lid: copy.deepcopy(doc["layouts"][lid])},
            root=ROOT,
            allowlist={},
        )
        assert any(expected_hex in msg for msg in failures), (lid, expected_hex, failures)

    # Incomplete or bogus load_sites in an allowlist proof fail closed against actual ROM bytes.
    incomplete_proof = build_patch_pack.SafeFlashLiteralProof(
        layout_id="jk75c",
        value=0x0001E30C,
        load_sites=(0x0D92A2,),
        proof="Missing second mov.l site 0x0D93AE.",
    )
    incomplete_failures = build_patch_pack.check_declared_flash_window_literal_exclusions(
        {"jk75c": copy.deepcopy(doc["layouts"]["jk75c"])},
        root=ROOT,
        allowlist={("jk75c", 0x0001E30C): incomplete_proof},
    )
    assert any("load_sites" in msg for msg in incomplete_failures), incomplete_failures

    # Malformed allowlist entry fails closed.
    bad_proof = build_patch_pack.SafeFlashLiteralProof(
        layout_id="jk75c",
        value=0x0001E30C,
        load_sites=(),
        proof="",
    )
    bad_failures = build_patch_pack.check_declared_flash_window_literal_exclusions(
        {"jk75c": copy.deepcopy(doc["layouts"]["jk75c"])},
        root=ROOT,
        allowlist={("jk75c", 0x0001E30C): bad_proof},
    )
    assert len(bad_failures) >= 2


def test_fused_hooks_from_callsites_and_rollback_invariant2_parity() -> None:
    index_doc = load_patch_pack_index(PATCH_PACK_DIR)
    bundle = extract_template_bundle(index_doc)

    # Compact fused_hooks_from_callsites expands identically to Python LayoutBuildSpec.
    shard_1me3b = load_patch_pack_shard(
        PATCH_PACK_DIR / "1me3b.json", expected_layout_id="1me3b", index_doc=index_doc
    )
    bspec_1me3b = shard_1me3b["runtime_spec"]["build_spec"]
    assert bspec_1me3b.get("fused_hooks_from_callsites") is True
    assert all(
        isinstance(g["sites_wdelta"], str) for g in shard_1me3b["fused_live_tuning_callsites"]
    )
    spec_py = layout_build_spec.build_layout_spec("1ME3B")
    spec_pp = build_layout_spec_from_patch_pack("1me3b", index_doc, shard_1me3b)
    assert (
        spec_pp.static_hooks_by_feature["live_tuning"]
        == spec_py.static_hooks_by_feature["live_tuning"]
    )
    assert dict(spec_pp.hook_stock_by_address) == dict(spec_py.hook_stock_by_address)
    assert dict(spec_pp.hook_kinds_by_address) == dict(spec_py.hook_kinds_by_address)

    # Tampering a flash_ptr hook to point into RAM fails Invariant 2 rollback on both specs.
    stock = rom_homology.load_image("1ME3B").data
    built = build_rom(stock, spec_pp, bundle, BuildRequest(features=("live_tuning",)))
    assert rollback_vqbh_with_spec(built.data, spec_pp).data == stock
    assert rollback_vqbh_with_spec(built.data, spec_py).data == stock

    flash_hook = next(
        h
        for h in spec_pp.static_hooks_by_feature["live_tuning"]
        if h.target_space == "flash"
        and h.only_when_feature_present is None
        and h.only_when_feature_absent is None
    )
    tampered = bytearray(built.data)
    ram_addr = built.plan.ram_plan.addr("lt_scalar_shadow")
    tampered[flash_hook.address : flash_hook.address + 4] = ram_addr.to_bytes(4, "big")
    for spec in (spec_py, spec_pp):
        with pytest.raises(RollbackError, match=r"expected kinds=\['flash_ptr'\]"):
            rollback_vqbh_with_spec(bytes(tampered), spec)


def test_all_33_patch_pack_layouts_live_tuning_parity_and_invariant2_typed_hooks() -> None:
    """Verify LT patch-pack parity across all 33 layouts plus ram_ptr & flash_ptr rollback gates."""
    index_doc = load_patch_pack_index(PATCH_PACK_DIR)
    bundle = extract_template_bundle(index_doc)
    assert len(index_doc["layouts"]) == 33

    shards_by_id: dict[str, dict[str, object]] = {}
    for lid in sorted(index_doc["layouts"]):
        shard = load_patch_pack_shard(
            PATCH_PACK_DIR / f"{lid}.json", expected_layout_id=lid, index_doc=index_doc
        )
        shards_by_id[lid] = shard
        spec_pp = build_layout_spec_from_patch_pack(lid, index_doc, shard)
        spec_py = layout_build_spec.build_layout_spec(lid)
        if lid == "1cj1b":
            assert "live_tuning" not in index_doc["layouts"][lid]["supported_features"]
            assert "live_tuning" not in shard["overlay_descriptor"]
            assert spec_pp.capabilities["live_tuning"].supported is False
            assert spec_py.capabilities["live_tuning"].supported is False
            continue
        assert "live_tuning" in index_doc["layouts"][lid]["supported_features"], lid
        expanded_lt = expand_live_tuning_doc(shard["overlay_descriptor"]["live_tuning"])
        assert expanded_lt["table_live_tuning"], lid
        assert expanded_lt["axis_live_tuning"], lid

        assert (
            spec_pp.static_hooks_by_feature["live_tuning"]
            == spec_py.static_hooks_by_feature["live_tuning"]
        ), lid
        assert dict(spec_pp.hook_stock_by_address) == dict(spec_py.hook_stock_by_address), lid
        assert dict(spec_pp.hook_kinds_by_address) == dict(spec_py.hook_kinds_by_address), lid
        assert dict(spec_pp.mscf_lt_target_offsets) == dict(spec_py.mscf_lt_target_offsets), lid
        assert spec_pp.lt_pool_size == spec_py.lt_pool_size, lid

    # Invariant 2 ram_ptr rejection: 1my2a s1-1 scalar hook tampered to a flash address.
    spec_pp_1my2a = build_layout_spec_from_patch_pack("1my2a", index_doc, shards_by_id["1my2a"])
    spec_py_1my2a = layout_build_spec.build_layout_spec("1MY2A")
    stock_1my2a = rom_homology.load_image("1MY2A").data
    built_1my2a = build_rom(
        stock_1my2a, spec_pp_1my2a, bundle, BuildRequest(features=("live_tuning",))
    )
    assert rollback_vqbh_with_spec(built_1my2a.data, spec_pp_1my2a).data == stock_1my2a
    assert rollback_vqbh_with_spec(built_1my2a.data, spec_py_1my2a).data == stock_1my2a

    s1_m1_hook = next(
        h
        for h in spec_pp_1my2a.static_hooks_by_feature["live_tuning"]
        if h.key.startswith("scalar_1_m1_") and h.target_space == "ram"
    )
    tampered_ram = bytearray(built_1my2a.data)
    flash_addr = built_1my2a.plan.flash_plan.addr("lt_hooks")
    tampered_ram[s1_m1_hook.address : s1_m1_hook.address + 4] = flash_addr.to_bytes(4, "big")
    for spec in (spec_py_1my2a, spec_pp_1my2a):
        with pytest.raises(RollbackError, match=r"expected kinds=\['ram_ptr'\]"):
            rollback_vqbh_with_spec(bytes(tampered_ram), spec)

    # Invariant 2 flash_ptr rejection: 1nd imp2d_inline hook tampered to a RAM address.
    spec_pp_1nd = build_layout_spec_from_patch_pack("1nd", index_doc, shards_by_id["1nd"])
    spec_py_1nd = layout_build_spec.build_layout_spec("1ND0A")
    stock_1nd = rom_homology.load_image("1ND0A").data
    built_1nd = build_rom(stock_1nd, spec_pp_1nd, bundle, BuildRequest(features=("live_tuning",)))
    assert rollback_vqbh_with_spec(built_1nd.data, spec_pp_1nd).data == stock_1nd
    assert rollback_vqbh_with_spec(built_1nd.data, spec_py_1nd).data == stock_1nd

    imp2d_hook = next(
        h
        for h in spec_pp_1nd.static_hooks_by_feature["live_tuning"]
        if h.target_unit_key == "lt_hooks" and h.target_offset == 0x270
    )
    tampered_flash = bytearray(built_1nd.data)
    ram_addr = built_1nd.plan.ram_plan.addr("lt_scalar_shadow")
    tampered_flash[imp2d_hook.address : imp2d_hook.address + 4] = ram_addr.to_bytes(4, "big")
    for spec in (spec_py_1nd, spec_pp_1nd):
        with pytest.raises(RollbackError, match=r"expected kinds=\['flash_ptr'\]"):
            rollback_vqbh_with_spec(bytes(tampered_flash), spec)


def test_patch_pack_non_limiter_map_families_in_table_live_tuning_and_kb_matrix_parity() -> None:
    """Verify every non-limiter map family slot is live-tunable and KB/matrix/pack agree."""
    index_doc = load_patch_pack_index(PATCH_PACK_DIR)
    kb_lt = tomllib.loads(
        (ROOT / "kb" / "feature" / "live_tuning.toml").read_text(encoding="utf-8")
    )
    kb_status_by_layout = {str(t["layout"]): str(t["status"]) for t in kb_lt["target"]}
    assert set(kb_status_by_layout) == set(index_doc["layouts"])
    assert sum(1 for s in kb_status_by_layout.values() if s == "supported") == 32
    assert kb_status_by_layout["1cj1b"] == "unsupported"

    matrix_text = (ROOT / "rom-images" / "support-matrix.md").read_text(encoding="utf-8")
    matrix_lt_status: dict[str, str] = {}
    for line in matrix_text.splitlines():
        if not line.startswith("| `"):
            continue
        cols = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cols) >= 9:
            matrix_lt_status[cols[0].strip("`")] = cols[7]

    limiter_keys = frozenset(
        {
            "rev_limit_fuel_cut",
            "rev_limit_throttle_cut",
            "rev_limit_fuel_cut_caps",
            "rev_limit_fuel_cut_curves",
        }
    )
    removed_rspec_keys = frozenset(
        {
            "map_families",
            "map_hooks",
            "map_symbols",
            "can_hooks",
            "can_symbols",
            "cruise_free",
            "eeprom_persistence",
        }
    )
    rom_defs = rom_defs_pack.load_resolved_pack(ROOT / "defs" / "rom-defs")
    checked_pool2_tables = 0
    for lid in sorted(index_doc["layouts"]):
        expected_supported = kb_status_by_layout[lid] == "supported"
        assert matrix_lt_status.get(lid) == kb_status_by_layout[lid], lid
        spec_py = layout_build_spec.build_layout_spec(lid)
        assert spec_py.capabilities["live_tuning"].supported is expected_supported, lid
        assert ("live_tuning" in index_doc["layouts"][lid]["supported_features"]) is (
            expected_supported
        ), lid

        shard = load_patch_pack_shard(
            PATCH_PACK_DIR / f"{lid}.json", expected_layout_id=lid, index_doc=index_doc
        )
        assert removed_rspec_keys.isdisjoint(shard["runtime_spec"]), lid
        slots = shard["overlay_descriptor"]["map_slots"]
        assert slots and all(isinstance(item, str) for item in slots), lid

        if not expected_supported:
            continue

        expanded_lt = expand_live_tuning_doc(shard["overlay_descriptor"]["live_tuning"])
        tlt = expanded_lt["table_live_tuning"]
        target = runtime_targets.load_layout_target(lid)
        rom_def = rom_defs[target.rom]
        stock_id_by_addr = {
            int(t["address"]): str(t["id"]) for t in rom_def["tables"] if "address" in t
        }
        slot_id_by_base_and_num: dict[tuple[str, int], str] = {}
        for raw_slot in slots:
            dec = decode_overlay_map_slot(raw_slot)
            for num in (2, 3, 4, 5):
                if f":slot{num}:" in dec["id"]:
                    slot_id_by_base_and_num[(dec["compare_base_table_id"], num)] = dec["id"]
                    break

        for family in target.map_layout.families:
            if family.key in limiter_keys:
                continue
            base_tid = stock_id_by_addr.get(family.canonical_address)
            assert base_tid is not None, (lid, family.key)
            assert base_tid in tlt, (lid, family.key, base_tid)
            if family.adapter == "idle_ignition_pool_2_adapter" and lid in (
                "1nd",
                "jk71b",
                "jk75c",
                "jk78c",
            ):
                checked_pool2_tables += 1
            for slot_num in (2, 3, 4, 5):
                slot_tid = slot_id_by_base_and_num.get((base_tid, slot_num))
                assert slot_tid is not None and slot_tid in tlt, (lid, family.key, slot_num)
                if family.adapter == "idle_ignition_pool_2_adapter" and lid in (
                    "1nd",
                    "jk71b",
                    "jk75c",
                    "jk78c",
                ):
                    checked_pool2_tables += 1
    assert checked_pool2_tables == 20


def test_fused_callsite_cross_validation_and_map_slot_legacy_decoder_compat() -> None:
    """Verify spec_loader rejects LT_FUSED_* drift & _noms collisions and decodes all slot forms."""
    index_doc = load_patch_pack_index(PATCH_PACK_DIR)
    shard = load_patch_pack_shard(
        PATCH_PACK_DIR / "1me3b.json", expected_layout_id="1me3b", index_doc=index_doc
    )

    # 1. Mismatch between fused_live_tuning_callsites[0].interp and LT_FUSED_EXP2D_0 fails closed.
    bad_sym = copy.deepcopy(shard)
    bad_sym["runtime_spec"]["build_spec"]["lt_stock_symbols_layered"]["LT_FUSED_EXP2D_0"] += 4
    with pytest.raises(BuildPlanError, match="LT_FUSED_EXP2D_0 mismatch"):
        build_layout_spec_from_patch_pack("1me3b", index_doc, bad_sym)

    bad_standalone = copy.deepcopy(shard)
    bad_standalone["runtime_spec"]["build_spec"]["lt_stock_symbols_standalone"].pop(
        "LT_FUSED_EXP2D_0"
    )
    with pytest.raises(BuildPlanError, match="LT_FUSED_EXP2D_0 missing"):
        build_layout_spec_from_patch_pack("1me3b", index_doc, bad_standalone)

    # 2. Collision between a fused callsite and a conditional _noms hook fails closed.
    bad_coll = copy.deepcopy(shard)
    lt_hooks = bad_coll["runtime_spec"]["build_spec"]["static_hooks"]["live_tuning"]
    noms_entry = next(h for h in lt_hooks if isinstance(h, str) and "_noms|" in h)
    noms_addr = int(noms_entry.split("|")[1], 16)
    bad_coll["fused_live_tuning_callsites"][0]["sites_wdelta"] = f"{noms_addr:x}"
    with pytest.raises(BuildPlanError, match="duplicate fused live_tuning hook address"):
        build_layout_spec_from_patch_pack("1me3b", index_doc, bad_coll)

    # 3. decode_overlay_map_slot accepts pipe-string, legacy list, and legacy dict identically.
    raw_pipe = shard["overlay_descriptor"]["map_slots"][0]
    assert isinstance(raw_pipe, str)
    dec_pipe = decode_overlay_map_slot(raw_pipe)
    dec_list = decode_overlay_map_slot(
        [
            dec_pipe["id"],
            dec_pipe["name"],
            dec_pipe["compare_base_table_id"],
            dec_pipe["section_id"],
            dec_pipe["offset"],
        ]
    )
    dec_dict = decode_overlay_map_slot(dict(dec_pipe))
    assert dec_pipe == dec_list == dec_dict
