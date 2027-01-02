"""Contract tests for ROM vehicle/trim metadata, Layer-0 factory flags, and inspect()."""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from romcore import rom_defs_pack, rom_homology

from tools.mapkit import build_rom_defs_sharding, definition_targets, factory_switches
from tools.nulz_vq_plugin import build_plugin_zip, rom_builder_meta
from tools.nulz_vq_plugin.data_pack import discover_default_data_pack, load_data_pack_from_zip
from tools.nulz_vq_plugin.plugin import create_plugin
from tools.rom_builder import (
    BuildRequest,
    FactoryFlagAddresses,
    RomBuilderError,
    build_layout_spec_from_patch_pack,
    build_rom,
    catalog_from_dicts,
    decode_factory_config,
    decode_factory_config_for_layout,
    extract_overlay_index_for_identify,
    extract_template_bundle,
    load_patch_pack_index,
    load_patch_pack_shard,
    validate_factory_config_layouts,
)

ROOT = Path(__file__).resolve().parents[2]
ROM_DEFS_DIR = ROOT / "defs" / "rom-defs"
PATCH_PACK_DIR = ROOT / "defs" / "patch-pack"
_TRAILING_YEAR_RE = re.compile(r"\((20\d{2}(?:-\d{2,4})?)\)\s*$")


@dataclass(frozen=True)
class _Sdk17Vehicle:
    make: str = ""
    model: str = ""
    submodel: str = ""
    trim: str = ""
    year: str = ""
    market: str = ""
    family: str = ""
    engine: str = ""
    transmission: str = ""
    drivetrain: str = ""
    mcu: str = ""
    case_id: str = ""
    ecu_id: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _Sdk17Flag:
    key: str
    label: str
    value: str
    enabled: bool | None = None
    summary: str = ""
    address: int | None = None
    raw_value: int | None = None
    source: str = "image_bytes"
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _Sdk17InspectionStub:
    vehicle: _Sdk17Vehicle | None = None
    factory_config: tuple[_Sdk17Flag, ...] = ()
    target_vehicle: _Sdk17Vehicle | None = None
    target_factory_config: tuple[_Sdk17Flag, ...] = ()


@pytest.fixture(scope="module")
def stock_images() -> dict[str, rom_homology.Image]:
    return rom_homology.load_images()


@pytest.fixture(scope="module")
def patch_pack_index() -> dict[str, Any]:
    return load_patch_pack_index(PATCH_PACK_DIR)


@pytest.fixture(scope="module")
def rom_defs_resolved() -> dict[str, dict[str, Any]]:
    return {k: dict(v) for k, v in rom_defs_pack.load_resolved_pack(ROM_DEFS_DIR).items()}


def _stamp_embedded_id(buf: bytearray, rom_id: str) -> None:
    stamp = f"1{rom_id.upper()}00000".encode("ascii")
    buf[0x008204:0x00820F] = stamp
    buf[0x00820F:0x00821A] = stamp


def test_all_187_ecm_rom_defs_and_34_code_layouts_carry_enriched_metadata(
    rom_defs_resolved: dict[str, dict[str, Any]],
) -> None:
    identities = definition_targets.load_identities()
    assert len(identities) == 187

    rom_to_layout = build_rom_defs_sharding.load_rom_layout_map(module="ecm")
    fc_layouts = factory_switches.build_factory_config_layouts_map()
    assert len(fc_layouts) == 34

    year_count = 0
    trim_count = 0
    for rom, ident in identities.items():
        lid = rom_to_layout[rom]
        entry = rom_defs_resolved[rom]
        rid = entry["rom_id"]
        assert not _TRAILING_YEAR_RE.search(rid["model"]), (rom, rid["model"])
        assert rid["engine"] == ident["submodel"]
        assert rid["family"] == build_rom_defs_sharding.LAYOUT_PLATFORM_FAMILIES[lid]
        assert rid["transmission_gears"] == ident["transmission_gears"]
        assert rid["drivetrain"] == ident["drivetrain"]
        assert rid["cruise"] == ident["cruise"]
        if "years" in ident:
            assert rid["year"] == ident["years"]
            year_count += 1
        else:
            assert "year" not in rid
        if "trim" in ident:
            assert rid["trim"] == ident["trim"]
            trim_count += 1
        else:
            assert "trim" not in rid

        opts = rid["factory_options"]
        assert opts["vdc"] is ident["vdc"]
        assert opts["knock_sensor"] in ("Single-bank", "Dual-bank")
        assert opts["obd"] in ("OBD-II / CARB", "EOBD / Mode 07", "Basic OBD")
        if "asl_option_flags" in fc_layouts[lid]:
            assert opts["asl"] is ident["asl"]
        else:
            assert "asl" not in opts
        if "syncrev_option_flags" in fc_layouts[lid]:
            assert opts["syncrev"] is ident["syncrev"]
        else:
            assert "syncrev" not in opts

    assert year_count >= 150
    assert trim_count >= 60

    dp = discover_default_data_pack()
    idx = dp.load_rom_defs_index()
    assert idx is not None
    code_layouts = idx["code_layouts"]
    assert len(code_layouts) == 34
    for cl in code_layouts:
        lid = cl["code_layout_id"]
        assert cl["platform_family"] == build_rom_defs_sharding.LAYOUT_PLATFORM_FAMILIES[lid]
        assert isinstance(cl["engines"], list) and cl["engines"]
        if lid == "7mfk":
            assert cl["engines"] == ["VQ25HR", "VQ35HR"]
        else:
            assert len(cl["engines"]) == 1


def test_layer0_factory_flags_decode_all_187_active_roms_and_34_layouts(
    stock_images: dict[str, rom_homology.Image],
    patch_pack_index: dict[str, Any],
) -> None:
    fc_layouts = patch_pack_index["factory_config_layouts"]
    assert len(fc_layouts) == 34
    assert "6gg0c" in fc_layouts

    identities = definition_targets.load_identities()
    rom_to_layout = build_rom_defs_sharding.load_rom_layout_map(module="ecm")
    for rom, ident in identities.items():
        lid = rom_to_layout[rom]
        decoded = decode_factory_config_for_layout(stock_images[rom].data, lid, patch_pack_index)
        assert decoded is not None
        expected_tr = "MT" if ident["transmission_gears"] == "6MT" else "AT"
        assert decoded.transmission == expected_tr, rom
        assert decoded.drivetrain == ident["drivetrain"], rom
        assert decoded.vdc_enabled is ident["vdc"], rom
        assert decoded.cruise == ident["cruise"], rom
        assert decoded.knock_dual_bank is (ident["submodel"] != "VQ25HR"), rom
        assert decoded.obd in ("OBD-II / CARB", "EOBD / Mode 07", "Basic OBD"), rom
        assert decoded.asl_enabled is ident.get("asl"), rom
        assert decoded.syncrev_enabled is ident.get("syncrev"), rom
        assert len({f.key for f in decoded.flags}) == len(decoded.flags)
        assert len({f.key for f in decoded.all_flags}) == len(decoded.all_flags)


@pytest.mark.parametrize(
    ("rom", "lid", "expected"),
    [
        (
            "JK08A",
            "7mfk",
            ("AT", "4WD", True, "Early ICC", False, "Basic OBD", None, None),
        ),
        (
            "JK03A",
            "7mfk",
            ("AT", "2WD", False, "None", False, "Basic OBD", None, None),
        ),
        (
            "JK00A",
            "7mfk",
            ("AT", "2WD", True, "None", True, "Basic OBD", None, None),
        ),
        (
            "1BF2A",
            "1bf0a",
            ("AT", "4WD", True, "Modern ICC", True, "EOBD / Mode 07", None, None),
        ),
        (
            "1NH0C",
            "1nh0c",
            ("AT", "2WD", True, "ASCD", False, "EOBD / Mode 07", True, None),
        ),
        (
            "1ME3B",
            "1me3b",
            ("AT", "2WD", True, "Modern ICC", True, "EOBD / Mode 07", False, False),
        ),
        (
            "1PN5A",
            "1pn5a",
            ("AT", "4WD", True, "ASCD", True, "EOBD / Mode 07", True, False),
        ),
        (
            "1A45B",
            "1pn5a",
            ("MT", "2WD", True, "ASCD", True, "OBD-II / CARB", False, True),
        ),
        (
            "JU66B",
            "1nd",
            ("AT", "4WD", True, "Modern ICC", True, "EOBD / Mode 07", True, False),
        ),
        (
            "6GG4C",
            "6gg0c",
            ("MT", "2WD", True, "ASCD", True, "OBD-II / CARB", False, True),
        ),
    ],
)
def test_layer0_factory_flags_spot_profiles(
    stock_images: dict[str, rom_homology.Image],
    patch_pack_index: dict[str, Any],
    rom: str,
    lid: str,
    expected: tuple[str, str, bool, str, bool, str, bool | None, bool | None],
) -> None:
    decoded = decode_factory_config_for_layout(stock_images[rom].data, lid, patch_pack_index)
    assert decoded is not None
    actual = (
        decoded.transmission,
        decoded.drivetrain,
        decoded.vdc_enabled,
        decoded.cruise,
        decoded.knock_dual_bank,
        decoded.obd,
        decoded.asl_enabled,
        decoded.syncrev_enabled,
    )
    assert actual == expected
    summary_keys = [f.key for f in decoded.flags]
    assert ("asl" in summary_keys) == (expected[6] is True)
    assert ("syncrev" in summary_keys) == (expected[7] is True)


def test_layer0_factory_flags_handles_modified_bytes_and_rejects_bad_configs(
    stock_images: dict[str, rom_homology.Image],
    patch_pack_index: dict[str, Any],
) -> None:
    addrs = patch_pack_index["factory_config_layouts"]["1pn5a"]
    buf = bytearray(stock_images["1A45B"].data)
    # Mutate into non-stock/custom calibration combinations.
    buf[addrs["vehicle_global_feature_option_flags"]] = 0x98
    buf[addrs["drivetrain_vdc_and_etc_option_flags"]] = 0x41  # 4WD, no VDC, non-stock low bits
    buf[addrs["cruise_control_switch"]] = 0x03  # custom ICC
    buf[addrs["knock_sensor_config"]] = 0x00  # single-bank non-stock
    buf[addrs["obd_monitor_config"]] = 0x82  # CARB EVAP + EOBD, missing CARB bit 2
    buf[addrs["asl_option_flags"]] = 0xA1
    buf[addrs["asl_companion_flags"]] = 0x00  # mismatched companion
    buf[addrs["syncrev_option_flags"]] = 0xC9
    buf[addrs["syncrev_cruise_companion"]] = 0x00  # mismatched companion

    decoded = decode_factory_config(buf, addrs)
    assert decoded.transmission == "Custom (0x98)"
    assert decoded.drivetrain == "4WD"
    assert decoded.vdc_enabled is False
    assert decoded.cruise == "ICC"
    assert decoded.knock_dual_bank is False
    assert decoded.obd == "Custom OBD (0x82)"
    by_key = {f.key: f for f in decoded.flags}
    assert decoded.asl_enabled is None
    assert decoded.syncrev_enabled is None
    assert by_key["asl"].enabled is None
    assert by_key["asl"].details.get("mismatch") is True
    assert by_key["syncrev"].enabled is None
    assert by_key["syncrev"].details.get("mismatch") is True

    # Verify all mismatched ASL/SynchroRev primary+companion byte pairs return None (never bool).
    for asl_pair in ((0xA1, 0x00), (0xA0, 0x01), (0x00, 0x06)):
        m_buf = bytearray(stock_images["1A45B"].data)
        m_buf[addrs["asl_option_flags"]] = asl_pair[0]
        m_buf[addrs["asl_companion_flags"]] = asl_pair[1]
        m_dec = decode_factory_config(m_buf, addrs)
        m_flag = next(f for f in m_dec.flags if f.key == "asl")
        assert m_dec.asl_enabled is None, asl_pair
        assert m_flag.enabled is None, asl_pair
        assert m_flag.details.get("mismatch") is True, asl_pair

    for sr_pair in ((0xC9, 0x00), (0xC0, 0x01), (0x01, 0x01), (0x08, 0x00)):
        m_buf = bytearray(stock_images["1A45B"].data)
        m_buf[addrs["syncrev_option_flags"]] = sr_pair[0]
        m_buf[addrs["syncrev_cruise_companion"]] = sr_pair[1]
        m_dec = decode_factory_config(m_buf, addrs)
        m_flag = next(f for f in m_dec.flags if f.key == "syncrev")
        assert m_dec.syncrev_enabled is None, sr_pair
        assert m_flag.enabled is None, sr_pair
        assert m_flag.details.get("mismatch") is True, sr_pair

    # Fail-closed validation checks.
    with pytest.raises(RomBuilderError, match="too small"):
        decode_factory_config(b"\x00" * 0x100, addrs)
    bad_unpaired = dict(addrs)
    del bad_unpaired["asl_companion_flags"]
    with pytest.raises(RomBuilderError, match="paired"):
        FactoryFlagAddresses.from_mapping(bad_unpaired)
    bad_oob = dict(addrs)
    bad_oob["cruise_control_switch"] = 0x20000
    with pytest.raises(RomBuilderError, match="outside"):
        validate_factory_config_layouts({"1pn5a": bad_oob})


def test_calibration_variant_payload_disambiguates_7mfk_and_never_leaks_donor(
    stock_images: dict[str, rom_homology.Image],
    patch_pack_index: dict[str, Any],
) -> None:
    dp = discover_default_data_pack()
    rd_index = dp.load_rom_defs_index()
    assert rd_index is not None
    catalog = catalog_from_dicts(
        rd_index,
        supersessions_doc=dp.load_supersessions(),
        patch_overlays_index=extract_overlay_index_for_identify(patch_pack_index),
    )

    # 7mfk VQ25HR calibration variant (from JK08A bytes, single-bank knock bit clear)
    var_25 = bytearray(stock_images["JK08A"].data)
    _stamp_embedded_id(var_25, "9ZZ25")
    dec_25 = decode_factory_config_for_layout(var_25, "7mfk", patch_pack_index)
    veh_25, flags_25 = rom_builder_meta.build_calibration_variant_payload(
        layout_entry=catalog.code_layouts["7mfk"], decoded=dec_25
    )
    assert veh_25 == {"family": "Nissan Skyline (V36)", "engine": "VQ25HR", "mcu": "SH7058"}
    assert {f["key"]: f["value"] for f in flags_25}["drivetrain"] == "4WD"
    assert {f["key"]: f["value"] for f in flags_25}["cruise"] == "Early ICC"

    # 7mfk VQ35HR calibration variant (from JK00A bytes, dual-bank knock bit set + MT flip)
    var_35 = bytearray(stock_images["JK00A"].data)
    _stamp_embedded_id(var_35, "9ZZ35")
    addrs_7mfk = patch_pack_index["factory_config_layouts"]["7mfk"]
    var_35[addrs_7mfk["vehicle_global_feature_option_flags"]] = 0x80
    dec_35 = decode_factory_config_for_layout(var_35, "7mfk", patch_pack_index)
    veh_35, flags_35 = rom_builder_meta.build_calibration_variant_payload(
        layout_entry=catalog.code_layouts["7mfk"], decoded=dec_35
    )
    assert veh_35 == {"family": "Nissan Skyline (V36)", "engine": "VQ35HR", "mcu": "SH7058"}
    assert {f["key"]: f["value"] for f in flags_35}["transmission"] == "MT"

    # 1pn5a variant must NEVER leak donor 1PN5A M37x / RUS / 4WD / 7AT / ASL
    var_1pn5a = bytearray(stock_images["1A45B"].data)
    _stamp_embedded_id(var_1pn5a, "9ZZ37")
    dec_1pn = decode_factory_config_for_layout(var_1pn5a, "1pn5a", patch_pack_index)
    veh_1pn, flags_1pn = rom_builder_meta.build_calibration_variant_payload(
        layout_entry=catalog.code_layouts["1pn5a"], decoded=dec_1pn
    )
    assert veh_1pn == {
        "family": "Nissan 370Z / Infiniti G37 / M37 (Z34 / V36 / Y51)",
        "engine": "VQ37VHR",
        "mcu": "SH7059",
    }
    for forbidden in (
        "make",
        "model",
        "submodel",
        "trim",
        "year",
        "market",
        "transmission",
        "drivetrain",
    ):
        assert forbidden not in veh_1pn
    assert {f["key"]: f["value"] for f in flags_1pn}["transmission"] == "MT"
    assert "syncrev" in {f["key"] for f in flags_1pn}
    assert "asl" not in {f["key"] for f in flags_1pn}


def test_all_296_supersessions_build_source_and_target_metadata(
    patch_pack_index: dict[str, Any],
) -> None:
    dp = discover_default_data_pack()
    rd_index = dp.load_rom_defs_index()
    assert rd_index is not None
    catalog = catalog_from_dicts(
        rd_index,
        supersessions_doc=dp.load_supersessions(),
        patch_overlays_index=extract_overlay_index_for_identify(patch_pack_index),
    )
    assert len(catalog.supersessions) == 296

    rom_ids_by_shard: dict[str, dict[str, dict[str, Any]]] = {}
    for src, rule in catalog.supersessions.items():
        t_lid = catalog.rom_to_code_layout[rule.target]
        t_lay = catalog.code_layouts[t_lid]
        if t_lay.shard_file not in rom_ids_by_shard:
            loaded = dp.load_shard_rom_ids(t_lay.shard_file)
            assert loaded is not None
            rom_ids_by_shard[t_lay.shard_file] = loaded
        t_rid = rom_ids_by_shard[t_lay.shard_file][rule.target]
        src_v, src_f, tgt_v, tgt_f = rom_builder_meta.build_superseded_payload(
            rule,
            target_rom_id=t_rid,
            target_layout_entry=t_lay,
        )
        assert src_v["make"] == tgt_v["make"], src
        assert src_v["model"] == tgt_v["model"], src
        assert src_v["year"] == tgt_v["year"], src
        assert src_v["transmission"] == tgt_v["transmission"], src
        assert src_v["drivetrain"] == tgt_v["drivetrain"], src
        assert src_v["mcu"] == "SH7059", src
        assert all(f["source"] == "supersession_metadata" for f in src_f), src
        assert all(f["source"] == "definition_metadata" for f in tgt_f), src
        assert all("address" not in f for f in src_f), src
        assert all("address" not in f for f in tgt_f), src

        kwargs = rom_builder_meta.inspection_metadata_kwargs(
            vehicle=src_v,
            factory_config=src_f,
            target_vehicle=tgt_v,
            target_factory_config=tgt_f,
            inspection_cls=_Sdk17InspectionStub,
            vehicle_cls=_Sdk17Vehicle,
            flag_cls=_Sdk17Flag,
        )
        stub = _Sdk17InspectionStub(**kwargs)
        assert stub.vehicle is not None and stub.target_vehicle is not None
        assert stub.factory_config and stub.target_factory_config


def test_patched_image_and_patched_variant_reflect_live_bytes_and_zip_shard_loading(
    stock_images: dict[str, rom_homology.Image],
    patch_pack_index: dict[str, Any],
    tmp_path: Path,
) -> None:
    # Build a VQBH-patched JK08A and flip its OBD Mode 07 bit so live bytes differ from stock.
    shard = load_patch_pack_shard(
        PATCH_PACK_DIR / "7mfk.json", expected_layout_id="7mfk", index_doc=patch_pack_index
    )
    spec = build_layout_spec_from_patch_pack("7mfk", patch_pack_index, shard)
    bundle = extract_template_bundle(patch_pack_index)
    built = build_rom(
        stock_images["JK08A"].data,
        spec,
        bundle,
        BuildRequest(
            features=("can_telemetry",), patch_pack_version=patch_pack_index["pack_version"]
        ),
    )
    edited_patched = bytearray(built.data)
    obd_addr = patch_pack_index["factory_config_layouts"]["7mfk"]["obd_monitor_config"]
    edited_patched[obd_addr] = 0x2A  # EOBD / Mode 07 live edit
    decoded = decode_factory_config_for_layout(edited_patched, "7mfk", patch_pack_index)
    assert decoded is not None
    assert decoded.obd == "EOBD / Mode 07"

    # Verify VqRomBuilderProvider.inspect() works cleanly under active SDK (1.6 or 1.7)
    # for stock, patched, calibration_variant, and superseded images.
    plugin = create_plugin()
    prov = plugin.rom_builder_provider
    insp_stock = prov.inspect(stock_images["JK08A"].data)
    assert insp_stock is not None and insp_stock.supported
    insp_patched = prov.inspect(built.data)
    assert insp_patched is not None and insp_patched.supported and insp_patched.can_rebuild_in_place

    var_img = bytearray(stock_images["JK08A"].data)
    _stamp_embedded_id(var_img, "9ZZ99")
    insp_var = prov.inspect(bytes(var_img))
    assert insp_var is not None and insp_var.supported
    assert (
        insp_var.resolution is not None and insp_var.resolution.match_kind == "calibration_variant"
    )

    # Verify load_shard_rom_ids works identically from a packaged ZIP archive.
    summary = build_plugin_zip.build_plugin_archive(
        output_dir=tmp_path / "zip-out",
        repo_root=ROOT,
        version="0.0.0",
    )
    zip_dp = load_data_pack_from_zip(summary.zip_path)
    disk_rids = discover_default_data_pack().load_shard_rom_ids("1pn5a.romdef.json")
    zip_rids = zip_dp.load_shard_rom_ids("1pn5a.romdef.json")
    assert disk_rids is not None and zip_rids == disk_rids
    assert zip_rids["1A45B"]["trim"] == "NISMO"
    assert zip_rids["1A45B"]["year"] == "2013"
    assert zip_rids["1A45B"]["factory_options"]["syncrev"] is True

    # Confirm SDK 1.6 compatibility filtering (unknown fields silently dropped).
    if "vehicle" not in {f.name for f in dataclasses.fields(type(insp_stock))}:
        assert (
            rom_builder_meta.inspection_metadata_kwargs(
                vehicle={"make": "Nissan", "model": "Skyline"},
                factory_config=({"key": "transmission", "label": "Transmission", "value": "AT"},),
            )
            == {}
        )


def test_stock_payload_reconciles_live_transmission_and_drivetrain_overrides(
    stock_images: dict[str, rom_homology.Image],
    patch_pack_index: dict[str, Any],
) -> None:
    dp = discover_default_data_pack()
    rd_index = dp.load_rom_defs_index()
    assert rd_index is not None
    catalog = catalog_from_dicts(
        rd_index,
        supersessions_doc=dp.load_supersessions(),
        patch_overlays_index=extract_overlay_index_for_identify(patch_pack_index),
    )
    shard_rids = dp.load_shard_rom_ids("7mfk.romdef.json")
    assert shard_rids is not None
    jk08a_rid = shard_rids["JK08A"]
    addrs = patch_pack_index["factory_config_layouts"]["7mfk"]

    # Stock JK08A preserves specific 5AT + 4WD.
    stock_dec = decode_factory_config(stock_images["JK08A"].data, addrs)
    veh_stock, _ = rom_builder_meta.build_stock_or_patched_payload(
        rom_id="JK08A",
        rom_id_dict=jk08a_rid,
        layout_entry=catalog.code_layouts["7mfk"],
        decoded=stock_dec,
    )
    assert veh_stock["transmission"] == "5AT"
    assert veh_stock["drivetrain"] == "4WD"

    # AT->MT swap (0x80) and 4WD->2WD swap (0x23) override static 5AT/4WD cleanly.
    swapped = bytearray(stock_images["JK08A"].data)
    swapped[addrs["vehicle_global_feature_option_flags"]] = 0x80
    swapped[addrs["drivetrain_vdc_and_etc_option_flags"]] = 0x23
    swap_dec = decode_factory_config(swapped, addrs)
    veh_swap, flags_swap = rom_builder_meta.build_stock_or_patched_payload(
        rom_id="JK08A",
        rom_id_dict=jk08a_rid,
        layout_entry=catalog.code_layouts["7mfk"],
        decoded=swap_dec,
    )
    by_key = {f["key"]: f["value"] for f in flags_swap}
    assert veh_swap["transmission"] == by_key["transmission"] == "MT"
    assert veh_swap["drivetrain"] == by_key["drivetrain"] == "2WD"

    # Custom non-stock transmission byte (0x98) overrides static 5AT consistently.
    custom = bytearray(stock_images["JK08A"].data)
    custom[addrs["vehicle_global_feature_option_flags"]] = 0x98
    custom_dec = decode_factory_config(custom, addrs)
    veh_custom, flags_custom = rom_builder_meta.build_stock_or_patched_payload(
        rom_id="JK08A",
        rom_id_dict=jk08a_rid,
        layout_entry=catalog.code_layouts["7mfk"],
        decoded=custom_dec,
    )
    assert veh_custom["transmission"] == "Custom (0x98)"
    assert {f["key"]: f["value"] for f in flags_custom}["transmission"] == "Custom (0x98)"


def test_unstamped_variants_do_not_leak_donor_rom_id_base_definition_or_can_only(
    stock_images: dict[str, rom_homology.Image],
    patch_pack_index: dict[str, Any],
) -> None:
    plugin = create_plugin()
    prov = plugin.rom_builder_provider

    # Unstamped 1WW3B (stock calibration_variant): rom_id must be empty, not donor "1WW3B".
    unstamped_1ww3b = bytearray(stock_images["1WW3B"].data)
    unstamped_1ww3b[0x008204:0x00821A] = b"\xff" * 0x16
    insp_un = prov.inspect(bytes(unstamped_1ww3b))
    assert insp_un is not None and insp_un.supported
    assert insp_un.rom_id == ""
    assert insp_un.resolution is not None and insp_un.resolution.match_kind == "calibration_variant"

    # Unstamped patched 1WW3B with caller-supplied donor base_definition: must clear base_definition
    # and keep rom_id == "" so SDK 1.7 never pulls donor case_id/ecu_id.
    shard = load_patch_pack_shard(
        PATCH_PACK_DIR / "1ww3b.json", expected_layout_id="1ww3b", index_doc=patch_pack_index
    )
    spec = build_layout_spec_from_patch_pack("1ww3b", patch_pack_index, shard)
    bundle = extract_template_bundle(patch_pack_index)
    built_un = build_rom(
        bytes(unstamped_1ww3b),
        spec,
        bundle,
        BuildRequest(
            features=("can_telemetry",),
            patch_pack_version=patch_pack_index["pack_version"],
        ),
    )

    @dataclass(frozen=True)
    class _DonorDef:
        rom_id: _Sdk17Vehicle

    donor_def = _DonorDef(
        rom_id=_Sdk17Vehicle(
            make="Infiniti",
            model="FX37 S51",
            case_id="2FZ35YN21",
            ecu_id="11WW3B",
        )
    )
    insp_pun = prov.inspect(built_un.data, base_definition=donor_def)
    assert insp_pun is not None and insp_pun.supported and insp_pun.can_rebuild_in_place
    assert insp_pun.rom_id == ""
    assert insp_pun.resolution is not None and insp_pun.resolution.base_definition is None

    # Unstamped 1CJ1B (canonical_rom="1CJ1B" is in can_telemetry_only_roms): must not inherit
    # donor can_telemetry_only_rom=True from empty rom_id.
    unstamped_1cj1b = bytearray(stock_images["1CJ1B"].data)
    unstamped_1cj1b[0x008204:0x00821A] = b"\xff" * 0x16
    insp_cj = prov.inspect(bytes(unstamped_1cj1b))
    assert insp_cj is not None and insp_cj.supported
    assert insp_cj.rom_id == ""
    assert insp_cj.details.get("can_telemetry_only_rom") is False
