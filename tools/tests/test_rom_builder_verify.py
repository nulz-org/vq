"""Tests for Layer-0 ``tools.rom_builder.checksums`` and ``tools.rom_builder.verify``."""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any, cast

import pytest
from romcore import rom_homology

from patches import build_rom as legacy_build_rom
from tools.rom_builder import (
    BuildPlanError,
    BuildRequest,
    build_layout_spec_from_patch_pack,
    build_rom,
    catalog_from_patch_pack,
    checksum_byte_offsets,
    detect_matching_checksum_layouts,
    extract_template_bundle,
    has_valid_tail_magic,
    load_patch_pack_index,
    load_patch_pack_shard,
    make_checksum_recalculator,
    recalculate_checksum_layout,
    verify_checksum_layout,
    verify_rom_image,
)
from tools.rom_builder._verify_features import (
    LC_MISFIRE_CAL_ADDRESS,
    LC_MISFIRE_MARKER,
    decode_and_validate_lccf,
)

ROOT = Path(__file__).resolve().parents[2]
PATCH_PACK_DIR = ROOT / "defs" / "patch-pack"
SUPERSESSIONS_PATH = ROOT / "defs" / "rom-defs" / "supersessions.romdef.json"


@pytest.fixture(scope="module")
def pack_index() -> dict[str, Any]:
    return load_patch_pack_index(PATCH_PACK_DIR)


@pytest.fixture(scope="module")
def supersessions_doc() -> dict[str, Any]:
    return json.loads(SUPERSESSIONS_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def stock_images() -> dict[str, rom_homology.Image]:
    return rom_homology.load_images()


@pytest.fixture(scope="module")
def built_7mfk_5layer(
    pack_index: dict[str, Any],
    stock_images: dict[str, rom_homology.Image],
) -> tuple[bytes, dict[str, Any]]:
    shard = load_patch_pack_shard(
        PATCH_PACK_DIR / "7mfk.json", expected_layout_id="7mfk", index_doc=pack_index
    )
    spec = build_layout_spec_from_patch_pack("7mfk", pack_index, shard)
    bundle = extract_template_bundle(pack_index)
    recalc = make_checksum_recalculator(pack_index["checksum_schemas"])
    req = BuildRequest(
        features=(
            "map_switching",
            "launch_control",
            "can_telemetry",
            "rotational_idle",
            "live_tuning",
        ),
        patch_pack_version=pack_index["pack_version"],
    )
    built = build_rom(stock_images["JK08A"].data, spec, bundle, req, checksum_recalculator=recalc)
    return built.data, shard


@pytest.fixture(scope="module")
def built_1me3b_2layer(
    pack_index: dict[str, Any],
    stock_images: dict[str, rom_homology.Image],
) -> tuple[bytes, dict[str, Any]]:
    shard = load_patch_pack_shard(
        PATCH_PACK_DIR / "1me3b.json", expected_layout_id="1me3b", index_doc=pack_index
    )
    spec = build_layout_spec_from_patch_pack("1me3b", pack_index, shard)
    bundle = extract_template_bundle(pack_index)
    recalc = make_checksum_recalculator(pack_index["checksum_schemas"])
    req = BuildRequest(
        features=("map_switching", "live_tuning"),
        patch_pack_version=pack_index["pack_version"],
    )
    built = build_rom(stock_images["1ME3B"].data, spec, bundle, req, checksum_recalculator=recalc)
    return built.data, shard


def _recalc(data: bytearray | bytes, checksum_layout_id: str, pack_index: dict[str, Any]) -> bytes:
    return recalculate_checksum_layout(
        bytes(data), checksum_layout_id, pack_index["checksum_schemas"]
    )


def _stamp_embedded_id(buf: bytearray, rom_id: str) -> None:
    stamp = f"1{rom_id.upper()}00000".encode("ascii")
    buf[0x008204:0x00820F] = stamp
    buf[0x00820F:0x00821A] = stamp


def _make_superseded_image(
    stock_images: dict[str, rom_homology.Image],
    pack_index: dict[str, Any],
) -> bytes:
    buf = bytearray(stock_images["1A44H"].data)
    buf[:0x008200] = stock_images["1PN5B"].data[:0x008200]
    _stamp_embedded_id(buf, "1A33C")
    buf[0x040000] ^= 0x5A
    cs_id = pack_index["layouts"]["jl26b"]["checksum_layout_by_rom"]["1A44H"]
    return _recalc(buf, cs_id, pack_index)


# ---------------------------------------------------------------------------
# 1. Layer-0 checksums.py across all 36 schemas
# ---------------------------------------------------------------------------


def test_checksums_verify_all_36_schemas_and_recalculate(
    pack_index: dict[str, Any],
    stock_images: dict[str, rom_homology.Image],
) -> None:
    schemas = pack_index["checksum_schemas"]
    assert len(schemas) == 36
    covered = set()
    for skey, schema in schemas.items():
        for rom_id in schema["roms"]:
            if rom_id not in stock_images:
                continue
            raw = stock_images[rom_id].data
            res = verify_checksum_layout(raw, skey, schemas, strict_stock_prefix=False)
            assert res.valid, f"{skey}/{rom_id} failed"
            covered.add(skey)
            break
    assert len(covered) == 36

    # Mutation -> invalid -> recalculate -> valid, preserving low-ROM < 0x8200.
    jk08a = bytearray(stock_images["JK08A"].data)
    jk08a[0x009000] ^= 0x01
    bad = verify_checksum_layout(jk08a, "sh7058_7mfkavn86", schemas)
    assert bad.valid is False
    fixed = recalculate_checksum_layout(jk08a, "sh7058_7mfkavn86", schemas)
    assert verify_checksum_layout(fixed, "sh7058_7mfkavn86", schemas).valid is True
    assert fixed[:0x008200] == stock_images["JK08A"].data[:0x008200]

    # Offset helpers & schema detection.
    sh59_schema = schemas["sh7059_1ek7a"]
    all_offs = checksum_byte_offsets(sh59_schema, writable_only=False)
    writable_offs = checksum_byte_offsets(sh59_schema, writable_only=True)
    assert 0x5FFE in all_offs and 0x5FFE not in writable_offs
    assert 0x8200 in writable_offs
    assert "sh7058_7mfkavn86" in detect_matching_checksum_layouts(
        stock_images["JK08A"].data, schemas
    )
    with pytest.raises(BuildPlanError, match="unknown checksum_layout_id"):
        verify_checksum_layout(stock_images["JK08A"].data, "nonexistent_schema", schemas)


# ---------------------------------------------------------------------------
# 2. Hardware preflight invariants
# ---------------------------------------------------------------------------


def test_verify_hardware_preflight_guards(
    stock_images: dict[str, rom_homology.Image],
) -> None:
    # Bad size
    rep_small = verify_rom_image(b"\xff" * 0x80000, patch_pack=PATCH_PACK_DIR)
    assert rep_small.ok is False
    assert any(e.code == "unsupported_flash_size" for e in rep_small.errors)

    # Bad boot header flags (0x8000 / 0x8080)
    bad_boot = bytearray(stock_images["JK08A"].data)
    bad_boot[0x8000] = 0xFF
    bad_boot[0x8080] = 0xFF
    rep_boot = verify_rom_image(bad_boot, patch_pack=PATCH_PACK_DIR)
    assert rep_boot.ok is False
    assert any(e.code == "invalid_boot_header_flags" for e in rep_boot.errors)

    # Missing NHU\xF9 tail magic
    bad_tail = bytearray(stock_images["JK08A"].data)
    tail_off = len(bad_tail) - 0x7C
    bad_tail[tail_off : tail_off + 4] = b"\xff\xff\xff\xff"
    assert has_valid_tail_magic(bad_tail) is False
    rep_tail = verify_rom_image(bad_tail, patch_pack=PATCH_PACK_DIR)
    assert rep_tail.ok is False
    assert any(e.code == "invalid_tail_magic" for e in rep_tail.errors)

    # Unqualified 1UX0E (6GG0C)
    rep_1ux0e = verify_rom_image(stock_images["6GG0C"].data, patch_pack=PATCH_PACK_DIR)
    assert rep_1ux0e.ok is False
    assert any(e.code == "unqualified_1ux0e_image" for e in rep_1ux0e.errors)

    # Synthetic donor prefix (.dat 1A44H)
    rep_synth = verify_rom_image(stock_images["1A44H"].data, patch_pack=PATCH_PACK_DIR)
    assert rep_synth.ok is False
    assert any(e.code == "synthetic_donor_prefix" for e in rep_synth.errors)


# ---------------------------------------------------------------------------
# 3. Stockless classification, VQBH v2, rollback, and legacy verification
# ---------------------------------------------------------------------------


def test_verify_stock_calibrated_vqbh_and_superseded(
    pack_index: dict[str, Any],
    stock_images: dict[str, rom_homology.Image],
    built_7mfk_5layer: tuple[bytes, dict[str, Any]],
    built_1me3b_2layer: tuple[bytes, dict[str, Any]],
) -> None:
    # Stock ROM
    t0 = time.perf_counter()
    rep_stock = verify_rom_image(stock_images["JK08A"].data, patch_pack=PATCH_PACK_DIR)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert rep_stock.ok is True
    assert rep_stock.status == "stock"
    assert rep_stock.rom_id == "JK08A"
    assert rep_stock.code_layout_id == "7mfk"
    assert rep_stock.checksum_layout_id == "sh7058_7mfkavn86"
    assert elapsed_ms < 500.0  # Generous CI ceiling; typical is ~20-50 ms

    # Calibration variant (unknown embedded ROM ID + valid code fingerprint & checksums)
    cal_var = bytearray(stock_images["JK08A"].data)
    _stamp_embedded_id(cal_var, "ZZZZ9")
    cal_var_bytes = _recalc(cal_var, "sh7058_7mfkavn86", pack_index)
    rep_cal = verify_rom_image(cal_var_bytes, patch_pack=PATCH_PACK_DIR)
    assert rep_cal.ok is True
    assert rep_cal.status == "calibrated"
    assert rep_cal.code_layout_id == "7mfk"

    # VQBH v2 5-layer SH7058 + 2-layer SH7059
    img_5layer, _ = built_7mfk_5layer
    rep_vq5 = verify_rom_image(img_5layer, patch_pack=PATCH_PACK_DIR)
    assert rep_vq5.ok is True
    assert rep_vq5.status == "vq_patched"
    assert rep_vq5.rollback_verified is True
    assert rep_vq5.vqbh is not None
    assert rep_vq5.active_features == (
        "map_switching",
        "launch_control",
        "can_telemetry",
        "rotational_idle",
        "live_tuning",
    )

    img_1me3b, _ = built_1me3b_2layer
    rep_1me3b = verify_rom_image(img_1me3b, patch_pack=PATCH_PACK_DIR)
    assert rep_1me3b.ok is True
    assert rep_1me3b.status == "vq_patched"
    assert rep_1me3b.rollback_verified is True
    assert rep_1me3b.active_features == ("map_switching", "live_tuning")

    # Superseded ROM (1A33C -> 1A44H with physical SH7059 bootloader)
    sup_img = _make_superseded_image(stock_images, pack_index)
    rep_sup = verify_rom_image(sup_img, patch_pack=PATCH_PACK_DIR)
    assert rep_sup.ok is True
    assert rep_sup.status == "superseded"
    assert rep_sup.requires_full_write is True
    assert any(w.code == "superseded_rom_requires_upgrade" for w in rep_sup.warnings)


def test_verify_vqbh_tampering_rejected_fail_closed(
    pack_index: dict[str, Any],
    built_7mfk_5layer: tuple[bytes, dict[str, Any]],
) -> None:
    img_5layer, _ = built_7mfk_5layer

    # 1. Corrupt VQBH CRC32 (recalc ROM checksums so only VQBH fails)
    bad_crc = bytearray(img_5layer)
    anchor = int(pack_index["layouts"]["7mfk"]["header_anchor_addr"])
    bad_crc[anchor + 8] ^= 0xFF
    bad_crc_bytes = _recalc(bad_crc, "sh7058_7mfkavn86", pack_index)
    rep_crc = verify_rom_image(bad_crc_bytes, patch_pack=PATCH_PACK_DIR)
    assert rep_crc.ok is False
    assert any(e.code == "corrupt_vq_build_header" for e in rep_crc.errors)

    # 2. Tamper stock code outside VQBH flash windows -> rollback code_fingerprint fails
    bad_code = bytearray(img_5layer)
    bad_code[0x030000] ^= 0x01
    bad_code_bytes = _recalc(bad_code, "sh7058_7mfkavn86", pack_index)
    rep_code = verify_rom_image(bad_code_bytes, patch_pack=PATCH_PACK_DIR)
    assert rep_code.ok is False
    assert rep_code.rollback_verified is False
    assert any(e.code == "vqbh_rollback_failed" for e in rep_code.errors)


# ---------------------------------------------------------------------------
# 4. Feature safety invariants (LCCF v1, hold_actuator, E vs F, misfire, CAN/LT)
# ---------------------------------------------------------------------------


def test_verify_launch_control_safety_invariants(
    pack_index: dict[str, Any],
    built_7mfk_5layer: tuple[bytes, dict[str, Any]],
) -> None:
    img_5layer, shard_7mfk = built_7mfk_5layer
    base_rep = verify_rom_image(img_5layer, patch_pack=PATCH_PACK_DIR)
    assert base_rep.vqbh is not None
    lc_cfg = base_rep.vqbh.section_by_id["LC_CFG"]

    # Valid default LCCF decodes cleanly
    summary, err = decode_and_validate_lccf(img_5layer[lc_cfg.flash_addr : lc_cfg.end])
    assert err is None and summary is not None

    # 1. Corrupt LCCF sentinel -> lc_cfg_invalid
    bad_lccf = bytearray(img_5layer)
    bad_lccf[lc_cfg.end - 1] ^= 0xFF
    rep_lccf = verify_rom_image(
        _recalc(bad_lccf, "sh7058_7mfkavn86", pack_index), patch_pack=PATCH_PACK_DIR
    )
    assert rep_lccf.ok is False
    assert any(e.code == "lc_cfg_invalid" for e in rep_lccf.errors)

    # 2. Enabled map with hold_actuator=False -> lc_no_hold_actuator; disabled -> PASS
    enabled_lc = bytearray(img_5layer)
    enabled_lc[lc_cfg.flash_addr + 5] = 0x02  # stationary_enable_mask = map 2
    enabled_lc_bytes = _recalc(enabled_lc, "sh7058_7mfkavn86", pack_index)
    assert verify_rom_image(enabled_lc_bytes, patch_pack=PATCH_PACK_DIR).ok is True

    no_hold_shard = copy.deepcopy(shard_7mfk)
    no_hold_shard["runtime_spec"]["build_spec"]["lc_eff_curve"]["hold_actuator"] = False
    rep_no_hold = verify_rom_image(enabled_lc_bytes, patch_pack=pack_index, shard_doc=no_hold_shard)
    assert rep_no_hold.ok is False
    assert any(e.code == "lc_no_hold_actuator" for e in rep_no_hold.errors)
    # Disabled maps remain allowed when hold_actuator=False
    rep_disabled_ok = verify_rom_image(img_5layer, patch_pack=pack_index, shard_doc=no_hold_shard)
    assert rep_disabled_ok.ok is True

    # 3. Stale E[0..40] after F-table edit -> lc_efficiency_mismatch
    f_table_addr = int(shard_7mfk["runtime_spec"]["build_spec"]["lc_eff_curve"]["table_addr"])
    stale_f = bytearray(img_5layer)
    stale_f[f_table_addr + 7] ^= 0x01
    rep_stale = verify_rom_image(
        _recalc(stale_f, "sh7058_7mfkavn86", pack_index), patch_pack=PATCH_PACK_DIR
    )
    assert rep_stale.ok is False
    assert any(e.code == "lc_efficiency_mismatch" for e in rep_stale.errors)

    # 4. Misfire marker ROM8[0x00008C2E] == 1 -> lc_misfire_marker_collision
    misfire = bytearray(img_5layer)
    misfire[LC_MISFIRE_CAL_ADDRESS] = LC_MISFIRE_MARKER
    rep_misfire = verify_rom_image(
        _recalc(misfire, "sh7058_7mfkavn86", pack_index), patch_pack=PATCH_PACK_DIR
    )
    assert rep_misfire.ok is False
    assert any(e.code == "lc_misfire_marker_collision" for e in rep_misfire.errors)


def test_verify_can_cfg_and_ltcf_invariants(
    pack_index: dict[str, Any],
    built_7mfk_5layer: tuple[bytes, dict[str, Any]],
) -> None:
    img_5layer, _ = built_7mfk_5layer
    base_rep = verify_rom_image(img_5layer, patch_pack=PATCH_PACK_DIR)
    assert base_rep.vqbh is not None

    # Corrupt CAN_CFG schema_crc16
    can_sec = base_rep.vqbh.section_by_id["CAN_CFG"]
    bad_can = bytearray(img_5layer)
    bad_can[can_sec.flash_addr + 10] ^= 0xFF
    rep_can = verify_rom_image(
        _recalc(bad_can, "sh7058_7mfkavn86", pack_index), patch_pack=PATCH_PACK_DIR
    )
    assert rep_can.ok is False
    assert any(e.code == "can_cfg_invalid" for e in rep_can.errors)

    # Tamper LTCF pool_size to disagree with VQBH
    lt_sec = base_rep.vqbh.section_by_id["LT_CFG"]
    bad_lt = bytearray(img_5layer)
    bad_lt[lt_sec.flash_addr + 8 : lt_sec.flash_addr + 10] = (0x0400).to_bytes(2, "big")
    rep_lt = verify_rom_image(
        _recalc(bad_lt, "sh7058_7mfkavn86", pack_index), patch_pack=PATCH_PACK_DIR
    )
    assert rep_lt.ok is False
    assert any(e.code == "ltcf_pool_size_mismatch" for e in rep_lt.errors)


def test_verify_legacy_non_vqbh_image_checks_lccf_and_misfire(
    pack_index: dict[str, Any],
    stock_images: dict[str, rom_homology.Image],
) -> None:
    # Build canonical 7mfk image and erase VQBH slot to emulate pre-VQBH legacy image.
    built_buf = bytearray(
        legacy_build_rom.build_image(stock_images["JK08A"].data, rom="JK08A").data
    )
    anchor = int(pack_index["layouts"]["7mfk"]["header_anchor_addr"])
    built_buf[anchor : anchor + 0x180] = b"\xff" * 0x180
    legacy_built = _recalc(built_buf, "sh7058_7mfkavn86", pack_index)
    rep = verify_rom_image(legacy_built, patch_pack=PATCH_PACK_DIR)
    assert rep.ok is True
    assert rep.status == "legacy_patched"
    assert any(w.code == "legacy_non_vqbh_patch" for w in rep.warnings)

    misfire = bytearray(legacy_built)
    misfire[LC_MISFIRE_CAL_ADDRESS] = LC_MISFIRE_MARKER
    rep_bad = verify_rom_image(
        _recalc(misfire, "sh7058_7mfkavn86", pack_index), patch_pack=PATCH_PACK_DIR
    )
    assert rep_bad.ok is False
    assert any(e.code == "lc_misfire_marker_collision" for e in rep_bad.errors)


# ---------------------------------------------------------------------------
# 5. Reference image + mode (auto / cal_only / full) compatibility
# ---------------------------------------------------------------------------


def test_verify_reference_and_write_modes(
    pack_index: dict[str, Any],
    stock_images: dict[str, rom_homology.Image],
    built_7mfk_5layer: tuple[bytes, dict[str, Any]],
) -> None:
    stock = stock_images["JK08A"].data
    img_5layer, _ = built_7mfk_5layer

    # Calibration-only edit on stock -> auto selects cal_only, cal_only passes
    cal_edit = bytearray(stock)
    cal_edit[0x009000] ^= 0x01
    cal_edit_bytes = _recalc(cal_edit, "sh7058_7mfkavn86", pack_index)

    rep_auto_cal = verify_rom_image(
        cal_edit_bytes, patch_pack=PATCH_PACK_DIR, reference_image=stock, mode="auto"
    )
    assert rep_auto_cal.ok is True
    assert rep_auto_cal.write_mode == "cal_only"

    rep_cal_only = verify_rom_image(
        cal_edit_bytes, patch_pack=PATCH_PACK_DIR, reference_image=stock, mode="cal_only"
    )
    assert rep_cal_only.ok is True
    assert rep_cal_only.write_mode == "cal_only"

    # cal_only without reference -> FAIL
    rep_no_ref = verify_rom_image(cal_edit_bytes, patch_pack=PATCH_PACK_DIR, mode="cal_only")
    assert rep_no_ref.ok is False
    assert any(e.code == "cal_only_requires_reference" for e in rep_no_ref.errors)

    # Stock -> VQBH patched: auto selects full, cal_only fails (code differs)
    rep_auto_full = verify_rom_image(
        img_5layer, patch_pack=PATCH_PACK_DIR, reference_image=stock, mode="auto"
    )
    assert rep_auto_full.ok is True
    assert rep_auto_full.write_mode == "full"

    rep_cal_fail = verify_rom_image(
        img_5layer, patch_pack=PATCH_PACK_DIR, reference_image=stock, mode="cal_only"
    )
    assert rep_cal_fail.ok is False
    assert any(e.code == "cal_only_code_region_differs" for e in rep_cal_fail.errors)

    # Mismatched flash size (1 MiB vs 1.5 MiB) -> FAIL
    rep_size = verify_rom_image(
        stock,
        patch_pack=PATCH_PACK_DIR,
        reference_image=stock_images["1ME3B"].data,
        mode="full",
    )
    assert rep_size.ok is False
    assert any(e.code == "reference_size_mismatch" for e in rep_size.errors)

    # Mismatched layout of same size (JK08A vs JK00D) -> FAIL
    rep_layout = verify_rom_image(
        stock,
        patch_pack=PATCH_PACK_DIR,
        reference_image=stock_images["JK00D"].data,
        mode="full",
    )
    assert rep_layout.ok is False
    assert any(e.code == "reference_layout_mismatch" for e in rep_layout.errors)

    # Superseded source -> cal_only forbidden
    sup_img = _make_superseded_image(stock_images, pack_index)
    rep_sup_cal = verify_rom_image(
        sup_img, patch_pack=PATCH_PACK_DIR, reference_image=sup_img, mode="cal_only"
    )
    assert rep_sup_cal.ok is False
    assert any(e.code == "cal_only_blocked_by_supersession" for e in rep_sup_cal.errors)

    # Patch window intersecting [0x008200..0x020000) blocks cal_only even when code matches
    from tools.rom_builder import AddressInterval, VqBuildHeader, encode_vqbh

    anchor = int(pack_index["layouts"]["7mfk"]["header_anchor_addr"])
    cal_win_hdr = VqBuildHeader(
        code_layout_id="7mfk",
        checksum_layout_id="sh7058_7mfkavn86",
        features_mask=0,
        flash_windows=(AddressInterval(0x00018000, 0x00018100, "cal_patch"),),
        anchor_addr=anchor,
    )
    cal_win_buf = bytearray(stock)
    enc_hdr = encode_vqbh(cal_win_hdr)
    cal_win_buf[anchor : anchor + len(enc_hdr)] = enc_hdr
    cal_win_img = _recalc(cal_win_buf, "sh7058_7mfkavn86", pack_index)
    rep_cal_win = verify_rom_image(
        cal_win_img,
        patch_pack=PATCH_PACK_DIR,
        reference_image=cal_win_img,
        mode="cal_only",
        verify_rollback=False,
    )
    assert rep_cal_win.ok is False
    assert any(e.code == "cal_only_blocked_by_patch_window" for e in rep_cal_win.errors)

    # Invalid mode raises ValueError
    with pytest.raises(ValueError, match="unsupported verify mode"):
        verify_rom_image(stock, patch_pack=PATCH_PACK_DIR, mode=cast("Any", "invalid"))


def test_catalog_from_patch_pack_matches_all_33_layouts(
    pack_index: dict[str, Any],
    supersessions_doc: dict[str, Any],
) -> None:
    cat = catalog_from_patch_pack(pack_index, supersessions_doc=supersessions_doc)
    assert len(cat.code_layouts) == 33
    assert len(cat.supersessions) == len(supersessions_doc["supersessions"])


def test_verify_regression_guards_runtime32_targeted_pack_donor_ref_and_requires_full(
    pack_index: dict[str, Any],
    stock_images: dict[str, rom_homology.Image],
    built_7mfk_5layer: tuple[bytes, dict[str, Any]],
) -> None:
    from tools.rom_builder.checksums import recalculate_hitachi_checksums
    from tools.rom_builder.verify import _dual_sum16_schema

    stock_1me3b = stock_images["1ME3B"].data
    stock_jk08a = stock_images["JK08A"].data
    stock_jk78c = stock_images["JK78C"].data
    donor_1a44h = stock_images["1A44H"].data
    img_5layer, _ = built_7mfk_5layer

    # 1. Known embedded ROM ID with unknown_code_fingerprint still validates full runtime32 schema.
    tampered_1me3b = bytearray(stock_1me3b)
    tampered_1me3b[0x20100] ^= 0x01
    tampered_1me3b_bytes = recalculate_hitachi_checksums(
        bytes(tampered_1me3b), _dual_sum16_schema(len(tampered_1me3b))
    )
    rep_rt32 = verify_rom_image(tampered_1me3b_bytes, patch_pack=PATCH_PACK_DIR)
    assert rep_rt32.ok is False
    assert rep_rt32.status == "unsupported"
    rt_bad = [
        f
        for f in rep_rt32.errors
        if f.code == "checksum_domain_invalid" and f.details.get("kind") == "runtime32"
    ]
    assert rt_bad, f"expected runtime32 failure, got {[f.to_dict() for f in rep_rt32.errors]}"

    # 2. Targeted patch-pack containing only 1.5 MiB layouts must fail closed on 1 MiB image.
    targeted_idx = copy.deepcopy(pack_index)
    targeted_idx["layouts"] = {"1me3b": pack_index["layouts"]["1me3b"]}
    rep_targeted_size = verify_rom_image(stock_jk08a, patch_pack=targeted_idx)
    assert rep_targeted_size.ok is False
    assert rep_targeted_size.status == "unsupported"
    assert any(e.code == "unsupported_flash_size" for e in rep_targeted_size.errors)

    # 3. Synthetic donor-prefix reference_image is rejected in cal_only and auto modes.
    donor_1me3b = donor_1a44h[:0x8200] + stock_1me3b[0x8200:]
    rep_donor_ref_cal = verify_rom_image(
        stock_1me3b, patch_pack=PATCH_PACK_DIR, reference_image=donor_1me3b, mode="cal_only"
    )
    assert rep_donor_ref_cal.ok is False
    assert any(e.code == "reference_synthetic_donor_prefix" for e in rep_donor_ref_cal.errors)

    rep_donor_ref_auto = verify_rom_image(
        stock_1me3b, patch_pack=PATCH_PACK_DIR, reference_image=donor_1me3b, mode="auto"
    )
    assert rep_donor_ref_auto.ok is False
    assert rep_donor_ref_auto.write_mode == "full"
    assert any(e.code == "reference_synthetic_donor_prefix" for e in rep_donor_ref_auto.errors)

    # 4. Corrupt VQBH in reference_image emits explicit error in cal_only and warning in full.
    bad_ref_vqbh = bytearray(img_5layer)
    anchor_7mfk = int(pack_index["layouts"]["7mfk"]["header_anchor_addr"])
    bad_ref_vqbh[anchor_7mfk + 8] ^= 0xFF
    bad_ref_vqbh_bytes = _recalc(bad_ref_vqbh, "sh7058_7mfkavn86", pack_index)

    rep_ref_vqbh_cal = verify_rom_image(
        stock_jk08a, patch_pack=PATCH_PACK_DIR, reference_image=bad_ref_vqbh_bytes, mode="cal_only"
    )
    assert rep_ref_vqbh_cal.ok is False
    assert rep_ref_vqbh_cal.requires_full_write is True
    assert any(e.code == "cal_only_blocked_by_reference_vqbh" for e in rep_ref_vqbh_cal.errors)

    rep_ref_vqbh_full = verify_rom_image(
        stock_jk08a, patch_pack=PATCH_PACK_DIR, reference_image=bad_ref_vqbh_bytes, mode="full"
    )
    assert rep_ref_vqbh_full.ok is True
    assert rep_ref_vqbh_full.requires_full_write is True
    assert any(w.code == "reference_vqbh_invalid" for w in rep_ref_vqbh_full.warnings)

    # 5. requires_full_write=True whenever mode='cal_only' fails due to code, ROM ID, or layout.
    rep_code_diff = verify_rom_image(
        img_5layer, patch_pack=PATCH_PACK_DIR, reference_image=stock_jk08a, mode="cal_only"
    )
    assert rep_code_diff.ok is False
    assert rep_code_diff.write_mode == "cal_only"
    assert rep_code_diff.requires_full_write is True

    rep_layout_diff = verify_rom_image(
        stock_jk78c, patch_pack=PATCH_PACK_DIR, reference_image=stock_jk08a, mode="cal_only"
    )
    assert rep_layout_diff.ok is False
    assert rep_layout_diff.write_mode == "cal_only"
    assert rep_layout_diff.requires_full_write is True

    rebadged = bytearray(stock_jk08a)
    rebadged[0x8204:0x820F] = b"1ZZ99Z00000"
    rebadged[0x820F:0x821A] = b"1ZZ99Z00000"
    rebadged_bytes = _recalc(rebadged, "sh7058_7mfkavn86", pack_index)
    rep_romid_diff = verify_rom_image(
        rebadged_bytes, patch_pack=PATCH_PACK_DIR, reference_image=stock_jk08a, mode="cal_only"
    )
    assert rep_romid_diff.ok is False
    assert rep_romid_diff.write_mode == "cal_only"
    assert rep_romid_diff.requires_full_write is True
    assert any(e.code == "cal_only_rom_id_mismatch" for e in rep_romid_diff.errors)


@pytest.mark.parametrize(
    ("layout_id", "rom_id", "features"),
    [
        ("1nd", "1ND0A", ("map_switching", "can_telemetry", "live_tuning")),
        ("jk78c", "JK78C", ("map_switching", "live_tuning")),
        ("jk78c", "JK78C", ("can_telemetry", "live_tuning")),
        ("1my2a", "1MY2A", ("can_telemetry", "live_tuning")),
        ("1ek7a", "1EK7A", ("live_tuning",)),
        ("1ba0a", "1BA0A", ("map_switching", "can_telemetry", "live_tuning")),
    ],
)
def test_verify_modular_live_tuning_archetypes_and_ltcf_tamper_rejection(
    pack_index: dict[str, Any],
    stock_images: dict[str, rom_homology.Image],
    layout_id: str,
    rom_id: str,
    features: tuple[str, ...],
) -> None:
    """Verify modular LT builds across new archetypes and reject tampered LT_CFG records."""
    shard = load_patch_pack_shard(
        PATCH_PACK_DIR / f"{layout_id}.json", expected_layout_id=layout_id, index_doc=pack_index
    )
    spec = build_layout_spec_from_patch_pack(layout_id, pack_index, shard)
    bundle = extract_template_bundle(pack_index)
    recalc = make_checksum_recalculator(pack_index["checksum_schemas"])
    req = BuildRequest(features=features, patch_pack_version=pack_index["pack_version"])
    built = build_rom(stock_images[rom_id].data, spec, bundle, req, checksum_recalculator=recalc)

    rep = verify_rom_image(built.data, patch_pack=PATCH_PACK_DIR)
    assert rep.ok is True, f"{layout_id} {features}: {[e.to_dict() for e in rep.errors]}"
    assert rep.status == "vq_patched"
    assert rep.rollback_verified is True
    assert rep.code_layout_id == layout_id
    assert rep.active_features == features
    assert rep.vqbh is not None

    cs_id = pack_index["layouts"][layout_id]["checksum_layout_by_rom"][rom_id]
    lt_sec = rep.vqbh.section_by_id["LT_CFG"]

    # Fail-closed when LT_CFG magic is tampered.
    bad_magic = bytearray(built.data)
    bad_magic[lt_sec.flash_addr : lt_sec.flash_addr + 4] = b"BAD!"
    rep_magic = verify_rom_image(_recalc(bad_magic, cs_id, pack_index), patch_pack=PATCH_PACK_DIR)
    assert rep_magic.ok is False
    assert any(e.code == "ltcf_invalid" for e in rep_magic.errors)

    # Fail-closed when LT_CFG pool_size disagrees with VQBH lt_pool_size.
    bad_pool = bytearray(built.data)
    alt_pool = 0x0400 if rep.vqbh.lt_pool_size != 0x0400 else 0x0500
    bad_pool[lt_sec.flash_addr + 8 : lt_sec.flash_addr + 10] = alt_pool.to_bytes(2, "big")
    rep_pool = verify_rom_image(_recalc(bad_pool, cs_id, pack_index), patch_pack=PATCH_PACK_DIR)
    assert rep_pool.ok is False
    assert any(e.code == "ltcf_pool_size_mismatch" for e in rep_pool.errors)
