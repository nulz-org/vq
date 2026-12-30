"""Tests for VQBH wire decoding, live CAN VQBH reads, and cal_only (34 81) lower-window guard."""

from __future__ import annotations

import json
import math
import struct
import zlib
from typing import Any

import pytest

from tools import hitachi_flasher as hf
from tools.hitachi_flasher import protocol as hf_proto
from tools.hitachi_flasher import protocol_types as hf_types
from tools.hitachi_flasher.crypto import CAL_END, CAL_START
from tools.hitachi_flasher.isotp import IsoTpTransport
from tools.hitachi_flasher.protocol import (
    SH7058_VQBH_ANCHOR_ADDRS,
    SH7059_VQBH_ANCHOR_ADDRS,
    FlashSafetyViolationError,
    HitachiCanFlasher,
    HitachiFlasherConfig,
    validate_cal_only_patch_windows,
    validate_write_image,
)
from tools.hitachi_flasher.simulator import (
    HitachiEcuSimulator,
    build_synthetic_rom,
    recalc_dual_sum16,
)
from tools.hitachi_flasher.vqbh_probe import (
    cal_region_patch_windows,
    default_vqbh_anchors_for_size,
    find_vqbh_in_image,
    parse_vqbh_bytes,
)
from tools.rom_builder import (
    AddressInterval,
    JournalEntry,
    SectionEntry,
    VqBuildHeader,
    encode_vqbh,
    mask_from_features,
    parse_vqbh,
    vqbh_to_dict,
)
from tools.rom_builder.vqbh import parse_vqbh_with_extra

JK78C_ANCHOR = 0x000FF400
SEVEN_MFK_ANCHOR = 0x000E1A00
SH7058_DEFAULT_ANCHOR = 0x000FFE00
SH7059_DEFAULT_ANCHOR = 0x0017FE00


def _make_flasher(
    sim: HitachiEcuSimulator,
    *,
    seen_pdus: list[bytes] | None = None,
    **cfg_overrides: Any,
) -> HitachiCanFlasher:
    t = [0.0]

    def _clk() -> float:
        t[0] += 0.001
        return t[0]

    defaults: dict[str, Any] = {
        "erase_poll_interval_s": 0.0,
        "verify_poll_interval_s": 0.0,
        "post_reset_delay_s": 0.0,
        "verify_boot_after_reset": False,
    }
    defaults.update(cfg_overrides)
    inner_tp = IsoTpTransport(sim, clock=_clk, sleep=lambda _s: None)

    if seen_pdus is None:
        transport: Any = inner_tp
    else:

        class _SpyTransport:
            def request(self, pdu: bytes, *, timeout_s: float = 2.0) -> bytes:
                seen_pdus.append(bytes(pdu))
                return inner_tp.request(pdu, timeout_s=timeout_s)

            def flush(self) -> None:
                inner_tp.flush()

            def sniff_can_frame(self, can_id: int, timeout_s: float) -> bytes | None:
                return inner_tp.sniff_can_frame(can_id, timeout_s)

        transport = _SpyTransport()

    return HitachiCanFlasher(
        transport,
        config=HitachiFlasherConfig(**defaults),
        clock=_clk,
        sleep=lambda _s: None,
    )


def _encode_v1_json_vqbh(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    total_size = 12 + len(body)
    zero_hdr = struct.pack(">4sHHI", b"VQBH", 1, total_size, 0)
    crc = zlib.crc32(zero_hdr + body) & 0xFFFFFFFF
    return struct.pack(">4sHHI", b"VQBH", 1, total_size, crc) + body


def _make_rom_with_vqbh(
    *,
    rom_size: int,
    anchor: int,
    header: VqBuildHeader,
) -> bytes:
    rom = bytearray(build_synthetic_rom(rom_size=rom_size))
    blob = encode_vqbh(header)
    rom[anchor : anchor + len(blob)] = blob
    recalc_dual_sum16(rom)
    return bytes(rom)


def test_legacy_canonical_mscf_constants_removed_and_vqbh_anchors_exported() -> None:
    for mod in (hf, hf_proto, hf_types):
        assert not hasattr(mod, "SH7058_CANONICAL_MSCF_ADDRS")
        assert not hasattr(mod, "SH7059_CANONICAL_MSCF_ADDRS")

    assert SH7058_VQBH_ANCHOR_ADDRS == (0x000E1A00, 0x000FF400, 0x000FFE00)
    assert SH7059_VQBH_ANCHOR_ADDRS == (0x0017FE00,)
    assert hf.SH7058_VQBH_ANCHOR_ADDRS == SH7058_VQBH_ANCHOR_ADDRS
    assert hf.SH7059_VQBH_ANCHOR_ADDRS == SH7059_VQBH_ANCHOR_ADDRS
    assert default_vqbh_anchors_for_size(0x100000) == SH7058_VQBH_ANCHOR_ADDRS
    assert default_vqbh_anchors_for_size(0x180000) == SH7059_VQBH_ANCHOR_ADDRS
    assert default_vqbh_anchors_for_size(0x080000) == (0x0007FE00,)
    assert default_vqbh_anchors_for_size(0x010000) == ()


def test_vqbh_v2_wire_cross_compatibility_with_rom_builder() -> None:
    header = VqBuildHeader(
        code_layout_id="jk78c",
        checksum_layout_id="sh7058_jk78c",
        features_mask=mask_from_features(
            ["map_switching", "launch_control", "can_telemetry", "live_tuning"],
            has_mspe=True,
        ),
        patch_pack_version="2026.12.1",
        base_xmlid="JK78C",
        sections=(
            SectionEntry("MS_SLOTS", 0x0001CC00, 0x1000),
            SectionEntry("MS_CFG", 0x000D6800, 32),
            SectionEntry("LT_CFG", 0x000DBF00, 32),
            SectionEntry("CUSTOM_EXT_TBL", 0x000E0000, 64),
        ),
        lt_pool_ram_base=0xFFFF9000,
        lt_pool_size=0x400,
        tx_mailbox=17,
        rx_mailbox=18,
        base_can_id=0x6F0,
        flash_windows=(
            AddressInterval(0x0001CB08, 0x0001E260, "lower_cal"),
            AddressInterval(0x000D6000, 0x000DC200, "upper_code"),
        ),
        ram_windows=(AddressInterval(0xFFFF8800, 0xFFFF9400, "ram0"),),
        write_journal=(
            JournalEntry(0x00041234, bytes.fromhex("05000000")),
            JournalEntry(0x00041240, bytes.fromhex("06000001")),
        ),
    )

    rom = _make_rom_with_vqbh(rom_size=0x100000, anchor=JK78C_ANCHOR, header=header)
    rb_hdr = parse_vqbh(rom, JK78C_ANCHOR)
    assert rb_hdr is not None
    expected = vqbh_to_dict(rb_hdr)

    decoded = parse_vqbh_bytes(rom, JK78C_ANCHOR)
    assert decoded == expected

    found = find_vqbh_in_image(rom)
    assert found == (JK78C_ANCHOR, expected)

    # Absent magic returns None cleanly.
    assert parse_vqbh_bytes(rom, SH7058_DEFAULT_ANCHOR) is None


def test_vqbh_v1_json_and_corrupt_header_rejection() -> None:
    v1_blob = _encode_v1_json_vqbh(
        {
            "code_layout_id": "7mfk",
            "checksum_layout_id": "sh7058_7mfk",
            "features_mask": 0x03,
            "patch_pack_version": "1.0.0",
            "base_xmlid": "7mfk",
            "sections": {"MS_CFG": {"base": 0x0D3000, "size": 32}},
            "flash_windows": [[0x0D2108, 0x0DC000]],
            "ram_windows": [[0xFFFF9000, 0xFFFF9200]],
            "tx_mailbox": None,
            "rx_mailbox": 19,
            "base_can_id": 0x6F0,
            "extra_v1_note": "kept",
        }
    )
    rom = bytearray(build_synthetic_rom(rom_size=0x100000))
    rom[SEVEN_MFK_ANCHOR : SEVEN_MFK_ANCHOR + len(v1_blob)] = v1_blob
    decoded = parse_vqbh_bytes(rom, SEVEN_MFK_ANCHOR)
    assert decoded is not None
    assert decoded["header_version"] == 1
    assert decoded["code_layout_id"] == "7mfk"
    assert decoded["base_xmlid"] == "7MFK"
    assert decoded["features"] == ["map_switching", "launch_control"]
    assert decoded["extra_v1_note"] == "kept"
    assert decoded["tx_mailbox"] is None
    assert decoded["rx_mailbox"] == 19

    # Bad CRC32 raises FlashSafetyViolationError (both parse_vqbh_bytes and find_vqbh_in_image).
    bad_crc = bytearray(rom)
    bad_crc[SEVEN_MFK_ANCHOR + 20] ^= 0x01
    with pytest.raises(FlashSafetyViolationError, match="CRC32"):
        parse_vqbh_bytes(bad_crc, SEVEN_MFK_ANCHOR)
    with pytest.raises(FlashSafetyViolationError, match="CRC32"):
        find_vqbh_in_image(bad_crc)

    # Unsupported version raises FlashSafetyViolationError.
    bad_ver = bytearray(rom)
    struct.pack_into(">H", bad_ver, SEVEN_MFK_ANCHOR + 4, 99)
    with pytest.raises(FlashSafetyViolationError, match="unsupported VQBH version"):
        parse_vqbh_bytes(bad_ver, SEVEN_MFK_ANCHOR)

    # Corrupt size raises FlashSafetyViolationError.
    bad_sz = bytearray(rom)
    struct.pack_into(">H", bad_sz, SEVEN_MFK_ANCHOR + 6, 12)
    with pytest.raises(FlashSafetyViolationError, match="corrupt VQBH size"):
        parse_vqbh_bytes(bad_sz, SEVEN_MFK_ANCHOR)

    # Truncated prefix at EOF raises FlashSafetyViolationError.
    with pytest.raises(FlashSafetyViolationError, match="truncated prefix"):
        parse_vqbh_bytes(b"VQBH\x00\x02", 0)

    # Corrupt v2 non-zero trailing byte with valid CRC32 raises FlashSafetyViolationError.
    valid_v2 = encode_vqbh(
        VqBuildHeader(
            code_layout_id="7mfk",
            checksum_layout_id="sh7058_7mfk",
            features_mask=0,
        )
    )
    extended_body = valid_v2[12:] + b"\xaa"
    ext_sz = 12 + len(extended_body)
    ext_crc = zlib.crc32(struct.pack(">4sHHI", b"VQBH", 2, ext_sz, 0) + extended_body) & 0xFFFFFFFF
    bad_trailing = struct.pack(">4sHHI", b"VQBH", 2, ext_sz, ext_crc) + extended_body
    with pytest.raises(FlashSafetyViolationError, match="trailing bytes"):
        parse_vqbh_bytes(bad_trailing, 0)


def test_cal_region_patch_windows_bounds_and_intersections() -> None:
    assert cal_region_patch_windows([(0x0001CB08, 0x0001E260)]) == ((0x0001CB08, 0x0001E260),)
    assert cal_region_patch_windows([(0x0001F800, 0x00020400)]) == ((0x0001F800, 0x00020400),)
    assert cal_region_patch_windows([(0x00020000, 0x00021000), (0x000D2108, 0x000DC000)]) == ()

    with pytest.raises(FlashSafetyViolationError, match="0x008200"):
        cal_region_patch_windows([(0x000081FC, 0x00009000)])

    with pytest.raises(FlashSafetyViolationError, match="end must exceed start"):
        cal_region_patch_windows([(0x000D2108, 0x000D2108)])

    with pytest.raises(FlashSafetyViolationError, match="end must exceed start"):
        cal_region_patch_windows([(0x000DC000, 0x000D2108)])


def test_cal_only_guard_rejects_jk78c_lower_window_and_allows_7mfk_upper_window() -> None:
    # 1. jk78c-style image with patch window inside [0x008200..0x01FFFF]: [0x01CB08..0x01E260).
    jk78c_hdr = VqBuildHeader(
        code_layout_id="jk78c",
        checksum_layout_id="sh7058_jk78c",
        features_mask=mask_from_features(["map_switching"]),
        sections=(SectionEntry("MS_CFG", 0x000D6800, 32),),
        flash_windows=(
            AddressInterval(0x0001CB08, 0x0001E260, "lower"),
            AddressInterval(0x000D6800, 0x000D8000, "upper"),
        ),
    )
    jk78c_base = _make_rom_with_vqbh(rom_size=0x100000, anchor=JK78C_ANCHOR, header=jk78c_hdr)
    jk78c_tune = bytearray(jk78c_base)
    jk78c_tune[0x8500] ^= 0x55
    recalc_dual_sum16(jk78c_tune)
    jk78c_tune_bytes = bytes(jk78c_tune)

    # Full write validation passes.
    validate_write_image(jk78c_tune_bytes, mode="full", reference_image=jk78c_base)

    # cal_only (34 81) validation MUST fail closed mentioning lower window and 34 82.
    with pytest.raises(FlashSafetyViolationError, match=r"\[0x008200\.\.0x01FFFF\].*34 82"):
        validate_write_image(jk78c_tune_bytes, mode="cal_only", reference_image=jk78c_base)

    # Also rejected when ONLY reference_image carries the lower-window VQBH.
    stock = build_synthetic_rom(rom_size=0x100000)
    with pytest.raises(FlashSafetyViolationError, match=r"\[0x008200\.\.0x01FFFF\].*34 82"):
        validate_write_image(stock, mode="cal_only", reference_image=jk78c_base)

    # Also rejected via explicit patch_windows even when no VQBH is present in ROM.
    stock_tune = bytearray(stock)
    stock_tune[0x8500] ^= 0x33
    recalc_dual_sum16(stock_tune)
    with pytest.raises(FlashSafetyViolationError, match=r"\[0x008200\.\.0x01FFFF\].*34 82"):
        validate_write_image(
            bytes(stock_tune),
            mode="cal_only",
            reference_image=stock,
            patch_windows=[(0x0001CB08, 0x0001E260)],
        )

    # Direct validate_cal_only_patch_windows rejects < 0x008200 window.
    with pytest.raises(FlashSafetyViolationError, match="0x008200"):
        validate_cal_only_patch_windows(stock, patch_windows=[(0x00007F00, 0x00008300)])

    # 2. 7mfk-style image with all patch windows >= 0x020000: [0x0D2108..0x0DC000).
    mfk_hdr = VqBuildHeader(
        code_layout_id="7mfk",
        checksum_layout_id="sh7058_7mfk",
        features_mask=mask_from_features(["map_switching", "can_telemetry"]),
        sections=(SectionEntry("MS_CFG", 0x000D3000, 32),),
        flash_windows=(AddressInterval(0x000D2108, 0x000DC000, "upper"),),
    )
    mfk_base = _make_rom_with_vqbh(rom_size=0x100000, anchor=SEVEN_MFK_ANCHOR, header=mfk_hdr)
    mfk_tune = bytearray(mfk_base)
    mfk_tune[0x8500] ^= 0x22
    recalc_dual_sum16(mfk_tune)
    mfk_tune_bytes = bytes(mfk_tune)

    validate_write_image(mfk_tune_bytes, mode="cal_only", reference_image=mfk_base)

    # End-to-end simulator: write_calibrations blocks jk78c pre-erase, succeeds on 7mfk.
    sim_jk = HitachiEcuSimulator(jk78c_base)
    flasher_jk = _make_flasher(sim_jk)
    with pytest.raises(FlashSafetyViolationError, match=r"\[0x008200\.\.0x01FFFF\]"):
        flasher_jk.write_calibrations(jk78c_tune_bytes, reference_image=jk78c_base)
    assert bytes(sim_jk.flash) == jk78c_base
    assert sim_jk.in_bootloader is False

    sim_mfk = HitachiEcuSimulator(mfk_base)
    flasher_mfk = _make_flasher(sim_mfk)
    rep_mfk = flasher_mfk.write_calibrations(mfk_tune_bytes, reference_image=mfk_base)
    assert rep_mfk.ok is True
    assert rep_mfk.mode == "cal_only"
    assert bytes(sim_mfk.flash) == mfk_tune_bytes


def test_probe_cal_only_and_auto_cal_only_force_full_write_for_lower_window_and_corrupt_vqbh() -> (
    None
):
    jk78c_hdr = VqBuildHeader(
        code_layout_id="jk78c",
        checksum_layout_id="sh7058_jk78c",
        features_mask=mask_from_features(["map_switching"]),
        flash_windows=(AddressInterval(0x0001CB08, 0x0001E260, "lower"),),
    )
    jk78c_base = _make_rom_with_vqbh(rom_size=0x100000, anchor=JK78C_ANCHOR, header=jk78c_hdr)
    jk78c_tune = bytearray(jk78c_base)
    jk78c_tune[0x8500] ^= 0x77
    recalc_dual_sum16(jk78c_tune)
    jk78c_tune_bytes = bytes(jk78c_tune)

    seen_pdus: list[bytes] = []
    sim = HitachiEcuSimulator(jk78c_base)
    flasher = _make_flasher(sim, seen_pdus=seen_pdus)

    # probe_cal_only_eligible fails closed BEFORE issuing any CAN traffic!
    assert flasher.probe_cal_only_eligible(jk78c_tune_bytes, baseline_image=jk78c_base) is False
    assert seen_pdus == []

    # write_rom(auto_cal_only=True, baseline_image=...) falls back to 34 82 Full Flash.
    rep_base = flasher.write_rom(
        jk78c_tune_bytes,
        reference_image=None,
        auto_cal_only=True,
        baseline_image=jk78c_base,
    )
    assert rep_base.ok is True
    assert rep_base.mode == "full"
    assert bytes(sim.flash) == jk78c_tune_bytes

    # write_rom(auto_cal_only=True, reference_image=...) ALSO falls back to 34 82 Full Flash.
    sim.flash[:] = jk78c_base
    rep_ref = flasher.write_rom(
        jk78c_tune_bytes,
        reference_image=jk78c_base,
        auto_cal_only=True,
    )
    assert rep_ref.ok is True
    assert rep_ref.mode == "full"
    assert bytes(sim.flash) == jk78c_tune_bytes

    # Corrupt VQBH in target/baseline -> probe_cal_only_eligible returns False with zero CAN reads.
    corrupt_base = bytearray(jk78c_base)
    corrupt_base[JK78C_ANCHOR + 16] ^= 0xFF
    recalc_dual_sum16(corrupt_base)
    corrupt_tune = bytearray(corrupt_base)
    corrupt_tune[0x8500] ^= 0x11
    recalc_dual_sum16(corrupt_tune)

    seen_pdus.clear()
    assert (
        flasher.probe_cal_only_eligible(bytes(corrupt_tune), baseline_image=bytes(corrupt_base))
        is False
    )
    assert seen_pdus == []

    # Upper-window 7mfk VQBH -> probe_cal_only_eligible returns True and detects section mismatch
    # even with colliding SUM16_B!
    sec_addr = 0x000D3000
    mfk_hdr = VqBuildHeader(
        code_layout_id="7mfk",
        checksum_layout_id="sh7058_7mfk",
        features_mask=mask_from_features(["map_switching"]),
        sections=(SectionEntry("MS_SLOTS", sec_addr, 0x800),),
        flash_windows=(AddressInterval(0x000D2108, 0x000DC000, "upper"),),
    )
    mfk_base = _make_rom_with_vqbh(rom_size=0x100000, anchor=SEVEN_MFK_ANCHOR, header=mfk_hdr)
    mfk_tune = bytearray(mfk_base)
    mfk_tune[0x8500] ^= 0x44
    recalc_dual_sum16(mfk_tune)
    mfk_tune_bytes = bytes(mfk_tune)

    sim_mfk = HitachiEcuSimulator(mfk_base)
    flasher_mfk = _make_flasher(sim_mfk)
    assert flasher_mfk.probe_cal_only_eligible(mfk_tune_bytes, baseline_image=mfk_base) is True

    # Mutate ECU MS_SLOTS with balanced words (SUM16_B collides) -> caught by VQBH.sections probe.
    ecu_mod = bytearray(mfk_base)
    w0 = struct.unpack_from(">H", ecu_mod, sec_addr)[0]
    w1 = struct.unpack_from(">H", ecu_mod, sec_addr + 2)[0]
    struct.pack_into(">H", ecu_mod, sec_addr, (w0 + 1) & 0xFFFF)
    struct.pack_into(">H", ecu_mod, sec_addr + 2, (w1 - 1) & 0xFFFF)
    recalc_dual_sum16(ecu_mod)
    assert ecu_mod[CAL_END : CAL_END + 2] == mfk_tune_bytes[CAL_END : CAL_END + 2]
    sim_mfk.flash[:] = ecu_mod
    assert flasher_mfk.probe_cal_only_eligible(mfk_tune_bytes, baseline_image=mfk_base) is False


def test_read_vq_build_header_stock_1_read_and_v2_2_to_3_reads() -> None:
    # 1. Stock ECU -> returns None in exact 1 SID 0x23 read and exits to 10 81.
    stock = build_synthetic_rom(rom_size=0x100000)
    seen_pdus: list[bytes] = []
    sim_stock = HitachiEcuSimulator(stock)
    flasher_stock = _make_flasher(sim_stock, seen_pdus=seen_pdus)

    assert flasher_stock.read_vq_build_header(SH7058_DEFAULT_ANCHOR, rom_size=0x100000) is None
    sid23_stock = [pdu for pdu in seen_pdus if pdu and pdu[0] == 0x23]
    assert len(sid23_stock) == 1
    assert seen_pdus[0] == b"\x10\xfb"
    assert seen_pdus[-1] == b"\x10\x81"
    assert sim_stock.session == 0x81

    # 2. Compact binary VQBH v2 (~160 B -> 3 SID 0x23 reads) decodes full header identically.
    hdr = VqBuildHeader(
        code_layout_id="1me3b",
        checksum_layout_id="sh7059_1me3b",
        features_mask=mask_from_features(
            ["map_switching", "launch_control", "can_telemetry", "live_tuning"],
            has_mspe=True,
        ),
        patch_pack_version="2026.12.1",
        base_xmlid="1ME3B",
        sections=(
            SectionEntry("MS_SLOTS", 0x00138000, 0x2000),
            SectionEntry("MS_CFG", 0x0013F000, 32),
            SectionEntry("LT_CFG", 0x00142300, 32),
            SectionEntry("CAN_CFG", 0x00142400, 32),
            SectionEntry("LC_CFG", 0x00142500, 32),
        ),
        lt_pool_ram_base=0xFFFF9200,
        lt_pool_size=0x300,
        tx_mailbox=20,
        rx_mailbox=21,
        base_can_id=0x6F0,
        flash_windows=(AddressInterval(0x00136000, 0x00144000, "upper"),),
        ram_windows=(AddressInterval(0xFFFF9000, 0xFFFF9800, "ram"),),
        write_journal=(JournalEntry(0x00080120, bytes.fromhex("05000000")),),
    )
    blob = encode_vqbh(hdr)
    expected_reads = math.ceil(len(blob) / 63)
    assert 2 <= expected_reads <= 3

    rom_v2 = _make_rom_with_vqbh(rom_size=0x180000, anchor=SH7059_DEFAULT_ANCHOR, header=hdr)
    rb_hdr_v2 = parse_vqbh(rom_v2, SH7059_DEFAULT_ANCHOR)
    assert rb_hdr_v2 is not None
    rb_expected = vqbh_to_dict(rb_hdr_v2)

    seen_pdus.clear()
    sim_v2 = HitachiEcuSimulator(rom_v2)
    flasher_v2 = _make_flasher(sim_v2, seen_pdus=seen_pdus)

    decoded = flasher_v2.read_vq_build_header(SH7059_DEFAULT_ANCHOR, rom_size=0x180000)
    assert decoded == rb_expected
    sid23_v2 = [pdu for pdu in seen_pdus if pdu and pdu[0] == 0x23]
    assert len(sid23_v2) == expected_reads
    assert seen_pdus[0] == b"\x10\xfb"
    assert seen_pdus[-1] == b"\x10\x81"
    assert sim_v2.session == 0x81

    # 3. Minimal VQBH v2 (<= 63 B) decodes in exact 1 SID 0x23 read.
    tiny_hdr = VqBuildHeader(
        code_layout_id="7mfk",
        checksum_layout_id="std",
        features_mask=0,
    )
    tiny_blob = encode_vqbh(tiny_hdr)
    assert len(tiny_blob) <= 63
    rom_tiny = _make_rom_with_vqbh(rom_size=0x100000, anchor=SEVEN_MFK_ANCHOR, header=tiny_hdr)
    seen_pdus.clear()
    sim_tiny = HitachiEcuSimulator(rom_tiny)
    flasher_tiny = _make_flasher(sim_tiny, seen_pdus=seen_pdus)
    tiny_decoded = flasher_tiny.read_vq_build_header(SEVEN_MFK_ANCHOR, rom_size=0x100000)
    assert tiny_decoded is not None
    assert tiny_decoded["code_layout_id"] == "7mfk"
    assert tiny_decoded["anchor_addr"] == SEVEN_MFK_ANCHOR
    assert len([pdu for pdu in seen_pdus if pdu and pdu[0] == 0x23]) == 1

    # 4. Corrupt VQBH CRC32 or invalid size raises FlashSafetyViolationError & exits to 10 81.
    bad_crc_rom = bytearray(rom_v2)
    bad_crc_rom[SH7059_DEFAULT_ANCHOR + 24] ^= 0xFF
    sim_bad = HitachiEcuSimulator(bytes(bad_crc_rom))
    flasher_bad = _make_flasher(sim_bad)
    with pytest.raises(FlashSafetyViolationError, match="CRC32"):
        flasher_bad.read_vq_build_header(SH7059_DEFAULT_ANCHOR, rom_size=0x180000)
    assert sim_bad.session == 0x81

    bad_size_rom = bytearray(rom_v2)
    struct.pack_into(">H", bad_size_rom, SH7059_DEFAULT_ANCHOR + 6, 0x0300)  # exceeds 0x180000
    sim_bad_sz = HitachiEcuSimulator(bytes(bad_size_rom))
    flasher_bad_sz = _make_flasher(sim_bad_sz)
    with pytest.raises(FlashSafetyViolationError, match="exceeds rom_size"):
        flasher_bad_sz.read_vq_build_header(SH7059_DEFAULT_ANCHOR, rom_size=0x180000)
    assert sim_bad_sz.session == 0x81

    # Confirm cal_only blocks count still matches CAL_END - CAL_START for 7mfk baseline test.
    assert (CAL_END - CAL_START) % 128 == 0


def test_vqbh_cross_codec_wire_parity_across_v2_and_v1_vectors() -> None:
    """rom_builder.vqbh and hitachi_flasher.vqbh_probe decode identical dicts on all vectors."""
    # 1. Minimal 1-feature VQBH v2 vector.
    hdr_1feat = VqBuildHeader(
        code_layout_id="7mfk",
        checksum_layout_id="sh7058_7mfk",
        features_mask=mask_from_features(["map_switching"]),
        patch_pack_version="2026.12.1",
        base_xmlid="JK08A",
        sections=(
            SectionEntry("MS_SLOTS", 0x000D3000, 0x1000),
            SectionEntry("MS_CFG", 0x000D4000, 32),
        ),
        flash_windows=(AddressInterval(0x000D2108, 0x000D5000, "upper"),),
    )
    rom_1feat = _make_rom_with_vqbh(rom_size=0x100000, anchor=SEVEN_MFK_ANCHOR, header=hdr_1feat)
    rb_1feat = parse_vqbh(rom_1feat, SEVEN_MFK_ANCHOR)
    assert rb_1feat is not None
    assert parse_vqbh_bytes(rom_1feat, SEVEN_MFK_ANCHOR) == vqbh_to_dict(rb_1feat)

    # 2. Full 5-feature + mspe + custom section + write_journal VQBH v2 vector.
    hdr_5feat = VqBuildHeader(
        code_layout_id="1me3b",
        checksum_layout_id="sh7059_1me3b",
        features_mask=mask_from_features(
            [
                "map_switching",
                "launch_control",
                "can_telemetry",
                "rotational_idle",
                "live_tuning",
            ],
            has_mspe=True,
        ),
        patch_pack_version="2026.12.2",
        base_xmlid="1ME3B",
        sections=(
            SectionEntry("MS_SLOTS", 0x00138000, 0x2000),
            SectionEntry("MS_CFG", 0x0013A000, 32),
            SectionEntry("MS_PE", 0x0013A020, 16),
            SectionEntry("CAN_CFG", 0x0013A040, 32),
            SectionEntry("LT_CFG", 0x0013A060, 32),
            SectionEntry("LC_CFG", 0x0013A080, 32),
            SectionEntry("RI_CFG", 0x0013A0A0, 32),
            SectionEntry("CUSTOM_AUX", 0x0013B000, 64),
        ),
        lt_pool_ram_base=0xFFFF1180,
        lt_pool_size=0x4000,
        tx_mailbox=20,
        rx_mailbox=21,
        base_can_id=0x6F0,
        flash_windows=(
            AddressInterval(0x00136000, 0x0013C000, "upper_0"),
            AddressInterval(0x00140000, 0x00144000, "upper_1"),
        ),
        ram_windows=(
            AddressInterval(0xFFFF1180, 0xFFFF5180, "lt_pool"),
            AddressInterval(0xFFFF9000, 0xFFFF9400, "patch_ram"),
        ),
        write_journal=(
            JournalEntry(0x00080120, bytes.fromhex("05000000")),
            JournalEntry(0x00080134, bytes.fromhex("deadbeef0102")),
        ),
    )
    rom_5feat = _make_rom_with_vqbh(
        rom_size=0x180000, anchor=SH7059_DEFAULT_ANCHOR, header=hdr_5feat
    )
    rb_5feat = parse_vqbh(rom_5feat, SH7059_DEFAULT_ANCHOR)
    assert rb_5feat is not None
    assert parse_vqbh_bytes(rom_5feat, SH7059_DEFAULT_ANCHOR) == vqbh_to_dict(rb_5feat)

    # 3. Legacy VQBH v1 JSON vector.
    v1_blob = _encode_v1_json_vqbh(
        {
            "code_layout_id": "jk78c",
            "checksum_layout_id": "sh7058_jk78c",
            "features_mask": mask_from_features(["map_switching", "can_telemetry"]),
            "patch_pack_version": "1.0.0",
            "base_xmlid": "JK78C",
            "lt_pool_ram_base": 0xFFFF8800,
            "lt_pool_size": 0x800,
            "tx_mailbox": 17,
            "rx_mailbox": 18,
            "base_can_id": 0x6F0,
            "sections": {
                "MS_CFG": {"base": 0x000D6800, "size": 32},
                "CAN_CFG": {"base": 0x000D6900, "size": 32},
            },
            "flash_windows": [[0x0001CAAC, 0x0001E2F4], [0x000D6800, 0x000D7000]],
            "ram_windows": [[0xFFFF8800, 0xFFFF9000]],
        }
    )
    rom_v1 = bytearray(build_synthetic_rom(rom_size=0x100000))
    rom_v1[JK78C_ANCHOR : JK78C_ANCHOR + len(v1_blob)] = v1_blob
    rb_v1, rb_v1_extra = parse_vqbh_with_extra(rom_v1, JK78C_ANCHOR)
    assert rb_v1 is not None
    rb_v1_plain = parse_vqbh(rom_v1, JK78C_ANCHOR)
    assert rb_v1_plain is not None
    decoded_v1 = parse_vqbh_bytes(rom_v1, JK78C_ANCHOR)
    assert decoded_v1 == vqbh_to_dict(rb_v1, raw_v1_extra=rb_v1_extra)
    assert decoded_v1 == vqbh_to_dict(rb_v1_plain)
