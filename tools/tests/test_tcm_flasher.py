"""Offline unit and simulated E2E tests for Bosch GS19 MPC555 TCM K-Line flasher (#339)."""

from __future__ import annotations

import json
import struct
from typing import TYPE_CHECKING, Any

import pytest
from nulz_studio_sdk import ChecksumError, TransportError
from romcore import rom as romkit

from tools import tcm_flasher as tcm_cli
from tools.nulz_vq_plugin.checksums_bosch import (
    MPC555_DAC_SIZE,
    MPC555_NON_BL_SIZE,
    MPC555_ROM_SIZE,
    MPC555_SRAM_SIZE,
    recalculate_mpc555_image,
    validate_mpc555_image,
)
from tools.nulz_vq_plugin.flashers_tcm import (
    MPC555_BAUD_IDS,
    MPC555_BAUD_SELECTORS,
    MPC555_BLOCK_DESCRIPTOR_OFFSETS,
    MPC555_ERASE_BLOCKS,
    MPC555_READ_BAUD_OPTIONS,
    NissanTcmFlashProvider,
    NissanTcmMpc555Config,
)
from tools.nulz_vq_plugin.kwp2000_kline import (
    KWP_SESSION_DEFAULT,
    Kwp2000KlineClient,
)
from tools.nulz_vq_plugin.tcm_flasher import BoschGs19TcmFlasher
from tools.nulz_vq_plugin.tcm_flasher_crypto import (
    AN50_NRC22_RAW_THRESHOLD,
    AN50_WDG_RAW_THRESHOLD,
    an50_raw_to_celsius,
    decode_mpc555_baud_selector,
    derive_key_27_app_diag,
    derive_key_27_level1,
    derive_key_27_level2,
    encode_mpc555_baud_selector,
    feistel_decrypt_bytes,
    feistel_decrypt_word,
    feistel_encrypt_bytes,
    feistel_encrypt_word,
    sec27_level2_params,
    validate_mpc555_baudrate,
)
from tools.nulz_vq_plugin.tcm_flasher_sim import BoschGs19TcmSimulator
from tools.nulz_vq_plugin.tcm_flasher_types import (
    TcmFlashCancelledError,
    TcmFlasherConfig,
    TcmFlashProtocolError,
    TcmFlashSafetyViolationError,
    TcmFlashThermalCutoffError,
    TcmFlashWriteInterruptedError,
)

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(scope="module")
def jk04c_stock() -> bytes:
    return romkit.load("JK04C").data


@pytest.fixture(scope="module")
def jk04d_stock() -> bytes:
    return romkit.load("JK04D").data


def _fast_flasher_config(**overrides: Any) -> TcmFlasherConfig:
    defaults: dict[str, Any] = {
        "read_baudrate": 38_400,
        "write_baudrate": 38_400,
        "erase_poll_interval_s": 0.0,
        "sum16_poll_interval_s": 0.0,
        "handoff_delay_s": 0.0,
        "post_reset_delay_s": 0.0,
        "idle_before_init_s": 0.0,
        "post_baud_delay_s": 0.0,
        "session_timeout_s": 0.0,
    }
    defaults.update(overrides)
    return TcmFlasherConfig(**defaults)


def _fast_provider_config(**overrides: Any) -> NissanTcmMpc555Config:
    defaults: dict[str, Any] = {
        "read_baudrate": 38_400,
        "write_baudrate": 38_400,
        "erase_poll_interval_s": 0.0,
        "sum16_poll_interval_s": 0.0,
        "handoff_delay_s": 0.0,
        "post_reset_delay_s": 0.0,
        "idle_before_init_s": 0.0,
        "post_baud_delay_s": 0.0,
        "session_timeout_s": 0.0,
    }
    defaults.update(overrides)
    return NissanTcmMpc555Config(**defaults)


def _tuned_dac_448k(stock: bytes, xor_byte: int = 0x04) -> bytes:
    edited = bytearray(stock)
    edited[0x06A9E4] ^= xor_byte
    return recalculate_mpc555_image(edited, expected_kind="full_448k")


# ---------------------------------------------------------------------------
# 1. Offline validator (448 KiB / 384 KiB / 64 KiB DAC14933)
# ---------------------------------------------------------------------------


def test_offline_validator_all_three_scopes_and_recalculation(
    jk04c_stock: bytes,
    jk04d_stock: bytes,
) -> None:
    # 448 KiB full image
    v448 = validate_mpc555_image(jk04c_stock)
    assert v448.ok is True
    assert v448.image_kind == "full_448k"
    assert v448.base_address == 0x000000
    assert len(v448.report.domains) == 22
    assert v448.tags == {
        "bb": "BB020209",
        "cbbb": "CBBB0202",
        "cobb": "COBB0202",
        "dac": "DAC14933",
    }
    assert v448.sum16["dac_payload"] == 0x7A79
    assert v448.sum16["dac_full_64k"] == 0xBA39
    assert v448.sum16["non_bootloader"] == 0x0FB0

    by_key = {d.key: d.stored for d in v448.report.domains}
    assert by_key["cbbb_start"] == 0xC0AF
    assert by_key["cbbb_end"] == 0x258E
    assert by_key["cobb_start"] == 0x79EF
    assert by_key["cobb_end"] == 0x1498
    assert by_key["dac_start"] == 0x41D7
    assert by_key["dac_end"] == 0xE47E
    assert by_key["bb_block_crc"] == 0xD8FA
    assert by_key["cbbb_block_crc"] == 0xC106
    assert by_key["cobb_block_crc"] == 0x85E6
    assert by_key["dac_block_crc"] == 0xAA62

    # 384 KiB non-BL image (JK04D payload 0x010000..0x06FFFF)
    non_bl_384k = jk04d_stock[0x10000:]
    assert len(non_bl_384k) == MPC555_NON_BL_SIZE
    v384 = validate_mpc555_image(non_bl_384k)
    assert v384.ok is True
    assert v384.image_kind == "non_bl_384k"
    assert v384.base_address == 0x010000
    assert v384.sum16["non_bootloader"] == 0x1047
    assert v384.sum16["dac_payload"] == 0x7A79
    assert v384.sum16["dac_full_64k"] == 0xBA39
    assert "bb_body" not in v384.sum16

    # Edit COBB + DAC inside 384 KiB image -> recalculate updates block CRCs cleanly
    dirty_384 = bytearray(non_bl_384k)
    dirty_384[0x054EC5 - 0x10000] = 0x00
    dirty_384[0x06A9E4 - 0x10000] ^= 0x03
    assert validate_mpc555_image(dirty_384).ok is False
    fixed_384 = recalculate_mpc555_image(dirty_384, expected_kind="non_bl_384k")
    assert validate_mpc555_image(fixed_384, expected_kind="non_bl_384k").ok is True

    # 64 KiB DAC14933-only image (0x060000..0x06FFFF)
    dac_64k = jk04c_stock[0x60000:]
    assert len(dac_64k) == MPC555_DAC_SIZE
    v64 = validate_mpc555_image(dac_64k)
    assert v64.ok is True
    assert v64.image_kind == "dac_64k"
    assert v64.base_address == 0x060000
    assert v64.tags == {"dac": "DAC14933"}
    assert v64.sum16 == {
        "dac_crc_range": 0x776F,
        "dac_payload": 0x7A79,
        "dac_full_64k": 0xBA39,
    }

    dirty_64 = bytearray(dac_64k)
    dirty_64[0x0A00] ^= 0x15
    assert validate_mpc555_image(dirty_64).ok is False
    fixed_64 = recalculate_mpc555_image(dirty_64, expected_kind="dac_64k")
    v64_fixed = validate_mpc555_image(fixed_64, expected_kind="dac_64k")
    assert v64_fixed.ok is True
    assert fixed_64[0xFFFC:0xFFFE] != dac_64k[0xFFFC:0xFFFE]

    # Fail-closed rejections: wrong size, kind mismatch, corrupted sentinel, corrupted header
    assert validate_mpc555_image(b"\x00" * 1024).ok is False
    assert validate_mpc555_image(dac_64k, expected_kind="full_448k").ok is False

    bad_sent = bytearray(dac_64k)
    bad_sent[0x00] = 0xFF
    assert validate_mpc555_image(bad_sent).ok is False
    with pytest.raises(ChecksumError, match="commit sentinel dac_commit_zero"):
        recalculate_mpc555_image(bad_sent)

    bad_hdr = bytearray(dac_64k)
    bad_hdr[0x88:0x8C] = b"\x00\x00\x00\x00"
    assert validate_mpc555_image(bad_hdr).ok is False
    with pytest.raises(ChecksumError, match="block descriptor pair dac"):
        recalculate_mpc555_image(bad_hdr)


# ---------------------------------------------------------------------------
# 2. SID 0x27 algorithms and Feistel 0xB443F44C test vectors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("seed", "exp_l1_0", "exp_l1_1", "exp_idx", "exp_shifts", "exp_l2", "exp_app"),
    [
        (0x00000000, 0x00000000, 0x00000000, 0, 31, 0x00000000, 0x131B131B),
        (0xFFFFFFFF, 0xCF1F9CBC, 0xDC2B69E9, 15, 158, 0xA00197D2, 0x141C141C),
        (0x12345678, 0xA26BD46E, 0x06C3F84D, 1, 48, 0xD649802C, 0xD17A4958),
        (0xA55A1234, 0x361FF897, 0x6C3FF12E, 3, 50, 0xC970A3D8, 0x5F49D17A),
        (0x20010809, 0xB289A78C, 0x27071F89, 8, 99, 0x30367553, 0x0F1312D3),
        (0x00000001, 0x948A25AA, 0x6B001BC5, 8, 95, 0x2ED118BF, 0x131B1313),
        (0xDEADBEEF, 0x47A3F921, 0x8F47F242, 15, 158, 0xF1C068C9, 0x38AE3C9C),
        (0x80000000, 0xE2D54037, 0x87BED0FF, 0, 31, 0xDA313EFC, 0x031B131B),
    ],
)
def test_sid27_algorithms_match_silicon_vectors(
    seed: int,
    exp_l1_0: int,
    exp_l1_1: int,
    exp_idx: int,
    exp_shifts: int,
    exp_l2: int,
    exp_app: int,
) -> None:
    seed_bytes = struct.pack(">I", seed)
    assert derive_key_27_level1(seed_bytes, extra=0) == struct.pack(">I", exp_l1_0)
    assert derive_key_27_level1(seed, extra=1) == struct.pack(">I", exp_l1_1)
    assert sec27_level2_params(seed_bytes) == (exp_idx, exp_shifts)
    assert derive_key_27_level2(seed_bytes) == struct.pack(">I", exp_l2)
    assert derive_key_27_app_diag(seed_bytes) == struct.pack(">I", exp_app)


def test_feistel_0xb443f44c_vectors_and_alignment() -> None:
    vectors = (
        (0x00000000, 0xA1E58550),
        (0xFFFFFFFF, 0x7CF47AB4),
        (0x12345678, 0x3C742792),
        (0x44414331, 0x33509107),
        (0x4800012E, 0x4FCAC336),
    )
    for pt, ct in vectors:
        assert feistel_encrypt_word(pt) == ct
        assert feistel_decrypt_word(ct) == pt

    raw = b"".join(struct.pack(">I", pt) for pt, _ in vectors)
    enc = feistel_encrypt_bytes(raw)
    assert enc == b"".join(struct.pack(">I", ct) for _, ct in vectors)
    assert feistel_decrypt_bytes(enc) == raw

    with pytest.raises(ValueError, match="multiple of 4 bytes"):
        feistel_encrypt_bytes(b"123")
    with pytest.raises(ValueError, match="multiple of 4 bytes"):
        feistel_decrypt_bytes(b"12345")


# ---------------------------------------------------------------------------
# 3. Baud-rate validation and 4-byte custom 24-bit selection
# ---------------------------------------------------------------------------


def test_baud_validation_rejects_57600_and_115200_locally_and_supports_custom_24bit(
    jk04c_stock: bytes,
) -> None:
    assert 57_600 not in MPC555_BAUD_IDS
    assert 115_200 not in MPC555_BAUD_IDS
    assert 57_600 not in MPC555_BAUD_SELECTORS
    assert 115_200 not in MPC555_BAUD_SELECTORS
    option_bauds = [b for _label, b in MPC555_READ_BAUD_OPTIONS]
    assert option_bauds == [10_400, 38_400, 62_500, 100_000, 125_000]
    assert len(MPC555_BLOCK_DESCRIPTOR_OFFSETS) == 6
    assert len(MPC555_ERASE_BLOCKS) == 14

    for bad_baud in (57_600, 115_200, 230_400):
        with pytest.raises(ValueError, match=r"\+/-1\.9%"):
            validate_mpc555_baudrate(bad_baud)

    assert encode_mpc555_baud_selector(38_400) == b"\x03"
    assert encode_mpc555_baud_selector(62_500) == b"\x06\x00\xf4\x24"
    assert encode_mpc555_baud_selector(100_000) == b"\x06\x01\x86\xa0"
    assert encode_mpc555_baud_selector(125_000) == b"\x06\x01\xe8\x48"
    assert decode_mpc555_baud_selector(b"\x06\x01\xe8\x48") == 125_000
    assert decode_mpc555_baud_selector(b"\x7f") == 100_800
    assert decode_mpc555_baud_selector(b"\x87") == 124_800

    # Local rejection occurs BEFORE any SID 0x10 frame is transmitted on the wire.
    sim = BoschGs19TcmSimulator(jk04c_stock)
    client = Kwp2000KlineClient(
        sim,
        target_addr=0x18,
        source_addr=0xF1,
        idle_before_init_s=0.0,
        post_baud_delay_s=0.0,
        sleep=lambda _s: None,
    )
    for bad_baud, bad_id in ((57_600, 0x04), (115_200, 0x05)):
        with pytest.raises(ValueError):
            client.switch_baudrate(session_id=KWP_SESSION_DEFAULT, target_baud=bad_baud)
        with pytest.raises(ValueError):
            client.switch_baudrate(
                session_id=KWP_SESSION_DEFAULT, target_baud=bad_baud, baud_id=bad_id
            )
    assert sim.rx_pdus == []

    # Provider rejects 57600/115200 on both read and write baud setters.
    prov = NissanTcmFlashProvider(sleep=lambda _s: None)
    for bad_baud in (57_600, 115_200):
        with pytest.raises(ValueError):
            prov.set_read_baudrate(bad_baud)
        with pytest.raises(ValueError):
            prov.set_write_baudrate(bad_baud)

    # Custom 24-bit 0x06 baud switches succeed over the wire for 62500 / 100000 / 125000.
    client.start_communication()
    for custom_baud, expected_sel in (
        (62_500, b"\x06\x00\xf4\x24"),
        (100_000, b"\x06\x01\x86\xa0"),
        (125_000, b"\x06\x01\xe8\x48"),
    ):
        assert client.switch_baudrate(session_id=KWP_SESSION_DEFAULT, target_baud=custom_baud)
        assert client.active_baudrate == custom_baud
        assert sim.ecu_baudrate == custom_baud
        assert (b"\x10\x81" + expected_sel) in sim.rx_pdus


# ---------------------------------------------------------------------------
# 4. Pre-10 85 host safety preflight guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field_name", "bad_value", "expected_exc", "match_text"),
    [
        ("engine_rpm", 750.0, TcmFlashSafetyViolationError, "engine must be OFF"),
        ("vss_at_kmh", 5.0, TcmFlashSafetyViolationError, "vehicle must be stationary"),
        ("output_rev_rpm", 128.0, TcmFlashSafetyViolationError, "vehicle must be stationary"),
        ("selector_raw", 0x80, TcmFlashSafetyViolationError, r"selector lever must be in P/N"),
        ("selector_raw", 0x8C, TcmFlashSafetyViolationError, r"selector lever must be in P/N"),
        ("battery_voltage_v", 10.8, TcmFlashSafetyViolationError, "TCM battery voltage"),
        ("adapter_voltage_v", 10.9, TcmFlashSafetyViolationError, "adapter battery voltage"),
        ("an50_mv_override", 4950, TcmFlashSafetyViolationError, "AN50 PCB temperature sensor"),
        ("pcb_temp_c", 72.0, TcmFlashThermalCutoffError, r"PCB temperature \(AN50\)"),
    ],
)
def test_preflight_blocks_before_sending_10_85(
    jk04c_stock: bytes,
    field_name: str,
    bad_value: Any,
    expected_exc: type[Exception],
    match_text: str,
) -> None:
    sim = BoschGs19TcmSimulator(jk04c_stock)
    if field_name == "pcb_temp_c":
        sim.set_pcb_temp_c(float(bad_value))
    else:
        setattr(sim, field_name, bad_value)
    tuned = _tuned_dac_448k(jk04c_stock)
    flasher = BoschGs19TcmFlasher(sim, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(expected_exc, match=match_text):
        flasher.write_dac_calibration(tuned)

    # Zero SID 0x10 0x85 frames ever sent; TCM remained in Application and untouched.
    assert not any(p.startswith(b"\x10\x85") for p in sim.rx_pdus)
    assert sim.in_bootloader is False
    assert sim.erase_history == []
    assert bytes(sim.flash) == jk04c_stock


# ---------------------------------------------------------------------------
# 5. Simulated E2E read, commit-last DAC write, full non-BL write, abort, recovery, thermal
# ---------------------------------------------------------------------------


def test_simulated_e2e_fast_flash_and_sram_read_at_custom_125k_baud(jk04c_stock: bytes) -> None:
    sim = BoschGs19TcmSimulator(jk04c_stock)
    sim.sram[0:16] = b"GS19_SRAM_PROBE!"
    sim.sram[-8:] = b"END_SRAM"
    prov = NissanTcmFlashProvider(
        _fast_provider_config(read_baudrate=125_000),
        sleep=lambda _s: None,
    )
    assert prov.capabilities().write_hardware_qualified is False
    assert prov.capabilities().read_only_default is True

    dumped = prov.read_rom(sim)
    assert len(dumped) == MPC555_ROM_SIZE
    assert dumped == jk04c_stock
    assert b"\x10\x81\x06\x01\xe8\x48" in sim.rx_pdus
    assert 125_000 in sim.baud_history

    sram = prov.read_sram(sim)
    assert len(sram) == MPC555_SRAM_SIZE
    assert sram[0:16] == b"GS19_SRAM_PROBE!"
    assert sram[-8:] == b"END_SRAM"


def test_simulated_e2e_dac14933_commit_last_plaintext_and_feistel(
    jk04c_stock: bytes,
    tmp_path: Path,
) -> None:
    tuned_448 = _tuned_dac_448k(jk04c_stock, xor_byte=0x0A)
    dac_64k = tuned_448[0x60000:]

    # A. Plaintext fmt=0x00 + Level 1 (27 09/0A) + 125,000 bps custom 0x06 + atomic backup.
    sim_a = BoschGs19TcmSimulator(jk04c_stock)
    bkp_path = tmp_path / "jk04c-pre-dac-backup.bin"
    flasher_a = BoschGs19TcmFlasher(
        sim_a,
        config=_fast_flasher_config(
            read_baudrate=62_500,
            write_baudrate=125_000,
            data_format=0x00,
            security_level="level1",
        ),
        sleep=lambda _s: None,
    )
    rep_a = flasher_a.write_dac_calibration(dac_64k, backup_path=bkp_path)
    assert rep_a.ok is True
    assert rep_a.mode == "dac_only"
    assert rep_a.erase_range == (0x060000, 0x06FFFF)
    assert rep_a.baudrate == 125_000
    assert rep_a.rebooted is True
    assert rep_a.post_reset_identity is not None
    assert rep_a.post_reset_identity.in_bootloader is False
    assert bkp_path.read_bytes() == jk04c_stock
    assert bytes(sim_a.flash) == tuned_448
    # Only CMF-B blocks 4..5 erased; CMF-A untouched; commit sentinel written LAST!
    assert sim_a.erase_history == [(0x060000, 0x06FFFF)]
    assert sim_a.download_history == [
        (0x060080, 65_408, 0x00),
        (0x060000, 64, 0x00),
    ]
    assert b"\x10\x85\x06\x01\xe8\x48" in sim_a.rx_pdus
    assert any(p == b"\x27\x09" for p in sim_a.rx_pdus)

    # B. Feistel 0xB443F44C (fmt=0x02) + Level 2 (27 01/02) + 38,400 bps via FlashProvider.
    sim_b = BoschGs19TcmSimulator(jk04c_stock)
    prov = NissanTcmFlashProvider(
        _fast_provider_config(
            read_baudrate=38_400,
            write_baudrate=38_400,
            data_format=0x02,
            security_level="level2",
        ),
        sleep=lambda _s: None,
    )
    assert prov.write_rom(sim_b, tuned_448, confirmed=False).ok is False
    res_b = prov.write_rom(sim_b, tuned_448, confirmed=True)
    assert res_b.ok is True, res_b.detail
    assert res_b.ecu_modified is True
    assert bytes(sim_b.flash) == tuned_448
    assert sim_b.erase_history == [(0x060000, 0x06FFFF)]
    assert sim_b.download_history == [
        (0x060080, 65_408, 0x02),
        (0x060000, 64, 0x02),
    ]
    assert any(p == b"\x27\x01" for p in sim_b.rx_pdus)
    assert sim_b.in_bootloader is False


def test_simulated_e2e_full_non_bl_jk04c_to_jk04d_and_opt_in_guard(
    jk04c_stock: bytes,
    jk04d_stock: bytes,
) -> None:
    sim = BoschGs19TcmSimulator(jk04c_stock)
    flasher = BoschGs19TcmFlasher(
        sim,
        config=_fast_flasher_config(read_baudrate=100_000, write_baudrate=100_000),
        sleep=lambda _s: None,
    )
    prov = NissanTcmFlashProvider(
        _fast_provider_config(read_baudrate=100_000, write_baudrate=100_000),
        sleep=lambda _s: None,
    )
    # Direct write_dac_calibration() and allow_full_non_bl=False MUST fail closed on COBB0202 diff.
    with pytest.raises(TcmFlashSafetyViolationError, match="COBB0202"):
        flasher.write_dac_calibration(jk04d_stock)
    blocked = prov.write_rom(sim, jk04d_stock, confirmed=True, allow_full_non_bl=False)
    assert blocked.ok is False
    assert blocked.ecu_modified is False
    assert "COBB0202" in blocked.detail
    assert sim.erase_history == []

    # Protected bootloader blocks 0..1 are always rejected by write_blocks().
    for bad_blocks in ([0], [1], [0, 12]):
        rej = prov.write_blocks(sim, jk04d_stock, bad_blocks, confirmed=True)
        assert rej.ok is False
        assert rej.ecu_modified is False
        assert "BB020209" in rej.detail

    # Explicit allow_full_non_bl=False blocks non-DAC indices in write_blocks().
    rej_cobb = prov.write_blocks(
        sim, jk04d_stock, [10, 11], confirmed=True, allow_full_non_bl=False
    )
    assert rej_cobb.ok is False
    assert rej_cobb.ecu_modified is False

    # Studio-compatible prime_reference + block write on COBB avoids 448 KiB readback.
    sim_blk = BoschGs19TcmSimulator(jk04c_stock)
    cobb_mod = bytearray(jk04c_stock)
    cobb_mod[0x54EC5] ^= 0x01
    cobb_tuned = recalculate_mpc555_image(cobb_mod)
    prov_blk = NissanTcmFlashProvider(
        _fast_provider_config(read_baudrate=100_000, write_baudrate=100_000),
        sleep=lambda _s: None,
    )
    prov_blk.prime_reference(sim_blk, jk04c_stock)
    res_blk = prov_blk.write_blocks(sim_blk, cobb_tuned, [10], confirmed=True)
    assert res_blk.ok is True, res_blk.detail
    assert bytes(sim_blk.flash) == cobb_tuned
    assert sim_blk.erase_history == [(0x010000, 0x06FFFF)]
    # Only identify (0x060080) + AN50 SRAM reads used SID 0x23 (no 448 KiB flash readback).
    flash_reads = [
        p for p in sim_blk.rx_pdus if p and p[0] == 0x23 and int.from_bytes(p[1:4], "big") < 0x70000
    ]
    assert len(flash_reads) <= 2

    # Full write (default allow_full_non_bl=None) promotes cleanly to 384 KiB commit-last write.
    res = prov.write_rom(sim, jk04d_stock, confirmed=True)
    assert res.ok is True, res.detail
    assert bytes(sim.flash) == jk04d_stock
    assert sim.in_bootloader is False
    assert sim.erase_history == [(0x010000, 0x06FFFF)]
    assert sim.download_history == [
        (0x010080, 327_424, 0x00),
        (0x060080, 65_408, 0x00),
        (0x060000, 64, 0x00),
        (0x05FF80, 64, 0x00),
        (0x010000, 64, 0x00),
    ]
    # Verify exact sum16 0x1047 was requested for 0x010000..0x06FFFF.
    assert b"\x31\x01\x01\x00\x00\x06\xff\xff\x10\x47" in sim.rx_pdus


def test_mid_transfer_abort_leaves_commit_sentinel_erased_and_recovers(
    jk04c_stock: bytes,
) -> None:
    sim = BoschGs19TcmSimulator(jk04c_stock)
    sim.abort_after_transfer_chunks = 5
    tuned = _tuned_dac_448k(jk04c_stock, xor_byte=0x22)
    flasher = BoschGs19TcmFlasher(sim, config=_fast_flasher_config(), sleep=lambda _s: None)

    with pytest.raises(TcmFlashWriteInterruptedError) as exc_info:
        flasher.write_dac_calibration(tuned)

    err = exc_info.value
    assert err.commit_sentinel_written is False
    assert err.bytes_written > 0
    assert "resident KWP2000 bootloader" in err.recovery_guidance
    # Commit sentinel MUST still be erased 0xFF * 64!
    assert bytes(sim.flash[0x060000:0x060040]) == b"\xff" * 64
    # CMF-A (BB + CBBB + COBB) MUST still be 100% intact!
    assert bytes(sim.flash[:0x060000]) == jk04c_stock[:0x060000]

    # Power-cycle drops cleanly into resident KWP2000 bootloader.
    sim.power_cycle()
    assert sim.in_bootloader is True

    prov = NissanTcmFlashProvider(_fast_provider_config(), sleep=lambda _s: None)
    bl_ident = prov.identify_ecu(sim)
    assert bl_ident.in_bootloader is True
    assert bl_ident.ecu_id == "BB020209"
    assert bl_ident.extra["bootloader_hw"] == "BOSCH GS19 MPC555 CC_OFF"

    # Clear fault and recover cleanly from stock backup!
    sim.abort_after_transfer_chunks = None
    rec = prov.recover_ecu(sim, jk04c_stock, confirmed=True, full_non_bl=False)
    assert rec.ok is True, rec.detail
    assert sim.in_bootloader is False
    assert bytes(sim.flash) == jk04c_stock


def test_thermal_nrc22_baud_fallback_and_vpp_error_paths(jk04c_stock: bytes) -> None:
    # 1. Bootloader AN50 >= 0x028A (~+80.1 degC) returns NRC 0x22 on 10 85 -> fail closed!
    assert an50_raw_to_celsius(AN50_NRC22_RAW_THRESHOLD) == pytest.approx(80.08, abs=0.1)
    assert an50_raw_to_celsius(AN50_WDG_RAW_THRESHOLD) == pytest.approx(140.26, abs=0.1)

    sim_hot = BoschGs19TcmSimulator(jk04c_stock, in_bootloader=True)
    sim_hot.an50_raw = AN50_NRC22_RAW_THRESHOLD
    flasher_hot = BoschGs19TcmFlasher(sim_hot, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashThermalCutoffError, match="NRC 0x22"):
        flasher_hot.recover_tcm(jk04c_stock[0x60000:])
    assert sim_hot.erase_history == []
    assert bytes(sim_hot.flash) == jk04c_stock

    # 2. Failed elevated baud switch TesterPresent falls back cleanly to 10,400 bps.
    sim_fb = BoschGs19TcmSimulator(jk04c_stock, in_bootloader=True)
    sim_fb.drop_baud_switch_tester_present = True
    flasher_fb = BoschGs19TcmFlasher(
        sim_fb,
        config=_fast_flasher_config(write_baudrate=125_000),
        sleep=lambda _s: None,
    )
    rep_fb = flasher_fb.recover_tcm(jk04c_stock[0x60000:])
    assert rep_fb.ok is True
    assert rep_fb.baudrate == 10_400
    assert sim_fb.in_bootloader is False
    assert bytes(sim_fb.flash) == jk04c_stock

    # 3. Missing VPP rail causes 33 02 -> NRC 0xFD with VPP recovery guidance.
    sim_vpp = BoschGs19TcmSimulator(jk04c_stock, in_bootloader=True)
    sim_vpp.vpp_present = False
    flasher_vpp = BoschGs19TcmFlasher(sim_vpp, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashWriteInterruptedError, match="NRC 0xFD"):
        flasher_vpp.recover_tcm(jk04c_stock[0x60000:])

    # 4. Bootloader sum16 mismatch (NRC 0xFA) aborts BEFORE writing the commit sentinel!
    sim_bad_sum = BoschGs19TcmSimulator(jk04c_stock, in_bootloader=True)
    sim_bad_sum.inject_sum16_mismatch = True
    flasher_bad_sum = BoschGs19TcmFlasher(
        sim_bad_sum, config=_fast_flasher_config(), sleep=lambda _s: None
    )
    with pytest.raises(TcmFlashWriteInterruptedError, match="NRC 0xFA") as sum_exc:
        flasher_bad_sum.recover_tcm(jk04c_stock[0x60000:])
    assert sum_exc.value.commit_sentinel_written is False
    assert bytes(sim_bad_sum.flash[0x060000:0x060040]) == b"\xff" * 64


# ---------------------------------------------------------------------------
# 6. CLI smoke tests (validate, recalculate, keygen, feistel, simulate)
# ---------------------------------------------------------------------------


def test_tcm_flasher_cli_subcommands(
    jk04c_stock: bytes,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    stock_path = tmp_path / "jk04c.bin"
    stock_path.write_bytes(jk04c_stock)

    # validate --json
    assert tcm_cli.main(["validate", str(stock_path), "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["ok"] is True
    assert parsed["sum16"]["dac_payload"] == "0x7A79"
    assert parsed["sum16"]["non_bootloader"] == "0x0FB0"

    # recalculate on 64 KiB edited DAC
    dirty_dac_path = tmp_path / "dirty_dac.bin"
    dirty_dac = bytearray(jk04c_stock[0x60000:])
    dirty_dac[0x0900] ^= 0x11
    dirty_dac_path.write_bytes(bytes(dirty_dac))
    assert tcm_cli.main(["validate", str(dirty_dac_path)]) == 1
    capsys.readouterr()

    fixed_dac_path = tmp_path / "fixed_dac.bin"
    assert tcm_cli.main(["recalculate", str(dirty_dac_path), "-o", str(fixed_dac_path)]) == 0
    capsys.readouterr()
    assert tcm_cli.main(["validate", str(fixed_dac_path), "--kind", "dac_64k"]) == 0
    capsys.readouterr()

    # keygen + feistel roundtrip
    assert tcm_cli.main(["keygen", "--seed", "0x20010809", "--level", "level2"]) == 0
    assert "0x30367553" in capsys.readouterr().out

    sample_in = tmp_path / "sample.bin"
    sample_enc = tmp_path / "sample.enc"
    sample_dec = tmp_path / "sample.dec"
    sample_in.write_bytes(b"DAC1\x12\x34\x56\x78")
    assert (
        tcm_cli.main(["feistel", str(sample_in), "--mode", "encrypt", "-o", str(sample_enc)]) == 0
    )
    assert (
        tcm_cli.main(["feistel", str(sample_enc), "--mode", "decrypt", "-o", str(sample_dec)]) == 0
    )
    assert sample_dec.read_bytes() == sample_in.read_bytes()
    capsys.readouterr()

    # simulate write-dac at custom 125,000 bps with Feistel + backup
    bkp_path = tmp_path / "cli-backup.bin"
    assert (
        tcm_cli.main(
            [
                "simulate",
                "write-dac",
                "--stock-rom",
                str(stock_path),
                "--target",
                str(fixed_dac_path),
                "--backup",
                str(bkp_path),
                "--baud",
                "125000",
                "--format",
                "feistel",
                "--security",
                "level2",
            ]
        )
        == 0
    )
    assert bkp_path.read_bytes() == jk04c_stock
    capsys.readouterr()

    # CLI rejects broken 57600 / 115200 baud locally
    with pytest.raises(ValueError, match=r"\+/-1\.9%"):
        tcm_cli.main(["simulate", "read", "--stock-rom", str(stock_path), "--baud", "57600"])
    with pytest.raises(ValueError, match=r"\+/-1\.9%"):
        tcm_cli.main(["simulate", "read", "--stock-rom", str(stock_path), "--baud", "115200"])


# ---------------------------------------------------------------------------
# 7. Review-hardening regression tests (cross-tag, post-reset, abort, baud)
# ---------------------------------------------------------------------------


def _retagged_dac_64k(stock: bytes, new_tag: bytes) -> bytes:
    buf = bytearray(stock[0x60000:])
    buf[0x0080:0x0088] = new_tag
    buf[0xFFEC:0xFFF4] = new_tag
    return recalculate_mpc555_image(buf, expected_kind="dac_64k")


def _retagged_cbbb_384k(stock: bytes, new_tag: bytes) -> bytes:
    buf = bytearray(stock[0x10000:])
    buf[0x0080:0x0088] = new_tag
    buf[0x07C8:0x07D0] = new_tag
    return recalculate_mpc555_image(buf, expected_kind="non_bl_384k")


def test_cross_partition_reference_tags_and_post_reset_boot_verify(jk04c_stock: bytes) -> None:
    # 1. DAC99999 mismatches live CBBB->DAC reference tag at 0x0105C0 -> fail closed before erase.
    dac_bad = _retagged_dac_64k(jk04c_stock, b"DAC99999")
    sim_dac = BoschGs19TcmSimulator(jk04c_stock)
    fl_dac = BoschGs19TcmFlasher(sim_dac, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashSafetyViolationError, match="0x0105C0"):
        fl_dac.write_dac_calibration(dac_bad)
    assert sim_dac.erase_history == []

    # 2. CBBB9999 mismatches live BB->CBBB reference tag at 0x00FFE4 -> fail closed before erase.
    cbbb_bad = _retagged_cbbb_384k(jk04c_stock, b"CBBB9999")
    sim_cbbb = BoschGs19TcmSimulator(jk04c_stock)
    fl_cbbb = BoschGs19TcmFlasher(sim_cbbb, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashSafetyViolationError, match="0x00FFE4"):
        fl_cbbb.write_full_non_bl(cbbb_bad)
    assert sim_cbbb.erase_history == []

    # 3. Recovery writing mismatched CBBB9999 stays in BL after 11 01 -> MUST NOT report ok=True.
    sim_bl = BoschGs19TcmSimulator(jk04c_stock, in_bootloader=True)
    fl_bl = BoschGs19TcmFlasher(sim_bl, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashWriteInterruptedError) as exc_bl:
        fl_bl.recover_tcm(cbbb_bad, full_non_bl=True)
    assert exc_bl.value.phase == "post_reset_verify"
    assert exc_bl.value.commit_sentinel_written is True
    assert exc_bl.value.ecu_in_bootloader is True
    assert sim_bl.in_bootloader is True

    # 4. Lost communication after 11 01 (post_ident is None) -> MUST NOT report ok=True.
    class _SilentAfterResetSim(BoschGs19TcmSimulator):
        def __init__(self, image: bytes) -> None:
            super().__init__(image)
            self._silent = False

        def _dispatch(self, pdu: bytes) -> bytes | None:
            if self._silent:
                return None
            resp = super()._dispatch(pdu)
            if pdu == b"\x11\x01":
                self._silent = True
            return resp

    sim_lost = _SilentAfterResetSim(jk04c_stock)
    fl_lost = BoschGs19TcmFlasher(sim_lost, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashWriteInterruptedError) as exc_lost:
        fl_lost.write_dac_calibration(_tuned_dac_448k(jk04c_stock, xor_byte=0x05))
    assert exc_lost.value.phase == "post_reset_verify"
    assert exc_lost.value.commit_sentinel_written is True
    assert exc_lost.value.ecu_in_bootloader is False


def test_ecu_modified_and_commit_sentinel_flags_on_post_erase_failures(jk04c_stock: bytes) -> None:
    tuned = _tuned_dac_448k(jk04c_stock, xor_byte=0x33)

    # (a) Timeout on SID 0x11 0x01 after full DAC write -> ecu_modified=True & commit=True.
    class _DropResetSim(BoschGs19TcmSimulator):
        def _dispatch(self, pdu: bytes) -> bytes | None:
            if pdu == b"\x11\x01":
                return None
            return super()._dispatch(pdu)

    sim_a = _DropResetSim(jk04c_stock)
    prov_a = NissanTcmFlashProvider(_fast_provider_config(), sleep=lambda _s: None)
    res_a = prov_a.write_rom(sim_a, tuned, confirmed=True)
    assert res_a.ok is False
    assert res_a.ecu_modified is True

    # (b) Unexpected 73 99 reply on 33 02 while erased -> ecu_modified=True & commit=False.
    class _BadErasePollSim(BoschGs19TcmSimulator):
        def _dispatch(self, pdu: bytes) -> bytes | None:
            if pdu == b"\x33\x02":
                super()._dispatch(pdu)
                return b"\x73\x99"
            return super()._dispatch(pdu)

    sim_b = _BadErasePollSim(jk04c_stock)
    prov_b = NissanTcmFlashProvider(_fast_provider_config(), sleep=lambda _s: None)
    res_b = prov_b.write_rom(sim_b, tuned, confirmed=True)
    assert res_b.ok is False
    assert res_b.ecu_modified is True

    # (c) Failure on SID 0x37 AFTER 64-byte DAC commit sentinel was written -> commit=True.
    class _FailExitAfterCommitSim(BoschGs19TcmSimulator):
        def _dispatch(self, pdu: bytes) -> bytes | None:
            if pdu == b"\x37" and bytes(self.flash[0x060000:0x060004]) == b"\x00\x00\x00\x00":
                return b"\x7f\x37\x22"
            return super()._dispatch(pdu)

    sim_c = _FailExitAfterCommitSim(jk04c_stock)
    fl_c = BoschGs19TcmFlasher(sim_c, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashWriteInterruptedError) as exc_c:
        fl_c.write_dac_calibration(tuned)
    assert bytes(sim_c.flash[0x060000:0x060004]) == b"\x00\x00\x00\x00"
    assert exc_c.value.commit_sentinel_written is True

    # (d) NRC 0x22 on SID 0x34 for CBBB sentinel (0x010000) BEFORE 0x36 -> commit=False.
    class _RejectCbbbSentinel34Sim(BoschGs19TcmSimulator):
        def _dispatch(self, pdu: bytes) -> bytes | None:
            if len(pdu) == 8 and pdu[0] == 0x34 and pdu[1:4] == b"\x01\x00\x00":
                return b"\x7f\x34\x22"
            return super()._dispatch(pdu)

    sim_d = _RejectCbbbSentinel34Sim(jk04c_stock)
    fl_d = BoschGs19TcmFlasher(sim_d, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashWriteInterruptedError) as exc_d:
        fl_d.write_full_non_bl(tuned)
    assert bytes(sim_d.flash[0x010000:0x010004]) == b"\xff\xff\xff\xff"
    assert exc_d.value.commit_sentinel_written is False


def test_unmodified_bootloader_exits_to_application_on_pre_erase_abort(jk04c_stock: bytes) -> None:
    tuned = _tuned_dac_448k(jk04c_stock, xor_byte=0x44)

    # (a) Cancel right before erase (after App 10 85 + 27 unlock) -> returns to Application!
    sim_a = BoschGs19TcmSimulator(jk04c_stock)
    fl_a = BoschGs19TcmFlasher(sim_a, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashCancelledError):
        fl_a.write_dac_calibration(
            tuned,
            reference_image=jk04c_stock,
            cancel_check=lambda: sim_a.in_bootloader and (sim_a.security_mask & 0x06) != 0,
        )
    assert sim_a.erase_history == []
    assert sim_a.in_bootloader is False
    assert fl_a.run_preflight().engine_rpm == 0.0

    # (b) Pre-flash sum16 mismatch in BL -> returns to Application!
    sim_b = BoschGs19TcmSimulator(jk04c_stock)
    sim_b.inject_sum16_mismatch = True
    fl_b = BoschGs19TcmFlasher(sim_b, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashProtocolError, match="NRC 0xFA"):
        fl_b.write_dac_calibration(tuned, reference_image=jk04c_stock)
    assert sim_b.erase_history == []
    assert sim_b.in_bootloader is False

    # (c) BL 10 85 thermal NRC 0x22 after App handoff -> returns to Application!
    class _HeatOnBlSim(BoschGs19TcmSimulator):
        def _enter_bootloader_from_app(self) -> None:
            super()._enter_bootloader_from_app()
            self.an50_raw = AN50_NRC22_RAW_THRESHOLD

    sim_c = _HeatOnBlSim(jk04c_stock)
    fl_c = BoschGs19TcmFlasher(sim_c, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashThermalCutoffError, match="NRC 0x22"):
        fl_c.write_dac_calibration(tuned, reference_image=jk04c_stock)
    assert sim_c.erase_history == []
    assert sim_c.in_bootloader is False


def test_recovery_enforces_preflight_on_live_application_tcm(jk04c_stock: bytes) -> None:
    sim = BoschGs19TcmSimulator(jk04c_stock, in_bootloader=False)
    sim.engine_rpm = 960.0
    fl = BoschGs19TcmFlasher(sim, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashSafetyViolationError, match="engine must be OFF"):
        fl.recover_tcm(jk04c_stock)
    assert sim.in_bootloader is False
    assert sim.erase_history == []

    prov = NissanTcmFlashProvider(_fast_provider_config(), sleep=lambda _s: None)
    res = prov.recover_ecu(sim, jk04c_stock, confirmed=True)
    assert res.ok is False
    assert res.ecu_modified is False
    assert "engine must be OFF" in res.detail
    assert sim.in_bootloader is False


def test_partial_reference_image_rejected_fail_closed(jk04c_stock: bytes) -> None:
    sim = BoschGs19TcmSimulator(jk04c_stock)
    cobb_mod = bytearray(jk04c_stock)
    cobb_mod[0x54EC5] ^= 0x01
    cobb_tuned = recalculate_mpc555_image(cobb_mod)
    fl = BoschGs19TcmFlasher(sim, config=_fast_flasher_config(), sleep=lambda _s: None)
    with pytest.raises(TcmFlashSafetyViolationError, match="reference_image"):
        fl.write_dac_calibration(cobb_tuned, reference_image=jk04c_stock[0x60000:])
    assert sim.rx_pdus == []
    assert sim.erase_history == []


def test_baud_switch_set_baudrate_exception_waits_session_timeout(jk04c_stock: bytes) -> None:
    sleeps: list[float] = []

    class _RejectCustomHostBaudSim(BoschGs19TcmSimulator):
        def set_baudrate(self, baudrate: int) -> None:
            if int(baudrate) != 10_400:
                raise TransportError(f"adapter does not support {baudrate} bps")
            super().set_baudrate(baudrate)

    sim = _RejectCustomHostBaudSim(jk04c_stock, in_bootloader=True)

    def _recording_sleep(dt: float) -> None:
        sleeps.append(dt)
        if dt >= 5.0:
            # Simulate ECU KWP2000 session timeout reverting SCI1 to 10,400 bps.
            sim.ecu_baudrate = 10_400
            sim.comm_active = False

    client = Kwp2000KlineClient(
        sim,
        target_addr=0x18,
        source_addr=0xF1,
        session_timeout_s=5.2,
        idle_before_init_s=0.0,
        post_baud_delay_s=0.0,
        sleep=_recording_sleep,
    )
    client.start_communication()
    switched = client.switch_baudrate(session_id=0x85, target_baud=125_000)
    assert switched is False
    assert any(dt >= 5.2 for dt in sleeps), f"expected session_timeout_s sleep, got {sleeps}"
    assert client.active_baudrate == 10_400
    assert sim.ecu_baudrate == 10_400
    assert client.tester_present() is True
