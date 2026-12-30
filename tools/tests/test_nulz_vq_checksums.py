"""Regression tests for HitachiSh705xChecksumProvider across all active stock ROMs."""

from __future__ import annotations

import types
from typing import Any

import pytest
from nulz_studio_sdk import ChecksumError
from romcore import rom as romkit
from romcore import rom_checksums

from tools.nulz_vq_plugin.checksums import (
    BoschMpc555ChecksumProvider,
    HitachiSh705xChecksumProvider,
    bosch_mpc555_region_sums,
    bosch_mpc555_sum16,
)
from tools.nulz_vq_plugin.flashers import HitachiCanFlashProvider, NissanTcmFlashProvider


def _definition_for(rom_name: str, *, for_build: bool = False) -> Any:
    layout = rom_checksums.layout_for_rom(rom_name, for_build=for_build)
    return types.SimpleNamespace(
        rom_id=types.SimpleNamespace(xmlid=rom_name),
        checksum_layout=layout,
    )


@pytest.mark.slow
def test_provider_verifies_all_187_active_stock_roms_with_retained_vector_sum16() -> None:
    provider = HitachiSh705xChecksumProvider()
    _, by_rom = rom_checksums.load_registry()
    assert len(by_rom) >= 187

    for rom_name in sorted(by_rom):
        stock = romkit.load(rom_name).data
        report = provider.verify(stock, _definition_for(rom_name, for_build=False))
        assert report.valid, f"{rom_name} failed: {report.mismatches}"
        by_key = {d.key: d for d in report.domains}
        if "boot_sum16" in by_key:
            assert by_key["boot_sum16"].retained is False
            assert by_key["boot_sum16"].stored == by_key["boot_sum16"].calculated
        if "vector_sum16" in by_key:
            assert by_key["vector_sum16"].retained is True


def test_provider_rejects_boot_sum16_corruption_even_without_stock_prefix() -> None:
    provider = HitachiSh705xChecksumProvider()
    stock = bytearray(romkit.load("1EK7A").data)
    defn = _definition_for("1EK7A", for_build=False)
    assert provider.verify(stock, defn).valid is True

    stock[0x1000] ^= 0xFF
    report = provider.verify(stock, defn)
    assert report.valid is False
    assert [d.key for d in report.mismatches] == ["boot_sum16"]


def test_provider_recalculate_updates_runtime_b_and_preserves_low_rom_prefix() -> None:
    provider = HitachiSh705xChecksumProvider()
    stock = romkit.load("1EK7A").data
    defn = _definition_for("1EK7A", for_build=False)

    edited = bytearray(stock)
    edited[0x9000] ^= 0x11
    edited[0x20500] ^= 0x22
    assert provider.verify(edited, defn).valid is False

    recalculated = provider.recalculate(edited, defn)
    assert recalculated[:0x8200] == stock[:0x8200]
    assert recalculated[0x9000] == edited[0x9000]
    assert recalculated[0x20500] == edited[0x20500]
    assert recalculated[0x20404:0x2040C] != stock[0x20404:0x2040C]
    report = provider.verify(recalculated, defn)
    assert report.valid is True


def test_provider_is_prefix_free_on_exact_code_siblings_even_with_pinned_prefix() -> None:
    provider = HitachiSh705xChecksumProvider()
    # Attach 1PN5A's build_stock_prefix and run against sibling 1PN5B whose [:0x8200] differs.
    defn_with_prefix = _definition_for("1PN5A", for_build=True)
    sibling = bytearray(romkit.load("1PN5B").data)
    assert provider.verify(sibling, defn_with_prefix).valid is True

    sibling[0x9000] ^= 0x42
    recalculated = provider.recalculate(sibling, defn_with_prefix)
    assert recalculated[:0x8200] == romkit.load("1PN5B").data[:0x8200]
    assert provider.verify(recalculated, defn_with_prefix).valid is True

    # Opt-in strict_stock_prefix rejects differing [:0x8200] bytes.
    with pytest.raises(ChecksumError, match="stock prefix below 0x8200 differs"):
        provider.verify(sibling, defn_with_prefix, strict_stock_prefix=True)


def test_flash_provider_omits_unsafe_raw_recalculate_and_keeps_dual_sum16_verify() -> None:
    provider = HitachiCanFlashProvider()
    assert not hasattr(provider, "recalculate_image_checksums")
    report = provider.verify_image_checksums(romkit.load("1EK7A").data)
    assert report is not None
    assert report.layout_key == "hitachi_dual_sum16"
    assert report.valid is True


def _jk04c_definition(*, checksum_module: str | None = "bosch-mpc555") -> Any:
    return types.SimpleNamespace(
        rom_id=types.SimpleNamespace(
            xmlid="JK04C",
            checksum_module=checksum_module,
            memmodel="MPC555",
            file_size=0x70000,
        ),
        checksum_layout=None,
    )


def test_bosch_mpc555_provider_verifies_recalculates_and_guards_jk04c() -> None:
    provider = BoschMpc555ChecksumProvider()
    stock = romkit.load("JK04C").data
    defn = _jk04c_definition()

    assert provider.can_handle(defn) is True
    assert provider.can_handle(_jk04c_definition(checksum_module=None)) is True
    assert provider.can_handle(_jk04c_definition(checksum_module="other-mpc555")) is False
    assert provider.can_handle(_definition_for("1EK7A", for_build=False)) is False

    # Stock JK04C passes all 22 domains (6 sentinels + 4 links + 8 desc CRCs + 4 block CRCs).
    stock_report = provider.verify(stock, defn)
    assert stock_report.valid is True, stock_report.mismatches
    assert len(stock_report.domains) == 22

    tcm_flasher_report = NissanTcmFlashProvider().verify_image_checksums(stock)
    assert tcm_flasher_report.valid is True
    assert len(tcm_flasher_report.domains) == 22

    # KWP2000 SID 0x31 0x01 sum16 spans match silicon-verified JK04C reference values.
    assert bosch_mpc555_region_sums(stock) == {
        "bb_body": 0x51CE,
        "cbbb_body": 0x6F71,
        "cbbb_with_tail": 0x7236,
        "cobb_body": 0x6058,
        "cobb_with_tail": 0x63C1,
        "dac_crc_range": 0x776F,
        "dac_payload": 0x7A79,
        "dac_full_64k": 0xBA39,
        "non_bootloader": 0x0FB0,
    }
    assert bosch_mpc555_sum16(stock, 0x060080, 0x06FFFB) == 0x776F

    # Editing COBB0202 and DAC14933 invalidates those block CRCs; recalculate repairs them cleanly
    # while leaving the protected BB020209 bootloader byte-identical.
    edited = bytearray(stock)
    edited[0x054EC5] = 0x00  # COBB V1+0x49 CAN 0x25D/0x25E enable
    edited[0x06A9E4] ^= 0x02  # DAC shift curve edit
    bad_report = provider.verify(edited, defn)
    assert bad_report.valid is False
    assert {d.key for d in bad_report.mismatches} == {"cobb_block_crc", "dac_block_crc"}

    recalculated = provider.recalculate(edited, defn)
    assert recalculated[:0x10000] == stock[:0x10000]
    assert recalculated[0x054EC5] == 0x00
    assert recalculated[0x06A9E4] == edited[0x06A9E4]
    assert recalculated[0x05FF7C:0x05FF7E] != stock[0x05FF7C:0x05FF7E]
    assert recalculated[0x06FFFC:0x06FFFE] != stock[0x06FFFC:0x06FFFE]
    assert provider.verify(recalculated, defn).valid is True

    # Corrupting a descriptor CRC inside DAC is repaired before computing the full-block CRC.
    desc_dirty = bytearray(stock)
    desc_dirty[0x06FFFA] ^= 0xFF  # DAC end descriptor CRC field
    repaired_desc = provider.recalculate(desc_dirty, defn)
    assert repaired_desc == stock

    # Fail-closed rejections: wrong size, corrupted commit sentinel, broken descriptor link,
    # and corrupted protected bootloader BB020209.
    assert provider.verify(stock[:0x60000], defn).valid is False
    with pytest.raises(ChecksumError, match="expected 458752 bytes"):
        provider.recalculate(stock[:0x60000], defn)

    bad_sentinel = bytearray(stock)
    bad_sentinel[0x060000] = 0xAA  # dac_commit_zero page
    assert provider.verify(bad_sentinel, defn).valid is False
    with pytest.raises(ChecksumError, match="commit sentinel dac_commit_zero"):
        provider.recalculate(bad_sentinel, defn)

    bad_link = bytearray(stock)
    bad_link[0x060088:0x06008C] = b"\x00\x00\x00\x00"  # break DAC start peer pointer
    assert provider.verify(bad_link, defn).valid is False
    with pytest.raises(ChecksumError, match="block descriptor pair dac"):
        provider.recalculate(bad_link, defn)

    # Matching paired DAC tags that disagree with CBBB reference tag at 0x0105C0 are rejected.
    bad_ref_tag = bytearray(stock)
    bad_ref_tag[0x060080:0x060088] = b"DAC99999"
    bad_ref_tag[0x06FFEC:0x06FFF4] = b"DAC99999"
    ref_report = provider.verify(bad_ref_tag, defn)
    assert ref_report.valid is False
    assert "dac_descriptor_link" in {d.key for d in ref_report.mismatches}
    with pytest.raises(ChecksumError, match="block descriptor pair dac"):
        provider.recalculate(bad_ref_tag, defn)

    bad_boot = bytearray(stock)
    bad_boot[0x002000] ^= 0x55  # protected bootloader BB020209
    assert provider.verify(bad_boot, defn).valid is False
    with pytest.raises(ChecksumError, match="protected bootloader domain bb_block_crc"):
        provider.recalculate(bad_boot, defn)


def test_bosch_mpc555_provider_verifies_jk04d_and_reproduces_factory_update_crc() -> None:
    provider = BoschMpc555ChecksumProvider()
    jk04c = romkit.load("JK04C").data
    jk04d = romkit.load("JK04D").data
    defn = types.SimpleNamespace(
        rom_id=types.SimpleNamespace(
            xmlid="JK04D",
            checksum_module="bosch-mpc555",
            memmodel="MPC555",
            file_size=0x70000,
        ),
        checksum_layout=None,
    )

    assert provider.can_handle(defn) is True
    report = provider.verify(jk04d, defn)
    assert report.valid is True, report.mismatches
    assert len(report.domains) == 22

    flasher_report = NissanTcmFlashProvider().verify_image_checksums(jk04d)
    assert flasher_report.valid is True
    assert len(flasher_report.domains) == 22

    # KWP2000 SID 0x31 0x01 sum16 spans match 3102062368.dat expected_sum16 = 0x1047.
    assert bosch_mpc555_region_sums(jk04d) == {
        "bb_body": 0x51CE,
        "cbbb_body": 0x6F71,
        "cbbb_with_tail": 0x7236,
        "cobb_body": 0x611E,
        "cobb_with_tail": 0x6458,
        "dac_crc_range": 0x776F,
        "dac_payload": 0x7A79,
        "dac_full_64k": 0xBA39,
        "non_bootloader": 0x1047,
    }

    # Applying the 34 non-CRC delta bytes from JK04D onto JK04C and recalculating reproduces
    # the entire 448 KiB JK04D image byte-for-byte (including COBB CRC-16 0xF646 at 0x05FF7C).
    diffs = [i for i in range(len(jk04c)) if jk04c[i] != jk04d[i]]
    assert len(diffs) == 36
    patched = bytearray(jk04c)
    for i in diffs:
        if i not in (0x05FF7C, 0x05FF7D):
            patched[i] = jk04d[i]
    pre_report = provider.verify(patched, defn)
    assert pre_report.valid is False
    assert {d.key for d in pre_report.mismatches} == {"cobb_block_crc"}
    assert provider.recalculate(patched, defn) == jk04d
