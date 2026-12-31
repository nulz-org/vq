"""Unit tests for Layer-0 N-window allocator, compact binary VQBH, rollback, and Feature Graph."""

from __future__ import annotations

import ast
import json
import struct
import zlib
from pathlib import Path
from typing import Any

import pytest

from tools.hitachi_flasher.protocol_types import FlashSafetyViolationError
from tools.hitachi_flasher.vqbh_probe import parse_vqbh_bytes
from tools.rom_builder import (
    CAL_WINDOW_END,
    CHAIN_HOOK_POINTS,
    DEFAULT_SH7058_ANCHOR,
    DEFAULT_SH7059_ANCHOR,
    MIN_PATCH_FLASH_ADDR,
    SH2E_SHORT_BRANCH_MAX,
    VQ_BUILD_HEADER_VERSION,
    AddressInterval,
    AllocationError,
    AllocationUnit,
    AtomicGroup,
    ChainHookNode,
    FeatureCapability,
    FeatureGraphError,
    IdentifyError,
    JournalEntry,
    MemoryWindow,
    RollbackError,
    SectionEntry,
    VqBuildHeader,
    bind_mscf_adapter_targets,
    build_sibling_feature_table,
    carve_intervals,
    default_header_anchor_addr,
    encode_vqbh,
    features_from_mask,
    mask_from_features,
    occupied_cal_region_windows,
    pack_groups,
    parse_vq_build_header,
    parse_vqbh,
    resolve_feature_subset,
    resolve_hook_chains,
    rollback_vqbh_image,
)

ROM_BUILDER_DIR = Path(__file__).resolve().parents[1] / "rom_builder"


def test_new_layer0_modules_are_strictly_stdlib_and_relative_imports() -> None:
    for name in ("allocator.py", "vqbh.py", "feature_graph.py", "builder.py", "_builder_types.py"):
        src = (ROM_BUILDER_DIR / name).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    assert root not in {"tools", "romcore", "patches", "kb"}
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    assert node.level == 1, f"{name}: relative import escapes rom_builder"
                else:
                    assert node.module is not None
                    root = node.module.split(".", 1)[0]
                    assert root not in {"tools", "romcore", "patches", "kb"}


def test_allocator_forbids_flash_below_0x8200_even_when_unverified() -> None:
    bad_win = MemoryWindow("low_rom", 0x007000, 0x008200, verified=False)
    with pytest.raises(AllocationError, match="0x008200"):
        carve_intervals((bad_win,), space="flash", flash_size=0x100000)

    border_bad = MemoryWindow("border", 0x0081FC, 0x009000, verified=True)
    with pytest.raises(AllocationError, match="0x008200"):
        carve_intervals((border_bad,), space="flash", flash_size=0x100000)


def test_allocator_carves_jk78c_exclusions_and_respects_tail_opt_in() -> None:
    win_cal = MemoryWindow(
        "cal_envelope",
        0x01CAAC,
        0x020000,
        verified=True,
        is_tail=False,
        exclusions=(
            AddressInterval(0x01E30C, 0x01E310, "stock_cmp_hi_operand"),
            AddressInterval(0x01FE00, 0x020000, "unclassified_reserve"),
        ),
    )
    win_tail_verified = MemoryWindow("tail", 0x0FEC00, 0x0FFF80, verified=True, is_tail=True)
    win_tail_unverified = MemoryWindow("unverified", 0x0E0000, 0x0E2000, verified=False)

    carved_no_tail = carve_intervals(
        (win_cal, win_tail_verified, win_tail_unverified),
        space="flash",
        flash_size=0x100000,
        allow_tail_windows=False,
    )
    assert [(name, iv.start, iv.end) for name, iv in carved_no_tail] == [
        ("cal_envelope", 0x01CAAC, 0x01E30C),
        ("cal_envelope", 0x01E310, 0x01FE00),
    ]

    vqbh_reserve = AddressInterval(0x0FF400, 0x0FF580, "vqbh_slot")
    carved_with_tail = carve_intervals(
        (win_cal, win_tail_verified, win_tail_unverified),
        space="flash",
        flash_size=0x100000,
        reserved=(vqbh_reserve,),
        allow_tail_windows=True,
    )
    assert [(name, iv.start, iv.end) for name, iv in carved_with_tail] == [
        ("cal_envelope", 0x01CAAC, 0x01E30C),
        ("cal_envelope", 0x01E310, 0x01FE00),
        ("tail", 0x0FEC00, 0x0FF400),
        ("tail", 0x0FF580, 0x0FFF80),
    ]

    # Pack atomic short-branch adapters group + cruise_free group across the 2 windows.
    adapters_group = AtomicGroup(
        "ms.adapters",
        units=(
            AllocationUnit("adapter_helper", 0x30, align=4),
            AllocationUnit("lookup_adapters", 0x100, align=4),
            AllocationUnit("full_dfco_adapter", 0x60, align=4),
        ),
        align=4,
        max_span=SH2E_SHORT_BRANCH_MAX,
    )
    cruise_free_group = AtomicGroup(
        "ms.cruise_free",
        units=(
            AllocationUnit("ms_cfg", 0x20, align=0x100, offset_in_group=0x000, section_id="MS_CFG"),
            AllocationUnit("cf_selector", 0x3C0, align=4, offset_in_group=0x020),
            AllocationUnit("cf_feedback", 0x1E0, align=4, offset_in_group=0x3E0),
            AllocationUnit("startup_wrapper", 0x60, align=4, offset_in_group=0x5C0),
            AllocationUnit("cf_menu", 0x1E0, align=4, offset_in_group=0x620),
        ),
        align=0x100,
        max_span=SH2E_SHORT_BRANCH_MAX,
        prefer_code_region=True,
    )
    big_slots_group = AtomicGroup(
        "ms.slots",
        units=(AllocationUnit("ms_slots", 0x1400, align=4, section_id="MS_SLOTS"),),
        align=4,
    )

    plan = pack_groups(
        (adapters_group, cruise_free_group, big_slots_group),
        (win_cal, win_tail_verified, win_tail_unverified),
        space="flash",
        flash_size=0x100000,
        reserved=(vqbh_reserve,),
        allow_tail_windows=True,
    )
    # cruise_free prefers code region -> lands cleanly at 0x0FEC00..0x0FF400.
    assert plan.addr("ms_cfg") == 0x0FEC00
    assert plan.addr("startup_wrapper") == 0x0FF1C0
    assert plan.placements["ms_cfg"].window_name == "tail"
    # adapters + helper stay contiguous in one window within SH-2E short branch reach.
    helper_p = plan.placements["adapter_helper"]
    dfco_p = plan.placements["full_dfco_adapter"]
    assert helper_p.window_name == dfco_p.window_name
    assert dfco_p.end - helper_p.start <= SH2E_SHORT_BRANCH_MAX
    # Exclusion 0x01E30C..0x01E310 and VQBH 0x0FF400..0x0FF580 are never touched.
    for win in plan.occupied_windows:
        assert not win.overlaps(AddressInterval(0x01E30C, 0x01E310))
        assert not win.overlaps(vqbh_reserve)
        assert win.start >= MIN_PATCH_FLASH_ADDR
    cal_wins = occupied_cal_region_windows(plan)
    assert cal_wins
    assert all(w.end <= CAL_WINDOW_END for w in cal_wins)


def test_allocator_enforces_short_branch_limit_and_erased_flash() -> None:
    too_wide = AtomicGroup(
        "wide",
        units=(
            AllocationUnit("a", 0x800, offset_in_group=0),
            AllocationUnit("b", 0x900, offset_in_group=0x900),
        ),
        max_span=SH2E_SHORT_BRANCH_MAX,
    )
    with pytest.raises(AllocationError, match="short-branch limit"):
        too_wide.resolve_internal_offsets()

    img = bytearray(b"\xff" * 0x100000)
    img[0x0D2200] = 0x00  # non-erased byte inside window
    with pytest.raises(AllocationError, match="non-0xFF"):
        pack_groups(
            (AtomicGroup("g", (AllocationUnit("u", 0x200),)),),
            (MemoryWindow("main", 0x0D2100, 0x0D3000),),
            space="flash",
            flash_size=0x100000,
            image=img,
        )


def test_vqbh_compact_binary_v2_roundtrip_size_and_fail_closed() -> None:
    assert default_header_anchor_addr("7mfk", 0x100000) == 0x000E1A00
    assert default_header_anchor_addr("jk78c", 0x100000) == 0x000FF400
    assert default_header_anchor_addr("jk00c", 0x100000) == DEFAULT_SH7058_ANCHOR
    assert default_header_anchor_addr("1me3b", 0x180000) == DEFAULT_SH7059_ANCHOR

    mask = mask_from_features(
        ("map_switching", "launch_control", "can_telemetry", "rotational_idle", "live_tuning"),
        has_mspe=True,
    )
    assert features_from_mask(mask) == (
        "map_switching",
        "launch_control",
        "can_telemetry",
        "rotational_idle",
        "live_tuning",
    )

    hdr = VqBuildHeader(
        code_layout_id="7mfk",
        checksum_layout_id="sh7058_7mfkavn86",
        features_mask=mask,
        patch_pack_version="1.17.0",
        base_xmlid="JK08A",
        sections=(
            SectionEntry("MS_SLOTS", 0x0D2500, 0x1000),
            SectionEntry("MS_CFG", 0x0D6800, 32),
            SectionEntry("MS_PE", 0x0D7200, 16),
            SectionEntry("CAN_CFG", 0x0D4E00, 16),
            SectionEntry("LC_CFG", 0x0D6320, 110),
            SectionEntry("RI_CFG", 0x0D8000, 48),
            SectionEntry("LT_CFG", 0x0DBF00, 128),
        ),
        lt_pool_ram_base=0xFFFF6400,
        lt_pool_size=3008,
        tx_mailbox=26,
        rx_mailbox=31,
        base_can_id=0x6F0,
        flash_windows=(AddressInterval(0x0D2108, 0x0DC000),),
        ram_windows=(AddressInterval(0xFFFF5D00, 0xFFFF6FC0),),
        write_journal=(JournalEntry(0x000097BE, b"\x05\x00\x00\x00"),),
    )
    encoded = encode_vqbh(hdr)
    assert 120 <= len(encoded) <= 256, f"unexpected VQBH size {len(encoded)}B"

    buf = bytearray(b"\xff" * 0x100000)
    anchor = 0x0E1A00
    buf[anchor : anchor + len(encoded)] = encoded

    parsed = parse_vqbh(buf, anchor)
    assert parsed is not None
    assert parsed.header_version == VQ_BUILD_HEADER_VERSION
    assert parsed.code_layout_id == "7mfk"
    assert parsed.checksum_layout_id == "sh7058_7mfkavn86"
    assert parsed.features_mask == mask
    assert parsed.has_mspe is True
    assert parsed.lt_pool_ram_base == 0xFFFF6400
    assert parsed.lt_pool_size == 3008
    assert parsed.tx_mailbox == 26
    assert parsed.rx_mailbox == 31
    assert parsed.base_can_id == 0x6F0
    assert parsed.section_by_id["LT_CFG"].flash_addr == 0x0DBF00
    assert parsed.write_journal == (JournalEntry(0x000097BE, b"\x05\x00\x00\x00"),)

    as_dict = parse_vq_build_header(buf, anchor)
    assert as_dict is not None
    assert as_dict["header_version"] == VQ_BUILD_HEADER_VERSION
    assert as_dict["sections"]["MS_CFG"] == {"base": 0x0D6800, "size": 32}

    bad_crc = bytearray(buf)
    bad_crc[anchor + len(encoded) - 1] ^= 0x80
    with pytest.raises(IdentifyError, match="CRC32"):
        parse_vqbh(bad_crc, anchor)


def test_vqbh_rollback_reverts_shared_multi_stock_stub_and_journal_fail_closed() -> None:
    # Simulate 1ME3B shared stub 0x00140500 hooked at two addresses with distinct stock words,
    # plus a journaled mailbox record and occupied flash windows.
    stock = bytearray(b"\xff" * 0x180000)
    hook_a = 0x02E18C
    hook_b = 0x02E098
    stock_a = (0x0003357C).to_bytes(4, "big")
    stock_b = (0x0003357C).to_bytes(4, "big")
    hook_c = 0x02E048
    stock_c = (0x0002BF9E).to_bytes(4, "big")
    mb_addr = 0x0097BE
    stock[hook_a : hook_a + 4] = stock_a
    stock[hook_b : hook_b + 4] = stock_b
    stock[hook_c : hook_c + 4] = stock_c
    stock[mb_addr : mb_addr + 4] = b"\x05\x00\x00\x00"

    patched = bytearray(stock)
    # Write custom map slot & config bytes inside occupied windows.
    patched[0x13B500:0x13B600] = bytes(range(256))
    patched[0x13F000:0x13F020] = b"MSCF" + b"\x02" + b"\x42" * 27
    patched[0x140500:0x140540] = b"\x00\x09" * 32
    # Both hook_a and hook_b point to shared stub 0x00140500; hook_c points to 0x00140510.
    patched[hook_a : hook_a + 4] = (0x00140500).to_bytes(4, "big")
    patched[hook_b : hook_b + 4] = (0x00140500).to_bytes(4, "big")
    patched[hook_c : hook_c + 4] = (0x00140510).to_bytes(4, "big")
    patched[mb_addr : mb_addr + 4] = b"\x04\x08\xde\x00"

    hdr = VqBuildHeader(
        code_layout_id="1me3b",
        checksum_layout_id="sh7059_1me3b",
        features_mask=mask_from_features(("map_switching", "live_tuning")),
        sections=(
            SectionEntry("MS_SLOTS", 0x13B500, 0x100),
            SectionEntry("MS_CFG", 0x13F000, 32),
        ),
        flash_windows=(
            AddressInterval(0x13B500, 0x13B600),
            AddressInterval(0x13F000, 0x13F020),
            AddressInterval(0x140500, 0x140540),
        ),
        ram_windows=(AddressInterval(0xFFFF1000, 0xFFFF5180),),
        write_journal=(JournalEntry(mb_addr, b"\x05\x00\x00\x00"),),
    )
    anchor = default_header_anchor_addr("1me3b", 0x180000)
    raw_hdr = encode_vqbh(hdr)
    patched[anchor : anchor + len(raw_hdr)] = raw_hdr

    stock_hooks = {hook_a: stock_a, hook_b: stock_b, hook_c: stock_c}
    rb = rollback_vqbh_image(
        patched,
        anchor_addr=anchor,
        hook_stock_by_address=stock_hooks,
        verify_code_fingerprint=lambda data: data == bytes(stock),
        expected_code_layout_id="1me3b",
    )
    assert rb.data == bytes(stock)
    assert rb.preserved.sections["MS_SLOTS"] == bytes(range(256))
    assert rb.preserved.sections["MS_CFG"].startswith(b"MSCF\x02")
    assert rb.reverted_journal_addresses == (mb_addr,)
    assert set(rb.restored_hook_addresses) == {hook_a, hook_b, hook_c}

    # Foreign hook value outside flash/RAM windows fails closed.
    tampered = bytearray(patched)
    tampered[hook_a : hook_a + 4] = (0x00099998).to_bytes(4, "big")
    with pytest.raises(RollbackError, match="unrecognized value"):
        rollback_vqbh_image(tampered, anchor_addr=anchor, hook_stock_by_address=stock_hooks)


def test_feature_graph_chains_all_7_hooks_and_decouples_siblings() -> None:
    caps_7mfk = {
        "map_switching": FeatureCapability("map_switching", supported=True),
        "launch_control": FeatureCapability("launch_control", supported=True),
        "can_telemetry": FeatureCapability("can_telemetry", supported=True),
        "rotational_idle": FeatureCapability("rotational_idle", supported=True),
        "live_tuning": FeatureCapability(
            "live_tuning", supported=True, requires=("can_telemetry",)
        ),
    }
    assert resolve_feature_subset(("rotational_idle", "map_switching"), caps_7mfk) == (
        "map_switching",
        "rotational_idle",
    )
    with pytest.raises(FeatureGraphError, match="requires can_telemetry"):
        resolve_feature_subset(("live_tuning",), caps_7mfk)
    assert resolve_feature_subset(("live_tuning",), caps_7mfk, auto_include_requires=True) == (
        "can_telemetry",
        "live_tuning",
    )

    participants = (
        ChainHookNode("startup_initializer", "map_switching", 0xD22A0),
        ChainHookNode("startup_initializer", "launch_control", 0xD38A0),
        ChainHookNode("startup_initializer", "can_telemetry", 0xD42F0),
        ChainHookNode("startup_initializer", "rotational_idle", 0xD8100),
        ChainHookNode("startup_initializer", "live_tuning", 0xDA300),
        ChainHookNode("periodic_10ms", "launch_control", 0xD3860),
        ChainHookNode("periodic_10ms", "rotational_idle", 0xD8130),
        ChainHookNode("selector_host", "map_switching", 0xD2108),
        ChainHookNode("selector_host", "launch_control", 0xD3880),
        ChainHookNode("feedback_serializer", "map_switching", 0xD35E0),
        ChainHookNode("feedback_serializer", "launch_control", 0xD41E0),
        ChainHookNode("feedback_serializer", "rotational_idle", 0xD8298),
        ChainHookNode("ignition_command", "launch_control", 0xD3EA0),
        ChainHookNode("ignition_command", "rotational_idle", 0xD8240),
        ChainHookNode("tach_180", "map_switching", 0xD6CA0),
        ChainHookNode("tach_180", "launch_control", 0xD9DC0),
        ChainHookNode("tach_1f9", "map_switching", 0xD6CC0),
        ChainHookNode("tach_1f9", "launch_control", 0xD9DE0),
    )
    hook_addrs = {p: (0x20000 + i * 4,) for i, p in enumerate(CHAIN_HOOK_POINTS)}
    hook_stocks = {p: 0x30000 + i * 4 for i, p in enumerate(CHAIN_HOOK_POINTS)}

    # Subset skipping launch_control and can_telemetry: RI chains straight to MS or stock!
    chains = resolve_hook_chains(
        ("map_switching", "rotational_idle"),
        hook_addresses_by_point=hook_addrs,
        stock_target_by_point=hook_stocks,
        participants=participants,
    )
    assert chains["startup_initializer"].top_entry == 0xD8100
    assert chains["startup_initializer"].next_by_feature["rotational_idle"] == 0xD22A0
    assert (
        chains["startup_initializer"].next_by_feature["map_switching"]
        == hook_stocks["startup_initializer"]
    )
    assert chains["periodic_10ms"].top_entry == 0xD8130
    assert (
        chains["periodic_10ms"].next_by_feature["rotational_idle"] == hook_stocks["periodic_10ms"]
    )
    assert chains["feedback_serializer"].next_by_feature["rotational_idle"] == 0xD35E0
    assert (
        chains["ignition_command"].next_by_feature["rotational_idle"]
        == hook_stocks["ignition_command"]
    )
    assert chains["tach_180"].top_entry == 0xD6CA0
    assert chains["tach_1f9"].top_entry == 0xD6CC0

    # MSCF adapter target binding: stock when LT disabled, lt_* when LT enabled.
    stock_targets = {
        "MS_FULL_DFCO_TARGET_INTERP": 0x026388,
        "MS_IDLE_IGNITION_TARGET_INTERP": 0x026370,
    }
    lt_targets = {
        "MS_FULL_DFCO_TARGET_INTERP": 0x0DA2A8,
        "MS_IDLE_IGNITION_TARGET_INTERP": 0x0DA2BC,
    }
    assert (
        bind_mscf_adapter_targets(
            stock_targets, live_tuning_enabled=False, live_tuning_targets=lt_targets
        )
        == stock_targets
    )
    assert (
        bind_mscf_adapter_targets(
            stock_targets, live_tuning_enabled=True, live_tuning_targets=lt_targets
        )
        == lt_targets
    )

    # Sibling table: absent features strictly resolve to 0.
    sib = build_sibling_feature_table(
        ("can_telemetry",),
        ms_symbols={"MS_LIMITER_COMMIT_ORG": 0xD3660, "CF_RAM_BASE": 0xFFFF6000},
        lc_symbols={"LC_CFG_ADDR": 0xD6320, "LC_BASE_RAM": 0xFFFF5D40},
        can_symbols={"CAN_CONFIG_ADDR": 0xD4E00, "CAN_TELEMETRY_STATUS": 0xFFFF5E07},
    )
    assert sib.flags["SIBLING_HAS_CAN_TELEMETRY"] == 1
    assert sib.flags["SIBLING_HAS_MAP_SWITCHING"] == 0
    assert sib.flags["SIBLING_HAS_LAUNCH_CONTROL"] == 0
    assert sib.addresses["SIBLING_MS_LIMITER_COMMIT"] == 0
    assert sib.addresses["SIBLING_LC_CFG"] == 0
    assert sib.addresses["SIBLING_RI_CFG"] == 0
    assert sib.addresses["SIBLING_CAN_CFG"] == 0xD4E00


def _encode_v1_json_blob(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    total_size = 12 + len(body)
    zero_hdr = struct.pack(">4sHHI", b"VQBH", 1, total_size, 0)
    crc = zlib.crc32(zero_hdr + body) & 0xFFFFFFFF
    return struct.pack(">4sHHI", b"VQBH", 1, total_size, crc) + body


def _repack_v2_crc(raw: bytearray) -> bytes:
    sz = len(raw)
    struct.pack_into(">HI", raw, 6, sz, 0)
    crc = zlib.crc32(raw) & 0xFFFFFFFF
    struct.pack_into(">I", raw, 8, crc)
    return bytes(raw)


def test_vqbh_v1_preserves_write_journal_and_rolls_back_stocklessly() -> None:
    stock = bytearray(b"\xff" * 0x100000)
    mb_addr = 0x000097BE
    stock[mb_addr : mb_addr + 4] = b"\x05\x00\x00\x00"

    patched = bytearray(stock)
    patched[mb_addr : mb_addr + 4] = b"\x04\x08\xde\x00"
    patched[0x0D2200:0x0D2300] = b"\xaa" * 0x100

    anchor = 0x000E1A00
    v1_blob = _encode_v1_json_blob(
        {
            "code_layout_id": "7mfk",
            "checksum_layout_id": "sh7058_7mfkavn86",
            "features_mask": mask_from_features(("can_telemetry",)),
            "patch_pack_version": "1.0.0",
            "base_xmlid": "JK08A",
            "sections": {"CAN_CFG": {"base": 0x0D2200, "size": 16}},
            "flash_windows": [[0x0D2200, 0x0D2300]],
            "ram_windows": [[0xFFFF5E00, 0xFFFF5FA0]],
            "tx_mailbox": 26,
            "rx_mailbox": 31,
            "base_can_id": 0x6F0,
            "write_journal": [{"address": mb_addr, "original_hex": "05000000"}],
        }
    )
    patched[anchor : anchor + len(v1_blob)] = v1_blob

    parsed = parse_vqbh(patched, anchor)
    assert parsed is not None
    assert parsed.write_journal == (JournalEntry(mb_addr, b"\x05\x00\x00\x00"),)

    rb = rollback_vqbh_image(
        patched,
        anchor_addr=anchor,
        hook_stock_by_address={},
        allowed_flash_intervals=(AddressInterval(0x0D2108, 0x0E1C2A),),
        allowed_ram_bounds=(0xFFFF0000, 0xFFFFC000),
        allowed_journal_table=(0x0000975A, 0x0000975A + 30 * 4, 4),
    )
    assert rb.reverted_journal_addresses == (mb_addr,)
    assert rb.data == bytes(stock)


def test_parse_vqbh_and_probe_enforce_strict_error_contract_for_corrupt_v1_and_v2() -> None:
    base_v1: dict[str, Any] = {
        "code_layout_id": "7mfk",
        "checksum_layout_id": "sh7058_7mfkavn86",
        "features_mask": 1,
        "flash_windows": [[0x0D2108, 0x0D2200]],
        "ram_windows": [[0xFFFF5D00, 0xFFFF5E00]],
        "base_can_id": 0x6F0,
    }
    corrupt_v1_cases: list[dict[str, Any]] = [
        {**base_v1, "flash_windows": [[0x0D2200, 0x0D2108]]},  # inverted end <= start
        {**base_v1, "ram_windows": [[0xFFFF5E00, 0xFFFF5E00]]},  # zero-length
        {**base_v1, "features_mask": True},  # bool rejected
        {**base_v1, "base_can_id": 0x800},  # > 11-bit CAN ID
        {**base_v1, "base_can_id": True},  # bool rejected
        {**base_v1, "tx_mailbox": True},  # bool rejected
        {**base_v1, "rx_mailbox": 32},  # > 31
        {**base_v1, "lt_pool_size": -1},  # negative
        {**base_v1, "sections": {"MS_CFG": {"base": 0x0D2200}}},  # missing size key
        {**base_v1, "sections": {"MS_CFG": {"base": True, "size": 32}}},  # bool base
        {**base_v1, "flash_windows": [[0x0D2108]]},  # wrong arity
        {**base_v1, "write_journal": [{"address": 0x000097BE, "original_hex": "zzzz"}]},
        {**base_v1, "write_journal": [{"address": 0x000097BE, "original_hex": ""}]},
        {**base_v1, "write_journal": [{"address": 0x00008000, "original_hex": "05000000"}]},
        {**base_v1, "write_journal": [{"address": True, "original_hex": "05000000"}]},
    ]
    for payload in corrupt_v1_cases:
        blob = _encode_v1_json_blob(payload)
        with pytest.raises(IdentifyError):
            parse_vqbh(blob, 0)
        with pytest.raises(FlashSafetyViolationError):
            parse_vqbh_bytes(blob, 0)

    # Corrupt v2: inverted flash_window (end <= start) must raise IdentifyError
    valid_v2 = bytearray(
        encode_vqbh(
            VqBuildHeader(
                code_layout_id="7mfk",
                checksum_layout_id="sh7058_7mfkavn86",
                features_mask=1,
                base_can_id=0x6F0,
                flash_windows=(AddressInterval(0x0D2108, 0x0D2200),),
            )
        )
    )
    bad_win_v2 = bytearray(valid_v2)
    struct.pack_into(">II", bad_win_v2, len(bad_win_v2) - 8, 0x0D2200, 0x0D2108)
    bad_win_bytes = _repack_v2_crc(bad_win_v2)
    with pytest.raises(IdentifyError):
        parse_vqbh(bad_win_bytes, 0)
    with pytest.raises(FlashSafetyViolationError):
        parse_vqbh_bytes(bad_win_bytes, 0)

    # Corrupt v2: base_can_id = 0x800 (> 0x7FF) must raise IdentifyError & FlashSafetyViolationError
    bad_can_v2 = bytearray(valid_v2)
    # Fixed body starts at offset 12: >IIIBBHBBBB -> base_can_id (H) sits at 12 + 14 = 26
    struct.pack_into(">H", bad_can_v2, 26, 0x800)
    bad_can_bytes = _repack_v2_crc(bad_can_v2)
    with pytest.raises(IdentifyError, match="base_can_id"):
        parse_vqbh(bad_can_bytes, 0)
    with pytest.raises(FlashSafetyViolationError, match="base_can_id"):
        parse_vqbh_bytes(bad_can_bytes, 0)


def test_rollback_vqbh_image_enforces_flash_ram_and_journal_table_bounds() -> None:
    anchor = 0x000FF400
    jk78c_allowed_flash = (
        AddressInterval(0x01CAAC, 0x01E30C),
        AddressInterval(0x01E310, 0x01FE00),
        AddressInterval(0x0FEC00, 0x0FFF80),
    )
    jk78c_ram_bounds = (0xFFFF0000, 0xFFFFC000)
    # jk78c mailbox table starts at 0x944A (2-byte aligned, NOT 4-byte aligned!), 30 * 4 B.
    jk78c_journal_table = (0x0000944A, 0x0000944A + 30 * 4, 4)

    def _image_with(hdr: VqBuildHeader) -> bytes:
        buf = bytearray(b"\xff" * 0x100000)
        blob = encode_vqbh(hdr)
        buf[anchor : anchor + len(blob)] = blob
        return bytes(buf)

    # Valid jk78c journal address at 0x944A + 25*4 = 0x94AE succeeds!
    valid_hdr = VqBuildHeader(
        code_layout_id="jk78c",
        checksum_layout_id="sh7058_jk78c",
        features_mask=mask_from_features(("map_switching", "can_telemetry")),
        flash_windows=(AddressInterval(0x01CB08, 0x01E260),),
        ram_windows=(AddressInterval(0xFFFF0C00, 0xFFFF0F80),),
        write_journal=(JournalEntry(0x000094AE, b"\x05\x00\x00\x00"),),
    )
    rb_ok = rollback_vqbh_image(
        _image_with(valid_hdr),
        anchor_addr=anchor,
        hook_stock_by_address={},
        allowed_flash_intervals=jk78c_allowed_flash,
        allowed_ram_bounds=jk78c_ram_bounds,
        allowed_journal_table=jk78c_journal_table,
    )
    assert rb_ok.reverted_journal_addresses == (0x000094AE,)

    # Rejects flash_window spanning jk78c exclusion 0x01E30C..0x01E310
    bad_exc = VqBuildHeader(
        code_layout_id="jk78c",
        checksum_layout_id="sh7058_jk78c",
        features_mask=1,
        flash_windows=(AddressInterval(0x01E200, 0x01E400),),
    )
    with pytest.raises(RollbackError, match="flash_window"):
        rollback_vqbh_image(
            _image_with(bad_exc),
            anchor_addr=anchor,
            hook_stock_by_address={},
            allowed_flash_intervals=jk78c_allowed_flash,
            allowed_ram_bounds=jk78c_ram_bounds,
            allowed_journal_table=jk78c_journal_table,
        )

    # Rejects flash_window hitting calibration data 0x008300
    bad_cal = VqBuildHeader(
        code_layout_id="jk78c",
        checksum_layout_id="sh7058_jk78c",
        features_mask=1,
        flash_windows=(AddressInterval(0x008300, 0x008400),),
    )
    with pytest.raises(RollbackError, match="flash_window"):
        rollback_vqbh_image(
            _image_with(bad_cal),
            anchor_addr=anchor,
            hook_stock_by_address={},
            allowed_flash_intervals=jk78c_allowed_flash,
            allowed_ram_bounds=jk78c_ram_bounds,
            allowed_journal_table=jk78c_journal_table,
        )

    # Rejects forged ram_window outside allowed RAM bounds
    bad_ram = VqBuildHeader(
        code_layout_id="jk78c",
        checksum_layout_id="sh7058_jk78c",
        features_mask=1,
        ram_windows=(AddressInterval(0x00000000, 0xFFFFFFFF),),
    )
    with pytest.raises(RollbackError, match="ram_window"):
        rollback_vqbh_image(
            _image_with(bad_ram),
            anchor_addr=anchor,
            hook_stock_by_address={},
            allowed_flash_intervals=jk78c_allowed_flash,
            allowed_ram_bounds=jk78c_ram_bounds,
            allowed_journal_table=jk78c_journal_table,
        )

    # Rejects journal entry misaligned relative to table_start (0x944C is 4B-aligned globally
    # but NOT aligned to jk78c table_start=0x944A!), wrong length, or outside table!
    for bad_entry in (
        JournalEntry(0x0000944C, b"\x05\x00\x00\x00"),  # misaligned relative to 0x944A
        JournalEntry(0x000094AE, b"\x05\x00"),  # wrong length (2 != 4)
        JournalEntry(0x00008500, b"\x05\x00\x00\x00"),  # outside table
    ):
        bad_jrn = VqBuildHeader(
            code_layout_id="jk78c",
            checksum_layout_id="sh7058_jk78c",
            features_mask=1,
            write_journal=(bad_entry,),
        )
        with pytest.raises(RollbackError, match="write_journal"):
            rollback_vqbh_image(
                _image_with(bad_jrn),
                anchor_addr=anchor,
                hook_stock_by_address={},
                allowed_flash_intervals=jk78c_allowed_flash,
                allowed_ram_bounds=jk78c_ram_bounds,
                allowed_journal_table=jk78c_journal_table,
            )
