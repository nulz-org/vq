"""End-to-end tests for Layer-0 modular ROM builds, VQBH v2 stamping, and stockless rollback."""

from __future__ import annotations

import contextlib
import io
import struct
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest
from romcore import rom_checksums

from patches import (
    _target_symbols_features,
    build_rom,
    layout_build_spec,
    rom_address_profiles,
    runtime_targets,
)
from patches.can_telemetry import can_telemetry
from patches.live_tuning import live_tuning, live_tuning_extract
from patches.map_switching import map_switching_cruise_free
from tools import hitachi_flasher
from tools.rom_builder import (
    VQBH_SLOT_SIZE,
    AddressInterval,
    AllocationError,
    BuildPlanError,
    BuildRequest,
    FeatureGraphError,
    JournalEntry,
    RollbackError,
    VqBuildHeader,
    encode_vqbh,
    mask_from_features,
    parse_vqbh,
    plan_build,
    rollback_vqbh_image,
)
from tools.rom_builder import build_rom as layer0_build_rom

if TYPE_CHECKING:
    from pathlib import Path

ALL_CANONICAL_LAYOUTS: tuple[str, ...] = tuple(runtime_targets.SUPPORTED_LAYOUTS)

_JK08A_VALID_SUBSETS: tuple[tuple[str, ...], ...] = (
    ("map_switching",),
    ("launch_control",),
    ("can_telemetry",),
    ("rotational_idle",),
    ("live_tuning",),
    ("map_switching", "can_telemetry"),
    ("map_switching", "launch_control"),
    ("map_switching", "rotational_idle"),
    ("map_switching", "live_tuning"),
    ("launch_control", "can_telemetry"),
    ("can_telemetry", "rotational_idle"),
    ("launch_control", "rotational_idle"),
    ("can_telemetry", "live_tuning"),
    ("launch_control", "rotational_idle", "live_tuning"),
    ("map_switching", "can_telemetry", "live_tuning"),
    (
        "map_switching",
        "launch_control",
        "can_telemetry",
        "rotational_idle",
        "live_tuning",
    ),
)


def _u32_be(data: bytes | bytearray, addr: int) -> int:
    return struct.unpack_from(">I", data, addr)[0]


def _recalc_for_target(target: runtime_targets.RuntimeTarget):
    def _recalc(data: bytes, _cs_id: str) -> bytes:
        return bytes(rom_checksums.recalculate(data, target.checksum_layout))

    return _recalc


def _rollback_to_stock(data: bytes, rom: str) -> bytes:
    target = runtime_targets.load_runtime_target(rom)
    spec = layout_build_spec.build_layout_spec(rom)
    rb = rollback_vqbh_image(
        data,
        anchor_addr=spec.header_anchor_addr,
        hook_stock_by_address=spec.hook_stock_by_address,
        expected_code_layout_id=spec.code_layout_id,
    )
    return bytes(rom_checksums.recalculate(rb.data, target.checksum_layout))


@pytest.mark.parametrize("features", _JK08A_VALID_SUBSETS)
def test_7mfk_valid_feature_subsets_and_chain_hooks(features: tuple[str, ...]) -> None:
    target = runtime_targets.load_runtime_target("JK08A")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("JK08A")
    bundle = layout_build_spec.load_default_bundle()

    result = build_rom.build_image(stock, rom="JK08A", features=features)
    assert result.features == features
    assert result.header_anchor_addr == spec.header_anchor_addr
    assert 0 < len(result.vqbh_bytes) <= VQBH_SLOT_SIZE
    assert rom_checksums.verify(result.data, target.checksum_layout).valid

    parsed = parse_vqbh(result.data, spec.header_anchor_addr)
    assert parsed is not None
    assert parsed.code_layout_id == "7mfk"
    assert parsed.features == features
    assert parsed.has_mspe is ("map_switching" in features)

    plan = plan_build(stock, spec, bundle, BuildRequest(features=features))
    for point, chain in plan.hook_chains.items():
        for hook_addr in chain.hook_addresses:
            assert _u32_be(result.data, hook_addr) == chain.top_entry, f"chain {point}"
    for point, addrs in spec.chain_hook_addresses.items():
        if point not in plan.hook_chains:
            for hook_addr in addrs:
                assert _u32_be(result.data, hook_addr) == spec.chain_hook_stocks[point]

    if "map_switching" in features:
        has_lt = "live_tuning" in features
        if has_lt:
            lt_hooks_base = plan.flash_plan.addr("lt_hooks")
            assert plan.global_symbols["MS_FULL_DFCO_TARGET_INTERP"] == lt_hooks_base + 0x2A8
            assert plan.global_symbols["MS_IDLE_IGNITION_TARGET_INTERP"] == lt_hooks_base + 0x2BC
        else:
            assert plan.global_symbols["MS_FULL_DFCO_TARGET_INTERP"] == 0x00026388
            assert plan.global_symbols["MS_IDLE_IGNITION_TARGET_INTERP"] == 0x00026370
        expected_dfco = plan.global_symbols["MS_FULL_DFCO_TARGET_INTERP"].to_bytes(4, "big")
        expected_idle = plan.global_symbols["MS_IDLE_IGNITION_TARGET_INTERP"].to_bytes(4, "big")
        dfco_span = plan.flash_plan.placements["full_dfco_adapter"]
        idle_span = plan.flash_plan.placements["idle_ignition_adapter"]
        assert expected_dfco in result.data[dfco_span.start : dfco_span.end]
        assert expected_idle in result.data[idle_span.start : idle_span.end]

    if "live_tuning" in features:
        lt_cfg = live_tuning.decode_config(result.live_tuning_configuration)
        has_mscf = bool(lt_cfg.cap_flags & live_tuning.CAP_MSCF_PRESENT)
        assert has_mscf is ("map_switching" in features)

    assert _rollback_to_stock(result.data, "JK08A") == stock


@pytest.mark.parametrize(
    ("rom", "invalid_features"),
    [
        ("1ME3B", ("launch_control",)),
        ("1ME3B", ("rotational_idle",)),
        ("1ND0A", ("rotational_idle",)),
        ("1ND0A", ("launch_control",)),
    ],
)
def test_unsupported_layout_features_fail_closed(
    rom: str, invalid_features: tuple[str, ...]
) -> None:
    target = runtime_targets.load_runtime_target(rom)
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec(rom)
    bundle = layout_build_spec.load_default_bundle()

    with pytest.raises(FeatureGraphError):
        plan_build(stock, spec, bundle, BuildRequest(features=invalid_features))
    with pytest.raises(build_rom.BuildError):
        build_rom.build_image(stock, rom=rom, features=invalid_features)


def test_7mfk_full_modular_wires_all_seven_chain_hooks_and_no_mspe() -> None:
    target = runtime_targets.load_runtime_target("JK08A")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("JK08A")
    bundle = layout_build_spec.load_default_bundle()
    all_features = (
        "map_switching",
        "launch_control",
        "can_telemetry",
        "rotational_idle",
        "live_tuning",
    )

    plan = plan_build(stock, spec, bundle, BuildRequest(features=all_features))
    assert set(plan.hook_chains) == {
        "startup_initializer",
        "periodic_10ms",
        "selector_host",
        "feedback_serializer",
        "ignition_command",
        "tach_180",
        "tach_1f9",
    }

    no_mspe = build_rom.build_image(
        stock, rom="JK08A", features=("map_switching",), enable_mspe=False
    )
    parsed = parse_vqbh(no_mspe.data, spec.header_anchor_addr)
    assert parsed is not None
    assert not parsed.has_mspe
    assert parsed.section_by_id.get("MS_PE") is None
    ee_hook = rom_address_profiles.profile_for_rom("JK08A").map_hook_by_key["eeprom_periodic_task"]
    assert _u32_be(no_mspe.data, ee_hook.address) == ee_hook.stock
    assert _rollback_to_stock(no_mspe.data, "JK08A") == stock


def test_1me3b_subsets_standalone_lt_and_six_mscf_adapters() -> None:
    target = runtime_targets.load_runtime_target("1ME3B")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("1ME3B")
    bundle = layout_build_spec.load_default_bundle()
    cold_startup_hook = 0x0002E18C
    warm_startup_hook = 0x0002E098
    stock_startup_target = 0x0003357C

    # 1) MS only
    ms_res = build_rom.build_image(stock, rom="1ME3B", features=("map_switching",))
    assert len(ms_res.vqbh_bytes) <= VQBH_SLOT_SIZE
    assert _u32_be(ms_res.data, cold_startup_hook) != stock_startup_target
    assert _u32_be(ms_res.data, warm_startup_hook) == stock_startup_target
    assert _rollback_to_stock(ms_res.data, "1ME3B") == stock

    # 2) Standalone LT (no MS)
    lt_res = build_rom.build_image(stock, rom="1ME3B", features=("live_tuning",))
    lt_only_cfg = live_tuning.decode_config(lt_res.live_tuning_configuration)
    assert (lt_only_cfg.cap_flags & live_tuning.CAP_MSCF_PRESENT) == 0
    lt_plan = plan_build(stock, spec, bundle, BuildRequest(features=("live_tuning",)))
    lt_startup_entry = lt_plan.flash_plan.addr("lt_wrappers")
    assert _u32_be(lt_res.data, cold_startup_hook) == lt_startup_entry
    assert _u32_be(lt_res.data, warm_startup_hook) == lt_startup_entry
    assert _rollback_to_stock(lt_res.data, "1ME3B") == stock

    # 3) MS + LT: CAP_MSCF_PRESENT=1, all 6 MSCF adapters bound to lt_hooks, both startup hooks set
    both_res = build_rom.build_image(stock, rom="1ME3B", features=("map_switching", "live_tuning"))
    both_cfg = live_tuning.decode_config(both_res.live_tuning_configuration)
    assert (both_cfg.cap_flags & live_tuning.CAP_MSCF_PRESENT) != 0
    both_plan = plan_build(
        stock, spec, bundle, BuildRequest(features=("map_switching", "live_tuning"))
    )
    lt_hooks_base = both_plan.flash_plan.addr("lt_hooks")
    expected_lt_bindings = {
        "MS_IGNITION_TARGET_INTERP": lt_hooks_base + 0x090,
        "MS_FUEL_COMP_TARGET_INTERP": lt_hooks_base + 0x080,
        "MS_IGNITION_STATE_TARGET_INTERP": lt_hooks_base + 0x060,
        "MS_FULL_DFCO_TARGET_INTERP": lt_hooks_base + 0x370,
        "MS_IDLE_IGNITION_TARGET_INTERP": lt_hooks_base + 0x360,
        "MS_IDLE_POOL_2_TARGET_INTERP": lt_hooks_base + 0x360,
    }
    for sym, addr in expected_lt_bindings.items():
        assert both_plan.global_symbols[sym] == addr
    both_startup_entry = both_plan.flash_plan.addr("lt_wrappers")
    assert _u32_be(both_res.data, cold_startup_hook) == both_startup_entry
    assert _u32_be(both_res.data, warm_startup_hook) == both_startup_entry
    assert _rollback_to_stock(both_res.data, "1ME3B") == stock

    # 4) MS + CAN Telemetry v3 and standalone CAN Telemetry v3 build cleanly and roll back
    ms_ct_res = build_rom.build_image(
        stock, rom="1ME3B", features=("map_switching", "can_telemetry")
    )
    assert ms_ct_res.features == ("map_switching", "can_telemetry")
    assert rom_checksums.verify(ms_ct_res.data, target.checksum_layout).valid
    assert _rollback_to_stock(ms_ct_res.data, "1ME3B") == stock

    ct_only_res = build_rom.build_image(stock, rom="1ME3B", features=("can_telemetry",))
    assert ct_only_res.features == ("can_telemetry",)
    assert rom_checksums.verify(ct_only_res.data, target.checksum_layout).valid
    assert _rollback_to_stock(ct_only_res.data, "1ME3B") == stock

    # 5) MS + CAN + LT and CAN + LT on 1ME3B (layered LT over CAN Telemetry v3)
    profile = rom_address_profiles.profile_for_rom("1ME3B")
    assert profile.capabilities.can_telemetry is True
    recalc = _recalc_for_target(target)
    for combo in (
        ("can_telemetry", "live_tuning"),
        ("map_switching", "can_telemetry", "live_tuning"),
    ):
        built_ct_lt = layer0_build_rom(
            stock,
            spec,
            bundle,
            BuildRequest(features=combo, base_can_id=0x6A0),
            checksum_recalculator=recalc,
        )
        plan_ct = built_ct_lt.plan
        assert plan_ct.global_symbols["LT_VQ37_LIMITERS"] == 1
        assert plan_ct.global_symbols["LT_STANDALONE_CAN"] == 0
        assert plan_ct.global_symbols["LT_HAS_EARLY_RAM_INIT"] == 1
        assert (
            plan_ct.global_symbols["LT_CRC16_ORG"] == plan_ct.flash_plan.addr("can_capture") + 0x180
        )
        assert plan_ct.flash_plan.placements["lt_wrappers"].size == 0x300
        can_hooks = profile.can_hook_by_key
        lt_wrap = plan_ct.flash_plan.addr("lt_wrappers")
        assert can_hooks["coherent_snapshot_call"].address == 0x0002E4D4
        assert can_hooks["coherent_snapshot_call"].stock == 0x00021240
        assert (
            _u32_be(built_ct_lt.data, can_hooks["coherent_snapshot_call"].address) == lt_wrap + 0x80
        )
        assert _u32_be(built_ct_lt.data, can_hooks["hcan1_sle1_vector"].address) == lt_wrap + 0x1C0
        assert _u32_be(built_ct_lt.data, can_hooks["hcan1_primary_init"].address) == (
            plan_ct.flash_plan.addr("can_control")
        )
        # Engine-event feeder pool 0x00032B50 stays untouched stock.
        assert _u32_be(built_ct_lt.data, 0x00032B50) == 0x00020D04
        if "map_switching" in combo:
            lt_hooks_ct = plan_ct.flash_plan.addr("lt_hooks")
            assert plan_ct.global_symbols["MS_IGNITION_TARGET_INTERP"] == lt_hooks_ct + 0x090
            assert plan_ct.global_symbols["MS_IDLE_POOL_2_TARGET_INTERP"] == lt_hooks_ct + 0x360
        rb_ct = rollback_vqbh_image(
            built_ct_lt.data,
            anchor_addr=spec.header_anchor_addr,
            hook_stock_by_address=spec.hook_stock_by_address,
            expected_code_layout_id=spec.code_layout_id,
        )
        assert bytes(rom_checksums.recalculate(rb_ct.data, target.checksum_layout)) == stock


def test_jk78c_two_window_guards_and_cal_only_write_validation() -> None:
    target = runtime_targets.load_runtime_target("JK78C")
    stock = target.stock_image.data
    profile = rom_address_profiles.profile_for_rom("JK78C")
    assert profile.header_anchor_addr == 0x000FF400

    for enable_mspe in (True, False):
        res = build_rom.build_image(
            stock, rom="JK78C", features=("map_switching",), enable_mspe=enable_mspe
        )
        assert len(res.vqbh_bytes) <= VQBH_SLOT_SIZE
        assert res.data[0x01E30C:0x01E310] == b"\xff" * 4
        assert res.data[0x01FE00:0x020000] == b"\xff" * 0x200
        hdr = parse_vqbh(res.data, 0x000FF400)
        assert hdr is not None
        assert hdr.has_mspe is enable_mspe
        assert _rollback_to_stock(res.data, "JK78C") == stock

        with pytest.raises(
            hitachi_flasher.FlashSafetyViolationError,
            match=r"full write \(34 82\)|full write|34 82",
        ):
            hitachi_flasher.validate_write_image(
                res.data,
                mode="cal_only",
                reference_image=stock,
            )

    # 2-window JK78C with active MS + CT (production profile, no replace override)
    assert profile.capabilities.can_telemetry is True
    spec_ct = layout_build_spec.build_layout_spec("JK78C")
    bundle = layout_build_spec.load_default_bundle()
    built_ct = layer0_build_rom(
        stock,
        spec_ct,
        bundle,
        BuildRequest(features=("map_switching", "can_telemetry"), enable_mspe=True),
        checksum_recalculator=_recalc_for_target(target),
    )
    assert len(built_ct.header_bytes) <= VQBH_SLOT_SIZE
    assert built_ct.data[0x01E30C:0x01E310] == b"\xff" * 4
    assert built_ct.data[0x01FE00:0x020000] == b"\xff" * 0x200
    assert parse_vqbh(built_ct.data, 0x000FF400) is not None
    with pytest.raises(
        hitachi_flasher.FlashSafetyViolationError,
        match=r"full write \(34 82\)|full write|34 82",
    ):
        hitachi_flasher.validate_write_image(
            built_ct.data,
            mode="cal_only",
            reference_image=stock,
        )

    # Contrast with 7mfk: cal-only edit on a 7mfk modular build PASSES cal_only validation.
    target_7mfk = runtime_targets.load_runtime_target("JK08A")
    built_7mfk = build_rom.build_image(
        target_7mfk.stock_image.data, rom="JK08A", features=("map_switching", "can_telemetry")
    )
    cal_addr = target_7mfk.map_layout.families[0].canonical_address
    edited_7mfk = bytearray(built_7mfk.data)
    edited_7mfk[cal_addr] ^= 0x01
    edited_7mfk = bytes(rom_checksums.recalculate(edited_7mfk, target_7mfk.checksum_layout))
    digest, _key32, _a_val, _c_ners = hitachi_flasher.validate_write_image(
        edited_7mfk,
        mode="cal_only",
        reference_image=built_7mfk.data,
    )
    assert len(digest) == 64


def test_7mfk_stockless_vqbh_rollback_and_rebuild_preserves_edits() -> None:
    target = runtime_targets.load_runtime_target("JK08A")
    stock = target.stock_image.data
    anchor = rom_address_profiles.profile_for_rom("JK08A").header_anchor_addr
    assert target.telemetry_layout is not None
    mb_addr = target.telemetry_layout.mailbox_record_address
    assert mb_addr is not None
    assert stock[mb_addr : mb_addr + 4] == b"\x05\x00\x00\x00"

    full = build_rom.build_image(stock, rom="JK08A")
    hdr_full = parse_vqbh(full.data, anchor)
    assert hdr_full is not None

    # Mutate Map 2..5 slots, MS_CFG, and CAN_CFG on the built image without keeping stock around.
    mutated = bytearray(full.data)
    slots_sec = hdr_full.section_by_id.get("MS_SLOTS")
    alt_sec = hdr_full.section_by_id.get("MS_SLOTS_ALT")
    ms_cfg_sec = hdr_full.section_by_id.get("MS_CFG")
    can_cfg_sec = hdr_full.section_by_id.get("CAN_CFG")
    assert slots_sec is not None
    assert alt_sec is not None
    assert ms_cfg_sec is not None
    assert can_cfg_sec is not None

    mutated[slots_sec.flash_addr + 7] ^= 0x5A
    mutated[slots_sec.end - 5] ^= 0x3C
    mutated[alt_sec.flash_addr + 3] ^= 0x29
    expected_slots = bytes(mutated[slots_sec.flash_addr : slots_sec.end])
    expected_alt = bytes(mutated[alt_sec.flash_addr : alt_sec.end])

    custom_ms_cfg = map_switching_cruise_free.CruiseFreeConfig(
        cancel_hold_ticks=60, menu_timeout_ticks=400
    ).to_bytes()
    custom_can_cfg = can_telemetry.Configuration(True, 0x6B0, 5).to_bytes()
    mutated[ms_cfg_sec.flash_addr : ms_cfg_sec.end] = custom_ms_cfg
    mutated[can_cfg_sec.flash_addr : can_cfg_sec.end] = custom_can_cfg
    mutated_img = bytes(rom_checksums.recalculate(mutated, target.checksum_layout))

    # Step 1: Stockless rebuild to MS+CT
    rebuilt_ms_ct = build_rom.build_image(
        mutated_img, rom="JK08A", features=("map_switching", "can_telemetry")
    )
    assert rebuilt_ms_ct.rolled_back is True
    assert {"MS_SLOTS", "MS_SLOTS_ALT", "MS_CFG", "CAN_CFG"}.issubset(
        set(rebuilt_ms_ct.preserved_sections)
    )
    hdr_ms_ct = parse_vqbh(rebuilt_ms_ct.data, anchor)
    assert hdr_ms_ct is not None
    assert hdr_ms_ct.base_can_id == 0x6B0
    assert rebuilt_ms_ct.telemetry_configuration == custom_can_cfg
    assert rebuilt_ms_ct.map_switching_configuration == custom_ms_cfg
    assert (
        rebuilt_ms_ct.data[mb_addr : mb_addr + 4]
        == can_telemetry.Configuration(True, 0x6B0, 5).mailbox_record()
    )

    # Step 2: Stockless rebuild to MS+CT+LT
    rebuilt_ms_ct_lt = build_rom.build_image(
        rebuilt_ms_ct.data, rom="JK08A", features=("map_switching", "can_telemetry", "live_tuning")
    )
    assert rebuilt_ms_ct_lt.rolled_back is True
    assert rebuilt_ms_ct_lt.telemetry_configuration == custom_can_cfg
    assert rebuilt_ms_ct_lt.map_switching_configuration == custom_ms_cfg
    lt_cfg = live_tuning.decode_config(rebuilt_ms_ct_lt.live_tuning_configuration)
    assert (lt_cfg.cap_flags & live_tuning.CAP_MSCF_PRESENT) != 0

    # Step 3: Stockless rebuild to MS only -> mailbox record reverts to 0x05000000, edits preserved
    rebuilt_ms = build_rom.build_image(
        rebuilt_ms_ct_lt.data, rom="JK08A", features=("map_switching",)
    )
    assert rebuilt_ms.rolled_back is True
    assert rebuilt_ms.data[mb_addr : mb_addr + 4] == b"\x05\x00\x00\x00"
    assert rebuilt_ms.map_switching_configuration == custom_ms_cfg
    hdr_ms = parse_vqbh(rebuilt_ms.data, anchor)
    assert hdr_ms is not None
    ms_slots_after = hdr_ms.section_by_id.get("MS_SLOTS")
    ms_alt_after = hdr_ms.section_by_id.get("MS_SLOTS_ALT")
    assert ms_slots_after is not None and ms_alt_after is not None
    assert rebuilt_ms.data[ms_slots_after.flash_addr : ms_slots_after.end] == expected_slots
    assert rebuilt_ms.data[ms_alt_after.flash_addr : ms_alt_after.end] == expected_alt


def test_1me3b_stockless_vqbh_rebuild_and_exact_stock_rollback() -> None:
    target = runtime_targets.load_runtime_target("1ME3B")
    stock = target.stock_image.data
    anchor = rom_address_profiles.profile_for_rom("1ME3B").header_anchor_addr
    cold_startup_hook = 0x0002E18C
    warm_startup_hook = 0x0002E098
    stock_startup_target = 0x0003357C

    both = build_rom.build_image(stock, rom="1ME3B", features=("map_switching", "live_tuning"))
    hdr = parse_vqbh(both.data, anchor)
    assert hdr is not None

    mutated = bytearray(both.data)
    slots_sec = hdr.section_by_id.get("MS_SLOTS")
    alt_sec = hdr.section_by_id.get("MS_SLOTS_ALT")
    ign_sec = hdr.section_by_id.get("MS_SLOTS_IGN_STATE")
    ms_cfg_sec = hdr.section_by_id.get("MS_CFG")
    lt_cfg_sec = hdr.section_by_id.get("LT_CFG")
    assert (
        slots_sec is not None
        and alt_sec is not None
        and ign_sec is not None
        and ms_cfg_sec is not None
        and lt_cfg_sec is not None
    )

    mutated[slots_sec.flash_addr + 11] ^= 0x42
    mutated[alt_sec.flash_addr + 5] ^= 0x19
    mutated[ign_sec.flash_addr + 9] ^= 0x77
    expected_slots = bytes(mutated[slots_sec.flash_addr : slots_sec.end])
    expected_alt = bytes(mutated[alt_sec.flash_addr : alt_sec.end])
    expected_ign = bytes(mutated[ign_sec.flash_addr : ign_sec.end])

    custom_ms_cfg = map_switching_cruise_free.CruiseFreeConfig(
        cancel_hold_ticks=55, debounce_ticks=4
    ).to_bytes()
    custom_lt = live_tuning.default_1me3b_config(
        build_fingerprint=0xCAFEBABE, session_key=0x11223344
    )
    mutated[ms_cfg_sec.flash_addr : ms_cfg_sec.end] = custom_ms_cfg
    mutated[lt_cfg_sec.flash_addr : lt_cfg_sec.end] = live_tuning.encode_config(custom_lt)
    mutated_img = bytes(rom_checksums.recalculate(mutated, target.checksum_layout))

    # Rebuild MS only -> warm startup hook reverts to stock, Map 2..5 + MS_CFG preserved
    rebuilt_ms = build_rom.build_image(mutated_img, rom="1ME3B", features=("map_switching",))
    assert rebuilt_ms.rolled_back is True
    assert rebuilt_ms.map_switching_configuration == custom_ms_cfg
    assert _u32_be(rebuilt_ms.data, warm_startup_hook) == stock_startup_target
    hdr_ms = parse_vqbh(rebuilt_ms.data, anchor)
    assert hdr_ms is not None
    for sid, expected in (
        ("MS_SLOTS", expected_slots),
        ("MS_SLOTS_ALT", expected_alt),
        ("MS_SLOTS_IGN_STATE", expected_ign),
    ):
        sec = hdr_ms.section_by_id.get(sid)
        assert sec is not None
        assert rebuilt_ms.data[sec.flash_addr : sec.end] == expected

    # Rebuild LT only from mutated MS+LT -> LT_CFG fingerprint/key preserved, CAP_MSCF_PRESENT=0
    rebuilt_lt = build_rom.build_image(mutated_img, rom="1ME3B", features=("live_tuning",))
    assert rebuilt_lt.rolled_back is True
    lt_after = live_tuning.decode_config(rebuilt_lt.live_tuning_configuration)
    assert lt_after.build_fingerprint == 0xCAFEBABE
    assert lt_after.session_key == 0x11223344
    assert (lt_after.cap_flags & live_tuning.CAP_MSCF_PRESENT) == 0

    # Rollback to stock reproduces exact stock 1ME3B bit-for-bit (including both startup hooks)
    restored = _rollback_to_stock(rebuilt_lt.data, "1ME3B")
    assert _u32_be(restored, cold_startup_hook) == stock_startup_target
    assert _u32_be(restored, warm_startup_hook) == stock_startup_target
    assert restored == stock


@pytest.mark.parametrize("layout_id", ALL_CANONICAL_LAYOUTS)
def test_all_layouts_default_build_stamps_vqbh_and_rolls_back_bit_for_bit(
    layout_id: str,
) -> None:
    profile = rom_address_profiles.profile_for_layout(layout_id)
    rom = profile.canonical_rom
    target = runtime_targets.load_layout_target(layout_id)
    stock = target.stock_image.data

    built = build_rom.build_image(stock, rom=rom)
    assert built.header_anchor_addr == profile.header_anchor_addr
    assert 0 < len(built.vqbh_bytes) <= VQBH_SLOT_SIZE
    assert rom_checksums.verify(built.data, target.checksum_layout).valid

    hdr = parse_vqbh(built.data, profile.header_anchor_addr)
    assert hdr is not None
    assert hdr.code_layout_id == layout_id
    assert hdr.features == built.features

    assert _rollback_to_stock(built.data, rom) == stock


def test_1me3b_ms_ct_custom_can_id_switches_to_standalone_lt_cleanly() -> None:
    target = runtime_targets.load_runtime_target("1ME3B")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("1ME3B")
    bundle = layout_build_spec.load_default_bundle()

    # Build 1ME3B MS+CT with non-default base CAN ID 0x600.
    ms_ct_600 = layer0_build_rom(
        stock,
        spec,
        bundle,
        BuildRequest(features=("map_switching", "can_telemetry"), base_can_id=0x600),
        checksum_recalculator=_recalc_for_target(target),
    )
    hdr_ct = parse_vqbh(ms_ct_600.data, spec.header_anchor_addr)
    assert hdr_ct is not None and hdr_ct.base_can_id == 0x600

    # Switching directly from MS+CT(0x600) to MS+LT preserves custom base_can_id 0x600
    # and programs parameterized LT_CTRL0_RX / LT_CTRL0_TX cleanly.
    switched = build_rom.build_image(
        ms_ct_600.data, rom="1ME3B", features=("map_switching", "live_tuning")
    )
    assert switched.rolled_back is True
    assert switched.features == ("map_switching", "live_tuning")
    hdr_lt = parse_vqbh(switched.data, spec.header_anchor_addr)
    assert hdr_lt is not None and hdr_lt.base_can_id == 0x600

    # Explicit non-0x6F0 base_can_id on standalone LT also builds cleanly and rolls back.
    explicit_lt = layer0_build_rom(
        ms_ct_600.data,
        spec,
        bundle,
        BuildRequest(features=("map_switching", "live_tuning"), base_can_id=0x6A0),
        checksum_recalculator=_recalc_for_target(target),
    )
    assert explicit_lt.header.base_can_id == 0x6A0
    assert explicit_lt.plan.global_symbols["LT_CTRL0_RX"] == (0x6A0 + 0x0F) << 4
    assert explicit_lt.plan.global_symbols["LT_CTRL0_TX"] == (0x6A0 + 0x0E) << 4
    assert _rollback_to_stock(explicit_lt.data, "1ME3B") == stock


def test_cli_features_and_no_mspe_flags(tmp_path: Path) -> None:
    target = runtime_targets.load_runtime_target("JK08A")
    anchor = rom_address_profiles.profile_for_rom("JK08A").header_anchor_addr
    stock_path = tmp_path / "JK08A-stock.bin"
    out_path = tmp_path / "JK08A-modular.bin"
    stock_path.write_bytes(target.stock_image.data)

    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        rc = build_rom.main(
            [
                str(stock_path),
                "--features",
                "map_switching,can_telemetry",
                "--no-mspe",
                "--output",
                str(out_path),
            ]
        )
    assert rc == 0
    built_bytes = out_path.read_bytes()
    hdr = parse_vqbh(built_bytes, anchor)
    assert hdr is not None
    assert hdr.features == ("map_switching", "can_telemetry")
    assert hdr.has_mspe is False

    # Reject invalid flag combinations
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr), pytest.raises(SystemExit) as exc:
        build_rom.main([str(stock_path), "--features", "map_switching", "--upgrade"])
    assert exc.value.code == 2


@pytest.mark.parametrize("rom", ("JK08A", "JK78C"))
def test_no_mspe_startup_wrapper_omits_eeprom_vectors_and_calls_cruise_free_init(rom: str) -> None:
    target = runtime_targets.load_runtime_target(rom)
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec(rom)
    bundle = layout_build_spec.load_default_bundle()

    req = BuildRequest(features=("map_switching",), enable_mspe=False)
    built = layer0_build_rom(
        stock, spec, bundle, req, checksum_recalculator=_recalc_for_target(target)
    )
    sw = built.plan.flash_plan.placements["startup_wrapper"]
    sw_bytes = built.data[sw.start : sw.end]
    words = [struct.unpack_from(">I", sw_bytes, off)[0] for off in range(0, len(sw_bytes), 4)]

    # Must NEVER reference vector table addresses 0x00000010 / 0x00000130 or EE_ROM_BASE.
    assert 0x00000010 not in words
    assert 0x00000130 not in words
    assert "EE_ROM_BASE" not in built.plan.global_symbols
    assert built.plan.global_symbols["MS_STARTUP_HAS_MSPE"] == 0

    cf_init_addr = built.plan.flash_plan.addr("ms_cfg") + 0x20
    commit_addr = built.plan.flash_plan.addr("limiter_commit")
    selector_addr = built.plan.ram_plan.addr("ms_selector")
    assert cf_init_addr in words
    assert commit_addr in words
    assert selector_addr in words
    assert _rollback_to_stock(built.data, rom) == stock


def test_jk78c_no_mspe_with_can_telemetry_fits_startup_wrapper_without_eeprom_refs() -> None:
    target = runtime_targets.load_runtime_target("JK78C")
    stock = target.stock_image.data
    profile = rom_address_profiles.profile_for_rom("JK78C")
    assert profile.capabilities.can_telemetry is True
    spec = layout_build_spec.build_layout_spec("JK78C")
    bundle = layout_build_spec.load_default_bundle()

    built = layer0_build_rom(
        stock,
        spec,
        bundle,
        BuildRequest(features=("map_switching", "can_telemetry"), enable_mspe=False),
        checksum_recalculator=_recalc_for_target(target),
    )
    sw = built.plan.flash_plan.placements["startup_wrapper"]
    sw_bytes = built.data[sw.start : sw.end]
    words = [struct.unpack_from(">I", sw_bytes, off)[0] for off in range(0, len(sw_bytes), 4)]
    assert 0x00000010 not in words
    assert 0x00000130 not in words
    assert built.plan.flash_plan.addr("ms_cfg") + 0x20 in words
    assert built.plan.flash_plan.addr("limiter_commit") in words
    assert built.plan.ram_plan.addr("ms_selector") in words


def test_forged_jk78c_vqbh_rollback_is_rejected_by_plan_build_and_build_rom() -> None:
    target = runtime_targets.load_runtime_target("JK78C")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("JK78C")
    bundle = layout_build_spec.load_default_bundle()
    anchor = spec.header_anchor_addr

    forged_headers = (
        VqBuildHeader(
            code_layout_id="jk78c",
            checksum_layout_id=spec.checksum_layout_id,
            features_mask=mask_from_features(("map_switching",)),
            flash_windows=(AddressInterval(0x00008300, 0x00008400),),
        ),
        VqBuildHeader(
            code_layout_id="jk78c",
            checksum_layout_id=spec.checksum_layout_id,
            features_mask=mask_from_features(("map_switching",)),
            flash_windows=(AddressInterval(0x0001E200, 0x0001E400),),
        ),
        VqBuildHeader(
            code_layout_id="jk78c",
            checksum_layout_id=spec.checksum_layout_id,
            features_mask=mask_from_features(("map_switching",)),
            write_journal=(JournalEntry(0x00008500, b"\x00\x00\x00\x00"),),
        ),
        VqBuildHeader(
            code_layout_id="jk78c",
            checksum_layout_id=spec.checksum_layout_id,
            features_mask=mask_from_features(("map_switching",)),
            ram_windows=(AddressInterval(0x00000000, 0xFFFFFFFF),),
        ),
    )
    req = BuildRequest(features=("map_switching",))
    for forged in forged_headers:
        img = bytearray(stock)
        blob = encode_vqbh(forged)
        img[anchor : anchor + len(blob)] = blob
        forged_bytes = bytes(img)
        with pytest.raises(RollbackError):
            plan_build(forged_bytes, spec, bundle, req)
        with pytest.raises(RollbackError):
            layer0_build_rom(forged_bytes, spec, bundle, req)


def test_1me3b_canonical_vqbh_rolls_back_and_rebuilds_cleanly_with_bounds() -> None:
    target = runtime_targets.load_runtime_target("1ME3B")
    stock = target.stock_image.data
    canonical = build_rom.build_image(stock, rom="1ME3B")
    rebuilt = build_rom.build_image(canonical.data, rom="1ME3B", features=("map_switching",))
    assert rebuilt.rolled_back is True
    assert _rollback_to_stock(rebuilt.data, "1ME3B") == stock


def test_layer0_base_can_id_and_can_cfg_synchronization_on_7mfk() -> None:
    target = runtime_targets.load_runtime_target("JK08A")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("JK08A")
    bundle = layout_build_spec.load_default_bundle()
    assert target.telemetry_layout is not None
    mb_addr = target.telemetry_layout.mailbox_record_address
    assert mb_addr is not None
    recalc = _recalc_for_target(target)

    # 1. Explicit base_can_id=0x6A0 updates CAN_CFG.can_id + CRC + mailbox + VQBH
    built_a = layer0_build_rom(
        stock,
        spec,
        bundle,
        BuildRequest(features=("can_telemetry",), base_can_id=0x6A0),
        checksum_recalculator=recalc,
    )
    cfg_a_span = built_a.plan.flash_plan.placements["can_cfg"]
    cfg_a = can_telemetry.Configuration.from_bytes(built_a.data[cfg_a_span.start : cfg_a_span.end])
    assert cfg_a.is_valid()
    assert cfg_a.can_id == 0x6A0
    assert built_a.header.base_can_id == 0x6A0
    assert built_a.data[mb_addr : mb_addr + 4] == cfg_a.mailbox_record()

    # 2. Explicit CAN_CFG(0x6B0) updates mailbox + VQBH to 0x6B0
    cfg_b_obj = can_telemetry.Configuration(True, 0x6B0, 3)
    built_b = layer0_build_rom(
        stock,
        spec,
        bundle,
        BuildRequest(features=("can_telemetry",), configs={"CAN_CFG": cfg_b_obj.to_bytes()}),
        checksum_recalculator=recalc,
    )
    cfg_b_span = built_b.plan.flash_plan.placements["can_cfg"]
    cfg_b = can_telemetry.Configuration.from_bytes(built_b.data[cfg_b_span.start : cfg_b_span.end])
    assert cfg_b == cfg_b_obj
    assert built_b.header.base_can_id == 0x6B0
    assert built_b.data[mb_addr : mb_addr + 4] == cfg_b_obj.mailbox_record()

    # 3. Conflicting base_can_id=0x6A0 and CAN_CFG(0x6B0) raises BuildPlanError
    with pytest.raises(BuildPlanError, match="conflicts"):
        plan_build(
            stock,
            spec,
            bundle,
            BuildRequest(
                features=("can_telemetry",),
                base_can_id=0x6A0,
                configs={"CAN_CFG": cfg_b_obj.to_bytes()},
            ),
        )


def test_standalone_live_tuning_relocates_custom_base_can_id_and_preserves_rebuild() -> None:
    """Standalone LT relocates LT_CTRL0_RX/TX for custom base_can_id and preserves on rebuild."""
    t_1me3b = runtime_targets.load_runtime_target("1ME3B")
    spec_1me3b = layout_build_spec.build_layout_spec("1ME3B")
    bundle = layout_build_spec.load_default_bundle()
    recalc_1me3b = _recalc_for_target(t_1me3b)

    req_custom = BuildRequest(features=("map_switching", "live_tuning"), base_can_id=0x6A0)
    plan_1me3b = plan_build(t_1me3b.stock_image.data, spec_1me3b, bundle, req_custom)
    assert plan_1me3b.base_can_id == 0x6A0
    assert plan_1me3b.global_symbols["LT_CTRL0_RX"] == 0x6AF0
    assert plan_1me3b.global_symbols["LT_CTRL0_TX"] == 0x6AE0
    built_1me3b = layer0_build_rom(
        t_1me3b.stock_image.data,
        spec_1me3b,
        bundle,
        req_custom,
        checksum_recalculator=recalc_1me3b,
    )
    parsed_1me3b = parse_vqbh(built_1me3b.data, spec_1me3b.header_anchor_addr)
    assert parsed_1me3b is not None
    assert parsed_1me3b.base_can_id == 0x6A0
    w_span = plan_1me3b.flash_plan.placements["lt_wrappers"]
    w_bytes = built_1me3b.data[w_span.start : w_span.end]
    assert b"\x6a\xf0" in w_bytes
    assert b"\x6a\xe0" in w_bytes

    # Rebuilding MS+CAN+LT (custom 0x6A0) -> MS+LT with preserve_existing=True succeeds and
    # keeps 0x6A0 in VQBH and relocated standalone LT CTRL0 literals.
    t_jk = runtime_targets.load_runtime_target("JK08A")
    spec_jk = layout_build_spec.build_layout_spec("JK08A")
    recalc_jk = _recalc_for_target(t_jk)
    layered = layer0_build_rom(
        t_jk.stock_image.data,
        spec_jk,
        bundle,
        BuildRequest(
            features=("map_switching", "can_telemetry", "live_tuning"),
            base_can_id=0x6A0,
        ),
        checksum_recalculator=recalc_jk,
    )
    rebuilt_standalone = layer0_build_rom(
        layered.data,
        spec_jk,
        bundle,
        BuildRequest(features=("map_switching", "live_tuning"), preserve_existing=True),
        checksum_recalculator=recalc_jk,
    )
    parsed_rb = parse_vqbh(rebuilt_standalone.data, spec_jk.header_anchor_addr)
    assert parsed_rb is not None
    assert parsed_rb.base_can_id == 0x6A0
    plan_rb = plan_build(
        layered.data,
        spec_jk,
        bundle,
        BuildRequest(features=("map_switching", "live_tuning"), preserve_existing=True),
    )
    assert plan_rb.global_symbols["LT_CTRL0_RX"] == 0x6AF0
    assert plan_rb.global_symbols["LT_CTRL0_TX"] == 0x6AE0
    w_jk = plan_rb.flash_plan.placements["lt_wrappers"]
    w_jk_bytes = rebuilt_standalone.data[w_jk.start : w_jk.end]
    assert b"\x6a\xf0" in w_jk_bytes
    assert b"\x6a\xe0" in w_jk_bytes


def test_variable_live_tuning_ram_pool_sizing_relocates_clear_longs_and_vqbh() -> None:
    """Variable Live Tuning RAM pool sizing updates VQBH, LT_CFG, and LT_CLEAR_LONGS."""
    from patches.live_tuning import live_tuning as lt_patch
    from tools.rom_builder import (
        MemoryWindow,
        compute_live_tuning_pool_size,
        live_tuning_clear_longs,
    )

    # Pure helper derives aligned pool sizes from verified free_ram_windows,
    # accounting for window fragmentation (non-LT groups that do not fit secondary windows).
    sh7058_wins = (
        MemoryWindow("primary", 0xFFFF6400, 0xFFFF7000, verified=True),
        MemoryWindow("secondary", 0xFFFF0C00, 0xFFFF1000, verified=True),
    )
    assert compute_live_tuning_pool_size(sh7058_wins, other_ram_bytes=0x360) == 2688
    frag_wins = (
        MemoryWindow("primary", 0xFFFF5000, 0xFFFF6000, verified=True),  # 4096 B
        MemoryWindow("tiny_a", 0xFFFF0800, 0xFFFF0900, verified=True),  # 256 B
        MemoryWindow("tiny_b", 0xFFFF0A00, 0xFFFF0B00, verified=True),  # 256 B
    )
    # 0x1A0 (416 B) cannot fit in either 256 B window, so it shares the 4096 B window.
    assert compute_live_tuning_pool_size(frag_wins, other_ram_bytes=0x1A0) == 3264
    sh7059_wins = (MemoryWindow("primary", 0xFFFF1000, 0xFFFF7000, verified=True),)
    assert compute_live_tuning_pool_size(sh7059_wins, other_ram_bytes=0x400) == 23168

    # End-to-end auto-sizing (spec.lt_pool_size == 0) packs cleanly on fragmented RAM windows
    # without AllocationError.
    jk_target = runtime_targets.load_runtime_target("JK08A")
    jk_spec = layout_build_spec.build_layout_spec("JK08A")
    bundle = layout_build_spec.load_default_bundle()
    frag_spec = replace(jk_spec, ram_windows=frag_wins, lt_pool_size=0)
    frag_plan = plan_build(
        jk_target.stock_image.data,
        frag_spec,
        bundle,
        BuildRequest(features=("can_telemetry", "live_tuning")),
    )
    assert frag_plan.header.lt_pool_size == 3264
    assert frag_plan.ram_plan.placements["lt_pool"].size == 3264

    # End-to-end 1ME3B modular build with custom 8,192 B pool relocates LT_CLEAR_LONGS,
    # LT_CFG.pool_size, and VQBH.lt_pool_size cleanly.
    target = runtime_targets.load_runtime_target("1ME3B")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("1ME3B")
    recalc = _recalc_for_target(target)

    built = layer0_build_rom(
        stock,
        spec,
        bundle,
        BuildRequest(features=("live_tuning",), lt_pool_size=8192),
        checksum_recalculator=recalc,
    )
    assert built.header.lt_pool_size == 8192
    assert built.plan.ram_plan.placements["lt_pool"].size == 8192
    assert built.plan.global_symbols["LT_CLEAR_LONGS"] == live_tuning_clear_longs(8192)
    cfg_span = built.plan.flash_plan.placements["lt_cfg"]
    decoded_cfg = lt_patch.decode_config(built.data[cfg_span.start : cfg_span.end])
    assert decoded_cfg.pool_size == 8192
    # Check relocated .word LT_CLEAR_LONGS inside lt_wrappers matches (0x180 + 8192) // 4 = 0x0860.
    wrap_span = built.plan.flash_plan.placements["lt_wrappers"]
    wrap_bytes = built.data[wrap_span.start : wrap_span.start + 0xA0]
    assert (0x0860).to_bytes(2, "big") in wrap_bytes


def test_icc_off_table_mb31_tx_selects_off_table_init_template_and_forbids_live_tuning() -> None:
    """Zero-table-free ICC fallback enables CAN_TX_OFF_TABLE_INIT=1 and widens can_control."""
    from tools.rom_builder import MailboxAllocationError, mailbox

    jk_target = runtime_targets.load_runtime_target("JK08A")
    jk_spec = layout_build_spec.build_layout_spec("JK08A")
    bundle = layout_build_spec.load_default_bundle()
    recalc = _recalc_for_target(jk_target)

    # Occupy every inactive entry in JK08A's 30-record HCAN1 table to simulate a zero-table-free
    # ICC ROM (like 1BF2A/1CA5A/1CJ1A/1CJ1B) while leaving CAN IDs 0x6F0..0x6FF collision-free.
    icc_stock = bytearray(jk_target.stock_image.data)
    mb_spec = jk_spec.hcan1_mailbox_table
    assert mb_spec is not None
    scan = mailbox.scan_mailbox_table(icc_stock, mb_spec)
    next_id = 0x500
    for mb_idx in scan.table_free_mailboxes:
        while next_id in scan.active_can_ids:
            next_id += 1
        rec_addr = mb_spec.record_address_for(mb_idx)
        assert rec_addr is not None
        icc_stock[rec_addr : rec_addr + 4] = (
            (0x03 << 24) | (0x08 << 16) | ((next_id << 5) & 0xFFFF)
        ).to_bytes(4, "big")
        next_id += 1
    assert mailbox.scan_mailbox_table(icc_stock, mb_spec).table_free_mailboxes == ()

    # can_telemetry builds cleanly with off-table TX=MB31, RX=MB0, CAN_TX_OFF_TABLE_INIT=1.
    built = layer0_build_rom(
        bytes(icc_stock),
        jk_spec,
        bundle,
        BuildRequest(features=("can_telemetry",)),
        checksum_recalculator=recalc,
    )
    alloc = built.plan.mailbox_allocation
    assert alloc is not None
    assert alloc.tx_mailbox == 31 and alloc.rx_mailbox == 0
    assert alloc.uses_off_table_mb31_tx is True and alloc.uses_off_table_mb0_rx is True
    assert alloc.txcr_write_prohibited is True and alloc.live_tuning_allowed is False
    assert built.plan.mailbox_record_write is None
    assert built.plan.global_symbols["CAN_TX_OFF_TABLE_INIT"] == 1
    assert built.plan.flash_plan.placements["can_control"].size >= 0x2A0
    assert built.header.tx_mailbox == 31 and built.header.rx_mailbox == 0

    # live_tuning remains strictly prohibited on zero-table-free ICC ROMs.
    with pytest.raises(MailboxAllocationError, match="live_tuning is disallowed"):
        plan_build(
            bytes(icc_stock),
            jk_spec,
            bundle,
            BuildRequest(features=("can_telemetry", "live_tuning")),
        )


def test_all_33_layouts_live_tuning_extractor_invariants_s1_m1_and_imp2d_inline() -> None:
    """Verify split imp2d_inline, s1-1 scalar_1_m1 pools, and fused MS+LT adapter wiring."""
    assert len(ALL_CANONICAL_LAYOUTS) == 33
    bundle = layout_build_spec.load_default_bundle()

    imp2d_true: list[str] = []
    imp2d_false_split: list[str] = []
    fused_layouts: list[str] = []
    s1_m1_by_layout: dict[str, tuple[tuple[int, int], ...]] = {}

    for layout_id in ALL_CANONICAL_LAYOUTS:
        ext = live_tuning_extract.extract_live_tuning_layout(layout_id)
        profile = rom_address_profiles.profile_for_layout(layout_id)
        spec = layout_build_spec.build_layout_spec(layout_id)
        lt_syms = _target_symbols_features.live_tuning_stock_symbols(profile, standalone_can=True)

        if ext.is_fused:
            assert profile.is_sh7059 is True
            assert ext.has_imp2d_inline is False
            fused_layouts.append(layout_id)
        elif ext.has_imp2d_inline:
            imp2d_true.append(layout_id)
            assert lt_syms["LT_HAS_IMP2D_INLINE"] == 1
            assert lt_syms["LT_HOOK_R4_4"] == ext.stock_hook_symbols["LT_HOOK_R4_4"]
            assert any(h.hook_offset == 0x270 for h in ext.hook_sites)
            if layout_id == "1cj1b":
                assert spec.capabilities["live_tuning"].supported is False
                assert "live_tuning" not in spec.static_hooks_by_feature
            else:
                assert spec.capabilities["live_tuning"].supported is True
                assert any(
                    h.target_unit_key == "lt_hooks" and h.target_offset == 0x270
                    for h in spec.static_hooks_by_feature["live_tuning"]
                )
        else:
            imp2d_false_split.append(layout_id)
            assert lt_syms["LT_HAS_IMP2D_INLINE"] == 0
            assert "LT_HOOK_R4_4" not in ext.stock_hook_symbols
            assert not any(h.hook_offset == 0x270 for h in ext.hook_sites)

        m1_hooks = tuple(
            sorted(
                (h.address, h.shadow_offset)
                for h in ext.scalar_hooks
                if h.key.startswith("scalar_1_m1_")
            )
        )
        if m1_hooks:
            s1_m1_by_layout[layout_id] = m1_hooks

    assert len(imp2d_true) == 16
    assert set(imp2d_false_split) == {"7mfk", "jl20a"}
    assert len(fused_layouts) == 15

    # Exactly 2 layouts have scalar_1_m1_* hooks with shadow_offset == 0x01.
    expected_m1 = {
        "1my2a": ((0x0465BC, 0x01), (0x047060, 0x01)),
        "6ga0b": ((0x049E50, 0x01), (0x04A960, 0x01)),
    }
    assert s1_m1_by_layout == expected_m1

    for lid in ("1my2a", "6ga0b"):
        ext = live_tuning_extract.extract_live_tuning_layout(lid)
        target = runtime_targets.load_layout_target(lid)
        spec = layout_build_spec.build_layout_spec(lid)
        built = layer0_build_rom(
            target.stock_image.data,
            spec,
            bundle,
            BuildRequest(features=("live_tuning",)),
            checksum_recalculator=_recalc_for_target(target),
        )
        shadow_base = built.plan.global_symbols["LT_SCALAR_SHADOW_RAM"]
        m1_addrs = [h.address for h in ext.scalar_hooks if h.key.startswith("scalar_1_m1_")]
        normal_s1_addrs = [
            h.address
            for h in ext.scalar_hooks
            if h.key.startswith("scalar_1_") and not h.key.startswith("scalar_1_m1_")
        ]
        assert len(m1_addrs) == 2
        assert normal_s1_addrs
        for addr in m1_addrs:
            assert _u32_be(built.data, addr) == shadow_base + 0x01, (lid, hex(addr))
        for addr in normal_s1_addrs:
            assert _u32_be(built.data, addr) == shadow_base + 0x02, (lid, hex(addr))
        assert rom_checksums.verify(built.data, target.checksum_layout).valid
        assert _rollback_to_stock(built.data, target.rom) == target.stock_image.data

    # All 15 fused SH7059 layouts: LT-only patches all 13 MS-absent pools directly to lt_hooks,
    # whereas MS+LT patches them to MSCF adapters targeting lt_hooks + off.
    for lid in fused_layouts:
        target = runtime_targets.load_layout_target(lid)
        stock = target.stock_image.data
        spec = layout_build_spec.build_layout_spec(lid)
        recalc = _recalc_for_target(target)
        noms_hooks = [
            h
            for h in spec.static_hooks_by_feature["live_tuning"]
            if h.only_when_feature_absent == "map_switching"
        ]
        assert len(noms_hooks) == 13, (lid, len(noms_hooks))

        lt_only = layer0_build_rom(
            stock,
            spec,
            bundle,
            BuildRequest(features=("live_tuning",)),
            checksum_recalculator=recalc,
        )
        lt_hooks_base = lt_only.plan.flash_plan.addr("lt_hooks")
        for h in noms_hooks:
            assert _u32_be(lt_only.data, h.address) == lt_hooks_base + h.target_offset, (
                lid,
                hex(h.address),
            )

        ms_lt = layer0_build_rom(
            stock,
            spec,
            bundle,
            BuildRequest(features=("map_switching", "live_tuning")),
            checksum_recalculator=recalc,
        )
        ms_lt_hooks_base = ms_lt.plan.flash_plan.addr("lt_hooks")
        ms_adapter_targets = {
            h.address: ms_lt.plan.flash_plan.addr(h.target_unit_key) + h.target_offset
            for h in spec.static_hooks_by_feature["map_switching"]
            if h.target_space == "flash" and h.target_unit_key is not None
        }
        for h in noms_hooks:
            assert h.address in ms_adapter_targets, (lid, hex(h.address))
            patched_word = _u32_be(ms_lt.data, h.address)
            assert patched_word == ms_adapter_targets[h.address], (lid, hex(h.address))
            assert patched_word != ms_lt_hooks_base + h.target_offset
        assert spec.mscf_lt_target_offsets
        for sym_name, (unit_key, off) in spec.mscf_lt_target_offsets.items():
            assert unit_key == "lt_hooks"
            assert ms_lt.plan.global_symbols[sym_name] == ms_lt_hooks_base + off, (lid, sym_name)


def test_jk78c_live_tuning_combinations_and_ms_ct_lt_fail_closed() -> None:
    """JK78C supports LT, CT+LT, and MS+LT with 2176B pool, and fails closed on MS+CT+LT."""
    target = runtime_targets.load_runtime_target("JK78C")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("JK78C")
    bundle = layout_build_spec.load_default_bundle()
    recalc = _recalc_for_target(target)

    valid_combos: tuple[tuple[str, ...], ...] = (
        ("live_tuning",),
        ("can_telemetry", "live_tuning"),
        ("map_switching", "live_tuning"),
    )
    for features in valid_combos:
        for enable_mspe in (True, False):
            built = layer0_build_rom(
                stock,
                spec,
                bundle,
                BuildRequest(features=features, enable_mspe=enable_mspe),
                checksum_recalculator=recalc,
            )
            assert built.header.lt_pool_size == 2176
            assert built.data[0x01E30C:0x01E310] == b"\xff" * 4
            assert built.data[0x01FE00:0x020000] == b"\xff" * 0x200
            assert rom_checksums.verify(built.data, target.checksum_layout).valid
            assert _rollback_to_stock(built.data, "JK78C") == stock

    overflow_combo = ("map_switching", "can_telemetry", "live_tuning")
    for enable_mspe in (True, False):
        req = BuildRequest(features=overflow_combo, enable_mspe=enable_mspe)
        with pytest.raises(AllocationError):
            plan_build(stock, spec, bundle, req)
        with pytest.raises(AllocationError):
            layer0_build_rom(stock, spec, bundle, req, checksum_recalculator=recalc)


def test_7mfk_modular_build_leaves_kline_sid22_slots_untouched_and_verifies_rollback() -> None:
    """LC + RI modular builds keep all 17 former K-Line SID 0x22 slots at stock 0xFFFFFFFF."""
    from tools.rom_builder import load_patch_pack, verify_rom_image

    target = runtime_targets.load_runtime_target("JK08A")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("JK08A")
    pack = load_patch_pack("defs/patch-pack")
    former_kline_slots = (
        0x000228E0,
        0x000228E4,
        0x000228E8,
        0x000228F4,
        0x000228F8,
        0x00022910,
        0x00022918,
        0x0002292C,
        0x00022938,
        0x0002293C,
        0x00022940,
        0x00022964,
        0x00022968,
        0x000229A4,
        0x000229D0,
        0x000229D4,
        0x000229D8,
    )
    lc_hooks = {h.address for h in spec.static_hooks_by_feature["launch_control"]}
    ri_hooks = {h.address for h in spec.static_hooks_by_feature["rotational_idle"]}
    assert lc_hooks.isdisjoint(former_kline_slots)
    assert ri_hooks.isdisjoint(former_kline_slots)

    for features in (
        ("launch_control", "rotational_idle"),
        ("map_switching", "launch_control", "can_telemetry", "rotational_idle", "live_tuning"),
    ):
        built = build_rom.build_image(stock, rom="JK08A", features=features)
        for addr in former_kline_slots:
            assert built.data[addr : addr + 4] == b"\xff\xff\xff\xff", hex(addr)
        report = verify_rom_image(built.data, patch_pack=pack, verify_rollback=True)
        assert report.ok, report.errors
        assert _rollback_to_stock(built.data, "JK08A") == stock


def test_7mfk_pre_450_vqbh_image_with_17_kline_dids_rolls_back_verifies_and_rebuilds() -> None:
    """Pre-#450 VQBH v2 7mfk images with 17 RAM DID hooks roll back, verify, and rebuild."""
    from patches._runtime_endpoints_legacy import (
        HISTORICAL_LC_DIAGNOSTIC_SLOTS,
        HISTORICAL_RI_DIAGNOSTIC_SLOTS,
    )
    from tools.rom_builder import (
        build_layout_spec_from_patch_pack,
        load_patch_pack,
        load_patch_pack_index,
        load_patch_pack_shard,
        rollback_vqbh_with_spec,
        verify_rom_image,
    )

    target = runtime_targets.load_runtime_target("JK08A")
    stock = target.stock_image.data
    idx = load_patch_pack_index("defs/patch-pack")
    shard = load_patch_pack_shard("defs/patch-pack/7mfk.json", expected_layout_id="7mfk")
    pack = load_patch_pack("defs/patch-pack")
    pack_spec = build_layout_spec_from_patch_pack("7mfk", idx, shard)
    all_features = (
        "map_switching",
        "launch_control",
        "can_telemetry",
        "rotational_idle",
        "live_tuning",
    )

    built = build_rom.build_image(stock, rom="JK08A", features=all_features)
    plan = plan_build(
        stock,
        pack_spec,
        layout_build_spec.load_default_bundle(),
        BuildRequest(features=all_features),
    )
    lc_ram_base = plan.ram_plan.addr("lc_base_ram")
    ri_ram_base = plan.ram_plan.addr("ri_state_ram")

    pre_450 = bytearray(built.data)
    for addr, orig_ram in HISTORICAL_LC_DIAGNOSTIC_SLOTS:
        ram_ptr = lc_ram_base + (orig_ram - 0xFFFF5D40)
        pre_450[addr : addr + 4] = ram_ptr.to_bytes(4, "big")
    for addr, orig_ram in HISTORICAL_RI_DIAGNOSTIC_SLOTS:
        ram_ptr = ri_ram_base + (orig_ram - 0xFFFF6200)
        pre_450[addr : addr + 4] = ram_ptr.to_bytes(4, "big")
    pre_450_bytes = bytes(rom_checksums.recalculate(pre_450, target.checksum_layout))

    rb = rollback_vqbh_with_spec(pre_450_bytes, pack_spec)
    assert bytes(rom_checksums.recalculate(rb.data, target.checksum_layout)) == stock

    report = verify_rom_image(pre_450_bytes, patch_pack=pack, verify_rollback=True)
    assert report.ok, report.errors

    rebuilt = build_rom.build_image(pre_450_bytes, rom="JK08A", features=all_features)
    assert rebuilt.data == built.data
    for addr, _ in (*HISTORICAL_LC_DIAGNOSTIC_SLOTS, *HISTORICAL_RI_DIAGNOSTIC_SLOTS):
        assert rebuilt.data[addr : addr + 4] == b"\xff\xff\xff\xff"

    # Fail closed: a flash pointer in a retired RAM-only DID slot must be rejected.
    bad_flash_ptr = bytearray(built.data)
    bad_flash_ptr[0x000228E0:0x000228E4] = plan.flash_plan.addr("lc_spark_cut").to_bytes(4, "big")
    bad_bytes = bytes(rom_checksums.recalculate(bad_flash_ptr, target.checksum_layout))
    with pytest.raises(RollbackError, match="unrecognized value"):
        rollback_vqbh_with_spec(bad_bytes, pack_spec)
    bad_report = verify_rom_image(bad_bytes, patch_pack=pack, verify_rollback=True)
    assert not bad_report.ok
