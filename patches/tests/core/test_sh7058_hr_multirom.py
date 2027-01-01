"""End-to-end verification tests for the 10 SH7058 HR layouts (18 ROMs, vq#378)."""

from __future__ import annotations

from dataclasses import replace

import pytest
from romcore import rom_checksums, rom_homology

from patches import (
    _runtime_targets_validate,
    build_rom,
    extract_calibration,
    layout_build_spec,
    rom_address_profiles,
    runtime_bindings,
    runtime_targets,
    target_symbols,
)
from tools.rom_builder import (
    AddressInterval,
    MailboxAllocationError,
    allocate_mailboxes,
    parse_vqbh,
    rollback_vqbh_image,
)
from tools.sh_elf_run import verify_runtime_targets

VQ35HR_LAYOUTS = ("1nb0a", "1ba0a", "1bf0a", "1ca4a", "1cj1b", "1cj0c")
VQ25HR_FACELIFT_LAYOUTS = ("1nh0c", "1nf2d", "1nh0d", "1mb6a")
ALL_SH7058_HR_LAYOUTS = VQ35HR_LAYOUTS + VQ25HR_FACELIFT_LAYOUTS

ALL_18_ROMS = (
    "1NB0A",
    "1NB0B",
    "1BA0A",
    "1BF0A",
    "1BF2A",
    "1CA4A",
    "1CA5A",
    "1CJ0A",
    "1CJ1A",
    "1CL0A",
    "1CJ1B",
    "1CJ0C",
    "1NH0C",
    "1NH1C",
    "1UV1B",
    "1NF2D",
    "1NH0D",
    "1MB6A",
)

EXPECTED_PRIMARY_RAM_BUDGETS = {
    "1nb0a": (0xFFFF6000, 0xFFFF7000, 4096),
    "1ba0a": (0xFFFF6000, 0xFFFF7000, 4096),
    "1bf0a": (0xFFFF6100, 0xFFFF7000, 3840),
    "1nh0c": (0xFFFF6300, 0xFFFF7000, 3328),
    "1nf2d": (0xFFFF6300, 0xFFFF7000, 3328),
    "1nh0d": (0xFFFF6300, 0xFFFF7000, 3328),
    "1mb6a": (0xFFFF6300, 0xFFFF7000, 3328),
    "1ca4a": (0xFFFF6400, 0xFFFF7000, 3072),
    "1cj1b": (0xFFFF6400, 0xFFFF7000, 3072),
    "1cj0c": (0xFFFF6400, 0xFFFF7000, 3072),
}

EXPECTED_ASCD_MAIN_BIT = {
    "1nb0a": 7,
    "1ba0a": 7,
    "1bf0a": 5,
    "1ca4a": 6,
    "1cj1b": 6,
    "1cj0c": 6,
    "1nh0c": 6,
    "1nf2d": 6,
    "1nh0d": 6,
    "1mb6a": 6,
}

ZERO_TABLE_FREE_ICC_ROMS = frozenset({"1BF2A", "1CA5A", "1CJ1A", "1CJ1B"})
UNALIGNED_THROTTLE_LAYOUTS = frozenset(
    {"1nb0a", "1ba0a", "1bf0a", "1nh0c", "1nf2d", "1nh0d", "1mb6a"}
)
TWO_POOL_IGNITION_LAYOUTS = frozenset({"1nh0c", "1mb6a"})
DEBUG_RAM_MONITOR = AddressInterval(0xFFFF013C, 0xFFFF0800, "sh7058_debug_monitor")


@pytest.fixture(scope="module")
def all_images():
    return {rom: rom_homology.load_image(rom) for rom in ALL_18_ROMS}


@pytest.mark.parametrize("layout_id", ALL_SH7058_HR_LAYOUTS)
def test_sh7058_hr_archetype_ram_windows_and_bindings(layout_id: str) -> None:
    profile = rom_address_profiles.profile_for_layout(layout_id)
    is_vq35 = layout_id in VQ35HR_LAYOUTS

    assert profile.mcu == "SH7058"
    assert profile.rom_size == 0x100000
    assert profile.cvtc_model == ("dual_cvtc" if is_vq35 else "single_exhaust")
    assert profile.ignition_coordinator == "dual_octane"
    assert profile.interp_model == "split"
    assert profile.telemetry_completion == "tail_chain"
    assert profile.sh7059_ram_test_audited is False
    assert profile.enabled_capabilities == {"map_switching", "can_telemetry"}
    assert profile.telemetry_unavailable == ()
    assert profile.telemetry_zero_source is None
    assert len(profile.telemetry_sources) == 34

    # Decoupled alignment and Gen B HCAN1 driver attributes.
    assert profile.throttle_container_unaligned == (layout_id in UNALIGNED_THROTTLE_LAYOUTS)
    assert profile.uses_mb1_alias_hcan1 is (not is_vq35)
    assert profile.cf_rpm_coarse_16bit is True
    assert profile.ms_feedback_preserve_stock_mil is True

    # Facelift single_exhaust 2-pool vs 3-pool ignition lookup hooks.
    if not is_vq35:
        has_b = "ignition_lookup_4e1c0_b" in profile.map_hook_by_key
        assert has_b == (layout_id not in TWO_POOL_IGNITION_LAYOUTS)
        assert len(profile.map_hooks) == (18 if layout_id in TWO_POOL_IGNITION_LAYOUTS else 19)
    else:
        assert len(profile.map_hooks) == 20
        assert profile.extra_cvtc_storage is not None

    # Step-2-ready RAM budgets and strict prohibition of debug RAM monitor.
    exp_start, exp_end, exp_size = EXPECTED_PRIMARY_RAM_BUDGETS[layout_id]
    ram_by_name = {w.name: w for w in profile.free_ram_windows}
    assert set(ram_by_name) == {"primary", "secondary"}
    primary = ram_by_name["primary"]
    secondary = ram_by_name["secondary"]
    assert (primary.start, primary.end, primary.end - primary.start) == (
        exp_start,
        exp_end,
        exp_size,
    )
    assert (secondary.start, secondary.end, secondary.end - secondary.start) == (
        0xFFFF0C00,
        0xFFFF1000,
        1024,
    )
    for win in profile.free_ram_windows:
        assert win.verified is True
        assert not win.interval.overlaps(DEBUG_RAM_MONITOR)

    # Flash windows and 0x000FB61C exclusion on verified_tail.
    rom_by_name = {w.name: w for w in profile.free_rom_windows}
    assert set(rom_by_name) == {"primary", "extension", "verified_tail"}
    assert profile.header_anchor_addr == 0x000FFE00
    assert rom_by_name["verified_tail"].is_tail is True
    assert [(ex.start, ex.end) for ex in rom_by_name["verified_tail"].exclusions] == [
        (0x000FB61C, 0x000FB620)
    ]

    # ASCD MAIN switch bit and knock_surface_state bit (0 bit moves).
    bindings = runtime_bindings.layout(layout_id)
    assert bindings["ascd_main_bit"] == EXPECTED_ASCD_MAIN_BIT[layout_id]
    assert dict(bindings["field_bits"]) == {"knock_surface_state": 6}


@pytest.mark.parametrize("rom", ALL_18_ROMS)
def test_sh7058_hr_mailbox_allocation_all_18_roms(rom: str, all_images) -> None:
    profile = rom_address_profiles.profile_for_rom(rom)
    data = all_images[rom].data
    alloc = allocate_mailboxes(
        data,
        profile.hcan1_mailbox_table,
        require_table_tx=False,
        allow_off_table_mb31_mb0_fallback=True,
    )

    assert alloc.tx_mailbox != alloc.rx_mailbox
    syms = target_symbols.symbols_for_profile(profile, mailbox_allocation=alloc)

    if rom in ZERO_TABLE_FREE_ICC_ROMS:
        assert alloc.uses_off_table_mb31_tx is True
        assert alloc.uses_off_table_mb0_rx is True
        assert (alloc.tx_mailbox, alloc.rx_mailbox) == (31, 0)
        assert alloc.tx_record_address is None
        assert syms["CAN_TX_OFF_TABLE_INIT"] == 1
        with pytest.raises(MailboxAllocationError):
            allocate_mailboxes(data, profile.hcan1_mailbox_table, require_table_tx=True)
        with pytest.raises(MailboxAllocationError):
            allocate_mailboxes(
                data,
                profile.hcan1_mailbox_table,
                for_live_tuning=True,
                allow_off_table_mb31_mb0_fallback=True,
            )
    else:
        assert alloc.uses_off_table_mb31_tx is False
        assert alloc.tx_record_address is not None
        assert syms["CAN_TX_OFF_TABLE_INIT"] == 0
        if rom == "1BA0A":
            # Stock MB1 holds 0x05060000 (inactive); allocator selects canonical MB26/MB31.
            assert int.from_bytes(data[0x987A:0x987E], "big") == 0x05060000
            assert (alloc.tx_mailbox, alloc.rx_mailbox) == (26, 31)
        elif rom == "1UV1B":
            # Stock MB26 holds 0x010534A0; dynamic allocation picks cross-bank MB15/MB31.
            assert int.from_bytes(data[0x9684:0x9688], "big") == 0x010534A0
            assert (alloc.tx_mailbox, alloc.rx_mailbox) == (15, 31)
            assert alloc.tx_regs.bank == 0 and alloc.rx_regs.bank == 1
        elif rom == "1CL0A":
            # Stock MB19 and MB2 are inactive; dynamic allocation picks same-bank MB19/MB31.
            assert (alloc.tx_mailbox, alloc.rx_mailbox) == (19, 31)
            assert alloc.tx_regs.bank == 1 and alloc.rx_regs.bank == 1
        elif rom in ("1NB0A", "1NB0B", "1BF0A", "1CA4A", "1CJ0A", "1CJ0C"):
            assert (alloc.tx_mailbox, alloc.rx_mailbox) == (2, 31)
            assert alloc.tx_regs.bank == 0 and alloc.rx_regs.bank == 1
        else:
            assert (alloc.tx_mailbox, alloc.rx_mailbox) == (26, 31)
            assert alloc.tx_regs.bank == 1 and alloc.rx_regs.bank == 1


@pytest.mark.parametrize("rom", ALL_18_ROMS)
def test_sh7058_hr_full_build_checksum_rollback_and_extract_all_18_roms(
    rom: str, all_images
) -> None:
    stock = all_images[rom].data
    cs_layout = rom_checksums.layout_for_rom(rom, for_build=True)
    spec = layout_build_spec.build_layout_spec(rom)

    result = build_rom.build_image(stock, rom=rom, features=("map_switching", "can_telemetry"))
    assert result.features == ("map_switching", "can_telemetry")
    assert rom_checksums.verify(result.data, cs_layout).valid

    parsed = parse_vqbh(result.data, spec.header_anchor_addr)
    assert parsed is not None
    assert parsed.code_layout_id == spec.code_layout_id
    assert parsed.features == ("map_switching", "can_telemetry")
    assert parsed.has_mspe is True

    # Stockless VQBH v2 rollback restores the exact stock image byte-for-byte.
    rb = rollback_vqbh_image(
        result.data,
        anchor_addr=spec.header_anchor_addr,
        hook_stock_by_address=spec.hook_stock_by_address,
        expected_code_layout_id=spec.code_layout_id,
    )
    restored = bytes(rom_checksums.recalculate(rb.data, cs_layout))
    assert restored == stock


@pytest.mark.parametrize(
    "rom",
    ("1NB0A", "1BA0A", "1BF0A", "1CA4A", "1CJ1B", "1CJ0C", "1NH0C", "1NF2D", "1NH0D", "1MB6A"),
)
def test_sh7058_hr_canonical_build_and_extract_calibration(rom: str, all_images) -> None:
    stock = all_images[rom].data
    cs_layout = rom_checksums.layout_for_rom(rom, for_build=True)
    result = build_rom.build_image(stock, rom=rom)
    assert rom_checksums.verify(result.data, cs_layout).valid
    extracted = extract_calibration.extract(result.data, rom=rom)
    assert extracted.calibration.rom == rom
    assert extracted.map_switching is not None
    assert extracted.map_switching_eeprom is not None
    assert extracted.telemetry is not None


@pytest.mark.parametrize("rom", ("1CJ1B", "1NH0C", "1UV1B", "1BA0A", "1CA4A", "1BF2A"))
@pytest.mark.parametrize("features", (("map_switching",), ("can_telemetry",)))
def test_sh7058_hr_single_feature_subsets_and_rollback(
    rom: str,
    features: tuple[str, ...],
    all_images,
) -> None:
    stock = all_images[rom].data
    cs_layout = rom_checksums.layout_for_rom(rom, for_build=True)
    spec = layout_build_spec.build_layout_spec(rom)

    result = build_rom.build_image(stock, rom=rom, features=features)
    assert result.features == features
    assert rom_checksums.verify(result.data, cs_layout).valid

    rb = rollback_vqbh_image(
        result.data,
        anchor_addr=spec.header_anchor_addr,
        hook_stock_by_address=spec.hook_stock_by_address,
        expected_code_layout_id=spec.code_layout_id,
    )
    assert bytes(rom_checksums.recalculate(rb.data, cs_layout)) == stock


def test_1nh0c_promoted_to_deep_gate_and_1cj1b_off_table_can_target() -> None:
    assert "1nh0c" in verify_runtime_targets.DEEP_GATE_LAYOUTS
    target = runtime_targets.load_runtime_target("1CJ1B")
    assert target.telemetry_layout is not None
    assert target.telemetry_layout.mailbox_record_address is None
    assert target.telemetry_layout.mailbox_index == 31
    assert target.telemetry_layout.control_mailbox == 0


@pytest.mark.parametrize("rom", ("1NF2D", "1NH0D"))
def test_dual_octane_ignition_pool_completeness_rejects_missing_4e1c0_b(
    rom: str, all_images
) -> None:
    profile = rom_address_profiles.profile_for_rom(rom)
    stripped = replace(
        profile,
        map_hooks=tuple(h for h in profile.map_hooks if h.key != "ignition_lookup_4e1c0_b"),
    )
    with pytest.raises(
        rom_address_profiles.AddressProfileError, match="ignition_lookup literal pools"
    ):
        rom_address_profiles.validate_stock_profile(stripped, all_images[rom].data)


def test_mailbox_record_matches_rejects_icc_sibling_collision_and_bad_rx_mailbox(
    all_images,
) -> None:
    prof_1ca4a = rom_address_profiles.profile_for_rom("1CA4A")
    t_1ca4a = runtime_targets.load_runtime_target("1CA4A")
    mismatched_sibling = replace(t_1ca4a, rom="1CA5A", stock_image=all_images["1CA5A"])
    assert not _runtime_targets_validate._mailbox_record_matches(mismatched_sibling, prof_1ca4a)

    prof_1cj1b = rom_address_profiles.profile_for_rom("1CJ1B")
    t_1cj1b = runtime_targets.load_runtime_target("1CJ1B")
    assert t_1cj1b.telemetry_layout is not None
    bad_rx = replace(
        t_1cj1b,
        telemetry_layout=replace(t_1cj1b.telemetry_layout, control_mailbox=5),
    )
    assert not _runtime_targets_validate._mailbox_record_matches(bad_rx, prof_1cj1b)


@pytest.mark.parametrize(
    ("rom", "expected_anchor"),
    (
        ("1NB0A", 0x000029CC),
        ("1MB6A", 0x000029C4),
        ("1NH0C", 0x000028D8),
        ("1NF2D", 0x000028D8),
        ("1NH0D", 0x000028D8),
    ),
)
def test_sh7058_hr_preserves_startup_clear_start_stock_anchor(
    rom: str, expected_anchor: int
) -> None:
    target = runtime_targets.load_runtime_target(rom)
    anchor = target.map_layout.anchor_by_key.get("startup_clear_start_stock")
    assert anchor is not None
    assert anchor.address == expected_anchor
    assert anchor.width == 4
    assert anchor.value == 0xFFFF7000
