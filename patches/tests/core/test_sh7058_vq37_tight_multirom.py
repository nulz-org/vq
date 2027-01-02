"""End-to-end verification tests for the 2 tight SH7058 VQ37VHR layouts (jk75c, jk71b; vq#379)."""

from __future__ import annotations

from dataclasses import dataclass

import pytest
from romcore import rom_checksums, rom_homology

from patches import (
    build_rom,
    extract_calibration,
    layout_build_spec,
    rom_address_profiles,
    runtime_bindings,
    runtime_targets,
    target_symbols,
)
from tools.hitachi_flasher import protocol_types
from tools.rom_builder import (
    AddressInterval,
    allocate_mailboxes,
    parse_vqbh,
    rollback_vqbh_image,
)

TIGHT_VQ37_LAYOUTS = ("jk75c", "jk71b")
TIGHT_VQ37_ROMS = ("JK75C", "JK71B")


@dataclass(frozen=True)
class TightGeometry:
    rom: str
    cal_envelope: tuple[int, int]
    verified_tail: tuple[int, int]
    injected_rom: tuple[int, int]
    injected_can_rom: tuple[int, int]
    primary_ram: tuple[int, int, int]
    telemetry_zero_source: int
    mailbox_table_start: int
    mailbox_record_address: int


EXPECTED_GEOMETRY: dict[str, TightGeometry] = {
    "jk75c": TightGeometry(
        rom="JK75C",
        cal_envelope=(0x0001CD14, 0x00020000),
        verified_tail=(0x000FD980, 0x000FFF80),
        injected_rom=(0x0001CE08, 0x0001EF80),
        injected_can_rom=(0x000FDA80, 0x000FED00),
        primary_ram=(0xFFFF6500, 0xFFFF7000, 2816),
        telemetry_zero_source=0xFFFF661E,
        mailbox_table_start=0x00009426,
        mailbox_record_address=0x0000948A,
    ),
    "jk71b": TightGeometry(
        rom="JK71B",
        cal_envelope=(0x0001CCB0, 0x00020000),
        verified_tail=(0x000FCDDC, 0x000FFF80),
        injected_rom=(0x0001CD08, 0x0001EE80),
        injected_can_rom=(0x000FDA80, 0x000FED00),
        primary_ram=(0xFFFF6400, 0xFFFF7000, 3072),
        telemetry_zero_source=0xFFFF651E,
        mailbox_table_start=0x0000941A,
        mailbox_record_address=0x0000947E,
    ),
}

DEBUG_RAM_MONITOR = AddressInterval(0xFFFF013C, 0xFFFF0800, "sh7058_debug_monitor")


@pytest.fixture(scope="module")
def all_images():
    return {rom: rom_homology.load_image(rom) for rom in TIGHT_VQ37_ROMS}


@pytest.mark.parametrize("layout_id", TIGHT_VQ37_LAYOUTS)
def test_sh7058_vq37_tight_archetype_windows_and_bindings(layout_id: str) -> None:
    expected = EXPECTED_GEOMETRY[layout_id]
    profile = rom_address_profiles.profile_for_layout(layout_id)

    assert profile.canonical_rom == expected.rom
    assert profile.roms == (expected.rom,)
    assert profile.mcu == "SH7058"
    assert profile.rom_size == 0x100000
    assert profile.cvtc_model == "vvel_intake"
    assert profile.ignition_coordinator == "vq37_gated_no_state"
    assert profile.interp_model == "split"
    assert profile.telemetry_completion == "tail_chain"
    assert profile.sh7059_ram_test_audited is False
    assert profile.map_variant == "sh7058-jk78"
    assert profile.enabled_capabilities == {"map_switching", "can_telemetry"}
    assert profile.cf_rpm_coarse_16bit is True
    assert profile.ms_feedback_preserve_stock_mil is True

    # 31 active VQ37VHR telemetry sources + 3 absent exhaust CVTC fields.
    assert len(profile.telemetry_sources) == 31
    assert profile.telemetry_unavailable == (
        "exhaust_cvtc_actual_b1_raw",
        "exhaust_cvtc_actual_b2_raw",
        "exhaust_cvtc_target_raw",
    )
    assert profile.telemetry_zero_source == expected.telemetry_zero_source

    # Two-window Flash geometry strictly inside [0x008200..0x0FFF80) + split CAN ROM.
    rom_by_name = {w.name: w for w in profile.free_rom_windows}
    assert set(rom_by_name) == {"cal_envelope", "verified_tail"}
    cal = rom_by_name["cal_envelope"]
    tail = rom_by_name["verified_tail"]
    assert (cal.start, cal.end, cal.verified, cal.is_tail) == (
        *expected.cal_envelope,
        True,
        False,
    )
    assert cal.exclusions == ()
    assert (tail.start, tail.end, tail.verified, tail.is_tail) == (
        *expected.verified_tail,
        True,
        True,
    )
    assert profile.injected_rom == rom_address_profiles.AddressRange(*expected.injected_rom)
    assert profile.injected_can_rom == rom_address_profiles.AddressRange(*expected.injected_can_rom)
    assert profile.header_anchor_addr == 0x000FFE00

    # Step-2-ready RAM budgets excluding the SH7058 debug RAM monitor.
    exp_ram_start, exp_ram_end, exp_ram_size = expected.primary_ram
    ram_by_name = {w.name: w for w in profile.free_ram_windows}
    assert set(ram_by_name) == {"primary", "secondary"}
    primary = ram_by_name["primary"]
    secondary = ram_by_name["secondary"]
    assert (primary.start, primary.end, primary.end - primary.start) == (
        exp_ram_start,
        exp_ram_end,
        exp_ram_size,
    )
    assert (secondary.start, secondary.end, secondary.end - secondary.start) == (
        0xFFFF0C00,
        0xFFFF1000,
        1024,
    )
    for win in profile.free_ram_windows:
        assert win.verified is True
        assert not win.interval.overlaps(DEBUG_RAM_MONITOR)

    # Silicon-verified EEPROM shutdown_req_mask (bit 2 = 0x04, unlike jk78c 0x10).
    assert profile.eeprom_persistence is not None
    assert profile.eeprom_persistence.shutdown_req_mask == 0x04
    assert profile.eeprom_persistence.startup_warm_return_pc == 0x0002A2EC
    assert profile.eeprom_persistence.startup_cold_return_pc == 0x0002A576
    assert profile.eeprom_persistence.startup_shared_pointer is True

    # Silicon-verified ASCD MAIN bit 4 and knock_surface_state bit 6 (0 bit moves).
    bindings = runtime_bindings.layout(layout_id)
    assert bindings["ascd_main_bit"] == 4
    assert dict(bindings["field_bits"]) == {"knock_surface_state": 6}

    # HCAN1 mailbox table geometry.
    assert profile.hcan1_mailbox_table.mailbox_table_start == expected.mailbox_table_start
    assert profile.hcan1_mailbox_table.mailbox_record_count == 30
    assert profile.hcan1_mailbox_table.off_table_mb31_available is True


@pytest.mark.parametrize("layout_id", TIGHT_VQ37_LAYOUTS)
def test_sh7058_vq37_tight_mailbox_and_split_can_projection(layout_id: str, all_images) -> None:
    expected = EXPECTED_GEOMETRY[layout_id]
    rom = expected.rom
    profile = rom_address_profiles.profile_for_layout(layout_id)
    stock = all_images[rom].data

    rom_address_profiles.validate_stock_profile(profile, stock)

    alloc = allocate_mailboxes(stock, profile.hcan1_mailbox_table, require_table_tx=True)
    assert (alloc.tx_mailbox, alloc.rx_mailbox) == (26, 31)
    assert alloc.tx_record_address == expected.mailbox_record_address
    assert alloc.uses_off_table_mb31_tx is False

    syms = target_symbols.symbols_for_profile(profile, mailbox_allocation=alloc)
    assert syms["CAN_MAIN_WRAPPER_ORG"] == 0x000FDA80
    assert syms["CAN_CONFIG_ADDR"] == 0x000FE600
    assert syms["CAN_HCAN1_INIT_ORG"] == 0x000FE610
    assert syms["EE_SHUTDOWN_REQ_MASK"] == 0x04
    assert syms["MS_ASCD_MAIN_MASK"] == 0x10

    target = runtime_targets.load_runtime_target(rom)
    assert target.telemetry_layout is not None
    assert target.telemetry_layout.owned_rom.start == 0x000FDA80
    assert target.telemetry_layout.owned_rom.end == 0x000FED00
    assert target.telemetry_layout.reserved_rom.start == 0x000FEC80
    assert target.telemetry_layout.reserved_rom.end == 0x000FED00


@pytest.mark.parametrize("rom", TIGHT_VQ37_ROMS)
def test_sh7058_vq37_tight_canonical_modular_rollback_and_extract(rom: str, all_images) -> None:
    stock = all_images[rom].data
    cs_layout = rom_checksums.layout_for_rom(rom, for_build=True)
    spec = layout_build_spec.build_layout_spec(rom)

    # 1. Canonical build + calibration extraction.
    canonical = build_rom.build_image(stock, rom=rom)
    assert canonical.features == ("map_switching", "can_telemetry")
    assert rom_checksums.verify(canonical.data, cs_layout).valid
    extracted = extract_calibration.extract(canonical.data, rom=rom)
    assert extracted.calibration.rom == rom
    assert extracted.map_switching is not None
    assert extracted.map_switching_eeprom is not None
    assert extracted.telemetry is not None

    # 2. Modular builds (full pair + single-feature subsets) and exact stockless rollback.
    for label, built in (
        ("canonical", canonical),
        (
            "modular_both",
            build_rom.build_image(stock, rom=rom, features=("map_switching", "can_telemetry")),
        ),
        ("modular_ms", build_rom.build_image(stock, rom=rom, features=("map_switching",))),
        ("modular_can", build_rom.build_image(stock, rom=rom, features=("can_telemetry",))),
    ):
        assert rom_checksums.verify(built.data, cs_layout).valid, label
        hdr = parse_vqbh(built.data, spec.header_anchor_addr)
        assert hdr is not None
        assert hdr.code_layout_id == spec.code_layout_id
        rb = rollback_vqbh_image(
            built.data,
            anchor_addr=spec.header_anchor_addr,
            hook_stock_by_address=spec.hook_stock_by_address,
            expected_code_layout_id=spec.code_layout_id,
        )
        assert bytes(rom_checksums.recalculate(rb.data, cs_layout)) == stock, label

    # 3. Stockless canonical -> modular rebuild preserves MSCF/MSPE/CAN_CFG sections.
    rebuilt = build_rom.build_image(
        canonical.data, rom=rom, features=("map_switching", "can_telemetry")
    )
    assert rebuilt.rolled_back is True
    assert {"MS_SLOTS", "MS_SLOTS_ALT", "MS_CFG", "MS_PE", "CAN_CFG"} <= set(
        rebuilt.preserved_sections
    )


@pytest.mark.parametrize("rom", TIGHT_VQ37_ROMS)
@pytest.mark.parametrize(
    "features",
    (
        None,
        ("map_switching", "can_telemetry"),
        ("map_switching",),
        ("can_telemetry",),
    ),
)
def test_sh7058_vq37_tight_cal_only_34_81_guard_rejects_cal_envelope_overlap(
    rom: str,
    features: tuple[str, ...] | None,
    all_images,
) -> None:
    """cal_only (34 81) MUST fail closed whenever a patch window intersects [0x008200..0x020000)."""
    stock = all_images[rom].data
    spec = layout_build_spec.build_layout_spec(rom)
    built = build_rom.build_image(stock, rom=rom, features=features)
    hdr = parse_vqbh(built.data, spec.header_anchor_addr)
    assert hdr is not None
    if features == ("can_telemetry",):
        assert all(w.start >= 0x00020000 for w in hdr.flash_windows)
        protocol_types.validate_write_image(
            built.data,
            mode="cal_only",
            reference_image=built.data,
            vqbh_anchors=(spec.header_anchor_addr,),
        )
        return

    assert any(w.start < 0x00020000 and w.end > 0x00008200 for w in hdr.flash_windows)

    with pytest.raises(
        protocol_types.FlashSafetyViolationError,
        match=r"calibration-only mode \(34 81\) is forbidden",
    ):
        protocol_types.validate_write_image(
            built.data,
            mode="cal_only",
            reference_image=built.data,
            vqbh_anchors=(spec.header_anchor_addr,),
        )
