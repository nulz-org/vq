"""Structural validation of layout-first ROM address profiles."""

from __future__ import annotations

from typing import TYPE_CHECKING

from patches._rom_address_profiles_schema import (
    CAN_HOOK_KEYS,
    DUAL_CVTC_MAP_FAMILY_KEYS,
    EXTRA_CVTC_ADAPTER_CANONICAL,
    IGNITION_STATE_ADAPTER_CANONICAL,
    IGNITION_STATE_FAMILY_BYTES,
    IGNITION_STATE_FAMILY_KEYS,
    SINGLE_CVTC_MAP_FAMILY_KEYS,
    AddressProfileError,
    AddressRange,
    expected_map_hook_keys,
)
from patches.can_telemetry import can_telemetry_layout, can_telemetry_profile
from patches.map_switching import map_switching_layout
from tools.rom_builder import allocator, mailbox, vqbh

if TYPE_CHECKING:
    from patches._rom_address_profiles_schema import AddressProfile


def _rebased(value: int, offset: int) -> int:
    return value + offset


def _envelope_rom_offset(profile: AddressProfile, map_layout: map_switching_layout.Layout) -> int:
    return profile.injected_rom.start - map_layout.free_rom.start


def _can_rom_offset(
    profile: AddressProfile,
    map_layout: map_switching_layout.Layout,
    telemetry_layout: can_telemetry_layout.Layout,
) -> int:
    if profile.injected_can_rom is not None:
        return profile.injected_can_rom.start - telemetry_layout.owned_rom.start
    return _envelope_rom_offset(profile, map_layout)


def _envelope_ram_offset(profile: AddressProfile, map_layout: map_switching_layout.Layout) -> int:
    return profile.injected_ram.start - map_layout.ram.reservation.start


def _map_family_sources(profile: AddressProfile) -> dict[str, str]:
    if profile.cvtc_model == "single_exhaust":
        return {key: key for key in SINGLE_CVTC_MAP_FAMILY_KEYS}
    if profile.has_dual_cvtc:
        result = {key: key for key in DUAL_CVTC_MAP_FAMILY_KEYS if key != "intake_cvtc_target"}
        result["intake_cvtc_target"] = "exhaust_cvtc_target"
        return result
    if profile.is_vq37:
        return {
            "over_run_fuel_hold": "over_run_fuel_hold",
            "over_run_fuel_cut": "over_run_fuel_cut",
            "over_run_fuel_restore": "over_run_fuel_restore",
            "over_run_fuel_intermediate_restore": "over_run_fuel_intermediate_restore",
            "ignition_surface_hot": "high_octane_timing_state",
            "ignition_surface_cold": "high_detonation_timing_state",
            "cold_idle_ignition_timing": "cold_idle_ignition_timing",
            "idle_ignition_timing_default": "idle_ignition_timing",
            "idle_ignition_timing_alternate": "idle_ignition_timing",
            "fuel_compensation_main_default": "fuel_compensation_main",
            "fuel_compensation_main_alternate": "fuel_compensation_main",
            "rev_limit_throttle_cut": "rev_limit_throttle_cut",
        }
    raise AddressProfileError(f"{profile.rom}: unsupported cvtc_model {profile.cvtc_model!r}")


def _validate_extra_storage(
    profile: AddressProfile,
    map_layout: map_switching_layout.Layout,
    telemetry_layout: can_telemetry_layout.Layout,
) -> None:
    extra = profile.extra_cvtc_storage
    if not profile.has_dual_cvtc:
        if extra is not None:
            raise AddressProfileError(f"{profile.rom}: unexpected extra CVTC storage")
        return
    if extra is None:
        raise AddressProfileError(f"{profile.rom}: missing extra CVTC storage")
    rom_offset = _envelope_rom_offset(profile, map_layout)
    expected_extra_start = (
        telemetry_layout.reserved_rom.start + rom_offset
        if profile.capabilities.can_telemetry
        else _rebased(EXTRA_CVTC_ADAPTER_CANONICAL, rom_offset)
    )
    if extra.adapter.start != expected_extra_start:
        raise AddressProfileError(
            f"{profile.rom}: extra exhaust adapter does not start at the future reserve"
        )
    extra_ranges = [
        extra.adapter,
        AddressRange(extra.pointer_table, extra.pointer_table + 20),
        *(AddressRange(address, address + 0x100) for address in extra.copies),
    ]
    for span in extra_ranges:
        if not profile.injected_rom.contains(span):
            raise AddressProfileError(
                f"{profile.rom}: extra exhaust storage lies outside injected ROM"
            )
    for index, left in enumerate(extra_ranges):
        for right in extra_ranges[index + 1 :]:
            if left.overlaps(right):
                raise AddressProfileError(f"{profile.rom}: extra exhaust storage overlaps")


def _validate_ignition_state_storage(
    profile: AddressProfile,
    map_layout: map_switching_layout.Layout,
) -> None:
    storage = profile.ignition_state_storage
    if not profile.has_ignition_state_surfaces:
        if storage is not None:
            raise AddressProfileError(f"{profile.rom}: unexpected ignition state storage")
        return
    if storage is None:
        raise AddressProfileError(f"{profile.rom}: missing ignition state storage")
    rom_offset = _envelope_rom_offset(profile, map_layout)
    if storage.adapter.start != _rebased(IGNITION_STATE_ADAPTER_CANONICAL, rom_offset):
        raise AddressProfileError(
            f"{profile.rom}: ignition state adapter does not follow the "
            "fuel-cut coordinator wrapper"
        )
    ranges = storage.ranges
    for span in ranges:
        if not profile.injected_rom.contains(span):
            raise AddressProfileError(
                f"{profile.rom}: ignition state storage lies outside injected ROM"
            )
    for index, left in enumerate(ranges):
        for right in ranges[index + 1 :]:
            if left.overlaps(right):
                raise AddressProfileError(f"{profile.rom}: ignition state storage overlaps")


def _validate_map_family_spans(
    profile: AddressProfile, map_layout: map_switching_layout.Layout
) -> None:
    family = profile.map_family_by_key
    canonical_families = map_layout.family_by_key
    sized_keys: list[tuple[str, int]] = [
        (key, canonical_families[source_key].byte_length)
        for key, source_key in _map_family_sources(profile).items()
    ]
    if profile.is_vq37:
        sized_keys.extend((("rev_limit_fuel_cut_caps", 4), ("rev_limit_fuel_cut_curves", 32)))
    if profile.has_ignition_state_surfaces:
        sized_keys.extend((key, IGNITION_STATE_FAMILY_BYTES) for key in IGNITION_STATE_FAMILY_KEYS)
    spans: list[AddressRange] = []
    for key, byte_length in sized_keys:
        span = AddressRange(family[key], family[key] + byte_length)
        if span.end > profile.rom_size:
            raise AddressProfileError(f"{profile.rom}.{key}: map exceeds ROM")
        spans.append(span)
    for index, left in enumerate(spans):
        for right in spans[index + 1 :]:
            if left.overlaps(right):
                raise AddressProfileError(f"{profile.rom}: stock maps overlap")


def _expected_map_hooks(
    profile: AddressProfile, map_layout: map_switching_layout.Layout
) -> dict[str, int]:
    cruise_free = profile.cruise_free
    eeprom_persistence = profile.eeprom_persistence
    if cruise_free is None or eeprom_persistence is None:
        raise AddressProfileError(f"{profile.rom}: missing cruise_free or eeprom_persistence")
    code = map_layout.code_region_by_key
    rom_offset = _envelope_rom_offset(profile, map_layout)
    ram_offset = _envelope_ram_offset(profile, map_layout)
    common = {
        "selector_host_call": _rebased(code["selector_host"].entry, rom_offset),
        "startup_initializer": cruise_free.startup_wrapper.start,
        "overrun_cut_lookup": _rebased(code["full_dfco_adapter"].entry, rom_offset),
        "overrun_restore_lookup": _rebased(code["full_dfco_adapter"].entry, rom_offset),
        "cruise_feedback_serializer": _rebased(code["cruise_feedback_wrapper"].entry, rom_offset),
        "stationary_rx_dispatch": cruise_free.rom.start + 0x40,
        "tach_180_serializer": cruise_free.rom.start + 0x4A0,
        "tach_1f9_serializer": cruise_free.rom.start + 0x4C0,
        "eeprom_periodic_task": eeprom_persistence.rom.start + 0x1A0,
    }
    if profile.cvtc_model == "single_exhaust":
        single = common | {
            "ignition_lookup_493e8": _rebased(code["ignition_adapter"].entry, rom_offset),
            "ignition_lookup_4e1c0_a": _rebased(code["ignition_adapter"].entry, rom_offset),
            "fuel_compensation_lookup_2c648": _rebased(
                code["fuel_compensation_adapter"].entry, rom_offset
            ),
            "fuel_compensation_lookup_3be3c": _rebased(
                code["fuel_compensation_adapter"].entry, rom_offset
            ),
            "exhaust_cvtc_target_lookup": _rebased(code["cvtc_target_adapter"].entry, rom_offset),
            "rev_fuel_cut_base": _rebased(map_layout.ram.fuel_cut_shadow.start, ram_offset),
            "rev_throttle_cluster_base": _rebased(map_layout.ram.throttle_shadow.start, ram_offset),
            "rev_throttle_scalar_base": _rebased(
                map_layout.ram.throttle_shadow.start + map_layout.ram.throttle_selected_offset,
                ram_offset,
            ),
            "idle_ignition_lookup": _rebased(code["idle_ignition_adapter"].entry, rom_offset),
        }
        if "ignition_lookup_4e1c0_b" in profile.map_hook_by_key:
            single["ignition_lookup_4e1c0_b"] = _rebased(code["ignition_adapter"].entry, rom_offset)
        return single
    if profile.has_dual_cvtc:
        extra = profile.extra_cvtc_storage
        if extra is None:
            raise AddressProfileError(f"{profile.rom}: missing extra CVTC storage")
        return common | {
            "ignition_lookup_knock": _rebased(code["ignition_adapter"].entry, rom_offset),
            "ignition_lookup_primary_a": _rebased(code["ignition_adapter"].entry, rom_offset),
            "ignition_lookup_primary_b": _rebased(code["ignition_adapter"].entry, rom_offset),
            "fuel_compensation_lookup_startup": _rebased(
                code["fuel_compensation_adapter"].entry, rom_offset
            ),
            "fuel_compensation_lookup_runtime": _rebased(
                code["fuel_compensation_adapter"].entry, rom_offset
            ),
            "intake_cvtc_target_lookup": _rebased(code["cvtc_target_adapter"].entry, rom_offset),
            "exhaust_cvtc_target_lookup": extra.adapter.start,
            "rev_fuel_cut_base": _rebased(map_layout.ram.fuel_cut_shadow.start, ram_offset),
            "rev_throttle_cluster_base": _rebased(map_layout.ram.throttle_shadow.start, ram_offset),
            "rev_throttle_scalar_base": _rebased(
                map_layout.ram.throttle_shadow.start + map_layout.ram.throttle_selected_offset,
                ram_offset,
            ),
            "idle_ignition_lookup": _rebased(code["idle_ignition_adapter"].entry, rom_offset),
        }
    hook_keys = expected_map_hook_keys(profile.cvtc_model, profile.ignition_coordinator)
    expected = common | {
        **{
            key: _rebased(code["ignition_adapter"].entry, rom_offset)
            for key in hook_keys
            if key.startswith("ignition_lookup_")
        },
        "fuel_compensation_lookup_startup": _rebased(
            code["fuel_compensation_adapter"].entry, rom_offset
        ),
        "fuel_compensation_lookup_runtime": _rebased(
            code["fuel_compensation_adapter"].entry, rom_offset
        ),
        "idle_ignition_lookup_pool_1": _rebased(code["idle_ignition_adapter"].entry, rom_offset),
        "idle_ignition_lookup_pool_2": _rebased(code["cvtc_target_adapter"].entry, rom_offset),
        "rev_fuel_cut_caps_base": _rebased(map_layout.ram.fuel_cut_shadow.start, ram_offset),
        "rev_throttle_scalar_base": _rebased(
            map_layout.ram.throttle_shadow.start + 0x18, ram_offset
        ),
    }
    fuel_curve_shadow = _rebased(map_layout.ram.fuel_cut_shadow.start + 4, ram_offset)
    if profile.has_ignition_state_surfaces:
        state_storage = profile.ignition_state_storage
        if state_storage is None:
            raise AddressProfileError(f"{profile.rom}: missing ignition state storage")
        expected.update(
            {
                "ignition_state_lookup": state_storage.adapter.start,
                "rev_fuel_cut_activation_curve_base": fuel_curve_shadow,
                "rev_fuel_cut_release_curve_base": fuel_curve_shadow + 0x10,
            }
        )
        if profile.has_fused_ignition:
            expected["ignition_state_lookup_earlier"] = state_storage.adapter.start
    else:
        expected["rev_fuel_cut_curves_base"] = fuel_curve_shadow
        expected["rev_fuel_cut_release_cap_base"] = _rebased(
            map_layout.ram.fuel_cut_shadow.start + 2, ram_offset
        )
    return expected


def _validate_map_bindings(
    profile: AddressProfile, map_layout: map_switching_layout.Layout
) -> None:
    _validate_map_family_spans(profile, map_layout)
    for key, replacement in _expected_map_hooks(profile, map_layout).items():
        binding = profile.map_hook_by_key[key]
        if binding.replacement != replacement or binding.base != binding.stock:
            raise AddressProfileError(f"{profile.rom}.{key}: map hook chain differs")


def _validate_can_hooks(
    profile: AddressProfile,
    map_layout: map_switching_layout.Layout,
    telemetry_layout: can_telemetry_layout.Layout,
) -> None:
    rom_offset = _can_rom_offset(profile, map_layout, telemetry_layout)
    telemetry_code = telemetry_layout.code_region_by_key
    expected = {
        "coherent_snapshot_call": _rebased(telemetry_code["main_wrapper"].entry, rom_offset),
        "knock_interval_latch": _rebased(telemetry_code["knock_wrapper"].entry, rom_offset),
        "knock_margin_latch": _rebased(telemetry_code["knock_margin_wrapper"].entry, rom_offset),
        "startup_state_clear": _rebased(telemetry_code["startup_wrapper"].entry, rom_offset),
        "hcan1_sle1_vector": _rebased(telemetry_code["sle1_isr"].entry, rom_offset),
        "hcan1_primary_init": _rebased(telemetry_code["hcan1_init_wrapper"].entry, rom_offset),
        "hcan1_recovery_init": _rebased(telemetry_code["hcan1_init_wrapper"].entry, rom_offset),
    }
    hooks = profile.can_hook_by_key
    for key, replacement in expected.items():
        if hooks[key].replacement != replacement:
            raise AddressProfileError(f"{profile.rom}.{key}: CAN replacement differs")
    startup_base = (
        profile.rolling_hook_by_key["startup_state_clear"].replacement
        if profile.capabilities.rolling_launch
        else profile.map_hook_by_key["startup_initializer"].replacement
    )
    if hooks["startup_state_clear"].base != startup_base:
        raise AddressProfileError(f"{profile.rom}: CAN startup hook chain is open")
    for key in CAN_HOOK_KEYS - {"startup_state_clear"}:
        if hooks[key].base != hooks[key].stock:
            raise AddressProfileError(f"{profile.rom}.{key}: unexpected CAN base hook")


def _validate_can_mailbox_symbols(
    profile: AddressProfile, telemetry_layout: can_telemetry_layout.Layout
) -> None:
    symbols = profile.can_symbol_by_key
    mailbox_index = symbols["mailbox_index"]
    if not 1 <= mailbox_index <= 31 or mailbox_index in mailbox.RESERVED_DIAG_MAILBOXES:
        raise AddressProfileError(
            f"{profile.rom}: telemetry mailbox_index {mailbox_index} must be "
            "a non-diagnostic mailbox in HCAN1 1..31"
        )
    regs = mailbox.bank_registers(mailbox_index)
    expected_record_addr = profile.hcan1_mailbox_table.record_address_for(mailbox_index)
    off_table_tx = (
        expected_record_addr is None
        and mailbox_index == mailbox.TXCR1_PROHIBITED_TX_MAILBOX
        and profile.hcan1_mailbox_table.off_table_mb31_available
    )
    if profile.capabilities.can_telemetry and not off_table_tx:
        control_mailbox = dict(telemetry_layout.control_mailbox_overrides).get(
            profile.rom, telemetry_layout.control_mailbox
        )
        if mailbox_index == control_mailbox:
            raise AddressProfileError(
                f"{profile.rom}: telemetry mailbox_index {mailbox_index} "
                "conflicts with control mailbox"
            )
    feedback_record = 0xA308AA20 if profile.uses_mb1_alias_hcan1 else 0x0308AA20
    record_mismatch = (
        ("mailbox_record_address" in symbols or "mailbox_record_stock" in symbols)
        if off_table_tx
        else (
            expected_record_addr is None
            or symbols.get("mailbox_record_address") != expected_record_addr
            or symbols.get("mailbox_record_stock") not in mailbox.STOCK_INACTIVE_RECORDS
        )
    )
    if (
        record_mismatch
        or symbols["mailbox_data"] != regs.mailbox_data
        or symbols["mailbox_mask"] != regs.mailbox_mask
        or symbols["occupied_mailbox_record_stock"] != 0x04000000
        or symbols["feedback_config_record_value"] != feedback_record
    ):
        raise AddressProfileError(f"{profile.rom}: mailbox contract differs")
    if (
        symbols["feedback_status_byte"] != profile.map_symbol_by_key["feedback_status_byte"]
        or symbols["feedback_status_byte"]
        != symbols["feedback_payload_base"] + symbols["feedback_payload_offset"] + 5
    ):
        raise AddressProfileError(f"{profile.rom}: feedback status binding differs")


def _validate_telemetry_sources(
    profile: AddressProfile,
    map_layout: map_switching_layout.Layout,
    telemetry_layout: can_telemetry_layout.Layout,
) -> None:
    manifest = can_telemetry_profile.load_manifest()
    widths = {field.name: field.width for field in manifest.fields if field.kind == "ecu_ram"}
    telemetry = profile.telemetry_source_by_name
    telemetry_addresses = list(telemetry.values())
    if len(telemetry_addresses) != len(set(telemetry_addresses)):
        raise AddressProfileError(f"{profile.rom}: duplicate telemetry sources")
    lower_bound, upper_bound = (
        (0xFFFE8000, 0xFFFF0000) if profile.is_sh7059 else (0xFFFF0000, 0xFFFFC000)
    )
    for key, address in telemetry.items():
        span = AddressRange(address, address + widths[key])
        if address < lower_bound or span.end > upper_bound or span.overlaps(profile.free_ram):
            raise AddressProfileError(f"{profile.rom}.{key}: telemetry source enters injected RAM")
    if profile.telemetry_unavailable:
        if profile.telemetry_zero_source is None:
            raise AddressProfileError(
                f"{profile.rom}: unavailable telemetry zero source is not cleared runtime RAM"
            )
        ram_offset = _envelope_ram_offset(profile, map_layout)
        state_tail = AddressRange(
            telemetry_layout.ram.state.start + ram_offset + 0x1D,
            telemetry_layout.ram.state.end + ram_offset,
        )
        zero_width = max(widths[key] for key in profile.telemetry_unavailable)
        zero_span = AddressRange(
            profile.telemetry_zero_source,
            profile.telemetry_zero_source + zero_width,
        )
        if not state_tail.contains(zero_span):
            raise AddressProfileError(
                f"{profile.rom}: unavailable telemetry zero source is not in the unused "
                "cleared tail of CAN telemetry state RAM"
            )
    elif profile.telemetry_zero_source is not None and profile.capabilities.can_telemetry:
        raise AddressProfileError(f"{profile.rom}: unexpected telemetry zero source")


def _validate_can_bindings(
    profile: AddressProfile,
    map_layout: map_switching_layout.Layout,
    telemetry_layout: can_telemetry_layout.Layout,
) -> None:
    if profile.capabilities.can_telemetry:
        _validate_can_hooks(profile, map_layout, telemetry_layout)
    if not profile.can_symbols:
        return
    _validate_can_mailbox_symbols(profile, telemetry_layout)
    if profile.capabilities.can_telemetry:
        _validate_telemetry_sources(profile, map_layout, telemetry_layout)


def _validate_memory_windows(profile: AddressProfile) -> None:
    try:
        carved_rom = allocator.carve_intervals(
            profile.free_rom_windows,
            space="flash",
            flash_size=profile.rom_size,
        )
        carved_ram = allocator.carve_intervals(
            profile.free_ram_windows,
            space="ram",
        )
    except allocator.AllocationError as error:
        raise AddressProfileError(f"{profile.rom}: invalid memory windows: {error}") from error
    if not carved_rom:
        raise AddressProfileError(f"{profile.rom}: no verified carved free_rom_windows")
    if not carved_ram:
        raise AddressProfileError(f"{profile.rom}: no verified carved free_ram_windows")
    try:
        anchor_slot = allocator.AddressInterval(
            profile.header_anchor_addr,
            profile.header_anchor_addr + vqbh.VQBH_SLOT_SIZE,
            "header_anchor",
        )
    except allocator.AllocationError as error:
        raise AddressProfileError(f"{profile.rom}: invalid header_anchor_addr: {error}") from error
    if anchor_slot.start < allocator.MIN_PATCH_FLASH_ADDR or anchor_slot.end > profile.rom_size:
        raise AddressProfileError(
            f"{profile.rom}: header_anchor_addr {anchor_slot.start:#08x} out of flash bounds"
        )
    if not any(interval.contains(anchor_slot) for _name, interval in carved_rom):
        raise AddressProfileError(
            f"{profile.rom}: header_anchor_addr [{anchor_slot.start:#08x}..{anchor_slot.end:#08x}) "
            "does not fit inside any carved verified free_rom_window"
        )


def _validate_split_can_rom_bounds(profile: AddressProfile, can_rom: AddressRange) -> None:
    if can_rom.start < allocator.MIN_PATCH_FLASH_ADDR or can_rom.end > profile.rom_size:
        raise AddressProfileError(f"{profile.rom}: injected_can_rom is out of flash bounds")
    anchor = AddressRange(
        profile.header_anchor_addr, profile.header_anchor_addr + vqbh.VQBH_SLOT_SIZE
    )
    if can_rom.overlaps(profile.injected_rom) or can_rom.overlaps(anchor):
        raise AddressProfileError(
            f"{profile.rom}: injected_can_rom overlaps injected_rom or VQBH header_anchor_addr slot"
        )
    carved_rom = allocator.carve_intervals(
        profile.free_rom_windows,
        space="flash",
        flash_size=profile.rom_size,
    )
    can_iv = allocator.AddressInterval(can_rom.start, can_rom.end, "injected_can_rom")
    if not any(interval.contains(can_iv) for _name, interval in carved_rom):
        raise AddressProfileError(
            f"{profile.rom}: injected_can_rom [{can_rom.start:#08x}..{can_rom.end:#08x}) "
            "does not fit inside any carved verified free_rom_window"
        )


def _validate_split_can_rom(
    profile: AddressProfile,
    telemetry_layout: can_telemetry_layout.Layout,
) -> None:
    can_rom = profile.injected_can_rom
    if can_rom is None:
        return
    if profile.is_canonical_7mfk or not profile.capabilities.can_telemetry:
        raise AddressProfileError(
            f"{profile.rom}: split injected_can_rom requires a non-canonical layout "
            "with can_telemetry enabled"
        )
    if profile.has_dual_cvtc or profile.has_ignition_state_surfaces:
        raise AddressProfileError(
            f"{profile.rom}: split injected_can_rom is not supported with "
            "extra_cvtc_storage or ignition_state_storage"
        )
    can_offset = can_rom.start - telemetry_layout.owned_rom.start
    if can_offset % 0x100:
        raise AddressProfileError(
            f"{profile.rom}: injected_can_rom offset must preserve 256-byte alignment"
        )
    min_reserved_start = (
        telemetry_layout.reserved_rom.start + can_offset + (0x80 if profile.is_vq37 else 0)
    )
    max_can_end = telemetry_layout.owned_rom.end + can_offset
    if not min_reserved_start < can_rom.end <= max_can_end:
        raise AddressProfileError(
            f"{profile.rom}: injected_can_rom does not contain the active rebased CAN "
            "telemetry layout with non-empty reserve or exceeds its canonical budget"
        )
    _validate_split_can_rom_bounds(profile, can_rom)


def _require_contained_in_carved_flash(
    profile: AddressProfile,
    ranges: tuple[tuple[str, AddressRange], ...],
) -> None:
    carved_rom = allocator.carve_intervals(
        profile.free_rom_windows,
        space="flash",
        flash_size=profile.rom_size,
    )
    for label, rng in ranges:
        iv = allocator.AddressInterval(rng.start, rng.end, label)
        if not any(interval.contains(iv) for _name, interval in carved_rom):
            raise AddressProfileError(
                f"{profile.rom}: {label} [{rng.start:#08x}..{rng.end:#08x}) "
                "is not contained in carved free_rom_windows"
            )


def _validate_rebased_ranges(
    profile: AddressProfile,
    map_layout: map_switching_layout.Layout,
    telemetry_layout: can_telemetry_layout.Layout,
) -> None:
    rom_offset = _envelope_rom_offset(profile, map_layout)
    ram_offset = _envelope_ram_offset(profile, map_layout)
    if rom_offset % 0x100 or ram_offset % 0x100:
        raise AddressProfileError(
            f"{profile.rom}: injected ROM and RAM offsets must preserve 256-byte alignment"
        )
    expected_rom_start = map_layout.free_rom.start + rom_offset
    if profile.injected_can_rom is not None:
        active_rom_end = telemetry_layout.owned_rom.start + rom_offset
        maximum_rom_end = active_rom_end
    else:
        active_rom_end = (
            telemetry_layout.reserved_rom.start + rom_offset
            if profile.capabilities.can_telemetry
            else telemetry_layout.owned_rom.start + rom_offset
        )
        maximum_rom_end = telemetry_layout.owned_rom.end + rom_offset
    expected_ram = AddressRange(
        map_layout.ram.reservation.start + ram_offset,
        telemetry_layout.ram.reservation.end + ram_offset,
    )
    if (
        profile.injected_rom.start != expected_rom_start
        or not active_rom_end <= profile.injected_rom.end <= maximum_rom_end
    ):
        raise AddressProfileError(
            f"{profile.rom}: injected ROM does not contain the active "
            "rebased layout or exceeds its canonical budget"
        )
    if profile.injected_ram != expected_ram:
        raise AddressProfileError(f"{profile.rom}: injected RAM does not match the rebased layout")
    if not profile.free_rom.contains(profile.injected_rom):
        raise AddressProfileError(f"{profile.rom}: injected ROM is not audited free")
    if not profile.free_ram.contains(profile.injected_ram):
        raise AddressProfileError(f"{profile.rom}: injected RAM is not audited free")
    # Every non-jk78c canonical injected_rom must fit inside a single carved verified
    # free_rom_window (never straddling declared exclusions). jk78c uses a legacy
    # cal_envelope span whose actual section writes step around 0x01e30c and 0x01fffe.
    if profile.layout_id != "jk78c":
        _require_contained_in_carved_flash(profile, (("injected_rom", profile.injected_rom),))
    _validate_split_can_rom(profile, telemetry_layout)


def _validate_extension_rom_claims(profile: AddressProfile) -> None:
    cf = profile.cruise_free
    ee = profile.eeprom_persistence
    if cf is None or ee is None:
        return
    if cf.rom.end > profile.rom_size or ee.rom.end > profile.rom_size:
        raise AddressProfileError(f"{profile.rom}: extension ROM exceeds image")
    if cf.rom.overlaps(ee.rom):
        raise AddressProfileError(
            f"{profile.rom}: cruise_free and eeprom_persistence ROM claims overlap"
        )
    if cf.rom.overlaps(profile.injected_rom) or ee.rom.overlaps(profile.injected_rom):
        raise AddressProfileError(f"{profile.rom}: extension ROM overlaps base injected ROM")
    if profile.injected_can_rom is not None and (
        cf.rom.overlaps(profile.injected_can_rom) or ee.rom.overlaps(profile.injected_can_rom)
    ):
        raise AddressProfileError(f"{profile.rom}: extension ROM overlaps injected_can_rom")
    _require_contained_in_carved_flash(
        profile,
        (("cruise_free.rom", cf.rom), ("eeprom_persistence.rom", ee.rom)),
    )
    if profile.is_canonical_7mfk:
        if not profile.injected_rom.contains(cf.startup_wrapper):
            raise AddressProfileError(
                f"{profile.rom}: canonical startup_wrapper lies outside injected ROM"
            )
        if not profile.free_rom.contains(cf.rom) or not profile.free_rom.contains(ee.rom):
            raise AddressProfileError(
                f"{profile.rom}: canonical extension ROM lies outside audited free_rom"
            )
    elif ee.startup_cold_return_pc == 0:
        raise AddressProfileError(
            f"{profile.rom}: non-canonical eeprom_persistence requires startup_cold_return_pc"
        )


def _validate_extension_ram_claims(profile: AddressProfile) -> None:
    cf = profile.cruise_free
    ee = profile.eeprom_persistence
    if cf is None or ee is None:
        return
    if cf.ram.end != ee.ram.start:
        raise AddressProfileError(
            f"{profile.rom}: cruise_free and eeprom_persistence RAM must be contiguous"
        )
    ext_ram = AddressRange(cf.ram.start, ee.ram.end)
    if not profile.free_ram.contains(ext_ram):
        raise AddressProfileError(f"{profile.rom}: extension RAM is outside audited free_ram")
    if ext_ram.overlaps(profile.injected_ram):
        raise AddressProfileError(f"{profile.rom}: extension RAM overlaps base injected RAM")


def _validate_archetype_attributes(profile: AddressProfile) -> None:
    if profile.layout_source != "JK08A":
        raise AddressProfileError(f"{profile.rom}: unsupported layout source")
    expected_rom_size = 0x180000 if profile.is_sh7059 else 0x100000
    if profile.rom_size != expected_rom_size:
        raise AddressProfileError(f"{profile.rom}: unexpected ROM size for {profile.mcu}")
    if not profile.is_sh7059 and profile.sh7059_ram_test_audited:
        raise AddressProfileError(f"{profile.rom}: sh7059_ram_test_audited requires mcu='SH7059'")
    # Trigger compatibility variant derivation to reject inconsistent archetype tuples.
    _ = profile.map_variant
    if profile.cvtc_model in ("single_exhaust", "dual_cvtc"):
        if profile.ignition_coordinator != "dual_octane":
            raise AddressProfileError(
                f"{profile.rom}: {profile.cvtc_model} requires ignition_coordinator='dual_octane'"
            )
    elif profile.ignition_coordinator == "dual_octane":
        raise AddressProfileError(
            f"{profile.rom}: vvel_intake cannot use ignition_coordinator='dual_octane'"
        )
    if not profile.is_canonical_7mfk and not profile.uses_tail_chain_completion:
        raise AddressProfileError(
            f"{profile.rom}: non-canonical layout requires telemetry_completion='tail_chain'"
        )


def _validate_archetype_geometry(profile: AddressProfile) -> None:
    table = profile.hcan1_mailbox_table
    table_end = table.mailbox_table_start + table.mailbox_record_count * mailbox.HCAN1_RECORD_STRIDE
    if table_end > profile.rom_size:
        raise AddressProfileError(f"{profile.rom}: hcan1_mailbox_table exceeds ROM")
    if profile.rom not in profile.roms or profile.canonical_rom not in profile.roms:
        raise AddressProfileError(f"{profile.rom}: ROM membership mismatch")


def _validate_structure(profile: AddressProfile) -> None:
    _validate_archetype_attributes(profile)
    _validate_archetype_geometry(profile)
    _validate_memory_windows(profile)
    map_layout = map_switching_layout.load_layout()
    telemetry_layout = can_telemetry_layout.load_layout()
    _validate_rebased_ranges(profile, map_layout, telemetry_layout)
    _validate_extension_rom_claims(profile)
    _validate_extension_ram_claims(profile)
    _validate_extra_storage(profile, map_layout, telemetry_layout)
    _validate_ignition_state_storage(profile, map_layout)
    _validate_map_bindings(profile, map_layout)
    _validate_can_bindings(profile, map_layout, telemetry_layout)
