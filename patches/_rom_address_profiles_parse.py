"""TOML parsing helpers for layout-first ROM address profiles."""

from __future__ import annotations

from typing import TYPE_CHECKING

from patches._rom_address_profiles_schema import (
    CAN_HOOK_KEYS,
    CAPABILITY_KEYS,
    CRUISE_FREE_OPTIONAL_KEYS,
    CRUISE_FREE_PROFILE_KEYS,
    CVTC_MODELS,
    EEPROM_PERSISTENCE_PROFILE_KEYS,
    EVIDENCE_KEYS,
    EXTRA_STORAGE_KEYS,
    HCAN1_MAILBOX_TABLE_KEYS,
    IGNITION_COORDINATORS,
    IGNITION_STATE_ADAPTER_BYTES,
    IGNITION_STATE_FAMILY_BYTES,
    IGNITION_STATE_FAMILY_KEYS,
    IGNITION_STATE_FAMILY_STORAGE_KEYS,
    IGNITION_STATE_STORAGE_KEYS,
    INTERP_MODELS,
    MCU_VALUES,
    PROFILE_BASE_FIELDS,
    PROFILE_OPTIONAL_FIELDS,
    PROFILE_SCALAR_INT_KEYS,
    TELEMETRY_COMPLETIONS,
    UNREFERENCED_ROUTINE_KEYS,
    AddressProfile,
    AddressProfileError,
    AddressRange,
    Capabilities,
    CruiseFreeProfile,
    DiagnosticBinding,
    EepromPersistenceProfile,
    ExtraCvtcStorage,
    FamilyStorage,
    HookBinding,
    IgnitionStateStorage,
    expected_can_symbol_keys,
    expected_map_family_keys,
    expected_map_hook_keys,
    expected_map_symbol_keys,
    expected_rolling_diagnostic_keys,
    expected_rolling_hook_keys,
    expected_rolling_symbol_keys,
)
from patches._rom_address_profiles_structure import _validate_structure
from patches.can_telemetry import can_telemetry_profile
from tools.rom_builder import (
    LIVE_TUNING_MAX_POOL_SIZE,
    LIVE_TUNING_MIN_POOL_SIZE,
    allocator,
    mailbox,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping


def _require_table(row: object, expected: Iterable[str], context: str) -> dict[str, object]:
    if not isinstance(row, dict):
        raise AddressProfileError(f"{context}: expected a TOML table")
    expected_set = set(expected)
    actual = set(row)
    if actual != expected_set:
        raise AddressProfileError(
            f"{context}: fields differ; missing={sorted(expected_set - actual)}; "
            f"extra={sorted(actual - expected_set)}"
        )
    result: dict[str, object] = {}
    for key, value in row.items():
        if not isinstance(key, str):
            raise AddressProfileError(f"{context}: expected string keys")
        result[key] = value
    return result


def _uint(value: object, context: str, *, maximum: int = 0xFFFFFFFF) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise AddressProfileError(f"{context}: expected an integer in 0x0..{maximum:x}")
    return value


def _window_exclusions(
    raw_exclusions: object,
    window_name: str,
    context: str,
) -> tuple[allocator.AddressInterval, ...]:
    if raw_exclusions is None:
        return ()
    if not isinstance(raw_exclusions, list):
        raise AddressProfileError(f"{context}: expected a list of [start, end]")
    exclusions: list[allocator.AddressInterval] = []
    for exc_idx, pair in enumerate(raw_exclusions):
        if not isinstance(pair, list) or len(pair) != 2:
            raise AddressProfileError(f"{context}[{exc_idx}]: expected [start, end]")
        lo = _uint(pair[0], f"{context}[{exc_idx}][0]")
        hi = _uint(pair[1], f"{context}[{exc_idx}][1]")
        try:
            exclusions.append(allocator.AddressInterval(lo, hi, f"{window_name}.exc[{exc_idx}]"))
        except allocator.AllocationError as error:
            raise AddressProfileError(f"{context}[{exc_idx}]: {error}") from error
    return tuple(exclusions)


def _memory_window(
    raw_row: object,
    row_ctx: str,
    *,
    is_flash: bool,
    required: frozenset[str],
    allowed: frozenset[str],
) -> allocator.MemoryWindow:
    if not isinstance(raw_row, dict):
        raise AddressProfileError(f"{row_ctx}: expected a TOML table")
    actual = set(raw_row)
    if not required <= actual or not actual <= allowed:
        raise AddressProfileError(
            f"{row_ctx}: fields differ; missing={sorted(required - actual)}; "
            f"extra={sorted(actual - allowed)}"
        )
    name = _nonempty_text(raw_row["name"], f"{row_ctx}.name")
    start = _uint(raw_row["start"], f"{row_ctx}.start")
    end = _uint(raw_row["end"], f"{row_ctx}.end")
    verified = _bool(raw_row["verified"], f"{row_ctx}.verified")
    is_tail = _bool(raw_row["is_tail"], f"{row_ctx}.is_tail") if is_flash else False
    exclusions = _window_exclusions(raw_row.get("exclusions"), name, f"{row_ctx}.exclusions")
    try:
        return allocator.MemoryWindow(
            name=name,
            start=start,
            end=end,
            verified=verified,
            is_tail=is_tail,
            exclusions=exclusions,
        )
    except allocator.AllocationError as error:
        raise AddressProfileError(f"{row_ctx}: {error}") from error


def _memory_windows(
    rows: object,
    context: str,
    *,
    is_flash: bool,
) -> tuple[allocator.MemoryWindow, ...]:
    if not isinstance(rows, list) or not rows:
        raise AddressProfileError(f"{context}: expected a non-empty list of window tables")
    required = (
        frozenset({"name", "start", "end", "verified", "is_tail"})
        if is_flash
        else frozenset({"name", "start", "end", "verified"})
    )
    allowed = required | {"exclusions"}
    return tuple(
        _memory_window(
            raw_row,
            f"{context}[{index}]",
            is_flash=is_flash,
            required=required,
            allowed=allowed,
        )
        for index, raw_row in enumerate(rows)
    )


def _bool(value: object, context: str) -> bool:
    if type(value) is not bool:
        raise AddressProfileError(f"{context}: expected a boolean")
    return value


def _enum_text(value: object, allowed: frozenset[str], context: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise AddressProfileError(f"{context}: unsupported value {value!r}")
    return value


def _roms(value: object, canonical_rom: str, context: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise AddressProfileError(f"{context}: expected a non-empty list of ROM labels")
    labels: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise AddressProfileError(f"{context}: expected a non-empty list of ROM labels")
        labels.append(item.upper())
    normalized = tuple(labels)
    if len(normalized) != len(set(normalized)):
        raise AddressProfileError(f"{context}: duplicate ROM labels")
    if canonical_rom not in normalized:
        raise AddressProfileError(
            f"{context}: canonical_rom {canonical_rom!r} is absent from roms {normalized!r}"
        )
    return normalized


def _hcan1_mailbox_table(row: object, context: str) -> mailbox.Hcan1MailboxTableSpec:
    table = _require_table(row, HCAN1_MAILBOX_TABLE_KEYS, context)
    start = _uint(table["mailbox_table_start"], f"{context}.mailbox_table_start")
    count = _uint(table["mailbox_record_count"], f"{context}.mailbox_record_count", maximum=64)
    raw_types = table["valid_tx_types"]
    if not isinstance(raw_types, list) or not raw_types:
        raise AddressProfileError(f"{context}.valid_tx_types: expected a non-empty integer list")
    tx_types = tuple(
        _uint(item, f"{context}.valid_tx_types[{idx}]", maximum=0xFF)
        for idx, item in enumerate(raw_types)
    )
    off_table = _bool(table["off_table_mb31_available"], f"{context}.off_table_mb31_available")
    try:
        return mailbox.Hcan1MailboxTableSpec(
            mailbox_table_start=start,
            mailbox_record_count=count,
            valid_tx_types=tx_types,
            off_table_mb31_available=off_table,
        )
    except mailbox.MailboxAllocationError as error:
        raise AddressProfileError(f"{context}: {error}") from error


def _capabilities(row: object, context: str) -> Capabilities:
    table = _require_table(row, CAPABILITY_KEYS, context)
    if any(type(value) is not bool for value in table.values()):
        raise AddressProfileError(f"{context}: capability values must be booleans")
    result = Capabilities(
        map_switching=bool(table["map_switching"]),
        rolling_launch=bool(table["rolling_launch"]),
        can_telemetry=bool(table["can_telemetry"]),
    )
    if not result.map_switching and result.rolling_launch:
        raise AddressProfileError(f"{context}: Rolling Launch requires Map Switching")
    if not result.map_switching and not result.can_telemetry:
        raise AddressProfileError(f"{context}: profile enables no runtime component")
    return result


def _address_table(
    row: object, expected: Iterable[str], context: str
) -> tuple[tuple[str, int], ...]:
    table = _require_table(row, expected, context)
    return tuple((key, _uint(table[key], f"{context}.{key}")) for key in sorted(expected))


def _hooks(
    row: object, expected: Iterable[str], context: str, *, chained: bool
) -> tuple[HookBinding, ...]:
    table = _require_table(row, expected, context)
    bindings: list[HookBinding] = []
    length = 4 if chained else 3
    for key in sorted(expected):
        raw_values = table[key]
        if not isinstance(raw_values, list) or len(raw_values) != length:
            raise AddressProfileError(f"{context}.{key}: expected {length} integers")
        values = tuple(
            _uint(value, f"{context}.{key}[{index}]") for index, value in enumerate(raw_values)
        )
        if chained:
            address, stock, base, replacement = values
        else:
            address, stock, replacement = values
            base = stock
        if address % 4:
            raise AddressProfileError(f"{context}.{key}: hook is not aligned")
        bindings.append(HookBinding(key, address, stock, base, replacement))
    addresses = [item.address for item in bindings]
    if len(addresses) != len(set(addresses)):
        duplicates = sorted(address for address in set(addresses) if addresses.count(address) > 1)
        raise AddressProfileError(f"{context}: duplicate hook addresses {duplicates}")
    return tuple(bindings)


def _diagnostics(
    row: object, expected: Iterable[str], context: str
) -> tuple[DiagnosticBinding, ...]:
    table = _require_table(row, expected, context)
    result: list[DiagnosticBinding] = []
    for key in sorted(expected):
        values = table[key]
        if not isinstance(values, list) or len(values) != 4:
            raise AddressProfileError(f"{context}.{key}: expected DID, pointer, target, and width")
        did, pointer, target, width = (
            _uint(value, f"{context}.{key}[{index}]") for index, value in enumerate(values)
        )
        if width != 2 or pointer % 4 or not 0x1000 <= did <= 0xFFFF:
            raise AddressProfileError(f"{context}.{key}: invalid DID binding")
        result.append(DiagnosticBinding(key, did, pointer, target, width))
    if len({item.did for item in result}) != len(result):
        raise AddressProfileError(f"{context}: duplicate DIDs")
    if len({item.pointer_address for item in result}) != len(result):
        raise AddressProfileError(f"{context}: duplicate pointer addresses")
    return tuple(result)


def _extra_storage(row: object, context: str) -> ExtraCvtcStorage:
    table = _require_table(row, EXTRA_STORAGE_KEYS, context)
    copies = table["copies"]
    if not isinstance(copies, list) or len(copies) != 4 or len(set(copies)) != len(copies):
        raise AddressProfileError(f"{context}.copies: expected four addresses")
    result = ExtraCvtcStorage(
        adapter=AddressRange(
            _uint(table["adapter_start"], f"{context}.adapter_start"),
            _uint(table["adapter_end"], f"{context}.adapter_end"),
        ),
        pointer_table=_uint(table["pointer_table"], f"{context}.pointer_table"),
        copies=tuple(
            _uint(value, f"{context}.copies[{index}]") for index, value in enumerate(copies)
        ),
    )
    if result.adapter.size != 0x40 or result.pointer_table % 4:
        raise AddressProfileError(f"{context}: invalid adapter or pointer table")
    if any(address % 0x100 for address in result.copies):
        raise AddressProfileError(f"{context}: copies must be 256-byte aligned")
    return result


def _unreferenced_routine(row: object, context: str) -> AddressRange:
    table = _require_table(row, UNREFERENCED_ROUTINE_KEYS, context)
    result = AddressRange(
        _uint(table["start"], f"{context}.start"),
        _uint(table["end"], f"{context}.end"),
    )
    if result.size <= 0 or result.start % 2 or result.end % 2:
        raise AddressProfileError(f"{context}: invalid routine range")
    return result


def _ignition_state_storage(row: object, context: str) -> IgnitionStateStorage:
    table = _require_table(row, IGNITION_STATE_STORAGE_KEYS, context)
    families: list[FamilyStorage] = []
    for key in IGNITION_STATE_FAMILY_KEYS:
        family_context = f"{context}.{key}"
        family_row = _require_table(table[key], IGNITION_STATE_FAMILY_STORAGE_KEYS, family_context)
        copies = family_row["copies"]
        if not isinstance(copies, list) or len(copies) != 4 or len(set(copies)) != len(copies):
            raise AddressProfileError(f"{family_context}.copies: expected four addresses")
        families.append(
            FamilyStorage(
                key=key,
                pointer_table=_uint(family_row["pointer_table"], f"{family_context}.pointer_table"),
                copies=tuple(
                    _uint(value, f"{family_context}.copies[{index}]")
                    for index, value in enumerate(copies)
                ),
            )
        )
    result = IgnitionStateStorage(
        adapter=AddressRange(
            _uint(table["adapter_start"], f"{context}.adapter_start"),
            _uint(table["adapter_end"], f"{context}.adapter_end"),
        ),
        families=tuple(families),
    )
    if result.adapter.size != IGNITION_STATE_ADAPTER_BYTES:
        raise AddressProfileError(f"{context}: invalid adapter range")
    for item in result.families:
        if item.pointer_table % 4:
            raise AddressProfileError(
                f"{context}.{item.key}: pointer table is not four-byte aligned"
            )
        if any(address % IGNITION_STATE_FAMILY_BYTES for address in item.copies):
            raise AddressProfileError(f"{context}.{item.key}: copies must be 64-byte aligned")
    return result


def _telemetry_source_keys() -> frozenset[str]:
    manifest = can_telemetry_profile.load_manifest()
    return frozenset(field.name for field in manifest.fields if field.kind == "ecu_ram")


def _cruise_free_profile(
    row: object, context: str, *, is_canonical_7mfk: bool
) -> CruiseFreeProfile:
    if not isinstance(row, dict):
        raise AddressProfileError(f"{context}: expected a TOML table")
    expected_keys = CRUISE_FREE_PROFILE_KEYS | (set(row) & CRUISE_FREE_OPTIONAL_KEYS)
    table = _require_table(row, expected_keys, context)
    rpm_coarse_16bit = (
        _bool(table["rpm_coarse_16bit"], f"{context}.rpm_coarse_16bit")
        if "rpm_coarse_16bit" in table
        else None
    )
    preserve_stock_mil = (
        _bool(table["preserve_stock_mil"], f"{context}.preserve_stock_mil")
        if "preserve_stock_mil" in table
        else None
    )
    result = CruiseFreeProfile(
        rom=AddressRange(
            _uint(table["rom_start"], f"{context}.rom_start"),
            _uint(table["rom_end"], f"{context}.rom_end"),
        ),
        ram=AddressRange(
            _uint(table["ram_start"], f"{context}.ram_start"),
            _uint(table["ram_end"], f"{context}.ram_end"),
        ),
        startup_wrapper=AddressRange(
            _uint(
                table["startup_wrapper_start"],
                f"{context}.startup_wrapper_start",
            ),
            _uint(
                table["startup_wrapper_end"],
                f"{context}.startup_wrapper_end",
            ),
        ),
        brake_mask=_uint(table["brake_mask"], f"{context}.brake_mask", maximum=0xFF),
        port_ready_mask=_uint(table["port_ready_mask"], f"{context}.port_ready_mask", maximum=0xFF),
        hcan1_init_mask=_uint(table["hcan1_init_mask"], f"{context}.hcan1_init_mask", maximum=0xFF),
        rx_new_frame_mask=_uint(
            table["rx_new_frame_mask"], f"{context}.rx_new_frame_mask", maximum=0xFF
        ),
        mil_mask=_uint(table["mil_mask"], f"{context}.mil_mask", maximum=0xFF),
        rpm_coarse_16bit=rpm_coarse_16bit,
        preserve_stock_mil=preserve_stock_mil,
    )
    if result.rom.size < 0x800 or result.rom.start % 0x100:
        raise AddressProfileError(f"{context}: invalid cruise_free ROM claim")
    if result.ram.size != 32 or result.ram.start % 4:
        raise AddressProfileError(f"{context}: invalid cruise_free RAM claim")
    if result.rx_new_frame_mask != 0x08:
        raise AddressProfileError(
            f"{context}.rx_new_frame_mask: expected 0x08 for stationary RX wrapper"
        )
    if is_canonical_7mfk:
        if result.startup_wrapper.size < 0x60 or result.startup_wrapper.start % 4:
            raise AddressProfileError(f"{context}: invalid canonical startup_wrapper slot")
    elif (
        not result.rom.contains(result.startup_wrapper)
        or result.startup_wrapper.start != result.rom.start + 0x5C0
        or result.startup_wrapper.size < 0x100
        or result.startup_wrapper.start % 4
    ):
        raise AddressProfileError(f"{context}: invalid startup_wrapper slot inside cruise_free ROM")
    return result


def _eeprom_persistence_profile(row: object, context: str) -> EepromPersistenceProfile:
    table = _require_table(row, EEPROM_PERSISTENCE_PROFILE_KEYS, context)
    shared = _bool(table["startup_shared_pointer"], f"{context}.startup_shared_pointer")
    result = EepromPersistenceProfile(
        rom=AddressRange(
            _uint(table["rom_start"], f"{context}.rom_start"),
            _uint(table["rom_end"], f"{context}.rom_end"),
        ),
        ram=AddressRange(
            _uint(table["ram_start"], f"{context}.ram_start"),
            _uint(table["ram_end"], f"{context}.ram_end"),
        ),
        page_a_address=_uint(table["page_a_address"], f"{context}.page_a_address", maximum=0xFFFF),
        page_b_address=_uint(table["page_b_address"], f"{context}.page_b_address", maximum=0xFFFF),
        pcdr_cs_mask=_uint(table["pcdr_cs_mask"], f"{context}.pcdr_cs_mask", maximum=0xFFFF),
        pldr_ig_mask=_uint(table["pldr_ig_mask"], f"{context}.pldr_ig_mask", maximum=0xFFFF),
        ig_on_mask=_uint(table["ig_on_mask"], f"{context}.ig_on_mask", maximum=0xFF),
        start_mask=_uint(table["start_mask"], f"{context}.start_mask", maximum=0xFF),
        shutdown_req_mask=_uint(
            table["shutdown_req_mask"], f"{context}.shutdown_req_mask", maximum=0xFF
        ),
        vbat_min_raw=_uint(table["vbat_min_raw"], f"{context}.vbat_min_raw", maximum=0xFF),
        startup_cold_return_pc=_uint(
            table["startup_cold_return_pc"], f"{context}.startup_cold_return_pc"
        ),
        startup_warm_return_pc=_uint(
            table["startup_warm_return_pc"], f"{context}.startup_warm_return_pc"
        ),
        startup_shared_pointer=shared,
        acquire_entry_word=_uint(
            table["acquire_entry_word"], f"{context}.acquire_entry_word", maximum=0xFFFF
        ),
        release_entry_word=_uint(
            table["release_entry_word"], f"{context}.release_entry_word", maximum=0xFFFF
        ),
    )
    if result.pcdr_cs_mask != 0x0010:
        raise AddressProfileError(f"{context}.pcdr_cs_mask: expected 0x0010 (PC4)")
    if not 0 < result.pldr_ig_mask <= 0xFF:
        raise AddressProfileError(f"{context}.pldr_ig_mask: must fit 8-bit tst immediate")
    if result.startup_cold_return_pc == result.startup_warm_return_pc:
        raise AddressProfileError(
            f"{context}: startup_cold_return_pc must differ from startup_warm_return_pc"
        )
    if result.rom.size < 0x800 or result.rom.start % 0x40:
        raise AddressProfileError(f"{context}: invalid eeprom_persistence ROM claim")
    if result.ram.size != 64 or result.ram.start % 4:
        raise AddressProfileError(f"{context}: invalid eeprom_persistence RAM claim")
    return result


def _profile_fields(
    capabilities: Capabilities,
    cvtc_model: str,
    ignition_coordinator: str,
    telemetry_unavailable: tuple[str, ...],
    row: Mapping[str, object] | None = None,
) -> frozenset[str]:
    expected = set(PROFILE_BASE_FIELDS)
    if capabilities.map_switching:
        expected.update(
            {
                "map_families",
                "map_hooks",
                "map_symbols",
                "cruise_free",
                "eeprom_persistence",
            }
        )
    if capabilities.rolling_launch:
        expected.update({"rolling_hooks", "rolling_symbols"})
    if capabilities.map_switching or capabilities.can_telemetry:
        expected.add("can_symbols")
    if capabilities.can_telemetry:
        expected.update({"can_hooks", "telemetry_sources"})
    if cvtc_model == "dual_cvtc":
        expected.add("extra_cvtc_storage")
    if ignition_coordinator in ("vq37_gated_state", "vq37_fused_state"):
        expected.add("ignition_state_storage")
    if telemetry_unavailable:
        expected.add("telemetry_zero_source")
    if row is not None:
        optional = (
            "can_hooks",
            "telemetry_sources",
            "rolling_diagnostics",
            "ignition_unreferenced_routine",
            "telemetry_zero_source",
            *PROFILE_OPTIONAL_FIELDS,
        )
        expected.update(set(row) & set(optional))
    return frozenset(expected)


def _telemetry_unavailable(value: object, expected: Iterable[str], context: str) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or any(not isinstance(item, str) or not item for item in value)
        or len(value) != len(set(value))
    ):
        raise AddressProfileError(f"{context}: expected a list of unique telemetry field names")
    unknown = set(value) - set(expected)
    if unknown:
        raise AddressProfileError(f"{context}: unknown telemetry fields {sorted(unknown)}")
    return tuple(sorted(value))


def _nonempty_text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AddressProfileError(f"{context}: expected nonempty text")
    return value


def _parse_injected_can_rom(table: Mapping[str, object], context: str) -> AddressRange | None:
    lo, hi = table.get("injected_can_rom_start"), table.get("injected_can_rom_end")
    if (lo is None) != (hi is None):
        raise AddressProfileError(
            f"{context}: injected_can_rom_start and injected_can_rom_end must both be set "
            "or both omitted"
        )
    if lo is None:
        return None
    return AddressRange(
        _uint(lo, f"{context}.injected_can_rom_start"),
        _uint(hi, f"{context}.injected_can_rom_end"),
    )


def _parse_profile(layout_id: str, row: object, context: str) -> AddressProfile:
    if not isinstance(row, dict):
        raise AddressProfileError(f"{context}: expected a TOML table")
    missing = PROFILE_BASE_FIELDS - set(row)
    if missing:
        raise AddressProfileError(f"{context}: fields differ; missing={sorted(missing)}; extra=[]")
    capabilities = _capabilities(row["capabilities"], f"{context}.capabilities")
    telemetry_keys = _telemetry_source_keys()
    unavailable = _telemetry_unavailable(
        row["telemetry_unavailable"],
        telemetry_keys,
        f"{context}.telemetry_unavailable",
    )
    mcu = _enum_text(row["mcu"], MCU_VALUES, f"{context}.mcu")
    cvtc_model = _enum_text(row["cvtc_model"], CVTC_MODELS, f"{context}.cvtc_model")
    ignition_coordinator = _enum_text(
        row["ignition_coordinator"], IGNITION_COORDINATORS, f"{context}.ignition_coordinator"
    )
    interp_model = _enum_text(row["interp_model"], INTERP_MODELS, f"{context}.interp_model")
    telemetry_completion = _enum_text(
        row["telemetry_completion"], TELEMETRY_COMPLETIONS, f"{context}.telemetry_completion"
    )
    ram_test_audited = _bool(row["sh7059_ram_test_audited"], f"{context}.sh7059_ram_test_audited")
    table = _require_table(
        row,
        _profile_fields(capabilities, cvtc_model, ignition_coordinator, unavailable, row),
        context,
    )
    canonical_rom = _nonempty_text(table["canonical_rom"], f"{context}.canonical_rom").upper()
    roms = _roms(table["roms"], canonical_rom, f"{context}.roms")
    hcan1_mailbox_table = _hcan1_mailbox_table(
        table["hcan1_mailbox_table"], f"{context}.hcan1_mailbox_table"
    )
    scalar_ints = {key: _uint(table[key], f"{context}.{key}") for key in PROFILE_SCALAR_INT_KEYS}
    free_rom_windows = _memory_windows(
        table["free_rom_windows"], f"{context}.free_rom_windows", is_flash=True
    )
    free_ram_windows = _memory_windows(
        table["free_ram_windows"], f"{context}.free_ram_windows", is_flash=False
    )
    family = _nonempty_text(table["family"], f"{context}.family")
    layout_source = _nonempty_text(table["layout_source"], f"{context}.layout_source")
    evidence_keys = EVIDENCE_KEYS if capabilities.rolling_launch else EVIDENCE_KEYS - {"rolling"}
    evidence_table = _require_table(table["evidence"], evidence_keys, f"{context}.evidence")
    evidence = tuple(
        (key, _nonempty_text(evidence_table[key], f"{context}.evidence.{key}"))
        for key in sorted(evidence_table)
    )
    is_canonical_7mfk = layout_id == "7mfk"
    live_tuning_pool_size: int | None = None
    if "live_tuning_pool_size" in table:
        pool_size = _uint(
            table["live_tuning_pool_size"],
            f"{context}.live_tuning_pool_size",
            maximum=LIVE_TUNING_MAX_POOL_SIZE,
        )
        if pool_size < LIVE_TUNING_MIN_POOL_SIZE or pool_size % 4 != 0:
            raise AddressProfileError(
                f"{context}.live_tuning_pool_size: must be a 4-byte aligned integer "
                f"in {LIVE_TUNING_MIN_POOL_SIZE}..{LIVE_TUNING_MAX_POOL_SIZE}, got {pool_size}"
            )
        live_tuning_pool_size = pool_size

    injected_can_rom = _parse_injected_can_rom(table, context)
    raw_map_hooks = table.get("map_hooks")
    has_second_4e1c0 = is_canonical_7mfk or (
        isinstance(raw_map_hooks, dict) and "ignition_lookup_4e1c0_b" in raw_map_hooks
    )
    raw_can_syms = table.get("can_symbols")
    off_table_tx = (
        isinstance(raw_can_syms, dict)
        and raw_can_syms.get("mailbox_index") == mailbox.TXCR1_PROHIBITED_TX_MAILBOX
        and "mailbox_record_address" not in raw_can_syms
        and hcan1_mailbox_table.off_table_mb31_available
    )
    profile = AddressProfile(
        layout_id=layout_id,
        canonical_rom=canonical_rom,
        roms=roms,
        rom=canonical_rom,
        family=family,
        layout_source=layout_source,
        mcu=mcu,
        cvtc_model=cvtc_model,
        ignition_coordinator=ignition_coordinator,
        interp_model=interp_model,
        telemetry_completion=telemetry_completion,
        sh7059_ram_test_audited=ram_test_audited,
        rom_size=scalar_ints["rom_size"],
        header_anchor_addr=scalar_ints["header_anchor_addr"],
        free_rom=AddressRange(scalar_ints["free_rom_start"], scalar_ints["free_rom_end"]),
        injected_rom=AddressRange(
            scalar_ints["injected_rom_start"], scalar_ints["injected_rom_end"]
        ),
        free_ram=AddressRange(scalar_ints["free_ram_start"], scalar_ints["free_ram_end"]),
        injected_ram=AddressRange(
            scalar_ints["injected_ram_start"], scalar_ints["injected_ram_end"]
        ),
        free_rom_windows=free_rom_windows,
        free_ram_windows=free_ram_windows,
        hcan1_mailbox_table=hcan1_mailbox_table,
        capabilities=capabilities,
        map_families=(
            _address_table(
                table["map_families"],
                expected_map_family_keys(cvtc_model, ignition_coordinator),
                f"{context}.map_families",
            )
            if capabilities.map_switching
            else ()
        ),
        map_hooks=(
            _hooks(
                table["map_hooks"],
                expected_map_hook_keys(
                    cvtc_model, ignition_coordinator, has_second_4e1c0=has_second_4e1c0
                ),
                f"{context}.map_hooks",
                chained=False,
            )
            if capabilities.map_switching
            else ()
        ),
        map_symbols=(
            _address_table(
                table["map_symbols"],
                expected_map_symbol_keys(cvtc_model, ignition_coordinator),
                f"{context}.map_symbols",
            )
            if capabilities.map_switching
            else ()
        ),
        rolling_hooks=(
            _hooks(
                table["rolling_hooks"],
                expected_rolling_hook_keys(cvtc_model),
                f"{context}.rolling_hooks",
                chained=True,
            )
            if capabilities.rolling_launch
            else ()
        ),
        rolling_diagnostics=(
            _diagnostics(
                table["rolling_diagnostics"],
                expected_rolling_diagnostic_keys(cvtc_model),
                f"{context}.rolling_diagnostics",
            )
            if "rolling_diagnostics" in table
            else ()
        ),
        rolling_symbols=(
            _address_table(
                table["rolling_symbols"],
                expected_rolling_symbol_keys(cvtc_model),
                f"{context}.rolling_symbols",
            )
            if capabilities.rolling_launch
            else ()
        ),
        can_hooks=(
            _hooks(table["can_hooks"], CAN_HOOK_KEYS, f"{context}.can_hooks", chained=True)
            if "can_hooks" in table
            else ()
        ),
        can_symbols=(
            _address_table(
                table["can_symbols"],
                expected_can_symbol_keys(
                    cvtc_model, telemetry_completion, off_table_tx=off_table_tx
                ),
                f"{context}.can_symbols",
            )
            if capabilities.map_switching or capabilities.can_telemetry
            else ()
        ),
        telemetry_sources=(
            _address_table(
                table["telemetry_sources"],
                telemetry_keys - set(unavailable),
                f"{context}.telemetry_sources",
            )
            if "telemetry_sources" in table
            else ()
        ),
        telemetry_unavailable=unavailable,
        telemetry_zero_source=(
            _uint(table["telemetry_zero_source"], f"{context}.telemetry_zero_source")
            if "telemetry_zero_source" in table
            else None
        ),
        extra_cvtc_storage=(
            _extra_storage(table["extra_cvtc_storage"], f"{context}.extra_cvtc_storage")
            if cvtc_model == "dual_cvtc"
            else None
        ),
        ignition_state_storage=(
            _ignition_state_storage(
                table["ignition_state_storage"], f"{context}.ignition_state_storage"
            )
            if ignition_coordinator in ("vq37_gated_state", "vq37_fused_state")
            else None
        ),
        evidence=evidence,
        ignition_unreferenced_routine=(
            _unreferenced_routine(
                table["ignition_unreferenced_routine"],
                f"{context}.ignition_unreferenced_routine",
            )
            if "ignition_unreferenced_routine" in table
            else None
        ),
        cruise_free=(
            _cruise_free_profile(
                table["cruise_free"],
                f"{context}.cruise_free",
                is_canonical_7mfk=is_canonical_7mfk,
            )
            if capabilities.map_switching
            else None
        ),
        eeprom_persistence=(
            _eeprom_persistence_profile(
                table["eeprom_persistence"], f"{context}.eeprom_persistence"
            )
            if capabilities.map_switching
            else None
        ),
        live_tuning_pool_size=live_tuning_pool_size,
        injected_can_rom=injected_can_rom,
    )
    _validate_structure(profile)
    return profile
