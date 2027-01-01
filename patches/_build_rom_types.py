"""Core types, constants, series registry, and preservation helpers for build_rom."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from functools import cache
from itertools import chain, pairwise
from typing import TYPE_CHECKING, Any

from romcore import layout_model, rom_checksums, rom_homology

from patches import (
    byte_diff,
    launch_control,
    map_switching,
    registry,
    rom_address_profiles,
    runtime_targets,
)
from patches import jk08a_checksums as canonical_checksums
from patches.can_telemetry import can_telemetry
from patches.live_tuning import live_tuning, live_tuning_layout
from patches.map_switching.map_switching_cruise_free import CruiseFreeConfig
from patches.map_switching.map_switching_eeprom import EepromPersistenceConfig
from patches.rotational_idle.rotational_idle import Calibration as RotationalIdleCalibration
from tools.rom_builder import allocator, vqbh

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping
    from pathlib import Path

    from patches.can_telemetry import can_telemetry_layout
    from patches.core.layout import AddressRange
    from patches.launch_control import launch_control_layout
    from patches.live_tuning.live_tuning import LiveTuningConfig
    from patches.map_switching import map_switching_layout
    from patches.rotational_idle import rotational_idle_layout

AUTO_ROM = "auto"
ROM_SERIES = "sh7058_7mfkavn86"
CANONICAL_ROM = "JK08A"
SUPPORTED_ROMS = runtime_targets.SUPPORTED_ROMS
PROFILE_SCHEMA_VERSION = 5
MANIFEST_SCHEMA_VERSION = 6
TOOL_NAME = "patches/build_rom.py"
DISABLED_PROFILE_NAME = "disabled"
RUNTIME_MAGIC_HEADERS = (
    b"MSCF",
    b"MSPE",
    b"LCCF",
    b"CTCF",
    b"RICF",
    b"LTCF",
    b"TEL3",
    b"VQBH",
)

PROFILE_REQUIRED_ROOT_KEYS = frozenset(("schema_version", "rom", "name", "launch_control"))
PROFILE_OPTIONAL_ROOT_KEYS = frozenset(
    ("can_telemetry", "map_switching", "rotational_idle", "live_tuning")
)
MAP_SWITCHING_INTEGER_KEYS = (
    "cancel_hold_ticks",
    "age_limit_ticks",
    "app_min_valid",
    "app1_max_valid",
    "app2_max_valid",
    "app_diff_max",
    "app_release_max",
    "app_press_min",
    "menu_timeout_ticks",
    "debounce_ticks",
)
MAP_SWITCHING_EEPROM_KEYS = (
    "eeprom_persistence",
    "eeprom_write_delay_ticks",
    "eeprom_wip_timeout_ticks",
    "eeprom_max_retries",
)
MAP_SWITCHING_PROFILE_KEYS = frozenset(
    (
        "ascd_enabled",
        "cruise_free_enabled",
        "tach_allowed",
        "mil_enabled",
        *MAP_SWITCHING_INTEGER_KEYS,
        *MAP_SWITCHING_EEPROM_KEYS,
    )
)
LAUNCH_CONTROL_INTEGER_KEYS = (
    "coolant_min",
    "coolant_max",
    "speed_frame_age_limit",
    "stationary_max_speed",
    "rolling_min_speed",
    "rolling_max_speed",
    "min_rpm_native",
    "stationary_min_pedal",
    "rolling_min_pedal",
    "stationary_trim_band_native",
    "rpm_step_native",
    "live_rpm_min_native",
    "live_rpm_max_native",
    "target_speed_offset",
    "window_width",
    "window_top",
    "u_rate_limit",
    "integrator_limit",
    "abort_above",
    "abort_below",
    "stationary_timeout_ticks",
    "rolling_timeout_ticks",
    "rearm_ticks",
)
LAUNCH_CONTROL_SLOT_KEYS = (
    "stationary_rpm_native",
    "stationary_soft_width_native",
    "rolling_ki",
    "stationary_trim",
    "rolling_trim",
    "floor_command",
)
LAUNCH_CONTROL_PROFILE_KEYS = frozenset(
    (
        "stationary_enabled_maps",
        "rolling_enabled_maps",
        *LAUNCH_CONTROL_INTEGER_KEYS,
        *LAUNCH_CONTROL_SLOT_KEYS,
    )
)
TRIM_TABLE_ADDRESS = launch_control.TRIM_TABLE_ADDRESS
TRIM_AXIS_ADDRESS = launch_control.TRIM_AXIS_ADDRESS
TRIM_POINTS = launch_control.TRIM_POINTS
TELEMETRY_PROFILE_KEYS = frozenset(("enabled", "can_id", "tick_divisor"))
ROTATIONAL_IDLE_INTEGER_KEYS = (
    "q_max",
    "kp_q8",
    "ki_q8",
)
ROTATIONAL_IDLE_SLOT_KEYS = (
    "target_rpm_native",
    "air_add_native",
    "fixed_ign_cmd",
)
ROTATIONAL_IDLE_PROFILE_KEYS = frozenset(
    (
        "enabled_maps",
        *ROTATIONAL_IDLE_INTEGER_KEYS,
        *ROTATIONAL_IDLE_SLOT_KEYS,
    )
)
LIVE_TUNING_PROFILE_KEYS = frozenset(
    (
        "build_fingerprint",
        "session_key",
    )
)


class BuildError(ValueError):
    """Raised when ROM selection, composition, or artifact checks fail."""


@dataclass(frozen=True)
class SeriesContext:
    key: str
    canonical_rom: str
    members: tuple[str, ...]


@dataclass(frozen=True)
class _ValidatedRegistryState:
    contexts_by_rom: Mapping[str, SeriesContext]
    probe_signatures: Mapping[str, tuple[int, bytes]]


def _uses_standalone_live_tuning(rom_or_family: str) -> bool:
    key = str(rom_or_family).strip()
    if not key:
        return False
    upper = key.upper()
    lower = key.lower()
    lt_feature = registry.feature("live_tuning")
    for profile in rom_address_profiles.load_layout_registry().values():
        if profile.is_canonical_7mfk:
            continue
        if (
            upper in profile.roms or lower in (profile.layout_id, profile.family.lower())
        ) and lt_feature.supports_rom(profile.canonical_rom, profile=profile):
            layout = live_tuning_layout.load_layout(profile.canonical_rom)
            return bool(layout.standalone_can)
    return False


def default_live_tuning_for_scope(rom: str) -> LiveTuningConfig:
    """Return the canonical default Live Tuning config for ``rom`` or family."""
    if _uses_standalone_live_tuning(rom):
        return live_tuning.default_1me3b_config()
    return live_tuning.default_jk08a_config()


_default_live_tuning_for_scope = default_live_tuning_for_scope


def _make_live_tuning_for_scope(
    rom: str,
    *,
    build_fingerprint: int,
    session_key: int | None,
) -> LiveTuningConfig:
    """Build a Live Tuning config matching ``rom`` or family with overrides."""
    if _uses_standalone_live_tuning(rom):
        return live_tuning.default_1me3b_config(
            build_fingerprint=build_fingerprint,
            session_key=session_key,
        )
    return live_tuning.default_jk08a_config(
        build_fingerprint=build_fingerprint,
        session_key=session_key,
    )


@dataclass(frozen=True)
class Profile:
    name: str
    rom: str
    calibration: launch_control.Calibration
    telemetry: can_telemetry.Configuration
    source: str
    sha256: str | None
    map_switching: CruiseFreeConfig = field(default_factory=CruiseFreeConfig)
    map_switching_eeprom: EepromPersistenceConfig = field(default_factory=EepromPersistenceConfig)
    map_switching_explicit: bool = False
    map_switching_eeprom_explicit: bool = False
    rotational_idle: RotationalIdleCalibration = field(default_factory=RotationalIdleCalibration)
    rotational_idle_explicit: bool = False
    live_tuning: LiveTuningConfig | None = None
    live_tuning_explicit: bool = False

    def __post_init__(self) -> None:
        if self.live_tuning is None:
            object.__setattr__(self, "live_tuning", default_live_tuning_for_scope(self.rom))


@dataclass(frozen=True)
class BuildResult:
    data: bytes
    rom: str
    series: str
    detection: str
    profile: Profile
    configuration: bytes
    telemetry_configuration: bytes
    telemetry_mailbox_record: bytes
    source_sha256: str
    map_stage_sha256: str
    rolling_stage_sha256: str
    output_sha256: str
    output_md5: str
    source_checksums: rom_checksums.ChecksumValues
    output_checksums: rom_checksums.ChecksumValues
    changed_bytes: int
    permitted_write_bytes: int
    checksum_changed_bytes: int
    map_instruction_count: int
    rolling_instruction_count: int
    rolling_code_entry_count: int
    telemetry_instruction_count: int
    telemetry_code_entry_count: int
    diagnostic_count: int
    calibration_transfer: dict[str, object] | None = None
    rolling_efficiency: bytes = b""
    retained_checksum_calculations: tuple[tuple[str, int], ...] = ()
    map_switching_configuration: bytes = b""
    map_switching_eeprom_configuration: bytes = b""
    telemetry_stage_sha256: str = ""
    rotational_idle_configuration: bytes = b""
    rotational_idle_instruction_count: int = 0
    rotational_idle_code_entry_count: int = 0
    rotational_idle_diagnostic_count: int = 0
    rotational_idle_stage_sha256: str = ""
    live_tuning_configuration: bytes = b""
    live_tuning_instruction_count: int = 0
    live_tuning_code_entry_count: int = 0
    supersession: dict[str, object] | None = None
    features: tuple[str, ...] = ()
    header_anchor_addr: int | None = None
    vqbh_bytes: bytes = b""
    rolled_back: bool = False
    preserved_sections: tuple[str, ...] = ()


def sha256(data: bytes | bytearray) -> str:
    return hashlib.sha256(data).hexdigest()


def md5(data: bytes | bytearray) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def _family_members(row: dict[str, object]) -> tuple[str, ...]:
    raw = row.get("members", ())
    if not isinstance(raw, (list, tuple)):
        return ()
    return tuple(item for item in raw if isinstance(item, str))


@cache
def _validated_registry_state() -> _ValidatedRegistryState:
    """Validate the ROM family registry once and retain only metadata and probe slices."""
    try:
        images = rom_homology.load_images()
        _settings, families, relationships = rom_homology.load_homology()
        rom_homology.validate_families(images, families)
        rom_homology.validate_relationships(families, relationships)
        identity_model = layout_model.load_layout_model()
    except (rom_homology.HomologyError, layout_model.LayoutModelError) as error:
        raise BuildError(f"ROM family registry is invalid: {error}") from error

    layouts = rom_address_profiles.load_layout_registry()
    members_by_family: dict[str, tuple[str, ...]] = {}
    for item in layouts.values():
        existing = members_by_family.get(item.family, ())
        members_by_family[item.family] = (*existing, *item.roms)
    sorted_profile_members = {
        family_key: tuple(sorted(roms)) for family_key, roms in members_by_family.items()
    }

    contexts_by_family: dict[str, SeriesContext] = {}
    contexts_by_rom: dict[str, SeriesContext] = {}
    for rom in SUPPORTED_ROMS:
        try:
            profile = rom_address_profiles.profile_for_rom(rom)
            binding = identity_model.binding_for_rom(rom)
        except (rom_address_profiles.AddressProfileError, layout_model.LayoutModelError) as error:
            raise BuildError(f"ROM family registry has no runtime family for {rom}") from error

        family_key = profile.family
        family = families.get(family_key)
        if not isinstance(family, dict):
            raise BuildError(f"ROM family registry has no runtime family for {rom}")
        members = _family_members(family)
        canonical = family.get("canonical")
        if not isinstance(canonical, str) or any(
            (
                binding.family != family_key,
                binding.code_layout_id != profile.layout_id,
                family.get("mcu") != profile.mcu,
                family.get("flash_size") != profile.rom_size,
                tuple(sorted(members)) != sorted_profile_members[family_key],
                canonical not in members,
            )
        ):
            raise BuildError("ROM family registry differs from the locked builder contract")

        context = contexts_by_family.get(family_key)
        if context is None:
            context = SeriesContext(
                key=family_key,
                canonical_rom=canonical,
                members=members,
            )
            contexts_by_family[family_key] = context
        contexts_by_rom[rom] = context

    start = map_switching.COMPATIBLE_IDENTITY_START
    end = map_switching.COMPATIBLE_IDENTITY_END
    probe_signatures = {
        rom: (len(images[rom].data), images[rom].data[start:end]) for rom in SUPPORTED_ROMS
    }
    return _ValidatedRegistryState(
        contexts_by_rom=contexts_by_rom,
        probe_signatures=probe_signatures,
    )


def _series_context(rom: str = CANONICAL_ROM) -> SeriesContext:
    """Return the validated runtime family metadata for one exact ROM."""
    state = _validated_registry_state()
    upper = str(rom).upper()
    context = state.contexts_by_rom.get(upper)
    if context is None:
        raise BuildError(f"ROM family registry has no runtime family for {upper}")
    return context


def _require_exact_keys(
    table: object,
    expected: Iterable[str],
    context: str,
) -> dict[str, object]:
    if not isinstance(table, dict):
        raise BuildError(f"{context}: expected a TOML table")
    actual = set(table)
    expected_set = set(expected)
    if actual != expected_set:
        missing = sorted(expected_set - actual)
        extra = sorted(actual - expected_set)
        raise BuildError(f"{context}: fields differ; missing={missing}; extra={extra}")
    result: dict[str, object] = {key: value for key, value in table.items() if isinstance(key, str)}
    return result


def efficiency_table(image: bytes | bytearray) -> launch_control.EfficiencyTable:
    """Return the derived efficiency table E of ``image``: E[0] = 1000 and
    E[z] = (256 - F(z)) * 1000 // 256 for every applied trim z = 1..40."""
    try:
        return launch_control.efficiency_table(image)
    except ValueError as error:
        raise BuildError(f"derived trim efficiency table is invalid: {error}") from error


def write_efficiency_table(
    data: bytearray,
    layout: launch_control_layout.Layout,
    image: bytes | bytearray | None = None,
) -> frozenset[int]:
    """Write E derived from F of ``image`` (default ``data``) into the
    efficiency span of ``layout`` and return the written offsets."""
    span = layout.efficiency
    data[span.start : span.end] = efficiency_table(data if image is None else image).to_bytes()
    return frozenset(range(span.start, span.end))


def _slot_values(
    values: dict[str, object],
    key: str,
    path: Path | str,
    default: int = 0,
) -> tuple[int, ...]:
    value = values.get(key, default)
    if isinstance(value, list):
        if len(value) != launch_control.SLOT_COUNT:
            raise BuildError(f"{path}: {key} must hold {launch_control.SLOT_COUNT} values")
        return tuple(_require_integer(item, key) for item in value)
    return (_require_integer(value, key),) * launch_control.SLOT_COUNT


def _parse_enabled_maps(raw_list: object, field_name: str, path: Path | str) -> int:
    if not isinstance(raw_list, list) or any(type(item) is not int for item in raw_list):
        raise BuildError(f"{path}: {field_name} must be an integer array")
    items = [item for item in raw_list if isinstance(item, int)]
    if len(items) != len(set(items)):
        raise BuildError(f"{path}: {field_name} contains duplicates")
    if any(item < 1 or item > launch_control.SLOT_COUNT for item in items):
        raise BuildError(f"{path}: {field_name} values must be in 1..5")
    return sum(1 << (item - 1) for item in items)


def _require_integer(value: object, context: str) -> int:
    if not isinstance(value, int) or type(value) is not int:
        raise BuildError(f"{context}: expected an integer")
    return value


def builtin_profile(rom: str = ROM_SERIES) -> Profile:
    """Return the built-in profile with Launch Control disabled on all maps."""
    return Profile(
        name=DISABLED_PROFILE_NAME,
        rom=rom,
        calibration=launch_control.Calibration(),
        telemetry=can_telemetry.default_configuration(),
        source="builtin",
        sha256=None,
    )


def _range_offsets(ranges: Iterable[AddressRange]) -> set[int]:
    return set(chain.from_iterable(range(item.start, item.end) for item in ranges))


def _component_ranges(
    map_layout: map_switching_layout.Layout,
    launch_layout: launch_control_layout.Layout | None,
    telemetry_layout: can_telemetry_layout.Layout | None = None,
    ri_layout: rotational_idle_layout.Layout | None = None,
    lt_layout: live_tuning_layout.Layout | None = None,
) -> tuple[AddressRange, ...]:
    layouts = {
        "map_switching": map_layout,
        "launch_control": launch_layout,
        "can_telemetry": telemetry_layout,
        "rotational_idle": ri_layout,
        "live_tuning": lt_layout,
    }
    return tuple(
        chain.from_iterable(
            desc.composition_write_ranges(layouts[desc.key])
            for desc in registry.FEATURES
            if layouts[desc.key] is not None
        )
    )


def _component_offsets(  # noqa: PLR0913
    map_layout: map_switching_layout.Layout,
    launch_layout: launch_control_layout.Layout | None,
    telemetry_layout: can_telemetry_layout.Layout | None = None,
    checksum_layout: rom_checksums.ChecksumLayout | None = None,
    *,
    ri_layout: rotational_idle_layout.Layout | None = None,
    lt_layout: live_tuning_layout.Layout | None = None,
    extra_ranges: Iterable[AddressRange] = (),
) -> set[int]:
    checksum_layout = checksum_layout or canonical_checksums.LAYOUT
    result = _range_offsets(
        (
            *_component_ranges(map_layout, launch_layout, telemetry_layout, ri_layout, lt_layout),
            *extra_ranges,
        )
    )
    overlap = result & set(rom_checksums.checksum_byte_offsets(checksum_layout))
    if overlap:
        raise BuildError(f"component write set overlaps checksum field at {min(overlap):#x}")
    return result


def _require_disjoint_intervals(
    intervals: Iterable[allocator.AddressInterval],
    context: str,
) -> None:
    ordered = sorted(intervals, key=lambda item: (item.start, item.end))
    for left, right in pairwise(ordered):
        if left.overlaps(right):
            raise BuildError(f"{context}: {left.label} overlaps {right.label}")


def _validate_canonical_ram_spans(
    prof: rom_address_profiles.AddressProfile,
    layouts: Mapping[str, Any],
) -> tuple[allocator.AddressInterval, ...]:
    try:
        carved_ram = allocator.carve_intervals(prof.free_ram_windows, space="ram")
    except allocator.AllocationError as error:
        raise BuildError(f"7mfk free_ram_windows invalid: {error}") from error
    active_ram: list[allocator.AddressInterval] = []
    future_ram: list[allocator.AddressInterval] = []
    for desc in registry.FEATURES:
        feature_layout = layouts[desc.key]
        spans = desc.active_ram_spans(feature_layout)
        if not spans:
            raise BuildError(f"{desc.key}: feature declares no active RAM spans")
        for idx, span in enumerate(spans):
            active_ram.append(
                allocator.AddressInterval(span.start, span.end, f"{desc.key}.active_ram[{idx}]")
            )
        future = desc.future_ram_span(feature_layout)
        if future is not None:
            future_ram.append(
                allocator.AddressInterval(future.start, future.end, f"{desc.key}.future_ram")
            )
    _require_disjoint_intervals(active_ram, "active RAM")
    _require_disjoint_intervals((*active_ram, *future_ram), "all RAM")
    for span in (*active_ram, *future_ram):
        if not any(window.contains(span) for _name, window in carved_ram):
            raise BuildError(
                f"{span.label} [{span.start:#010x}..{span.end:#010x}) "
                "lies outside 7mfk free_ram_windows"
            )
    return tuple(active_ram)


def _collect_canonical_rom_spans(
    layouts: Mapping[str, Any],
) -> tuple[list[allocator.AddressInterval], list[allocator.AddressInterval]]:
    writes: list[allocator.AddressInterval] = []
    future_rom: list[allocator.AddressInterval] = []
    for desc in registry.FEATURES:
        feature_layout = layouts[desc.key]
        for write in desc.composition_write_ranges(feature_layout):
            if write.start < allocator.MIN_PATCH_FLASH_ADDR:
                raise BuildError(
                    f"{desc.key}.{write.key}: ROM write {write.start:#08x} falls below "
                    f"minimum CAN-flashable address {allocator.MIN_PATCH_FLASH_ADDR:#08x}"
                )
            writes.append(
                allocator.AddressInterval(write.start, write.end, f"{desc.key}.{write.key}")
            )
        reserved = desc.future_rom_span(feature_layout)
        if reserved is not None:
            future_rom.append(
                allocator.AddressInterval(reserved.start, reserved.end, f"{desc.key}.future_rom")
            )
    return writes, future_rom


def _validate_canonical_rom_spans(
    prof: rom_address_profiles.AddressProfile,
    layouts: Mapping[str, Any],
) -> None:
    try:
        carved_rom = allocator.carve_intervals(
            prof.free_rom_windows,
            space="flash",
            flash_size=prof.rom_size,
        )
    except allocator.AllocationError as error:
        raise BuildError(f"7mfk free_rom_windows invalid: {error}") from error
    anchor_slot = allocator.AddressInterval(
        prof.header_anchor_addr,
        prof.header_anchor_addr + vqbh.VQBH_SLOT_SIZE,
        "header_anchor",
    )
    writes, future_rom = _collect_canonical_rom_spans(layouts)
    _require_disjoint_intervals(future_rom, "future ROM")
    checksum_offsets = set(canonical_checksums.checksum_byte_offsets())
    for reserve in future_rom:
        if not any(window.contains(reserve) for _name, window in carved_rom):
            raise BuildError(
                f"{reserve.label} [{reserve.start:#08x}..{reserve.end:#08x}) "
                "lies outside 7mfk free_rom_windows"
            )
        if reserve.overlaps(anchor_slot):
            raise BuildError(f"{reserve.label}: ROM reserve overlaps VQBH anchor slot")
        for write in writes:
            if reserve.overlaps(write):
                raise BuildError(
                    f"{reserve.label}: ROM reserve overlaps active write {write.label}"
                )
        if checksum_offsets & set(range(reserve.start, reserve.end)):
            raise BuildError(f"{reserve.label}: ROM reserve overlaps a checksum")


def validate_canonical_runtime_allocations(
    *,
    profile: rom_address_profiles.AddressProfile | None = None,
    feature_layouts: Mapping[str, Any] | None = None,
) -> tuple[allocator.AddressInterval, ...]:
    """Validate 7mfk cross-feature RAM disjointness, N-window bounds, and Flash invariants."""
    prof = (
        profile
        if profile is not None
        else rom_address_profiles.profile_for_layout(runtime_targets.CANONICAL_LAYOUT)
    )
    layouts: dict[str, Any] = (
        dict(feature_layouts)
        if feature_layouts is not None
        else {desc.key: desc.load_layout() for desc in registry.FEATURES}
    )
    active_ram = _validate_canonical_ram_spans(prof, layouts)
    _validate_canonical_rom_spans(prof, layouts)
    return active_ram


def _require_stock(
    source: bytes,
    source_name: str,
    target: runtime_targets.RuntimeTarget,
) -> rom_checksums.ChecksumVerification:
    """Require the registered stock image of ``target`` and return the
    verification of its checksums."""
    if target.layout_id == runtime_targets.CANONICAL_LAYOUT:
        validate_canonical_runtime_allocations()
    if source != target.stock_image.data:
        raise BuildError(
            f"{source_name}: input is not the registered {target.rom} stock "
            f"image (SHA-256 {sha256(source)}); build from the stock image "
            "and move calibration with make rom-extract and make rom-calibrate"
        )
    try:
        return rom_checksums.require_valid(source, target.checksum_layout, source_name)
    except rom_checksums.ChecksumError as error:
        raise BuildError(str(error)) from error


def _probe_rom(source: bytes, expected_len: int, expected_identity: bytes) -> bool:
    if len(source) != expected_len:
        return False
    start = map_switching.COMPATIBLE_IDENTITY_START
    end = map_switching.COMPATIBLE_IDENTITY_END
    return source[start:end] == expected_identity


def _rom_probes() -> dict[str, Callable[[bytes], bool]]:
    """Return the immutable-byte probe registry."""
    signatures = _validated_registry_state().probe_signatures
    return {
        rom: (
            lambda source, expected_len=expected_len, expected_identity=expected_identity: (
                _probe_rom(source, expected_len, expected_identity)
            )
        )
        for rom, (expected_len, expected_identity) in signatures.items()
    }


def select_rom(source: bytes | bytearray, selector: str = AUTO_ROM) -> tuple[str, str]:
    """Return ``(ROM, detection mode)`` after immutable-byte selection."""
    source = bytes(source)
    requested = str(selector).strip()
    probes = _rom_probes()
    if tuple(probes) != SUPPORTED_ROMS:
        raise BuildError("internal ROM probe registry differs from support list")
    if requested.lower() == AUTO_ROM:
        try:
            matches = [rom for rom, probe in probes.items() if probe(source)]
        except (OSError, ValueError) as error:
            raise BuildError(f"ROM series detection failed: {error}") from error
        if not matches:
            raise BuildError(
                "ROM identity could not be detected from immutable image bytes; "
                f"supported ROMs: {', '.join(SUPPORTED_ROMS)}"
            )
        if len(matches) != 1:
            raise BuildError(f"ROM series detection is ambiguous: {', '.join(matches)}")
        return matches[0], AUTO_ROM

    selected = requested.upper()
    if selected not in SUPPORTED_ROMS:
        raise BuildError(
            f"unsupported ROM selector {selector!r}; supported ROMs: {', '.join(SUPPORTED_ROMS)}"
        )
    return selected, "explicit"


def _validate_preservation(
    source: bytes,
    output: bytes,
    component_offsets: set[int] | frozenset[int],
    checksum_layout: rom_checksums.ChecksumLayout | None = None,
) -> tuple[int, int, int]:
    checksum_layout = checksum_layout or canonical_checksums.LAYOUT
    checksum_offsets = set(rom_checksums.checksum_byte_offsets(checksum_layout))
    permitted = component_offsets | checksum_offsets
    changed = byte_diff.diff_offsets(source, output)
    outside = changed - permitted
    if outside:
        raise BuildError(f"final image changes undeclared input byte at {min(outside):#x}")
    return len(changed), len(permitted), len(changed & checksum_offsets)
