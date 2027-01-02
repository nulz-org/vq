"""Private in-memory roundtrip rebuild verification for built ROM images."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from romcore import rom_checksums

from patches import (
    apply_calibration,
    build_rom,
    byte_diff,
    extract_calibration,
    runtime_targets,
)
from patches.can_telemetry import can_telemetry
from patches.launch_control import launch_control
from patches.map_switching import map_switching_cruise_free, map_switching_eeprom
from patches.rotational_idle import rotational_idle


class RoundtripError(Exception):
    """The image fails in-memory roundtrip rebuild verification."""


@dataclass(frozen=True)
class RoundtripReport:
    rom: str
    sha256: str
    stock_sha256: str
    runtime: str
    calibration_bytes: int


def rebuild_image(
    stock: bytes,
    target: runtime_targets.RuntimeTarget,
    extraction: extract_calibration.Extraction,
) -> tuple[bytes, str]:
    """Rebuild an image from stock and extracted calibration/settings."""
    calibration = extraction.calibration
    states = dict(calibration.source)
    if states["map_switching"] == extract_calibration.ABSENT:
        data = bytearray(stock)
        for element in calibration.elements:
            data[element.address : element.end] = element.data
        return bytes(rom_checksums.recalculate(data, target.checksum_layout)), "absent"
    telemetry_default_active = (
        target.telemetry_layout is not None and not target.has_standalone_live_tuning
    )
    valid_telemetry = (
        ("current",) if telemetry_default_active else ("current", extract_calibration.ABSENT)
    )
    if states["rolling_launch"] not in ("current", extract_calibration.ABSENT) or (
        states["can_telemetry"] not in valid_telemetry
    ):
        raise RoundtripError(
            "image carries a historical runtime endpoint "
            f"(Launch Control {states['rolling_launch']}, CAN telemetry "
            f"{states['can_telemetry']}); rebuild it at HEAD"
        )
    if target.live_tuning_layout is not None and extraction.live_tuning is None:
        raise RoundtripError(
            "image carries a historical runtime endpoint (Live Tuning absent); rebuild it at HEAD"
        )
    profile = build_rom.Profile(
        name="image settings",
        rom=target.rom,
        calibration=extraction.rolling or launch_control.Calibration(),
        telemetry=extraction.telemetry or can_telemetry.Configuration(),
        source="image",
        sha256=None,
        map_switching=(extraction.map_switching or map_switching_cruise_free.CruiseFreeConfig()),
        map_switching_eeprom=(
            extraction.map_switching_eeprom or map_switching_eeprom.EepromPersistenceConfig()
        ),
        rotational_idle=(extraction.rotational_idle or rotational_idle.Calibration()),
        live_tuning=(extraction.live_tuning or build_rom.default_live_tuning_for_scope(target.rom)),
    )
    try:
        fresh = build_rom.build_image(
            stock, rom=target.rom, profile=profile, source_name=f"{target.rom} stock"
        )
        rebuilt = apply_calibration.apply(fresh.data, calibration, source_name="rebuilt image").data
    except (build_rom.BuildError, apply_calibration.ApplicationError) as error:
        raise RoundtripError(
            f"image does not rebuild from the {target.rom} stock image: {error}"
        ) from error
    return rebuilt, "current"


def require_hold_actuator(
    target: runtime_targets.RuntimeTarget,
    extraction: extract_calibration.Extraction,
) -> None:
    """Launch Control LCCF v1 always ships with its active spark-cut actuator."""
    layout = target.launch_control_layout
    calibration = extraction.rolling
    if layout is None or layout.hold_actuator or calibration is None:
        return
    if calibration.stationary_enable_mask == 0 and calibration.rolling_enable_mask == 0:
        return
    raise RoundtripError("Launch Control enables maps, but the target layout has no hold actuator")


def require_trim_efficiency(
    data: bytes,
    target: runtime_targets.RuntimeTarget,
    extraction: extract_calibration.Extraction,
) -> None:
    """Refuse an efficiency table that differs from F of the image."""
    layout = target.launch_control_layout
    if extraction.rolling is None or layout is None:
        return
    try:
        expected = build_rom.efficiency_table(data).to_bytes()
    except build_rom.BuildError as error:
        raise RoundtripError(str(error)) from error
    span = layout.efficiency
    if data[span.start : span.end] != expected:
        raise RoundtripError(
            "Launch Control trim efficiency table differs from the F table of "
            "the image; run uv run python -m patches.build_rom INPUT "
            "--refresh-launch-control --output OUTPUT"
        )


def verify_roundtrip(data: bytes | bytearray, rom: str) -> RoundtripReport:
    """Return the report of an image that rebuilds byte for byte at HEAD."""
    data = bytes(data)
    try:
        detected, _detection = build_rom.select_rom(data)
    except build_rom.BuildError as error:
        raise RoundtripError(str(error)) from error
    if detected != rom:
        raise RoundtripError(f"image identity is {detected}, not {rom}")
    try:
        extraction = extract_calibration.extract(data, rom=rom, source_name="image")
    except extract_calibration.ExtractionError as error:
        raise RoundtripError(
            f"{error}; for editor changes to Launch Control, run "
            "uv run python -m patches.build_rom INPUT --refresh-launch-control --output OUTPUT"
        ) from error
    if extraction.unexpressed:
        raise RoundtripError(
            "image carries runtime settings that the current profile cannot express"
        )
    target = runtime_targets.load_runtime_target(rom)
    require_hold_actuator(target, extraction)
    require_trim_efficiency(data, target, extraction)
    rebuilt, runtime = rebuild_image(target.stock_image.data, target, extraction)
    if rebuilt != data:
        offset = byte_diff.first_diff_offset(data, rebuilt)
        detail = f" at {offset:#x}" if offset is not None else ""
        raise RoundtripError(f"image differs from its rebuild{detail}")
    return RoundtripReport(
        rom=rom,
        sha256=hashlib.sha256(data).hexdigest(),
        stock_sha256=extraction.calibration.stock_sha256,
        runtime=runtime,
        calibration_bytes=sum(len(element.data) for element in extraction.calibration.elements),
    )
