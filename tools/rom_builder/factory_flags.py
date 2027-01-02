"""Layer-0 stdlib-only factory configuration option-byte decoder and validator.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/factory_flags.py``.
Contains zero runtime imports from ``tools.*``, ``romcore``, ``patches``,
``kb``, or third-party packages, and remains ``python -I -S`` compatible.

Decodes silicon-verified Hitachi SH7058 / SH7059 calibration option bytes
directly from ROM image bytes:
- ``vehicle_global_feature_option_flags`` (AT / MT)
- ``drivetrain_vdc_and_etc_option_flags`` (2WD / 4WD + VDC)
- ``cruise_control_switch`` (None / ASCD / Early ICC / Modern ICC)
- ``knock_sensor_config`` (Single-bank VQ25HR vs Dual-bank VQ35HR / VQ37VHR)
- ``obd_monitor_config`` (OBD-II / CARB, EOBD / Mode 07, Basic OBD)
- ``asl_option_flags`` + ``asl_companion_flags`` (optional, 21/34 layouts)
- ``syncrev_option_flags`` + ``syncrev_cruise_companion`` (optional, 17/34 layouts)
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from .errors import RomBuilderError

FACTORY_CONFIG_CAL_MIN = 0x008200
FACTORY_CONFIG_CAL_MAX = 0x020000

FACTORY_CONFIG_REQUIRED_FIELDS: tuple[str, ...] = (
    "vehicle_global_feature_option_flags",
    "drivetrain_vdc_and_etc_option_flags",
    "cruise_control_switch",
    "knock_sensor_config",
    "obd_monitor_config",
)
FACTORY_CONFIG_OPTIONAL_FIELDS: tuple[str, ...] = (
    "asl_option_flags",
    "asl_companion_flags",
    "syncrev_option_flags",
    "syncrev_cruise_companion",
)
FACTORY_CONFIG_ALLOWED_FIELDS: frozenset[str] = frozenset(
    (*FACTORY_CONFIG_REQUIRED_FIELDS, *FACTORY_CONFIG_OPTIONAL_FIELDS)
)

STOCK_AT_MT_BYTES: frozenset[int] = frozenset({0x18, 0x80})
STOCK_DRIVETRAIN_VDC_BYTES: frozenset[int] = frozenset({0x00, 0x23, 0x63})
STOCK_CRUISE_BYTES: frozenset[int] = frozenset({0x00, 0x2B, 0x3B, 0x49})
STOCK_KNOCK_CONFIG_BYTES: frozenset[int] = frozenset({0x82, 0x8A, 0xBA})
STOCK_OBD_CONFIG_BYTES: frozenset[int] = frozenset({0x28, 0x2A, 0xAE})

_EMPTY_MAP: Mapping[str, Any] = MappingProxyType({})


def _empty_map() -> Mapping[str, Any]:
    return _EMPTY_MAP


def _validate_cal_addr(value: object, label: str) -> int:
    if type(value) is not int:
        raise RomBuilderError(f"{label} must be an integer, got {type(value).__name__}")
    if not (FACTORY_CONFIG_CAL_MIN <= value < FACTORY_CONFIG_CAL_MAX):
        raise RomBuilderError(
            f"{label}: calibration address {value:#x} outside "
            f"[{FACTORY_CONFIG_CAL_MIN:#x}..{FACTORY_CONFIG_CAL_MAX:#x})"
        )
    return value


@dataclass(frozen=True)
class FactoryFlagAddresses:
    """Verified calibration option-byte addresses for one Hitachi ECM code layout."""

    vehicle_global_feature_option_flags: int
    drivetrain_vdc_and_etc_option_flags: int
    cruise_control_switch: int
    knock_sensor_config: int
    obd_monitor_config: int
    asl_option_flags: int | None = None
    asl_companion_flags: int | None = None
    syncrev_option_flags: int | None = None
    syncrev_cruise_companion: int | None = None

    def __post_init__(self) -> None:
        for req_name in FACTORY_CONFIG_REQUIRED_FIELDS:
            _validate_cal_addr(getattr(self, req_name), f"FactoryFlagAddresses.{req_name}")
        for opt_name in FACTORY_CONFIG_OPTIONAL_FIELDS:
            val = getattr(self, opt_name)
            if val is not None:
                _validate_cal_addr(val, f"FactoryFlagAddresses.{opt_name}")
        if (self.asl_option_flags is None) != (self.asl_companion_flags is None):
            raise RomBuilderError(
                "FactoryFlagAddresses: asl_option_flags and asl_companion_flags must be paired"
            )
        if (self.syncrev_option_flags is None) != (self.syncrev_cruise_companion is None):
            raise RomBuilderError(
                "FactoryFlagAddresses: syncrev_option_flags and syncrev_cruise_companion "
                "must be paired"
            )

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        label: str = "factory_config_addresses",
    ) -> FactoryFlagAddresses:
        if not isinstance(raw, Mapping):
            raise RomBuilderError(f"{label} must be a JSON object")
        extra = set(raw) - FACTORY_CONFIG_ALLOWED_FIELDS
        if extra:
            raise RomBuilderError(f"{label}: unexpected field(s) {sorted(extra)!r}")
        missing = [k for k in FACTORY_CONFIG_REQUIRED_FIELDS if k not in raw]
        if missing:
            raise RomBuilderError(f"{label}: missing required field(s) {missing!r}")
        if ("asl_option_flags" in raw) != ("asl_companion_flags" in raw):
            raise RomBuilderError(
                f"{label}: asl_option_flags and asl_companion_flags must be paired"
            )
        if ("syncrev_option_flags" in raw) != ("syncrev_cruise_companion" in raw):
            raise RomBuilderError(
                f"{label}: syncrev_option_flags and syncrev_cruise_companion must be paired"
            )
        parsed: dict[str, int] = {}
        for field_name in FACTORY_CONFIG_REQUIRED_FIELDS:
            parsed[field_name] = _validate_cal_addr(raw[field_name], f"{label}.{field_name}")
        for field_name in FACTORY_CONFIG_OPTIONAL_FIELDS:
            if field_name in raw and raw[field_name] is not None:
                parsed[field_name] = _validate_cal_addr(raw[field_name], f"{label}.{field_name}")
        return cls(**parsed)

    def to_dict(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for field_name in (*FACTORY_CONFIG_REQUIRED_FIELDS, *FACTORY_CONFIG_OPTIONAL_FIELDS):
            val = getattr(self, field_name)
            if val is not None:
                out[field_name] = val
        return out

    @property
    def max_address(self) -> int:
        return max(self.to_dict().values())


@dataclass(frozen=True)
class DecodedFactoryFlag:
    """One factory configuration flag decoded directly from ROM bytes."""

    key: str
    label: str
    value: str
    enabled: bool | None = None
    summary: str = ""
    address: int | None = None
    raw_value: int | None = None
    source: str = "image_bytes"
    details: Mapping[str, Any] = field(default_factory=_empty_map)


@dataclass(frozen=True)
class DecodedFactoryConfig:
    """Complete live-decoded factory option profile for one Hitachi ECM ROM image."""

    transmission: str
    drivetrain: str
    vdc_enabled: bool
    cruise: str
    knock_dual_bank: bool
    knock_sensor: str
    obd: str
    asl_enabled: bool | None
    syncrev_enabled: bool | None
    raw_bytes: Mapping[str, int]
    addresses: FactoryFlagAddresses
    flags: tuple[DecodedFactoryFlag, ...]
    all_flags: tuple[DecodedFactoryFlag, ...]


def validate_factory_config_layouts(
    raw: object,
    *,
    label: str = "factory_config_layouts",
) -> dict[str, dict[str, int]]:
    """Fail-closed validation for ``factory_config_layouts`` in ``patch-pack``."""
    if not isinstance(raw, Mapping) or not raw:
        raise RomBuilderError(f"{label} must be a non-empty JSON object")
    validated: dict[str, dict[str, int]] = {}
    for raw_lid, raw_entry in raw.items():
        if not isinstance(raw_lid, str) or not raw_lid.strip():
            raise RomBuilderError(f"{label}: layout id must be a non-empty string")
        lid = raw_lid.strip()
        if lid != lid.lower():
            raise RomBuilderError(f"{label}: layout id {raw_lid!r} must be lowercase")
        addrs = FactoryFlagAddresses.from_mapping(raw_entry, label=f"{label}[{lid}]")
        validated[lid] = addrs.to_dict()
    return validated


def _decode_transmission(addr: int, raw: int) -> tuple[str, DecodedFactoryFlag]:
    if raw == 0x18:
        value, summary, details = "AT", "AT", _EMPTY_MAP
    elif raw == 0x80:
        value, summary, details = "MT", "MT", _EMPTY_MAP
    elif (raw & 0x80) and not (raw & 0x18):
        value = "MT"
        summary = f"MT (0x{raw:02X})"
        details = MappingProxyType({"non_stock": True})
    elif (raw & 0x18) and not (raw & 0x80):
        value = "AT"
        summary = f"AT (0x{raw:02X})"
        details = MappingProxyType({"non_stock": True})
    else:
        value = f"Custom (0x{raw:02X})"
        summary = f"Trans: 0x{raw:02X}"
        details = MappingProxyType({"non_stock": True})
    return (
        value,
        DecodedFactoryFlag(
            key="transmission",
            label="Transmission",
            value=value,
            summary=summary,
            address=addr,
            raw_value=raw,
            details=details,
        ),
    )


def _decode_drivetrain_and_vdc(
    addr: int, raw: int
) -> tuple[str, bool, DecodedFactoryFlag, DecodedFactoryFlag]:
    is_4wd = bool(raw & 0x40)
    vdc = bool(raw & 0x20)
    drivetrain = "4WD" if is_4wd else "2WD"
    details = (
        MappingProxyType({"non_stock": True})
        if raw not in STOCK_DRIVETRAIN_VDC_BYTES
        else _EMPTY_MAP
    )
    drv_flag = DecodedFactoryFlag(
        key="drivetrain",
        label="Drivetrain",
        value=drivetrain,
        summary=drivetrain,
        address=addr,
        raw_value=raw,
        details=details,
    )
    vdc_flag = DecodedFactoryFlag(
        key="stability_control",
        label="Stability Control",
        value="VDC" if vdc else "Disabled",
        enabled=vdc,
        summary="VDC" if vdc else "No VDC",
        address=addr,
        raw_value=raw,
        details=details,
    )
    return drivetrain, vdc, drv_flag, vdc_flag


def _decode_cruise(addr: int, raw: int) -> tuple[str, DecodedFactoryFlag]:
    if raw == 0x00:
        value, enabled, summary, details = "None", False, "Cruise: None", _EMPTY_MAP
    elif raw == 0x49:
        value, enabled, summary, details = "ASCD", True, "ASCD", _EMPTY_MAP
    elif raw == 0x2B:
        value, enabled, summary, details = "Early ICC", True, "Early ICC", _EMPTY_MAP
    elif raw == 0x3B:
        value, enabled, summary, details = "Modern ICC", True, "Modern ICC", _EMPTY_MAP
    elif (raw & 0x01) == 0:
        value, enabled = "None", False
        summary = f"Cruise: None (0x{raw:02X})"
        details = MappingProxyType({"non_stock": True})
    elif (raw & 0x02) != 0:
        value, enabled = "ICC", True
        summary = f"ICC (0x{raw:02X})"
        details = MappingProxyType({"non_stock": True})
    else:
        value, enabled = "ASCD", True
        summary = f"ASCD (0x{raw:02X})"
        details = MappingProxyType({"non_stock": True})
    return (
        value,
        DecodedFactoryFlag(
            key="cruise",
            label="Cruise",
            value=value,
            enabled=enabled,
            summary=summary,
            address=addr,
            raw_value=raw,
            details=details,
        ),
    )


def _decode_knock(addr: int, raw: int) -> tuple[bool, str, DecodedFactoryFlag]:
    dual = bool(raw & 0x08)
    value = "Dual-bank" if dual else "Single-bank"
    summary = "Dual-bank Knock" if dual else "Single-bank Knock"
    details = (
        MappingProxyType({"non_stock": True}) if raw not in STOCK_KNOCK_CONFIG_BYTES else _EMPTY_MAP
    )
    return (
        dual,
        value,
        DecodedFactoryFlag(
            key="knock_sensor",
            label="Knock Sensor",
            value=value,
            enabled=dual,
            summary=summary,
            address=addr,
            raw_value=raw,
            details=details,
        ),
    )


def _decode_obd(addr: int, raw: int) -> tuple[str, DecodedFactoryFlag]:
    mode_bits = raw & 0x86
    non_stock = raw not in STOCK_OBD_CONFIG_BYTES
    if mode_bits == 0x86:
        value = "OBD-II / CARB"
        details = MappingProxyType({"non_stock": True}) if non_stock else _EMPTY_MAP
    elif mode_bits == 0x02:
        value = "EOBD / Mode 07"
        details = MappingProxyType({"non_stock": True}) if non_stock else _EMPTY_MAP
    elif mode_bits == 0x00:
        value = "Basic OBD"
        details = MappingProxyType({"non_stock": True}) if non_stock else _EMPTY_MAP
    else:
        value = f"Custom OBD (0x{raw:02X})"
        details = MappingProxyType(
            {
                "non_stock": True,
                "carb_evap_bit7": bool(raw & 0x80),
                "carb_mode07_bit2": bool(raw & 0x04),
                "eobd_mode07_bit1": bool(raw & 0x02),
            }
        )
    return (
        value,
        DecodedFactoryFlag(
            key="obd",
            label="OBD",
            value=value,
            summary=value,
            address=addr,
            raw_value=raw,
            details=details,
        ),
    )


def _decode_asl(
    opt_addr: int,
    opt_raw: int,
    comp_addr: int,
    comp_raw: int,
) -> tuple[bool | None, bool, DecodedFactoryFlag]:
    primary_on = bool(opt_raw & 0x01)
    comp_on = comp_raw != 0
    consistent = primary_on == comp_on
    details_dict: dict[str, Any] = {
        "companion_address": comp_addr,
        "companion_raw_value": comp_raw,
    }
    if consistent:
        enabled: bool | None = primary_on
        value = "Enabled" if primary_on else "Disabled"
        summary = "ASL" if primary_on else "ASL: Off"
    else:
        enabled = None
        details_dict["mismatch"] = True
        value = f"Custom (0x{opt_raw:02X}/0x{comp_raw:02X})"
        summary = f"ASL: Custom (0x{opt_raw:02X}/0x{comp_raw:02X})"
    flag = DecodedFactoryFlag(
        key="asl",
        label="Speed Limiter",
        value=value,
        enabled=enabled,
        summary=summary,
        address=opt_addr,
        raw_value=opt_raw,
        details=MappingProxyType(details_dict),
    )
    return enabled, consistent, flag


def _decode_syncrev(
    opt_addr: int,
    opt_raw: int,
    comp_addr: int,
    comp_raw: int,
) -> tuple[bool | None, bool, DecodedFactoryFlag]:
    primary_bits = opt_raw & 0x09
    primary_on = primary_bits == 0x09
    primary_off = primary_bits == 0x00
    comp_on = bool(comp_raw & 0x01)
    consistent = (primary_on and comp_on) or (primary_off and not comp_on)
    details_dict: dict[str, Any] = {
        "companion_address": comp_addr,
        "companion_raw_value": comp_raw,
    }
    if consistent:
        enabled: bool | None = primary_on
        value = "Enabled" if primary_on else "Disabled"
        summary = "SynchroRev" if primary_on else "SynchroRev: Off"
    else:
        enabled = None
        details_dict["mismatch"] = True
        value = f"Custom (0x{opt_raw:02X}/0x{comp_raw:02X})"
        summary = f"SynchroRev: Custom (0x{opt_raw:02X}/0x{comp_raw:02X})"
    flag = DecodedFactoryFlag(
        key="syncrev",
        label="SynchroRev Match",
        value=value,
        enabled=enabled,
        summary=summary,
        address=opt_addr,
        raw_value=opt_raw,
        details=MappingProxyType(details_dict),
    )
    return enabled, consistent, flag


def decode_factory_config(
    image: bytes | bytearray,
    addresses: Mapping[str, Any] | FactoryFlagAddresses,
) -> DecodedFactoryConfig:
    """Decode silicon-verified factory configuration bits directly from ``image`` bytes."""
    addrs = (
        addresses
        if isinstance(addresses, FactoryFlagAddresses)
        else FactoryFlagAddresses.from_mapping(addresses)
    )
    if len(image) <= addrs.max_address:
        raise RomBuilderError(
            f"ROM image size {len(image):#x} too small for factory flag address "
            f"{addrs.max_address:#x}"
        )

    raw_bytes: dict[str, int] = {name: int(image[addr]) for name, addr in addrs.to_dict().items()}
    trans, trans_flag = _decode_transmission(
        addrs.vehicle_global_feature_option_flags,
        raw_bytes["vehicle_global_feature_option_flags"],
    )
    drivetrain, vdc_enabled, drv_flag, vdc_flag = _decode_drivetrain_and_vdc(
        addrs.drivetrain_vdc_and_etc_option_flags,
        raw_bytes["drivetrain_vdc_and_etc_option_flags"],
    )
    cruise, cruise_flag = _decode_cruise(
        addrs.cruise_control_switch,
        raw_bytes["cruise_control_switch"],
    )
    knock_dual, knock_label, knock_flag = _decode_knock(
        addrs.knock_sensor_config,
        raw_bytes["knock_sensor_config"],
    )
    obd, obd_flag = _decode_obd(
        addrs.obd_monitor_config,
        raw_bytes["obd_monitor_config"],
    )

    summary_flags: list[DecodedFactoryFlag] = [
        trans_flag,
        drv_flag,
        vdc_flag,
        cruise_flag,
        knock_flag,
        obd_flag,
    ]
    all_flags: list[DecodedFactoryFlag] = list(summary_flags)

    asl_enabled: bool | None = None
    if addrs.asl_option_flags is not None and addrs.asl_companion_flags is not None:
        asl_on, asl_consistent, asl_flag = _decode_asl(
            addrs.asl_option_flags,
            raw_bytes["asl_option_flags"],
            addrs.asl_companion_flags,
            raw_bytes["asl_companion_flags"],
        )
        asl_enabled = asl_on
        all_flags.append(asl_flag)
        if asl_on is True or not asl_consistent:
            summary_flags.append(asl_flag)

    syncrev_enabled: bool | None = None
    if addrs.syncrev_option_flags is not None and addrs.syncrev_cruise_companion is not None:
        sr_on, sr_consistent, sr_flag = _decode_syncrev(
            addrs.syncrev_option_flags,
            raw_bytes["syncrev_option_flags"],
            addrs.syncrev_cruise_companion,
            raw_bytes["syncrev_cruise_companion"],
        )
        syncrev_enabled = sr_on
        all_flags.append(sr_flag)
        if sr_on is True or not sr_consistent:
            summary_flags.append(sr_flag)

    return DecodedFactoryConfig(
        transmission=trans,
        drivetrain=drivetrain,
        vdc_enabled=vdc_enabled,
        cruise=cruise,
        knock_dual_bank=knock_dual,
        knock_sensor=knock_label,
        obd=obd,
        asl_enabled=asl_enabled,
        syncrev_enabled=syncrev_enabled,
        raw_bytes=MappingProxyType(raw_bytes),
        addresses=addrs,
        flags=tuple(summary_flags),
        all_flags=tuple(all_flags),
    )


def decode_factory_config_for_layout(
    image: bytes | bytearray,
    layout_id: str,
    pack_or_index: Mapping[str, Any],
) -> DecodedFactoryConfig | None:
    """Decode factory configuration for ``layout_id`` using ``factory_config_layouts``."""
    raw_layouts = pack_or_index.get("factory_config_layouts")
    if not isinstance(raw_layouts, Mapping):
        return None
    entry = raw_layouts.get(layout_id.strip().lower())
    if not isinstance(entry, Mapping):
        return None
    return decode_factory_config(image, entry)


__all__ = [
    "FACTORY_CONFIG_ALLOWED_FIELDS",
    "FACTORY_CONFIG_CAL_MAX",
    "FACTORY_CONFIG_CAL_MIN",
    "FACTORY_CONFIG_OPTIONAL_FIELDS",
    "FACTORY_CONFIG_REQUIRED_FIELDS",
    "STOCK_AT_MT_BYTES",
    "STOCK_CRUISE_BYTES",
    "STOCK_DRIVETRAIN_VDC_BYTES",
    "STOCK_KNOCK_CONFIG_BYTES",
    "STOCK_OBD_CONFIG_BYTES",
    "DecodedFactoryConfig",
    "DecodedFactoryFlag",
    "FactoryFlagAddresses",
    "decode_factory_config",
    "decode_factory_config_for_layout",
    "validate_factory_config_layouts",
]
