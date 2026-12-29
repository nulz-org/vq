"""Editable field specifications for Map Switching ``MSCF`` v2 and ``MSPE`` v1 records.

Used by ``tools/mapkit/build_patch_overlays.py`` to project section-relative
configuration parameters into ``defs/patch-overlays/<layout>.overlay.json``.
Header magic, schema version, reserved bytes, and integrity sentinels stay hidden.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ConfigScalarSpec:
    """One editable 1D scalar inside ``MS_CFG`` (MSCF v2) or ``MS_PE`` (MSPE v1)."""

    key: str
    section_id: str
    offset: int
    storage_type: str
    name: str
    category: str
    units: str
    expression: str
    to_raw: str
    fmt: str
    fine: float
    coarse: float
    sub_feature: str | None = None


@dataclass(frozen=True)
class ConfigBitwiseSpec:
    """One editable 8-bit flags register inside ``MS_CFG`` or ``MS_PE``."""

    key: str
    section_id: str
    offset: int
    name: str
    category: str
    bits: tuple[tuple[str, int], ...]
    sub_feature: str | None = None


MSCF_FLAGS_SWITCH = ConfigBitwiseSpec(
    key="flags",
    section_id="MS_CFG",
    offset=0x05,
    name="Map Switching Feature Flags",
    category="Map Switching / Configuration",
    bits=(
        ("ASCD Steering Switch Enabled", 0),
        ("Cruise-Free Brake+Pedal Mode Enabled", 1),
        ("Tachometer Map Display Allowed", 2),
        ("MIL Flash Feedback Enabled", 3),
    ),
)

MSCF_SCALARS: tuple[ConfigScalarSpec, ...] = (
    ConfigScalarSpec(
        key="cancel_hold_ticks",
        section_id="MS_CFG",
        offset=0x06,
        storage_type="uint8",
        name="Map Switching Stationary Menu Cancel Hold Time",
        category="Map Switching / Configuration",
        units="ms",
        expression="x*51.2",
        to_raw="x/51.2",
        fmt="0.0",
        fine=51.2,
        coarse=256.0,
    ),
    ConfigScalarSpec(
        key="age_limit_ticks",
        section_id="MS_CFG",
        offset=0x07,
        storage_type="uint8",
        name="Map Switching Speed Frame Age Limit",
        category="Map Switching / Configuration",
        units="ms",
        expression="x*10.24",
        to_raw="x/10.24",
        fmt="0.00",
        fine=10.24,
        coarse=51.2,
    ),
    ConfigScalarSpec(
        key="app_min_valid",
        section_id="MS_CFG",
        offset=0x08,
        storage_type="uint16",
        name="Map Switching Pedal Sensor Minimum Valid Count",
        category="Map Switching / Configuration",
        units="raw",
        expression="x",
        to_raw="x",
        fmt="0",
        fine=1.0,
        coarse=10.0,
    ),
    ConfigScalarSpec(
        key="app1_max_valid",
        section_id="MS_CFG",
        offset=0x0A,
        storage_type="uint16",
        name="Map Switching Pedal Sensor 1 Maximum Valid Count",
        category="Map Switching / Configuration",
        units="raw",
        expression="x",
        to_raw="x",
        fmt="0",
        fine=1.0,
        coarse=10.0,
    ),
    ConfigScalarSpec(
        key="app2_max_valid",
        section_id="MS_CFG",
        offset=0x0C,
        storage_type="uint16",
        name="Map Switching Pedal Sensor 2 Maximum Valid Count",
        category="Map Switching / Configuration",
        units="raw",
        expression="x",
        to_raw="x",
        fmt="0",
        fine=1.0,
        coarse=10.0,
    ),
    ConfigScalarSpec(
        key="app_diff_max",
        section_id="MS_CFG",
        offset=0x0E,
        storage_type="uint16",
        name="Map Switching Pedal Sensor Pair Difference Limit",
        category="Map Switching / Configuration",
        units="raw",
        expression="x",
        to_raw="x",
        fmt="0",
        fine=1.0,
        coarse=10.0,
    ),
    ConfigScalarSpec(
        key="app_release_max",
        section_id="MS_CFG",
        offset=0x10,
        storage_type="uint16",
        name="Map Switching Pedal Released Maximum Count",
        category="Map Switching / Configuration",
        units="raw",
        expression="x",
        to_raw="x",
        fmt="0",
        fine=1.0,
        coarse=10.0,
    ),
    ConfigScalarSpec(
        key="app_press_min",
        section_id="MS_CFG",
        offset=0x12,
        storage_type="uint16",
        name="Map Switching Pedal Pressed Minimum Count",
        category="Map Switching / Configuration",
        units="raw",
        expression="x",
        to_raw="x",
        fmt="0",
        fine=1.0,
        coarse=10.0,
    ),
    ConfigScalarSpec(
        key="menu_timeout_ticks",
        section_id="MS_CFG",
        offset=0x14,
        storage_type="uint16",
        name="Map Switching Stationary Menu Inactivity Timeout",
        category="Map Switching / Configuration",
        units="ms",
        expression="x*51.2",
        to_raw="x/51.2",
        fmt="0.0",
        fine=51.2,
        coarse=1024.0,
    ),
    ConfigScalarSpec(
        key="debounce_ticks",
        section_id="MS_CFG",
        offset=0x16,
        storage_type="uint8",
        name="Map Switching Cruise-Free Pedal Debounce Time",
        category="Map Switching / Configuration",
        units="ms",
        expression="x*51.2",
        to_raw="x/51.2",
        fmt="0.0",
        fine=51.2,
        coarse=256.0,
    ),
)

MSPE_FLAGS_SWITCH = ConfigBitwiseSpec(
    key="flags",
    section_id="MS_PE",
    offset=0x05,
    name="Map Switching EEPROM Persistence Enable",
    category="Map Switching / EEPROM Persistence",
    bits=(("EEPROM Map Persistence Enabled", 0),),
    sub_feature="mspe",
)

MSPE_SCALARS: tuple[ConfigScalarSpec, ...] = (
    ConfigScalarSpec(
        key="write_delay_ticks",
        section_id="MS_PE",
        offset=0x06,
        storage_type="uint16",
        name="Map Switching EEPROM Write Debounce Delay",
        category="Map Switching / EEPROM Persistence",
        units="ms",
        expression="x*10.24",
        to_raw="x/10.24",
        fmt="0.00",
        fine=10.24,
        coarse=102.4,
        sub_feature="mspe",
    ),
    ConfigScalarSpec(
        key="wip_timeout_ticks",
        section_id="MS_PE",
        offset=0x08,
        storage_type="uint8",
        name="Map Switching EEPROM Write-In-Progress Timeout",
        category="Map Switching / EEPROM Persistence",
        units="ms",
        expression="x*10.24",
        to_raw="x/10.24",
        fmt="0.00",
        fine=10.24,
        coarse=51.2,
        sub_feature="mspe",
    ),
    ConfigScalarSpec(
        key="max_retries_per_slot",
        section_id="MS_PE",
        offset=0x09,
        storage_type="uint8",
        name="Map Switching EEPROM Maximum Retries per Slot",
        category="Map Switching / EEPROM Persistence",
        units="count",
        expression="x",
        to_raw="x",
        fmt="0",
        fine=1.0,
        coarse=1.0,
        sub_feature="mspe",
    ),
)


def serialize_config_bitwise(
    spec: ConfigBitwiseSpec,
    *,
    table_id: str,
    description: str,
    feature_id: str = "map_switching",
) -> dict[str, Any]:
    """Serialize one ``ConfigBitwiseSpec`` to a section-relative overlay table dict."""
    entry: dict[str, Any] = {
        "id": table_id,
        "type": "BitwiseSwitch",
        "name": spec.name,
        "category": spec.category,
        "description": description,
        "feature_id": feature_id,
        "compare_base_table_id": None,
        "section_id": spec.section_id,
        "offset": spec.offset,
        "storage_type": "uint8",
        "endian": "big",
        "size_x": 1,
        "size_y": 1,
        "bit_mask": None,
        "scaling": None,
        "x_axis": None,
        "y_axis": None,
        "states": None,
        "bits": [{"name": bname, "position": pos} for bname, pos in spec.bits],
    }
    if spec.sub_feature is not None:
        entry["sub_feature"] = spec.sub_feature
    return entry


def serialize_config_scalar(
    spec: ConfigScalarSpec,
    *,
    table_id: str,
    description: str,
    feature_id: str = "map_switching",
) -> dict[str, Any]:
    """Serialize one ``ConfigScalarSpec`` to a section-relative overlay 1D scalar dict."""
    entry: dict[str, Any] = {
        "id": table_id,
        "type": "1D",
        "name": spec.name,
        "category": spec.category,
        "description": description,
        "feature_id": feature_id,
        "compare_base_table_id": None,
        "section_id": spec.section_id,
        "offset": spec.offset,
        "storage_type": spec.storage_type,
        "endian": "big",
        "size_x": 1,
        "size_y": 1,
        "bit_mask": None,
        "scaling": {
            "units": spec.units,
            "expression": spec.expression,
            "to_raw": spec.to_raw,
            "format": spec.fmt,
            "fine": spec.fine,
            "coarse": spec.coarse,
        },
        "x_axis": None,
        "y_axis": None,
        "states": None,
        "bits": None,
    }
    if spec.sub_feature is not None:
        entry["sub_feature"] = spec.sub_feature
    return entry


__all__ = [
    "MSCF_FLAGS_SWITCH",
    "MSCF_SCALARS",
    "MSPE_FLAGS_SWITCH",
    "MSPE_SCALARS",
    "ConfigBitwiseSpec",
    "ConfigScalarSpec",
    "serialize_config_bitwise",
    "serialize_config_scalar",
]
