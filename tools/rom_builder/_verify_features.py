"""Layer-0 stdlib-only feature safety invariant validators for ``tools.rom_builder.verify``.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/_verify_features.py``.
Validates active patch feature records and derived runtime tables offline:
- ``LCCF v1`` Launch Control record (all header/slot ranges and sentinels),
- ``hold_actuator`` requirement when any Stationary/Rolling map is enabled,
- ``E[0..40]`` spark-efficiency table parity against stock table ``F``,
- misfire calibration marker guard (``ROM8[0x00008C2E] != 1``),
- ``CAN_CFG`` v3 base CAN ID and schema CRC-16 validation,
- ``LTCF v1`` Live Tuning pool/capability consistency.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .codecs import (
    LC_EFF_POINTS,
    LC_EFF_SIZE,
    LTCF_CAP_MSCF_PRESENT,
    compute_lc_efficiency_table,
    decode_ltcf_config,
    read_can_cfg_base_id,
)

LCCF_MAGIC = b"LCCF"
LCCF_SCHEMA_VERSION = 1
LCCF_SENTINEL = 0xA55A
LCCF_SIZE = 110
LCCF_HEAD_STRUCT = struct.Struct(">4s6B10HhBBHHBB4H")
LCCF_SLOT_STRUCT = struct.Struct(">3H4BH")
LCCF_TAIL_STRUCT = struct.Struct(">H")
LCCF_SLOT_COUNT = 5
LCCF_SLOT_OFFSET = 0x30
LCCF_SLOT_SIZE = 12
LCCF_TRIM_MAX = 40
LCCF_FLOOR_COMMAND_MAX = 120
LCCF_LIVE_RPM_MAX_CAP = 655
LCCF_U_ONE = 1000
LCCF_SPEED_AGE_MAX = 254

LC_MISFIRE_CAL_ADDRESS = 0x00008C2E
LC_MISFIRE_MARKER = 1

__all__ = [
    "LCCF_MAGIC",
    "LCCF_SCHEMA_VERSION",
    "LCCF_SENTINEL",
    "LCCF_SIZE",
    "LC_MISFIRE_CAL_ADDRESS",
    "LC_MISFIRE_MARKER",
    "LccfRecordSummary",
    "decode_and_validate_lccf",
    "layout_has_hold_actuator",
    "validate_feature_records",
]


@dataclass(frozen=True)
class LccfRecordSummary:
    """Validated summary of a 110-byte ``LCCF v1`` configuration record."""

    schema_version: int
    stationary_enable_mask: int
    rolling_enable_mask: int


def _in_range(val: int, lo: int, hi: int) -> bool:
    return lo <= val <= hi


def _check_lccf_head_ranges(fields: tuple[Any, ...]) -> str | None:
    magic, schema_ver = fields[0], int(fields[1])
    head_sentinel = int(fields[27])
    if magic != LCCF_MAGIC:
        return f"invalid LCCF magic {magic!r}"
    if schema_ver != LCCF_SCHEMA_VERSION:
        return f"unsupported LCCF schema_version {schema_ver}"
    if head_sentinel != LCCF_SENTINEL:
        return f"invalid LCCF head_sentinel {head_sentinel:#06x}"
    bounds = (
        ("stationary_enable_mask", fields[2], 0, 31),
        ("rolling_enable_mask", fields[3], 0, 31),
        ("coolant_min", fields[4], 0, 255),
        ("coolant_max", fields[5], 0, 255),
        ("speed_frame_age_limit", fields[6], 1, LCCF_SPEED_AGE_MAX),
        ("stationary_max_speed", fields[7], 1, 65535),
        ("rolling_min_speed", fields[8], 1, 65535),
        ("rolling_max_speed", fields[9], 0, 65535),
        ("min_rpm_native", fields[10], 1, LCCF_LIVE_RPM_MAX_CAP - 1),
        ("stationary_min_pedal", fields[11], 1, 65535),
        ("rolling_min_pedal", fields[12], 0, 65535),
        ("stationary_trim_band_native", fields[13], 0, 32767),
        ("rpm_step_native", fields[14], 0, 32767),
        ("live_rpm_min_native", fields[15], 1, LCCF_LIVE_RPM_MAX_CAP),
        ("live_rpm_max_native", fields[16], 1, LCCF_LIVE_RPM_MAX_CAP),
        ("window_width", fields[18], 1, 255),
        ("window_top", fields[19], 0, 255),
        ("u_rate_limit", fields[20], 1, LCCF_U_ONE),
        ("integrator_limit", fields[21], 0, LCCF_U_ONE),
        ("abort_above", fields[22], 1, 255),
        ("abort_below", fields[23], 1, 255),
        ("stationary_timeout_ticks", fields[24], 1, 32767),
        ("rolling_timeout_ticks", fields[25], 1, 32767),
        ("rearm_ticks", fields[26], 1, 32767),
    )
    for name, val, lo, hi in bounds:
        if not _in_range(int(val), lo, hi):
            return f"LCCF field {name}={val} outside [{lo}..{hi}]"
    return None


def _check_lccf_head_ordering(fields: tuple[Any, ...]) -> str | None:
    coolant_min, coolant_max = int(fields[4]), int(fields[5])
    stat_max_speed, roll_min_speed, roll_max_speed = int(fields[7]), int(fields[8]), int(fields[9])
    min_rpm, live_rpm_min, live_rpm_max = int(fields[10]), int(fields[15]), int(fields[16])
    target_speed_off = int(fields[17])
    abort_above, abort_below = int(fields[22]), int(fields[23])
    checks = (
        (coolant_min <= coolant_max, f"LCCF coolant_min ({coolant_min}) > ({coolant_max})"),
        (
            roll_min_speed >= stat_max_speed,
            f"LCCF rolling_min_speed ({roll_min_speed}) < stationary_max_speed ({stat_max_speed})",
        ),
        (
            not roll_max_speed or roll_max_speed >= roll_min_speed,
            f"LCCF rolling_max_speed ({roll_max_speed}) < rolling_min_speed ({roll_min_speed})",
        ),
        (
            min_rpm < live_rpm_min <= live_rpm_max,
            f"LCCF RPM bounds invalid: min={min_rpm}, live={live_rpm_min}..{live_rpm_max}",
        ),
        (
            -abort_above < target_speed_off < abort_below,
            (
                f"LCCF target_speed_offset ({target_speed_off}) outside "
                f"(-{abort_above}..{abort_below})"
            ),
        ),
    )
    return next((msg for ok, msg in checks if not ok), None)


def _check_lccf_slot(
    buf: bytes,
    idx: int,
    *,
    live_rpm_min: int,
    live_rpm_max: int,
    max_soft_width: int,
) -> str | None:
    off = LCCF_SLOT_OFFSET + idx * LCCF_SLOT_SIZE
    stat_rpm, soft_w, roll_ki, stat_trim, roll_trim, floor_cmd, res09, res0a = (
        LCCF_SLOT_STRUCT.unpack_from(buf, off)
    )
    checks = (
        (
            _in_range(stat_rpm, live_rpm_min, live_rpm_max),
            (
                f"LCCF slot {idx + 1} stationary_rpm_native={stat_rpm} outside "
                f"[{live_rpm_min}..{live_rpm_max}]"
            ),
        ),
        (
            _in_range(soft_w, 0, 32767) and soft_w < max_soft_width,
            f"LCCF slot {idx + 1} stationary_soft_width_native={soft_w} must be < {max_soft_width}",
        ),
        (_in_range(roll_ki, 0, 32767), f"LCCF slot {idx + 1} rolling_ki={roll_ki} out of range"),
        (
            _in_range(stat_trim, 0, LCCF_TRIM_MAX),
            f"LCCF slot {idx + 1} stationary_trim={stat_trim} outside [0..40]",
        ),
        (
            _in_range(roll_trim, 0, LCCF_TRIM_MAX),
            f"LCCF slot {idx + 1} rolling_trim={roll_trim} outside [0..40]",
        ),
        (
            _in_range(floor_cmd, 0, LCCF_FLOOR_COMMAND_MAX),
            f"LCCF slot {idx + 1} floor_command={floor_cmd} outside [0..120]",
        ),
        (res09 == 0 and res0a == 0, f"LCCF slot {idx + 1} reserved bytes must be zero"),
    )
    return next((msg for ok, msg in checks if not ok), None)


def decode_and_validate_lccf(raw: bytes | bytearray) -> tuple[LccfRecordSummary | None, str | None]:
    """Decode and strictly validate a 110-byte ``LCCF v1`` Launch Control record."""
    buf = bytes(raw)
    if len(buf) != LCCF_SIZE:
        return None, f"LCCF length must be {LCCF_SIZE} bytes, got {len(buf)}"
    head_fields = LCCF_HEAD_STRUCT.unpack_from(buf, 0)
    err = _check_lccf_head_ranges(head_fields) or _check_lccf_head_ordering(head_fields)
    if err is not None:
        return None, err
    (tail_sentinel,) = LCCF_TAIL_STRUCT.unpack_from(buf, LCCF_SIZE - 2)
    if tail_sentinel != LCCF_SENTINEL:
        return None, f"invalid LCCF tail_sentinel {tail_sentinel:#06x}"

    min_rpm = int(head_fields[10])
    live_rpm_min = int(head_fields[15])
    live_rpm_max = int(head_fields[16])
    max_soft_width = live_rpm_min - min_rpm
    for idx in range(LCCF_SLOT_COUNT):
        slot_err = _check_lccf_slot(
            buf,
            idx,
            live_rpm_min=live_rpm_min,
            live_rpm_max=live_rpm_max,
            max_soft_width=max_soft_width,
        )
        if slot_err is not None:
            return None, slot_err
    return LccfRecordSummary(int(head_fields[1]), int(head_fields[2]), int(head_fields[3])), None


def layout_has_hold_actuator(shard_doc: Mapping[str, Any] | None) -> bool:
    """Determine whether the layout's Launch Control build_spec declares a hold actuator."""
    if not isinstance(shard_doc, Mapping):
        return False
    rspec = shard_doc.get("runtime_spec")
    if not isinstance(rspec, Mapping):
        return False
    bspec = rspec.get("build_spec")
    if not isinstance(bspec, Mapping):
        return False
    curve = bspec.get("lc_eff_curve")
    if isinstance(curve, Mapping) and "hold_actuator" in curve:
        return bool(curve["hold_actuator"])
    static_hooks = bspec.get("static_hooks")
    if isinstance(static_hooks, Mapping):
        lc_hooks = static_hooks.get("launch_control") or ()
        for item in lc_hooks:
            if isinstance(item, str) and item.split("|", 1)[0] == "dwell_arming_divider":
                return True
    return False


def _locate_section(
    section_id: str,
    *,
    vqbh_sections: Mapping[str, tuple[int, int]],
    overlay_sections: Mapping[str, Mapping[str, Any]],
) -> tuple[int, int] | None:
    if section_id in vqbh_sections:
        return vqbh_sections[section_id]
    ov = overlay_sections.get(section_id)
    if isinstance(ov, Mapping) and "base" in ov and "size" in ov:
        return int(ov["base"]), int(ov["size"])
    return None


def _locate_lc_eff(  # noqa: PLR0913
    *,
    lc_cfg_addr: int,
    lc_cfg_size: int,
    vqbh_sections: Mapping[str, tuple[int, int]],
    vqbh_flash_windows: tuple[tuple[int, int], ...],
    lc_eff_curve: Mapping[str, Any],
    is_vqbh: bool,
) -> tuple[int, int] | None:
    if "LC_EFF" in vqbh_sections:
        return vqbh_sections["LC_EFF"]
    aligned_next = (lc_cfg_addr + lc_cfg_size + 3) & ~3
    if not is_vqbh:
        legacy_addr = lc_eff_curve.get("legacy_eff_addr")
        addr = int(legacy_addr) if legacy_addr is not None else aligned_next
        return addr, LC_EFF_SIZE
    for ws, we in vqbh_flash_windows:
        if ws <= aligned_next and aligned_next + LC_EFF_SIZE <= we:
            return aligned_next, LC_EFF_SIZE
    exact_size_windows = [(ws, we - ws) for ws, we in vqbh_flash_windows if we - ws == LC_EFF_SIZE]
    return exact_size_windows[0] if len(exact_size_windows) == 1 else None


def _check_lc_efficiency(  # noqa: PLR0913
    raw: bytes,
    *,
    cfg_addr: int,
    cfg_size: int,
    vqbh_sections: Mapping[str, tuple[int, int]],
    vqbh_flash_windows: tuple[tuple[int, int], ...],
    lc_curve: Mapping[str, Any],
    is_vqbh: bool,
) -> list[tuple[str, str, str, int | None]]:
    eff_loc = _locate_lc_eff(
        lc_cfg_addr=cfg_addr,
        lc_cfg_size=cfg_size,
        vqbh_sections=vqbh_sections,
        vqbh_flash_windows=vqbh_flash_windows,
        lc_eff_curve=lc_curve,
        is_vqbh=is_vqbh,
    )
    if eff_loc is None:
        return [
            (
                "lc_efficiency_missing",
                "error",
                "unable to locate 82-byte Launch Control efficiency table E[0..40]",
                cfg_addr,
            )
        ]
    eff_addr, eff_size = eff_loc
    if eff_size != LC_EFF_SIZE or eff_addr < 0 or eff_addr + LC_EFF_SIZE > len(raw):
        return [
            (
                "lc_efficiency_out_of_bounds",
                "error",
                f"LC_EFF [{eff_addr:#08x}..+{eff_size}) invalid or out of bounds",
                eff_addr,
            )
        ]
    try:
        expected = compute_lc_efficiency_table(
            raw,
            axis_addr=int(lc_curve["axis_addr"]),
            table_addr=int(lc_curve["table_addr"]),
            points=int(lc_curve.get("points", LC_EFF_POINTS)),
        )
    except ValueError as exc:
        return [
            (
                "lc_efficiency_curve_invalid",
                "error",
                f"stock spark-efficiency table F invalid: {exc}",
                int(lc_curve["table_addr"]),
            )
        ]
    if raw[eff_addr : eff_addr + LC_EFF_SIZE] != expected:
        return [
            (
                "lc_efficiency_mismatch",
                "error",
                (
                    "Launch Control trim efficiency table E[0..40] differs from "
                    "stock spark-efficiency table F of the image"
                ),
                eff_addr,
            )
        ]
    return []


def _check_launch_control(  # noqa: PLR0913
    raw: bytes,
    *,
    vqbh_sections: Mapping[str, tuple[int, int]],
    overlay_sections: Mapping[str, Mapping[str, Any]],
    vqbh_flash_windows: tuple[tuple[int, int], ...],
    shard_doc: Mapping[str, Any] | None,
    is_vqbh: bool,
) -> list[tuple[str, str, str, int | None]]:
    loc = _locate_section("LC_CFG", vqbh_sections=vqbh_sections, overlay_sections=overlay_sections)
    if loc is None:
        return [
            ("lc_cfg_missing", "error", "launch_control active but LC_CFG section not found", None)
        ]
    cfg_addr, cfg_size = loc
    if cfg_addr < 0 or cfg_addr + cfg_size > len(raw):
        return [
            (
                "lc_cfg_out_of_bounds",
                "error",
                f"LC_CFG [{cfg_addr:#08x}..+{cfg_size}) exceeds image size",
                cfg_addr,
            )
        ]
    summary, err = decode_and_validate_lccf(raw[cfg_addr : cfg_addr + cfg_size])
    if err is not None or summary is None:
        return [("lc_cfg_invalid", "error", f"invalid LCCF v1 record: {err}", cfg_addr)]

    issues: list[tuple[str, str, str, int | None]] = []
    has_hold = layout_has_hold_actuator(shard_doc)
    if not has_hold and (summary.stationary_enable_mask != 0 or summary.rolling_enable_mask != 0):
        issues.append(
            (
                "lc_no_hold_actuator",
                "error",
                "Launch Control enables maps, but the target layout has no hold actuator",
                cfg_addr,
            )
        )
    if (
        has_hold
        and len(raw) > LC_MISFIRE_CAL_ADDRESS
        and (raw[LC_MISFIRE_CAL_ADDRESS] == LC_MISFIRE_MARKER)
    ):
        issues.append(
            (
                "lc_misfire_marker_collision",
                "error",
                (
                    f"misfire calibration byte ROM8[{LC_MISFIRE_CAL_ADDRESS:#010x}] == "
                    f"{LC_MISFIRE_MARKER} collides with Launch Control hold actuator marker"
                ),
                LC_MISFIRE_CAL_ADDRESS,
            )
        )
    bspec = (
        shard_doc.get("runtime_spec", {}).get("build_spec")
        if isinstance(shard_doc, Mapping) and isinstance(shard_doc.get("runtime_spec"), Mapping)
        else None
    )
    lc_curve = bspec.get("lc_eff_curve") if isinstance(bspec, Mapping) else None
    if isinstance(lc_curve, Mapping):
        issues.extend(
            _check_lc_efficiency(
                raw,
                cfg_addr=cfg_addr,
                cfg_size=cfg_size,
                vqbh_sections=vqbh_sections,
                vqbh_flash_windows=vqbh_flash_windows,
                lc_curve=lc_curve,
                is_vqbh=is_vqbh,
            )
        )
    return issues


def _check_can_cfg(
    raw: bytes,
    *,
    vqbh_sections: Mapping[str, tuple[int, int]],
    overlay_sections: Mapping[str, Mapping[str, Any]],
    expected_schema_crc16: int | None,
    vqbh_base_can_id: int,
) -> list[tuple[str, str, str, int | None]]:
    loc = _locate_section("CAN_CFG", vqbh_sections=vqbh_sections, overlay_sections=overlay_sections)
    if loc is None:
        return []
    addr, size = loc
    if addr < 0 or addr + size > len(raw):
        return [("can_cfg_out_of_bounds", "error", "CAN_CFG section exceeds image bounds", addr)]
    try:
        can_id = read_can_cfg_base_id(
            raw[addr : addr + size], expected_schema_crc16=expected_schema_crc16
        )
    except ValueError as exc:
        return [("can_cfg_invalid", "error", f"invalid CAN_CFG record: {exc}", addr)]
    if vqbh_base_can_id > 0 and can_id != vqbh_base_can_id:
        return [
            (
                "can_cfg_base_id_mismatch",
                "error",
                f"CAN_CFG base_can_id {can_id:#05x} != VQBH base_can_id {vqbh_base_can_id:#05x}",
                addr,
            )
        ]
    return []


def _check_ltcf(
    raw: bytes,
    *,
    active_features: tuple[str, ...],
    vqbh_sections: Mapping[str, tuple[int, int]],
    overlay_sections: Mapping[str, Mapping[str, Any]],
    vqbh_lt_pool_size: int,
) -> list[tuple[str, str, str, int | None]]:
    loc = _locate_section("LT_CFG", vqbh_sections=vqbh_sections, overlay_sections=overlay_sections)
    if loc is None:
        return []
    addr, size = loc
    if addr < 0 or addr + size > len(raw):
        return [("ltcf_out_of_bounds", "error", "LT_CFG section exceeds image bounds", addr)]
    try:
        cfg = decode_ltcf_config(raw[addr : addr + size])
    except ValueError as exc:
        return [("ltcf_invalid", "error", f"invalid LTCF v1 record: {exc}", addr)]
    issues: list[tuple[str, str, str, int | None]] = []
    if vqbh_lt_pool_size > 0 and cfg.pool_size != vqbh_lt_pool_size:
        issues.append(
            (
                "ltcf_pool_size_mismatch",
                "error",
                f"LTCF pool_size {cfg.pool_size} != VQBH lt_pool_size {vqbh_lt_pool_size}",
                addr,
            )
        )
    has_ms = "map_switching" in active_features
    mscf_flag = bool(cfg.cap_flags & LTCF_CAP_MSCF_PRESENT)
    if mscf_flag != has_ms:
        issues.append(
            (
                "ltcf_mscf_flag_mismatch",
                "error",
                f"LTCF MSCF_PRESENT={mscf_flag} disagrees with map_switching={has_ms}",
                addr,
            )
        )
    return issues


def validate_feature_records(  # noqa: PLR0913
    raw: bytes,
    *,
    active_features: tuple[str, ...],
    vqbh_sections: Mapping[str, tuple[int, int]],
    vqbh_flash_windows: tuple[tuple[int, int], ...],
    vqbh_base_can_id: int,
    vqbh_lt_pool_size: int,
    overlay_sections: Mapping[str, Mapping[str, Any]],
    index_doc: Mapping[str, Any],
    shard_doc: Mapping[str, Any] | None,
    is_vqbh: bool,
) -> list[tuple[str, str, str, int | None]]:
    """Run all Layer-0 feature safety invariant checks; return ``(code, sev, msg, addr)``."""
    issues: list[tuple[str, str, str, int | None]] = []
    if "launch_control" in active_features:
        issues.extend(
            _check_launch_control(
                raw,
                vqbh_sections=vqbh_sections,
                overlay_sections=overlay_sections,
                vqbh_flash_windows=vqbh_flash_windows,
                shard_doc=shard_doc,
                is_vqbh=is_vqbh,
            )
        )
    if "can_telemetry" in active_features:
        fg = index_doc.get("feature_graph")
        manifest = fg.get("can_telemetry_manifest") if isinstance(fg, Mapping) else None
        schema_crc16 = (
            int(manifest["schema_crc16"])
            if isinstance(manifest, Mapping) and "schema_crc16" in manifest
            else None
        )
        issues.extend(
            _check_can_cfg(
                raw,
                vqbh_sections=vqbh_sections,
                overlay_sections=overlay_sections,
                expected_schema_crc16=schema_crc16,
                vqbh_base_can_id=vqbh_base_can_id,
            )
        )
    if "live_tuning" in active_features:
        issues.extend(
            _check_ltcf(
                raw,
                active_features=active_features,
                vqbh_sections=vqbh_sections,
                overlay_sections=overlay_sections,
                vqbh_lt_pool_size=vqbh_lt_pool_size,
            )
        )
    return issues
