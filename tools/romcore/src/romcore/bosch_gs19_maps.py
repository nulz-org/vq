"""Bosch GS19 MPC555 2D maps, shift-phase matrices, and 5-clutch geometry codecs.

Layer 0 stdlib-only primitives for ``map2d_s16y_u8z`` (56 torque-cut maps),
``map2d_u16`` (ASC ``Desc2D`` maps and inline-axis TCC slip-target maps),
``u16[56][9]`` shift-phase matrices, and ``M+0x1CE0`` 5-clutch geometry.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .bosch_gs19_curves import (
    PRESSURE_LSB_KPA,
    Q8_SCALE,
    Q10_SCALE,
    S16_MAX,
    S16_MIN,
    SHIFT_RASTER_MS,
    TORQUE_LSB_NM,
    U8_MAX,
    U16_MAX,
    check_bounds,
    check_range,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

CLUTCH_PRESSURE_MIN_0P1KPA = 0
CLUTCH_PRESSURE_MAX_0P1KPA = 13720  # 1372.0 kPa (ROM 0x0536F8)

SHIFT_PHASE_TORQUE_AXIS_ADDR = 0x0558CC
SHIFT_PHASE_TORQUE_BINS = 8
SHIFT_PHASE_ROWS = 56
SHIFT_PHASE_COLS = 9
SHIFT_PHASE_MATRIX_BYTES = SHIFT_PHASE_ROWS * SHIFT_PHASE_COLS * 2

SHIFT_PHASE_MATRIX_ADDRS: Mapping[str, int] = {
    "oncoming_awd": 0x054FFC,
    "offgoing_awd": 0x0553EC,
    "oncoming_normal": 0x0558DC,
    "oncoming_sport": 0x055CCC,
    "offgoing_normal": 0x0560BC,
    "offgoing_sport": 0x0564AC,
}

CLUTCH_GEOMETRY_ADDR = 0x056C14
CLUTCH_COUNT = 5
CLUTCH_GEOMETRY_BYTES = CLUTCH_COUNT * 8
CLUTCH_NAMES: tuple[str, ...] = (
    "D/C (4-5)",
    "D/C (1-2)",
    "HLR/C",
    "I/C",
    "FR/B",
)

SHIFT_PATTERN_NAMES: tuple[str, ...] = (
    "1->2",
    "2->3",
    "3->4",
    "4->5",
    "2->1",
    "3->1",
    "3->2",
    "4->1",
    "4->2",
    "4->3",
    "5->1",
    "5->2",
    "5->3",
    "5->4",
)

TCC_SLIP_TARGET_DRIVE_ADDR = 0x057C36
TCC_SLIP_TARGET_COAST_ADDR = 0x057C7A
TCC_SLIP_TARGET_BYTES = 68

ASC_DESC2D_ADDRS: Mapping[str, int] = {
    "hypot": 0x05F098,
    "gearbox_loss_g1": 0x05F0CC,
    "gearbox_loss_g2": 0x05F0DC,
    "gearbox_loss_g3": 0x05F0EC,
    "gearbox_loss_g4": 0x05F0FC,
    "gearbox_loss_g5": 0x05F10C,
    "oil_pump_drag": 0x05F11C,
}

TORQUE_CUT_X_AXIS_L1_ADDRS: Mapping[str, int] = {
    "up_auto": 0x06A664,
    "up_manual": 0x06A69C,
    "dn_stage1": 0x06A6D4,
    "dn_stage2": 0x06A70C,
}
TORQUE_CUT_MAP_L1_ADDRS: Mapping[str, int] = {
    "up_auto": 0x06A744,
    "up_manual": 0x06A77C,
    "dn_stage1": 0x06A7B4,
    "dn_stage2": 0x06A7EC,
}
TORQUE_CUT_COLS = 16
TORQUE_CUT_ROW_BYTES = 2 + TORQUE_CUT_COLS
_TORQUE_CUT_SENTINEL_Y = 0x7FFF


def _ceiling_bin(axis: Sequence[int], value: int) -> int:
    """Return the first index ``i`` with ``axis[i] >= value``, else ``len(axis) - 1``."""
    for idx, bp in enumerate(axis):
        if bp >= value:
            return idx
    return len(axis) - 1


def _interp_bracket(axis: Sequence[int], value: int) -> tuple[int, int, float]:
    if value <= axis[0]:
        return 0, 0, 0.0
    if value >= axis[-1]:
        last = len(axis) - 1
        return last, last, 0.0
    for idx in range(len(axis) - 1):
        lo, hi = axis[idx], axis[idx + 1]
        if value <= hi:
            if hi == lo:
                return idx, idx, 0.0
            return idx, idx + 1, (value - lo) / (hi - lo)
    last = len(axis) - 1
    return last, last, 0.0


# --- 1. map2d_s16y_u8z (56 torque-cut 2D maps in DAC14933) ---


@dataclass(frozen=True)
class TorqueCutRow:
    """One 18-byte row in a ``map2d_s16y_u8z`` torque-cut map."""

    torque_0p1nm: int  # signed s16 (0.1 Nm/LSB; 0x7FFF sentinel on final row)
    cut_q8: tuple[int, ...]  # 16 x u8 Q8 (raw / 256.0 = fraction cut)

    def __post_init__(self) -> None:
        if len(self.cut_q8) != TORQUE_CUT_COLS:
            raise ValueError(f"expected {TORQUE_CUT_COLS} cut cells, got {len(self.cut_q8)}")

    @property
    def torque_nm(self) -> float:
        return round(self.torque_0p1nm * TORQUE_LSB_NM, 1)

    @property
    def cut_pct(self) -> tuple[float, ...]:
        return tuple(round(raw * 100.0 / Q8_SCALE, 2) for raw in self.cut_q8)


@dataclass(frozen=True)
class TorqueCutMap2D:
    """Strided 2D engine torque-cut map (external ``u16[16]`` RPM X-axis + 18 B rows)."""

    rpm_axis: tuple[int, ...]
    rows: tuple[TorqueCutRow, ...]

    def __post_init__(self) -> None:
        if len(self.rpm_axis) != TORQUE_CUT_COLS:
            raise ValueError(
                f"expected {TORQUE_CUT_COLS} RPM breakpoints, got {len(self.rpm_axis)}"
            )
        if not self.rows:
            raise ValueError("TorqueCutMap2D requires at least one row")

    @property
    def map_byte_length(self) -> int:
        return len(self.rows) * TORQUE_CUT_ROW_BYTES

    def encode(self) -> tuple[bytes, bytes]:
        return encode_map2d_s16y_u8z(self)

    def evaluate_q8(self, rpm: int, torque_0p1nm: int) -> int:
        """Select raw Q8 torque-cut cell via MPC555 ceiling-bin lookup (``0x0002C3A0``)."""
        col = _ceiling_bin(self.rpm_axis, int(rpm))
        ys = tuple(row.torque_0p1nm for row in self.rows)
        row = _ceiling_bin(ys, int(torque_0p1nm))
        return self.rows[row].cut_q8[col]

    def evaluate_pct(self, rpm: int, torque_nm: float) -> float:
        """Evaluate engine torque-cut percentage (0..100%) for ``(rpm, torque_nm)``."""
        q8 = self.evaluate_q8(rpm, round(float(torque_nm) / TORQUE_LSB_NM))
        return q8 * 100.0 / Q8_SCALE


def decode_map2d_s16y_u8z(
    data: bytes | bytearray | memoryview,
    map_offset: int,
    x_axis_offset: int,
    *,
    max_rows: int = 32,
) -> tuple[TorqueCutMap2D, int]:
    """Decode one ``map2d_s16y_u8z`` torque-cut map and its paired ``u16[16]`` RPM X-axis."""
    check_bounds(data, x_axis_offset, TORQUE_CUT_COLS * 2, "map2d_s16y_u8z x_axis")
    rpm_axis = struct.unpack_from(f">{TORQUE_CUT_COLS}H", data, x_axis_offset)
    pos = map_offset
    rows: list[TorqueCutRow] = []
    for _ in range(max_rows):
        check_bounds(data, pos, TORQUE_CUT_ROW_BYTES, "map2d_s16y_u8z row")
        y_val = struct.unpack_from(">h", data, pos)[0]
        z_vals = tuple(data[pos + 2 : pos + TORQUE_CUT_ROW_BYTES])
        rows.append(TorqueCutRow(torque_0p1nm=y_val, cut_q8=z_vals))
        pos += TORQUE_CUT_ROW_BYTES
        if y_val == _TORQUE_CUT_SENTINEL_Y:
            return TorqueCutMap2D(rpm_axis=rpm_axis, rows=tuple(rows)), pos
    raise ValueError(f"map2d_s16y_u8z at 0x{map_offset:06X} missing 0x7FFF sentinel row")


def encode_map2d_s16y_u8z(table: TorqueCutMap2D) -> tuple[bytes, bytes]:
    """Encode ``TorqueCutMap2D`` to ``(map_bytes, x_axis_bytes)`` byte-identically."""
    rpm = tuple(check_range(v, 0, U16_MAX, f"rpm_axis[{i}]") for i, v in enumerate(table.rpm_axis))
    if rpm[-1] != U16_MAX:
        raise ValueError(
            f"map2d_s16y_u8z rpm_axis[-1] must be 0xFFFF sentinel, got 0x{rpm[-1]:04X}"
        )
    if table.rows[-1].torque_0p1nm != _TORQUE_CUT_SENTINEL_Y:
        raise ValueError(
            f"map2d_s16y_u8z final row must have 0x7FFF sentinel, got {table.rows[-1].torque_0p1nm}"
        )
    for r_idx, row in enumerate(table.rows[:-1]):
        if row.torque_0p1nm == _TORQUE_CUT_SENTINEL_Y:
            raise ValueError(f"map2d_s16y_u8z premature 0x7FFF sentinel at row[{r_idx}]")
    x_bytes = struct.pack(f">{TORQUE_CUT_COLS}H", *rpm)
    m_bytes = bytearray()
    for r_idx, row in enumerate(table.rows):
        y_val = check_range(row.torque_0p1nm, S16_MIN, S16_MAX, f"row[{r_idx}].torque_0p1nm")
        z_vals = tuple(
            check_range(z, 0, U8_MAX, f"row[{r_idx}].cut_q8[{c}]") for c, z in enumerate(row.cut_q8)
        )
        m_bytes.extend(struct.pack(">h", y_val))
        m_bytes.extend(z_vals)
    return bytes(m_bytes), x_bytes


def decode_all_torque_cut_maps(
    rom: bytes | bytearray | memoryview,
) -> dict[tuple[str, int], tuple[int, int, TorqueCutMap2D]]:
    """Decode all 56 torque-cut slots (4 families x 14 shift patterns) from a JK04C ROM."""
    result: dict[tuple[str, int], tuple[int, int, TorqueCutMap2D]] = {}
    slots = len(SHIFT_PATTERN_NAMES)
    for family, map_l1 in TORQUE_CUT_MAP_L1_ADDRS.items():
        axis_l1 = TORQUE_CUT_X_AXIS_L1_ADDRS[family]
        check_bounds(rom, map_l1, slots * 4, f"torque_cut map L1 {family}")
        check_bounds(rom, axis_l1, slots * 4, f"torque_cut axis L1 {family}")
        map_ptrs = struct.unpack_from(f">{slots}I", rom, map_l1)
        axis_ptrs = struct.unpack_from(f">{slots}I", rom, axis_l1)
        for slot in range(slots):
            table, _end = decode_map2d_s16y_u8z(rom, map_ptrs[slot], axis_ptrs[slot])
            result[(family, slot)] = (map_ptrs[slot], axis_ptrs[slot], table)
    return result


# --- 2. map2d_u16 (ASC Desc2D maps + Inline-axis TCC slip-target maps) ---


@dataclass(frozen=True)
class Desc2DMapU16:
    """Descriptor-based ``u16`` 2D map (ASC hypotenuse, gearbox loss G1..G5, oil-pump drag)."""

    desc_addr: int
    px: int
    py: int
    pz: int
    x_axis: tuple[int, ...]
    y_axis: tuple[int, ...]
    z: tuple[tuple[int, ...], ...]  # shape: [len(x_axis)][len(y_axis)]
    pad: int = 0

    def __post_init__(self) -> None:
        if not self.x_axis or not self.y_axis:
            raise ValueError("Desc2DMapU16 requires non-empty x_axis and y_axis")
        if len(self.z) != len(self.x_axis) or any(len(row) != len(self.y_axis) for row in self.z):
            raise ValueError("Desc2DMapU16 z shape does not match (len(x_axis), len(y_axis))")

    def encode_descriptor(self) -> bytes:
        nx = check_range(len(self.x_axis), 1, U8_MAX, "Desc2D.nx")
        ny = check_range(len(self.y_axis), 1, U8_MAX, "Desc2D.ny")
        pad = check_range(self.pad, 0, U16_MAX, "Desc2D.pad")
        return struct.pack(">BBHIII", nx, ny, pad, self.px, self.py, self.pz)

    def encode_x_axis(self) -> bytes:
        xs = tuple(check_range(v, 0, U16_MAX, f"Desc2D.x[{i}]") for i, v in enumerate(self.x_axis))
        return struct.pack(f">{len(xs)}H", *xs)

    def encode_y_axis(self) -> bytes:
        ys = tuple(check_range(v, 0, U16_MAX, f"Desc2D.y[{i}]") for i, v in enumerate(self.y_axis))
        return struct.pack(f">{len(ys)}H", *ys)

    def encode_z(self) -> bytes:
        flat = [
            check_range(val, 0, U16_MAX, f"Desc2D.z[{r}][{c}]")
            for r, row in enumerate(self.z)
            for c, val in enumerate(row)
        ]
        return struct.pack(f">{len(flat)}H", *flat)

    def evaluate(self, vx: int, vy: int) -> float:
        r0, r1, tr = _interp_bracket(self.x_axis, int(vx))
        c0, c1, tc = _interp_bracket(self.y_axis, int(vy))
        z00, z01 = self.z[r0][c0], self.z[r0][c1]
        z10, z11 = self.z[r1][c0], self.z[r1][c1]
        top = z00 + (z01 - z00) * tc
        bot = z10 + (z11 - z10) * tc
        return top + (bot - top) * tr


def decode_desc2d_u16(rom: bytes | bytearray | memoryview, desc_offset: int) -> Desc2DMapU16:
    """Decode one 16-byte ASC ``Desc2D`` descriptor and its referenced ``u16`` axes and Z grid."""
    check_bounds(rom, desc_offset, 16, "Desc2D descriptor")
    nx, ny, pad, px, py, pz = struct.unpack_from(">BBHIII", rom, desc_offset)
    if nx == 0 or ny == 0:
        raise ValueError(f"Desc2D at 0x{desc_offset:06X} has zero dimension ({nx}x{ny})")
    check_bounds(rom, px, nx * 2, "Desc2D x_axis")
    check_bounds(rom, py, ny * 2, "Desc2D y_axis")
    check_bounds(rom, pz, nx * ny * 2, "Desc2D z")
    x_axis = struct.unpack_from(f">{nx}H", rom, px)
    y_axis = struct.unpack_from(f">{ny}H", rom, py)
    z_flat = struct.unpack_from(f">{nx * ny}H", rom, pz)
    z_rows = tuple(z_flat[r * ny : (r + 1) * ny] for r in range(nx))
    return Desc2DMapU16(
        desc_addr=desc_offset,
        px=px,
        py=py,
        pz=pz,
        x_axis=x_axis,
        y_axis=y_axis,
        z=z_rows,
        pad=pad,
    )


@dataclass(frozen=True)
class InlineTccSlipMap2D:
    """68-byte inline-axis TCC flex-slip target map (``0x057C36`` Drive, ``0x057C7A`` Coast)."""

    x_axis: tuple[int, ...]  # 6 x u16 (RPM, 0xFFFF sentinel)
    y_axis: tuple[int, ...]  # 7 x u8 (load bin, 0xFF sentinel)
    drive_rpm: tuple[tuple[int, ...], ...]  # 7 x 6 u8 (1 RPM/LSB)
    coast_rpm: tuple[int, ...]  # 6 x u8 (1 RPM/LSB)
    pad: int = 0

    def __post_init__(self) -> None:
        if len(self.x_axis) != 6 or len(self.y_axis) != 7:
            raise ValueError("InlineTccSlipMap2D requires 6 X points and 7 Y points")
        if len(self.drive_rpm) != 7 or any(len(r) != 6 for r in self.drive_rpm):
            raise ValueError("InlineTccSlipMap2D drive_rpm must be 7x6")
        if len(self.coast_rpm) != 6:
            raise ValueError("InlineTccSlipMap2D coast_rpm must have 6 entries")

    def encode(self) -> bytes:
        xs = tuple(
            check_range(v, 0, U16_MAX, f"tcc_slip.x[{i}]") for i, v in enumerate(self.x_axis)
        )
        if xs[-1] != U16_MAX:
            raise ValueError(
                f"InlineTccSlipMap2D x_axis[-1] must be 0xFFFF sentinel, got 0x{xs[-1]:04X}"
            )
        ys = tuple(check_range(v, 0, U8_MAX, f"tcc_slip.y[{i}]") for i, v in enumerate(self.y_axis))
        if ys[-1] != U8_MAX:
            raise ValueError(
                f"InlineTccSlipMap2D y_axis[-1] must be 0xFF sentinel, got 0x{ys[-1]:02X}"
            )
        grid = [
            check_range(val, 0, U8_MAX, f"tcc_slip.drive[{r}][{c}]")
            for r, row in enumerate(self.drive_rpm)
            for c, val in enumerate(row)
        ]
        coast = tuple(
            check_range(val, 0, U8_MAX, f"tcc_slip.coast[{i}]")
            for i, val in enumerate(self.coast_rpm)
        )
        pad = check_range(self.pad, 0, U8_MAX, "tcc_slip.pad")
        return struct.pack(">6H7B42B6BB", *xs, *ys, *grid, *coast, pad)

    def evaluate_drive_rpm(self, x_raw: int, y_raw: int) -> int:
        """Select Drive TCC slip target (RPM) via MPC555 ceiling-bin lookup (``0x00037A48``)."""
        col = _ceiling_bin(self.x_axis, int(x_raw))
        row = _ceiling_bin(self.y_axis, int(y_raw))
        return self.drive_rpm[row][col]


def decode_inline_tcc_slip_map2d(
    rom: bytes | bytearray | memoryview,
    offset: int,
) -> InlineTccSlipMap2D:
    """Decode one 68-byte inline-axis TCC slip-target 2D map."""
    check_bounds(rom, offset, TCC_SLIP_TARGET_BYTES, "InlineTccSlipMap2D")
    xs = struct.unpack_from(">6H", rom, offset)
    ys = tuple(rom[offset + 12 : offset + 19])
    z_raw = tuple(rom[offset + 19 : offset + 61])
    drive = tuple(z_raw[r * 6 : (r + 1) * 6] for r in range(7))
    coast = tuple(rom[offset + 61 : offset + 67])
    return InlineTccSlipMap2D(
        x_axis=xs,
        y_axis=ys,
        drive_rpm=drive,
        coast_rpm=coast,
        pad=rom[offset + 67],
    )


# --- 3. u16[56][9] Shift Phase Matrices (COBB0202) ---


@dataclass(frozen=True)
class ShiftPhaseMatrix:
    """One 56x9 ``u16`` shift-phase matrix (14 shift patterns x 4 phases, 1,008 B)."""

    rows: tuple[tuple[int, ...], ...]  # 56 x 9 u16
    torque_axis_0p1nm: tuple[int, ...]  # 8 x u16 (0.1 Nm/LSB)

    def __post_init__(self) -> None:
        if len(self.rows) != SHIFT_PHASE_ROWS or any(len(r) != SHIFT_PHASE_COLS for r in self.rows):
            raise ValueError(f"ShiftPhaseMatrix must be {SHIFT_PHASE_ROWS}x{SHIFT_PHASE_COLS}")
        if len(self.torque_axis_0p1nm) != SHIFT_PHASE_TORQUE_BINS:
            raise ValueError(
                f"ShiftPhaseMatrix torque axis must have {SHIFT_PHASE_TORQUE_BINS} bins"
            )

    def encode(self) -> bytes:
        flat = [
            check_range(val, 0, U16_MAX, f"shift_phase[{r}][{c}]")
            for r, row in enumerate(self.rows)
            for c, val in enumerate(row)
        ]
        return struct.pack(f">{SHIFT_PHASE_ROWS * SHIFT_PHASE_COLS}H", *flat)

    def encode_torque_axis(self) -> bytes:
        vals = tuple(
            check_range(v, 0, U16_MAX, f"torque_axis[{i}]")
            for i, v in enumerate(self.torque_axis_0p1nm)
        )
        return struct.pack(f">{SHIFT_PHASE_TORQUE_BINS}H", *vals)

    @property
    def torque_axis_nm(self) -> tuple[float, ...]:
        return tuple(round(v * TORQUE_LSB_NM, 1) for v in self.torque_axis_0p1nm)

    def row_index(self, shift_idx: int, phase_idx: int) -> int:
        s = check_range(shift_idx, 0, len(SHIFT_PATTERN_NAMES) - 1, "shift_idx")
        p = check_range(phase_idx, 0, 3, "phase_idx")
        return s * 4 + p

    def phase_ratio(self, shift_idx: int, phase_idx: int) -> float:
        return self.rows[self.row_index(shift_idx, phase_idx)][0] / Q10_SCALE

    def phase_durations_ms(self, shift_idx: int, phase_idx: int) -> tuple[float, ...]:
        row = self.rows[self.row_index(shift_idx, phase_idx)]
        return tuple(raw * SHIFT_RASTER_MS for raw in row[1:])


def decode_shift_phase_matrix(
    rom: bytes | bytearray | memoryview,
    offset: int,
    *,
    torque_axis_offset: int = SHIFT_PHASE_TORQUE_AXIS_ADDR,
) -> ShiftPhaseMatrix:
    """Decode one 1,008-byte ``u16[56][9]`` shift-phase matrix and its torque axis."""
    check_bounds(rom, offset, SHIFT_PHASE_MATRIX_BYTES, "ShiftPhaseMatrix")
    check_bounds(rom, torque_axis_offset, SHIFT_PHASE_TORQUE_BINS * 2, "ShiftPhaseMatrix torque")
    flat = struct.unpack_from(f">{SHIFT_PHASE_ROWS * SHIFT_PHASE_COLS}H", rom, offset)
    rows = tuple(
        flat[r * SHIFT_PHASE_COLS : (r + 1) * SHIFT_PHASE_COLS] for r in range(SHIFT_PHASE_ROWS)
    )
    torque_axis = struct.unpack_from(f">{SHIFT_PHASE_TORQUE_BINS}H", rom, torque_axis_offset)
    return ShiftPhaseMatrix(rows=rows, torque_axis_0p1nm=torque_axis)


# --- 4. 5-Clutch Geometry Table (M+0x1CE0 @ 0x056C14, 40 B) ---


@dataclass(frozen=True)
class ClutchGeometryEntry:
    """One 8-byte RE5R05A clutch torque-to-pressure physics entry (``0x00028D0C``)."""

    name: str
    gain_0p1nm_per_bar: int
    spring_0p1kpa: int
    oncoming_offset_0p1kpa: int
    offgoing_offset_0p1kpa: int

    @property
    def gain_nm_per_bar(self) -> float:
        return round(self.gain_0p1nm_per_bar * TORQUE_LSB_NM, 1)

    @property
    def spring_kpa(self) -> float:
        return round(self.spring_0p1kpa * PRESSURE_LSB_KPA, 1)

    @property
    def oncoming_offset_kpa(self) -> float:
        return round(self.oncoming_offset_0p1kpa * PRESSURE_LSB_KPA, 1)

    @property
    def offgoing_offset_kpa(self) -> float:
        return round(self.offgoing_offset_0p1kpa * PRESSURE_LSB_KPA, 1)

    def torque_to_pressure_0p1kpa(
        self,
        torque_0p1nm: int,
        *,
        role: str = "oncoming",
        min_0p1kpa: int = CLUTCH_PRESSURE_MIN_0P1KPA,
        max_0p1kpa: int = CLUTCH_PRESSURE_MAX_0P1KPA,
    ) -> int:
        """Apply ``0x00028D0C`` integer conversion ``clamp((T*1000)//gain + spring + offset)``."""
        if self.gain_0p1nm_per_bar <= 0:
            raise ValueError(
                f"clutch {self.name!r} has non-positive gain {self.gain_0p1nm_per_bar}"
            )
        if role == "oncoming":
            offset = self.oncoming_offset_0p1kpa
        elif role == "offgoing":
            offset = self.offgoing_offset_0p1kpa
        elif role == "none":
            offset = 0
        else:
            raise ValueError(f"unsupported clutch role {role!r}; expected oncoming/offgoing/none")
        raw = (int(torque_0p1nm) * 1000) // self.gain_0p1nm_per_bar + self.spring_0p1kpa + offset
        return max(min_0p1kpa, min(max_0p1kpa, raw))

    def torque_to_pressure_kpa(self, torque_nm: float, *, role: str = "oncoming") -> float:
        """Convert clutch torque capacity in Nm to hydraulic pressure in kPa."""
        p_raw = self.torque_to_pressure_0p1kpa(round(float(torque_nm) / TORQUE_LSB_NM), role=role)
        return round(p_raw * PRESSURE_LSB_KPA, 1)


@dataclass(frozen=True)
class ClutchGeometryTable:
    """5-clutch RE5R05A torque-to-pressure geometry table at ``M+0x1CE0`` (``0x056C14``)."""

    clutches: tuple[ClutchGeometryEntry, ...]

    def __post_init__(self) -> None:
        if len(self.clutches) != CLUTCH_COUNT:
            raise ValueError(f"expected {CLUTCH_COUNT} clutches, got {len(self.clutches)}")

    def encode(self) -> bytes:
        out = bytearray()
        for idx, entry in enumerate(self.clutches):
            vals = (
                check_range(entry.gain_0p1nm_per_bar, 0, U16_MAX, f"clutch[{idx}].gain"),
                check_range(entry.spring_0p1kpa, 0, U16_MAX, f"clutch[{idx}].spring"),
                check_range(
                    entry.oncoming_offset_0p1kpa, S16_MIN, S16_MAX, f"clutch[{idx}].oncoming"
                ),
                check_range(
                    entry.offgoing_offset_0p1kpa, S16_MIN, S16_MAX, f"clutch[{idx}].offgoing"
                ),
            )
            out.extend(struct.pack(">HHhh", *vals))
        return bytes(out)


def decode_clutch_geometry(
    rom: bytes | bytearray | memoryview,
    offset: int = CLUTCH_GEOMETRY_ADDR,
) -> ClutchGeometryTable:
    """Decode the 40-byte 5-clutch RE5R05A geometry table at ``0x056C14``."""
    check_bounds(rom, offset, CLUTCH_GEOMETRY_BYTES, "ClutchGeometryTable")
    entries: list[ClutchGeometryEntry] = []
    for idx in range(CLUTCH_COUNT):
        gain, spring, on_off, off_off = struct.unpack_from(">HHhh", rom, offset + idx * 8)
        entries.append(
            ClutchGeometryEntry(
                name=CLUTCH_NAMES[idx],
                gain_0p1nm_per_bar=gain,
                spring_0p1kpa=spring,
                oncoming_offset_0p1kpa=on_off,
                offgoing_offset_0p1kpa=off_off,
            )
        )
    return ClutchGeometryTable(clutches=tuple(entries))
