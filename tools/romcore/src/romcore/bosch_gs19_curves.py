"""Bosch GS19 MPC555 1D packed-curve codecs (``q4_u8``, ``q4_u16``, ``q16_u16``, ``kl_u16``).

Layer 0 stdlib-only primitives for decoding, evaluating, and byte-identical
roundtrip encoding of Bosch GS19 1D curve formats in ``31000-JK04C``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

Q4_SCALE = 16
Q8_SCALE = 256
Q10_SCALE = 1024
Q16_SCALE = 65536

TORQUE_LSB_NM = 0.1
PRESSURE_LSB_KPA = 0.1
PEDAL_MAX_RAW = 255.0
SHIFT_RASTER_MS = 20.0
ATF_TEMP_OFFSET_C = 55
PCB_TEMP_OFFSET_C = 40
SOLENOID_CURRENT_LSB_PER_MA = 12.82
SOLENOID_CURRENT_SHIFT = 5

SOLENOID_PI_BANK_ADDR = 0x053A00
SOLENOID_PI_PTR_TABLE_ADDR = 0x054494
SOLENOID_PI_CURVE_COUNT = 38
SOLENOID_PI_POINT_COUNT = 11
SOLENOID_PI_CURVE_BYTES = SOLENOID_PI_POINT_COUNT * 6

KL_U16_PCB_DERATING_ADDR = 0x0602BC
KL_U16_KL15_VSOL_ADDR = 0x0602D6

U8_MAX = 0xFF
U16_MAX = 0xFFFF
S16_MIN = -32768
S16_MAX = 32767
_MAX_KL_U16_POINTS = 256


def solenoid_raw_to_ma(raw_y: int) -> float:
    """Convert a P->I curve raw Y value into solenoid current in milliamps (``2.4961 mA/LSB``)."""
    return (int(raw_y) << SOLENOID_CURRENT_SHIFT) / SOLENOID_CURRENT_LSB_PER_MA


def solenoid_ma_to_raw(current_ma: float) -> int:
    """Convert solenoid current in milliamps to the nearest P->I curve raw Y integer."""
    return round(float(current_ma) * SOLENOID_CURRENT_LSB_PER_MA / (1 << SOLENOID_CURRENT_SHIFT))


def check_bounds(data: bytes | bytearray | memoryview, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise ValueError(
            f"{label}: span [0x{offset:06X}, 0x{offset + size:06X}) exceeds buffer size {len(data)}"
        )


def check_range(value: int, low: int, high: int, label: str) -> int:
    ival = int(value)
    if not (low <= ival <= high):
        raise ValueError(f"{label}={ival} out of range [{low}, {high}]")
    return ival


def _compute_unsigned_slope(dx: int, dy: int, scale: int, max_val: int) -> int:
    if dx <= 0:
        return 0
    return min((abs(dy) * scale + dx // 2) // dx, max_val)


def _compute_signed_slope(dx: int, dy: int, scale: int) -> int:
    if dx <= 0:
        return 0
    mag = (abs(dy) * scale + dx // 2) // dx
    signed = mag if dy >= 0 else -mag
    return max(S16_MIN, min(S16_MAX, signed))


def _trunc_div_q4(prod: int) -> int:
    """Signed integer division by 16 truncated toward zero (MPC555 ``srawi`` + ``addze``)."""
    return prod // Q4_SCALE if prod >= 0 else -((-prod) // Q4_SCALE)


def _q4_tail_descending(
    points: Sequence[Q4U8Point | Q4U16Point | Q4U8XU16YPoint],
    *,
    descending: bool | None,
) -> bool:
    if descending is not None:
        return descending
    return len(points) >= 2 and points[-1].y < points[-2].y


# --- 1. q4_u8_curve (0x0004DC6C) ---


@dataclass(frozen=True)
class Q4U8Point:
    """One 3-byte record in a Bosch GS19 ``q4_u8_curve``."""

    x: int
    y: int
    slope_q4: int


@dataclass(frozen=True)
class Q4U8Curve:
    """Packed 8-bit piecewise-linear Q4 curve evaluated by ``0x0004DC6C``."""

    points: tuple[Q4U8Point, ...]

    @classmethod
    def from_xy(
        cls,
        xy_pairs: Sequence[tuple[int, int]],
        *,
        recompute_slopes: bool = True,
    ) -> Q4U8Curve:
        if not xy_pairs:
            raise ValueError("q4_u8_curve requires at least one point")
        pts: list[Q4U8Point] = []
        last_idx = len(xy_pairs) - 1
        for idx, (x_raw, y_raw) in enumerate(xy_pairs):
            x_val = check_range(x_raw, 0, U8_MAX - 1, f"q4_u8 point[{idx}].x")
            y_val = check_range(y_raw, 0, U8_MAX, f"q4_u8 point[{idx}].y")
            if idx < last_idx and recompute_slopes:
                nx, ny = xy_pairs[idx + 1]
                slope = _compute_unsigned_slope(int(nx) - x_val, int(ny) - y_val, Q4_SCALE, U8_MAX)
            else:
                slope = 0
            pts.append(Q4U8Point(x=x_val, y=y_val, slope_q4=slope))
        return cls(points=tuple(pts))

    @property
    def byte_length(self) -> int:
        return len(self.points) * 3 + 1

    def encode(self) -> bytes:
        return encode_q4_u8_curve(self)

    def evaluate(self, x_raw: int, *, descending: bool | None = None) -> int:
        """Evaluate curve using ``0x0004DC6C`` (``x_raw <= next_x`` plus tail extrapolation)."""
        if not self.points:
            raise ValueError("cannot evaluate empty q4_u8_curve")
        x_in = int(x_raw)
        if x_in <= self.points[0].x:
            return self.points[0].y
        for idx in range(len(self.points) - 1):
            p0, p1 = self.points[idx], self.points[idx + 1]
            if x_in <= p1.x:
                if p0.slope_q4 == 0:
                    return p0.y
                delta = _trunc_div_q4((x_in - p0.x) * p0.slope_q4)
                is_desc = (p1.y < p0.y) if descending is None else descending
                val = p0.y - delta if is_desc else p0.y + delta
                return max(0, min(U8_MAX, val))
        last = self.points[-1]
        if last.slope_q4 == 0:
            return last.y
        delta = _trunc_div_q4((x_in - last.x) * last.slope_q4)
        is_desc = _q4_tail_descending(self.points, descending=descending)
        val = last.y - delta if is_desc else last.y + delta
        return max(0, min(U8_MAX, val))

    def to_shift_kmh_pedal(self) -> tuple[tuple[int, float], ...]:
        """Return ``(vss_kmh, pedal_pct)`` pairs for shift/TCC curves."""
        return tuple((p.x, round(p.y * 100.0 / PEDAL_MAX_RAW, 2)) for p in self.points)

    def to_atf_ntc_degc(self) -> tuple[tuple[int, int], ...]:
        """Return ``(adc8, temp_degc)`` pairs for inverted-NTC ATF sensor curves."""
        return tuple((U8_MAX - p.x, p.y - ATF_TEMP_OFFSET_C) for p in self.points)


def decode_q4_u8_curve(
    data: bytes | bytearray | memoryview,
    offset: int,
    *,
    max_points: int = 128,
) -> tuple[Q4U8Curve, int]:
    """Decode one ``0xFF``-terminated ``q4_u8_curve`` starting at ``offset``."""
    check_bounds(data, offset, 1, "q4_u8_curve")
    pos = offset
    points: list[Q4U8Point] = []
    while pos < len(data):
        x_val = data[pos]
        if x_val == U8_MAX:
            if not points:
                raise ValueError(f"empty q4_u8_curve at 0x{offset:06X}")
            return Q4U8Curve(points=tuple(points)), pos + 1
        if len(points) >= max_points:
            raise ValueError(f"q4_u8_curve at 0x{offset:06X} exceeded {max_points} points")
        check_bounds(data, pos, 3, "q4_u8_curve point")
        points.append(Q4U8Point(x=x_val, y=data[pos + 1], slope_q4=data[pos + 2]))
        pos += 3
    raise ValueError(f"unterminated q4_u8_curve at 0x{offset:06X}")


def encode_q4_u8_curve(curve: Q4U8Curve) -> bytes:
    """Encode a ``Q4U8Curve`` into Bosch GS19 packed bytes terminated by ``0xFF``."""
    if not curve.points:
        raise ValueError("q4_u8_curve requires at least one point")
    out = bytearray()
    for idx, pt in enumerate(curve.points):
        out.extend(
            (
                check_range(pt.x, 0, U8_MAX - 1, f"q4_u8 point[{idx}].x"),
                check_range(pt.y, 0, U8_MAX, f"q4_u8 point[{idx}].y"),
                check_range(pt.slope_q4, 0, U8_MAX, f"q4_u8 point[{idx}].slope_q4"),
            )
        )
    out.append(U8_MAX)
    return bytes(out)


# --- 2. q4_u16_curve (0x0004DD00 / 0x0004DD98) ---


@dataclass(frozen=True)
class Q4U16Point:
    """One 6-byte big-endian record in a Bosch GS19 ``q4_u16_curve``."""

    x: int
    y: int
    slope_q4: int


@dataclass(frozen=True)
class Q4U16Curve:
    """Packed 16-bit Q4 piecewise-linear curve (unsigned or signed slope)."""

    points: tuple[Q4U16Point, ...]
    signed_slope: bool = False

    @classmethod
    def from_xy(
        cls,
        xy_pairs: Sequence[tuple[int, int]],
        *,
        signed_slope: bool = False,
        recompute_slopes: bool = True,
    ) -> Q4U16Curve:
        if not xy_pairs:
            raise ValueError("q4_u16_curve requires at least one point")
        pts: list[Q4U16Point] = []
        last_idx = len(xy_pairs) - 1
        for idx, (x_raw, y_raw) in enumerate(xy_pairs):
            x_val = check_range(x_raw, 0, U16_MAX - 1, f"q4_u16 point[{idx}].x")
            y_val = check_range(y_raw, 0, U16_MAX, f"q4_u16 point[{idx}].y")
            if idx < last_idx and recompute_slopes:
                nx, ny = xy_pairs[idx + 1]
                dx, dy = int(nx) - x_val, int(ny) - y_val
                slope = (
                    _compute_signed_slope(dx, dy, Q4_SCALE)
                    if signed_slope
                    else _compute_unsigned_slope(dx, dy, Q4_SCALE, U16_MAX)
                )
            else:
                slope = 0
            pts.append(Q4U16Point(x=x_val, y=y_val, slope_q4=slope))
        return cls(points=tuple(pts), signed_slope=signed_slope)

    @property
    def byte_length(self) -> int:
        return len(self.points) * 6 + 2

    def encode(self) -> bytes:
        return encode_q4_u16_curve(self)

    def _eval_segment(
        self,
        point: Q4U16Point,
        x_in: int,
        *,
        inferred_desc: bool,
        descending: bool | None,
    ) -> int:
        dx = x_in - point.x
        if self.signed_slope:
            delta = _trunc_div_q4(dx * point.slope_q4) if point.slope_q4 != 0 else 0
            return max(S16_MIN, min(S16_MAX, point.y + delta))
        if point.slope_q4 == 0:
            return point.y
        delta = (dx * point.slope_q4) >> 4
        is_desc = inferred_desc if descending is None else descending
        val = point.y - delta if is_desc else point.y + delta
        return max(0, min(U16_MAX, val))

    def evaluate(self, x_raw: int, *, descending: bool | None = None) -> int:
        """Evaluate curve using ``0x0004DD00`` (unsigned) or ``0x0004DD98`` (signed slope)."""
        if not self.points:
            raise ValueError("cannot evaluate empty q4_u16_curve")
        x_in = int(x_raw)
        if x_in <= self.points[0].x:
            return min(S16_MAX, self.points[0].y) if self.signed_slope else self.points[0].y
        for idx in range(len(self.points) - 1):
            p0, p1 = self.points[idx], self.points[idx + 1]
            if x_in <= p1.x:
                return self._eval_segment(
                    p0, x_in, inferred_desc=p1.y < p0.y, descending=descending
                )
        last = self.points[-1]
        return self._eval_segment(
            last,
            x_in,
            inferred_desc=_q4_tail_descending(self.points, descending=descending),
            descending=descending,
        )

    def to_torque_pressure_nm_kpa(self) -> tuple[tuple[float, float], ...]:
        """Return ``(torque_nm, pressure_kpa)`` pairs for Base/Shift LP curves."""
        return tuple(
            (round(p.x * TORQUE_LSB_NM, 1), round(p.y * PRESSURE_LSB_KPA, 1)) for p in self.points
        )

    def to_rpm_pressure_rpm_kpa(self) -> tuple[tuple[int, float], ...]:
        """Return ``(engine_rpm, pressure_kpa)`` pairs for pump cavitation ceiling curves."""
        return tuple((p.x, round(p.y * PRESSURE_LSB_KPA, 1)) for p in self.points)


def decode_q4_u16_curve(
    data: bytes | bytearray | memoryview,
    offset: int,
    *,
    signed_slope: bool = False,
    max_points: int = 128,
) -> tuple[Q4U16Curve, int]:
    """Decode one ``0xFFFF``-terminated ``q4_u16_curve`` starting at ``offset``."""
    check_bounds(data, offset, 2, "q4_u16_curve")
    slope_fmt = ">Hh" if signed_slope else ">HH"
    pos = offset
    points: list[Q4U16Point] = []
    while pos + 2 <= len(data):
        x_val = struct.unpack_from(">H", data, pos)[0]
        if x_val == U16_MAX:
            if not points:
                raise ValueError(f"empty q4_u16_curve at 0x{offset:06X}")
            return Q4U16Curve(points=tuple(points), signed_slope=signed_slope), pos + 2
        if len(points) >= max_points:
            raise ValueError(f"q4_u16_curve at 0x{offset:06X} exceeded {max_points} points")
        check_bounds(data, pos, 6, "q4_u16_curve point")
        y_val, slope_val = struct.unpack_from(slope_fmt, data, pos + 2)
        points.append(Q4U16Point(x=x_val, y=y_val, slope_q4=slope_val))
        pos += 6
    raise ValueError(f"unterminated q4_u16_curve at 0x{offset:06X}")


def encode_q4_u16_curve(curve: Q4U16Curve) -> bytes:
    """Encode a ``Q4U16Curve`` into Bosch GS19 packed bytes terminated by ``0xFFFF``."""
    if not curve.points:
        raise ValueError("q4_u16_curve requires at least one point")
    out = bytearray()
    fmt = ">HHh" if curve.signed_slope else ">HHH"
    s_min, s_max = (S16_MIN, S16_MAX) if curve.signed_slope else (0, U16_MAX)
    for idx, pt in enumerate(curve.points):
        out.extend(
            struct.pack(
                fmt,
                check_range(pt.x, 0, U16_MAX - 1, f"q4_u16 point[{idx}].x"),
                check_range(pt.y, 0, U16_MAX, f"q4_u16 point[{idx}].y"),
                check_range(pt.slope_q4, s_min, s_max, f"q4_u16 point[{idx}].slope_q4"),
            )
        )
    out.extend(struct.pack(">H", U16_MAX))
    return bytes(out)


# --- 3. q4_u8x_u16y_curve (0x0004DE24) ---


@dataclass(frozen=True)
class Q4U8XU16YPoint:
    """One 6-byte record in a ``0x0004DE24`` ``q4_u8x_u16y_curve``."""

    x: int
    y: int
    slope_q4: int
    pad: int = 0


@dataclass(frozen=True)
class Q4U8XU16YCurve:
    """Packed ``{u8 x, u8 pad, u16 y, u16 slope_q4}`` curve evaluated by ``0x0004DE24``."""

    points: tuple[Q4U8XU16YPoint, ...]
    terminator_tail: bytes = b"\x00"

    def encode(self) -> bytes:
        return encode_q4_u8x_u16y_curve(self)

    def evaluate(self, x_raw: int, *, descending: bool | None = None) -> int:
        """Evaluate curve using ``0x0004DE24`` (including tail extrapolation)."""
        if not self.points:
            raise ValueError("cannot evaluate empty q4_u8x_u16y_curve")
        x_in = int(x_raw)
        if x_in <= self.points[0].x:
            return self.points[0].y
        for idx in range(len(self.points) - 1):
            p0, p1 = self.points[idx], self.points[idx + 1]
            if x_in <= p1.x:
                if p0.slope_q4 == 0:
                    return p0.y
                delta = ((x_in - p0.x) * p0.slope_q4) >> 4
                is_desc = (p1.y < p0.y) if descending is None else descending
                val = p0.y - delta if is_desc else p0.y + delta
                return max(0, min(U16_MAX, val))
        last = self.points[-1]
        if last.slope_q4 == 0:
            return last.y
        delta = ((x_in - last.x) * last.slope_q4) >> 4
        is_desc = _q4_tail_descending(self.points, descending=descending)
        val = last.y - delta if is_desc else last.y + delta
        return max(0, min(U16_MAX, val))


def decode_q4_u8x_u16y_curve(
    data: bytes | bytearray | memoryview,
    offset: int,
    *,
    terminator_size: int = 2,
    max_points: int = 128,
) -> tuple[Q4U8XU16YCurve, int]:
    """Decode one ``0x0004DE24`` curve terminated by ``x == 0xFF``."""
    if terminator_size < 1:
        raise ValueError(f"terminator_size must be >= 1, got {terminator_size}")
    check_bounds(data, offset, terminator_size, "q4_u8x_u16y_curve")
    pos = offset
    points: list[Q4U8XU16YPoint] = []
    while pos < len(data):
        x_val = data[pos]
        if x_val == U8_MAX:
            if not points:
                raise ValueError(f"empty q4_u8x_u16y_curve at 0x{offset:06X}")
            check_bounds(data, pos, terminator_size, "q4_u8x_u16y_curve terminator")
            tail = bytes(data[pos + 1 : pos + terminator_size])
            return Q4U8XU16YCurve(points=tuple(points), terminator_tail=tail), pos + terminator_size
        if len(points) >= max_points:
            raise ValueError(f"q4_u8x_u16y_curve at 0x{offset:06X} exceeded {max_points} points")
        check_bounds(data, pos, 6, "q4_u8x_u16y_curve point")
        y_val, slope_val = struct.unpack_from(">HH", data, pos + 2)
        points.append(Q4U8XU16YPoint(x=x_val, y=y_val, slope_q4=slope_val, pad=data[pos + 1]))
        pos += 6
    raise ValueError(f"unterminated q4_u8x_u16y_curve at 0x{offset:06X}")


def encode_q4_u8x_u16y_curve(curve: Q4U8XU16YCurve) -> bytes:
    """Encode a ``Q4U8XU16YCurve`` byte-identically."""
    if not curve.points:
        raise ValueError("q4_u8x_u16y_curve requires at least one point")
    out = bytearray()
    for idx, pt in enumerate(curve.points):
        out.extend(
            struct.pack(
                ">BBHH",
                check_range(pt.x, 0, U8_MAX - 1, f"q4_u8x_u16y point[{idx}].x"),
                check_range(pt.pad, 0, U8_MAX, f"q4_u8x_u16y point[{idx}].pad"),
                check_range(pt.y, 0, U16_MAX, f"q4_u8x_u16y point[{idx}].y"),
                check_range(pt.slope_q4, 0, U16_MAX, f"q4_u8x_u16y point[{idx}].slope_q4"),
            )
        )
    out.append(U8_MAX)
    out.extend(curve.terminator_tail)
    return bytes(out)


# --- 4. q16_u16_curve (0x0003F6E8, Solenoid P->I) ---


@dataclass(frozen=True)
class Q16U16Point:
    """One 6-byte big-endian record in a Bosch GS19 solenoid ``q16_u16_curve``."""

    x: int
    slope_q16: int
    y: int


@dataclass(frozen=True)
class Q16U16Curve:
    """Fixed-length (11-point, 66 B) solenoid pressure-to-current curve (``0x0003F6E8``)."""

    points: tuple[Q16U16Point, ...]

    @classmethod
    def from_xy(
        cls,
        xy_pairs: Sequence[tuple[int, int]],
        *,
        recompute_slopes: bool = True,
    ) -> Q16U16Curve:
        if len(xy_pairs) < 2:
            raise ValueError("q16_u16_curve requires at least two points")
        pts: list[Q16U16Point] = []
        last_idx = len(xy_pairs) - 1
        for idx, (x_raw, y_raw) in enumerate(xy_pairs):
            x_val = check_range(x_raw, 0, U16_MAX, f"q16_u16 point[{idx}].x")
            y_val = check_range(y_raw, 0, U16_MAX, f"q16_u16 point[{idx}].y")
            if idx < last_idx and recompute_slopes:
                nx, ny = xy_pairs[idx + 1]
                slope = _compute_unsigned_slope(
                    int(nx) - x_val, int(ny) - y_val, Q16_SCALE, U16_MAX
                )
            else:
                slope = 0
            pts.append(Q16U16Point(x=x_val, slope_q16=slope, y=y_val))
        return cls(points=tuple(pts))

    def encode(self) -> bytes:
        return encode_q16_u16_curve(self)

    def evaluate(self, x_raw: int) -> int:
        """Evaluate curve using ``0x0003F6E8`` (``((dx * slope_q16) + 0x8000) >> 16``)."""
        if not self.points:
            raise ValueError("cannot evaluate empty q16_u16_curve")
        x_in = int(x_raw)
        if x_in <= self.points[0].x:
            return self.points[0].y
        for idx in range(len(self.points) - 1):
            p0, p1 = self.points[idx], self.points[idx + 1]
            if x_in <= p1.x and p1.x > p0.x:
                if p0.slope_q16 == 0:
                    return p0.y
                delta = ((x_in - p0.x) * p0.slope_q16 + (Q16_SCALE // 2)) >> 16
                val = p0.y + delta if p1.y >= p0.y else p0.y - delta
                return max(0, min(U16_MAX, val))
        return self.points[-1].y

    def evaluate_ma(self, x_raw: int) -> float:
        return solenoid_raw_to_ma(self.evaluate(x_raw))

    def to_pressure_current_kpa_ma(self) -> tuple[tuple[float, float], ...]:
        """Return ``(pressure_kpa, current_ma)`` pairs for non-sentinel points."""
        return tuple(
            (round(p.x * PRESSURE_LSB_KPA, 1), round(solenoid_raw_to_ma(p.y), 2))
            for p in self.points
            if p.x != U16_MAX
        )


def decode_q16_u16_curve(
    data: bytes | bytearray | memoryview,
    offset: int,
    *,
    point_count: int = SOLENOID_PI_POINT_COUNT,
) -> tuple[Q16U16Curve, int]:
    """Decode one fixed-size ``q16_u16_curve`` (default 11 records = 66 B)."""
    if point_count < 2:
        raise ValueError(f"point_count must be >= 2, got {point_count}")
    size = point_count * 6
    check_bounds(data, offset, size, "q16_u16_curve")
    pts = tuple(
        Q16U16Point(*struct.unpack_from(">HHH", data, offset + idx * 6))
        for idx in range(point_count)
    )
    return Q16U16Curve(points=pts), offset + size


def encode_q16_u16_curve(curve: Q16U16Curve) -> bytes:
    """Encode a ``Q16U16Curve`` byte-identically."""
    if not curve.points:
        raise ValueError("q16_u16_curve requires at least one point")
    out = bytearray()
    for idx, pt in enumerate(curve.points):
        out.extend(
            struct.pack(
                ">HHH",
                check_range(pt.x, 0, U16_MAX, f"q16_u16 point[{idx}].x"),
                check_range(pt.slope_q16, 0, U16_MAX, f"q16_u16 point[{idx}].slope_q16"),
                check_range(pt.y, 0, U16_MAX, f"q16_u16 point[{idx}].y"),
            )
        )
    return bytes(out)


def decode_solenoid_pi_bank(
    rom: bytes | bytearray | memoryview,
    *,
    ptr_table_addr: int = SOLENOID_PI_PTR_TABLE_ADDR,
    count: int = SOLENOID_PI_CURVE_COUNT,
) -> tuple[tuple[int, Q16U16Curve], ...]:
    """Decode all 38 solenoid P->I curves via pointer directory ``0x054494``."""
    check_bounds(rom, ptr_table_addr, count * 4, "solenoid_pi_ptr_table")
    ptrs = struct.unpack_from(f">{count}I", rom, ptr_table_addr)
    curves: list[tuple[int, Q16U16Curve]] = []
    for slot, addr in enumerate(ptrs):
        if addr == 0:
            raise ValueError(f"solenoid P->I pointer slot {slot} is NULL")
        curve, _end = decode_q16_u16_curve(rom, addr)
        curves.append((addr, curve))
    return tuple(curves)


# --- 5. kl_u16 (0x0001BAD8 -> 0x0001BA1C) ---


@dataclass(frozen=True)
class KlU16Curve:
    """Bosch 1D curve ``{u16 n, u16 x[n], u16 y[n]}`` evaluated by ``0x0001BA1C``."""

    x: tuple[int, ...]
    y: tuple[int, ...]

    def __post_init__(self) -> None:
        if not self.x or len(self.x) != len(self.y):
            raise ValueError("kl_u16 requires non-empty equal-length x and y arrays")

    @property
    def byte_length(self) -> int:
        return 2 + 4 * len(self.x)

    def encode(self) -> bytes:
        return encode_kl_u16(self)

    def evaluate(self, x_raw: int) -> int:
        """Linearly interpolate with clamping to ``y[0]`` and ``y[-1]`` (``0x0001BA1C``)."""
        x_in = int(x_raw)
        if x_in <= self.x[0]:
            return self.y[0]
        if x_in >= self.x[-1]:
            return self.y[-1]
        for idx in range(len(self.x) - 1):
            x0, x1 = self.x[idx], self.x[idx + 1]
            if x_in <= x1:
                if x1 == x0:
                    return self.y[idx]
                y0, y1 = self.y[idx], self.y[idx + 1]
                if y1 >= y0:
                    return y0 + ((x_in - x0) * (y1 - y0)) // (x1 - x0)
                return y0 - ((x_in - x0) * (y0 - y1)) // (x1 - x0)
        return self.y[-1]

    def to_pcb_derating_mv_degc(self) -> tuple[tuple[int, int], ...]:
        """Return ``(vbat_mv, pcb_temp_degc)`` pairs (``0x0602BC``: ``y - 40 degC``)."""
        return tuple((xv, yv - PCB_TEMP_OFFSET_C) for xv, yv in zip(self.x, self.y, strict=True))

    def to_adc_mv(self) -> tuple[tuple[int, int], ...]:
        """Return ``(adc10, voltage_mv)`` pairs (``0x0602D6``)."""
        return tuple(zip(self.x, self.y, strict=True))


def decode_kl_u16(data: bytes | bytearray | memoryview, offset: int) -> tuple[KlU16Curve, int]:
    """Decode one ``kl_u16`` curve starting at ``offset``."""
    check_bounds(data, offset, 2, "kl_u16 header")
    count = struct.unpack_from(">H", data, offset)[0]
    if count == 0 or count > _MAX_KL_U16_POINTS:
        raise ValueError(f"invalid kl_u16 length {count} at 0x{offset:06X}")
    total_size = 2 + 4 * count
    check_bounds(data, offset, total_size, "kl_u16 body")
    xs = struct.unpack_from(f">{count}H", data, offset + 2)
    ys = struct.unpack_from(f">{count}H", data, offset + 2 + 2 * count)
    return KlU16Curve(x=xs, y=ys), offset + total_size


def encode_kl_u16(curve: KlU16Curve) -> bytes:
    """Encode a ``KlU16Curve`` byte-identically."""
    count = len(curve.x)
    xs = tuple(check_range(v, 0, U16_MAX, f"kl_u16 x[{i}]") for i, v in enumerate(curve.x))
    ys = tuple(check_range(v, 0, U16_MAX, f"kl_u16 y[{i}]") for i, v in enumerate(curve.y))
    return struct.pack(f">H{count}H{count}H", count, *xs, *ys)
