"""Bosch GS19 4D shift/TCC pointer cubes and safe DAC14933 free-flash allocator.

Covers ``Cube #1..#5``, ``Manual Permit``, the 1,395 packed ``q4_u8_curve``
shift/TCC curves in Pool 1 (``0x06A9E4..0x06C9C9``) and Pool 2
(``0x06E484..0x06E612``), and fail-closed copy-on-write curve allocation in the
4,816-byte erased ``0xFF`` headroom (``0x06ED1C..0x06FFEB``) inside ``DAC14933``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .bosch_gs19_curves import (
    Q4U8Curve,
    decode_q4_u8_curve,
    encode_q4_u8_curve,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

POOL1_START = 0x06A9E4
POOL1_END = 0x06C9CA  # exclusive of 2-byte 0x00 pad at 0x06C9CA..0x06C9CB
POOL2_START = 0x06E484
POOL2_END = 0x06E613  # exclusive of 1-byte 0x00 pad at 0x06E613

FREE_FLASH_START = 0x06ED1C
FREE_FLASH_END = 0x06FFEC  # exclusive; covers 0x06ED1C..0x06FFEB
FREE_FLASH_SIZE = FREE_FLASH_END - FREE_FLASH_START  # 4,816 B
_ERASED_BYTE = 0xFF
_DAC_MIN_CURVE_ADDR = 0x060090
_DAC_MAX_CURVE_ADDR = 0x06FFEC

CubeCoord = tuple[int, int, int, int]  # (mode, range_idx, gear_idx, direction)


class FreeFlashError(ValueError):
    """Base error for DAC14933 free-flash allocation failures."""


class FreeFlashExhaustedError(FreeFlashError):
    """Raised when an allocation would overflow ``0x06ED1C..0x06FFEB``."""


class FreeFlashCorruptionError(FreeFlashError):
    """Raised when supposed-erased ``0xFF`` free-flash bytes contain unexpected data."""


@dataclass(frozen=True)
class PointerCubeSpec:
    """Geometry and ROM address of one Bosch GS19 shift/TCC pointer cube."""

    name: str
    address: int
    modes: int
    ranges: int
    gears: int
    directions: int
    description: str
    has_stride_anomaly: bool = False

    @property
    def slot_count(self) -> int:
        return self.modes * self.ranges * self.gears * self.directions

    @property
    def byte_length(self) -> int:
        return self.slot_count * 4

    def flat_index(self, mode: int, range_idx: int, gear_idx: int, direction: int) -> int:
        if not (0 <= mode < self.modes):
            extra = (
                " (Cube #4 has an 8-mode stride anomaly; mode 8 overflows into Manual Permit)"
                if self.has_stride_anomaly and mode == self.modes
                else ""
            )
            raise IndexError(f"{self.name}: mode {mode} out of range [0, {self.modes}){extra}")
        if not (0 <= range_idx < self.ranges):
            raise IndexError(f"{self.name}: range {range_idx} out of range [0, {self.ranges})")
        if not (0 <= gear_idx < self.gears):
            raise IndexError(f"{self.name}: gear {gear_idx} out of range [0, {self.gears})")
        if not (0 <= direction < self.directions):
            raise IndexError(
                f"{self.name}: direction {direction} out of range [0, {self.directions})"
            )
        return (
            ((mode * self.ranges + range_idx) * self.gears) + gear_idx
        ) * self.directions + direction

    def slot_rom_offset(self, coord: CubeCoord) -> int:
        return self.address + self.flat_index(*coord) * 4


JK04C_CUBE_SPECS: Mapping[str, PointerCubeSpec] = {
    "cube1_std_shift": PointerCubeSpec(
        name="cube1_std_shift",
        address=0x06C9CC,
        modes=8,
        ranges=5,
        gears=5,
        directions=2,
        description="Cube #1: Standard Shift Schedule [8 modes][5 ranges][5 gears][2 up/dn]",
    ),
    "cube2_tcc_full": PointerCubeSpec(
        name="cube2_tcc_full",
        address=0x06D00C,
        modes=9,
        ranges=5,
        gears=5,
        directions=2,
        description="Cube #2: TCC Full Lock-Up [9 modes][5 ranges][5 gears][2 off/on]",
    ),
    "cube3_tcc_flex_a": PointerCubeSpec(
        name="cube3_tcc_flex_a",
        address=0x06D714,
        modes=9,
        ranges=5,
        gears=5,
        directions=2,
        description="Cube #3: Primary TCC Flex/Slip A [9 modes][5 ranges][5 gears][2 off/on]",
    ),
    "cube4_tcc_flex_b": PointerCubeSpec(
        name="cube4_tcc_flex_b",
        address=0x06DE1C,
        modes=8,
        ranges=5,
        gears=5,
        directions=2,
        description=(
            "Cube #4: Alternate High-ATF2 TCC Flex/Slip B [8 modes][5 ranges][5 gears][2 off/on] "
            "(disabled in stock; runtime reader expects 9 modes)"
        ),
        has_stride_anomaly=True,
    ),
    "manual_permit": PointerCubeSpec(
        name="manual_permit",
        address=0x06E45C,
        modes=1,
        ranges=1,
        gears=5,
        directions=2,
        description="Manual-mode upshift min-speed & downshift over-rev permit [1][1][5 gears][2]",
    ),
    "cube5_asc_shift": PointerCubeSpec(
        name="cube5_asc_shift",
        address=0x06E614,
        modes=9,
        ranges=5,
        gears=5,
        directions=2,
        description="Cube #5: ASC/DS Dynamic Shift Schedule [9 modes][5 ranges][5 gears][2 up/dn]",
    ),
}


@dataclass(frozen=True)
class PointerCube:
    """Decoded 4D pointer cube backed by ``u32`` big-endian ROM curve addresses."""

    spec: PointerCubeSpec
    pointers: tuple[int, ...]

    def __post_init__(self) -> None:
        if len(self.pointers) != self.spec.slot_count:
            raise ValueError(
                f"{self.spec.name}: expected {self.spec.slot_count} pointers, "
                f"got {len(self.pointers)}"
            )

    def encode(self) -> bytes:
        return struct.pack(f">{self.spec.slot_count}I", *self.pointers)

    def get_pointer(self, mode: int, range_idx: int, gear_idx: int, direction: int) -> int:
        return self.pointers[self.spec.flat_index(mode, range_idx, gear_idx, direction)]

    def with_pointer(self, coord: CubeCoord, new_address: int) -> PointerCube:
        idx = self.spec.flat_index(*coord)
        if not (_DAC_MIN_CURVE_ADDR <= new_address < _DAC_MAX_CURVE_ADDR):
            raise ValueError(
                f"{self.spec.name}: curve pointer 0x{new_address:06X} is outside DAC14933 span "
                f"[0x{_DAC_MIN_CURVE_ADDR:06X}, 0x{_DAC_MAX_CURVE_ADDR:06X})"
            )
        updated = list(self.pointers)
        updated[idx] = int(new_address)
        return PointerCube(spec=self.spec, pointers=tuple(updated))

    def resolve_curve(
        self,
        rom: bytes | bytearray | memoryview,
        mode: int,
        range_idx: int,
        gear_idx: int,
        direction: int,
    ) -> Q4U8Curve:
        addr = self.get_pointer(mode, range_idx, gear_idx, direction)
        curve, _end = decode_q4_u8_curve(rom, addr)
        return curve

    def unique_addresses(self) -> frozenset[int]:
        return frozenset(self.pointers)

    def slots_referencing(self, address: int) -> tuple[CubeCoord, ...]:
        hits: list[CubeCoord] = []
        target = int(address)
        idx = 0
        for mode in range(self.spec.modes):
            for rng in range(self.spec.ranges):
                for gear in range(self.spec.gears):
                    for direction in range(self.spec.directions):
                        if self.pointers[idx] == target:
                            hits.append((mode, rng, gear, direction))
                        idx += 1
        return tuple(hits)


def decode_pointer_cube(
    rom: bytes | bytearray | memoryview,
    spec: PointerCubeSpec | str,
) -> PointerCube:
    """Decode one pointer cube from ``rom``."""
    resolved = JK04C_CUBE_SPECS[spec] if isinstance(spec, str) else spec
    end = resolved.address + resolved.byte_length
    if end > len(rom):
        raise ValueError(
            f"{resolved.name}: span [0x{resolved.address:06X}, 0x{end:06X}) exceeds ROM size"
        )
    ptrs = struct.unpack_from(f">{resolved.slot_count}I", rom, resolved.address)
    return PointerCube(spec=resolved, pointers=ptrs)


def decode_all_jk04c_cubes(rom: bytes | bytearray | memoryview) -> dict[str, PointerCube]:
    """Decode all six JK04C pointer structures (Cube #1..#5 + Manual Permit)."""
    return {name: decode_pointer_cube(rom, spec) for name, spec in JK04C_CUBE_SPECS.items()}


def find_global_curve_references(
    rom: bytes | bytearray | memoryview,
    address: int,
    *,
    specs: Mapping[str, PointerCubeSpec] = JK04C_CUBE_SPECS,
) -> tuple[tuple[str, CubeCoord], ...]:
    """Return every ``(cube_name, coord)`` across all pointer cubes referencing ``address``."""
    refs: list[tuple[str, CubeCoord]] = []
    for name, spec in specs.items():
        cube = decode_pointer_cube(rom, spec)
        refs.extend((name, coord) for coord in cube.slots_referencing(address))
    return tuple(refs)


def scan_q4_u8_pool(
    rom: bytes | bytearray | memoryview,
    start: int,
    end: int,
) -> dict[int, tuple[Q4U8Curve, int]]:
    """Sequentially decode all packed ``q4_u8_curve`` entries in ``[start, end)``."""
    if start < 0 or end < start or end > len(rom):
        raise ValueError(f"pool span [0x{start:06X}, 0x{end:06X}) out of bounds for {len(rom)} B")
    curves: dict[int, tuple[Q4U8Curve, int]] = {}
    pos = start
    while pos < end:
        curve, nxt = decode_q4_u8_curve(rom, pos)
        if nxt > end:
            raise ValueError(
                f"q4_u8_curve at 0x{pos:06X} extends to 0x{nxt:06X} beyond pool end 0x{end:06X}"
            )
        curves[pos] = (curve, nxt)
        pos = nxt
    return curves


def scan_jk04c_curve_pools(
    rom: bytes | bytearray | memoryview,
) -> tuple[dict[int, tuple[Q4U8Curve, int]], dict[int, tuple[Q4U8Curve, int]]]:
    """Decode all 1,371 Pool 1 curves and 24 Pool 2 curves (1,395 total) in ``JK04C``."""
    return (
        scan_q4_u8_pool(rom, POOL1_START, POOL1_END),
        scan_q4_u8_pool(rom, POOL2_START, POOL2_END),
    )


class FreeFlashAllocator:
    """Fail-closed bump allocator inside DAC14933 ``0xFF`` headroom (``0x06ED1C..0x06FFEB``)."""

    def __init__(
        self,
        *,
        start: int = FREE_FLASH_START,
        end: int = FREE_FLASH_END,
        cursor: int | None = None,
    ) -> None:
        if start < _DAC_MIN_CURVE_ADDR or end > _DAC_MAX_CURVE_ADDR or start >= end:
            raise FreeFlashError(
                f"free-flash region [0x{start:06X}, 0x{end:06X}) outside DAC14933 payload span"
            )
        cur = start if cursor is None else int(cursor)
        if not (start <= cur <= end):
            raise FreeFlashError(
                f"allocator cursor 0x{cur:06X} outside [0x{start:06X}, 0x{end:06X}]"
            )
        self._start = start
        self._end = end
        self._cursor = cur
        self._allocations: list[tuple[int, int]] = []

    @classmethod
    def from_rom(
        cls,
        rom: bytes | bytearray | memoryview,
        *,
        start: int = FREE_FLASH_START,
        end: int = FREE_FLASH_END,
    ) -> FreeFlashAllocator:
        """Create an allocator anchored after any existing ``Q4U8Curve`` prefix in ``[start, end)``.

        Walks packed ``Q4U8Curve`` records forward from ``start`` until the first
        erased ``0xFF`` byte, then verifies that every remaining byte in
        ``[cursor, end)`` is pure ``0xFF``.
        """
        if start < _DAC_MIN_CURVE_ADDR or end > _DAC_MAX_CURVE_ADDR or start >= end:
            raise FreeFlashError(
                f"free-flash region [0x{start:06X}, 0x{end:06X}) outside DAC14933 payload span"
            )
        if end > len(rom):
            raise FreeFlashError(f"free-flash end 0x{end:06X} exceeds ROM size {len(rom)}")
        pos = start
        while pos < end and rom[pos] != _ERASED_BYTE:
            try:
                _curve, nxt = decode_q4_u8_curve(rom, pos)
            except ValueError as exc:
                raise FreeFlashCorruptionError(
                    f"malformed Q4U8Curve in free-flash at 0x{pos:06X}: {exc}"
                ) from exc
            if nxt > end:
                raise FreeFlashCorruptionError(
                    f"Q4U8Curve at 0x{pos:06X} extends to 0x{nxt:06X} "
                    f"beyond free-flash end 0x{end:06X}"
                )
            pos = nxt
        for addr in range(pos, end):
            if rom[addr] != _ERASED_BYTE:
                raise FreeFlashCorruptionError(
                    f"expected erased 0xFF tail at 0x{addr:06X}, found 0x{rom[addr]:02X}"
                )
        return cls(start=start, end=end, cursor=pos)

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._end

    @property
    def cursor(self) -> int:
        return self._cursor

    @property
    def used_bytes(self) -> int:
        return self._cursor - self._start

    @property
    def remaining_bytes(self) -> int:
        return self._end - self._cursor

    @property
    def allocations(self) -> tuple[tuple[int, int], ...]:
        return tuple(self._allocations)

    def allocate(
        self,
        rom_buf: bytearray,
        payload: bytes | bytearray,
        *,
        align: int = 1,
    ) -> int:
        """Write ``payload`` into erased ``0xFF`` headroom and return its ROM address."""
        if not payload:
            raise FreeFlashError("cannot allocate empty payload")
        if align < 1 or (align & (align - 1)) != 0:
            raise FreeFlashError(f"alignment must be a positive power of two, got {align}")
        if self._end > len(rom_buf):
            raise FreeFlashError(f"free-flash end 0x{self._end:06X} exceeds buffer {len(rom_buf)}")

        aligned = (self._cursor + align - 1) & ~(align - 1)
        target_end = aligned + len(payload)
        if target_end > self._end:
            raise FreeFlashExhaustedError(
                f"allocation of {len(payload)} B at 0x{aligned:06X} exceeds DAC14933 free-flash "
                f"limit 0x{self._end:06X} ({self.remaining_bytes} B remaining)"
            )

        # Verify every byte from cursor..target_end is still pure erased 0xFF.
        for addr in range(self._cursor, target_end):
            if rom_buf[addr] != _ERASED_BYTE:
                raise FreeFlashCorruptionError(
                    f"expected erased 0xFF at 0x{addr:06X}, found 0x{rom_buf[addr]:02X}"
                )

        rom_buf[aligned:target_end] = payload
        self._cursor = target_end
        self._allocations.append((aligned, len(payload)))
        return aligned


def update_cube_curve_cow(
    rom_buf: bytearray,
    *,
    cube_name: str,
    slots: Sequence[CubeCoord],
    curve: Q4U8Curve,
    allocator: FreeFlashAllocator | None = None,
) -> int:
    """Safely update one or more cube slots with ``curve`` using copy-on-write allocation.

    Stock curve pools (Pool 1 / Pool 2) are treated as read-only because
    ``COBB0202`` tables share pointers into Pool 1. In-place overwrite is used
    only when every requested slot currently points to the same previously
    free-flash-allocated address, no other slot across any cube shares that
    address, and the encoded byte length matches the existing curve
    byte-for-byte. Otherwise the new curve is allocated in DAC14933 free flash
    (``0x06ED1C..0x06FFEB``) and only the requested pointer slots are repointed.
    """
    if not slots:
        raise ValueError("update_cube_curve_cow requires at least one target slot")
    if cube_name not in JK04C_CUBE_SPECS:
        raise KeyError(f"unknown pointer cube {cube_name!r}")

    spec = JK04C_CUBE_SPECS[cube_name]
    cube = decode_pointer_cube(rom_buf, spec)
    encoded = encode_q4_u8_curve(curve)

    # Validate all coordinates upfront (including Cube #4 mode-8 anomaly guard).
    target_set = {(cube_name, coord) for coord in slots}
    old_addrs = {cube.get_pointer(*coord) for coord in slots}
    ff_start = FREE_FLASH_START if allocator is None else allocator.start
    ff_end = FREE_FLASH_END if allocator is None else allocator.end

    if len(old_addrs) == 1:
        sole_addr = next(iter(old_addrs))
        if ff_start <= sole_addr < ff_end:
            existing_curve, existing_end = decode_q4_u8_curve(rom_buf, sole_addr)
            del existing_curve
            old_len = existing_end - sole_addr
            all_refs = set(find_global_curve_references(rom_buf, sole_addr, specs=JK04C_CUBE_SPECS))
            if existing_end <= ff_end and old_len == len(encoded) and all_refs.issubset(target_set):
                rom_buf[sole_addr:existing_end] = encoded
                return sole_addr

    alloc = FreeFlashAllocator.from_rom(rom_buf) if allocator is None else allocator
    new_addr = alloc.allocate(rom_buf, encoded, align=1)
    for coord in slots:
        struct.pack_into(">I", rom_buf, spec.slot_rom_offset(coord), new_addr)
    return new_addr


__all__ = [
    "FREE_FLASH_END",
    "FREE_FLASH_SIZE",
    "FREE_FLASH_START",
    "JK04C_CUBE_SPECS",
    "POOL1_END",
    "POOL1_START",
    "POOL2_END",
    "POOL2_START",
    "CubeCoord",
    "FreeFlashAllocator",
    "FreeFlashCorruptionError",
    "FreeFlashError",
    "FreeFlashExhaustedError",
    "PointerCube",
    "PointerCubeSpec",
    "decode_all_jk04c_cubes",
    "decode_pointer_cube",
    "find_global_curve_references",
    "scan_jk04c_curve_pools",
    "scan_q4_u8_pool",
    "update_cube_curve_cow",
]
