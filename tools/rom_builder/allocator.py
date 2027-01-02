"""Layer-0 stdlib-only deterministic N-window Flash/RAM allocator (>= 0x008200).

Packs feature allocation groups deterministically into N declared Flash
intervals strictly within ``[0x008200..flash_end)`` and audited on-chip RAM
windows.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/allocator.py``. Contains
zero imports from ``tools.*``, ``romcore``, ``patches``, ``kb``, or third-party
packages.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

from .errors import AllocationError, NonErasedFlashError

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

MIN_PATCH_FLASH_ADDR = 0x008200
CAL_WINDOW_END = 0x020000
DEFAULT_ALIGN = 4
SH2E_SHORT_BRANCH_MAX = 4094
SH705X_RAM_MIN = 0xFFFE8000
SH705X_RAM_MAX = 0xFFFFC000

MemorySpace = Literal["flash", "ram"]

__all__ = [
    "CAL_WINDOW_END",
    "DEFAULT_ALIGN",
    "MIN_PATCH_FLASH_ADDR",
    "SH2E_SHORT_BRANCH_MAX",
    "SH705X_RAM_MAX",
    "SH705X_RAM_MIN",
    "AddressInterval",
    "AllocationPlan",
    "AllocationUnit",
    "AtomicGroup",
    "MemorySpace",
    "MemoryWindow",
    "PlacedUnit",
    "carve_intervals",
    "coalesce_intervals",
    "occupied_cal_region_windows",
    "pack_groups",
]


def _align_up(addr: int, align: int) -> int:
    if align <= 1:
        return addr
    rem = addr % align
    return addr if rem == 0 else addr + (align - rem)


def _check_align(align: int, ctx: str) -> None:
    if type(align) is not int or align < 1 or (align & (align - 1)) != 0:
        raise AllocationError(f"{ctx}: alignment must be a power of two >= 1, got {align!r}")


@dataclass(frozen=True)
class AddressInterval:
    """Half-open ``[start, end)`` address interval."""

    start: int
    end: int
    label: str = ""

    def __post_init__(self) -> None:
        if type(self.start) is not int or type(self.end) is not int:
            raise AllocationError(
                f"interval {self.label!r} bounds must be integers: ({self.start!r}, {self.end!r})"
            )
        if self.start < 0 or self.end <= self.start:
            raise AllocationError(
                f"interval {self.label!r} must satisfy 0 <= start < end, "
                f"got [{self.start:#x}, {self.end:#x})"
            )

    @property
    def size(self) -> int:
        return self.end - self.start

    def overlaps(self, other: AddressInterval) -> bool:
        return self.start < other.end and other.start < self.end

    def contains(self, other: AddressInterval) -> bool:
        return self.start <= other.start and other.end <= self.end

    def contains_addr(self, addr: int) -> bool:
        return self.start <= addr < self.end

    def intersection(self, other: AddressInterval) -> AddressInterval | None:
        lo = max(self.start, other.start)
        hi = min(self.end, other.end)
        if lo >= hi:
            return None
        return AddressInterval(lo, hi, self.label or other.label)


@dataclass(frozen=True)
class MemoryWindow:
    """Declared Flash or RAM allocation window with optional exclusions.

    ``is_tail=True`` marks a separate post-discontinuity tail window (such as a
    Gen D tail past the ROM-resident kernel or a tight SH7058 tail separated
    from ``cal_envelope``), not merely a single coalesced window extending to
    the end of Flash.
    """

    name: str
    start: int
    end: int
    verified: bool = True
    is_tail: bool = False
    exclusions: tuple[AddressInterval, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise AllocationError("MemoryWindow.name must be a non-empty string")
        if type(self.start) is not int or type(self.end) is not int:
            raise AllocationError(f"window {self.name!r} bounds must be integers")
        if self.start < 0 or self.end <= self.start:
            raise AllocationError(
                f"window {self.name!r} must satisfy 0 <= start < end, "
                f"got [{self.start:#x}, {self.end:#x})"
            )
        if type(self.verified) is not bool or type(self.is_tail) is not bool:
            raise AllocationError(f"window {self.name!r} flags must be booleans")
        for exc in self.exclusions:
            if not isinstance(exc, AddressInterval):
                raise AllocationError(
                    f"window {self.name!r} exclusions must be AddressInterval items"
                )

    @property
    def interval(self) -> AddressInterval:
        return AddressInterval(self.start, self.end, self.name)

    @property
    def size(self) -> int:
        return self.end - self.start


@dataclass(frozen=True)
class AllocationUnit:
    """One code or data unit placed inside an ``AtomicGroup``."""

    key: str
    size: int
    align: int = DEFAULT_ALIGN
    offset_in_group: int | None = None
    feature: str = ""
    section_id: str | None = None
    is_data: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.key, str) or not self.key.strip():
            raise AllocationError("AllocationUnit.key must be a non-empty string")
        if type(self.size) is not int or self.size <= 0:
            raise AllocationError(
                f"unit {self.key!r}: size must be positive int, got {self.size!r}"
            )
        _check_align(self.align, f"unit {self.key!r}")
        if self.offset_in_group is not None and (
            type(self.offset_in_group) is not int or self.offset_in_group < 0
        ):
            raise AllocationError(
                f"unit {self.key!r}: offset_in_group must be int >= 0, got {self.offset_in_group!r}"
            )


@dataclass(frozen=True)
class AtomicGroup:
    """Group of units that must be placed contiguously inside one single window.

    Used for units linked by SH-2E short relative branches (``bra``/``bsr``,
    range ``[-4096, +4094]``) or fixed base-relative offsets (e.g.,
    ``adapters + adapter_helper``, ``cruise_free``, ``spark_cut + spark_events``).
    """

    key: str
    units: tuple[AllocationUnit, ...]
    align: int = DEFAULT_ALIGN
    max_span: int | None = None
    fixed_base: int | None = None
    feature: str = ""
    prefer_code_region: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.key, str) or not self.key.strip():
            raise AllocationError("AtomicGroup.key must be a non-empty string")
        if not self.units:
            raise AllocationError(f"group {self.key!r} must contain at least one unit")
        _check_align(self.align, f"group {self.key!r}")
        if self.max_span is not None and (type(self.max_span) is not int or self.max_span <= 0):
            raise AllocationError(f"group {self.key!r}: invalid max_span {self.max_span!r}")
        if self.fixed_base is not None and (
            type(self.fixed_base) is not int or self.fixed_base < 0
        ):
            raise AllocationError(f"group {self.key!r}: invalid fixed_base {self.fixed_base!r}")
        if self.fixed_base is not None and (self.fixed_base % self.align) != 0:
            raise AllocationError(
                f"group {self.key!r}: fixed_base {self.fixed_base:#x} "
                f"is not aligned to {self.align}"
            )

    def resolve_internal_offsets(self) -> tuple[int, tuple[tuple[AllocationUnit, int], ...]]:
        """Return ``(total_size, ((unit, relative_offset), ...))`` inside this group."""
        resolved: list[tuple[AllocationUnit, int]] = []
        occupied: list[AddressInterval] = []
        cursor = 0
        for unit in self.units:
            if unit.offset_in_group is not None:
                off = unit.offset_in_group
                if (off % unit.align) != 0:
                    raise AllocationError(
                        f"group {self.key!r}: unit {unit.key!r} offset {off:#x} "
                        f"is not aligned to {unit.align}"
                    )
            else:
                off = _align_up(cursor, unit.align)
            span = AddressInterval(off, off + unit.size, unit.key)
            for prev in occupied:
                if prev.overlaps(span):
                    raise AllocationError(
                        f"group {self.key!r}: units {prev.label!r} and {unit.key!r} overlap"
                    )
            occupied.append(span)
            resolved.append((unit, off))
            cursor = max(cursor, span.end)

        total_size = max(span.end for span in occupied)
        if self.max_span is not None and total_size > self.max_span:
            raise AllocationError(
                f"group {self.key!r}: total span {total_size}B exceeds "
                f"short-branch limit {self.max_span}B"
            )
        return total_size, tuple(resolved)


@dataclass(frozen=True)
class PlacedUnit:
    """Resolved absolute placement of one ``AllocationUnit``."""

    key: str
    start: int
    end: int
    window_name: str
    feature: str
    group_key: str
    section_id: str | None = None

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def interval(self) -> AddressInterval:
        return AddressInterval(self.start, self.end, self.key)


@dataclass(frozen=True)
class AllocationPlan:
    """Deterministic placement output for one address space (Flash or RAM)."""

    space: MemorySpace
    placements: Mapping[str, PlacedUnit]
    occupied_windows: tuple[AddressInterval, ...]
    free_intervals: tuple[AddressInterval, ...]

    def addr(self, unit_key: str) -> int:
        return self.placements[unit_key].start

    def span(self, unit_key: str) -> AddressInterval:
        return self.placements[unit_key].interval


def coalesce_intervals(intervals: Sequence[AddressInterval]) -> tuple[AddressInterval, ...]:
    """Merge adjacent or overlapping intervals in ascending address order."""
    if not intervals:
        return ()
    ordered = sorted(intervals, key=lambda item: (item.start, item.end))
    merged: list[AddressInterval] = [ordered[0]]
    for cur in ordered[1:]:
        prev = merged[-1]
        if cur.start <= prev.end:
            merged[-1] = AddressInterval(prev.start, max(prev.end, cur.end), prev.label)
        else:
            merged.append(cur)
    return tuple(merged)


def _subtract_intervals(
    base: AddressInterval,
    cuts: Sequence[AddressInterval],
) -> tuple[AddressInterval, ...]:
    relevant = coalesce_intervals(
        [cut for cut in (base.intersection(c) for c in cuts) if cut is not None]
    )
    if not relevant:
        return (base,)
    pieces: list[AddressInterval] = []
    cursor = base.start
    for cut in relevant:
        if cursor < cut.start:
            pieces.append(AddressInterval(cursor, cut.start, base.label))
        cursor = max(cursor, cut.end)
    if cursor < base.end:
        pieces.append(AddressInterval(cursor, base.end, base.label))
    return tuple(pieces)


def _validate_window(
    window: MemoryWindow,
    *,
    space: MemorySpace,
    flash_size: int | None,
    ram_bounds: tuple[int, int],
) -> None:
    if space == "flash":
        if window.start < MIN_PATCH_FLASH_ADDR:
            raise AllocationError(
                f"flash window {window.name!r} starts at {window.start:#08x} below "
                f"minimum CAN-flashable address {MIN_PATCH_FLASH_ADDR:#08x}"
            )
        if flash_size is not None and window.end > flash_size:
            raise AllocationError(
                f"flash window {window.name!r} ends at {window.end:#08x} beyond "
                f"flash_size {flash_size:#08x}"
            )
        return
    ram_lo, ram_hi = ram_bounds
    if window.start < ram_lo or window.end > ram_hi:
        raise AllocationError(
            f"ram window {window.name!r} [{window.start:#010x}..{window.end:#010x}) "
            f"lies outside valid RAM [{ram_lo:#010x}..{ram_hi:#010x})"
        )


def _collect_active_windows(
    windows: Sequence[MemoryWindow],
    *,
    space: MemorySpace,
    flash_size: int | None,
    allow_tail_windows: bool,
    ram_bounds: tuple[int, int],
) -> list[MemoryWindow]:
    seen_names: set[str] = set()
    active_windows: list[MemoryWindow] = []
    for win in windows:
        if win.name in seen_names:
            raise AllocationError(f"duplicate {space} window name {win.name!r}")
        seen_names.add(win.name)
        _validate_window(win, space=space, flash_size=flash_size, ram_bounds=ram_bounds)
        if not win.verified or (win.is_tail and not allow_tail_windows):
            continue
        active_windows.append(win)
    by_start = sorted(active_windows, key=lambda item: (item.start, item.end))
    for idx in range(len(by_start) - 1):
        left, right = by_start[idx], by_start[idx + 1]
        if left.interval.overlaps(right.interval):
            raise AllocationError(f"overlapping {space} windows {left.name!r} and {right.name!r}")
    return active_windows


def carve_intervals(  # noqa: PLR0913
    windows: Sequence[MemoryWindow],
    *,
    space: MemorySpace,
    flash_size: int | None = None,
    reserved: Sequence[AddressInterval] = (),
    allow_tail_windows: bool = True,
    ram_bounds: tuple[int, int] = (SH705X_RAM_MIN, SH705X_RAM_MAX),
) -> tuple[tuple[str, AddressInterval], ...]:
    """Validate windows and return carved usable sub-intervals in deterministic order.

    Strictly forbids any Flash window below ``0x008200`` (even if unverified or
    disabled), skips unverified windows, skips separate post-discontinuity tail
    windows (``is_tail=True``) unless opted in via ``allow_tail_windows=True``
    with ``verified=True``, rejects overlapping usable windows, and carves out
    all declared exclusions and reserved ranges.
    """
    if space not in ("flash", "ram"):
        raise AllocationError(f"unsupported memory space {space!r}")
    if space == "flash" and flash_size is not None and flash_size <= MIN_PATCH_FLASH_ADDR:
        raise AllocationError(f"invalid flash_size {flash_size:#x}")

    active_windows = _collect_active_windows(
        windows,
        space=space,
        flash_size=flash_size,
        allow_tail_windows=allow_tail_windows,
        ram_bounds=ram_bounds,
    )
    carved: list[tuple[str, AddressInterval]] = []
    for win in active_windows:
        all_cuts = (*win.exclusions, *reserved)
        carved.extend((win.name, piece) for piece in _subtract_intervals(win.interval, all_cuts))
    return tuple(carved)


def _check_erased_flash(
    image: bytes | bytearray | None,
    span: AddressInterval,
    group_key: str,
) -> None:
    if image is None:
        return
    if span.end > len(image):
        raise AllocationError(
            f"group {group_key!r}: placement [{span.start:#08x}..{span.end:#08x}) "
            f"exceeds image length {len(image):#08x}"
        )
    if bytes(memoryview(image)[span.start : span.end]) != b"\xff" * (span.end - span.start):
        raise NonErasedFlashError(
            f"group {group_key!r}: flash range [{span.start:#08x}..{span.end:#08x}) "
            "contains non-0xFF bytes"
        )


def _consume_slot(
    free: list[tuple[str, AddressInterval]],
    index: int,
    placed: AddressInterval,
) -> str:
    win_name, interval = free[index]
    replacement: list[tuple[str, AddressInterval]] = []
    if interval.start < placed.start:
        replacement.append((win_name, AddressInterval(interval.start, placed.start, win_name)))
    if placed.end < interval.end:
        replacement.append((win_name, AddressInterval(placed.end, interval.end, win_name)))
    free[index : index + 1] = replacement
    return win_name


def _find_fixed_slot(
    free: list[tuple[str, AddressInterval]],
    base: int,
    total_size: int,
    group_key: str,
) -> tuple[int, AddressInterval]:
    target = AddressInterval(base, base + total_size, group_key)
    for idx, (_win_name, interval) in enumerate(free):
        if interval.contains(target):
            return idx, target
    raise AllocationError(
        f"group {group_key!r}: fixed placement [{target.start:#08x}..{target.end:#08x}) "
        "does not fit inside any carved verified free interval"
    )


def _find_dynamic_slot(
    free: list[tuple[str, AddressInterval]],
    group: AtomicGroup,
    total_size: int,
    *,
    space: MemorySpace,
) -> tuple[int, AddressInterval]:
    indices = list(range(len(free)))
    if space == "flash" and group.prefer_code_region:
        code_indices = [i for i in indices if free[i][1].start >= CAL_WINDOW_END]
        cal_indices = [i for i in indices if free[i][1].start < CAL_WINDOW_END]
        indices = code_indices + cal_indices
    elif space == "ram":
        indices.sort(key=lambda i: (free[i][1].size, i))
    for idx in indices:
        _win_name, interval = free[idx]
        candidate_start = _align_up(interval.start, group.align)
        if candidate_start + total_size <= interval.end:
            return idx, AddressInterval(candidate_start, candidate_start + total_size, group.key)
    raise AllocationError(
        f"group {group.key!r} ({total_size}B, align={group.align}): "
        f"insufficient contiguous {space} space in verified windows"
    )


def _group_effective_align(
    group: AtomicGroup,
    offsets: Sequence[tuple[AllocationUnit, int]],
) -> int:
    effective = group.align
    for unit, _off in offsets:
        effective = max(effective, unit.align)
    return effective


def _compute_occupied_windows(
    placements: Mapping[str, PlacedUnit],
    carved_base: Sequence[tuple[str, AddressInterval]],
) -> tuple[AddressInterval, ...]:
    by_carved: dict[tuple[int, int], list[AddressInterval]] = {}
    for _win_name, interval in carved_base:
        by_carved[(interval.start, interval.end)] = []
    for placed in placements.values():
        span = placed.interval
        matched = False
        for _win_name, interval in carved_base:
            if interval.contains(span):
                by_carved[(interval.start, interval.end)].append(span)
                matched = True
                break
        if not matched:
            raise AllocationError(f"placed unit {placed.key!r} outside carved intervals")
    occupied: list[AddressInterval] = []
    for spans in by_carved.values():
        if spans:
            occupied.extend(coalesce_intervals(spans))
    return tuple(sorted(occupied, key=lambda item: (item.start, item.end)))


def pack_groups(  # noqa: PLR0913
    groups: Sequence[AtomicGroup],
    windows: Sequence[MemoryWindow],
    *,
    space: MemorySpace,
    flash_size: int | None = None,
    reserved: Sequence[AddressInterval] = (),
    allow_tail_windows: bool = True,
    image: bytes | bytearray | None = None,
    ram_bounds: tuple[int, int] = (SH705X_RAM_MIN, SH705X_RAM_MAX),
) -> AllocationPlan:
    """Deterministically pack atomic groups into N verified Flash or RAM windows."""
    carved_base = carve_intervals(
        windows,
        space=space,
        flash_size=flash_size,
        reserved=reserved,
        allow_tail_windows=allow_tail_windows,
        ram_bounds=ram_bounds,
    )
    free: list[tuple[str, AddressInterval]] = list(carved_base)
    resolved_groups: list[tuple[AtomicGroup, int, tuple[tuple[AllocationUnit, int], ...]]] = []
    seen_group_keys: set[str] = set()
    seen_unit_keys: set[str] = set()
    for group in groups:
        if group.key in seen_group_keys:
            raise AllocationError(f"duplicate atomic group key {group.key!r}")
        seen_group_keys.add(group.key)
        total_size, offsets = group.resolve_internal_offsets()
        for unit, _off in offsets:
            if unit.key in seen_unit_keys:
                raise AllocationError(f"duplicate allocation unit key {unit.key!r}")
            seen_unit_keys.add(unit.key)
        resolved_groups.append((group, total_size, offsets))

    fixed_first = [item for item in resolved_groups if item[0].fixed_base is not None]
    dynamic_next = [item for item in resolved_groups if item[0].fixed_base is None]

    placements: dict[str, PlacedUnit] = {}
    for group, total_size, offsets in fixed_first + dynamic_next:
        eff_align = _group_effective_align(group, offsets)
        eff_group = (
            group
            if eff_align == group.align
            else AtomicGroup(
                key=group.key,
                units=group.units,
                align=eff_align,
                max_span=group.max_span,
                fixed_base=group.fixed_base,
                feature=group.feature,
                prefer_code_region=group.prefer_code_region,
            )
        )
        if eff_group.fixed_base is not None:
            idx, span = _find_fixed_slot(free, eff_group.fixed_base, total_size, eff_group.key)
        else:
            idx, span = _find_dynamic_slot(free, eff_group, total_size, space=space)
        if space == "flash":
            _check_erased_flash(image, span, eff_group.key)
        win_name = _consume_slot(free, idx, span)
        for unit, rel_off in offsets:
            u_start = span.start + rel_off
            u_end = u_start + unit.size
            placements[unit.key] = PlacedUnit(
                key=unit.key,
                start=u_start,
                end=u_end,
                window_name=win_name,
                feature=unit.feature or eff_group.feature,
                group_key=eff_group.key,
                section_id=unit.section_id,
            )

    occupied_windows = _compute_occupied_windows(placements, carved_base)
    remaining = tuple(interval for _win_name, interval in free)
    return AllocationPlan(
        space=space,
        placements=MappingProxyType(placements),
        occupied_windows=occupied_windows,
        free_intervals=remaining,
    )


def occupied_cal_region_windows(plan: AllocationPlan) -> tuple[AddressInterval, ...]:
    """Return all occupied Flash intervals intersecting ``[0x008200..0x020000)``."""
    if plan.space != "flash":
        return ()
    cal_region = AddressInterval(MIN_PATCH_FLASH_ADDR, CAL_WINDOW_END, "cal_region")
    hits = [hit for hit in (win.intersection(cal_region) for win in plan.occupied_windows) if hit]
    return tuple(hits)
