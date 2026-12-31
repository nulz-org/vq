"""Strict free-flash discovery, RAM-window audit, and HCAN1 mailbox discovery over L0 + ROMs.

Supports semi-automated layout onboarding for all 34 ECM layouts:
- Free-flash discovery strictly inside ``[0x008200..flash_end)`` with stock-reference
  exclusion (L0 function references, xrefs, 32-bit ROM literal pools, checksums,
  embedded ROM IDs, and conservative tail margins).
- RAM-window audit helpers with SH7059 ``Service 0xA0/01`` boundary & NMI
  verification and mandatory exclusion of hidden indexed stock RAM buffers:
  - ``0xFFFF013C..0xFFFF0800`` debug RAM monitor on all SH7058 layouts,
  - ``18 x 116 B`` array ``0xFFFEC700..0xFFFED300`` and ``2,048 B`` copy buffer
    ``0xFFFEE200..0xFFFEEFC0`` on late Gen D SH7059 layouts.
- Deterministic HCAN1 mailbox table discovery across 30-, 36-, and 37-record drivers
  (including Gen B ``SH705828N`` and Gen D ``SH7059``) plus zero-``table_free``
  ICC ROM identification.
"""

from __future__ import annotations

import bisect
import csv
import re
import struct
import sys
from array import array
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from romcore import layout_model, rom_checksums, rom_homology

from tools.rom_builder import allocator, mailbox
from tools.sh_elf_run import verify_sh7059_ram_test

if TYPE_CHECKING:
    from collections.abc import Mapping

ROOT = Path(__file__).resolve().parents[1]

MIN_WRITABLE_FLASH = allocator.MIN_PATCH_FLASH_ADDR  # 0x008200
CAL_WINDOW_END = allocator.CAL_WINDOW_END  # 0x020000
TAIL_CHECKSUM_GUARD = 0x80
SH7058_RAM_START = 0xFFFF0000
SH7059_RAM_START = 0xFFFE8000
SH705X_STACK_GUARD_START = 0xFFFF7000
SH705X_RAM_END = 0xFFFFC000

GEN_D_LAYOUTS: frozenset[str] = frozenset({"3wj0c", "6wa0b", "6ga0b", "6gc0b", "6ge0c", "6gg0c"})
GEN_B_LAYOUTS: frozenset[str] = frozenset({"1nh0c", "1nh0d", "1nf2d", "1mb6a"})

# Mandatory hidden indexed stock RAM buffer exclusions (not individually visible as
# per-byte literal references in static L0 scans).
SH7058_DEBUG_RAM_MONITOR: tuple[int, int, str] = (
    0xFFFF013C,
    0xFFFF0800,
    "sh7058_debug_ram_monitor",
)
GEN_D_HIDDEN_ARRAY_EXCLUSION: tuple[int, int, str] = (
    0xFFFEC400,
    0xFFFED300,
    "sh7059_gen_d_hidden_indexed_arrays",
)
GEN_D_HIDDEN_COPY_BUFFER_EXCLUSION: tuple[int, int, str] = (
    0xFFFEE200,
    0xFFFEEFC0,
    "sh7059_gen_d_2048b_copy_buffer",
)


@dataclass(frozen=True)
class DiscoveredFlashWindow:
    """One verified erased flash interval inside ``[0x008200..flash_end)``."""

    name: str
    start: int
    end: int
    in_cal_region: bool
    is_tail: bool
    exclusions: tuple[tuple[int, int], ...] = ()

    @property
    def size(self) -> int:
        return self.end - self.start


@dataclass(frozen=True)
class FlashDiscoveryReport:
    """Result of strict free-flash discovery for one ECM layout across all sibling ROMs."""

    layout_id: str
    canonical_rom: str
    flash_size: int
    windows: tuple[DiscoveredFlashWindow, ...]
    excluded_stock_references: tuple[int, ...]


@dataclass(frozen=True)
class MandatoryRamExclusion:
    """One mandatory hidden indexed RAM exclusion applied during RAM audit."""

    start: int
    end: int
    reason: str


@dataclass(frozen=True)
class DiscoveredRamWindow:
    """One candidate unreferenced contiguous RAM window."""

    name: str
    start: int
    end: int

    @property
    def size(self) -> int:
        return self.end - self.start


@dataclass(frozen=True)
class RamAuditReport:
    """RAM-window audit result with mandatory hidden-buffer exclusions and 0xA0/01 check."""

    layout_id: str
    canonical_rom: str
    mcu: str
    ram_start: int
    ram_usable_end: int
    windows: tuple[DiscoveredRamWindow, ...]
    mandatory_exclusions: tuple[MandatoryRamExclusion, ...]
    service_a001: verify_sh7059_ram_test.LocatedServiceA001 | None
    nmi_verified: bool
    referenced_address_count: int


@dataclass(frozen=True)
class DiscoveredMailboxTable:
    """Verified HCAN1 mailbox table specification and fleet allocation status for one layout."""

    layout_id: str
    canonical_rom: str
    spec: mailbox.Hcan1MailboxTableSpec
    driver_generation: str  # "sh7058_30" | "gen_b_36" | "sh7059_36" | "gen_d_37"
    normal_roms: tuple[str, ...]
    zero_table_free_icc_roms: tuple[str, ...]


def _merge_exclusions(exclusions: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for lo, hi in sorted(exclusions):
        if lo >= hi:
            continue
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def _subtract_intervals(
    intervals: list[tuple[int, int]],
    exclusions: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    if not exclusions:
        return intervals
    merged = _merge_exclusions(exclusions)
    out: list[tuple[int, int]] = []
    for start, end in intervals:
        cur = start
        for ex_lo, ex_hi in merged:
            if ex_hi <= cur:
                continue
            if ex_lo >= end:
                break
            if ex_lo > cur:
                out.append((cur, ex_lo))
            cur = max(cur, ex_hi)
        if cur < end:
            out.append((cur, end))
    return out


def _collect_l0_references(
    layout_id: str,
    root: Path,
) -> tuple[set[int], set[int], list[tuple[int, int]]]:
    """Return ``(flash_refs, ram_rw_refs, ram_literal_func_pairs)`` from L0 CSV exports."""
    l0_dir = root / "l0" / layout_id
    flash_refs: set[int] = set()
    ram_rw_refs: set[int] = set()
    ram_lit_pairs: list[tuple[int, int]] = []

    refs_csv = l0_dir / "function_references.csv"
    if refs_csv.is_file():
        with refs_csv.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                addr = int(row["ref_addr"], 16)
                if MIN_WRITABLE_FLASH <= addr < 0x00200000:
                    flash_refs.add(addr)
                elif SH7059_RAM_START <= addr < SH705X_RAM_END:
                    ram_rw_refs.add(addr)

    xrefs_csv = l0_dir / "xrefs.csv"
    if xrefs_csv.is_file():
        with xrefs_csv.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                addr = int(row["periph_addr"], 16)
                kind = str(row.get("kind") or "").strip().upper()
                if MIN_WRITABLE_FLASH <= addr < 0x00200000:
                    flash_refs.add(addr)
                elif SH7059_RAM_START <= addr < SH705X_RAM_END:
                    # 'R'/'W'/'D' are direct memory dereferences; 'L' covers both
                    # pointer bases for indexed arrays and signed negative 32-bit
                    # constants (e.g. -0x974A = 0xFFFF68B6), filtered by SH-2E use.
                    if kind == "L":
                        ram_lit_pairs.append((int(row["func_addr"], 16), addr))
                    else:
                        ram_rw_refs.add(addr)
    return flash_refs, ram_rw_refs, ram_lit_pairs


def _load_function_ranges_by_func(
    layout_id: str,
    root: Path,
) -> dict[int, list[tuple[int, int]]]:
    ranges_csv = root / "l0" / layout_id / "function_ranges.csv"
    by_func: dict[int, list[tuple[int, int]]] = {}
    if not ranges_csv.is_file():
        return by_func
    with ranges_csv.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            fa = int(row["func_addr"], 16)
            start = int(row["start"], 16)
            by_func.setdefault(fa, []).append((start, start + int(row["len"])))
    return by_func


def _is_sh2e_memory_deref(word: int, tracked: set[int]) -> bool:
    hi = word >> 12
    rn = (word >> 8) & 0xF
    rm = (word >> 4) & 0xF
    lo4 = word & 0xF
    return (
        (hi == 0x2 and lo4 in (0, 1, 2, 4, 5, 6) and rn in tracked)
        or (hi == 0x6 and lo4 in (0, 1, 2, 4, 5, 6) and rm in tracked)
        or (hi == 0x0 and lo4 in (4, 5, 6) and rn in tracked)
        or (hi == 0x0 and lo4 in (12, 13, 14) and rm in tracked)
        or (hi == 0x1 and rn in tracked)
        or (hi == 0x5 and rm in tracked)
        or (hi == 0x8 and rn in (0, 1, 4, 5) and rm in tracked)
        or (hi == 0xF and lo4 in (6, 8, 9) and rm in tracked)
        or (hi == 0xF and lo4 in (7, 10, 11) and rn in tracked)
        or (hi == 0x4 and (word & 0xFF) == 0x1E and rn in tracked)
    )


def _step_tracked_regs(word: int, tracked: set[int]) -> bool | None:
    """Update ``tracked`` for one SH-2E opcode; return True/False on decision, None to continue."""
    hi = word >> 12
    rn = (word >> 8) & 0xF
    rm = (word >> 4) & 0xF
    lo4 = word & 0xF
    if hi == 0x6 and lo4 == 0x3:
        if rm in tracked:
            tracked.add(rn)
        else:
            tracked.discard(rn)
        return None
    if hi == 0x3 and lo4 == 0xC and rm in tracked:
        tracked.add(rn)
        return None
    if _is_sh2e_memory_deref(word, tracked):
        return True
    if hi == 0xB or (hi == 0x4 and (word & 0xFF) in (0x0B, 0x2B)):
        if tracked & {4, 5, 6, 7}:
            return True
        tracked -= {0, 1, 2, 3, 4, 5, 6, 7}
    elif word == 0x000B:
        return bool(tracked & {0})
    elif hi in (0xE, 0x9, 0xD) and rn in tracked:
        tracked.discard(rn)
    return False if not tracked else None


def _is_sh2e_pointer_usage(words: array[int], ins_idx: int, reg: int, end_idx: int) -> bool:
    """Return True if ``r{reg}`` loaded by ``mov.l`` is used as a memory pointer/arg."""
    tracked: set[int] = {reg}
    limit = min(end_idx, ins_idx + 24)
    for k in range(ins_idx + 1, limit):
        decision = _step_tracked_regs(words[k], tracked)
        if decision is not None:
            return decision
    return False


def _scan_segment_pointer_literals(
    rom_data: bytes,
    words: array[int],
    segment: tuple[int, int],
    remaining: set[int],
    ptr_addrs: set[int],
) -> None:
    seg_start, seg_end = segment
    unpack_u32 = struct.Struct(">I").unpack_from
    rom_len = len(rom_data)
    end_w = min(len(words), seg_end >> 1)
    for idx_w in range(seg_start >> 1, end_w):
        word = words[idx_w]
        if (word & 0xF000) != 0xD000:
            continue
        ins = idx_w << 1
        pool = (ins & ~3) + 4 + ((word & 0xFF) << 2)
        if pool + 4 > rom_len:
            continue
        val = unpack_u32(rom_data, pool)[0]
        if val in remaining and _is_sh2e_pointer_usage(words, idx_w, (word >> 8) & 0xF, end_w):
            ptr_addrs.add(val)
            remaining.discard(val)
            if not remaining:
                break


def _filter_pointer_literal_ram_refs(
    layout_id: str,
    rom_data: bytes,
    ram_lit_pairs: list[tuple[int, int]],
    root: Path,
) -> set[int]:
    """Keep ``kind=='L'`` RAM literals used as memory bases/pointer args, drop pure constants."""
    if not ram_lit_pairs:
        return set()
    by_func = _load_function_ranges_by_func(layout_id, root)
    words = array("H")
    words.frombytes(rom_data)
    if sys.byteorder != "big":
        words.byteswap()

    addrs_by_func: dict[int, set[int]] = {}
    for fa, addr in ram_lit_pairs:
        addrs_by_func.setdefault(fa, set()).add(addr)

    ptr_addrs: set[int] = set()
    for fa, targets in addrs_by_func.items():
        remaining = targets - ptr_addrs
        if not remaining:
            continue
        for segment in by_func.get(fa, ()):
            _scan_segment_pointer_literals(rom_data, words, segment, remaining, ptr_addrs)
            if not remaining:
                break
    return ptr_addrs


def _load_function_ranges(layout_id: str, root: Path) -> tuple[list[int], list[int]]:
    ranges_csv = root / "l0" / layout_id / "function_ranges.csv"
    if not ranges_csv.is_file():
        return [], []
    pairs: list[tuple[int, int]] = []
    with ranges_csv.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            start = int(row["start"], 16)
            pairs.append((start, start + int(row["len"])))
    pairs.sort()
    return [s for s, _ in pairs], [e for _, e in pairs]


def _scan_code_movl_literals(  # noqa: PLR0913
    data: bytes,
    *,
    lo: int,
    hi: int,
    func_starts: list[int] | None = None,
    func_ends: list[int] | None = None,
    code_start: int = CAL_WINDOW_END,
) -> set[int]:
    """Scan all 32-bit values loaded by ``mov.l @(disp,pc),rN`` inside L0 code ranges."""
    found: set[int] = set()
    limit = len(data) - 1
    ranges_pair = (
        (func_starts, func_ends)
        if (func_starts is not None and func_ends is not None and len(func_starts) > 0)
        else None
    )
    intervals = (
        list(zip(ranges_pair[0], ranges_pair[1], strict=True))
        if ranges_pair is not None
        else [(code_start, limit)]
    )

    words = array("H")
    words.frombytes(data)
    if sys.byteorder != "big":
        words.byteswap()
    unpack_u32 = struct.Struct(">I").unpack_from

    for seg_start, seg_end in intervals:
        a = max(code_start, seg_start) & ~1
        b = min(limit, seg_end)
        for idx_w in range(a >> 1, b >> 1):
            word = words[idx_w]
            if (word & 0xF000) != 0xD000:
                continue
            ins = idx_w << 1
            pool = (ins & ~3) + 4 + ((word & 0xFF) << 2)
            if pool + 4 > len(data):
                continue
            if ranges_pair is not None:
                f_starts, f_ends = ranges_pair
                f_idx = bisect.bisect_right(f_starts, pool) - 1
                if f_idx >= 0 and pool < f_ends[f_idx]:
                    continue
            val = unpack_u32(data, pool)[0]
            if lo <= val < hi:
                found.add(val)
    return found


def _erased_ff_runs(
    images: list[bytes], start: int, end: int, min_len: int
) -> list[tuple[int, int]]:
    """Find contiguous byte runs where ALL sibling ROMs hold 0xFF."""
    if not images:
        return []
    length = end - start
    if length < min_len:
        return []
    if len(images) == 1:
        common = images[0][start:end]
    else:
        acc = int.from_bytes(images[0][start:end], "big")
        for img in images[1:]:
            acc &= int.from_bytes(img[start:end], "big")
        common = acc.to_bytes(length, "big")

    pattern = re.compile(rb"\xff{" + str(min_len).encode("ascii") + rb",}")
    return [(start + m.start(), start + m.end()) for m in pattern.finditer(common)]


def _build_flash_window_segment(  # noqa: PLR0913
    seg_start: int,
    seg_end: int,
    *,
    run_idx: int,
    scan_end: int,
    min_window_bytes: int,
    all_refs: set[int],
    excluded_in_runs: list[int],
) -> DiscoveredFlashWindow | None:
    if seg_end - seg_start < min_window_bytes:
        return None
    refs_inside = sorted(addr for addr in all_refs if seg_start <= addr < seg_end)
    excluded_in_runs.extend(refs_inside)
    ex_pairs = _merge_exclusions(
        [(addr & ~3, min(seg_end, (addr & ~3) + 4)) for addr in refs_inside]
    )
    usable = _subtract_intervals([(seg_start, seg_end)], ex_pairs)
    if sum(b - a for a, b in usable) < min_window_bytes:
        return None
    in_cal = seg_start < CAL_WINDOW_END
    is_tail = seg_end >= scan_end - 0x400
    name = "verified_tail" if is_tail else ("cal_envelope" if in_cal else f"window_{run_idx}")
    return DiscoveredFlashWindow(
        name=name,
        start=seg_start,
        end=seg_end,
        in_cal_region=in_cal,
        is_tail=is_tail,
        exclusions=tuple(ex_pairs),
    )


def discover_free_flash_windows(
    layout_id: str,
    *,
    root: Path = ROOT,
    min_window_bytes: int = 0x200,
    boundary_margin: int = 0x10,
    images: Mapping[str, rom_homology.Image] | None = None,
) -> FlashDiscoveryReport:
    """Discover strict free-flash windows in ``[0x008200..flash_end)`` with reference exclusion."""
    model = layout_model.load_layout_model()
    lay = model.by_code_layout[layout_id]
    all_images = rom_homology.load_images() if images is None else images
    sibling_data = [all_images[rom_id].data for rom_id in lay.roms]
    canonical_data = all_images[lay.canonical_rom].data
    flash_size = len(canonical_data)
    scan_end = flash_size - TAIL_CHECKSUM_GUARD

    raw_runs = _erased_ff_runs(sibling_data, MIN_WRITABLE_FLASH, scan_end, min_window_bytes)
    l0_flash_refs, _, _ = _collect_l0_references(layout_id, root)
    f_starts, f_ends = _load_function_ranges(layout_id, root)
    rom_lit_refs = _scan_code_movl_literals(
        canonical_data,
        lo=MIN_WRITABLE_FLASH,
        hi=flash_size,
        func_starts=f_starts,
        func_ends=f_ends,
    )

    checksum_exclusions: list[tuple[int, int]] = [(0x008200, 0x008220)]
    for rom_id in lay.roms:
        cs_layout = rom_checksums.layout_for_rom(rom_id, for_build=False)
        checksum_exclusions.extend(
            (field_addr, field_addr + field_width)
            for _name, field_addr, field_width in cs_layout.checksum_fields
        )

    all_refs = l0_flash_refs | rom_lit_refs
    excluded_in_runs: list[int] = []
    windows: list[DiscoveredFlashWindow] = []
    for run_idx, (r_start, r_end) in enumerate(raw_runs):
        w_start = (r_start + boundary_margin + 3) & ~3
        w_end = (r_end if r_end == scan_end else (r_end - boundary_margin)) & ~3
        if w_end - w_start < min_window_bytes:
            continue
        for seg_start, seg_end in _subtract_intervals([(w_start, w_end)], checksum_exclusions):
            win = _build_flash_window_segment(
                seg_start,
                seg_end,
                run_idx=run_idx,
                scan_end=scan_end,
                min_window_bytes=min_window_bytes,
                all_refs=all_refs,
                excluded_in_runs=excluded_in_runs,
            )
            if win is not None:
                windows.append(win)

    return FlashDiscoveryReport(
        layout_id=layout_id,
        canonical_rom=lay.canonical_rom,
        flash_size=flash_size,
        windows=tuple(windows),
        excluded_stock_references=tuple(sorted(set(excluded_in_runs))),
    )


def mandatory_ram_exclusions_for_layout(
    layout_id: str,
    mcu: str,
) -> tuple[MandatoryRamExclusion, ...]:
    """Return mandatory hidden indexed stock RAM buffer exclusions for ``layout_id``."""
    exclusions: list[MandatoryRamExclusion] = []
    if mcu == "SH7058":
        lo, hi, reason = SH7058_DEBUG_RAM_MONITOR
        exclusions.append(MandatoryRamExclusion(lo, hi, reason))
    if layout_id in GEN_D_LAYOUTS:
        exclusions.extend(
            MandatoryRamExclusion(lo, hi, reason)
            for lo, hi, reason in (
                GEN_D_HIDDEN_ARRAY_EXCLUSION,
                GEN_D_HIDDEN_COPY_BUFFER_EXCLUSION,
            )
        )
    return tuple(exclusions)


def audit_ram_windows(
    layout_id: str,
    *,
    root: Path = ROOT,
    min_window_bytes: int = 0x100,
    align: int = 256,
) -> RamAuditReport:
    """Audit unreferenced RAM windows with mandatory hidden-buffer exclusions and 0xA0/01 check."""
    model = layout_model.load_layout_model()
    lay = model.by_code_layout[layout_id]
    all_images = rom_homology.load_images()
    canonical_data = all_images[lay.canonical_rom].data
    mcu = "SH7059" if len(canonical_data) == 0x180000 else "SH7058"
    ram_start = SH7059_RAM_START if mcu == "SH7059" else SH7058_RAM_START
    ram_usable_end = SH705X_STACK_GUARD_START

    _, l0_ram_rw_refs, l0_ram_lit_pairs = _collect_l0_references(layout_id, root)
    l0_ram_ptr_lits = _filter_pointer_literal_ram_refs(
        layout_id, canonical_data, l0_ram_lit_pairs, root
    )
    all_ram_refs = l0_ram_rw_refs | l0_ram_ptr_lits

    mandatory = mandatory_ram_exclusions_for_layout(layout_id, mcu)
    blocked: list[tuple[int, int]] = [(ex.start, ex.end) for ex in mandatory]
    # Mark every referenced RAM address with a conservative 4-byte footprint.
    blocked.extend(
        (addr & ~3, min(ram_usable_end, (addr & ~3) + 4))
        for addr in all_ram_refs
        if ram_start <= addr < ram_usable_end
    )

    free_spans = _subtract_intervals([(ram_start, ram_usable_end)], blocked)
    windows: list[DiscoveredRamWindow] = []
    for idx, (lo, hi) in enumerate(free_spans):
        aligned_lo = ((lo + align - 1) // align) * align
        aligned_hi = (hi // align) * align
        if aligned_hi - aligned_lo >= min_window_bytes:
            windows.append(DiscoveredRamWindow(f"ram_{idx}", aligned_lo, aligned_hi))

    service_a001: verify_sh7059_ram_test.LocatedServiceA001 | None = None
    nmi_ok = False
    if mcu == "SH7059":
        service_a001 = verify_sh7059_ram_test.locate_service_a001_witnesses(
            canonical_data, layout_id=layout_id, rom=lay.canonical_rom
        )
        nmi_ok = service_a001.nmi.zero_ecu_ram

    return RamAuditReport(
        layout_id=layout_id,
        canonical_rom=lay.canonical_rom,
        mcu=mcu,
        ram_start=ram_start,
        ram_usable_end=ram_usable_end,
        windows=tuple(windows),
        mandatory_exclusions=mandatory,
        service_a001=service_a001,
        nmi_verified=nmi_ok,
        referenced_address_count=len(all_ram_refs),
    )


def _locate_table_start_and_count(
    layout_id: str,
    canonical_data: bytes,
) -> tuple[int, int, str]:
    # 1. 36/37-record MB1-alias driver (SH7059 + facelift SH705828N Gen B):
    #    CAN ID 0x551 feedback record is always 0xA308AA20 at rec[32] (offset +0x80).
    pos_a3 = canonical_data.find(b"\xa3\x08\xaa\x20", MIN_WRITABLE_FLASH, 0x10000)
    if pos_a3 != -1:
        table_start = pos_a3 - 32 * 4
        if layout_id in GEN_D_LAYOUTS:
            return table_start, 37, "gen_d_37"
        if layout_id in GEN_B_LAYOUTS or len(canonical_data) == 0x100000:
            return table_start, 36, "gen_b_36"
        return table_start, 36, "sh7059_36"

    # 2. 30-record SH7058 driver: diagnostic MB28..30 (rec[27..29]) hold
    #    04000000 02000000 02000000, and 0x551 (0x0308AA20) appears inside rec[0..25].
    diag_sig = b"\x04\x00\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00"
    search_off = MIN_WRITABLE_FLASH
    while True:
        pos = canonical_data.find(diag_sig, search_off, 0x10000)
        if pos == -1:
            break
        search_off = pos + 2
        cand_start = pos - 27 * 4
        if cand_start < MIN_WRITABLE_FLASH:
            continue
        cand_spec = mailbox.Hcan1MailboxTableSpec(
            cand_start, 30, mailbox.SH7058_VALID_TX_TYPES, off_table_mb31_available=True
        )
        try:
            scan = mailbox.scan_mailbox_table(canonical_data, cand_spec)
        except mailbox.MailboxAllocationError:
            continue
        if 0x551 in scan.active_can_ids:
            return cand_start, 30, "sh7058_30"

    raise ValueError(f"{layout_id}: unable to locate stock HCAN1 mailbox table")


def discover_hcan1_mailbox_table(
    layout_id: str,
    *,
    images: Mapping[str, rom_homology.Image] | None = None,
) -> DiscoveredMailboxTable:
    """Discover and validate the stock HCAN1 mailbox table across all sibling ROMs of a layout."""
    model = layout_model.load_layout_model()
    lay = model.by_code_layout[layout_id]
    all_images = rom_homology.load_images() if images is None else images
    canonical_data = all_images[lay.canonical_rom].data

    table_start, record_count, driver_gen = _locate_table_start_and_count(layout_id, canonical_data)
    off_table = record_count <= 30
    valid_tx_types = mailbox.SH7058_VALID_TX_TYPES if off_table else mailbox.SH7059_VALID_TX_TYPES
    spec = mailbox.Hcan1MailboxTableSpec(
        mailbox_table_start=table_start,
        mailbox_record_count=record_count,
        valid_tx_types=valid_tx_types,
        off_table_mb31_available=off_table,
    )

    normal_roms: list[str] = []
    icc_roms: list[str] = []
    for rom_id in lay.roms:
        data = all_images[rom_id].data
        scan = mailbox.scan_mailbox_table(data, spec)
        if not scan.table_free_mailboxes:
            # Verify zero-table-free ICC fallback contract (TX=MB31, RX=MB0).
            alloc = mailbox.allocate_mailboxes(data, spec, allow_off_table_mb31_mb0_fallback=True)
            if (alloc.tx_mailbox, alloc.rx_mailbox) != (31, 0):
                raise ValueError(f"{rom_id}: unexpected ICC fallback allocation {alloc}")
            icc_roms.append(rom_id)
        else:
            mailbox.allocate_mailboxes(data, spec, require_table_tx=True)
            normal_roms.append(rom_id)

    return DiscoveredMailboxTable(
        layout_id=layout_id,
        canonical_rom=lay.canonical_rom,
        spec=spec,
        driver_generation=driver_gen,
        normal_roms=tuple(sorted(normal_roms)),
        zero_table_free_icc_roms=tuple(sorted(icc_roms)),
    )


__all__ = [
    "GEN_B_LAYOUTS",
    "GEN_D_HIDDEN_ARRAY_EXCLUSION",
    "GEN_D_HIDDEN_COPY_BUFFER_EXCLUSION",
    "GEN_D_LAYOUTS",
    "SH7058_DEBUG_RAM_MONITOR",
    "DiscoveredFlashWindow",
    "DiscoveredMailboxTable",
    "DiscoveredRamWindow",
    "FlashDiscoveryReport",
    "MandatoryRamExclusion",
    "RamAuditReport",
    "audit_ram_windows",
    "discover_free_flash_windows",
    "discover_hcan1_mailbox_table",
    "mandatory_ram_exclusions_for_layout",
]
