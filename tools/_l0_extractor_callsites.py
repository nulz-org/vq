"""Grouped fused ``live_tuning`` call-site table extractor over ``*.interp.csv`` and ROMs.

Produces compact call-site tables keyed by ``(interpolator_addr, abi_class)``
where ``abi_class`` is one of ``"exp2d"``, ``"exp1d"``, or ``"r4"``. On ``1me3b``
this reproduces all 619 stock caller literal-pool hooks in
``patches/live_tuning/live-tuning-1me3b-layout.toml`` with 0 false positives.
"""

from __future__ import annotations

import csv
import struct
import sys
import tomllib
from array import array
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from romcore import layout_model, rom_homology

from kb import match as kb_match

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

ROOT = Path(__file__).resolve().parents[1]
CODE_REGION_START = 0x020000
VALID_ABI_CLASSES: tuple[str, ...] = ("exp2d", "exp1d", "r4")

# Documented non-interpolating floor functions outside *.interp.csv
# (defs/analysis/calibration/1ME3B.interp.md): anchored on 1ME3B and located
# via unique masked SH-2E instruction signatures across all fused SH7059 layouts.
_FLOOR_FUNCTION_SPECS_1ME3B: tuple[tuple[int, int, str], ...] = (
    (0x000289A8, 17, "r4"),
    (0x00028C30, 46, "exp2d"),
)
EXTRA_FUSED_INTERPOLATORS_BY_LAYOUT: Mapping[str, Mapping[int, str]] = {
    "1me3b": {addr: abi for addr, _ins_count, abi in _FLOOR_FUNCTION_SPECS_1ME3B},
}


@dataclass(frozen=True)
class FusedCallSiteGroup:
    """One fused interpolator routine, its SH-2E ABI class, and all stock caller pool sites."""

    interpolator: int
    abi_class: str  # "exp2d" | "exp1d" | "r4"
    sites: tuple[int, ...]


@dataclass(frozen=True)
class FusedCallSiteTable:
    """Complete grouped fused ``live_tuning`` call-site table for one SH7059 fused layout."""

    layout_id: str
    canonical_rom: str
    is_fused: bool
    groups: tuple[FusedCallSiteGroup, ...]

    @property
    def total_sites(self) -> int:
        return sum(len(g.sites) for g in self.groups)

    def counts_by_abi(self) -> dict[str, int]:
        counts: dict[str, int] = dict.fromkeys(VALID_ABI_CLASSES, 0)
        for group in self.groups:
            counts[group.abi_class] = counts.get(group.abi_class, 0) + len(group.sites)
        return counts


def _interp_csv_for_layout(layout_id: str, root: Path) -> Path:
    cfg = tomllib.loads((root / "tools" / "kb" / "config.toml").read_text(encoding="utf-8"))
    census_tbl = cfg.get("l0", {}).get("census", {}).get(layout_id)
    if not isinstance(census_tbl, dict) or not census_tbl.get("interp"):
        raise FileNotFoundError(f"no [l0.census.{layout_id}].interp entry in tools/kb/config.toml")
    return root / str(census_tbl["interp"])


def classify_interp_abi(row: Mapping[str, str]) -> str:
    """Classify one ``*.interp.csv`` row into ``exp2d``, ``exp1d``, or ``r4``."""
    family = str(row.get("family") or "").strip().lower()
    height = str(row.get("height") or "").strip()
    axistype_y = str(row.get("axistype_y") or "").strip()
    if family.startswith("explicit") and height != "1" and bool(axistype_y):
        return "exp2d"
    if family.startswith("explicit"):
        return "exp1d"
    return "r4"


@cache
def _floor_function_masked_patterns() -> tuple[tuple[str, tuple[int, ...]], ...]:
    rom_1me3b = rom_homology.load_images()["1ME3B"].data
    patterns: list[tuple[str, tuple[int, ...]]] = []
    for start_addr, ins_count, abi in _FLOOR_FUNCTION_SPECS_1ME3B:
        masked = tuple(
            kb_match.masked(struct.unpack_from(">H", rom_1me3b, start_addr + idx * 2)[0])
            for idx in range(ins_count)
        )
        patterns.append((abi, masked))
    return tuple(patterns)


def _locate_fused_floor_functions(
    layout_id: str,
    rom_data: bytes,
) -> dict[int, str]:
    """Locate the two non-interpolating floor functions via unique masked SH-2E signatures."""
    words = array("H")
    words.frombytes(rom_data)
    if sys.byteorder != "big":
        words.byteswap()
    masked_words = [kb_match.masked(w) for w in words]
    start_idx = CODE_REGION_START >> 1

    located: dict[int, str] = {}
    for abi, pat_tuple in _floor_function_masked_patterns():
        pat = list(pat_tuple)
        plen = len(pat)
        first = pat[0]
        end = len(masked_words) - plen
        hits: list[int] = []
        idx = start_idx
        while idx <= end:
            try:
                idx = masked_words.index(first, idx, end + 1)
            except ValueError:
                break
            if masked_words[idx : idx + plen] == pat:
                hits.append(idx << 1)
            idx += 1
        if len(hits) != 1:
            raise ValueError(
                f"{layout_id}: expected unique match for fused floor function ({abi}, "
                f"{plen} ins), found {[hex(h) for h in hits]}"
            )
        located[hits[0]] = abi
    return located


def load_fused_interpolators(
    layout_id: str,
    *,
    root: Path = ROOT,
    extra_interpolators: Mapping[int, str] | None = None,
    rom_data: bytes | None = None,
) -> tuple[bool, dict[int, str]]:
    """Load ``{interpolator_addr: abi_class}`` for ``layout_id`` and report if fused."""
    csv_path = _interp_csv_for_layout(layout_id, root)
    if not csv_path.is_file():
        return False, {}

    fused_rows = 0
    total_rows = 0
    by_addr: dict[int, str] = {}
    with csv_path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            total_rows += 1
            kernel = int(row["kernel"], 16)
            wrapper = int(row["wrapper"], 16)
            if kernel == wrapper:
                fused_rows += 1
            by_addr[kernel] = classify_interp_abi(row)

    is_fused = total_rows > 0 and fused_rows == total_rows
    if not is_fused:
        return False, {}

    if extra_interpolators is not None:
        extras: Mapping[int, str] = extra_interpolators
    else:
        if rom_data is None:
            lay = layout_model.load_layout_model().by_code_layout[layout_id]
            rom_data = rom_homology.load_images()[lay.canonical_rom].data
        extras = _locate_fused_floor_functions(layout_id, rom_data)
    for addr, abi in extras.items():
        if abi not in VALID_ABI_CLASSES:
            raise ValueError(f"invalid ABI class {abi!r} for interpolator {addr:#x}")
        by_addr[addr] = abi
    return True, by_addr


def extract_fused_live_tuning_callsites(
    layout_id: str,
    *,
    root: Path = ROOT,
    exclude_addresses: Iterable[int] = (),
    extra_interpolators: Mapping[int, str] | None = None,
    images: Mapping[str, rom_homology.Image] | None = None,
) -> FusedCallSiteTable:
    """Extract grouped fused ``live_tuning`` caller literal-pool sites for ``layout_id``."""
    model = layout_model.load_layout_model()
    lay = model.by_code_layout[layout_id]
    all_images = rom_homology.load_images() if images is None else images
    rom = all_images[lay.canonical_rom].data
    is_fused, by_addr = load_fused_interpolators(
        layout_id, root=root, extra_interpolators=extra_interpolators, rom_data=rom
    )
    if not is_fused:
        return FusedCallSiteTable(
            layout_id=layout_id,
            canonical_rom=lay.canonical_rom,
            is_fused=False,
            groups=(),
        )
    excluded = frozenset(exclude_addresses)
    sites_by_target: dict[int, list[int]] = {addr: [] for addr in by_addr}

    # Scan every 4-byte aligned literal pool in the code region [0x020000..flash_size)
    # and require a matching SH-2E mov.l @(disp,pc),rN loader within [pool-1024..pool).
    longs = array("I")
    longs.frombytes(rom[CODE_REGION_START:])
    if sys.byteorder != "big":
        longs.byteswap()
    unpack_u16 = struct.Struct(">H").unpack_from
    for idx_l, val in enumerate(longs):
        if val not in sites_by_target:
            continue
        pool = CODE_REGION_START + (idx_l << 2)
        if pool in excluded:
            continue
        lo = max(CODE_REGION_START, pool - 1024)
        for ins in range(lo, pool, 2):
            word = unpack_u16(rom, ins)[0]
            if (word & 0xF000) == 0xD000 and ((ins & ~3) + 4 + ((word & 0xFF) << 2)) == pool:
                sites_by_target[val].append(pool)
                break

    abi_order = {abi: idx for idx, abi in enumerate(VALID_ABI_CLASSES)}
    groups = tuple(
        FusedCallSiteGroup(
            interpolator=addr,
            abi_class=by_addr[addr],
            sites=tuple(sites_by_target[addr]),
        )
        for addr in sorted(by_addr, key=lambda a: (abi_order[by_addr[a]], a))
    )
    return FusedCallSiteTable(
        layout_id=layout_id,
        canonical_rom=lay.canonical_rom,
        is_fused=True,
        groups=groups,
    )


__all__ = [
    "EXTRA_FUSED_INTERPOLATORS_BY_LAYOUT",
    "VALID_ABI_CLASSES",
    "FusedCallSiteGroup",
    "FusedCallSiteTable",
    "classify_interp_abi",
    "extract_fused_live_tuning_callsites",
    "load_fused_interpolators",
]
