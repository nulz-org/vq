"""Pure L0 site-bundle extraction for `kb.sites`.

Separated from `kb.sites` cache wrappers and `kb._sites_ledger` so cache-wrapper,
ledger-check, or `kb.repo` edits never invalidate persisted `*.sites.pickle`
entries.
"""

from __future__ import annotations

import collections
import csv
import struct
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING, Any, TypeAlias

from kb import l0, l0_store, sh2
from kb._l0_store_ranges import (
    REFERENCE_FIELDS_V2,
    ROM_HI,
    L0StoreError,
    _opcode_tables,
    _validate_ranges_bounds,
    read_ranges,
)
from kb._l0_store_refs import _is_four_byte_kind, _parse_stream_row

if TYPE_CHECKING:
    from collections.abc import Callable, Container, Iterable, Iterator, Mapping
    from pathlib import Path

    from kb._derive_pairs import Pair

CENSUS_ADDRESSES = (
    "kernel",
    "wrapper",
    "slot",
    "accessor",
    "bt_r4",
    "bt_r5",
    "bt_r6",
    "df_r4",
    "df_r5",
    "df_r6",
    "df_r7",
)
CENSUS_OPERANDS = tuple(f"df_r{register}" for register in range(4, 8))
CENSUS_KINDS = frozenset({"pool", "const", "slice", "phi"})
# The delayed transfers whose slot runs before a census call.
CALL_TRANSFERS = ("call", "jump", "branch")
# Every delayed transfer: a call, a jump, a branch, a return, and bt/s or bf/s.
DELAYED_TRANSFERS = (*CALL_TRANSFERS, "return", "cbranch")
# The values that an instruction derives from registers alone: a copy, a
# register sum or difference, an extension, and a shift. A Ghidra reference
# there names either the value of a source register, which another site may
# name, or a new value, such as an address that a sum computes. An immediate
# addition always produces a new address.
FORWARDED = frozenset({"copy", "add", "sub", "extu", "exts", "shl", "shr", "sar"})

_Bundle: TypeAlias = tuple[
    dict[int, int | tuple[int, ...]],
    dict[int, int | tuple[int, ...]],
    tuple[tuple[int, int], ...],
]
_SlotEntry: TypeAlias = tuple[int, int, int, int | None]


@dataclass(slots=True)
class _BundleAccum:
    refs_all: dict[int, set[int]]
    refs_eff: dict[int, set[int]]
    pools_all: dict[int, int]
    pools_eff: dict[int, int]
    slots: list[_SlotEntry]


@lru_cache(maxsize=1)
def _slot_tables() -> tuple[bytes, bytes, bytes]:
    """Precomputed 65,536-byte tables for O(1) delay-slot and forwarding checks."""
    _, _, _, delayed, _, _ = _opcode_tables()
    forwarded = bytearray(0x10000)
    call_delayed = bytearray(0x10000)
    for top in (0x0, 0x3, 0x4, 0x6, 0xA, 0xB):
        base = top << 12
        for word in range(base, base + 0x1000):
            insn = sh2.decode(word, 0)
            if insn.value is not None and insn.value[0] in FORWARDED:
                forwarded[word] = 1
            if insn.delayed and insn.flow in CALL_TRANSFERS:
                call_delayed[word] = 1
    return delayed, bytes(forwarded), bytes(call_delayed)


def _rows(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(newline="", encoding="utf-8") as source:
        yield from csv.DictReader(source)


def delay_slot(data: bytes, site: int, flows: tuple[str, ...]) -> sh2.Insn | None:
    """The decoded delay slot of a complete delayed transfer of `flows` at
    `site`, or None."""
    if not (site >= 0 and site + 4 <= len(data)):
        return None
    transfer = sh2.decode((data[site] << 8) | data[site + 1], site)
    if not (transfer.delayed and transfer.flow in flows):
        return None
    return sh2.decode((data[site + 2] << 8) | data[site + 3], site + 2)


def forwards_in_slot(data: bytes, site: int, owned: Container[int]) -> bool:
    """Whether `site` is the delay slot of a transfer of an L0 body that
    derives a register from registers alone."""
    if site < 2 or site + 2 > len(data):
        return False
    delayed, forwarded, _ = _slot_tables()
    if not delayed[(data[site - 2] << 8) | data[site - 1]]:
        return False
    if not forwarded[(data[site] << 8) | data[site + 1]]:
        return False
    return site - 2 in owned


def census_operands(row: Mapping[str, str], data: bytes) -> Iterator[tuple[str, int]]:
    """Trustworthy (column, address) arguments of one normalized census row.

    Backtrack columns never qualify a reference. The sp/copy fallbacks hold
    at a complete delayed transfer without selector branches. shared_sp and
    shared_copy also hold on selector rows: their recovered call input has
    no merged dependencies and its value is shared by every tuple. A path-global
    fallback cannot qualify an individual incoming edge. The export evaluates
    the slot before the callee starts; pool/const/slice/phi describe the
    data-flow result itself.
    """
    complete: bool | None = None
    for register, column in zip(range(4, 8), CENSUS_OPERANDS, strict=True):
        value, kind = row.get(column), row.get(f"k{register}")
        if value is None or not value:
            continue
        if kind in CENSUS_KINDS:
            yield column, int(value, 16)
            continue
        if kind not in {"shared_sp", "shared_copy", "sp", "copy"}:
            continue
        if kind in {"sp", "copy"}:
            branch = row.get("branch")
            if row.get("verdict") == "selector" or (branch is not None and branch):
                continue
        if complete is None:
            callsite = int(row["callsite"], 16)
            if callsite >= 0 and callsite + 4 <= len(data):
                _, _, call_delayed = _slot_tables()
                complete = bool(call_delayed[(data[callsite] << 8) | data[callsite + 1]])
            else:
                complete = False
        if complete:
            yield column, int(value, 16)


def _compact_sets(mapping: Mapping[int, set[int]]) -> dict[int, int | tuple[int, ...]]:
    out: dict[int, int | tuple[int, ...]] = {}
    for key, values in mapping.items():
        n = len(values)
        if n == 1:
            (only,) = values
            out[key] = only
        elif n == 2:
            a, b = values
            out[key] = (a, b) if a < b else (b, a)
        elif n > 2:
            out[key] = tuple(sorted(values))
    return out


def _add_l0_ref(
    target: dict[int, set[int]],
    pools: dict[int, int],
    site: int,
    ref: Any,  # noqa: ANN401
    *,
    is_ppc: bool = False,
) -> None:
    ref_addr = int(ref.ref_addr, 16)
    target[site].add(ref_addr)
    if is_ppc:
        if ref.value_hex and ref.width == 4:
            target[site].add(int(ref.value_hex, 16))
        return
    if ref.value_hex and ref.width in (2, 4):
        value = int(ref.value_hex, 16)
        if ref.width == 2:
            value = sh2.sext(value, 16) & sh2.MASK
        target[site].add(value)
        pools[ref_addr] = value


def _add_l0_ref_int(
    target: dict[int, set[int]],
    pools: dict[int, int],
    site: int,
    ref_addr: int,
    value: int | None,
) -> None:
    bucket = target[site]
    bucket.add(ref_addr)
    if value is not None:
        bucket.add(value)
        pools[ref_addr] = value


def _collect_pool_loads(  # noqa: PLR0913, PLR0917
    data: bytes,
    found_bodies: Mapping[int, tuple[int, ...]],
    refs_all: dict[int, set[int]],
    refs_eff: dict[int, set[int]],
    pools_all: dict[int, int],
    pools_eff: dict[int, int],
) -> None:
    data_len = len(data)
    mask = sh2.MASK
    for addresses in found_bodies.values():
        for site in addresses:
            hi = data[site]
            top = hi >> 4
            if top == 0x9:
                pool = (site + 4 + data[site + 1] * 2) & mask
                if pool + 2 <= data_len:
                    raw = (data[pool] << 8) | data[pool + 1]
                    value = (raw - 0x10000) & mask if raw >= 0x8000 else raw
                    refs_all[site].add(value)
                    refs_eff[site].add(value)
                    pools_all[pool] = value
                    pools_eff[pool] = value
            elif top == 0xD:
                pool = ((site & ~3) + 4 + data[site + 1] * 4) & mask
                if pool + 4 <= data_len:
                    value = (
                        (data[pool] << 24)
                        | (data[pool + 1] << 16)
                        | (data[pool + 2] << 8)
                        | data[pool + 3]
                    )
                    refs_all[site].add(value)
                    refs_eff[site].add(value)
                    pools_all[pool] = value
                    pools_eff[pool] = value


def _collect_census_refs(  # noqa: PLR0913, PLR0917
    layout_id: str,
    root: Path,
    base: Path,
    data: bytes,
    owned_raw: Mapping[int, int | tuple[int, ...]],
    accum: _BundleAccum,
    link_set: set[tuple[int, int]],
) -> None:
    plan = l0.census(layout_id, root)
    refs_all = accum.refs_all
    refs_eff = accum.refs_eff
    for kernel in plan.kernels:
        for row in _rows(base / l0.Census.file(kernel)):
            site = int(row["callsite"], 16)
            direct_addrs = [int(row[column], 16) for column in CENSUS_ADDRESSES[:4] if row[column]]
            operands = list(census_operands(row, data))
            if direct_addrs:
                refs_all[site].update(direct_addrs)
                refs_eff[site].update(direct_addrs)
            if operands:
                op_addrs = [address for _, address in operands]
                refs_all[site].update(op_addrs)
                refs_eff[site].update(op_addrs)
                path = {int(row["kernel"], 16), int(row["wrapper"], 16)}
                holders = owned_raw.get(site)
                if isinstance(holders, int):
                    path.add(holders)
                elif holders is not None:
                    path.update(holders)
                for address in op_addrs:
                    for func in path:
                        link_set.add((address, func))


def _collect_literal_pairs(
    pairs: Iterable[Pair],
    refs: tuple[dict[int, set[int]], dict[int, set[int]]],
    pools: tuple[dict[int, int], dict[int, int]],
    *,
    is_ppc: bool,
) -> None:
    refs_all, refs_eff = refs
    pools_all, pools_eff = pools
    if is_ppc:
        for pair in pairs:
            refs_all[pair.ins].add(pair.address)
            refs_eff[pair.ins].add(pair.address)
        return
    for pair in pairs:
        refs_all[pair.ins].update((pair.address, pair.literal, pair.pool))
        pools_all[pair.pool] = pair.literal
        refs_eff[pair.ins].add(pair.address)
        pools_eff[pair.pool] = pair.literal


def _read_explicit_sh2_refs(  # noqa: C901, PLR0912
    base: Path,
    data: bytes,
    owned_raw: Mapping[int, int | tuple[int, ...]],
    accum: _BundleAccum,
) -> set[tuple[int, int, int, str]]:
    ref_path = base / "function_references.csv"
    try:
        source = ref_path.open(newline="", encoding="utf-8")
    except OSError as error:
        raise L0StoreError(f"{ref_path}: cannot read function_references.csv") from error

    _, _, width_table, delayed_table, _, _ = _opcode_tables()
    _, forwarded_table, _ = _slot_tables()
    data_len = len(data)
    mask = sh2.MASK
    suppressed: set[tuple[int, int, int, str]] = set()
    with source:
        try:
            reader = csv.reader(source)
            header = next(reader, None)
        except (OSError, UnicodeDecodeError, csv.Error) as error:
            raise L0StoreError(f"{ref_path}: cannot read header") from error
        if header is None:
            raise L0StoreError(f"{ref_path}: empty function_references.csv")
        if tuple(header) != REFERENCE_FIELDS_V2:
            raise L0StoreError(
                f"{ref_path}: header {header!r}; expected {list(REFERENCE_FIELDS_V2)}"
            )
        try:
            for row_num, raw in enumerate(reader, 2):
                fa, ia, ra, rt = _parse_stream_row(raw, ref_path, row_num)
                if rt[0] == "-":
                    if len(rt) == 1:
                        raise L0StoreError(f"{ref_path}:{row_num}: invalid tombstone {rt!r}")
                    suppressed.add((fa, ia, ra, rt[1:]))
                    continue
                if ia + 2 > data_len:
                    raise L0StoreError(
                        f"{ref_path}:{row_num}: ins_addr {ia:08x} exceeds image size 0x{data_len:x}"
                    )
                word = (data[ia] << 8) | data[ia + 1]
                width = width_table[word] if ra < ROM_HI else 0
                value: int | None = None
                if width == 4 and ra + 4 <= data_len:
                    value = (
                        (data[ra] << 24) | (data[ra + 1] << 16) | (data[ra + 2] << 8) | data[ra + 3]
                    )
                elif width == 2 and ra + 2 <= data_len:
                    raw_val = (data[ra] << 8) | data[ra + 1]
                    value = (raw_val - 0x10000) & mask if raw_val >= 0x8000 else raw_val
                _add_l0_ref_int(accum.refs_all, accum.pools_all, ia, ra, value)
                if (
                    ia >= 2
                    and delayed_table[(data[ia - 2] << 8) | data[ia - 1]]
                    and forwarded_table[word]
                    and (ia - 2) in owned_raw
                ):
                    accum.slots.append((ia, ra, width, value))
                else:
                    _add_l0_ref_int(accum.refs_eff, accum.pools_eff, ia, ra, value)
        except (OSError, UnicodeDecodeError, csv.Error) as error:
            raise L0StoreError(f"{ref_path}: error reading v2 references") from error
    return suppressed


def _record_sh2_pool(  # noqa: PLR0913, PLR0917
    fa: int,
    pc: int,
    pool: int,
    value: int,
    suppressed: set[tuple[int, int, int, str]],
    accum: _BundleAccum,
) -> None:
    all_b = accum.refs_all[pc]
    eff_b = accum.refs_eff[pc]
    if pool < ROM_HI and (fa, pc, pool, "read") not in suppressed:
        all_b.add(pool)
        eff_b.add(pool)
    all_b.add(value)
    eff_b.add(value)
    accum.pools_all[pool] = value
    accum.pools_eff[pool] = value


def _scan_sh2_synth_and_pools(  # noqa: C901, PLR0912
    ranges: Mapping[int, tuple[tuple[int, int], ...]],
    data: bytes,
    suppressed: set[tuple[int, int, int, str]],
    accum: _BundleAccum,
) -> None:
    """Single-pass scan of every SH-2 function range for synthesized refs and pool loads."""
    _, _, _, _, synth_kind, synth_disp = _opcode_tables()
    data_len = len(data)
    mask = sh2.MASK
    refs_all = accum.refs_all
    refs_eff = accum.refs_eff
    for fa, spans in ranges.items():
        for start, length in spans:
            words = struct.unpack_from(f">{length >> 1}H", data, start)
            skip_next = False
            pc = start
            for idx, word in enumerate(words):
                if skip_next:
                    skip_next = False
                    pc += 2
                    continue
                kind = synth_kind[word]
                if kind == 0:
                    pc += 2
                    continue
                if kind >= 6:
                    skip_next = _is_four_byte_kind(kind, idx, words)
                    pc += 2
                    continue
                if kind == 1:
                    pool = (pc + synth_disp[word]) & mask
                    if pool + 2 <= data_len:
                        raw_val = (data[pool] << 8) | data[pool + 1]
                        value = (raw_val - 0x10000) & mask if raw_val >= 0x8000 else raw_val
                        _record_sh2_pool(fa, pc, pool, value, suppressed, accum)
                elif kind == 2:
                    pool = ((pc & ~3) + synth_disp[word]) & mask
                    if pool + 4 <= data_len:
                        value = (
                            (data[pool] << 24)
                            | (data[pool + 1] << 16)
                            | (data[pool + 2] << 8)
                            | data[pool + 3]
                        )
                        _record_sh2_pool(fa, pc, pool, value, suppressed, accum)
                else:
                    target = (pc + synth_disp[word]) & mask
                    if target < ROM_HI and target < data_len:
                        rt = (
                            "conditional_jump"
                            if kind == 3
                            else ("unconditional_jump" if kind == 4 else "unconditional_call")
                        )
                        if (fa, pc, target, rt) not in suppressed:
                            refs_all[pc].add(target)
                            refs_eff[pc].add(target)
                pc += 2


def _max_slot_site_by_func(
    slots: list[_SlotEntry],
    owned_raw: Mapping[int, int | tuple[int, ...]],
) -> dict[int, int]:
    limits: dict[int, int] = {}
    for site, _, _, _ in slots:
        holders = owned_raw[site - 2]
        if isinstance(holders, int):
            if site > limits.get(holders, -1):
                limits[holders] = site
        else:
            for func in holders:
                if site > limits.get(func, -1):
                    limits[func] = site
    return limits


def _index_first_ref_sites(
    limits: Mapping[int, int],
    found_bodies: Mapping[int, tuple[int, ...]],
    refs_eff: Mapping[int, set[int]],
) -> dict[int, dict[int, int]]:
    first_ref_site: dict[int, dict[int, int]] = {}
    for func, limit in limits.items():
        seen: dict[int, int] = {}
        for other in found_bodies[func]:
            if other >= limit:
                continue
            at_other = refs_eff.get(other)
            if at_other is not None:
                for addr in at_other:
                    prev_other = seen.get(addr)
                    if prev_other is None or other < prev_other:
                        seen[addr] = other
        first_ref_site[func] = seen
    return first_ref_site


def _filter_produced_slots(
    slots: list[_SlotEntry],
    owned_raw: Mapping[int, int | tuple[int, ...]],
    found_bodies: Mapping[int, tuple[int, ...]],
    refs_eff: Mapping[int, set[int]],
) -> list[_SlotEntry]:
    """Return delay-slot refs not already named at a lower address of any owning function."""
    if not slots:
        return []
    limits = _max_slot_site_by_func(slots, owned_raw)
    first_ref_site = _index_first_ref_sites(limits, found_bodies, refs_eff)
    produced: list[_SlotEntry] = []
    for entry in slots:
        site, ref_addr, _, _ = entry
        holders = owned_raw[site - 2]
        if isinstance(holders, int):
            earliest = first_ref_site[holders].get(ref_addr)
            if earliest is None or earliest >= site:
                produced.append(entry)
        elif not any(
            (earliest := first_ref_site[func].get(ref_addr)) is not None and earliest < site
            for func in holders
        ):
            produced.append(entry)
    return produced


def _collect_fallback_refs(  # noqa: PLR0913
    layout_id: str,
    root: Path,
    data: bytes,
    owned_raw: Mapping[int, int | tuple[int, ...]],
    accum: _BundleAccum,
    *,
    is_ppc: bool,
    iter_refs_fn: Callable[..., Iterable[Any]],
) -> None:
    mask = sh2.MASK
    for ref in iter_refs_fn(
        layout_id,
        root,
        data=data,
        need_ordinal=False,
        include_pool_reads=True,
        include_flow_refs=True,
    ):
        site = int(ref.ins_addr, 16)
        _add_l0_ref(accum.refs_all, accum.pools_all, site, ref, is_ppc=is_ppc)
        if not is_ppc and forwards_in_slot(data, site, owned_raw):
            ref_addr = int(ref.ref_addr, 16)
            value: int | None = None
            if ref.value_hex and ref.width in (2, 4):
                value = int(ref.value_hex, 16)
                if ref.width == 2:
                    value = sh2.sext(value, 16) & mask
            accum.slots.append((site, ref_addr, ref.width, value))
        else:
            _add_l0_ref(accum.refs_eff, accum.pools_eff, site, ref, is_ppc=is_ppc)


def _populate_link_set(
    refs_all: Mapping[int, set[int]],
    owned_raw: Mapping[int, int | tuple[int, ...]],
    link_set: set[tuple[int, int]],
) -> None:
    for site, addresses in refs_all.items():
        holders = owned_raw.get(site)
        if holders is None:
            continue
        if isinstance(holders, int):
            for address in addresses:
                link_set.add((address, holders))
        else:
            for func in holders:
                for address in addresses:
                    link_set.add((address, func))


_DEFAULT_ITER_REFS = l0_store.iter_references


def build_bundle(  # noqa: PLR0913
    layout_id: str,
    root: Path,
    *,
    base: Path,
    data: bytes,
    found_bodies: Mapping[int, tuple[int, ...]],
    owned_raw: Mapping[int, int | tuple[int, ...]],
    pairs: Iterable[Pair],
    is_ppc: bool,
    iter_refs_fn: Callable[..., Iterable[Any]] = _DEFAULT_ITER_REFS,
) -> _Bundle:
    """Build compacted `(refs_all, refs_eff, linkers)` for one L0-backed layout."""
    accum = _BundleAccum(
        refs_all=collections.defaultdict(set),
        refs_eff=collections.defaultdict(set),
        pools_all={},
        pools_eff={},
        slots=[],
    )
    if not is_ppc and iter_refs_fn is _DEFAULT_ITER_REFS:
        ranges = read_ranges(base)
        _validate_ranges_bounds(ranges, len(data), str(base))
        suppressed = _read_explicit_sh2_refs(base, data, owned_raw, accum)
        _collect_literal_pairs(
            pairs,
            (accum.refs_all, accum.refs_eff),
            (accum.pools_all, accum.pools_eff),
            is_ppc=False,
        )
        _scan_sh2_synth_and_pools(ranges, data, suppressed, accum)
    else:
        _collect_fallback_refs(
            layout_id,
            root,
            data,
            owned_raw,
            accum,
            is_ppc=is_ppc,
            iter_refs_fn=iter_refs_fn,
        )
        _collect_literal_pairs(
            pairs,
            (accum.refs_all, accum.refs_eff),
            (accum.pools_all, accum.pools_eff),
            is_ppc=is_ppc,
        )
        if not is_ppc:
            _collect_pool_loads(
                data,
                found_bodies,
                accum.refs_all,
                accum.refs_eff,
                accum.pools_all,
                accum.pools_eff,
            )

    link_set: set[tuple[int, int]] = set()
    _collect_census_refs(layout_id, root, base, data, owned_raw, accum, link_set)
    produced = _filter_produced_slots(accum.slots, owned_raw, found_bodies, accum.refs_eff)
    for site, ref_addr, _, value in produced:
        _add_l0_ref_int(accum.refs_eff, accum.pools_eff, site, ref_addr, value)
    for pool, value in accum.pools_all.items():
        accum.refs_all[pool].add(value)
    for pool, value in accum.pools_eff.items():
        accum.refs_eff[pool].add(value)
    _populate_link_set(accum.refs_all, owned_raw, link_set)
    return _compact_sets(accum.refs_all), _compact_sets(accum.refs_eff), tuple(sorted(link_set))
