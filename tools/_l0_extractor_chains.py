"""Verified cascade donor transfer chains and 0-false-positive runtime binding transfer.

Combines four orthogonal evidence sources over ``l0/<layout>/`` and ``kb/``:
1. ``tools.rom_correspondence`` exact & structural function matching + ``*.interp.csv``,
2. ``kb.match.Code`` masked SH-2E instruction alignment (>= 12-word runs),
3. ``kb/tbl/`` xrefs for stock calibration tables already bound across all 34 layouts,
4. Direct ROM word/address verification on the target binary (e.g., hook literal pools
   must hold the exact expected target address; functions must exist in ``funcs.csv``).

Any ambiguous or conflicting candidate is strictly emitted as ``unresolved`` (never
promoted to ``verified``), preserving a 0-false-positive invariant.
"""

from __future__ import annotations

import csv
import itertools
import struct
import tomllib
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from romcore import layout_model, rom_homology

from kb import match as kb_match
from kb import runtime_contract
from patches import rom_address_profiles
from tools import rom_correspondence as rc

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]

# Verified cascade donor transfer chains across the 34-layout ECM fleet.
# Every chain begins at a committed donor layout present in kb/feature/runtime.toml.
CASCADE_DONOR_CHAINS: Mapping[str, tuple[str, ...]] = {
    "sh7059_gen_d": ("1ek7a", "1pn5a", "3wj0c", "6wa0b", "6ga0b", "6gc0b", "6ge0c"),
    "sh7059_early_fused": ("1ek7a", "1pn5a", "ey00e", "jl26b", "1my2a"),
    "sh7059_me3b": ("1me3b", "1ww3b", "1nk6a"),
    "sh7058_vq35hr": ("jk00c", "1nb0a", "1ba0a", "1bf0a", "1ca4a", "1cj1b", "1cj0c"),
    "sh7058_facelift_nh": ("7mfk", "jl20a", "1nh0c", "1nf2d", "1nh0d"),
    "sh7058_facelift_mb": ("7mfk", "jl20a", "1nh0c", "1mb6a"),
    "sh7058_vq37_tight": ("jk78c", "jk75c", "jk71b"),
}

# Verified donor-to-donor pairs used for zero-false-positive regression validation.
DONOR_REPRODUCTION_PAIRS: tuple[tuple[str, str], ...] = (
    ("jk00c", "jk00d"),
    ("1me3b", "1ek7a"),
    ("1ek7a", "1me3b"),
)

_MIN_ALIGN_WORDS = 12
_SH7058_RAM_BOUNDS = (0xFFFF0000, 0xFFFFC000)
_SH7059_RAM_BOUNDS = (0xFFFE8000, 0xFFFFC000)
_SH705X_IO_BOUNDS = (0xFFFFC000, 0x100000000)


@dataclass(frozen=True)
class TransferredBinding:
    """One runtime binding transferred from a donor layout to a target layout."""

    meaning_ref: str
    kind: str
    donor_address: int
    target_address: int
    method: str  # "kb_tbl" | "rom_correspondence" | "masked_align" | "hook_pool" | "vector"
    supporting_sites: int


@dataclass(frozen=True)
class UnresolvedBinding:
    """A runtime binding whose transfer did not reach a unique 0-FP consensus."""

    meaning_ref: str
    kind: str
    donor_address: int
    reason: str
    candidates: tuple[int, ...] = ()


@dataclass(frozen=True)
class TransferReport:
    """Result of transferring runtime bindings from ``donor_layout`` to ``target_layout``."""

    donor_layout: str
    target_layout: str
    features: tuple[str, ...]
    matched_function_count: int
    transferred: tuple[TransferredBinding, ...]
    unresolved: tuple[UnresolvedBinding, ...]

    @property
    def transferred_by_ref(self) -> dict[str, TransferredBinding]:
        return {item.meaning_ref: item for item in self.transferred}


@dataclass(frozen=True)
class CascadeTransferReport:
    """Multi-hop cascade transfer result from a root ``kb/`` donor to a target layout."""

    chain: tuple[str, ...]
    hops: tuple[TransferReport, ...]
    final_report: TransferReport


@dataclass(frozen=True)
class DonorReproductionResult:
    """Verification of extractor output against a donor layout's ground-truth ``kb/`` bindings."""

    donor_layout: str
    target_donor_layout: str
    total_contract_meanings: int
    reproduced_exact: int
    false_positives: tuple[tuple[str, int, int], ...]  # (meaning_ref, predicted, expected)
    unresolved_count: int

    @property
    def passed(self) -> bool:
        return not self.false_positives and self.reproduced_exact > 0


def cascade_path_to(target_layout: str) -> tuple[str, ...]:
    """Return the verified donor cascade path ending at ``target_layout``."""
    for chain in CASCADE_DONOR_CHAINS.values():
        if target_layout in chain:
            idx = chain.index(target_layout)
            return chain[: idx + 1]
    # Handle 2-step chain rooting via 1ek7a -> 1pn5a -> ...
    donor = runtime_contract.ARCHETYPE_DONOR_BY_LAYOUT.get(target_layout)
    if donor is not None:
        return (donor, target_layout) if donor != target_layout else (donor,)
    raise ValueError(f"layout {target_layout!r} is not part of any registered donor cascade")


def _read_meaning_symbol_for_layout(
    meaning_ref: str,
    layout_id: str,
    root: Path,
) -> tuple[int | None, dict[str, Any]]:
    name, kind = meaning_ref.rsplit("/", 1)
    path = root / "kb" / kind / f"{name}.toml"
    if not path.is_file():
        return None, {}
    doc = tomllib.loads(path.read_text(encoding="utf-8"))
    for sym in doc.get("symbol") or ():
        if sym.get("layout") == layout_id and "address" in sym:
            raw = sym["address"]
            addr = int(raw, 16) if isinstance(raw, str) else int(raw)
            return addr, doc
    return None, doc


def _hook_target_spec(doc: Mapping[str, Any]) -> tuple[str | None, int]:
    for link in doc.get("link") or ():
        if link.get("type") == "target" and isinstance(link.get("to"), str):
            raw_off = link.get("offset", 0)
            off = int(raw_off, 16) if isinstance(raw_off, str) else int(raw_off)
            return str(link["to"]), off
    return None, 0


def _interp_csv_path(layout_id: str, root: Path) -> Path | None:
    cfg = tomllib.loads((root / "tools" / "kb" / "config.toml").read_text(encoding="utf-8"))
    entry = cfg.get("l0", {}).get("census", {}).get(layout_id)
    if isinstance(entry, dict) and entry.get("interp"):
        p = root / str(entry["interp"])
        return p if p.is_file() else None
    return None


def _load_func_addrs(layout_id: str, root: Path) -> set[int]:
    funcs_csv = root / "l0" / layout_id / "funcs.csv"
    out: set[int] = set()
    with funcs_csv.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out.add(int(row["addr"], 16))
    return out


def _load_movl_pools_by_func(
    layout_id: str,
    rom_data: bytes,
    root: Path,
) -> dict[int, list[tuple[int, int, int, int]]]:
    """Map ``func_addr -> [(ins_addr, reg, pool_addr, u32_value), ...]``."""
    ranges_csv = root / "l0" / layout_id / "function_ranges.csv"
    by_func: dict[int, list[tuple[int, int, int, int]]] = defaultdict(list)
    with ranges_csv.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            faddr = int(row["func_addr"], 16)
            start = int(row["start"], 16)
            end = start + int(row["len"])
            for ins in range(start, end, 2):
                if ins + 2 > len(rom_data):
                    break
                word = struct.unpack_from(">H", rom_data, ins)[0]
                if (word & 0xF000) != 0xD000:
                    continue
                reg = (word >> 8) & 0xF
                pool = (ins & ~3) + 4 + (word & 0xFF) * 4
                if pool + 4 <= len(rom_data):
                    val = struct.unpack_from(">I", rom_data, pool)[0]
                    by_func[faddr].append((ins, reg, pool, val))
    return by_func


def _build_function_map(
    donor_layout: str,
    target_layout: str,
    root: Path,
) -> dict[int, int]:
    """Match functions via ``tools.rom_correspondence`` (exact + structural + interp)."""
    d_dir = root / "l0" / donor_layout
    t_dir = root / "l0" / target_layout
    d_sigs = rc.read_signatures(d_dir / "function_signatures.csv")
    t_sigs = rc.read_signatures(t_dir / "function_signatures.csv")
    exact_matches = rc.match_functions(d_sigs, t_sigs)

    d_interp_p = _interp_csv_path(donor_layout, root)
    t_interp_p = _interp_csv_path(target_layout, root)
    structural: tuple[rc.FunctionMatch, ...] = ()
    if d_interp_p is not None and t_interp_p is not None:
        structural = rc.match_structural_functions(
            d_dir,
            t_dir,
            d_interp_p,
            t_interp_p,
            exact_matches,
        )
    fn_map: dict[int, int] = {}
    for m in (*exact_matches, *structural):
        fn_map.setdefault(int(m.source, 16), int(m.target, 16))
    return fn_map


def _address_valid_for_kind(addr: int, kind: str, flash_size: int) -> bool:
    if kind in ("tbl", "const", "hook"):
        return 0x008200 <= addr < flash_size
    if kind == "ram":
        lo, hi = _SH7059_RAM_BOUNDS if flash_size == 0x180000 else _SH7058_RAM_BOUNDS
        return lo <= addr < hi
    if kind == "reg":
        return _SH705X_IO_BOUNDS[0] <= addr < _SH705X_IO_BOUNDS[1]
    return 0 < addr < flash_size


def _align_instruction_indices(
    d_words: tuple[int, ...],
    t_words: tuple[int, ...],
) -> list[tuple[int, int]]:
    if len(d_words) < _MIN_ALIGN_WORDS or len(t_words) < _MIN_ALIGN_WORDS:
        if len(d_words) == len(t_words) and d_words == t_words:
            return [(i, i) for i in range(len(d_words))]
        return []
    t_grams: dict[tuple[int, ...], list[int]] = defaultdict(list)
    for j in range(len(t_words) - _MIN_ALIGN_WORDS + 1):
        t_grams[t_words[j : j + _MIN_ALIGN_WORDS]].append(j)
    aligned_map: dict[int, set[int]] = defaultdict(set)
    for i in range(len(d_words) - _MIN_ALIGN_WORDS + 1):
        hits = t_grams.get(d_words[i : i + _MIN_ALIGN_WORDS])
        if hits is not None and len(hits) == 1:
            j0 = hits[0]
            for k in range(_MIN_ALIGN_WORDS):
                aligned_map[i + k].add(j0 + k)
    return [(i, next(iter(js))) for i, js in sorted(aligned_map.items()) if len(js) == 1]


def _extract_aligned_site_pairs(
    d_code: kb_match.Code,
    t_code: kb_match.Code,
    d_ins: int,
    t_ins: int,
) -> tuple[list[tuple[int, int]], tuple[int, int, int, int] | None]:
    val_pairs: list[tuple[int, int]] = []
    d_touches = d_code.touches(d_ins)
    t_touches = t_code.touches(t_ins)
    if d_touches and t_touches:
        for kind_tag in ("literal", "load", "store", "update"):
            d_vals = {addr for addr, k in d_touches if k == kind_tag}
            t_vals = {addr for addr, k in t_touches if k == kind_tag}
            if len(d_vals) == 1 and len(t_vals) == 1:
                val_pairs.append((next(iter(d_vals)), next(iter(t_vals))))
    d_rom = d_code.data
    t_rom = t_code.data
    d_raw = struct.unpack_from(">H", d_rom, d_ins)[0]
    t_raw = struct.unpack_from(">H", t_rom, t_ins)[0]
    if (d_raw & 0xF000) != 0xD000 or (t_raw & 0xF000) != 0xD000:
        return val_pairs, None
    if (d_raw & 0x0F00) != (t_raw & 0x0F00):
        return val_pairs, None
    d_pool = (d_ins & ~3) + 4 + (d_raw & 0xFF) * 4
    t_pool = (t_ins & ~3) + 4 + (t_raw & 0xFF) * 4
    if d_pool + 4 > len(d_rom) or t_pool + 4 > len(t_rom):
        return val_pairs, None
    d_val = struct.unpack_from(">I", d_rom, d_pool)[0]
    t_val = struct.unpack_from(">I", t_rom, t_pool)[0]
    val_pairs.append((d_val, t_val))
    return val_pairs, (d_pool, d_val, t_pool, t_val)


def _align_function_movl_operands(
    d_code: kb_match.Code,
    t_code: kb_match.Code,
    d_fn: int,
    t_fn: int,
) -> tuple[list[tuple[int, int]], list[tuple[int, int, int, int]]]:
    """Align instructions inside matched ``(d_fn, t_fn)`` and extract operand pairs."""
    d_addrs = d_code.bodies.get(d_fn)
    t_addrs = t_code.bodies.get(t_fn)
    if d_addrs is None or t_addrs is None or not d_addrs or not t_addrs:
        return [], []
    d_rom = d_code.data
    t_rom = t_code.data
    d_words = tuple(kb_match.masked(struct.unpack_from(">H", d_rom, a)[0]) for a in d_addrs)
    t_words = tuple(kb_match.masked(struct.unpack_from(">H", t_rom, a)[0]) for a in t_addrs)
    val_pairs: list[tuple[int, int]] = []
    pool_pairs: list[tuple[int, int, int, int]] = []
    for di, ti in _align_instruction_indices(d_words, t_words):
        site_vals, pool_pair = _extract_aligned_site_pairs(d_code, t_code, d_addrs[di], t_addrs[ti])
        val_pairs.extend(site_vals)
        if pool_pair is not None:
            pool_pairs.append(pool_pair)
    return val_pairs, pool_pairs


def _extend_fn_map_via_masked_grams(
    fn_map: dict[int, int],
    donor_fns: Iterable[int],
    d_code: kb_match.Code,
    t_code: kb_match.Code,
) -> None:
    """Match remaining functions 1-to-1 via unique ``kb.match`` 12-word masked n-grams."""
    missing = [fn for fn in donor_fns if fn not in fn_map and fn in d_code.bodies]
    if not missing:
        return
    t_used = set(fn_map.values())
    for d_fn in missing:
        d_addrs = d_code.bodies[d_fn]
        if len(d_addrs) < _MIN_ALIGN_WORDS:
            continue
        d_words = tuple(
            kb_match.masked(struct.unpack_from(">H", d_code.data, a)[0]) for a in d_addrs
        )
        votes: dict[int, int] = defaultdict(int)
        for i in range(len(d_words) - _MIN_ALIGN_WORDS + 1):
            hits = t_code.find(d_words[i : i + _MIN_ALIGN_WORDS])
            if len(hits) == 1:
                t_fn = t_code.owner.get(hits[0])
                if t_fn is not None and t_fn not in t_used:
                    votes[t_fn] += 1
        if len(votes) == 1:
            t_fn, cnt = next(iter(votes.items()))
            if cnt >= 1:
                fn_map[d_fn] = t_fn
                t_used.add(t_fn)


def _load_kb_code(layout_id: str, root: Path) -> kb_match.Code:
    return kb_match.Code.load(layout_id, root)


def _collect_donor_contract_addrs(
    contract: runtime_contract.RuntimeContractSpec,
    donor_layout: str,
    root: Path,
    *,
    donor_addrs_override: Mapping[str, int] | None = None,
) -> tuple[dict[str, int], dict[str, tuple[str, int]], list[str]]:
    donor_addrs: dict[str, int] = {}
    meaning_docs: dict[str, dict[str, Any]] = {}
    missing_in_donor: list[str] = []
    for ref in sorted(contract.unique_meanings):
        d_addr, doc = _read_meaning_symbol_for_layout(ref, donor_layout, root)
        if donor_addrs_override is not None and ref in donor_addrs_override:
            d_addr = donor_addrs_override[ref]
        if d_addr is not None:
            donor_addrs[ref] = d_addr
            meaning_docs[ref] = doc
        else:
            missing_in_donor.append(ref)
    hook_targets: dict[str, tuple[str, int]] = {}
    for ref, doc in list(meaning_docs.items()):
        if ref.endswith("/hook"):
            tgt_ref, off = _hook_target_spec(doc)
            if tgt_ref is not None:
                hook_targets[ref] = (tgt_ref, off)
                if tgt_ref not in donor_addrs:
                    t_d_addr, t_doc = _read_meaning_symbol_for_layout(tgt_ref, donor_layout, root)
                    if donor_addrs_override is not None and tgt_ref in donor_addrs_override:
                        t_d_addr = donor_addrs_override[tgt_ref]
                    if t_d_addr is not None:
                        donor_addrs[tgt_ref] = t_d_addr
                        meaning_docs[tgt_ref] = t_doc
    return donor_addrs, hook_targets, missing_in_donor


def _candidate_donor_functions(
    donor_layout: str,
    donor_addrs: dict[str, int],
    d_code: kb_match.Code,
    root: Path,
) -> set[int]:
    d_movl_by_func = _load_movl_pools_by_func(donor_layout, d_code.data, root)
    needed_d_vals = set(donor_addrs.values())
    needed_d_pools = {addr for ref, addr in donor_addrs.items() if ref.endswith("/hook")}
    candidate_d_fns: set[int] = {addr for ref, addr in donor_addrs.items() if ref.endswith("/fn")}
    for d_fn, entries in d_movl_by_func.items():
        if any(val in needed_d_vals or pool in needed_d_pools for _ins, _r, pool, val in entries):
            candidate_d_fns.add(d_fn)
    d_ins_to_fn = {ins: faddr for faddr, addrs in d_code.bodies.items() for ins in addrs}
    for val in needed_d_vals:
        for ins_addr, _kind in d_code.sites_of(val):
            owner_fn = d_ins_to_fn.get(ins_addr)
            if owner_fn is not None:
                candidate_d_fns.add(owner_fn)
    return candidate_d_fns


def _collect_alignment_votes(
    donor_layout: str,
    target_layout: str,
    donor_addrs: dict[str, int],
    fn_map: dict[int, int],
    root: Path,
) -> tuple[dict[int, dict[int, int]], dict[int, dict[tuple[int, int], int]]]:
    d_code = _load_kb_code(donor_layout, root)
    t_code = _load_kb_code(target_layout, root)
    needed_d_vals = set(donor_addrs.values())
    needed_d_pools = {addr for ref, addr in donor_addrs.items() if ref.endswith("/hook")}
    candidate_d_fns = _candidate_donor_functions(donor_layout, donor_addrs, d_code, root)
    _extend_fn_map_via_masked_grams(fn_map, sorted(candidate_d_fns), d_code, t_code)

    val_votes: dict[int, dict[int, int]] = defaultdict(lambda: defaultdict(int))
    pool_votes: dict[int, dict[tuple[int, int], int]] = defaultdict(lambda: defaultdict(int))
    for d_fn in sorted(candidate_d_fns):
        t_fn = fn_map.get(d_fn)
        if t_fn is None:
            continue
        val_pairs, pool_pairs = _align_function_movl_operands(d_code, t_code, d_fn, t_fn)
        for dv, tv in val_pairs:
            if dv in needed_d_vals:
                val_votes[dv][tv] += 1
        for dp, _dv, tp, tv in pool_pairs:
            if dp in needed_d_pools:
                pool_votes[dp][(tp, tv)] += 1
    return val_votes, pool_votes


def _passes_coherent_snapshot_target(t_rom: bytes, addr: int) -> bool:
    try:
        rom_address_profiles.validate_coherent_snapshot_target(
            t_rom, addr, is_sh7059=(len(t_rom) == 0x180000)
        )
    except rom_address_profiles.AddressProfileError:
        return False
    return True


def _passes_coherent_snapshot_callsite(
    t_rom: bytes, pool_addr: int, target_addr: int, startup_addr: int
) -> bool:
    try:
        rom_address_profiles.validate_coherent_snapshot_callsite(
            t_rom, pool_addr, target_addr, startup_addr, is_sh7059=(len(t_rom) == 0x180000)
        )
    except rom_address_profiles.AddressProfileError:
        return False
    return True


def _resolve_non_hook_bindings(  # noqa: C901, PLR0913
    *,
    contract: runtime_contract.RuntimeContractSpec,
    target_layout: str,
    donor_addrs: dict[str, int],
    fn_map: dict[int, int],
    t_funcs: set[int],
    t_rom: bytes,
    val_votes: dict[int, dict[int, int]],
    root: Path,
    use_kb_tbl_xrefs: bool,
    ignore_existing_target_non_tbl: bool,
) -> tuple[dict[str, tuple[int, str, int]], list[UnresolvedBinding]]:
    t_flash_size = len(t_rom)
    resolved: dict[str, tuple[int, str, int]] = {}
    unresolved: list[UnresolvedBinding] = []
    for ref in sorted(donor_addrs):
        kind = ref.rsplit("/", 1)[1]
        if kind == "hook":
            continue
        d_addr, is_snap = donor_addrs[ref], ref == "coherent_snapshot/fn"
        if (kind == "tbl" and use_kb_tbl_xrefs) or not ignore_existing_target_non_tbl:
            existing_t, _ = _read_meaning_symbol_for_layout(ref, target_layout, root)
            if existing_t is not None and (
                not is_snap or _passes_coherent_snapshot_target(t_rom, existing_t)
            ):
                resolved[ref] = (existing_t, "kb_tbl" if kind == "tbl" else "kb_existing", 1)
                continue
        if kind == "fn" and d_addr in fn_map and fn_map[d_addr] in t_funcs:
            cand = fn_map[d_addr]
            if not is_snap or _passes_coherent_snapshot_target(t_rom, cand):
                resolved[ref] = (cand, "rom_correspondence", 1)
            elif ref in contract.unique_meanings:
                reason = "failed_coherent_snapshot_invariant"
                unresolved.append(UnresolvedBinding(ref, kind, d_addr, reason, (cand,)))
            continue
        raw_valid = {
            tv: cnt
            for tv, cnt in val_votes.get(d_addr, {}).items()
            if _address_valid_for_kind(tv, kind, t_flash_size) and (kind != "fn" or tv in t_funcs)
        }
        valid_votes = (
            {k: v for k, v in raw_valid.items() if _passes_coherent_snapshot_target(t_rom, k)}
            if is_snap
            else raw_valid
        )
        if len(valid_votes) == 1:
            tv, cnt = next(iter(valid_votes.items()))
            resolved[ref] = (tv, "masked_align", cnt)
        elif ref in contract.unique_meanings:
            if is_snap and raw_valid and not valid_votes:
                reason, cands = "failed_coherent_snapshot_invariant", tuple(sorted(raw_valid))
            else:
                reason = "no_aligned_sites" if not valid_votes else "ambiguous_candidates"
                cands = tuple(sorted(valid_votes))
            unresolved.append(UnresolvedBinding(ref, kind, d_addr, reason, cands))
    return resolved, unresolved


def _select_hook_pool(  # noqa: PLR0913
    *,
    ref: str,
    kind: str,
    d_addr: int,
    raw_pools: dict[int, tuple[int, int]],
    resolved: dict[str, tuple[int, str, int]],
    t_rom: bytes,
) -> tuple[int, int] | UnresolvedBinding:
    is_snap = ref == "coherent_snapshot_call/hook"
    if is_snap:
        startup = resolved.get("startup_initializer/hook")
        if startup is None:
            reason = "missing_startup_initializer_for_coherent_snapshot"
            return UnresolvedBinding(ref, kind, d_addr, reason, tuple(sorted(raw_pools)))
        matched = {
            tp: cnt
            for tp, (cnt, tv) in raw_pools.items()
            if _passes_coherent_snapshot_callsite(t_rom, tp, tv, startup[0])
        }
    else:
        matched = {tp: cnt for tp, (cnt, _tv) in raw_pools.items()}
    if len(matched) == 1:
        return next(iter(matched.items()))
    if is_snap and raw_pools and not matched:
        reason = "failed_coherent_snapshot_callsite_invariant"
        return UnresolvedBinding(ref, kind, d_addr, reason, tuple(sorted(raw_pools)))
    reason = "no_verified_hook_pool" if not matched else "ambiguous_hook_pools"
    return UnresolvedBinding(ref, kind, d_addr, reason, tuple(sorted(matched)))


def _resolve_hook_bindings(  # noqa: PLR0913
    *,
    contract: runtime_contract.RuntimeContractSpec,
    donor_addrs: dict[str, int],
    hook_targets: dict[str, tuple[str, int]],
    resolved: dict[str, tuple[int, str, int]],
    pool_votes: dict[int, dict[tuple[int, int], int]],
    t_rom: bytes,
) -> list[UnresolvedBinding]:
    unresolved: list[UnresolvedBinding] = []
    ordered_refs = sorted(
        contract.unique_meanings, key=lambda r: (r == "coherent_snapshot_call/hook", r)
    )
    for ref in ordered_refs:
        kind = ref.rsplit("/", 1)[1]
        if kind != "hook" or ref not in donor_addrs:
            continue
        d_addr = donor_addrs[ref]
        expected_stock: int | None = None
        if ref in hook_targets:
            tgt_ref, off = hook_targets[ref]
            if tgt_ref in resolved:
                expected_stock = resolved[tgt_ref][0] + off
        if (
            0x00020004 <= d_addr < 0x00020400
            and expected_stock is not None
            and struct.unpack_from(">I", t_rom, d_addr)[0] == expected_stock
        ):
            resolved[ref] = (d_addr, "vector", 1)
            continue
        raw_pools: dict[int, tuple[int, int]] = {}
        for (tp, tv), cnt in pool_votes.get(d_addr, {}).items():
            if tp % 4 == 0 and (expected_stock is None or tv == expected_stock):
                raw_pools[tp] = (raw_pools.get(tp, (0, tv))[0] + cnt, tv)
        outcome = _select_hook_pool(
            ref=ref, kind=kind, d_addr=d_addr, raw_pools=raw_pools, resolved=resolved, t_rom=t_rom
        )
        if isinstance(outcome, UnresolvedBinding):
            unresolved.append(outcome)
        else:
            resolved[ref] = (outcome[0], "hook_pool", outcome[1])
    return unresolved


def transfer_runtime_bindings(  # noqa: PLR0913
    donor_layout: str,
    target_layout: str,
    *,
    root: Path = ROOT,
    features: Iterable[str] = ("map_switching", "can_telemetry"),
    use_kb_tbl_xrefs: bool = True,
    ignore_existing_target_non_tbl: bool = True,
    contract_override: runtime_contract.RuntimeContractSpec | None = None,
    donor_addrs_override: Mapping[str, int] | None = None,
) -> TransferReport:
    """Transfer minimal runtime ``kb/`` bindings from ``donor_layout`` to ``target_layout``."""
    feat_tuple = tuple(features)
    contract = (
        contract_override
        if contract_override is not None
        else runtime_contract.extract_donor_runtime_contract(
            donor_layout, root=root, features=feat_tuple
        )
    )
    if not contract.unique_meanings:
        raise ValueError(
            f"donor layout {donor_layout!r} has an empty runtime contract in kb/ "
            f"(features={feat_tuple}); pass a root donor or use cascade transfer"
        )
    lm = layout_model.load_layout_model()
    t_rom = rom_homology.load_images()[lm.by_code_layout[target_layout].canonical_rom].data
    t_funcs = _load_func_addrs(target_layout, root)
    fn_map = _build_function_map(donor_layout, target_layout, root)
    donor_addrs, hook_targets, missing_in_donor = _collect_donor_contract_addrs(
        contract, donor_layout, root, donor_addrs_override=donor_addrs_override
    )
    if not donor_addrs:
        raise ValueError(
            f"donor layout {donor_layout!r} has zero bound runtime addresses in kb/ "
            "or donor_addrs_override"
        )
    val_votes, pool_votes = _collect_alignment_votes(
        donor_layout, target_layout, donor_addrs, fn_map, root
    )
    resolved_addrs, unresolved = _resolve_non_hook_bindings(
        contract=contract,
        target_layout=target_layout,
        donor_addrs=donor_addrs,
        fn_map=fn_map,
        t_funcs=t_funcs,
        t_rom=t_rom,
        val_votes=val_votes,
        root=root,
        use_kb_tbl_xrefs=use_kb_tbl_xrefs,
        ignore_existing_target_non_tbl=ignore_existing_target_non_tbl,
    )
    unresolved.extend(
        _resolve_hook_bindings(
            contract=contract,
            donor_addrs=donor_addrs,
            hook_targets=hook_targets,
            resolved=resolved_addrs,
            pool_votes=pool_votes,
            t_rom=t_rom,
        )
    )
    for ref in missing_in_donor:
        kind = ref.rsplit("/", 1)[1]
        unresolved.append(UnresolvedBinding(ref, kind, 0, "donor_symbol_missing_in_kb"))

    transferred = tuple(
        TransferredBinding(
            meaning_ref=ref,
            kind=ref.rsplit("/", 1)[1],
            donor_address=donor_addrs[ref],
            target_address=addr,
            method=method,
            supporting_sites=sites,
        )
        for ref, (addr, method, sites) in sorted(resolved_addrs.items())
        if ref in contract.unique_meanings
    )
    return TransferReport(
        donor_layout=donor_layout,
        target_layout=target_layout,
        features=feat_tuple,
        matched_function_count=len(fn_map),
        transferred=transferred,
        unresolved=tuple(sorted(unresolved, key=lambda u: u.meaning_ref)),
    )


def transfer_runtime_bindings_cascade(
    chain: Sequence[str],
    *,
    root: Path = ROOT,
    features: Iterable[str] = ("map_switching", "can_telemetry"),
    use_kb_tbl_xrefs: bool = True,
) -> CascadeTransferReport:
    """Execute multi-hop runtime binding transfer along ``chain = (root_donor, ..., target)``."""
    hops_tuple = tuple(chain)
    if len(hops_tuple) < 2:
        raise ValueError(f"cascade transfer requires at least 2 layouts, got {hops_tuple!r}")
    feat_tuple = tuple(features)
    root_donor = hops_tuple[0]
    root_contract = runtime_contract.extract_donor_runtime_contract(
        root_donor, root=root, features=feat_tuple
    )
    if not root_contract.unique_meanings:
        raise ValueError(f"cascade root donor {root_donor!r} has an empty runtime contract in kb/")

    current_addrs: dict[str, int] | None = None
    reports: list[TransferReport] = []
    for src, dst in itertools.pairwise(hops_tuple):
        rep = transfer_runtime_bindings(
            src,
            dst,
            root=root,
            features=feat_tuple,
            use_kb_tbl_xrefs=use_kb_tbl_xrefs,
            ignore_existing_target_non_tbl=False,
            contract_override=root_contract,
            donor_addrs_override=current_addrs,
        )
        reports.append(rep)
        current_addrs = {item.meaning_ref: item.target_address for item in rep.transferred}
    return CascadeTransferReport(
        chain=hops_tuple,
        hops=tuple(reports),
        final_report=reports[-1],
    )


def verify_donor_reproduction(
    donor_layout: str,
    target_donor_layout: str,
    *,
    root: Path = ROOT,
    features: Iterable[str] = ("map_switching", "can_telemetry"),
) -> DonorReproductionResult:
    """Run extractor against an existing donor layout and verify 0 false positives."""
    report = transfer_runtime_bindings(
        donor_layout,
        target_donor_layout,
        root=root,
        features=features,
        use_kb_tbl_xrefs=True,
        ignore_existing_target_non_tbl=True,
    )
    exact = 0
    false_pos: list[tuple[str, int, int]] = []
    for item in report.transferred:
        gt_addr, _ = _read_meaning_symbol_for_layout(item.meaning_ref, target_donor_layout, root)
        if gt_addr is None:
            continue
        if item.target_address == gt_addr:
            exact += 1
        else:
            false_pos.append((item.meaning_ref, item.target_address, gt_addr))

    return DonorReproductionResult(
        donor_layout=donor_layout,
        target_donor_layout=target_donor_layout,
        total_contract_meanings=len(report.transferred) + len(report.unresolved),
        reproduced_exact=exact,
        false_positives=tuple(false_pos),
        unresolved_count=len(report.unresolved),
    )


__all__ = [
    "CASCADE_DONOR_CHAINS",
    "DONOR_REPRODUCTION_PAIRS",
    "CascadeTransferReport",
    "DonorReproductionResult",
    "TransferReport",
    "TransferredBinding",
    "UnresolvedBinding",
    "cascade_path_to",
    "transfer_runtime_bindings",
    "transfer_runtime_bindings_cascade",
    "verify_donor_reproduction",
]
