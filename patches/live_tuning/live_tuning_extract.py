"""Universal offline Live Tuning (LTCF v1) hook, scalar, and symbol extractor (all 33 layouts).

Derives every Live Tuning hook, stock leaf symbol, MSCF target offset, direct
scalar descriptor, and startup/early-init binding deterministically from
committed ROM images, ``defs/registries/*.interp.csv``, ``l0/<layout>/``, and
``kb/{tbl,const}/*.toml`` without importing Layer-1 ``kb`` or requiring Memgraph.
"""

from __future__ import annotations

import csv
import tomllib
from dataclasses import dataclass
from functools import cache
from typing import TYPE_CHECKING

from romcore import rom_homology

from patches import rom_address_profiles

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from pathlib import Path
from patches.live_tuning._live_tuning_extract_common import (
    CODE_REGION_START,
    ROOT,
    ExtractedScalarHook,
    ExtractedStartupHooks,
    build_scalars_for_layout,
    extract_scalar_hooks,
    extract_startup_hooks,
    find_masked_pattern,
    find_movl_loaders,
    load_kb_symbol_addr,
    mask_sh2e_word,
    masked_rom_words,
    read_u16,
    read_u32,
    scan_literal_pools_for_values,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from patches.live_tuning._live_tuning_specs import DirectScalarSpec

FUSED_ABI_ORDER: tuple[str, ...] = ("exp2d", "exp1d", "r4")
FUSED_ABI_BASE: Mapping[str, int] = {"exp2d": 0x000, "exp1d": 0x1E0, "r4": 0x320}
FUSED_ABI_LIMIT: Mapping[str, int] = {"exp2d": 17, "exp1d": 9, "r4": 13}
FUSED_ABI_STRIDE = 0x10

# Two documented non-interpolating floor functions outside *.interp.csv on fused SH7059.
_FUSED_FLOOR_SPECS_1ME3B: tuple[tuple[int, int, str], ...] = (
    (0x000289A8, 17, "r4"),
    (0x00028C30, 46, "exp2d"),
)

# Exact 34-byte unlisted inline implicit-2D 8x8 u8 lookup present on all 16 non-7mfk/jl20a splits.
_SPLIT_IMP2D_INLINE_BYTES = bytes.fromhex(
    "655c666c450946094509460945014601e008071a205e346c001a471a340c000b6040"
)
_SPLIT_IMP2D_HOOK_OFFSET = 0x270

# Canonical 7MFK split leaf addresses and exact instruction counts for masked signature matching.
# Pairs (FIN_2, FIN_3), (AXIS_1, AXIS_4), (AXIS_3, AXIS_5) are duplicate copies ordered by address.
_SPLIT_FIN_SPECS_7MFK: tuple[tuple[int, int, tuple[tuple[str, int], ...]], ...] = (
    (0x00026770, 43, (("LT_HOOK_FIN_0", 0x00),)),
    (0x000267CC, 58, (("LT_HOOK_FIN_1", 0x30),)),
    (0x00026848, 44, (("LT_HOOK_FIN_2", 0x50), ("LT_HOOK_FIN_3", 0x70))),
    (0x000268A4, 75, (("LT_HOOK_FIN_4", 0x90),)),
)
_SPLIT_AXIS_SPECS_7MFK: tuple[tuple[int, int, tuple[tuple[str, int], ...]], ...] = (
    (0x00026944, 30, (("LT_HOOK_AXIS_0", 0x100),)),
    (0x00026984, 30, (("LT_HOOK_AXIS_1", 0x118), ("LT_HOOK_AXIS_4", 0x160))),
    (0x000269C4, 33, (("LT_HOOK_AXIS_2", 0x130),)),
    (0x00026A0C, 37, (("LT_HOOK_AXIS_3", 0x148), ("LT_HOOK_AXIS_5", 0x178))),
)
_SPLIT_1D_SLOT_BY_AXIS_SYM: Mapping[str, tuple[str, int]] = {
    "LT_HOOK_AXIS_0": ("LT_HOOK_1D_0", 0x1E0),
    "LT_HOOK_AXIS_1": ("LT_HOOK_1D_1", 0x1F8),
    "LT_HOOK_AXIS_4": ("LT_HOOK_1D_2", 0x210),
}
_SPLIT_R4_OFFSETS: Mapping[str, int] = {
    "LT_HOOK_R4_0": 0x280,
    "LT_HOOK_R4_1": 0x294,
    "LT_HOOK_R4_2": 0x2A8,
    "LT_HOOK_R4_3": 0x2BC,
    "LT_HOOK_R4_4": _SPLIT_IMP2D_HOOK_OFFSET,
}


@dataclass(frozen=True)
class ExtractedFusedGroup:
    """One fused interpolator routine, ABI class, and non-MS caller literal-pool sites."""

    interpolator: int
    abi_class: str
    hook_offset: int
    sites: tuple[int, ...]


@dataclass(frozen=True)
class ExtractedHookSite:
    """One static hook site targeting ``lt_hooks + offset``."""

    key: str
    address: int
    stock: int
    hook_offset: int
    only_when_feature_absent: str | None = None


@dataclass(frozen=True)
class ExtractedLiveTuning:
    """Complete deterministic Live Tuning extraction for one qualified ECM layout."""

    layout_id: str
    canonical_rom: str
    is_fused: bool
    static_scalars: tuple[DirectScalarSpec, ...]
    all_scalars: tuple[DirectScalarSpec, ...]
    scalar_hooks: tuple[ExtractedScalarHook, ...]
    startup: ExtractedStartupHooks
    fused_groups: tuple[ExtractedFusedGroup, ...]
    hook_sites: tuple[ExtractedHookSite, ...]
    stock_hook_symbols: Mapping[str, int]
    mscf_lt_target_offsets: Mapping[str, tuple[str, int]]
    has_imp2d_inline: bool


@cache
def _kb_census_interp_path(layout_id: str, root: Path = ROOT) -> Path:
    cfg = tomllib.loads((root / "tools" / "kb" / "config.toml").read_text(encoding="utf-8"))
    census_tbl = cfg.get("l0", {}).get("census", {}).get(layout_id)
    if not isinstance(census_tbl, dict) or not census_tbl.get("interp"):
        raise FileNotFoundError(f"no [l0.census.{layout_id}].interp entry in tools/kb/config.toml")
    return root / str(census_tbl["interp"])


def _classify_interp_abi(row: Mapping[str, str]) -> str:
    family = str(row.get("family") or "").strip().lower()
    height = str(row.get("height") or "").strip()
    axistype_y = str(row.get("axistype_y") or "").strip()
    if family.startswith("explicit") and height != "1" and bool(axistype_y):
        return "exp2d"
    if family.startswith("explicit"):
        return "exp1d"
    return "r4"


@cache
def _fused_floor_patterns() -> tuple[tuple[str, tuple[int, ...]], ...]:
    rom = rom_homology.load_image("1ME3B").data
    return tuple(
        (
            abi,
            tuple(mask_sh2e_word(read_u16(rom, start + i * 2)) for i in range(ins_count)),
        )
        for start, ins_count, abi in _FUSED_FLOOR_SPECS_1ME3B
    )


def _locate_fused_floor_functions(layout_id: str, masked: list[int]) -> dict[int, str]:
    located: dict[int, str] = {}
    for abi, pat in _fused_floor_patterns():
        hits = find_masked_pattern(masked, pat)
        if len(hits) != 1:
            raise ValueError(
                f"{layout_id}: expected unique fused floor match ({abi}), "
                f"found {[hex(h) for h in hits]}"
            )
        located[hits[0]] = abi
    return located


def _mscf_stock_targets_for_profile(
    profile: rom_address_profiles.AddressProfile,
) -> dict[str, int]:
    sym = profile.map_symbol_by_key
    hooks = profile.map_hook_by_key
    targets: dict[str, int] = {
        "MS_OVERRUN_TARGET_INTERP": sym["dfco_lookup"],
        "MS_FULL_DFCO_TARGET_INTERP": sym["dfco_lookup"],
        "MS_IGNITION_TARGET_INTERP": sym["ignition_lookup"],
        "MS_FUEL_COMP_TARGET_INTERP": sym["fuel_compensation_lookup"],
        "MS_IDLE_IGNITION_TARGET_INTERP": sym["idle_ignition_lookup"],
    }
    if profile.cvtc_model == "single_exhaust":
        targets["MS_CVTC_TARGET_INTERP"] = sym["exhaust_lookup"]
    elif profile.has_dual_cvtc:
        targets["MS_CVTC_TARGET_INTERP"] = hooks["intake_cvtc_target_lookup"].stock
        targets["MS_SECONDARY_CVTC_TARGET_INTERP"] = sym["exhaust_lookup"]
    else:
        targets["MS_IDLE_POOL_2_TARGET_INTERP"] = hooks["idle_ignition_lookup_pool_2"].stock
        if profile.ignition_state_storage is not None:
            targets["MS_IGNITION_STATE_TARGET_INTERP"] = hooks["ignition_state_lookup"].stock
    return targets


def _load_fused_interp_abi_map(lid: str, rom: bytes, root: Path) -> dict[int, str]:
    csv_path = _kb_census_interp_path(lid, root)
    by_addr: dict[int, str] = {}
    with csv_path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            kernel = int(row["kernel"], 16)
            wrapper = int(row["wrapper"], 16)
            if kernel != wrapper:
                raise ValueError(f"{lid}: non-fused row {kernel:#x} != {wrapper:#x} in {csv_path}")
            by_addr[kernel] = _classify_interp_abi(row)
    by_addr.update(_locate_fused_floor_functions(lid, masked_rom_words(rom)))
    return by_addr


def _resolve_fused_mscf_offsets(
    profile: rom_address_profiles.AddressProfile,
    offset_by_interp: Mapping[int, int],
) -> dict[str, tuple[str, int]]:
    mscf_lt_offsets: dict[str, tuple[str, int]] = {}
    for sym_name, stock_interp in _mscf_stock_targets_for_profile(profile).items():
        if sym_name == "MS_OVERRUN_TARGET_INTERP":
            continue
        if stock_interp not in offset_by_interp:
            raise ValueError(
                f"{profile.layout_id}: MSCF target {sym_name}={stock_interp:#08x} "
                "missing from fused groups"
            )
        mscf_lt_offsets[sym_name] = ("lt_hooks", offset_by_interp[stock_interp])
    return mscf_lt_offsets


def _extract_fused(
    profile: rom_address_profiles.AddressProfile,
    rom: bytes,
    root: Path,
) -> tuple[
    tuple[ExtractedFusedGroup, ...],
    tuple[ExtractedHookSite, ...],
    dict[str, int],
    dict[str, tuple[str, int]],
]:
    lid = profile.layout_id
    by_addr = _load_fused_interp_abi_map(lid, rom, root)
    abi_rank = {abi: idx for idx, abi in enumerate(FUSED_ABI_ORDER)}
    ordered = sorted(by_addr, key=lambda a: (abi_rank[by_addr[a]], a))

    ms_hook_addrs = {h.address for h in profile.map_hooks}
    pools_by_val = scan_literal_pools_for_values(rom, set(by_addr))

    abi_counts: dict[str, int] = dict.fromkeys(FUSED_ABI_ORDER, 0)
    groups: list[ExtractedFusedGroup] = []
    ms_absent_sites: list[ExtractedHookSite] = []
    stock_symbols: dict[str, int] = {}
    offset_by_interp: dict[int, int] = {}

    for interp in ordered:
        abi = by_addr[interp]
        slot_idx = abi_counts[abi]
        if slot_idx >= FUSED_ABI_LIMIT[abi]:
            raise ValueError(f"{lid}: fused ABI {abi!r} exceeds limit {FUSED_ABI_LIMIT[abi]}")
        abi_counts[abi] = slot_idx + 1
        off = FUSED_ABI_BASE[abi] + slot_idx * FUSED_ABI_STRIDE
        offset_by_interp[interp] = off
        stock_symbols[f"LT_FUSED_{abi.upper()}_{slot_idx}"] = interp

        non_ms_sites: list[int] = []
        for pool in pools_by_val.get(interp, ()):
            if pool in ms_hook_addrs:
                ms_absent_sites.append(
                    ExtractedHookSite(
                        key=f"{abi}_{interp:x}_{pool:06x}_noms",
                        address=pool,
                        stock=interp,
                        hook_offset=off,
                        only_when_feature_absent="map_switching",
                    )
                )
            else:
                non_ms_sites.append(pool)
        groups.append(
            ExtractedFusedGroup(
                interpolator=interp,
                abi_class=abi,
                hook_offset=off,
                sites=tuple(non_ms_sites),
            )
        )

    if abi_counts != dict(FUSED_ABI_LIMIT):
        raise ValueError(
            f"{lid}: fused ABI counts {abi_counts} != expected {dict(FUSED_ABI_LIMIT)}"
        )

    return (
        tuple(groups),
        tuple(ms_absent_sites),
        stock_symbols,
        _resolve_fused_mscf_offsets(profile, offset_by_interp),
    )


@cache
def _split_leaf_patterns() -> tuple[
    tuple[tuple[int, ...], tuple[tuple[str, int], ...]],
    ...,
]:
    rom_7mfk = rom_homology.load_image("JK08A").data
    specs = (*_SPLIT_FIN_SPECS_7MFK, *_SPLIT_AXIS_SPECS_7MFK)
    return tuple(
        (
            tuple(mask_sh2e_word(read_u16(rom_7mfk, start + i * 2)) for i in range(ins_count)),
            targets,
        )
        for start, ins_count, targets in specs
    )


def _load_l0_function_ranges(layout_id: str, root: Path) -> dict[int, tuple[tuple[int, int], ...]]:
    path = root / "l0" / layout_id / "function_ranges.csv"
    by_fn: dict[int, list[tuple[int, int]]] = {}
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            faddr = int(row["func_addr"], 16)
            start = int(row["start"], 16)
            length = int(row["len"])
            by_fn.setdefault(faddr, []).append((start, start + length))
    return {fn: tuple(sorted(spans)) for fn, spans in by_fn.items()}


def _func_spans_for_addr(
    fn_ranges: Mapping[int, tuple[tuple[int, int], ...]],
    addr: int,
) -> tuple[tuple[int, int], ...]:
    direct = fn_ranges.get(addr)
    if direct is not None:
        return direct
    for spans in fn_ranges.values():
        if any(start <= addr < end for start, end in spans):
            return spans
    raise ValueError(f"no L0 function_ranges span covers {addr:#08x}")


def _loaded_pools_in_spans(
    rom: bytes,
    spans: tuple[tuple[int, int], ...],
) -> list[tuple[int, int]]:
    """Return sorted ``(pool_addr, u32_value)`` loaded by instructions inside ``spans``."""
    seen: dict[int, int] = {}
    for start, end in spans:
        for pc in range(start, end, 2):
            w = read_u16(rom, pc)
            if (w & 0xF000) == 0xD000:
                pool = (pc & ~3) + 4 + ((w & 0xFF) << 2)
                if pool + 4 <= len(rom) and pool not in seen:
                    seen[pool] = read_u32(rom, pool)
    return sorted(seen.items())


def _extract_split_fin_and_axis(
    lid: str,
    masked: list[int],
    interp_lo: int,
    interp_hi: int,
) -> tuple[dict[str, int], dict[int, int], dict[int, int], dict[int, int]]:
    stock_symbols: dict[str, int] = {}
    fin_off_by_addr: dict[int, int] = {}
    axis_off_by_addr: dict[int, int] = {}
    one_d_off_by_addr: dict[int, int] = {}

    for pat, targets in _split_leaf_patterns():
        hits = find_masked_pattern(masked, pat, start_addr=interp_lo, end_addr=interp_hi)
        if len(hits) != len(targets):
            raise ValueError(
                f"{lid}: expected {len(targets)} split leaf match(es) for "
                f"{[t[0] for t in targets]}, found {[hex(h) for h in hits]}"
            )
        for addr, (sym, off) in zip(hits, targets, strict=True):
            stock_symbols[sym] = addr
            if sym.startswith("LT_HOOK_FIN_"):
                fin_off_by_addr[addr] = off
            else:
                axis_off_by_addr[addr] = off
                if sym in _SPLIT_1D_SLOT_BY_AXIS_SYM:
                    one_d_sym, one_d_off = _SPLIT_1D_SLOT_BY_AXIS_SYM[sym]
                    stock_symbols[one_d_sym] = addr
                    one_d_off_by_addr[addr] = one_d_off
    return stock_symbols, fin_off_by_addr, axis_off_by_addr, one_d_off_by_addr


def _find_dual_maf_caller_pool(
    lid: str,
    rom: bytes,
    maf_wrapper: int,
    fn_ranges: Mapping[int, tuple[tuple[int, int], ...]],
    root: Path,
) -> int:
    bank1 = load_kb_symbol_addr("kb/tbl/maf_sensor_transfer_bank_1.toml", lid, root=root)
    bank2 = load_kb_symbol_addr("kb/tbl/maf_sensor_transfer_bank_2.toml", lid, root=root)
    wrapper_pools = scan_literal_pools_for_values(rom, {maf_wrapper})[maf_wrapper]
    matched: list[int] = []
    for pool in wrapper_pools:
        loaders = find_movl_loaders(rom, pool)
        if not loaders:
            continue
        spans = _func_spans_for_addr(fn_ranges, loaders[0][0])
        vals = {val for _p, val in _loaded_pools_in_spans(rom, spans)}
        if bank1 in vals and bank2 in vals:
            matched.append(pool)
    if len(matched) != 1:
        raise ValueError(
            f"{lid}: expected unique dual_bank_maf_coordinator pool for {maf_wrapper:#x}, "
            f"found {[hex(p) for p in matched]}"
        )
    return matched[0]


def _collect_split_2d_pools(
    pools: Sequence[tuple[int, int]],
    *,
    is_explicit: bool,
    fin_off: Mapping[int, int],
    axis_off: Mapping[int, int],
    emit: Callable[[str, int, int, int], None],
) -> bool:
    has_fin = False
    for pool, val in pools:
        if val in fin_off:
            has_fin = True
            emit("fin", val, pool, fin_off[val])
        elif is_explicit and val in axis_off:
            emit("axis", val, pool, axis_off[val])
    return has_fin


def _collect_split_wrapper_hooks(  # noqa: PLR0913
    rows: list[dict[str, str]],
    rom: bytes,
    fn_ranges: Mapping[int, tuple[tuple[int, int], ...]],
    *,
    fin_off: Mapping[int, int],
    axis_off: Mapping[int, int],
    one_d_off: Mapping[int, int],
) -> tuple[list[ExtractedHookSite], list[int], list[int]]:
    hooks: list[ExtractedHookSite] = []
    seen_pools: set[int] = set()
    inline_2d: list[int] = []
    maf_wrappers: list[int] = []

    def _emit(prefix: str, val: int, pool: int, off: int) -> None:
        if pool not in seen_pools:
            seen_pools.add(pool)
            hooks.append(ExtractedHookSite(f"{prefix}_{val:x}_{pool:x}", pool, val, off))

    for row in rows:
        wrapper = int(row["wrapper"], 16)
        family = str(row["family"]).strip().lower()
        height_s = str(row.get("height") or "").strip()
        is_2d = bool(height_s) and height_s != "1"
        pools = _loaded_pools_in_spans(rom, _func_spans_for_addr(fn_ranges, wrapper))

        if is_2d:
            has_fin = _collect_split_2d_pools(
                pools,
                is_explicit=family.startswith("explicit"),
                fin_off=fin_off,
                axis_off=axis_off,
                emit=_emit,
            )
            if family.startswith("explicit") and not has_fin:
                inline_2d.append(wrapper)
        elif family.startswith("explicit"):
            for pool, val in pools:
                if val in one_d_off:
                    _emit("one_d", val, pool, one_d_off[val])
        elif row.get("width") == "64" and row.get("step") == "256":
            maf_wrappers.append(wrapper)

    return hooks, inline_2d, maf_wrappers


def _extract_split_imp2d_inline(
    lid: str,
    rom: bytes,
    interp_lo: int,
    interp_hi: int,
) -> tuple[int, ExtractedHookSite] | None:
    pos = rom.find(_SPLIT_IMP2D_INLINE_BYTES, interp_lo, interp_hi)
    if pos == -1:
        return None
    if rom.find(_SPLIT_IMP2D_INLINE_BYTES, pos + 2, interp_hi) != -1:
        raise ValueError(f"{lid}: multiple imp2d_inline matches in interpolation block")
    pools = scan_literal_pools_for_values(rom, {pos})[pos]
    if len(pools) != 1:
        raise ValueError(
            f"{lid}: expected 1 caller pool for imp2d_inline {pos:#x}, "
            f"found {[hex(p) for p in pools]}"
        )
    return pos, ExtractedHookSite(
        key=f"r4_{pos:x}_{pools[0]:x}",
        address=pools[0],
        stock=pos,
        hook_offset=_SPLIT_R4_OFFSETS["LT_HOOK_R4_4"],
    )


def _split_standalone_ms_absent_hooks(
    profile: rom_address_profiles.AddressProfile,
) -> tuple[list[ExtractedHookSite], dict[str, tuple[str, int]]]:
    map_hooks = profile.map_hook_by_key
    specs: list[tuple[str, int]] = [
        ("overrun_cut_lookup", _SPLIT_R4_OFFSETS["LT_HOOK_R4_2"]),
        ("overrun_restore_lookup", _SPLIT_R4_OFFSETS["LT_HOOK_R4_2"]),
        *(
            (
                ("idle_ignition_lookup_pool_1", _SPLIT_R4_OFFSETS["LT_HOOK_R4_3"]),
                ("idle_ignition_lookup_pool_2", _SPLIT_R4_OFFSETS["LT_HOOK_R4_3"]),
            )
            if profile.is_vq37
            else (("idle_ignition_lookup", _SPLIT_R4_OFFSETS["LT_HOOK_R4_3"]),)
        ),
    ]
    hooks = [
        ExtractedHookSite(
            key=f"r4_{map_hooks[hkey].stock:x}_{map_hooks[hkey].address:x}_noms",
            address=map_hooks[hkey].address,
            stock=map_hooks[hkey].stock,
            hook_offset=hook_off,
            only_when_feature_absent="map_switching",
        )
        for hkey, hook_off in specs
    ]
    mscf_lt: dict[str, tuple[str, int]] = {
        "MS_FULL_DFCO_TARGET_INTERP": ("lt_hooks", _SPLIT_R4_OFFSETS["LT_HOOK_R4_2"]),
        "MS_IDLE_IGNITION_TARGET_INTERP": ("lt_hooks", _SPLIT_R4_OFFSETS["LT_HOOK_R4_3"]),
    }
    if profile.is_vq37:
        mscf_lt["MS_IDLE_POOL_2_TARGET_INTERP"] = ("lt_hooks", _SPLIT_R4_OFFSETS["LT_HOOK_R4_3"])
    return hooks, mscf_lt


def _extract_split(
    profile: rom_address_profiles.AddressProfile,
    rom: bytes,
    root: Path,
) -> tuple[
    tuple[ExtractedHookSite, ...],
    dict[str, int],
    dict[str, tuple[str, int]],
    bool,
]:
    lid = profile.layout_id
    with _kb_census_interp_path(lid, root).open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    fn_ranges = _load_l0_function_ranges(lid, root)
    all_addrs = [int(r["wrapper"], 16) for r in rows] + [int(r["kernel"], 16) for r in rows]
    interp_lo = max(CODE_REGION_START, min(all_addrs) - 0x400)
    interp_hi = min(len(rom), max(all_addrs) + 0x1000)

    stock_symbols, fin_off, axis_off, one_d_off = _extract_split_fin_and_axis(
        lid, masked_rom_words(rom), interp_lo, interp_hi
    )
    hooks, inline_2d, maf_wrappers = _collect_split_wrapper_hooks(
        rows,
        rom,
        fn_ranges,
        fin_off=fin_off,
        axis_off=axis_off,
        one_d_off=one_d_off,
    )
    if len(inline_2d) != 1:
        raise ValueError(f"{lid}: expected 1 explicit inline-2D wrapper, found {inline_2d}")
    if len(maf_wrappers) != 1:
        raise ValueError(f"{lid}: expected 1 64x1 MAF wrapper, found {maf_wrappers}")

    r4_0, r4_1 = inline_2d[0], maf_wrappers[0]
    stock_symbols["LT_HOOK_R4_0"] = r4_0
    stock_symbols["LT_HOOK_R4_1"] = r4_1
    stock_symbols["LT_HOOK_R4_2"] = profile.map_symbol_by_key["dfco_lookup"]
    stock_symbols["LT_HOOK_R4_3"] = profile.map_symbol_by_key["idle_ignition_lookup"]

    r4_0_pools = scan_literal_pools_for_values(rom, {r4_0})[r4_0]
    if not r4_0_pools:
        raise ValueError(f"{lid}: no caller pool for explicit inline-2D wrapper {r4_0:#x}")
    hooks.extend(
        ExtractedHookSite(
            key=f"r4_{r4_0:x}_{pool:x}",
            address=pool,
            stock=r4_0,
            hook_offset=_SPLIT_R4_OFFSETS["LT_HOOK_R4_0"],
        )
        for pool in r4_0_pools
    )
    maf_pool = _find_dual_maf_caller_pool(lid, rom, r4_1, fn_ranges, root)
    hooks.append(
        ExtractedHookSite(
            key=f"r4_{r4_1:x}_{maf_pool:x}",
            address=maf_pool,
            stock=r4_1,
            hook_offset=_SPLIT_R4_OFFSETS["LT_HOOK_R4_1"],
        )
    )

    imp2d = _extract_split_imp2d_inline(lid, rom, interp_lo, interp_hi)
    if imp2d is not None:
        stock_symbols["LT_HOOK_R4_4"] = imp2d[0]
        hooks.append(imp2d[1])

    standalone_hooks, mscf_lt_offsets = _split_standalone_ms_absent_hooks(profile)
    hooks.extend(standalone_hooks)
    return tuple(hooks), stock_symbols, mscf_lt_offsets, imp2d is not None


@cache
def extract_live_tuning_layout(
    layout_id: str,
    *,
    root: Path = ROOT,
) -> ExtractedLiveTuning:
    """Extract the complete deterministic Live Tuning specification for ``layout_id``."""
    lid = layout_id.strip().lower()
    profile = rom_address_profiles.profile_for_layout(lid)
    rom = rom_homology.load_image(profile.canonical_rom).data

    static_scalars, all_scalars = build_scalars_for_layout(lid, is_vq37=profile.is_vq37, root=root)
    scalar_hooks = extract_scalar_hooks(rom, static_scalars, lid)
    startup = extract_startup_hooks(rom, profile)

    is_fused = profile.interp_model == "fused"
    if is_fused:
        fused_groups, hook_sites, stock_syms, mscf_lt_offsets = _extract_fused(profile, rom, root)
        has_imp2d = False
    else:
        fused_groups = ()
        hook_sites, stock_syms, mscf_lt_offsets, has_imp2d = _extract_split(profile, rom, root)

    return ExtractedLiveTuning(
        layout_id=lid,
        canonical_rom=profile.canonical_rom,
        is_fused=is_fused,
        static_scalars=static_scalars,
        all_scalars=all_scalars,
        scalar_hooks=scalar_hooks,
        startup=startup,
        fused_groups=fused_groups,
        hook_sites=hook_sites,
        stock_hook_symbols=stock_syms,
        mscf_lt_target_offsets=mscf_lt_offsets,
        has_imp2d_inline=has_imp2d,
    )


__all__ = [
    "FUSED_ABI_BASE",
    "FUSED_ABI_LIMIT",
    "FUSED_ABI_ORDER",
    "FUSED_ABI_STRIDE",
    "ExtractedFusedGroup",
    "ExtractedHookSite",
    "ExtractedLiveTuning",
    "ExtractedScalarHook",
    "ExtractedStartupHooks",
    "extract_live_tuning_layout",
]
