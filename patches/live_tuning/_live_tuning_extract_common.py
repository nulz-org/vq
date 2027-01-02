"""Shared SH-2E scanning, scalar-pool extraction, and startup-hook discovery for Live Tuning."""

from __future__ import annotations

import struct
import sys
from array import array
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from patches.live_tuning._live_tuning_specs import (
    DirectScalarSpec,
    build_scalars_for_layout,
    load_kb_symbol_addr,
)

if TYPE_CHECKING:
    from patches import rom_address_profiles

ROOT = Path(__file__).resolve().parents[2]
CODE_REGION_START = 0x020000

_GBR_DISPLACEMENT = frozenset({0xC0, 0xC1, 0xC2, 0xC4, 0xC5, 0xC6})
_CONDITIONAL_BRANCH = frozenset({0x89, 0x8B, 0x8D, 0x8F})
_MOVA_HIGH = 0xC7


@dataclass(frozen=True)
class ExtractedScalarHook:
    """One verified ROM literal-pool hook pointing a scalar reader at ``lt_scalar_shadow``."""

    key: str
    address: int
    stock: int
    scalar_id: int
    shadow_offset: int


@dataclass(frozen=True)
class ExtractedStartupHooks:
    """Deterministic startup and early cold/warm RAM initialization hook bindings."""

    cold_hook: int
    cold_stock: int
    warm_hook: int | None
    early_cold_hook: int
    early_cold_stock: int
    early_warm_hook: int
    early_warm_stock: int
    has_early_ram_init: bool


def mask_sh2e_word(word: int) -> int:
    """Clear address-encoding displacement bits from one 16-bit SH-2E instruction word."""
    top, high = word >> 12, word >> 8
    if (
        top in (0x9, 0xD)
        or high in _CONDITIONAL_BRANCH
        or high == _MOVA_HIGH
        or high in _GBR_DISPLACEMENT
    ):
        return word & 0xFF00
    if top in (0xA, 0xB):
        return word & 0xF000
    return word


def masked_rom_words(rom: bytes) -> list[int]:
    """Return masked 16-bit big-endian SH-2E instruction words for ``rom``."""
    words = array("H")
    words.frombytes(rom)
    if sys.byteorder != "big":
        words.byteswap()
    return [mask_sh2e_word(w) for w in words]


def find_masked_pattern(
    masked_words: list[int],
    pattern: tuple[int, ...],
    *,
    start_addr: int = CODE_REGION_START,
    end_addr: int | None = None,
) -> list[int]:
    """Locate every occurrence of ``pattern`` inside ``[start_addr, end_addr)``."""
    pat = list(pattern)
    plen = len(pat)
    first = pat[0]
    lo = start_addr >> 1
    hi = (len(masked_words) if end_addr is None else min(len(masked_words), end_addr >> 1)) - plen
    hits: list[int] = []
    idx = lo
    while idx <= hi:
        try:
            idx = masked_words.index(first, idx, hi + 1)
        except ValueError:
            break
        if masked_words[idx : idx + plen] == pat:
            hits.append(idx << 1)
        idx += 1
    return hits


def read_u16(rom: bytes, addr: int) -> int:
    return int(struct.unpack_from(">H", rom, addr)[0])


def read_u32(rom: bytes, addr: int) -> int:
    return int(struct.unpack_from(">I", rom, addr)[0])


def decode_movl_pc(rom: bytes, pc: int) -> tuple[int, int] | None:
    """Decode ``mov.l @(disp,pc),rN`` at ``pc`` into ``(reg, pool_addr)`` or ``None``."""
    w = read_u16(rom, pc)
    if (w & 0xF000) != 0xD000:
        return None
    reg = (w >> 8) & 0xF
    pool = (pc & ~3) + 4 + ((w & 0xFF) << 2)
    return reg, pool


def decode_bsr_target(rom: bytes, pc: int) -> int | None:
    """Decode ``bsr disp12`` at ``pc`` into target address or ``None``."""
    w = read_u16(rom, pc)
    if (w & 0xF000) != 0xB000:
        return None
    disp = w & 0xFFF
    if disp & 0x800:
        disp -= 0x1000
    return pc + 4 + (disp << 1)


def find_movl_loaders(
    rom: bytes,
    pool: int,
    *,
    min_addr: int = CODE_REGION_START,
) -> list[tuple[int, int]]:
    """Return all ``(pc, reg)`` SH-2E ``mov.l @(disp,pc),rN`` instructions loading ``pool``."""
    lo = max(min_addr, pool - 1024)
    out: list[tuple[int, int]] = []
    for pc in range(lo, pool, 2):
        dec = decode_movl_pc(rom, pc)
        if dec is not None and dec[1] == pool:
            out.append((pc, dec[0]))
    return out


def scan_literal_pools_for_values(
    rom: bytes,
    targets: set[int],
    *,
    start_addr: int = CODE_REGION_START,
) -> dict[int, list[int]]:
    """Return ``{target_val: [pool_addr, ...]}`` for all loaded 4-byte pools in code region."""
    by_val: dict[int, list[int]] = {val: [] for val in targets}
    longs = array("I")
    longs.frombytes(rom[start_addr:])
    if sys.byteorder != "big":
        longs.byteswap()
    for idx_l, val in enumerate(longs):
        if val not in by_val:
            continue
        pool = start_addr + (idx_l << 2)
        if find_movl_loaders(rom, pool, min_addr=start_addr):
            by_val[val].append(pool)
    return by_val


__all__ = [
    "CODE_REGION_START",
    "ROOT",
    "ExtractedScalarHook",
    "ExtractedStartupHooks",
    "build_scalars_for_layout",
    "decode_bsr_target",
    "decode_movl_pc",
    "extract_scalar_hooks",
    "extract_startup_hooks",
    "find_masked_pattern",
    "find_movl_loaders",
    "load_kb_symbol_addr",
    "mask_sh2e_word",
    "masked_rom_words",
    "read_u16",
    "read_u32",
    "scan_literal_pools_for_values",
]


def _reg_overwritten(w: int, reg: int) -> bool:
    top = w >> 12
    rn = (w >> 8) & 0xF
    if top in (0x5, 0x6, 0x7, 0x9, 0xD, 0xE) and rn == reg:
        return True
    if top == 0x3 and rn == reg and (w & 0xF) in (0x4, 0x8, 0xA, 0xB, 0xC, 0xE, 0xF):
        return True
    if top == 0x2 and rn == reg and (w & 0xF) in (0x9, 0xA, 0xB):
        return True
    if top == 0x0 and rn == reg and (w & 0xF) in (0x2, 0xA, 0xC, 0xD, 0xE):
        return True
    return (
        top == 0x4
        and rn == reg
        and (w & 0xFF) in (0x00, 0x01, 0x04, 0x05, 0x08, 0x09, 0x18, 0x19, 0x28, 0x29)
    )


def _callee_pushes_reg(rom: bytes, target: int, reg: int) -> bool:
    """Confirm callee prologue pushes ``reg`` (``mov.l rN,@-r15``) before touching it."""
    push_op = 0x2F06 | (reg << 4)
    for off in range(0, 20, 2):
        w = read_u16(rom, target + off)
        if w == push_op:
            return True
    return False


def _is_disallowed_reg_read(w: int, reg: int) -> bool:
    if (w & 0xFF00) in (0x8400, 0x8500) and ((w >> 4) & 0xF) == reg:
        return True
    zero_reads = (0x6000 | (reg << 4), 0x6001 | (reg << 4), 0x6002 | (reg << 4))
    return (w & 0xF0FF) in zero_reads


def _verify_plus1_byte_loader(rom: bytes, load_pc: int, reg: int) -> bool:
    """Verify ``mov.l @(pool),rN`` strictly reads ``mov.b @(1,rN),r0`` and never offset 0."""
    saw_plus1 = False
    read_plus1 = 0x8401 | (reg << 4)
    max_pc = min(len(rom) - 2, load_pc + 256)
    pc = load_pc + 2
    while pc <= max_pc:
        w = read_u16(rom, pc)
        if w == read_plus1:
            saw_plus1 = True
        elif _is_disallowed_reg_read(w, reg):
            return False
        elif (w & 0xF000) == 0xB000:
            tgt = decode_bsr_target(rom, pc)
            if tgt is None or not (reg >= 8 and _callee_pushes_reg(rom, tgt, reg)):
                return False
            pc += 4
            continue
        elif w in (0x000B, 0x002B) or (w & 0xF000) == 0xA000 or _reg_overwritten(w, reg):
            break
        elif (w & 0xFF00) in _CONDITIONAL_BRANCH and not saw_plus1:
            return False
        pc += 2
    return saw_plus1


def extract_scalar_hooks(
    rom: bytes,
    static_scalars: tuple[DirectScalarSpec, ...],
    layout_id: str,
) -> tuple[ExtractedScalarHook, ...]:
    """Extract all verified direct-scalar literal-pool hooks (incl. ``addr - 1`` +1 readers)."""
    exact_addrs = {spec.rom_addr for spec in static_scalars if spec.rom_addr is not None}
    minus1_specs = {
        spec.rom_addr - 1: spec
        for spec in static_scalars
        if spec.rom_addr is not None and spec.width == 1 and spec.shadow_off >= 1
    }
    all_targets = exact_addrs | set(minus1_specs)
    pools_by_val = scan_literal_pools_for_values(rom, all_targets)

    hooks: list[ExtractedScalarHook] = []
    for spec in static_scalars:
        if spec.rom_addr is None:
            raise ValueError(f"{layout_id}: static scalar {spec.name!r} missing rom_addr")
        exact_pools = pools_by_val.get(spec.rom_addr, [])
        if not exact_pools:
            raise ValueError(
                f"{layout_id}: no literal pool found for scalar {spec.scalar_id} "
                f"({spec.name} @ {spec.rom_addr:#08x})"
            )
        hooks.extend(
            ExtractedScalarHook(
                key=f"scalar_{spec.scalar_id}_{pool:x}",
                address=pool,
                stock=spec.rom_addr,
                scalar_id=spec.scalar_id,
                shadow_offset=spec.shadow_off,
            )
            for pool in exact_pools
        )
        m1_addr = spec.rom_addr - 1
        if m1_addr in minus1_specs:
            for pool in pools_by_val.get(m1_addr, ()):
                loaders = find_movl_loaders(rom, pool)
                if loaders and all(
                    _verify_plus1_byte_loader(rom, lpc, reg) for lpc, reg in loaders
                ):
                    hooks.append(
                        ExtractedScalarHook(
                            key=f"scalar_{spec.scalar_id}_m1_{pool:x}",
                            address=pool,
                            stock=m1_addr,
                            scalar_id=spec.scalar_id,
                            shadow_offset=spec.shadow_off - 1,
                        )
                    )
    return tuple(hooks)


def _find_trampoline_for_pool(rom: bytes, cold_pool: int, layout_id: str) -> int:
    hits: list[int] = []
    for pc, reg in find_movl_loaders(rom, cold_pool):
        if read_u16(rom, pc + 2) == (0x402B | (reg << 8)) and read_u16(rom, pc + 4) == 0x0009:
            hits.append(pc)
    if len(hits) != 1:
        raise ValueError(
            f"{layout_id}: expected unique startup trampoline for {cold_pool:#x}, "
            f"found {[hex(h) for h in hits]}"
        )
    return hits[0]


def _resolve_cold_return_pc(
    rom: bytes, tramp: int, cold_ret: int, warm_ret: int, layout_id: str
) -> int:
    if cold_ret != 0:
        return cold_ret
    lo = max(CODE_REGION_START, tramp - 0x1000)
    hi = min(len(rom) - 4, tramp + 0x1000)
    callers = [
        pc + 4
        for pc in range(lo, hi, 2)
        if decode_bsr_target(rom, pc) == tramp and pc != warm_ret - 4
    ]
    if len(callers) != 1:
        raise ValueError(
            f"{layout_id}: expected unique cold caller for startup trampoline {tramp:#x}, "
            f"found {[hex(c) for c in callers]}"
        )
    return callers[0]


def _find_early_cold_hook(rom: bytes, cold_wrap: int, layout_id: str) -> tuple[int, int]:
    hits: list[tuple[int, int]] = []
    for pc in range(cold_wrap, cold_wrap + 0x16, 2):
        dec = decode_movl_pc(rom, pc)
        if dec is None:
            continue
        reg, pool = dec
        if read_u16(rom, pc + 2) == (0x400B | (reg << 8)) and read_u16(rom, pc + 4) == 0x0009:
            tgt = read_u32(rom, pool)
            if (
                CODE_REGION_START <= tgt < len(rom)
                and read_u16(rom, tgt) == 0x4F22
                and b"\xaa\x55" in rom[tgt : tgt + 0x260]
            ):
                hits.append((pool, tgt))
    if len(hits) != 1:
        raise ValueError(
            f"{layout_id}: expected unique early_cold_ram_init in {cold_wrap:#x}, "
            f"found {[(hex(p), hex(t)) for p, t in hits]}"
        )
    return hits[0]


def _find_early_warm_hook(rom: bytes, ram_zero: int, layout_id: str) -> tuple[int, int]:
    hits: list[tuple[int, int]] = []
    for pc in range(ram_zero, ram_zero + 0x120, 2):
        dec = decode_movl_pc(rom, pc)
        if dec is None:
            continue
        reg, pool = dec
        if (
            read_u16(rom, pc + 2) == (0x400B | (reg << 8))
            and read_u16(rom, pc + 4) == 0x0009
            and read_u16(rom, pc + 6) == 0x2008
            and (read_u16(rom, pc + 8) & 0xFF00) == 0x8B00
        ):
            tgt = read_u32(rom, pool)
            if CODE_REGION_START <= tgt < len(rom):
                loop_inits = sum(
                    1
                    for off in range(0, 0x120, 2)
                    if tgt + off + 2 <= len(rom) and (read_u16(rom, tgt + off) & 0xF0FF) == 0xE040
                )
                if loop_inits >= 2:
                    hits.append((pool, tgt))
    if len(hits) != 1:
        raise ValueError(
            f"{layout_id}: expected unique early_warm_ram_init in {ram_zero:#x}, "
            f"found {[(hex(p), hex(t)) for p, t in hits]}"
        )
    return hits[0]


def extract_startup_hooks(
    rom: bytes,
    profile: rom_address_profiles.AddressProfile,
) -> ExtractedStartupHooks:
    """Deterministically extract cold/warm startup and early RAM init hooks for any layout."""
    lid = profile.layout_id
    ee = profile.eeprom_persistence
    if ee is None:
        raise ValueError(f"{lid}: missing eeprom_persistence profile")
    st_hook = profile.map_hook_by_key["startup_initializer"]
    cold_pool, st_stock = st_hook.address, st_hook.stock
    tramp = _find_trampoline_for_pool(rom, cold_pool, lid)
    warm_ret = ee.startup_warm_return_pc

    if ee.startup_shared_pointer:
        if decode_bsr_target(rom, warm_ret - 4) != tramp:
            raise ValueError(f"{lid}: warm_ret {warm_ret:#x} does not call trampoline {tramp:#x}")
        warm_pool: int | None = None
        ram_zero = decode_bsr_target(rom, warm_ret - 8)
    else:
        dec = decode_movl_pc(rom, warm_ret - 6)
        if dec is None:
            raise ValueError(f"{lid}: missing mov.l @(warm_pool) at {warm_ret - 6:#x}")
        reg, wp = dec
        if (
            read_u16(rom, warm_ret - 4) != (0x400B | (reg << 8))
            or read_u32(rom, wp) != st_stock
            or wp == cold_pool
        ):
            raise ValueError(f"{lid}: invalid warm startup call at {warm_ret - 6:#x}")
        warm_pool = wp
        ram_zero = decode_bsr_target(rom, warm_ret - 10)

    if ram_zero is None:
        raise ValueError(f"{lid}: failed to decode ram_zero before warm_ret {warm_ret:#x}")
    cold_ret = _resolve_cold_return_pc(rom, tramp, ee.startup_cold_return_pc, warm_ret, lid)
    if (
        decode_bsr_target(rom, cold_ret - 4) != tramp
        or decode_bsr_target(rom, cold_ret - 12) != ram_zero
    ):
        raise ValueError(f"{lid}: cold_ret {cold_ret:#x} boot sequence mismatch")

    cold_wrap = decode_bsr_target(rom, cold_ret - 16)
    if cold_wrap is None and (read_u16(rom, cold_ret - 20) & 0xF000) == 0xA000:
        cold_wrap = decode_bsr_target(rom, cold_ret - 24)
    if cold_wrap is None:
        raise ValueError(f"{lid}: failed to decode cold_wrap before cold_ret {cold_ret:#x}")

    ec_pool, ec_tgt = _find_early_cold_hook(rom, cold_wrap, lid)
    ew_pool, ew_tgt = _find_early_warm_hook(rom, ram_zero, lid)
    return ExtractedStartupHooks(
        cold_hook=cold_pool,
        cold_stock=st_stock,
        warm_hook=warm_pool,
        early_cold_hook=ec_pool,
        early_cold_stock=ec_tgt,
        early_warm_hook=ew_pool,
        early_warm_stock=ew_tgt,
        has_early_ram_init=profile.is_vq37,
    )
