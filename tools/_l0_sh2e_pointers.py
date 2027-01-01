"""SH-2E static pointer-usage CFG filter for L0 RAM-window literal auditing."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from array import array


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
        # Unsigned pointer end-of-loop bounds (cmp/hs, cmp/hi) in boot zero-fill/copy loops.
        or (hi == 0x3 and lo4 in (0x2, 0x6) and (rn in tracked or rm in tracked))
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


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _step_cond_branch(
    word: int,
    delay_word: int | None,
    k: int,
    tracked: set[int],
    bounds: tuple[int, int],
) -> tuple[bool | None, tuple[int, ...]]:
    has_delay = ((word >> 8) & 0xF) in (0xD, 0xF)
    if has_delay and delay_word is not None and _step_tracked_regs(delay_word, tracked) is True:
        return True, ()
    if not tracked:
        return False, ()
    seg_lo, seg_hi = bounds
    target = k + 2 + _sext(word & 0xFF, 8)
    fall = k + (2 if has_delay else 1)
    return None, tuple(idx for idx in (fall, target) if seg_lo <= idx < seg_hi)


def _step_control_flow(
    word: int,
    delay_word: int | None,
    k: int,
    tracked: set[int],
    bounds: tuple[int, int],
) -> tuple[bool | None, tuple[int, ...]]:
    """Resolve one SH-2E control-flow opcode; return ``(decision, next_indices)``."""
    hi = word >> 12
    if hi == 0x8 and ((word >> 8) & 0xF) in (0x9, 0xB, 0xD, 0xF):
        return _step_cond_branch(word, delay_word, k, tracked, bounds)
    if delay_word is not None and _step_tracked_regs(delay_word, tracked) is True:
        return True, ()
    seg_lo, seg_hi = bounds
    if hi == 0xA:
        target = k + 2 + _sext(word & 0xFFF, 12)
        if seg_lo <= target < seg_hi:
            return (None, (target,)) if tracked else (False, ())
        return bool(tracked & {4, 5, 6, 7}), ()
    if word in (0x000B, 0x002B):
        result: tuple[bool | None, tuple[int, ...]] = (
            bool(tracked & {0}) if word == 0x000B else False,
            (),
        )
    elif tracked & {4, 5, 6, 7}:
        result = (True, ())
    elif hi == 0x4 and (word & 0xFF) == 0x2B:
        result = (False, ())
    else:
        tracked -= {0, 1, 2, 3, 4, 5, 6, 7}
        result = (None, (k + 2,)) if tracked and k + 2 < seg_hi else (False, ())
    return result


def _is_sh2e_control_flow(word: int) -> bool:
    hi = word >> 12
    return (
        hi in (0xA, 0xB)
        or word in (0x000B, 0x002B)
        or (hi == 0x4 and (word & 0xFF) in (0x0B, 0x2B))
        or (hi == 0x8 and ((word >> 8) & 0xF) in (0x9, 0xB, 0xD, 0xF))
    )


def is_sh2e_pointer_usage(
    words: array[int],
    ins_idx: int,
    reg: int,
    end_idx: int,
    *,
    seg_start_idx: int = 0,
) -> bool:
    """Return True if ``r{reg}`` loaded by ``mov.l`` is used as a memory pointer/arg."""
    bounds = (seg_start_idx, end_idx)
    worklist: list[tuple[int, frozenset[int], int]] = [(ins_idx + 1, frozenset({reg}), 0)]
    visited: set[tuple[int, frozenset[int]]] = set()
    while worklist and len(visited) < 96:
        k, state, depth = worklist.pop()
        if not (seg_start_idx <= k < end_idx) or depth >= 32 or (k, state) in visited:
            continue
        visited.add((k, state))
        tracked = set(state)
        word = words[k]
        if _is_sh2e_control_flow(word):
            delay_word = words[k + 1] if k + 1 < end_idx else None
            decision, next_indices = _step_control_flow(word, delay_word, k, tracked, bounds)
            if decision is True:
                return True
            if decision is None:
                next_state = frozenset(tracked)
                worklist.extend((nxt, next_state, depth + 1) for nxt in next_indices)
            continue
        decision = _step_tracked_regs(word, tracked)
        if decision is True:
            return True
        if decision is None:
            worklist.append((k + 1, frozenset(tracked), depth + 1))
    return False
