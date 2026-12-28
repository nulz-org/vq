"""Pure SH-2E literal-pair dataflow derivation for `kb.derive`.

Separated from `kb.derive` cache wrappers so cache-wrapper or `kb.repo` edits
never invalidate persisted `*.pairs.pickle` entries.
"""

from __future__ import annotations

from dataclasses import dataclass
from heapq import heappop, heappush
from typing import TYPE_CHECKING, NamedTuple

from kb import sh2

if TYPE_CHECKING:
    from collections.abc import Sequence

_RegKey = int | str
_RegValue = tuple[int, int | None, int | None]
_State = dict[_RegKey, _RegValue]

_EMPTY: _State = {}
_MASK = sh2.MASK
_CALLER_SAVED = sh2.CALLER_SAVED

_FLOW_NONE = 0
_FLOW_CALL = 1
_FLOW_BRANCH = 2
_FLOW_CBRANCH = 3
_FLOW_STOP = 4

_GBR_NONE = 0
_GBR_COPY = 1
_GBR_UNKNOWN = 2

_VAL_NONE = 0
_VAL_CONST = 1
_VAL_MOVA = 2
_VAL_POOL2 = 3
_VAL_POOL4 = 4
_VAL_COPY = 5
_VAL_GBR = 6
_VAL_ADDI = 7
_VAL_ADD = 8
_VAL_SUB = 9
_VAL_EXTU = 10
_VAL_EXTS = 11
_VAL_SHL = 12
_VAL_SHR = 13
_VAL_SAR = 14


@dataclass(frozen=True, order=True, slots=True)
class Pair:
    """An access whose base register holds a pool literal on every path, or a
    `stc gbr,Rn` that takes such a literal from GBR, with mode literal."""

    func: int
    ins: int
    address: int
    literal: int
    pool: int
    base: str
    mode: str
    size: int
    indexed: bool


class _OpInfo(NamedTuple):
    flow: int
    delayed: bool
    branch_disp: int
    gbr_mode: int
    gbr_reg: int
    write_a: int
    write_b: int
    dest: int
    val_kind: int
    arg0: int
    arg1: int
    access: sh2.Access | None
    base_name: str


class _FuncCfg(NamedTuple):
    addresses: Sequence[int]
    ops: Sequence[_OpInfo]
    succs: Sequence[int | tuple[int, int]]
    reached: bytearray


_OP_CACHE: dict[int, _OpInfo] = {}

_FLOW_MAP: dict[str | None, int] = {
    None: _FLOW_NONE,
    "call": _FLOW_CALL,
    "branch": _FLOW_BRANCH,
    "cbranch": _FLOW_CBRANCH,
    "jump": _FLOW_STOP,
    "return": _FLOW_STOP,
}
_UNARY_VAL_MAP: dict[str, int] = {
    "const": _VAL_CONST,
    "copy": _VAL_COPY,
    "addi": _VAL_ADDI,
    "add": _VAL_ADD,
    "sub": _VAL_SUB,
    "shl": _VAL_SHL,
    "shr": _VAL_SHR,
    "sar": _VAL_SAR,
}
_EXT_VAL_MAP: dict[str, int] = {
    "extu": _VAL_EXTU,
    "exts": _VAL_EXTS,
}


def _decode_val_spec(word: int, value: tuple[object, ...] | None) -> tuple[int, int, int]:
    result = (_VAL_NONE, 0, 0)
    if value is not None and isinstance(value[0], str):
        kind = value[0]
        unary = _UNARY_VAL_MAP.get(kind)
        if unary is not None and isinstance(value[1], int):
            result = (unary, value[1], 0)
        elif (
            (ext := _EXT_VAL_MAP.get(kind)) is not None
            and isinstance(value[1], int)
            and isinstance(value[2], int)
        ):
            result = (ext, value[1], value[2])
        elif kind == "pool":
            if (word >> 12) == 0x9:
                result = (_VAL_POOL2, 4 + (word & 0xFF) * 2, 0)
            else:
                result = (_VAL_POOL4, 4 + (word & 0xFF) * 4, 0)
        elif kind == "mova":
            result = (_VAL_MOVA, 4 + (word & 0xFF) * 4, 0)
        elif kind == "gbr":
            result = (_VAL_GBR, 0, 0)
    return result


def _compile_op(word: int) -> _OpInfo:
    insn = sh2.decode(word, 0)
    flow = _FLOW_MAP[insn.flow]
    branch_disp = 0
    if flow == _FLOW_BRANCH:
        branch_disp = 4 + sh2.sext(word & 0xFFF, 12) * 2
    elif flow == _FLOW_CBRANCH:
        branch_disp = 4 + sh2.sext(word & 0xFF, 8) * 2
    if insn.gbr is None:
        gbr_mode, gbr_reg = _GBR_NONE, -1
    elif insn.gbr[0] == "copy":
        gbr_mode, gbr_reg = _GBR_COPY, int(insn.gbr[1])
    else:
        gbr_mode, gbr_reg = _GBR_UNKNOWN, -1
    writes = sorted(insn.writes)
    write_a = writes[0] if writes else -1
    write_b = writes[1] if len(writes) > 1 else -1
    dest = -1 if insn.dest is None else insn.dest
    val_kind, arg0, arg1 = _decode_val_spec(word, insn.value)
    access = insn.access
    base_name = "" if access is None else ("gbr" if access.base == "gbr" else f"r{access.base}")
    info = _OpInfo(
        flow,
        insn.delayed,
        branch_disp,
        gbr_mode,
        gbr_reg,
        write_a,
        write_b,
        dest,
        val_kind,
        arg0,
        arg1,
        access,
        base_name,
    )
    _OP_CACHE[word] = info
    return info


def _branch_succ(
    fall: int | None,
    tgt: int | None,
    reached: bytearray,
) -> int | tuple[int, int]:
    if fall is not None and tgt is not None:
        reached[fall] = 1
        reached[tgt] = 1
        return (fall, tgt)
    if fall is not None:
        reached[fall] = 1
        return fall
    if tgt is not None:
        reached[tgt] = 1
        return tgt
    return -1


def _delay_slot_succ(
    branch: _OpInfo,
    branch_addr: int,
    fall: int | None,
    addr_to_idx: dict[int, int],
    reached: bytearray,
) -> int | tuple[int, int]:
    bflow = branch.flow
    if bflow == _FLOW_CALL:
        if fall is not None:
            reached[fall] = 1
            return -fall - 2
        return -1
    if bflow == _FLOW_BRANCH:
        tgt = addr_to_idx.get((branch_addr + branch.branch_disp) & _MASK)
        if tgt is not None:
            reached[tgt] = 1
            return tgt
        return -1
    if bflow == _FLOW_CBRANCH:
        tgt = addr_to_idx.get((branch_addr + branch.branch_disp) & _MASK)
        return _branch_succ(fall, tgt, reached)
    return -1


def _build_succs(
    addresses: Sequence[int],
    ops: Sequence[_OpInfo],
    addr_to_idx: dict[int, int],
) -> tuple[list[int | tuple[int, int]], bytearray]:
    n = len(addresses)
    succs: list[int | tuple[int, int]] = [-1] * n
    reached = bytearray(n)
    idx_get = addr_to_idx.get
    for i in range(n):
        addr = addresses[i]
        fall_addr = addr + 2
        fall = i + 1 if i + 1 < n and addresses[i + 1] == fall_addr else idx_get(fall_addr)
        prev_idx = i - 1 if i > 0 and addresses[i - 1] == addr - 2 else idx_get(addr - 2)
        if prev_idx is not None and ops[prev_idx].delayed:
            succs[i] = _delay_slot_succ(
                ops[prev_idx], addresses[prev_idx], fall, addr_to_idx, reached
            )
            continue
        op = ops[i]
        if op.delayed or op.flow in (_FLOW_NONE, _FLOW_CALL):
            if fall is not None:
                succs[i] = fall
                reached[fall] = 1
        elif op.flow == _FLOW_CBRANCH:
            tgt = idx_get((addr + op.branch_disp) & _MASK)
            succs[i] = _branch_succ(fall, tgt, reached)
        elif op.flow == _FLOW_BRANCH:
            tgt = idx_get((addr + op.branch_disp) & _MASK)
            if tgt is not None:
                succs[i] = tgt
                reached[tgt] = 1
    return succs, reached


def _eval_value(  # noqa: C901, PLR0911, PLR0912
    op: _OpInfo,
    pc: int,
    state: _State,
    data: bytes,
    data_len: int,
) -> _RegValue | None:
    kind = op.val_kind
    if kind == _VAL_POOL4:
        pool = ((pc & ~3) + op.arg0) & _MASK
        if pool + 4 <= data_len:
            lit = (
                (data[pool] << 24) | (data[pool + 1] << 16) | (data[pool + 2] << 8) | data[pool + 3]
            )
            return (lit, pool, lit)
        return None
    if kind == _VAL_POOL2:
        pool = (pc + op.arg0) & _MASK
        if pool + 2 <= data_len:
            raw = (data[pool] << 8) | data[pool + 1]
            lit = (raw - 0x10000) & _MASK if raw >= 0x8000 else raw
            return (lit, pool, lit)
        return None
    if kind == _VAL_CONST:
        return (op.arg0, None, None)
    if kind == _VAL_MOVA:
        return (((pc & ~3) + op.arg0) & _MASK, None, None)
    if not state:
        return None
    if kind == _VAL_COPY:
        return state.get(op.arg0)
    if kind == _VAL_ADDI:
        current = state.get(op.dest)
        if current is not None:
            return ((current[0] + op.arg0) & _MASK, current[1], current[2])
        return None
    if kind == _VAL_GBR:
        return state.get("gbr")
    if kind == _VAL_ADD:
        left = state.get(op.dest)
        right = state.get(op.arg0)
        if left is not None and right is not None:
            src = left if left[1] is not None else right
            return ((left[0] + right[0]) & _MASK, src[1], src[2])
        return None
    if kind == _VAL_SUB:
        left = state.get(op.dest)
        right = state.get(op.arg0)
        if left is not None and right is not None:
            src = left if left[1] is not None else right
            return ((left[0] - right[0]) & _MASK, src[1], src[2])
        return None
    if kind == _VAL_EXTU:
        src = state.get(op.arg1)
        if src is not None:
            return (src[0] & ((1 << op.arg0) - 1), src[1], src[2])
        return None
    if kind == _VAL_EXTS:
        src = state.get(op.arg1)
        if src is not None:
            bits = op.arg0
            num = src[0] & ((1 << bits) - 1)
            sign = 1 << (bits - 1)
            if num >= sign:
                num = (num - (1 << bits)) & _MASK
            return (num, src[1], src[2])
        return None
    current = state.get(op.dest)
    if current is None:
        return None
    if kind == _VAL_SHL:
        return ((current[0] << op.arg0) & _MASK, None, None)
    if kind == _VAL_SHR:
        return ((current[0] >> op.arg0) & _MASK, None, None)
    val = current[0]
    if val >= 0x80000000:
        val -= 0x100000000
    return ((val >> op.arg0) & _MASK, None, None)


def _transfer_op(state: _State, op: _OpInfo, pc: int, data: bytes, data_len: int) -> _State:  # noqa: C901, PLR0912
    val_kind = op.val_kind
    if not state:
        if val_kind in (_VAL_CONST, _VAL_MOVA, _VAL_POOL2, _VAL_POOL4):
            computed = _eval_value(op, pc, state, data, data_len)
            if computed is not None:
                return {op.dest: computed}
        return _EMPTY

    gbr_mode = op.gbr_mode
    wa = op.write_a
    wb = op.write_b
    if gbr_mode == _GBR_NONE and val_kind == _VAL_NONE:
        wa_in = wa >= 0 and wa in state
        wb_in = wb >= 0 and wb in state
        if not wa_in and not wb_in:
            return state
        out = dict(state)
        if wa_in:
            del out[wa]
        if wb_in:
            del out[wb]
        return out or _EMPTY

    computed = (
        _eval_value(op, pc, state, data, data_len)
        if op.dest >= 0 and val_kind != _VAL_NONE
        else None
    )
    out = dict(state)
    if gbr_mode == _GBR_COPY:
        gbr_val = state.get(op.gbr_reg)
        if gbr_val is None:
            out.pop("gbr", None)
        else:
            out["gbr"] = gbr_val
    elif gbr_mode == _GBR_UNKNOWN:
        out.pop("gbr", None)
    if wa >= 0:
        out.pop(wa, None)
        if wb >= 0:
            out.pop(wb, None)
    if computed is not None:
        out[op.dest] = computed
    return out or _EMPTY


def _propagate_edge(
    target: int,
    nxt_state: _State,
    entering: list[_State | None],
    heap: list[int],
    in_work: bytearray,
) -> int:
    """Merge `nxt_state` into `entering[target]`; return `target` if it should run next inline."""
    cur = entering[target]
    if cur is None:
        entering[target] = nxt_state
    elif cur is nxt_state or not cur:
        return -1
    elif not nxt_state:
        entering[target] = _EMPTY
    else:
        merged = {k: v for k, v in cur.items() if nxt_state.get(k) == v}
        if len(merged) == len(cur):
            return -1
        entering[target] = merged or _EMPTY
    if not in_work[target]:
        if not heap or target < heap[0]:
            return target
        in_work[target] = 1
        heappush(heap, target)
    return -1


def _solve_entering(func: int, cfg: _FuncCfg, data: bytes) -> list[_State | None]:  # noqa: C901, PLR0912
    addresses, ops, succs, reached = cfg
    n = len(addresses)
    data_len = len(data)
    entering: list[_State | None] = [None] * n
    heap: list[int] = []
    in_work = bytearray(n)
    for i in range(n):
        if addresses[i] == func or not reached[i]:
            entering[i] = _EMPTY
            heap.append(i)
            in_work[i] = 1

    while heap:
        idx = heappop(heap)
        in_work[idx] = 0
        while True:
            state = entering[idx]
            assert state is not None  # noqa: S101
            out = _transfer_op(state, ops[idx], addresses[idx], data, data_len)
            succ = succs[idx]
            if isinstance(succ, int):
                if succ == -1:
                    break
                if succ >= 0:
                    target = succ
                    nxt_state = out
                else:
                    target = -succ - 2
                    if out:
                        clobbered = {k: v for k, v in out.items() if k not in _CALLER_SAVED}
                        nxt_state = clobbered or _EMPTY
                    else:
                        nxt_state = _EMPTY
                inline = _propagate_edge(target, nxt_state, entering, heap, in_work)
                if inline >= 0:
                    idx = inline
                    continue
                break
            t0, t1 = succ
            next0 = _propagate_edge(t0, out, entering, heap, in_work)
            if next0 >= 0:
                in_work[next0] = 1
                heappush(heap, next0)
            next1 = _propagate_edge(t1, out, entering, heap, in_work)
            if next1 >= 0:
                idx = next1
                continue
            break
    return entering


def _emit_pairs(
    func: int,
    addresses: Sequence[int],
    ops: Sequence[_OpInfo],
    entering: Sequence[_State | None],
) -> list[Pair]:
    pairs: list[Pair] = []
    for i, state in enumerate(entering):
        if state is None or not state:
            continue
        op = ops[i]
        if op.val_kind == _VAL_GBR:
            # `stc gbr,Rn` takes the block that GBR addresses into a register,
            # which passes it on, for example as the source of a block copy.
            held = state.get("gbr")
            if held is not None and held[1] is not None and held[2] is not None:
                pairs.append(
                    Pair(
                        func,
                        addresses[i],
                        held[0],
                        held[2],
                        held[1],
                        "gbr",
                        "literal",
                        4,
                        indexed=False,
                    )
                )
            continue
        access = op.access
        if access is None:
            continue
        base = state.get(access.base)
        if base is None or base[1] is None or base[2] is None:
            continue
        accessed = (base[0] + access.disp) & _MASK
        if access.indexed:
            index = state.get(0)
            if index is not None:
                accessed = (accessed + index[0]) & _MASK
        pairs.append(
            Pair(
                func,
                addresses[i],
                accessed,
                base[2],
                base[1],
                op.base_name,
                access.mode,
                access.size,
                access.indexed and state.get(0) is None,
            )
        )
    return pairs


def function_pairs(func: int, addresses: Sequence[int], data: bytes) -> list[Pair]:
    """Literal pairs of one function body."""
    if not addresses:
        return []
    op_get = _OP_CACHE.get
    ops: list[_OpInfo] = []
    has_pool = False
    for addr in addresses:
        hi = data[addr]
        if (hi & 0xF0) in (0x90, 0xD0):
            has_pool = True
        word = (hi << 8) | data[addr + 1]
        info = op_get(word)
        ops.append(info if info is not None else _compile_op(word))
    if not has_pool:
        return []

    addr_to_idx = {addr: i for i, addr in enumerate(addresses)}
    succs, reached = _build_succs(addresses, ops, addr_to_idx)
    entering = _solve_entering(func, _FuncCfg(addresses, ops, succs, reached), data)
    return _emit_pairs(func, addresses, ops, entering)
