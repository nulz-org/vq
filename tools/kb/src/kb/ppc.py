"""PowerPC 32-bit (Motorola/Freescale MPC555) decoder, disassembler, and address-pair derivation.

Supports `kb.l0_store`, `kb.derive`, `kb.l0graph`, and `kb.read` on MPC555 TCM
layouts without pulling external disassemblers into the core KB package.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from kb import repo

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from kb.derive import Pair

MASK = 0xFFFFFFFF


@dataclass(frozen=True)
class Mpc555LayoutConfig:
    """Per-layout PowerPC EABI SDA/SDA2 bases and bootloader/application boundary."""

    boot_end: int
    boot_r13: int
    boot_r2: int
    app_r13: int
    app_r2: int


def _parse_hex_addr(raw: object, where: str) -> int:
    if not isinstance(raw, str) or not raw.strip():
        raise repo.KbError(f"{where}: expected hexadecimal address string", code=3)
    try:
        return int(raw.strip(), 16)
    except ValueError as error:
        raise repo.KbError(f"{where}: invalid hexadecimal address {raw!r}", code=3) from error


def layout_config(layout_id: str, root: Path = repo.ROOT) -> Mpc555LayoutConfig:
    """Read required [mpc555.<layout_id>] configuration from tools/kb/config.toml."""
    mpc_cfg = repo.config(root).get("mpc555")
    section = mpc_cfg.get(layout_id) if isinstance(mpc_cfg, dict) else None
    if not isinstance(section, dict):
        raise repo.KbError(
            f"{repo.CONFIG}: [mpc555.{layout_id}] is required for MPC555 layout {layout_id!r}",
            code=3,
        )
    where = f"{repo.CONFIG} [mpc555.{layout_id}]"
    return Mpc555LayoutConfig(
        boot_end=_parse_hex_addr(section.get("boot_end"), f"{where}.boot_end"),
        boot_r13=_parse_hex_addr(section.get("boot_r13"), f"{where}.boot_r13"),
        boot_r2=_parse_hex_addr(section.get("boot_r2"), f"{where}.boot_r2"),
        app_r13=_parse_hex_addr(section.get("app_r13"), f"{where}.app_r13"),
        app_r2=_parse_hex_addr(section.get("app_r2"), f"{where}.app_r2"),
    )


_PRIMARY_MNEMONICS: dict[int, str] = {
    3: "twi",
    7: "mulli",
    8: "subfic",
    10: "cmplwi",
    11: "cmpwi",
    12: "addic",
    13: "addic.",
    14: "addi",
    15: "addis",
    16: "bc",
    17: "sc",
    18: "b",
    20: "rlwimi",
    21: "rlwinm",
    23: "rlwnm",
    24: "ori",
    25: "oris",
    26: "xori",
    27: "xoris",
    28: "andi.",
    29: "andis.",
    32: "lwz",
    33: "lwzu",
    34: "lbz",
    35: "lbzu",
    36: "stw",
    37: "stwu",
    38: "stb",
    39: "stbu",
    40: "lhz",
    41: "lhzu",
    42: "lha",
    43: "lhau",
    44: "sth",
    45: "sthu",
    46: "lmw",
    47: "stmw",
    48: "lfs",
    49: "lfsu",
    50: "lfd",
    51: "lfdu",
    52: "stfs",
    53: "stfsu",
    54: "stfd",
    55: "stfdu",
}

_EXT19_MNEMONICS: dict[int, str] = {
    0: "mcrf",
    16: "bclr",
    33: "crnor",
    50: "rfi",
    129: "crandc",
    150: "isync",
    193: "crxor",
    225: "crnand",
    257: "crand",
    289: "creqv",
    417: "crorc",
    449: "cror",
    528: "bcctr",
}

_EXT31_MNEMONICS: dict[int, str] = {
    0: "cmpw",
    4: "tw",
    8: "subfc",
    10: "addc",
    11: "mulhwu",
    19: "mfcr",
    20: "lwarx",
    23: "lwzx",
    24: "slw",
    26: "cntlzw",
    28: "and",
    32: "cmplw",
    40: "subf",
    55: "lwzux",
    60: "andc",
    75: "mulhw",
    83: "mfmsr",
    87: "lbzx",
    104: "neg",
    119: "lbzux",
    124: "nor",
    136: "subfe",
    138: "adde",
    144: "mtcrf",
    146: "mtmsr",
    150: "stwcx.",
    151: "stwx",
    183: "stwux",
    200: "subfze",
    202: "addze",
    215: "stbx",
    232: "subfme",
    234: "addme",
    235: "mullw",
    247: "stbux",
    266: "add",
    279: "lhzx",
    284: "eqv",
    311: "lhzux",
    316: "xor",
    339: "mfspr",
    343: "lhax",
    371: "mftb",
    375: "lhaux",
    407: "sthx",
    412: "orc",
    439: "sthux",
    444: "or",
    459: "divwu",
    467: "mtspr",
    476: "nand",
    491: "divw",
    512: "mcrxr",
    534: "lwbrx",
    535: "lfsx",
    536: "srw",
    567: "lfsux",
    597: "lswi",
    598: "sync",
    599: "lfdx",
    631: "lfdux",
    662: "stwbrx",
    663: "stfsx",
    695: "stfsux",
    725: "stswi",
    727: "stfdx",
    759: "stfdux",
    790: "lhbrx",
    792: "sraw",
    824: "srawi",
    854: "eieio",
    918: "sthbrx",
    922: "extsh",
    954: "extsb",
}

_EXT59_MNEMONICS: dict[int, str] = {
    18: "fdivs",
    20: "fsubs",
    21: "fadds",
    25: "fmuls",
    28: "fmsubs",
    29: "fmadds",
    30: "fnmsubs",
    31: "fnmadds",
}

_EXT63_MNEMONICS: dict[int, str] = {
    0: "fcmpu",
    12: "frsp",
    14: "fctiw",
    15: "fctiwz",
    18: "fdiv",
    20: "fsub",
    21: "fadd",
    23: "fsel",
    25: "fmul",
    28: "fmsub",
    29: "fmadd",
    30: "fnmsub",
    31: "fnmadd",
    32: "fcmpo",
    40: "fneg",
    72: "fmr",
    136: "fnabs",
    264: "fabs",
}

_WIDTH_BY_MNEMONIC: dict[str, int] = {
    "lbz": 1,
    "lbzu": 1,
    "lbzx": 1,
    "lbzux": 1,
    "stb": 1,
    "stbu": 1,
    "stbx": 1,
    "stbux": 1,
    "lhz": 2,
    "lhzu": 2,
    "lhzx": 2,
    "lhzux": 2,
    "lha": 2,
    "lhau": 2,
    "lhax": 2,
    "lhaux": 2,
    "lhbrx": 2,
    "sth": 2,
    "sthu": 2,
    "sthx": 2,
    "sthux": 2,
    "sthbrx": 2,
    "lwz": 4,
    "lwzu": 4,
    "lwzx": 4,
    "lwzux": 4,
    "lwbrx": 4,
    "lwarx": 4,
    "stw": 4,
    "stwu": 4,
    "stwx": 4,
    "stwux": 4,
    "stwbrx": 4,
    "stwcx.": 4,
    "lmw": 4,
    "stmw": 4,
    "lfs": 4,
    "lfsu": 4,
    "lfsx": 4,
    "lfsux": 4,
    "stfs": 4,
    "stfsu": 4,
    "stfsx": 4,
    "stfsux": 4,
    "lfd": 8,
    "lfdu": 8,
    "lfdx": 8,
    "lfdux": 8,
    "stfd": 8,
    "stfdu": 8,
    "stfdx": 8,
    "stfdux": 8,
}

_LOAD_OPCODES: dict[int, int] = {
    32: 4,
    33: 4,
    34: 1,
    35: 1,
    40: 2,
    41: 2,
    42: 2,
    43: 2,
    46: 4,
    48: 4,
    49: 4,
    50: 8,
    51: 8,
}
_STORE_OPCODES: dict[int, int] = {
    36: 4,
    37: 4,
    38: 1,
    39: 1,
    44: 2,
    45: 2,
    47: 4,
    52: 4,
    53: 4,
    54: 8,
    55: 8,
}
_LOAD_UPDATE_OPS = frozenset({33, 35, 41, 43, 49, 51})
_STORE_UPDATE_OPS = frozenset({37, 39, 45, 53, 55})
_VOLATILE_GPRS = (0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)
_EXT31_DEST_RA = frozenset({24, 28, 60, 124, 284, 316, 412, 444, 476, 536, 792, 824, 922, 954})
_EXT31_NO_DEST = frozenset(
    {0, 32, 151, 183, 215, 247, 407, 439, 467, 662, 663, 695, 725, 727, 759, 918}
)
_EXT31_LOGIC_RA = frozenset({24, 28, 60, 124, 284, 316, 412, 444, 476, 536, 792})


def sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >= sign else value


def word_at(data: bytes, pc: int) -> int:
    return int(struct.unpack_from(">I", data, pc)[0])


def _mnemonic_ext(op: int, word: int) -> str:
    xo = (word >> 1) & 0x3FF
    if op == 19:
        if xo == 16:
            return "blrl" if (word & 1) else "blr"
        if xo == 528:
            return "bctrl" if (word & 1) else "bctr"
        return _EXT19_MNEMONICS.get(xo, f"op19_{xo}")
    if op == 31:
        return _EXT31_MNEMONICS.get(xo) or _EXT31_MNEMONICS.get(xo & 0x1FF, f"op31_{xo}")
    if op == 59:
        xo5 = (word >> 1) & 0x1F
        return _EXT59_MNEMONICS.get(xo5, f"op59_{xo5}")
    return _EXT63_MNEMONICS.get(xo) or _EXT63_MNEMONICS.get(xo & 0x1F, f"op63_{xo}")


def mnemonic(word: int) -> str:
    """Primary/extended mnemonic for one 32-bit big-endian PowerPC instruction word."""
    op = (word >> 26) & 0x3F
    if op in (16, 18):
        forms = ("bc", "bcl", "bca", "bcla") if op == 16 else ("b", "bl", "ba", "bla")
        return forms[((word >> 1) & 1) << 1 | (word & 1)]
    if op in (19, 31, 59, 63):
        return _mnemonic_ext(op, word)
    if op in (14, 15) and ((word >> 16) & 0x1F) == 0:
        return "li" if op == 14 else "lis"
    return _PRIMARY_MNEMONICS.get(op, ".long")


def reference_width(mn: str) -> int:
    """Data access width in bytes for a PowerPC load/store mnemonic, or 0."""
    return _WIDTH_BY_MNEMONIC.get(mn.rstrip("."), 0)


def token_shape(word: int) -> str:
    """Normalized structural token for one 32-bit PowerPC instruction."""
    return mnemonic(word)


def _spr_name(word: int) -> str:
    spr = (((word >> 11) & 0x1F) << 5) | ((word >> 16) & 0x1F)
    return {1: "XER", 8: "LR", 9: "CTR", 26: "SRR0", 27: "SRR1"}.get(spr, f"0x{spr:x}")


def _disasm_ext31(word: int, mn: str, rd: int, ra: int, rb: int) -> str:
    xo = (word >> 1) & 0x3FF
    if xo == 339:
        out = f"mfspr r{rd},{_spr_name(word)}"
    elif xo == 467:
        out = f"mtspr {_spr_name(word)},r{rd}"
    elif xo == 371:
        tbr = (rb << 5) | ra
        tbr_name = {268: "TBL", 269: "TBU"}.get(tbr, f"0x{tbr:x}")
        out = f"mftb r{rd},{tbr_name}"
    elif xo in (597, 725):
        out = f"{mn} r{rd},r{ra},{rb or 32}"
    elif xo == 444 and rd == rb:
        out = f"mr r{ra},r{rd}"
    elif xo in _EXT31_LOGIC_RA:
        out = f"{mn} r{ra},r{rd},r{rb}"
    elif xo in (0, 32):
        crf = (rd >> 2) & 7
        out = f"{mn} {'cr' + str(crf) + ',' if crf else ''}r{ra},r{rb}"
    else:
        out = f"{mn} r{rd},r{ra},r{rb}"
    return out


def _disasm_branch_or_imm(op: int, word: int, pc: int, mn: str) -> str | None:
    rd, ra = (word >> 21) & 0x1F, (word >> 16) & 0x1F
    uimm, simm = word & 0xFFFF, sext(word & 0xFFFF, 16)
    if op == 18:
        li = sext(word & 0x03FFFFFC, 26)
        return f"{mn} 0x{((li if (word & 2) else (pc + li)) & MASK):08x}"
    if op == 16:
        bd = sext(word & 0xFFFC, 16)
        return f"{mn} {rd},{ra},0x{((bd if (word & 2) else (pc + bd)) & MASK):08x}"
    if op in (14, 15):
        imm_str = f"{simm:#x}" if op == 14 else f"0x{uimm:x}"
        return f"{mn} r{rd},{imm_str}" if ra == 0 else f"{mn} r{rd},r{ra},{imm_str}"
    if op in _LOAD_OPCODES or op in _STORE_OPCODES:
        return f"{mn} r{rd},{simm:#x}(r{ra})"
    if op in (24, 25, 26, 27, 28, 29):
        return f"{mn} r{ra},r{rd},0x{uimm:x}"
    return None


def disasm(word: int, pc: int) -> str:
    """Concise human-readable PowerPC 32-bit disassembly for one instruction."""
    op = (word >> 26) & 0x3F
    mn = mnemonic(word)
    fast = _disasm_branch_or_imm(op, word, pc, mn)
    if fast is not None:
        return fast
    rd, ra, rb = (word >> 21) & 0x1F, (word >> 16) & 0x1F, (word >> 11) & 0x1F
    uimm, simm = word & 0xFFFF, sext(word & 0xFFFF, 16)
    if op in (10, 11):
        crf = (rd >> 2) & 7
        return f"{mn} {'cr' + str(crf) + ',' if crf else ''}r{ra},{uimm if op == 10 else simm:#x}"
    if op in (20, 21):
        return f"{mn} r{ra},r{rd},{rb},{(word >> 6) & 0x1F},{(word >> 1) & 0x1F}"
    if op == 31:
        return _disasm_ext31(word, mn, rd, ra, rb)
    if op == 19:
        return mn
    return f".long 0x{word:08x}" if mn == ".long" else f"{mn} r{rd},r{ra},{simm:#x}"


def stops_fallthrough(word: int) -> bool:
    """Whether one PowerPC instruction never continues sequentially to pc + 4."""
    op = (word >> 26) & 0x3F
    if op == 18:
        return (word & 1) == 0
    if op == 16:
        bo = (word >> 21) & 0x1F
        return (word & 1) == 0 and (bo & 0x14) == 0x14
    if op == 19:
        xo = (word >> 1) & 0x3FF
        if xo == 50:
            return True
        if xo in (16, 528):
            bo = (word >> 21) & 0x1F
            return (word & 1) == 0 and (bo & 0x14) == 0x14
    return False


def _collect_branch_targets(addresses: Sequence[int], data: bytes) -> set[int]:
    data_len = len(data)
    body_set = set(addresses)
    targets: set[int] = set()
    for pc in addresses:
        if pc + 4 > data_len:
            continue
        w = word_at(data, pc)
        op = (w >> 26) & 0x3F
        if op == 18 and not (w & 1):
            li = sext(w & 0x03FFFFFC, 26)
            t = (li if (w & 2) else (pc + li)) & MASK
            if t in body_set:
                targets.add(t)
        elif op == 16 and not (w & 1):
            bd = sext(w & 0xFFFC, 16)
            t = (bd if (w & 2) else (pc + bd)) & MASK
            if t in body_set:
                targets.add(t)
    return targets


def _update_addi(
    func: int,
    pc: int,
    w: int,
    regs: dict[int, tuple[int, int]],
    sda: list[int],
) -> Pair | None:
    from kb.derive import Pair  # noqa: PLC0415

    rd, ra = (w >> 21) & 0x1F, (w >> 16) & 0x1F
    simm = sext(w & 0xFFFF, 16)
    if ra == 0:
        regs[rd] = (simm & MASK, pc)
        return None
    if ra not in regs:
        regs.pop(rd, None)
        return None
    base, origin = regs[ra]
    val = (base + simm) & MASK
    regs[rd] = (val, origin)
    if rd in (2, 13) and origin != func:
        sda[1 if rd == 2 else 0] = val
    if ra in (2, 13) or (base != 0 and (base & 0xFFFF) == 0):
        return Pair(func, pc, val, base, origin, f"r{ra}", "literal", 4, indexed=False)
    return None


def _update_alu_regs(
    func: int,
    pc: int,
    w: int,
    regs: dict[int, tuple[int, int]],
    sda: list[int],
) -> Pair | None:
    from kb.derive import Pair  # noqa: PLC0415

    op, rd, ra = (w >> 26) & 0x3F, (w >> 21) & 0x1F, (w >> 16) & 0x1F
    uimm = w & 0xFFFF
    if op == 14:
        return _update_addi(func, pc, w, regs, sda)
    if op == 15:
        if ra == 0:
            regs[rd] = ((uimm << 16) & MASK, pc)
        elif ra in regs:
            regs[rd] = ((regs[ra][0] + (uimm << 16)) & MASK, regs[ra][1])
        else:
            regs.pop(rd, None)
        return None
    if rd not in regs:
        regs.pop(ra, None)
        return None
    base, origin = regs[rd]
    val = (base | uimm) & MASK
    regs[ra] = (val, origin)
    if base != 0 and (base & 0xFFFF) == 0 and uimm != 0:
        return Pair(func, pc, val, base, origin, f"r{rd}", "literal", 4, indexed=False)
    return None


def _update_ext31_regs(w: int, rd: int, ra: int, regs: dict[int, tuple[int, int]]) -> None:
    xo = (w >> 1) & 0x3FF
    rb = (w >> 11) & 0x1F
    if xo == 444 and rd == rb and rd in regs:
        regs[ra] = regs[rd]
    elif xo == 597:
        for idx in range(((rb or 32) + 3) // 4):
            regs.pop((rd + idx) & 0x1F, None)
    elif xo in _EXT31_DEST_RA:
        regs.pop(ra, None)
    elif xo not in _EXT31_NO_DEST:
        regs.pop(rd, None)


def _update_non_mem(w: int, regs: dict[int, tuple[int, int]]) -> None:
    op, rd, ra = (w >> 26) & 0x3F, (w >> 21) & 0x1F, (w >> 16) & 0x1F
    if (op in (18, 19)) and (w & 1):
        for vol in _VOLATILE_GPRS:
            regs.pop(vol, None)
    elif op == 31:
        _update_ext31_regs(w, rd, ra, regs)
    elif op in (20, 21, 23, 25, 26, 27, 28, 29):
        regs.pop(ra, None)
    elif op in (7, 8, 12, 13):
        regs.pop(rd, None)


def _update_mem_or_other(
    func: int,
    pc: int,
    w: int,
    regs: dict[int, tuple[int, int]],
) -> Pair | None:
    from kb.derive import Pair  # noqa: PLC0415

    op, rd, ra = (w >> 26) & 0x3F, (w >> 21) & 0x1F, (w >> 16) & 0x1F
    simm = sext(w & 0xFFFF, 16)
    if op in _LOAD_OPCODES:
        pair = (
            Pair(
                func,
                pc,
                (regs[ra][0] + simm) & MASK,
                regs[ra][0],
                regs[ra][1],
                f"r{ra}",
                "read",
                _LOAD_OPCODES[op],
                indexed=False,
            )
            if ra != 0 and ra in regs
            else None
        )
        regs.pop(rd, None)
        if op in _LOAD_UPDATE_OPS:
            regs.pop(ra, None)
        return pair
    if op in _STORE_OPCODES:
        pair = (
            Pair(
                func,
                pc,
                (regs[ra][0] + simm) & MASK,
                regs[ra][0],
                regs[ra][1],
                f"r{ra}",
                "write",
                _STORE_OPCODES[op],
                indexed=False,
            )
            if ra != 0 and ra in regs
            else None
        )
        if op in _STORE_UPDATE_OPS:
            regs.pop(ra, None)
        return pair
    _update_non_mem(w, regs)
    return None


def function_pairs(
    func: int,
    addresses: Sequence[int],
    data: bytes,
    config: Mpc555LayoutConfig,
) -> list[Pair]:
    """Derive constant-base memory accesses (r13, r2, lis+disp) for one MPC555 function."""
    in_boot = func < config.boot_end
    sda = [
        config.boot_r13 if in_boot else config.app_r13,
        config.boot_r2 if in_boot else config.app_r2,
    ]
    regs: dict[int, tuple[int, int]] = {13: (sda[0], func), 2: (sda[1], func)}
    pairs: list[Pair] = []
    data_len = len(data)
    branch_targets = _collect_branch_targets(addresses, data)

    for pc in addresses:
        if pc + 4 > data_len:
            continue
        if pc in branch_targets:
            regs = {13: (sda[0], func), 2: (sda[1], func)}
        w = word_at(data, pc)
        op = (w >> 26) & 0x3F
        pair = (
            _update_alu_regs(func, pc, w, regs, sda)
            if op in (14, 15, 24)
            else _update_mem_or_other(func, pc, w, regs)
        )
        if pair is not None:
            pairs.append(pair)
    return pairs
