"""Parameterized SH7059 Service 0xA0/01 witness opcodes and NMI handler auditors.

Supports all 4 verified SH7059 compiler codegen groups:
1. ``1me3b_baseline`` (1nd, 1me3b, 1ek7a, 1pn5a, ey00e, jl26b, 1my2a, 1bu4a, 1ww3b, ...)
2. ``gen_d_r2`` (3wj0c, 6ga0b, 6gc0b; ``cursor_store=0x12E1``)
3. ``gen_d_6wa0b`` (6wa0b; ``unmask=0x410E``, ``cursor_store=0x1DE1``)
4. ``gen_d_r7`` (6ge0c, 6gg0c; r7 register allocation + 110 B zero-ECU-RAM NMI handler)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import NotRequired, TypedDict

from tools.sh_elf_run import verify_runtime_targets as rt

NMI_VECTOR_ADDR = 0x00020030
# Byte-exact zero-ECU-RAM SH7059 NMI handlers:
# - 106 B / 40 B stack frame (7 regs pushed + 4B scratch + 8B CPU exception frame):
#   1nd, 1me3b, 1ek7a, 3wj0c, 6ga0b, 6gc0b, 6wa0b, and earlier SH7059 layouts.
# - 110 B / 44 B stack frame (adds r3 push/pop): 6ge0c, 6gg0c.
NMI_HANDLER_106B = bytes.fromhex(
    "2f062f162f262f462f562f662f767ffce4f7441874086140e5fe215924108443"
    "e20dc980200842188d037206e21a4218720ce600652d7601626d32538bfb6040"
    "e6edcb0124006540461876b02f506761e1fd271926717f0467f666f665f664f6"
    "62f661f660f6002b0009"
)
NMI_HANDLER_110B = bytes.fromhex(
    "2f062f162f262f362f462f562f662f767ffce4f7441874086140e5fe21592410"
    "8443e20dc980200842188d037206e21a4218720ce600652d7601626d32538bfb"
    "6040e6edcb0124006540461876b02f506761e1fd271926717f0467f666f665f6"
    "64f663f662f661f660f6002b0009"
)


@dataclass(frozen=True)
class CodegenWitnessOpcodes:
    """Parameterized SH7059 Service 0xA0/01 witness opcodes for one compiler codegen group."""

    name: str
    chcr0_word: int
    chcr1_word: int
    chcr2_word: int
    pattern_55_word: int
    pattern_aa_word: int
    restore_match_word: int
    unmask_word: int
    chcr0_poll_word: int
    default_cursor_store_word: int | None = None
    expected_nmi_size: int = 106
    expected_nmi_frame_bytes: int = 40


@dataclass(frozen=True)
class NmiHandlerAudit:
    """Verified active application NMI handler at VBR + 0x2C (0x00020030)."""

    entry_addr: int
    size_bytes: int
    stack_frame_bytes: int
    zero_ecu_ram: bool


CODEGEN_GROUPS: dict[str, CodegenWitnessOpcodes] = {
    "1me3b_baseline": CodegenWitnessOpcodes(
        name="1me3b_baseline",
        chcr0_word=0x5063,
        chcr1_word=0x5053,
        chcr2_word=0x5043,
        pattern_55_word=0x2D82,
        pattern_aa_word=0x2D72,
        restore_match_word=0x2D22,
        unmask_word=0x4D0E,
        chcr0_poll_word=0x5063,
        default_cursor_store_word=None,
        expected_nmi_size=106,
        expected_nmi_frame_bytes=40,
    ),
    "gen_d_r2": CodegenWitnessOpcodes(
        name="gen_d_r2",
        chcr0_word=0x5063,
        chcr1_word=0x5053,
        chcr2_word=0x5043,
        pattern_55_word=0x2D82,
        pattern_aa_word=0x2D72,
        restore_match_word=0x2D22,
        unmask_word=0x4D0E,
        chcr0_poll_word=0x5063,
        default_cursor_store_word=0x12E1,
        expected_nmi_size=106,
        expected_nmi_frame_bytes=40,
    ),
    "gen_d_6wa0b": CodegenWitnessOpcodes(
        name="gen_d_6wa0b",
        chcr0_word=0x5063,
        chcr1_word=0x5053,
        chcr2_word=0x5043,
        pattern_55_word=0x2D82,
        pattern_aa_word=0x2D72,
        restore_match_word=0x2D22,
        unmask_word=0x410E,
        chcr0_poll_word=0x5063,
        default_cursor_store_word=0x1DE1,
        expected_nmi_size=106,
        expected_nmi_frame_bytes=40,
    ),
    "gen_d_r7": CodegenWitnessOpcodes(
        name="gen_d_r7",
        chcr0_word=0x5073,
        chcr1_word=0x5077,
        chcr2_word=0x507B,
        pattern_55_word=0x2462,
        pattern_aa_word=0x2452,
        restore_match_word=0x2412,
        unmask_word=0x420E,
        chcr0_poll_word=0x5073,
        default_cursor_store_word=0xC21D,
        expected_nmi_size=110,
        expected_nmi_frame_bytes=44,
    ),
}

CODEGEN_GROUP_BY_LAYOUT: dict[str, str] = {
    "1nd": "1me3b_baseline",
    "1me3b": "1me3b_baseline",
    "1ek7a": "1me3b_baseline",
    "1bu4a": "1me3b_baseline",
    "1mh2a": "1me3b_baseline",
    "1my2a": "1me3b_baseline",
    "1nk6a": "1me3b_baseline",
    "1pn5a": "1me3b_baseline",
    "1ww3b": "1me3b_baseline",
    "ey00e": "1me3b_baseline",
    "jl26b": "1me3b_baseline",
    "3wj0c": "gen_d_r2",
    "6ga0b": "gen_d_r2",
    "6gc0b": "gen_d_r2",
    "6wa0b": "gen_d_6wa0b",
    "6ge0c": "gen_d_r7",
    "6gg0c": "gen_d_r7",
}


class RomRamTestSpec(TypedDict):
    entry: int
    mode_cmp_pc: int
    chcr0_pc: int
    chcr1_pc: int
    chcr2_pc: int
    cursor_addr: int
    ext_start: int
    ext_end: int
    pattern_55_pc: int
    pattern_aa_pc: int
    restore_match_pc: int
    unmask_pc: int
    expected_accept_pc: int
    cursor_store_pc: int
    cursor_store_word: int
    chcr0_poll_pc: int
    return_pc: int
    completion_addr: int
    completion_mask: int
    epilogue_clr0: tuple[int, int]
    epilogue_clr1: tuple[int, int]
    epilogue_clr2: tuple[int, int]
    epilogue_clr3: tuple[int, int]
    codegen_group: NotRequired[str]


def codegen_opcodes_for_spec(spec: RomRamTestSpec) -> CodegenWitnessOpcodes:
    """Resolve the parameterized 8 witness opcodes for ``spec``."""
    group_name = spec.get("codegen_group", "1me3b_baseline")
    if group_name not in CODEGEN_GROUPS:
        raise rt.VerificationError(f"unknown SH7059 0xA0/01 codegen group {group_name!r}")
    return CODEGEN_GROUPS[group_name]


def verify_nmi_handler(
    stock_image: bytes,
    *,
    rom: str = "",
    expected_size: int | None = None,
) -> NmiHandlerAudit:
    """Verify the active SH7059 NMI handler (106 B or 110 B) touches zero ECU RAM."""
    label = f"{rom}: " if rom else ""
    if len(stock_image) < NMI_VECTOR_ADDR + 4:
        raise rt.VerificationError(f"{label}image too short for NMI vector at {NMI_VECTOR_ADDR:#x}")
    entry = int.from_bytes(stock_image[NMI_VECTOR_ADDR : NMI_VECTOR_ADDR + 4], "big")
    for expected_bytes, frame_bytes in ((NMI_HANDLER_106B, 40), (NMI_HANDLER_110B, 44)):
        size = len(expected_bytes)
        if entry + size <= len(stock_image) and stock_image[entry : entry + size] == expected_bytes:
            if expected_size is not None and size != expected_size:
                raise rt.VerificationError(
                    f"{label}NMI handler at {entry:#08x} is {size} B, expected {expected_size} B"
                )
            return NmiHandlerAudit(
                entry_addr=entry,
                size_bytes=size,
                stack_frame_bytes=frame_bytes,
                zero_ecu_ram=True,
            )
    raise rt.VerificationError(
        f"{label}unrecognized SH7059 NMI handler at {entry:#08x} "
        "(expected audited 106 B or 110 B zero-ECU-RAM handler)"
    )


def verify_witness_opcodes(
    image: bytes,
    spec: RomRamTestSpec,
    *,
    rom: str = "",
) -> CodegenWitnessOpcodes:
    """Verify all 11 Service 0xA0/01 witness opcodes using parameterized codegen groups."""
    label = f"{rom}: " if rom else ""
    opcodes = codegen_opcodes_for_spec(spec)
    expected_words = (
        (spec["mode_cmp_pc"], 0x8801),
        (spec["chcr0_pc"], opcodes.chcr0_word),
        (spec["chcr1_pc"], opcodes.chcr1_word),
        (spec["chcr2_pc"], opcodes.chcr2_word),
        (spec["pattern_55_pc"], opcodes.pattern_55_word),
        (spec["pattern_aa_pc"], opcodes.pattern_aa_word),
        (spec["restore_match_pc"], opcodes.restore_match_word),
        (spec["unmask_pc"], opcodes.unmask_word),
        (spec["cursor_store_pc"], spec["cursor_store_word"]),
        (spec["chcr0_poll_pc"], opcodes.chcr0_poll_word),
        (spec["return_pc"], 0x000B),
    )
    for pc, expected_word in expected_words:
        if pc < 0 or pc + 2 > len(image):
            raise rt.VerificationError(f"{label}0xA0/01 witness PC {pc:#x} outside image")
        actual_word = int.from_bytes(image[pc : pc + 2], "big")
        if actual_word != expected_word:
            raise rt.VerificationError(
                f"{label}0xA0/01 witness at {pc:#x} is {actual_word:04x}, "
                f"expected {expected_word:04x} (group={opcodes.name})"
            )
    return opcodes


@dataclass(frozen=True)
class LocatedServiceA001:
    """Auto-located Service 0xA0/01 witness PCs and NMI audit for one SH7059 ROM."""

    codegen_group: str
    mode_cmp_pc: int
    chcr0_pc: int
    chcr1_pc: int
    chcr2_pc: int
    pattern_55_pc: int
    pattern_aa_pc: int
    restore_match_pc: int
    unmask_pc: int
    expected_accept_pc: int
    cursor_store_pc: int
    cursor_store_word: int
    chcr0_poll_pc: int
    nmi: NmiHandlerAudit


def _find_cursor_store(
    image: bytes,
    opcodes: CodegenWitnessOpcodes,
    unmask_pc: int,
) -> tuple[int, int] | None:
    if opcodes.default_cursor_store_word is not None:
        target = opcodes.default_cursor_store_word.to_bytes(2, "big")
        pos = image.find(target, unmask_pc + 2, unmask_pc + 0x16)
        if pos != -1 and pos % 2 == 0:
            return pos, opcodes.default_cursor_store_word
        return None
    for pos in range(unmask_pc + 2, min(len(image) - 2, unmask_pc + 0x16), 2):
        word = int.from_bytes(image[pos : pos + 2], "big")
        if (word & 0xFF00) == 0xC200:
            return pos, word
    return None


def _try_match_group_at_p55(
    stock_image: bytes,
    opcodes: CodegenWitnessOpcodes,
    p55: int,
    rom: str,
) -> LocatedServiceA001 | None:
    aa = stock_image.find(opcodes.pattern_aa_word.to_bytes(2, "big"), p55 + 0x20, p55 + 0x70)
    if aa < 0 or aa % 2 != 0:
        return None
    rm = stock_image.find(opcodes.restore_match_word.to_bytes(2, "big"), aa + 0x20, aa + 0x70)
    if rm < 0 or rm % 2 != 0:
        return None
    um = stock_image.find(opcodes.unmask_word.to_bytes(2, "big"), rm + 2, rm + 0x14)
    if um < 0 or um % 2 != 0:
        return None
    c2 = stock_image.rfind(opcodes.chcr2_word.to_bytes(2, "big"), max(0, p55 - 0xA0), p55)
    c1 = (
        stock_image.rfind(opcodes.chcr1_word.to_bytes(2, "big"), max(0, p55 - 0xB0), c2)
        if c2 > 0
        else -1
    )
    c0 = (
        stock_image.rfind(opcodes.chcr0_word.to_bytes(2, "big"), max(0, p55 - 0xF0), c1)
        if c1 > 0
        else -1
    )
    mc = stock_image.rfind((0x8801).to_bytes(2, "big"), max(0, c0 - 0x40), c0) if c0 > 0 else -1
    cs_found = _find_cursor_store(stock_image, opcodes, um)
    if cs_found is None or min(mc, c0, c1, c2) < 0:
        return None
    cs_pc, cs_word = cs_found
    cp = stock_image.find(opcodes.chcr0_poll_word.to_bytes(2, "big"), cs_pc + 2, cs_pc + 0x10)
    if cp < 0 or any(x % 2 != 0 for x in (mc, c0, c1, c2, cs_pc, cp)):
        return None
    nmi = verify_nmi_handler(stock_image, rom=rom, expected_size=opcodes.expected_nmi_size)
    return LocatedServiceA001(
        codegen_group=opcodes.name,
        mode_cmp_pc=mc,
        chcr0_pc=c0,
        chcr1_pc=c1,
        chcr2_pc=c2,
        pattern_55_pc=p55,
        pattern_aa_pc=aa,
        restore_match_pc=rm,
        unmask_pc=um,
        expected_accept_pc=um + 4,
        cursor_store_pc=cs_pc,
        cursor_store_word=cs_word,
        chcr0_poll_pc=cp,
        nmi=nmi,
    )


def locate_service_a001_witnesses(
    stock_image: bytes,
    *,
    layout_id: str | None = None,
    rom: str = "",
) -> LocatedServiceA001:
    """Locate and verify Service 0xA0/01 witness PCs and NMI handler across all 4 SH7059 groups."""
    groups = (
        (CODEGEN_GROUPS[CODEGEN_GROUP_BY_LAYOUT[layout_id]],)
        if layout_id is not None and layout_id in CODEGEN_GROUP_BY_LAYOUT
        else tuple(CODEGEN_GROUPS.values())
    )
    for opcodes in groups:
        p55_bytes = opcodes.pattern_55_word.to_bytes(2, "big")
        pos = 0x100000
        while True:
            p55 = stock_image.find(p55_bytes, pos)
            if p55 < 0:
                break
            pos = p55 + 2
            if p55 % 2 != 0:
                continue
            matched = _try_match_group_at_p55(stock_image, opcodes, p55, rom)
            if matched is not None:
                return matched
    label = f"{rom or layout_id or 'SH7059'}: "
    raise rt.VerificationError(
        f"{label}could not locate Service 0xA0/01 witness sequence across 4 SH7059 codegen groups"
    )


__all__ = [
    "CODEGEN_GROUPS",
    "CODEGEN_GROUP_BY_LAYOUT",
    "NMI_HANDLER_106B",
    "NMI_HANDLER_110B",
    "NMI_VECTOR_ADDR",
    "CodegenWitnessOpcodes",
    "LocatedServiceA001",
    "NmiHandlerAudit",
    "RomRamTestSpec",
    "codegen_opcodes_for_spec",
    "locate_service_a001_witnesses",
    "verify_nmi_handler",
    "verify_witness_opcodes",
]
