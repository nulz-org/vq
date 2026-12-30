"""Build-time SH-2E assembly preprocessor for relocatable ELF ``.o`` extraction.

Translates symbolic SH-2E assembly templates into GNU ``sh-elf-as`` input with
zero target ``.equ`` definitions, preserving every symbolic target reference in
the object's ELF relocation tables. Not bundled into the plugin runtime.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .elf_parser import DISP4_SECTION_NAME
from .errors import TemplateError

if TYPE_CHECKING:
    from collections.abc import Mapping

__all__ = ["prepare_relocatable_asm"]

_LABEL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):$")
_INCLUDE_RE = re.compile(r'^\.include\s+"(?P<name>[A-Za-z0-9_.-]+\.h)"$')
_EQU_RE = re.compile(r"^\.(?:equ|set)\b", re.IGNORECASE)
_IF_RE = re.compile(r"^\.if\s+(?P<flag>[A-Z][A-Z0-9_]*)$")
_ORG_RE = re.compile(r"^\.org\s+(?P<expr>.+)$", re.IGNORECASE)
_ALIGN_RE = re.compile(r"^\.(?:align|balign)\s+(?P<value>.+)$", re.IGNORECASE)
_SYMBOL_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Z][A-Z0-9_]*(?![A-Za-z0-9_])")
_PC_REL_RE = re.compile(
    r"^(?P<op>(?i:mov\.[wl]|mova))\s+@\(\s*"
    r"(?P<target>\.?[A-Za-z_][A-Za-z0-9_.$]*)\s*,\s*(?i:pc)\s*\)"
    r"\s*,\s*(?P<reg>(?i:r(?:1[0-5]|[0-9])))$"
)
_NUMERIC_IMM_RE = re.compile(
    r"^(?P<op>(?i:add|and|cmp/eq|or|tst|xor))\s+"
    r"(?P<value>-?(?:(?i:0x[0-9a-f]+)|[0-9]+)),(?P<rest>.+)$"
)
_SYM_IMM8_U_RE = re.compile(
    r"^(?P<op>(?i:and|or|tst|xor))\s+#?(?P<expr>-?(?!(?i:r(?:1[0-5]|[0-9])\b))"
    r"[A-Z][A-Z0-9_+\-\s0-9xXa-fA-F]*),\s*(?P<reg>(?i:r0))$"
)
_SYM_IMM8_S_RE = re.compile(
    r"^(?P<op>(?i:mov|add|cmp/eq))\s+#?(?P<expr>-?(?!(?i:r(?:1[0-5]|[0-9])\b))"
    r"[A-Z][A-Z0-9_+\-\s0-9xXa-fA-F]*),\s*(?P<reg>(?i:r(?:1[0-5]|[0-9])))$"
)
_BRANCH_RE = re.compile(r"^(?P<op>(?i:bra|bsr))\s+(?P<expr>.+)$")
_DISP4_LOAD_RE = re.compile(
    r"^(?P<op>(?i:mov\.(?P<size>[bwl])))\s+@\(\s*"
    r"(?P<expr>(?!(?i:r(?:1[0-5]|[0-9])\b))[A-Z][A-Z0-9_+\-\s0-9xXa-fA-F]*)\s*,"
    r"\s*(?P<base>(?i:r(?:1[0-5]|[0-9])))\s*\)\s*,\s*(?P<dst>(?i:r(?:1[0-5]|[0-9])))$"
)
_DISP4_STORE_RE = re.compile(
    r"^(?P<op>(?i:mov\.(?P<size>[bwl])))\s+(?P<src>(?i:r(?:1[0-5]|[0-9])))\s*,\s*"
    r"@\(\s*(?P<expr>(?!(?i:r(?:1[0-5]|[0-9])\b))[A-Z][A-Z0-9_+\-\s0-9xXa-fA-F]*)\s*,"
    r"\s*(?P<base>(?i:r(?:1[0-5]|[0-9])))\s*\)$"
)
_DISP4_SCALE = {"b": 1, "w": 2, "l": 4}


def _strip_comment(line: str) -> str:
    indexes = [idx for marker in ("//", ";") if (idx := line.find(marker)) >= 0]
    return line[: min(indexes)] if indexes else line


def _norm_expr(expr: str) -> str:
    return re.sub(r"\s+", " ", expr.strip())


def _format_const(value: int) -> str:
    if value < 0:
        return f"-0x{-value:X}"
    if value > 0xFFFF:
        return f"0x{value:08X}"
    return f"0x{value:X}"


def _step_cond(
    stripped: str,
    lineno: int,
    cond_stack: list[list[bool]],
    flags: Mapping[str, int],
) -> bool:
    if_match = _IF_RE.fullmatch(stripped)
    if if_match is not None:
        flag_name = if_match.group("flag")
        if flag_name not in flags:
            raise TemplateError(f"line {lineno}: undeclared .if switch {flag_name!r}")
        parent_active = all(item[1] for item in cond_stack)
        cond_stack.append([parent_active, parent_active and bool(flags[flag_name]), False])
        return True
    if stripped == ".else":
        if not cond_stack:
            raise TemplateError(f"line {lineno}: .else without .if")
        parent_active, branch_val, seen_else = cond_stack[-1]
        if seen_else:
            raise TemplateError(f"line {lineno}: duplicate .else in .if block")
        cond_stack[-1] = [parent_active, parent_active and (not branch_val), True]
        return True
    if stripped == ".endif":
        if not cond_stack:
            raise TemplateError(f"line {lineno}: .endif without .if")
        cond_stack.pop()
        return True
    return False


def _filter_active_lines(
    source_text: str,
    *,
    flags: Mapping[str, int],
    constant_defines: Mapping[str, int],
) -> list[str]:
    cond_stack: list[list[bool]] = []
    active: list[str] = []
    for lineno, raw_line in enumerate(source_text.splitlines(), 1):
        stripped = _strip_comment(raw_line).strip()
        if not stripped:
            continue
        if _EQU_RE.match(stripped):
            raise TemplateError(
                f"line {lineno}: template source must not define .equ/.set constants ({stripped!r})"
            )
        if _step_cond(stripped, lineno, cond_stack, flags):
            continue
        if cond_stack and not all(item[1] for item in cond_stack):
            continue
        if _INCLUDE_RE.fullmatch(stripped):
            continue
        if constant_defines:
            stripped = _SYMBOL_RE.sub(
                lambda m: (
                    _format_const(constant_defines[m[0]]) if m[0] in constant_defines else m[0]
                ),
                stripped,
            )
        active.append(stripped)
    if cond_stack:
        raise TemplateError("unclosed .if block in template source")
    return active


def _emit_disp4_lines(
    *,
    size_char: str,
    expr: str,
    placeholder_insn: str,
    counter: int,
) -> list[str]:
    scale = _DISP4_SCALE[size_char.lower()]
    label = f".Ldisp4_{counter}"
    return [
        f"{label}:",
        placeholder_insn,
        f'.pushsection {DISP4_SECTION_NAME},"",@progbits',
        f".long {label} - .text",
        f".long {expr.strip()}",
        f".long {scale}",
        ".popsection",
    ]


def _translate_disp4(line: str, disp4_counter: list[int]) -> list[str] | None:
    disp4_ld = _DISP4_LOAD_RE.fullmatch(line)
    if disp4_ld is not None:
        idx = disp4_counter[0]
        disp4_counter[0] = idx + 1
        op = disp4_ld.group("op")
        return _emit_disp4_lines(
            size_char=disp4_ld.group("size"),
            expr=disp4_ld.group("expr"),
            placeholder_insn=f"{op} @(0,{disp4_ld.group('base')}),{disp4_ld.group('dst')}",
            counter=idx,
        )
    disp4_st = _DISP4_STORE_RE.fullmatch(line)
    if disp4_st is not None:
        idx = disp4_counter[0]
        disp4_counter[0] = idx + 1
        op = disp4_st.group("op")
        return _emit_disp4_lines(
            size_char=disp4_st.group("size"),
            expr=disp4_st.group("expr"),
            placeholder_insn=f"{op} {disp4_st.group('src')},@(0,{disp4_st.group('base')})",
            counter=idx,
        )
    return None


def _translate_instruction(
    line: str,
    *,
    local_labels: frozenset[str],
    disp4_counter: list[int],
) -> list[str]:
    result: list[str] | None = None
    if (pc_rel := _PC_REL_RE.fullmatch(line)) is not None:
        result = [f"{pc_rel.group('op')} {pc_rel.group('target')},{pc_rel.group('reg')}"]
    elif (num_imm := _NUMERIC_IMM_RE.fullmatch(line)) is not None:
        result = [f"{num_imm.group('op')} #{num_imm.group('value')},{num_imm.group('rest')}"]
    elif (sym_u := _SYM_IMM8_U_RE.fullmatch(line)) is not None:
        result = [
            f".reloc .+1, R_SH_DIR8U, {sym_u.group('expr').strip()}",
            f"{sym_u.group('op')} #0,{sym_u.group('reg')}",
        ]
    elif (sym_s := _SYM_IMM8_S_RE.fullmatch(line)) is not None:
        result = [
            f".reloc .+1, R_SH_DIR8S, {sym_s.group('expr').strip()}",
            f"{sym_s.group('op')} #0,{sym_s.group('reg')}",
        ]
    elif (branch := _BRANCH_RE.fullmatch(line)) is not None:
        expr = branch.group("expr").strip()
        if expr not in local_labels and _SYMBOL_RE.search(expr):
            result = [f".reloc ., R_SH_IND12W, {expr}", f"{branch.group('op')} .+4"]
    else:
        result = _translate_disp4(line, disp4_counter)
    return [line] if result is None else result


def prepare_relocatable_asm(
    source_text: str,
    *,
    org_offsets: Mapping[str, int],
    flags: Mapping[str, int],
    constant_defines: Mapping[str, int] | None = None,
    fill: int = 0xFF,
) -> str:
    """Translate a symbolic SH-2E template into relocatable GNU ``sh-elf-as`` input.

    No target ``.equ`` definitions are emitted: every target address, offset,
    and mask stays an undefined external symbol preserved in the ELF object's
    relocation table.
    """
    active = _filter_active_lines(
        source_text,
        flags=flags,
        constant_defines=constant_defines or {},
    )
    local_labels = frozenset(
        match.group(1) for line in active if (match := _LABEL_RE.fullmatch(line)) is not None
    )
    normalized_orgs = {_norm_expr(key): val for key, val in org_offsets.items()}
    disp4_counter = [0]
    out: list[str] = [".text"]
    for line in active:
        org_match = _ORG_RE.fullmatch(line)
        if org_match is not None:
            expr = _norm_expr(org_match.group("expr"))
            if expr not in normalized_orgs:
                raise TemplateError(f"undeclared .org expression {expr!r} in template source")
            out.append(f".org 0x{normalized_orgs[expr]:X}, 0x{fill:02X}")
            continue
        align_match = _ALIGN_RE.fullmatch(line)
        if align_match is not None:
            out.append(f".balign {align_match.group('value').strip()}, 0x{fill:02X}")
            continue
        out.extend(
            _translate_instruction(
                line,
                local_labels=local_labels,
                disp4_counter=disp4_counter,
            )
        )
    out.append(f".balign 4, 0x{fill:02X}")
    return "\n".join(out) + "\n"
