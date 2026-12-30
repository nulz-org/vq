"""Pure-stdlib big-endian ELF32 SH-2E object (.o) template extractor."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .errors import ElfExtractError
from .relocator import Relocation, RelocationKind, UnitTemplate

if TYPE_CHECKING:
    from collections.abc import Mapping

__all__ = [
    "DISP4_SECTION_NAME",
    "EM_SH",
    "R_SH_DIR8S",
    "R_SH_DIR8U",
    "R_SH_DIR16",
    "R_SH_DIR32",
    "R_SH_IND12W",
    "TemplateMeta",
    "extract_elf_template",
]

_ELF_MAGIC = b"\x7fELF"
_ELFCLASS32 = 1
_ELFDATA2MSB = 2
_EV_CURRENT = 1
_ET_REL = 1
EM_SH = 42

_SHT_PROGBITS = 1
_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_RELA = 4
_SHT_NOBITS = 8
_SHT_REL = 9

_SHF_ALLOC = 0x2
_SHN_UNDEF = 0

R_SH_DIR32 = 1
R_SH_IND12W = 4
R_SH_DIR16 = 33
R_SH_DIR8U = 37
R_SH_DIR8S = 39

DISP4_SECTION_NAME = ".vq.disp4"

_EHDR_STRUCT = struct.Struct(">16sHHIIIIIHHHHHH")
_SHDR_STRUCT = struct.Struct(">IIIIIIIIII")
_SYM_STRUCT = struct.Struct(">IIIBBH")
_RELA_STRUCT = struct.Struct(">IIi")
_DISP4_ENTRY_STRUCT = struct.Struct(">III")


@dataclass(frozen=True)
class TemplateMeta:
    """Metadata attached to an extracted ELF archetype template."""

    template_id: str
    feature: str
    unit_key: str
    source: str
    source_sha256: str
    flags: Mapping[str, int]
    align: int = 4
    fill: int = 0xFF


@dataclass(frozen=True)
class _Section:
    index: int
    name: str
    sh_type: int
    sh_flags: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_entsize: int
    data: bytes


@dataclass(frozen=True)
class _Symbol:
    name: str
    value: int
    shndx: int


def _read_cstr(blob: bytes, offset: int, context: str) -> str:
    if offset < 0 or offset >= len(blob):
        raise ElfExtractError(f"{context}: string offset {offset} out of bounds")
    end = blob.find(b"\x00", offset)
    if end < 0:
        raise ElfExtractError(f"{context}: unterminated string at offset {offset}")
    return blob[offset:end].decode("ascii")


def _parse_elf_header(elf_bytes: bytes) -> tuple[int, int, int, int]:
    if len(elf_bytes) < _EHDR_STRUCT.size:
        raise ElfExtractError("ELF object is truncated before header")
    (
        e_ident,
        e_type,
        e_machine,
        e_version,
        _e_entry,
        _e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        _e_phentsize,
        _e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = _EHDR_STRUCT.unpack_from(elf_bytes, 0)
    if e_ident[:4] != _ELF_MAGIC:
        raise ElfExtractError("input is not an ELF binary")
    if e_ident[4] != _ELFCLASS32 or e_ident[5] != _ELFDATA2MSB or e_ident[6] != _EV_CURRENT:
        raise ElfExtractError("expected 32-bit big-endian ELF object")
    if e_type != _ET_REL or e_machine != EM_SH or e_version != _EV_CURRENT:
        raise ElfExtractError(
            f"expected SH ET_REL object (type={e_type}, machine={e_machine}, version={e_version})"
        )
    if e_shentsize != _SHDR_STRUCT.size or e_shnum == 0 or e_shstrndx >= e_shnum:
        raise ElfExtractError("invalid ELF section header table")
    if e_shoff == 0 or e_shoff + e_shnum * e_shentsize > len(elf_bytes):
        raise ElfExtractError("ELF section header table exceeds file bounds")
    return int(e_shoff), int(e_shentsize), int(e_shnum), int(e_shstrndx)


def _parse_sections(elf_bytes: bytes) -> list[_Section]:
    e_shoff, e_shentsize, e_shnum, e_shstrndx = _parse_elf_header(elf_bytes)
    raw_headers = [
        _SHDR_STRUCT.unpack_from(elf_bytes, e_shoff + idx * e_shentsize) for idx in range(e_shnum)
    ]
    shstr = raw_headers[e_shstrndx]
    shstr_off, shstr_size = shstr[4], shstr[5]
    if shstr_off + shstr_size > len(elf_bytes):
        raise ElfExtractError(".shstrtab exceeds file bounds")
    shstr_blob = elf_bytes[shstr_off : shstr_off + shstr_size]

    sections: list[_Section] = []
    for idx, hdr in enumerate(raw_headers):
        sh_name, sh_type, sh_flags, _addr, sh_offset, sh_size, sh_link, sh_info, _al, sh_entsize = (
            hdr
        )
        name = _read_cstr(shstr_blob, sh_name, f"section[{idx}]")
        if sh_type == _SHT_NOBITS:
            data = b""
        else:
            if sh_offset + sh_size > len(elf_bytes):
                raise ElfExtractError(f"section {name!r} exceeds file bounds")
            data = elf_bytes[sh_offset : sh_offset + sh_size]
        sections.append(
            _Section(
                index=idx,
                name=name,
                sh_type=sh_type,
                sh_flags=sh_flags,
                sh_offset=sh_offset,
                sh_size=sh_size,
                sh_link=sh_link,
                sh_info=sh_info,
                sh_entsize=sh_entsize,
                data=data,
            )
        )
    return sections


def _parse_symbols(sections: list[_Section], symtab: _Section) -> list[_Symbol]:
    if symtab.sh_link >= len(sections):
        raise ElfExtractError(".symtab links to invalid string table section")
    strtab = sections[symtab.sh_link]
    if strtab.sh_type != _SHT_STRTAB:
        raise ElfExtractError(".symtab linked section is not SHT_STRTAB")
    entsize = symtab.sh_entsize or _SYM_STRUCT.size
    if entsize != _SYM_STRUCT.size or symtab.sh_size % entsize != 0:
        raise ElfExtractError("invalid .symtab entry layout")
    symbols: list[_Symbol] = []
    for off in range(0, symtab.sh_size, entsize):
        st_name, st_value, _st_size, _st_info, _st_other, st_shndx = _SYM_STRUCT.unpack_from(
            symtab.data, off
        )
        name = _read_cstr(strtab.data, st_name, f"sym[{off // entsize}]") if st_name else ""
        symbols.append(_Symbol(name=name, value=st_value, shndx=st_shndx))
    return symbols


def _decode_rela_entries(
    rela_section: _Section,
    symbols: list[_Symbol],
) -> list[tuple[int, int, str, int]]:
    entsize = rela_section.sh_entsize or _RELA_STRUCT.size
    if entsize != _RELA_STRUCT.size or rela_section.sh_size % entsize != 0:
        raise ElfExtractError(f"invalid relocation entry layout in {rela_section.name!r}")
    decoded: list[tuple[int, int, str, int]] = []
    for off in range(0, rela_section.sh_size, entsize):
        r_offset, r_info, r_addend = _RELA_STRUCT.unpack_from(rela_section.data, off)
        r_sym = r_info >> 8
        r_type = r_info & 0xFF
        if r_sym >= len(symbols):
            raise ElfExtractError(
                f"{rela_section.name}: symbol index {r_sym} exceeds symtab length {len(symbols)}"
            )
        sym = symbols[r_sym]
        if sym.shndx != _SHN_UNDEF or not sym.name:
            raise ElfExtractError(
                f"{rela_section.name}@{r_offset:#x}: relocation targets non-external symbol "
                f"{sym.name!r} (shndx={sym.shndx})"
            )
        decoded.append((r_offset, r_type, sym.name, r_addend))
    return decoded


def _signed_int(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=True)


def _decode_one_text_reloc(
    text_buf: bytearray,
    entry: tuple[int, int, str, int],
    template_id: str,
) -> Relocation:
    r_offset, r_type, sym_name, r_addend = entry
    text_len = len(text_buf)
    if r_type in (R_SH_DIR32, R_SH_DIR16):
        width = 4 if r_type == R_SH_DIR32 else 2
        if r_offset + width > text_len:
            raise ElfExtractError(f"{template_id}: reloc {r_type} at {r_offset:#x} out of bounds")
        in_place = _signed_int(bytes(text_buf[r_offset : r_offset + width]))
        if in_place != 0 and r_addend != 0:
            raise ElfExtractError(
                f"{template_id}: reloc {r_type} at {r_offset:#x} has both in-place "
                f"addend {in_place:#x} and RELA addend {r_addend:#x}"
            )
        text_buf[r_offset : r_offset + width] = b"\x00" * width
        kind = RelocationKind.U32_BE if width == 4 else RelocationKind.U16_BE
        return Relocation(offset=r_offset, kind=kind, symbol=sym_name, addend=in_place + r_addend)
    if r_type in (R_SH_DIR8U, R_SH_DIR8S):
        if r_offset + 1 > text_len:
            raise ElfExtractError(f"{template_id}: reloc {r_type} at {r_offset:#x} out of bounds")
        if text_buf[r_offset] != 0:
            raise ElfExtractError(
                f"{template_id}: reloc {r_type} at {r_offset:#x} has non-zero placeholder "
                f"{text_buf[r_offset]:#04x}"
            )
        kind = RelocationKind.IMM8_U if r_type == R_SH_DIR8U else RelocationKind.IMM8_S
        return Relocation(offset=r_offset, kind=kind, symbol=sym_name, addend=r_addend)
    if r_type == R_SH_IND12W:
        if r_offset + 2 > text_len:
            raise ElfExtractError(f"{template_id}: R_SH_IND12W at {r_offset:#x} out of bounds")
        word = int.from_bytes(text_buf[r_offset : r_offset + 2], "big")
        if (word & 0xF000) not in (0xA000, 0xB000) or (word & 0x0FFF) != 0:
            raise ElfExtractError(
                f"{template_id}: R_SH_IND12W at {r_offset:#x} expects BRA/BSR .+4 "
                f"placeholder (0xA000/0xB000), got {word:#06x}"
            )
        return Relocation(
            offset=r_offset, kind=RelocationKind.REL12W, symbol=sym_name, addend=r_addend
        )
    raise ElfExtractError(
        f"{template_id}: unsupported SH relocation type {r_type} at {r_offset:#x} ({sym_name})"
    )


def _extract_text_relocations(
    text_buf: bytearray,
    rela_entries: list[tuple[int, int, str, int]],
    template_id: str,
) -> list[Relocation]:
    return [_decode_one_text_reloc(text_buf, entry, template_id) for entry in rela_entries]


def _decode_disp4_rela_map(
    rela_disp4: _Section | None,
    symbols: list[_Symbol],
    entry_count: int,
    template_id: str,
) -> dict[int, tuple[int, str, int]]:
    if rela_disp4 is None:
        raise ElfExtractError(f"{template_id}: {DISP4_SECTION_NAME} lacks relocation section")
    by_offset: dict[int, tuple[int, str, int]] = {}
    for r_offset, r_type, sym_name, r_addend in _decode_rela_entries(rela_disp4, symbols):
        if r_type != R_SH_DIR32:
            raise ElfExtractError(
                f"{template_id}: {DISP4_SECTION_NAME} expects R_SH_DIR32, got {r_type}"
            )
        if r_offset in by_offset:
            raise ElfExtractError(
                f"{template_id}: duplicate relocation at {DISP4_SECTION_NAME}+{r_offset:#x}"
            )
        by_offset[r_offset] = (r_type, sym_name, r_addend)
    expected_offsets = {idx * _DISP4_ENTRY_STRUCT.size + 4 for idx in range(entry_count)}
    if set(by_offset) != expected_offsets:
        raise ElfExtractError(
            f"{template_id}: {DISP4_SECTION_NAME} relocation offsets {sorted(by_offset)} "
            f"do not match expected {sorted(expected_offsets)}"
        )
    return by_offset


def _extract_disp4_relocations(
    disp4_section: _Section,
    rela_disp4: _Section | None,
    symbols: list[_Symbol],
    text_buf: bytearray,
    template_id: str,
) -> list[Relocation]:
    if disp4_section.sh_type != _SHT_PROGBITS:
        raise ElfExtractError(
            f"{template_id}: {DISP4_SECTION_NAME} must have type SHT_PROGBITS, "
            f"got {disp4_section.sh_type}"
        )
    if disp4_section.sh_size % _DISP4_ENTRY_STRUCT.size != 0:
        raise ElfExtractError(f"{template_id}: malformed {DISP4_SECTION_NAME} section size")
    entry_count = disp4_section.sh_size // _DISP4_ENTRY_STRUCT.size
    if entry_count == 0:
        if rela_disp4 is not None and rela_disp4.sh_size > 0:
            raise ElfExtractError(
                f"{template_id}: empty {DISP4_SECTION_NAME} carries non-empty relocations"
            )
        return []
    by_offset = _decode_disp4_rela_map(rela_disp4, symbols, entry_count, template_id)
    relocations: list[Relocation] = []
    for idx in range(entry_count):
        base = idx * _DISP4_ENTRY_STRUCT.size
        text_off, raw_in_place, scale = _DISP4_ENTRY_STRUCT.unpack_from(disp4_section.data, base)
        _r_type, sym_name, r_addend = by_offset[base + 4]
        in_place = raw_in_place - 0x100000000 if raw_in_place >= 0x80000000 else raw_in_place
        if in_place != 0 and r_addend != 0:
            raise ElfExtractError(
                f"{template_id}: {DISP4_SECTION_NAME}[{idx}] has both in-place "
                f"addend {in_place:#x} and RELA addend {r_addend:#x}"
            )
        if scale not in (1, 2, 4):
            raise ElfExtractError(
                f"{template_id}: {DISP4_SECTION_NAME}[{idx}] has invalid scale {scale}"
            )
        if text_off % 2 != 0 or text_off + 2 > len(text_buf):
            raise ElfExtractError(
                f"{template_id}: disp4_u offset {text_off:#x} is misaligned or exceeds .text bounds"
            )
        relocations.append(
            Relocation(
                offset=text_off,
                kind=RelocationKind.DISP4_U,
                symbol=sym_name,
                addend=in_place + r_addend,
                scale=scale,
            )
        )
    return relocations


def _collect_rela_sections(
    sections: list[_Section],
    symtab_index: int,
    allowed_targets: set[int],
    template_id: str,
) -> dict[int, _Section]:
    rela_by_target: dict[int, _Section] = {}
    for sec in sections:
        if sec.sh_type != _SHT_RELA:
            continue
        if sec.sh_link != symtab_index:
            raise ElfExtractError(
                f"{template_id}: SHT_RELA {sec.name!r} sh_link={sec.sh_link} "
                f"does not match .symtab index {symtab_index}"
            )
        if sec.sh_info in rela_by_target:
            raise ElfExtractError(
                f"{template_id}: duplicate SHT_RELA section for target index {sec.sh_info}"
            )
        if sec.sh_size > 0 and sec.sh_info not in allowed_targets:
            raise ElfExtractError(
                f"{template_id}: unexpected non-empty SHT_RELA {sec.name!r} "
                f"targeting section index {sec.sh_info}"
            )
        rela_by_target[sec.sh_info] = sec
    return rela_by_target


def extract_elf_template(elf_bytes: bytes, meta: TemplateMeta) -> UnitTemplate:
    """Extract a relocatable ``UnitTemplate`` from a compiled SH-2E ELF ``.o`` object."""
    template_id = meta.template_id
    sections = _parse_sections(elf_bytes)
    for sec in sections:
        if sec.sh_type == _SHT_REL:
            raise ElfExtractError(f"{template_id}: unsupported SHT_REL section {sec.name!r}")
        if (sec.sh_flags & _SHF_ALLOC) and sec.name != ".text" and sec.sh_size > 0:
            raise ElfExtractError(
                f"{template_id}: unexpected non-empty SHF_ALLOC section {sec.name!r}"
            )

    text_sections = [s for s in sections if s.name == ".text" and s.sh_type == _SHT_PROGBITS]
    if len(text_sections) != 1 or text_sections[0].sh_size == 0:
        raise ElfExtractError(f"{template_id}: expected one non-empty .text section")
    text_sec = text_sections[0]

    symtabs = [s for s in sections if s.sh_type == _SHT_SYMTAB]
    if len(symtabs) != 1:
        raise ElfExtractError(f"{template_id}: expected exactly one .symtab section")
    symtab = symtabs[0]
    symbols = _parse_symbols(sections, symtab)

    disp4_sections = [s for s in sections if s.name == DISP4_SECTION_NAME]
    if len(disp4_sections) > 1:
        raise ElfExtractError(f"{template_id}: multiple {DISP4_SECTION_NAME} sections")
    disp4_sec = disp4_sections[0] if disp4_sections else None
    allowed_targets = {text_sec.index}
    if disp4_sec is not None:
        allowed_targets.add(disp4_sec.index)
    rela_by_target = _collect_rela_sections(sections, symtab.index, allowed_targets, template_id)

    text_buf = bytearray(text_sec.data)
    relocations: list[Relocation] = []
    if text_sec.index in rela_by_target and rela_by_target[text_sec.index].sh_size > 0:
        rela_entries = _decode_rela_entries(rela_by_target[text_sec.index], symbols)
        relocations.extend(_extract_text_relocations(text_buf, rela_entries, template_id))

    if disp4_sec is not None:
        relocations.extend(
            _extract_disp4_relocations(
                disp4_sec,
                rela_by_target.get(disp4_sec.index),
                symbols,
                text_buf,
                template_id,
            )
        )

    relocations.sort(key=lambda item: (item.offset, item.kind.value, item.symbol))
    sorted_flags = tuple(sorted((str(k), int(v)) for k, v in meta.flags.items()))
    return UnitTemplate(
        template_id=template_id,
        feature=meta.feature,
        unit_key=meta.unit_key,
        source=meta.source,
        source_sha256=meta.source_sha256,
        flags=sorted_flags,
        raw_bytes=bytes(text_buf),
        relocations=tuple(relocations),
        align=meta.align,
        fill=meta.fill,
    )
