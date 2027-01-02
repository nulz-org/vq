"""Unit tests for the Layer-0 stdlib SH-2E relocatable patch engine."""

from __future__ import annotations

import hashlib
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from patches.archetypes import (
    ARCHETYPE_SPECS,
    CONDITIONAL_FLAGS,
    archetype_template_id,
)
from tools.rom_builder import (
    MAX_TEMPLATE_BUNDLE_BYTES,
    TEMPLATE_BUNDLE_SCHEMA_VERSION,
    ElfExtractError,
    Relocation,
    RelocationError,
    RelocationKind,
    TemplateBundle,
    TemplateError,
    UnitTemplate,
    dumps_bundle,
    load_bundle,
    loads_bundle,
    relocate_template,
    save_bundle,
)
from tools.rom_builder.asm_prep import prepare_relocatable_asm
from tools.rom_builder.elf_parser import (
    DISP4_SECTION_NAME,
    EM_SH,
    R_SH_DIR8S,
    R_SH_DIR8U,
    R_SH_DIR16,
    R_SH_DIR32,
    R_SH_IND12W,
    TemplateMeta,
    extract_elf_template,
)

ROOT = Path(__file__).resolve().parents[2]
DUMMY_SHA = hashlib.sha256(b"dummy").hexdigest()


def _make_template(
    raw_bytes: bytes,
    relocations: tuple[Relocation, ...],
    *,
    flags: tuple[tuple[str, int], ...] = (),
    align: int = 4,
    fill: int = 0xFF,
) -> UnitTemplate:
    return UnitTemplate(
        template_id="test:unit",
        feature="map_switching",
        unit_key="unit",
        source="unit.s",
        source_sha256=DUMMY_SHA,
        flags=flags,
        raw_bytes=raw_bytes,
        relocations=relocations,
        align=align,
        fill=fill,
    )


def _build_synthetic_sh_elf(
    text: bytes,
    *,
    ext_symbols: tuple[str, ...] = (),
    text_relas: tuple[tuple[int, int, int, int], ...] = (),
    disp4_data: bytes = b"",
    disp4_relas: tuple[tuple[int, int, int, int], ...] = (),
    disp4_sh_type: int = 1,
    e_machine: int = EM_SH,
    e_type: int = 1,
    ei_data: int = 2,
    use_sht_rel: bool = False,
    extra_alloc_data: bytes = b"",
    rela_sh_link_override: int | None = None,
    duplicate_text_rela: bool = False,
    stray_rela_target: int | None = None,
) -> bytes:
    """Construct a minimal big-endian ELF32 SH relocatable object for parser tests."""
    # Section indices:
    # 0: null
    # 1: .text
    # 2: .shstrtab
    # 3: .strtab
    # 4: .symtab
    # 5: .rela.text (optional)
    # 6: .vq.disp4 (optional)
    # 7: .rela.vq.disp4 (optional)
    # 8: .data (optional SHF_ALLOC)
    strtab = bytearray(b"\x00")
    sym_name_offs: list[int] = []
    for name in ext_symbols:
        sym_name_offs.append(len(strtab))
        strtab.extend(name.encode("ascii") + b"\x00")

    symtab = bytearray(struct.pack(">IIIBBH", 0, 0, 0, 0, 0, 0))
    for name_off in sym_name_offs:
        symtab.extend(struct.pack(">IIIBBH", name_off, 0, 0, 0x10, 0, 0))

    shstrtab = bytearray(b"\x00")

    def add_shname(name: str) -> int:
        off = len(shstrtab)
        shstrtab.extend(name.encode("ascii") + b"\x00")
        return off

    sections: list[tuple[int, int, int, int, int, int, int, bytes]] = []
    # Tuple fields: name_off, sh_type, sh_flags, sh_link, sh_info, sh_align, sh_entsize, data.
    sections.append((0, 0, 0, 0, 0, 0, 0, b""))  # 0: null
    sections.append((add_shname(".text"), 1, 0x6, 0, 0, 4, 0, text))  # 1: .text
    shstr_idx = 2
    sections.append((add_shname(".shstrtab"), 3, 0, 0, 0, 1, 0, b""))  # 2: placeholder
    strtab_idx = 3
    sections.append((add_shname(".strtab"), 3, 0, 0, 0, 1, 0, bytes(strtab)))  # 3
    symtab_idx = 4
    sections.append((add_shname(".symtab"), 2, 0, strtab_idx, 1, 4, 16, bytes(symtab)))  # 4

    if text_relas:
        rela_blob = b"".join(
            struct.pack(">IIi", off, (sym_idx << 8) | rtype, addend)
            for off, sym_idx, rtype, addend in text_relas
        )
        rela_link = symtab_idx if rela_sh_link_override is None else rela_sh_link_override
        sections.append(
            (
                add_shname(".rel.text" if use_sht_rel else ".rela.text"),
                9 if use_sht_rel else 4,
                0,
                rela_link,
                1,
                4,
                12,
                rela_blob,
            )
        )
        if duplicate_text_rela:
            sections.append((add_shname(".rela.text.dup"), 4, 0, symtab_idx, 1, 4, 12, rela_blob))

    if disp4_data:
        disp4_idx = len(sections)
        sections.append((add_shname(DISP4_SECTION_NAME), disp4_sh_type, 0, 0, 0, 4, 0, disp4_data))
        if disp4_relas:
            disp4_rela_blob = b"".join(
                struct.pack(">IIi", off, (sym_idx << 8) | rtype, addend)
                for off, sym_idx, rtype, addend in disp4_relas
            )
            sections.append(
                (
                    add_shname(f".rela{DISP4_SECTION_NAME}"),
                    4,
                    0,
                    symtab_idx,
                    disp4_idx,
                    4,
                    12,
                    disp4_rela_blob,
                )
            )

    if stray_rela_target is not None:
        stray_blob = struct.pack(">IIi", 0, (1 << 8) | R_SH_DIR32, 0)
        sections.append(
            (add_shname(".rela.stray"), 4, 0, symtab_idx, stray_rela_target, 4, 12, stray_blob)
        )

    if extra_alloc_data:
        sections.append((add_shname(".data"), 1, 0x3, 0, 0, 4, 0, extra_alloc_data))

    sections[shstr_idx] = (sections[shstr_idx][0], 3, 0, 0, 0, 1, 0, bytes(shstrtab))

    ehdr_size = 52
    body = bytearray()
    offsets: list[int] = []
    for _name, sh_type, _fl, _lk, _in, _al, _es, data in sections:
        if sh_type == 0:
            offsets.append(0)
            continue
        while (ehdr_size + len(body)) % 4 != 0:
            body.append(0)
        offsets.append(ehdr_size + len(body))
        body.extend(data)

    while (ehdr_size + len(body)) % 4 != 0:
        body.append(0)
    shoff = ehdr_size + len(body)

    shdrs = bytearray()
    for idx, (
        name_off,
        sh_type,
        sh_flags,
        sh_link,
        sh_info,
        sh_align,
        sh_entsize,
        data,
    ) in enumerate(sections):
        shdrs.extend(
            struct.pack(
                ">IIIIIIIIII",
                name_off,
                sh_type,
                sh_flags,
                0,
                offsets[idx],
                len(data),
                sh_link,
                sh_info,
                sh_align,
                sh_entsize,
            )
        )

    e_ident = bytes((0x7F, ord("E"), ord("L"), ord("F"), 1, ei_data, 1)) + b"\x00" * 9
    ehdr = struct.pack(
        ">16sHHIIIIIHHHHHH",
        e_ident,
        e_type,
        e_machine,
        1,
        0,
        0,
        shoff,
        0,
        ehdr_size,
        0,
        0,
        40,
        len(sections),
        shstr_idx,
    )
    return ehdr + bytes(body) + bytes(shdrs)


def test_rom_builder_imports_pure_stdlib_without_repo_packages():
    probe = (
        "import sys\n"
        "for forbidden in ('romcore', 'patches', 'kb'):\n"
        "    assert forbidden not in sys.modules\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import tools.rom_builder as rb\n"
        "assert 'tools.rom_builder.elf_parser' not in sys.modules\n"
        "assert 'tools.rom_builder.asm_prep' not in sys.modules\n"
        "assert 'tools.rom_builder.__main__' not in sys.modules\n"
        "assert 'tools.rom_builder._cli_ops' not in sys.modules\n"
        "assert 'tools.rom_builder._cli_devkit' not in sys.modules\n"
        "assert hasattr(rb, 'relocate_template')\n"
        "assert hasattr(rb, 'verify_rom_image')\n"
        "assert hasattr(rb, 'verify_checksum_layout')\n"
        "import tools.rom_builder.elf_parser, tools.rom_builder.asm_prep\n"
        "for mod in list(sys.modules):\n"
        "    assert not (mod == 'romcore' or mod.startswith('romcore.'))\n"
        "    assert not (mod == 'patches' or mod.startswith('patches.'))\n"
        "    assert not (mod == 'kb' or mod.startswith('kb.'))\n"
    )
    res = subprocess.run(
        [sys.executable, "-I", "-S", "-c", probe, str(ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr


def test_relocate_all_six_sh2e_kinds_and_padding():
    # Layout (20 bytes):
    # 0x00: tst #0,r0        -> c8 00 (imm8_u at +1)
    # 0x02: mov #0,r3        -> e3 00 (imm8_s at +3)
    # 0x04: mov.b @(0,r1),r0 -> 84 10 (disp4_u scale=1 at +4)
    # 0x06: mov.w @(0,r1),r0 -> 85 10 (disp4_u scale=2 at +6)
    # 0x08: mov.l @(0,r1),r2 -> 52 10 (disp4_u scale=4 at +8)
    # 0x0A: bra .+4          -> a0 00 (rel12w at +10, PC=0xD200A, PC+4=0xD200E)
    # 0x0C: bsr .+4          -> b0 00 (rel12w at +12, PC=0xD200C, PC+4=0xD2010)
    # 0x0E: .word 0          -> 00 00 (u16_be at +14)
    # 0x10: .long 0          -> 00 00 00 00 (u32_be at +16 with addend +0x20)
    raw = bytes.fromhex("c800e300841085105210a000b000000000000000")
    tmpl = _make_template(
        raw,
        (
            Relocation(1, RelocationKind.IMM8_U, "MASK_U8"),
            Relocation(3, RelocationKind.IMM8_S, "IMM_S8"),
            Relocation(4, RelocationKind.DISP4_U, "OFF_B", scale=1),
            Relocation(6, RelocationKind.DISP4_U, "OFF_W", scale=2),
            Relocation(8, RelocationKind.DISP4_U, "OFF_L", scale=4),
            Relocation(10, RelocationKind.REL12W, "BRA_DST"),
            Relocation(12, RelocationKind.REL12W, "BSR_DST", addend=-0x10),
            Relocation(14, RelocationKind.U16_BE, "MASK_U16"),
            Relocation(16, RelocationKind.U32_BE, "BASE_U32", addend=0x20),
        ),
    )
    out = relocate_template(
        tmpl,
        base_address=0x000D2000,
        span_size=24,
        symbols={
            "MASK_U8": 0x80,
            "IMM_S8": -0x76,
            "OFF_B": 0x0F,
            "OFF_W": 0x1E,
            "OFF_L": 0x3C,
            "BRA_DST": 0x000D200E + 4094,
            "BSR_DST": 0x000D2010 - 4096 + 0x10,
            "MASK_U16": 0xFFEF,
            "BASE_U32": 0xFFFF5D00,
        },
    )
    assert len(out) == 24
    assert out[0:2] == bytes.fromhex("c880")
    assert out[2:4] == bytes.fromhex("e38a")
    assert out[4:6] == bytes.fromhex("841f")
    assert out[6:8] == bytes.fromhex("851f")
    assert out[8:10] == bytes.fromhex("521f")
    assert out[10:12] == bytes.fromhex("a7ff")
    assert out[12:14] == bytes.fromhex("b800")
    assert out[14:16] == bytes.fromhex("ffef")
    assert out[16:20] == bytes.fromhex("ffff5d20")
    assert out[20:24] == b"\xff\xff\xff\xff"


def test_relocator_fail_closed_checks():
    # Missing symbol
    tmpl = _make_template(b"\x00\x00\x00\x00", (Relocation(0, RelocationKind.U32_BE, "MISSING"),))
    with pytest.raises(RelocationError, match="missing symbol"):
        relocate_template(tmpl, base_address=0xD2000, symbols={})

    # Misaligned base address
    with pytest.raises(RelocationError, match="4B aligned"):
        relocate_template(tmpl, base_address=0xD2002, symbols={"MISSING": 1})

    # span_size smaller than min_size
    with pytest.raises(RelocationError, match="smaller than"):
        relocate_template(tmpl, base_address=0xD2000, span_size=2, symbols={"MISSING": 1})

    # u32 overflow
    with pytest.raises(RelocationError, match="out of range"):
        relocate_template(tmpl, base_address=0xD2000, symbols={"MISSING": 0x1_0000_0000})

    # u16 overflow
    t16 = _make_template(b"\x00\x00\x00\x00", (Relocation(0, RelocationKind.U16_BE, "V"),))
    with pytest.raises(RelocationError, match="out of range"):
        relocate_template(t16, base_address=0xD2000, symbols={"V": 0x10000})

    # imm8_u and imm8_s bounds and odd-byte opcode alignment
    tu8 = _make_template(b"\xc8\x00", (Relocation(1, RelocationKind.IMM8_U, "V"),))
    with pytest.raises(RelocationError, match="out of \\[0, 255\\]"):
        relocate_template(tu8, base_address=0xD2000, symbols={"V": -1})
    with pytest.raises(RelocationError, match="out of \\[0, 255\\]"):
        relocate_template(tu8, base_address=0xD2000, symbols={"V": 256})
    tu8_even = _make_template(b"\x00\x00", (Relocation(0, RelocationKind.IMM8_U, "V"),))
    with pytest.raises(RelocationError, match="low byte"):
        relocate_template(tu8_even, base_address=0xD2000, symbols={"V": 1})

    ts8 = _make_template(b"\xe3\x00", (Relocation(1, RelocationKind.IMM8_S, "V"),))
    with pytest.raises(RelocationError, match="out of \\[-128, 127\\]"):
        relocate_template(ts8, base_address=0xD2000, symbols={"V": 128})
    with pytest.raises(RelocationError, match="out of \\[-128, 127\\]"):
        relocate_template(ts8, base_address=0xD2000, symbols={"V": -129})
    ts8_even = _make_template(b"\x00\x00", (Relocation(0, RelocationKind.IMM8_S, "V"),))
    with pytest.raises(RelocationError, match="low byte"):
        relocate_template(ts8_even, base_address=0xD2000, symbols={"V": 1})

    # disp4_u alignment, range, and opcode mismatch
    td4 = _make_template(
        bytes.fromhex("5210"),
        (Relocation(0, RelocationKind.DISP4_U, "V", scale=4),),
    )
    with pytest.raises(RelocationError, match="misaligned"):
        relocate_template(td4, base_address=0xD2000, symbols={"V": 6})
    with pytest.raises(RelocationError, match="exceeds 4-bit range"):
        relocate_template(td4, base_address=0xD2000, symbols={"V": 64})
    td4_nonzero = _make_template(
        bytes.fromhex("5211"),
        (Relocation(0, RelocationKind.DISP4_U, "V", scale=4),),
    )
    with pytest.raises(RelocationError, match="non-zero disp4"):
        relocate_template(td4_nonzero, base_address=0xD2000, symbols={"V": 4})
    td4_bad_op = _make_template(
        bytes.fromhex("6010"),
        (Relocation(0, RelocationKind.DISP4_U, "V", scale=4),),
    )
    with pytest.raises(RelocationError, match="incompatible with disp4_u"):
        relocate_template(td4_bad_op, base_address=0xD2000, symbols={"V": 4})

    # rel12w alignment, 32-bit target range, and [-4096, +4094] bounds
    tbra = _make_template(bytes.fromhex("a0000009"), (Relocation(0, RelocationKind.REL12W, "DST"),))
    with pytest.raises(RelocationError, match="out of 32-bit range"):
        relocate_template(tbra, base_address=0x100, symbols={"DST": -4})
    with pytest.raises(RelocationError, match="2B aligned"):
        relocate_template(tbra, base_address=0xD2000, symbols={"DST": 0xD2005})
    with pytest.raises(RelocationError, match="outside \\[-4096, \\+4094\\]"):
        relocate_template(tbra, base_address=0xD2000, symbols={"DST": 0xD2004 + 4096})
    with pytest.raises(RelocationError, match="outside \\[-4096, \\+4094\\]"):
        relocate_template(tbra, base_address=0xD2000, symbols={"DST": 0xD2004 - 4098})


def test_elf_parser_extracts_all_relocation_kinds_and_inplace_addends():
    # .text:
    # 0x00: tst #0,r0 (c8 00) -> R_SH_DIR8U at +1 (SYM_U8)
    # 0x02: mov #0,r3 (e3 00) -> R_SH_DIR8S at +3 (SYM_S8)
    # 0x04: mov.l @(0,r1),r2 (52 10) -> .vq.disp4 scale=4 (SYM_D4 + 4)
    # 0x06: bra .+4 (a0 00) -> R_SH_IND12W at +6 (SYM_BRA + 0x20)
    # 0x08: .long 0x00000010 -> R_SH_DIR32 partial-inplace +0x10 (SYM_U32)
    # 0x0C: .word 0x0000 -> R_SH_DIR16 +4 (SYM_U16)
    text = bytes.fromhex("c800e3005210a000000000100000")
    disp4_data = struct.pack(">III", 4, 4, 4)
    elf = _build_synthetic_sh_elf(
        text,
        ext_symbols=("SYM_U8", "SYM_S8", "SYM_D4", "SYM_BRA", "SYM_U32", "SYM_U16"),
        text_relas=(
            (1, 1, R_SH_DIR8U, 0),
            (3, 2, R_SH_DIR8S, 0),
            (6, 4, R_SH_IND12W, 0x20),
            (8, 5, R_SH_DIR32, 0),
            (12, 6, R_SH_DIR16, 4),
        ),
        disp4_data=disp4_data,
        disp4_relas=((4, 3, R_SH_DIR32, 0),),
    )
    tmpl = extract_elf_template(
        elf,
        TemplateMeta(
            template_id="test:elf",
            feature="map_switching",
            unit_key="u",
            source="u.s",
            source_sha256=DUMMY_SHA,
            flags={"CF_RPM_COARSE_16BIT": 1},
        ),
    )
    assert tmpl.raw_bytes[8:12] == b"\x00\x00\x00\x00"
    assert tmpl.relocations == (
        Relocation(1, RelocationKind.IMM8_U, "SYM_U8", 0),
        Relocation(3, RelocationKind.IMM8_S, "SYM_S8", 0),
        Relocation(4, RelocationKind.DISP4_U, "SYM_D4", 4, scale=4),
        Relocation(6, RelocationKind.REL12W, "SYM_BRA", 0x20),
        Relocation(8, RelocationKind.U32_BE, "SYM_U32", 0x10),
        Relocation(12, RelocationKind.U16_BE, "SYM_U16", 4),
    )


def test_elf_parser_rejects_malformed_objects():
    meta = TemplateMeta(
        template_id="t",
        feature="f",
        unit_key="u",
        source="u.s",
        source_sha256=DUMMY_SHA,
        flags={},
    )
    with pytest.raises(ElfExtractError, match="not an ELF"):
        extract_elf_template(b"not-elf" + b"\x00" * 60, meta)
    wrong_mach = _build_synthetic_sh_elf(b"\x00\x09", e_machine=3)
    with pytest.raises(ElfExtractError, match="expected SH ET_REL"):
        extract_elf_template(wrong_mach, meta)
    sht_rel = _build_synthetic_sh_elf(
        b"\x00\x00\x00\x00",
        ext_symbols=("X",),
        text_relas=((0, 1, R_SH_DIR32, 0),),
        use_sht_rel=True,
    )
    with pytest.raises(ElfExtractError, match="unsupported SHT_REL"):
        extract_elf_template(sht_rel, meta)
    extra_data = _build_synthetic_sh_elf(b"\x00\x09", extra_alloc_data=b"\x12\x34")
    with pytest.raises(ElfExtractError, match="unexpected non-empty SHF_ALLOC"):
        extract_elf_template(extra_data, meta)
    bad_link = _build_synthetic_sh_elf(
        b"\x00\x00\x00\x00",
        ext_symbols=("X",),
        text_relas=((0, 1, R_SH_DIR32, 0),),
        rela_sh_link_override=3,
    )
    with pytest.raises(ElfExtractError, match="sh_link=3 does not match"):
        extract_elf_template(bad_link, meta)
    dup_rela = _build_synthetic_sh_elf(
        b"\x00\x00\x00\x00",
        ext_symbols=("X",),
        text_relas=((0, 1, R_SH_DIR32, 0),),
        duplicate_text_rela=True,
    )
    with pytest.raises(ElfExtractError, match="duplicate SHT_RELA"):
        extract_elf_template(dup_rela, meta)
    stray_rela = _build_synthetic_sh_elf(
        b"\x00\x00\x00\x00",
        ext_symbols=("X",),
        stray_rela_target=2,
    )
    with pytest.raises(ElfExtractError, match="unexpected non-empty SHT_RELA"):
        extract_elf_template(stray_rela, meta)
    double_addend = _build_synthetic_sh_elf(
        b"\x00\x00\x00\x10",
        ext_symbols=("X",),
        text_relas=((0, 1, R_SH_DIR32, 4),),
    )
    with pytest.raises(ElfExtractError, match="both in-place addend"):
        extract_elf_template(double_addend, meta)
    bad_disp4_type = _build_synthetic_sh_elf(
        bytes.fromhex("5210"),
        ext_symbols=("OFF",),
        disp4_data=struct.pack(">III", 0, 0, 4),
        disp4_relas=((4, 1, R_SH_DIR32, 0),),
        disp4_sh_type=8,
    )
    with pytest.raises(ElfExtractError, match="must have type SHT_PROGBITS"):
        extract_elf_template(bad_disp4_type, meta)
    bad_disp4_off = _build_synthetic_sh_elf(
        bytes.fromhex("5210"),
        ext_symbols=("OFF",),
        disp4_data=struct.pack(">III", 0, 0, 4),
        disp4_relas=((0, 1, R_SH_DIR32, 0), (4, 1, R_SH_DIR32, 0)),
    )
    with pytest.raises(ElfExtractError, match="relocation offsets"):
        extract_elf_template(bad_disp4_off, meta)
    odd_disp4_text = _build_synthetic_sh_elf(
        bytes.fromhex("52100009"),
        ext_symbols=("OFF",),
        disp4_data=struct.pack(">III", 1, 0, 4),
        disp4_relas=((4, 1, R_SH_DIR32, 0),),
    )
    with pytest.raises(ElfExtractError, match="misaligned or exceeds"):
        extract_elf_template(odd_disp4_text, meta)


def test_template_bundle_roundtrip_and_selection(tmp_path):
    t0 = _make_template(b"\x00\x09\x00\x0b", (), flags=(("CF_RPM_COARSE_16BIT", 0),))
    t1 = UnitTemplate(
        template_id="test:unit[CF_RPM_COARSE_16BIT=1]",
        feature="map_switching",
        unit_key="unit",
        source="unit.s",
        source_sha256=DUMMY_SHA,
        flags=(("CF_RPM_COARSE_16BIT", 1),),
        raw_bytes=b"\x00\x0b\x00\x09",
        relocations=(),
    )
    bundle = TemplateBundle(schema_version=TEMPLATE_BUNDLE_SCHEMA_VERSION, templates=(t0, t1))
    out_path = tmp_path / "bundle.json"
    save_bundle(bundle, out_path)
    loaded = load_bundle(out_path)
    assert loaded == bundle
    assert loads_bundle(dumps_bundle(bundle)) == bundle
    assert len(dumps_bundle(bundle).encode("utf-8")) <= MAX_TEMPLATE_BUNDLE_BYTES
    assert loaded.select("unit.s", {"CF_RPM_COARSE_16BIT": 0}) == t0
    assert loaded.select("unit.s", {"CF_RPM_COARSE_16BIT": True}) == t1
    with pytest.raises(TemplateError, match="missing required .if flag"):
        loaded.select("unit.s", {})


def test_prepare_relocatable_asm_and_archetype_matrix():
    src = (
        ".org UNIT_ORG\n"
        "entry:\n"
        ".if CF_RPM_COARSE_16BIT\n"
        "mov.w @r1,r0\n"
        ".else\n"
        "mov.b @r1,r0\n"
        ".endif\n"
        "tst MASK_U8,r0\n"
        "mov #VBAT_MIN,r3\n"
        "mov.l @(FIELD_OFF,r1),r2\n"
        "mov.l @(R0,R1),R2\n"
        "mov.b @(r0,r1),r2\n"
        "mov.w r2,@(R0,R1)\n"
        "bra EXT_HELPER\n"
        "nop\n"
        "bra entry\n"
        "nop\n"
        ".align 4\n"
        ".long EXT_PTR + 0x20\n"
        ".word EXT_WORD\n"
    )
    out = prepare_relocatable_asm(
        src,
        org_offsets={"UNIT_ORG": 0x0},
        flags={"CF_RPM_COARSE_16BIT": 1},
    )
    assert ".equ" not in out
    assert ".org 0x0, 0xFF" in out
    assert "mov.w @r1,r0" in out
    assert "mov.b @r1,r0" not in out
    assert ".reloc .+1, R_SH_DIR8U, MASK_U8\ntst #0,r0" in out
    assert ".reloc .+1, R_SH_DIR8S, VBAT_MIN\nmov #0,r3" in out
    assert f'.pushsection {DISP4_SECTION_NAME},"",@progbits' in out
    assert out.count(f'.pushsection {DISP4_SECTION_NAME},"",@progbits') == 1
    assert "\nmov.l @(R0,R1),R2\n" in out
    assert "\nmov.b @(r0,r1),r2\n" in out
    assert "\nmov.w r2,@(R0,R1)\n" in out
    assert ".reloc ., R_SH_IND12W, EXT_HELPER\nbra .+4" in out
    assert "\nbra entry\n" in out
    assert ".balign 4, 0xFF" in out
    assert ".long EXT_PTR + 0x20" in out
    assert ".word EXT_WORD" in out

    # Verify the archetype matrix explicitly covers all 14 .if switches (70 total templates).
    assert len(CONDITIONAL_FLAGS) == 14
    seen_flags = {
        flag_name
        for spec in ARCHETYPE_SPECS
        for variant in spec.flag_variants
        for flag_name, _ in variant
    }
    assert seen_flags == set(CONDITIONAL_FLAGS)
    ids = [
        archetype_template_id(spec, dict(variant))
        for spec in ARCHETYPE_SPECS
        for variant in spec.flag_variants
    ]
    assert len(ids) == len(set(ids)) == 70


def test_plan_build_rejects_duplicate_static_and_chain_hook_addresses() -> None:
    from dataclasses import replace

    from patches import layout_build_spec, runtime_targets
    from tools.rom_builder import BuildPlanError, BuildRequest, StaticHookSpec, plan_build

    target = runtime_targets.load_runtime_target("JK08A")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("JK08A")
    bundle = layout_build_spec.load_default_bundle()

    # 1. Duplicate static hook address between two active features fails closed.
    ct_hooks = list(spec.static_hooks_by_feature["can_telemetry"])
    dup_hook = StaticHookSpec(
        key="dup_collision",
        feature="can_telemetry",
        address=ct_hooks[0].address,
        stock_bytes=ct_hooks[0].stock_bytes,
        target_unit_key=ct_hooks[0].target_unit_key,
        target_offset=ct_hooks[0].target_offset,
        target_space=ct_hooks[0].target_space,
    )
    bad_static = replace(
        spec,
        static_hooks_by_feature={
            **spec.static_hooks_by_feature,
            "can_telemetry": (*ct_hooks, dup_hook),
        },
    )
    with pytest.raises(BuildPlanError, match="duplicate static hook"):
        plan_build(stock, bad_static, bundle, BuildRequest(features=("can_telemetry",)))

    # 2. Static hook colliding with an active chain hook address fails closed.
    startup_addr = spec.chain_hook_addresses["startup_initializer"][0]
    chain_clash = StaticHookSpec(
        key="chain_collision",
        feature="can_telemetry",
        address=startup_addr,
        stock_bytes=stock[startup_addr : startup_addr + 4],
        target_unit_key="can_wrappers",
        target_offset=0,
        target_space="flash",
    )
    bad_chain = replace(
        spec,
        static_hooks_by_feature={
            **spec.static_hooks_by_feature,
            "can_telemetry": (*ct_hooks, chain_clash),
        },
    )
    with pytest.raises(BuildPlanError, match="collides with"):
        plan_build(stock, bad_chain, bundle, BuildRequest(features=("can_telemetry",)))
