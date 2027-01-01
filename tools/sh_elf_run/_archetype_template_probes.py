"""Standalone SH-2E relocation probe checks for archetype template verification."""

from __future__ import annotations

from typing import TYPE_CHECKING

from patches import map_switching
from patches.core import assembly as core_assembly
from tools import rom_builder
from tools.rom_builder import asm_prep, elf_parser
from tools.sh_elf_run import verify_map_switching

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def verify_disp4_u_end_to_end(
    build_dir: Path,
    *,
    assemble_elf_object: Callable[[str, Path], bytes],
    assert_equal_blob: Callable[[str, bytes, bytes, int], None],
) -> int:
    """Prove disp4_u (scale 1/2/4 load+store) and R0 indexed exclusion via GNU sh-elf-as."""
    source = (
        ".org DISP4_TEST_ORG\n"
        "disp4_entry:\n"
        "mov.b @(OFF_B,r1),r0\n"
        "mov.b r0,@(OFF_B,r1)\n"
        "mov.w @(OFF_W,r2),r0\n"
        "mov.w r0,@(OFF_W,r2)\n"
        "mov.l @(OFF_L,r3),r4\n"
        "mov.l r5,@(OFF_L,r3)\n"
        "mov.l @(R0,R1),R2\n"
        "mov.b @(r0,r4),r0\n"
        "mov.w r0,@(R0,R5)\n"
        "rts\n"
        "nop\n"
    )
    base_addr = 0x000D5000
    symbols = {
        "DISP4_TEST_ORG": base_addr,
        "OFF_B": 0x0D,
        "OFF_W": 0x1A,
        "OFF_L": 0x38,
    }
    reloc_asm = asm_prep.prepare_relocatable_asm(
        source,
        org_offsets={"DISP4_TEST_ORG": 0x0},
        flags={},
        fill=0xFF,
    )
    elf_bytes = assemble_elf_object(reloc_asm, build_dir / "disp4_e2e.o")
    meta = elf_parser.TemplateMeta(
        template_id="selftest:disp4_u",
        feature="selftest",
        unit_key="disp4_u",
        source="disp4_u.s",
        source_sha256="0" * 64,
        flags={},
    )
    tmpl = elf_parser.extract_elf_template(elf_bytes, meta)
    if len(tmpl.relocations) != 6 or any(
        rel.kind is not rom_builder.RelocationKind.DISP4_U for rel in tmpl.relocations
    ):
        raise verify_map_switching.VerificationError(
            f"disp4_u self-test extracted unexpected relocations: {tmpl.relocations!r}"
        )
    relocated = rom_builder.relocate_template(
        tmpl,
        base_address=base_addr,
        span_size=0x20,
        symbols=symbols,
    )
    equ_prefix = "".join(f".equ {name}, 0x{val:X}\n" for name, val in symbols.items())
    direct_src = equ_prefix + source
    unit = map_switching.AssemblyUnit(
        key="disp4_u",
        source="disp4_u.s",
        span=map_switching.AddressRange(base_addr, base_addr + 0x20, "assembly.disp4_u"),
        fill=0xFF,
        language="SuperH:BE:32:SH-2A",
        expected_sha256="0" * 64,
        instruction_count=11,
        data_bytes=0,
        code_regions=(),
    )
    parsed = core_assembly.parse_source_text(direct_src, unit.source, base_addr, base_addr + 0x20)
    assembled = verify_map_switching.assemble_unit(
        unit, parsed, build_dir, source_text=direct_src, rom="JK08A"
    )
    assert_equal_blob("selftest.disp4_u", relocated, assembled, base_addr)
    return 1
