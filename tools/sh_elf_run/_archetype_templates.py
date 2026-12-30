"""Extract archetype SH-2E ELF .o templates and prove bit-for-bit relocation parity."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from romcore import rom_homology

from patches import (
    archetypes,
    can_telemetry,
    map_switching,
    rom_address_profiles,
    runtime_targets,
    target_symbols,
)
from patches.core import assembly as core_assembly
from tools import rom_builder
from tools.rom_builder import asm_prep, elf_parser, mailbox
from tools.sh_elf_run import verify_map_switching

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

__all__ = [
    "DONOR_REPRESENTATIVE_ROMS",
    "extract_all_archetype_templates",
    "verify_relocation_equivalence",
]

# Representative ROMs covering every registered code layout.
DONOR_REPRESENTATIVE_ROMS: tuple[str, ...] = tuple(
    profile.canonical_rom
    for _layout_id, profile in sorted(rom_address_profiles.load_layout_registry().items())
)


def _identity_constants(source_path: Path, source_text: str) -> dict[str, int]:
    constants: dict[str, int] = {}
    for lineno, raw_line in enumerate(source_text.splitlines(), 1):
        stripped = core_assembly.strip_comment(raw_line).strip()
        inc = core_assembly.INCLUDE_RE.fullmatch(stripped)
        if inc is not None:
            constants.update(core_assembly.header_symbols(inc.group("name"), source_path, lineno))
    return constants


def _assemble_elf_object(asm_text: str, obj_path: Path) -> bytes:
    verify_map_switching.run_command(
        [
            verify_map_switching.AS,
            "--big",
            "--isa=sh2e",
            "--fatal-warnings",
            "-o",
            obj_path,
            "-",
        ],
        input_text=asm_text,
    )
    return obj_path.read_bytes()


def extract_all_archetype_templates(build_dir: Path) -> rom_builder.TemplateBundle:
    """Assemble all archetype .s templates with undefined externals and extract ELF .o data."""
    templates: list[rom_builder.UnitTemplate] = []
    for spec in archetypes.ARCHETYPE_SPECS:
        source_path = runtime_targets.resolve_patch_source(spec.source, feature_key=spec.feature)
        source_text = source_path.read_text(encoding="utf-8")
        source_sha = runtime_targets.template_source_sha256(spec.source, feature_key=spec.feature)
        constants = _identity_constants(source_path, source_text)
        for flag_variant in spec.flag_variants:
            flag_map = dict(flag_variant)
            template_id = archetypes.archetype_template_id(spec, flag_map)
            reloc_asm = asm_prep.prepare_relocatable_asm(
                source_text,
                org_offsets=dict(spec.org_offsets),
                flags=flag_map,
                constant_defines=constants,
                fill=spec.fill,
            )
            obj_name = (
                template_id.replace(":", "_").replace("[", "_").replace("]", "").replace(",", "_")
            )
            elf_bytes = _assemble_elf_object(reloc_asm, build_dir / f"{obj_name}.o")
            meta = elf_parser.TemplateMeta(
                template_id=template_id,
                feature=spec.feature,
                unit_key=spec.unit_key,
                source=spec.source,
                source_sha256=source_sha,
                flags=flag_map,
                align=spec.align,
                fill=spec.fill,
            )
            templates.append(elf_parser.extract_elf_template(elf_bytes, meta))
    return rom_builder.TemplateBundle(
        schema_version=rom_builder.TEMPLATE_BUNDLE_SCHEMA_VERSION,
        templates=tuple(templates),
    )


def _first_diff(actual: bytes, expected: bytes) -> int:
    for idx, (lhs, rhs) in enumerate(zip(actual, expected, strict=False)):
        if lhs != rhs:
            return idx
    return min(len(actual), len(expected))


def _assert_equal_blob(
    label: str,
    relocated: bytes,
    assembled: bytes,
    base_address: int,
) -> None:
    if relocated != assembled:
        diff = _first_diff(relocated, assembled)
        raise verify_map_switching.VerificationError(
            f"{label}: Python relocation differs from sh-elf-as at "
            f"{base_address + diff:#010x} (len {len(relocated)} vs {len(assembled)})"
        )


def _verify_exact_7mfk(
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
    covered_ids: set[str],
) -> int:
    symbols = target_symbols.symbols_for_rom("JK08A")
    checked = 0

    ms_layout = map_switching.load_layout()
    ms_parsed = map_switching.validate_assembly_sources(ms_layout)
    ms_tracked = map_switching.load_payloads(ms_layout)
    for unit in ms_layout.assembly_units:
        tmpl = bundle.select(unit.source, symbols)
        covered_ids.add(tmpl.template_id)
        relocated = rom_builder.relocate_template(
            tmpl,
            base_address=unit.span.start,
            span_size=unit.span.size,
            symbols=symbols,
        )
        assembled = verify_map_switching.assemble_unit(
            unit, ms_parsed[unit.key], build_dir, rom="JK08A"
        )
        _assert_equal_blob(f"7mfk.map.{unit.key}", relocated, assembled, unit.span.start)
        _assert_equal_blob(
            f"7mfk.map.{unit.key}(tracked)", relocated, ms_tracked[unit.key], unit.span.start
        )
        checked += 1

    can_layout = can_telemetry.load_layout()
    can_parsed = can_telemetry.validate_assembly_sources(can_layout)
    can_tracked = can_telemetry.load_payloads(can_layout)
    for unit in can_layout.assembly_units:
        if unit.key == "tables":
            continue
        tmpl = bundle.select(unit.source, symbols)
        covered_ids.add(tmpl.template_id)
        relocated = rom_builder.relocate_template(
            tmpl,
            base_address=unit.span.start,
            span_size=unit.span.size,
            symbols=symbols,
        )
        assembled = verify_map_switching.assemble_unit(
            unit, can_parsed[unit.key], build_dir, rom="JK08A"
        )
        _assert_equal_blob(f"7mfk.can.{unit.key}", relocated, assembled, unit.span.start)
        _assert_equal_blob(
            f"7mfk.can.{unit.key}(tracked)", relocated, can_tracked[unit.key], unit.span.start
        )
        checked += 1
    return checked


def _verify_relocated_rom(
    rom: str,
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
    covered_ids: set[str],
) -> int:
    target = runtime_targets.project_relocated_target(rom, bundle=bundle)
    symbols = target_symbols.symbols_for_rom(rom)
    ms_parsed = map_switching.validate_assembly_sources(target.map_layout)
    checked = 0
    for unit in target.map_layout.assembly_units:
        tmpl = bundle.select(unit.source, symbols)
        covered_ids.add(tmpl.template_id)
        relocated = target.map_payloads[unit.key]
        assembled = verify_map_switching.assemble_unit(
            unit,
            ms_parsed[unit.key],
            build_dir,
            source_text=target.map_layout.source_text_by_unit[unit.key],
            rom=rom,
        )
        _assert_equal_blob(f"{rom}.map.{unit.key}", relocated, assembled, unit.span.start)
        checked += 1
    return checked


def _synthetic_can_profile(rom: str) -> rom_address_profiles.AddressProfile:
    base = rom_address_profiles.profile_for_rom(rom)
    fake_can_hooks = tuple(
        rom_address_profiles.HookBinding(
            key=key,
            address=0x00010000 + idx * 4,
            stock=0x00020000 + idx * 4,
            base=0x00030000 + idx * 4,
            replacement=0x00040000 + idx * 4,
        )
        for idx, key in enumerate(sorted(rom_address_profiles.CAN_HOOK_KEYS))
    )
    fake_can_symbols = tuple(
        (
            key,
            26
            if key == "mailbox_index"
            else 0x0400
            if key == "mailbox_mask"
            else 0xFFFF1000 + idx * 4,
        )
        for idx, key in enumerate(
            sorted(
                rom_address_profiles.expected_can_symbol_keys(
                    base.cvtc_model, base.telemetry_completion
                )
            )
        )
    )
    return replace(
        base,
        capabilities=replace(base.capabilities, can_telemetry=True),
        can_hooks=fake_can_hooks,
        can_symbols=fake_can_symbols,
    )


def _verify_synthetic_can_variants(
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
    covered_ids: set[str],
) -> int:
    """Prove same-bank and cross-bank relocated CAN & startup-with-CAN .if variants match GAS."""
    images = rom_homology.load_images()
    checked = 0
    # JK00C (SH7058 same-bank TX=26/RX=31), 1ME3B (SH7059 same-bank TX=26/RX=22),
    # and JU66B (SH7059 cross-bank TX=15 Bank 0 0xFFFFD822/0xFFFFD832,
    # RX=31 Bank 1 0xFFFFD840/0xFFFFD850).
    for rom in ("JK00C", "1ME3B", "JU66B"):
        profile = _synthetic_can_profile(rom)
        alloc = mailbox.allocate_mailboxes(
            images[rom].data,
            profile.hcan1_mailbox_table,
            require_table_tx=True,
        )
        if rom == "JU66B" and (
            alloc.tx_mailbox != 15
            or alloc.rx_mailbox != 31
            or alloc.tx_regs.txpr != 0xFFFFD822
            or alloc.tx_regs.txack != 0xFFFFD832
            or alloc.rx_regs.rxpr != 0xFFFFD840
            or alloc.rx_regs.mbimr != 0xFFFFD850
        ):
            raise verify_map_switching.VerificationError(
                f"JU66B cross-bank allocation unexpected: "
                f"tx={alloc.tx_mailbox} rx={alloc.rx_mailbox}"
            )
        symbols = target_symbols.symbols_for_profile(profile, mailbox_allocation=alloc)
        equ_header = target_symbols.render_equ_header(rom, symbols=symbols)

        # 1. startup_wrapper with MS_STARTUP_USE_COLD_PR=1 and MS_STARTUP_HAS_CAN_RETURN_PC=1
        cf = profile.cruise_free
        if cf is None:
            raise verify_map_switching.VerificationError(f"{rom}: missing cruise_free profile")
        startup_start = cf.startup_wrapper.start
        startup_end = cf.rom.start + 0x620
        startup_src = runtime_targets.resolve_patch_source(
            "map-switching-startup-wrapper.s", feature_key="map_switching"
        ).read_text(encoding="utf-8")
        startup_unit = map_switching.AssemblyUnit(
            key="startup_wrapper",
            source="map-switching-startup-wrapper.s",
            span=map_switching.AddressRange(startup_start, startup_end, "assembly.startup_wrapper"),
            fill=0xFF,
            language="SuperH:BE:32:SH-2A",
            expected_sha256="0" * 64,
            instruction_count=0,
            data_bytes=0,
            code_regions=("startup_wrapper",),
        )
        startup_bound = equ_header + "\n" + startup_src
        startup_parsed = core_assembly.parse_source_text(
            startup_bound, startup_unit.source, startup_start, startup_end
        )
        tmpl = bundle.select(startup_unit.source, symbols)
        covered_ids.add(tmpl.template_id)
        relocated = rom_builder.relocate_template(
            tmpl,
            base_address=startup_start,
            span_size=startup_unit.span.size,
            symbols=symbols,
        )
        assembled = verify_map_switching.assemble_unit(
            startup_unit, startup_parsed, build_dir, source_text=startup_bound, rom=rom
        )
        _assert_equal_blob(f"{rom}.synthetic.startup_wrapper", relocated, assembled, startup_start)
        checked += 1

        # 2. Full _project_can + relocate_unit_payloads path (all 5 SH-2E units + tables)
        can_layout = runtime_targets.project_can_layout(profile, "0" * 64, mailbox_allocation=alloc)
        can_relocated = runtime_targets.relocate_unit_payloads(
            can_layout.assembly_units,
            symbols=symbols,
            bundle=bundle,
            profile=profile,
        )
        can_parsed = can_telemetry.validate_assembly_sources(can_layout)
        for unit in can_layout.assembly_units:
            if unit.key != "tables":
                covered_ids.add(bundle.select(unit.source, symbols).template_id)
            assembled = verify_map_switching.assemble_unit(
                unit,
                can_parsed[unit.key],
                build_dir,
                source_text=can_layout.source_text_by_unit[unit.key],
                rom=rom,
            )
            _assert_equal_blob(
                f"{rom}.synthetic.can.{unit.key}",
                can_relocated[unit.key],
                assembled,
                unit.span.start,
            )
            checked += 1
    return checked


def _verify_disp4_u_end_to_end(build_dir: Path) -> int:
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
    elf_bytes = _assemble_elf_object(reloc_asm, build_dir / "disp4_e2e.o")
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
    _assert_equal_blob("selftest.disp4_u", relocated, assembled, base_addr)
    return 1


def verify_relocation_equivalence(
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
) -> Mapping[str, int]:
    """Prove bit-for-bit equality between Python relocation and sh-elf-as across all 7 layouts."""
    covered_ids: set[str] = set()
    counts: dict[str, int] = {}
    counts["7mfk"] = _verify_exact_7mfk(bundle, build_dir, covered_ids)
    for _layout_id, profile in sorted(rom_address_profiles.load_layout_registry().items()):
        if profile.is_canonical_7mfk:
            continue
        for rom in profile.roms:
            counts[rom] = _verify_relocated_rom(rom, bundle, build_dir, covered_ids)
    counts["synthetic_can"] = _verify_synthetic_can_variants(bundle, build_dir, covered_ids)
    counts["disp4_u_e2e"] = _verify_disp4_u_end_to_end(build_dir)

    all_ids = {item.template_id for item in bundle.templates}
    uncovered = sorted(all_ids - covered_ids)
    if uncovered:
        raise verify_map_switching.VerificationError(
            f"archetype templates lack sh-elf-as bit-for-bit equivalence proof: {uncovered}"
        )
    return counts
