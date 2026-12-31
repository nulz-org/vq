"""Extract archetype SH-2E ELF .o templates and prove bit-for-bit relocation parity."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from romcore import rom_homology

from patches import (
    archetypes,
    can_telemetry,
    launch_control,
    live_tuning,
    map_switching,
    rom_address_profiles,
    rotational_idle,
    runtime_targets,
    target_symbols,
)
from patches.core import assembly as core_assembly
from tools import rom_builder
from tools.rom_builder import asm_prep, elf_parser, mailbox
from tools.sh_elf_run import verify_map_switching

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

    from patches.core import layout as core_layout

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


def _verify_feature_units(  # noqa: PLR0913
    *,
    label: str,
    rom: str,
    feature: str,
    units: Sequence[core_layout.AssemblyUnit],
    parsed: Mapping[str, core_assembly.ParsedSource],
    tracked: Mapping[str, bytes],
    symbols: Mapping[str, int],
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
    covered_ids: set[str],
    skip_keys: frozenset[str] = frozenset(),
) -> int:
    checked = 0
    for unit in units:
        if unit.key in skip_keys:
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
            unit, parsed[unit.key], build_dir, rom=rom, feature=feature
        )
        _assert_equal_blob(f"{label}.{unit.key}", relocated, assembled, unit.span.start)
        _assert_equal_blob(
            f"{label}.{unit.key}(tracked)", relocated, tracked[unit.key], unit.span.start
        )
        checked += 1
    return checked


def _verify_exact_7mfk(
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
    covered_ids: set[str],
) -> int:
    ms_layout = map_switching.load_layout()
    can_layout = can_telemetry.load_layout()
    lc_layout = launch_control.load_layout()
    ri_layout = rotational_idle.load_layout()
    batches: tuple[
        tuple[
            str,
            str,
            Sequence[core_layout.AssemblyUnit],
            Mapping[str, core_assembly.ParsedSource],
            Mapping[str, bytes],
            frozenset[str],
        ],
        ...,
    ] = (
        (
            "7mfk.map",
            "map_switching",
            ms_layout.assembly_units,
            map_switching.validate_assembly_sources(ms_layout),
            map_switching.load_payloads(ms_layout),
            frozenset(),
        ),
        (
            "7mfk.can",
            "can_telemetry",
            can_layout.assembly_units,
            can_telemetry.validate_assembly_sources(can_layout),
            can_telemetry.load_payloads(can_layout),
            frozenset({"tables"}),
        ),
        (
            "7mfk.lc",
            "launch_control",
            lc_layout.assembly_units,
            launch_control.validate_assembly_sources(lc_layout),
            launch_control.load_payloads(lc_layout),
            frozenset(),
        ),
        (
            "7mfk.ri",
            "rotational_idle",
            ri_layout.assembly_units,
            rotational_idle.validate_assembly_sources(ri_layout),
            rotational_idle.load_payloads(ri_layout),
            frozenset(),
        ),
    )
    checked = sum(
        _verify_feature_units(
            label=label,
            rom="JK08A",
            feature=feature,
            units=units,
            parsed=parsed,
            tracked=tracked,
            symbols=target_symbols.symbols_for_rom("JK08A", feature=feature),
            bundle=bundle,
            build_dir=build_dir,
            covered_ids=covered_ids,
            skip_keys=skip_keys,
        )
        for label, feature, units, parsed, tracked, skip_keys in batches
    )
    for lt_rom in ("JK08A", "1ME3B"):
        lt_layout = live_tuning.load_layout(lt_rom)
        checked += _verify_feature_units(
            label=f"{lt_rom}.lt",
            rom=lt_rom,
            feature="live_tuning",
            units=lt_layout.assembly_units,
            parsed=live_tuning.validate_assembly_sources(lt_layout),
            tracked=live_tuning.load_payloads(lt_layout),
            symbols={
                **target_symbols.symbols_for_rom(lt_rom, feature="live_tuning"),
                **lt_layout.hcan_symbols(),
            },
            bundle=bundle,
            build_dir=build_dir,
            covered_ids=covered_ids,
        )
    return checked


def _verify_bound_template(  # noqa: PLR0913
    *,
    label: str,
    rom: str,
    unit_key: str,
    source: str,
    source_text: str,
    start: int,
    span_size: int,
    symbols: Mapping[str, int],
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
    covered_ids: set[str],
) -> None:
    end = start + span_size
    unit = map_switching.AssemblyUnit(
        key=unit_key,
        source=source,
        span=map_switching.AddressRange(start, end, f"assembly.{unit_key}"),
        fill=0xFF,
        language="SuperH:BE:32:SH-2A",
        expected_sha256="0" * 64,
        instruction_count=0,
        data_bytes=0,
        code_regions=(),
    )
    bound = target_symbols.render_equ_header(rom, symbols=symbols) + "\n" + source_text
    parsed = core_assembly.parse_source_text(bound, source, start, end)
    tmpl = bundle.select(source, symbols)
    covered_ids.add(tmpl.template_id)
    relocated = rom_builder.relocate_template(
        tmpl, base_address=start, span_size=span_size, symbols=symbols
    )
    assembled = verify_map_switching.assemble_unit(
        unit, parsed, build_dir, source_text=bound, rom=rom
    )
    _assert_equal_blob(label, relocated, assembled, start)


def _verify_decoupled_sibling_variants(
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
    covered_ids: set[str],
) -> int:
    """Prove all SIBLING_HAS_* = 0 decoupled LC/RI templates match GNU sh-elf-as bit-for-bit."""
    checked = 0
    lc_layout = launch_control.load_layout()
    lc_base_syms = target_symbols.symbols_for_rom("JK08A", feature="launch_control")
    lc_no_ms = {
        **lc_base_syms,
        "SIBLING_HAS_MAP_SWITCHING": 0,
        "SIBLING_MS_SELECTOR_STATE": 0,
        "SIBLING_MS_LIMITER_COMMIT": 0,
        "SIBLING_CF_ROM_BASE": 0,
        "SIBLING_CF_RAM_BASE": 0,
        "SIBLING_CF_VALIDATE": 0,
        "SIBLING_CF_ACCEL": 0,
        "SIBLING_CF_STAT": 0,
        "NEXT_FEEDBACK_SERIALIZER": 0x000C5372,
        "NEXT_TACH_180": 0x000C577A,
        "NEXT_TACH_1F9": 0x000C5236,
    }
    for unit_key in ("feedback_arbiter", "live_adjust", "engine", "tach_wrappers"):
        unit = lc_layout.assembly_unit_by_key[unit_key]
        src_text = runtime_targets.resolve_patch_source(
            unit.source, feature_key="launch_control"
        ).read_text(encoding="utf-8")
        _verify_bound_template(
            label=f"7mfk.lc.no_ms.{unit_key}",
            rom="JK08A",
            unit_key=unit.key,
            source=unit.source,
            source_text=src_text,
            start=unit.span.start,
            span_size=unit.span.size,
            symbols=lc_no_ms,
            bundle=bundle,
            build_dir=build_dir,
            covered_ids=covered_ids,
        )
        checked += 1

    ri_layout = rotational_idle.load_layout()
    ri_base_syms = target_symbols.symbols_for_rom("JK08A", feature="rotational_idle")
    for has_lc, has_ms in ((0, 0), (0, 1), (1, 0)):
        ri_syms = {
            **ri_base_syms,
            "SIBLING_HAS_LAUNCH_CONTROL": has_lc,
            "SIBLING_HAS_MAP_SWITCHING": has_ms,
            "SIBLING_LC_STATE": ri_base_syms["SIBLING_LC_STATE"] if has_lc else 0,
            "SIBLING_MS_SELECTOR_STATE": ri_base_syms["SIBLING_MS_SELECTOR_STATE"] if has_ms else 0,
            "SIBLING_CF_RAM_BASE": ri_base_syms["SIBLING_CF_RAM_BASE"] if has_ms else 0,
            "NEXT_IGNITION_COMMAND": (
                ri_base_syms["NEXT_IGNITION_COMMAND"] if has_lc else 0x0002A892
            ),
            "NEXT_FEEDBACK_SERIALIZER": (
                ri_base_syms["NEXT_FEEDBACK_SERIALIZER"]
                if has_lc
                else (0x000D35E0 if has_ms else 0x000C5372)
            ),
        }
        unit_keys = (
            "ignition_feedback",
            *(("injector_cut",) if has_lc == 0 else ()),
            *(("wrappers", "engine") if has_ms == 0 else ()),
        )
        for unit_key in unit_keys:
            unit = ri_layout.assembly_unit_by_key[unit_key]
            src_text = runtime_targets.resolve_patch_source(
                unit.source, feature_key="rotational_idle"
            ).read_text(encoding="utf-8")
            _verify_bound_template(
                label=f"7mfk.ri.lc{has_lc}_ms{has_ms}.{unit_key}",
                rom="JK08A",
                unit_key=unit.key,
                source=unit.source,
                source_text=src_text,
                start=unit.span.start,
                span_size=0x200 if (unit_key == "wrappers" and has_ms == 0) else unit.span.size,
                symbols=ri_syms,
                bundle=bundle,
                build_dir=build_dir,
                covered_ids=covered_ids,
            )
            checked += 1

    # Prove cross-mode live-tuning-wrappers.s variants (7mfk standalone + 1ME3B layered).
    lt_src = runtime_targets.resolve_patch_source(
        "live-tuning-wrappers.s", feature_key="live_tuning"
    ).read_text(encoding="utf-8")
    lt_cases = (
        (
            "7mfk.lt.standalone",
            "JK08A",
            0x000DA300,
            0x500,
            {
                **target_symbols.symbols_for_rom("JK08A", feature="live_tuning"),
                "LT_STANDALONE_CAN": 1,
                "LT_HAS_EARLY_RAM_INIT": 0,
                "LT_HCAN1_INIT_STOCK": 0x000C338A,
                "LT_CTRL0_RX": 0x6FF0,
                "LT_CTRL0_TX": 0x6FE0,
                "LT_CRC16_ORG": 0x000DA760,
            },
        ),
        (
            "1ME3B.lt.layered",
            "1ME3B",
            0x00140500,
            0x300,
            {
                **target_symbols.symbols_for_rom("1ME3B", feature="live_tuning"),
                "LT_STANDALONE_CAN": 0,
                "LT_HAS_EARLY_RAM_INIT": 1,
                "LT_MAIN_STOCK": 0x00020D04,
                "CAN_CONFIG_ADDR": 0x0013DE00,
                "CAN_CONFIG_VALID_ORG": 0x0013D400,
                "CAN_CONTROL_POLL_ORG": 0x0013DE80,
                "CAN_CAPTURE_ORG": 0x0013D340,
                "CAN_COMPLETION_ORG": 0x0013D880,
                "CAN_STATE_RAM": 0xFFFF0D00,
                "LT_CRC16_ORG": 0x0013D4C0,
            },
        ),
    )
    for label, rom, start, span_size, syms in lt_cases:
        _verify_bound_template(
            label=label,
            rom=rom,
            unit_key="wrappers",
            source="live-tuning-wrappers.s",
            source_text=lt_src,
            start=start,
            span_size=span_size,
            symbols=syms,
            bundle=bundle,
            build_dir=build_dir,
            covered_ids=covered_ids,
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

        # 1. startup_wrapper with MS_STARTUP_USE_COLD_PR=1 and MS_STARTUP_HAS_CAN_RETURN_PC=1
        cf = profile.cruise_free
        if cf is None:
            raise verify_map_switching.VerificationError(f"{rom}: missing cruise_free profile")
        startup_start = cf.startup_wrapper.start
        startup_src = runtime_targets.resolve_patch_source(
            "map-switching-startup-wrapper.s", feature_key="map_switching"
        ).read_text(encoding="utf-8")
        _verify_bound_template(
            label=f"{rom}.synthetic.startup_wrapper",
            rom=rom,
            unit_key="startup_wrapper",
            source="map-switching-startup-wrapper.s",
            source_text=startup_src,
            start=startup_start,
            span_size=(cf.rom.start + 0x620) - startup_start,
            symbols=symbols,
            bundle=bundle,
            build_dir=build_dir,
            covered_ids=covered_ids,
        )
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


def _verify_no_mspe_startup_variants(
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
    covered_ids: set[str],
) -> int:
    """Prove all three MS_STARTUP_HAS_MSPE=0 startup_wrapper variants match GNU sh-elf-as."""
    images = rom_homology.load_images()
    startup_src = runtime_targets.resolve_patch_source(
        "map-switching-startup-wrapper.s", feature_key="map_switching"
    ).read_text(encoding="utf-8")
    cases: list[tuple[str, str, int, dict[str, int]]] = []

    # 1. 7MFK/JK08A (MS_STARTUP_USE_COLD_PR=0, MS_STARTUP_HAS_CAN_RETURN_PC=0, HAS_MSPE=0)
    jk08a_prof = rom_address_profiles.profile_for_rom("JK08A")
    if jk08a_prof.cruise_free is None:
        raise verify_map_switching.VerificationError("JK08A: missing cruise_free profile")
    cases.append(
        (
            "7mfk.no_mspe.startup_wrapper",
            "JK08A",
            jk08a_prof.cruise_free.startup_wrapper.start,
            target_symbols.symbols_for_rom("JK08A"),
        )
    )
    # 2. Relocated without CAN (USE_COLD_PR=1, HAS_CAN_RETURN_PC=0, HAS_MSPE=0)
    jk00c_prof = rom_address_profiles.profile_for_rom("JK00C")
    if jk00c_prof.cruise_free is None:
        raise verify_map_switching.VerificationError("JK00C: missing cruise_free profile")
    cases.append(
        (
            "JK00C.no_mspe.startup_wrapper",
            "JK00C",
            jk00c_prof.cruise_free.startup_wrapper.start,
            target_symbols.symbols_for_rom("JK00C"),
        )
    )
    # 3. Relocated with synthetic CAN (USE_COLD_PR=1, HAS_CAN_RETURN_PC=1, HAS_MSPE=0)
    synth_prof = _synthetic_can_profile("JK00C")
    if synth_prof.cruise_free is None:
        raise verify_map_switching.VerificationError("JK00C synth: missing cruise_free profile")
    alloc = mailbox.allocate_mailboxes(
        images["JK00C"].data,
        synth_prof.hcan1_mailbox_table,
        require_table_tx=True,
    )
    cases.append(
        (
            "JK00C.synthetic.no_mspe.startup_wrapper",
            "JK00C",
            synth_prof.cruise_free.startup_wrapper.start,
            target_symbols.symbols_for_profile(synth_prof, mailbox_allocation=alloc),
        )
    )

    checked = 0
    for label, rom, start, base_syms in cases:
        syms = {
            k: v
            for k, v in base_syms.items()
            if k not in {"EE_ROM_BASE", "EE_RAM_BASE", "EE_TELEMETRY_STATUS"}
        }
        syms["MS_STARTUP_HAS_MSPE"] = 0
        _verify_bound_template(
            label=label,
            rom=rom,
            unit_key="startup_wrapper",
            source="map-switching-startup-wrapper.s",
            source_text=startup_src,
            start=start,
            span_size=0x70,
            symbols=syms,
            bundle=bundle,
            build_dir=build_dir,
            covered_ids=covered_ids,
        )
        checked += 1
    return checked


def _verify_off_table_can_tx_variant(
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
    covered_ids: set[str],
) -> int:
    """Prove CAN_TX_OFF_TABLE_INIT=1 (ICC MB31 TX + MB0 RX) matches GNU sh-elf-as."""
    control_src = runtime_targets.resolve_patch_source(
        "can-telemetry-control.s", feature_key="can_telemetry"
    ).read_text(encoding="utf-8")
    jk08a_syms = dict(target_symbols.symbols_for_rom("JK08A", feature="can_telemetry"))
    jk08a_syms.update(
        mailbox.can_telemetry_symbols_for_registers(
            mailbox.bank_registers(mailbox.TXCR1_PROHIBITED_TX_MAILBOX),
            mailbox.bank_registers(0),
        )
    )
    jk08a_syms["CAN_TX_OFF_TABLE_INIT"] = 1
    _verify_bound_template(
        label="7mfk.icc_off_table_tx.control",
        rom="JK08A",
        unit_key="control",
        source="can-telemetry-control.s",
        source_text=control_src,
        start=jk08a_syms["CAN_HCAN1_INIT_ORG"],
        span_size=0x2A0,
        symbols=jk08a_syms,
        bundle=bundle,
        build_dir=build_dir,
        covered_ids=covered_ids,
    )
    return 1


def verify_relocation_equivalence(
    bundle: rom_builder.TemplateBundle,
    build_dir: Path,
) -> Mapping[str, int]:
    """Prove bit-for-bit equality between Python relocation and sh-elf-as across all 7 layouts."""
    covered_ids: set[str] = set()
    counts: dict[str, int] = {}
    counts["7mfk"] = _verify_exact_7mfk(bundle, build_dir, covered_ids)
    counts["decoupled_siblings"] = _verify_decoupled_sibling_variants(
        bundle, build_dir, covered_ids
    )
    for _layout_id, profile in sorted(rom_address_profiles.load_layout_registry().items()):
        if profile.is_canonical_7mfk:
            continue
        for rom in profile.roms:
            counts[rom] = _verify_relocated_rom(rom, bundle, build_dir, covered_ids)
    counts["synthetic_can"] = _verify_synthetic_can_variants(bundle, build_dir, covered_ids)
    counts["no_mspe_startup"] = _verify_no_mspe_startup_variants(bundle, build_dir, covered_ids)
    counts["icc_off_table_tx"] = _verify_off_table_can_tx_variant(bundle, build_dir, covered_ids)
    counts["disp4_u_e2e"] = _verify_disp4_u_end_to_end(build_dir)

    all_ids = {item.template_id for item in bundle.templates}
    uncovered = sorted(all_ids - covered_ids)
    if uncovered:
        raise verify_map_switching.VerificationError(
            f"archetype templates lack sh-elf-as bit-for-bit equivalence proof: {uncovered}"
        )
    return counts
