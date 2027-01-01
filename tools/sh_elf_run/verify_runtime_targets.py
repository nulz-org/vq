"""Execute every relocated runtime target with GNU SH-2E tools."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Literal, TypedDict

from patches import can_telemetry, map_switching, rom_address_profiles, runtime_targets
from tools.mapkit import vq37_native_fuel_cut
from tools.sh_elf_run import verify_can_telemetry as can_verifier
from tools.sh_elf_run import verify_map_switching as base_verifier
from tools.sh_elf_run._harness_bindings import (
    write_can_bindings_header,
    write_map_bindings_header,
)
from tools.sh_elf_run._verify_runtime_targets_fixture import (
    DUAL_BANK_MMIO_BASE,
    DUAL_BANK_MMIO_SIZE,
    FEEDBACK_SERIALIZER_PREFIX,
    POP_PR_RETURN_STUB,
    RETURN_ONE_STUB,
    RETURN_STUB,
    RTE_STUB,
    SH7059_DUAL_BANK_MMIO_SIZE,
    SIMULATOR_MEMORY_ENV_KEYS,
    StageAssembleRequest,
    VerificationError,
    _assemble_stage,
    _build_dynamic_fixture,
    _build_invoke_objects,
    _build_p3_map_fixture,
    _build_rom_object,
    _compose_and_lock,
    _feedback_serializer_stub,
    _first_difference,
    _install_stock_stubs,
    _marker_cases,
    _render_harness,
    _require_coherent_snapshot_hook,
    _simulator_env,
    _write_p3_bindings_header,
)
from tools.sh_elf_run._verify_runtime_targets_measure import (
    CanMeasureContext,
    MapMeasureContext,
    _can_omissions,
    _measure_can_telemetry,
    _measure_map_switching,
    _require_stock_warm_trace,
    _stock_warm_binding,
)
from tools.sh_elf_run.elf_storage_layout import ELFStorageError, require_separate_storage

TOOL_DIR = Path(__file__).resolve().parent
ROOT = TOOL_DIR.parents[1]

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from patches.core import assembly as core_assembly

__all__ = [
    "DEEP_GATE_LAYOUTS",
    "DUAL_BANK_MMIO_BASE",
    "DUAL_BANK_MMIO_SIZE",
    "FEEDBACK_SERIALIZER_PREFIX",
    "POP_PR_RETURN_STUB",
    "RETURN_ONE_STUB",
    "RETURN_STUB",
    "ROOT",
    "RTE_STUB",
    "SH7059_DUAL_BANK_MMIO_SIZE",
    "SIMULATOR_MEMORY_ENV_KEYS",
    "TOOL_DIR",
    "GateTier",
    "RuntimeTargetResult",
    "TierSelection",
    "VerificationError",
    "_assemble_stage",
    "_build_dynamic_fixture",
    "_build_invoke_objects",
    "_build_p3_map_fixture",
    "_build_rom_object",
    "_can_omissions",
    "_compile_and_run",
    "_compose_and_lock",
    "_feedback_serializer_stub",
    "_first_difference",
    "_install_stock_stubs",
    "_marker_cases",
    "_measure_can_telemetry",
    "_measure_map_switching",
    "_render_harness",
    "_require_coherent_snapshot_hook",
    "_require_stock_warm_trace",
    "_run_harnesses",
    "_simulator_env",
    "_stock_warm_binding",
    "_write_p3_bindings_header",
    "base_verifier",
    "can_verifier",
    "main",
    "runtime_targets",
    "tier_for_layout",
    "verify",
    "verify_target",
    "vq37_native_fuel_cut",
]

GateTier = Literal["deep", "smoke"]
TierSelection = Literal["auto", "deep", "smoke"]

# Archetype exemplars that execute full negative-coverage sweeps, IRQ, and
# SH7059 RAM-test simulator checks in the Deep Gate tier; remaining layouts run
# the Layout Smoke/Hook Gate (static verification + positive PC-traced smoke).
DEEP_GATE_LAYOUTS: frozenset[str] = frozenset(
    {
        "7mfk",
        "jk00d",
        "1nh0c",
        "jk78c",
        "1nd",
        "1me3b",
        "6ge0c",
    }
)


class RuntimeTargetResult(TypedDict):
    rom: str
    layout_id: str
    tier: GateTier
    instructions: int
    dynamic_cases: int
    lines: tuple[str, ...]


def tier_for_layout(layout_id: str) -> GateTier:
    """Return ``deep`` for archetype exemplars and ``smoke`` for remaining layouts."""
    return "deep" if layout_id.lower() in DEEP_GATE_LAYOUTS else "smoke"


def _profile_for_target(
    target: runtime_targets.RuntimeTarget,
) -> rom_address_profiles.AddressProfile | None:
    layout_id = getattr(target, "layout_id", None)
    if isinstance(layout_id, str) and layout_id:
        return rom_address_profiles.load_layout_registry().get(layout_id.lower())
    rom = getattr(target, "rom", None)
    if isinstance(rom, str) and rom:
        return rom_address_profiles.load_registry().get(rom.upper())
    return None


def _is_measured_target(target: runtime_targets.RuntimeTarget) -> bool:
    profile = _profile_for_target(target)
    return profile is not None and not profile.is_canonical_7mfk


def _non_canonical_layout_roms() -> tuple[str, ...]:
    """Return one canonical ROM per non-canonical ``code_layout_id``."""
    return tuple(
        rom_address_profiles.profile_for_layout(layout_id).canonical_rom
        for layout_id in runtime_targets.NON_CANONICAL_LAYOUTS
    )


def _map_harness_archetype(
    profile: rom_address_profiles.AddressProfile,
) -> tuple[tuple[str, ...], str]:
    defines: list[str] = []
    if profile.cvtc_model == "single_exhaust":
        marker = (
            "VQ_SH_ELF_MAP_SWITCHING status=PASS cases=132 selector=18 "
            "adapters=91 limiter=14 feedback=9 feedback_invocations=17 "
            "entries=12"
        )
    elif profile.has_dual_cvtc:
        defines.append("ARCH_CVTC_DUAL")
        marker = (
            "VQ_SH_ELF_MAP_SWITCHING status=PASS cases=140 selector=18 "
            "adapters=99 limiter=14 feedback=9 feedback_invocations=17 "
            "entries=13"
        )
    elif profile.cvtc_model == "single_exhaust":
        marker = (
            "VQ_SH_ELF_MAP_SWITCHING status=PASS cases=132 selector=18 "
            "adapters=91 limiter=14 feedback=9 feedback_invocations=17 "
            "entries=12"
        )
    elif profile.is_vq37:
        defines.append("ARCH_CVTC_VVEL_INTAKE")
        if profile.has_ignition_state_surfaces:
            defines.append("ARCH_IGN_STATE")
        if profile.has_gated_ignition:
            defines.append("ARCH_IGN_GATED")
        if profile.has_ignition_state_surfaces and profile.has_gated_ignition:
            marker = (
                "VQ_SH_ELF_MAP_SWITCHING status=PASS cases=197 selector=18 "
                "adapters=136 limiter=14 native_fuel=20 feedback=9 "
                "feedback_invocations=17 entries=14"
            )
        elif profile.has_ignition_state_surfaces:
            marker = (
                "VQ_SH_ELF_MAP_SWITCHING status=PASS cases=195 selector=18 "
                "adapters=134 limiter=14 native_fuel=20 feedback=9 "
                "feedback_invocations=17 entries=14"
            )
        else:
            marker = (
                "VQ_SH_ELF_MAP_SWITCHING status=PASS cases=168 selector=18 "
                "adapters=107 limiter=14 native_fuel=20 feedback=9 "
                "feedback_invocations=17 entries=13"
            )
    else:
        raise VerificationError(
            f"{profile.rom}: unsupported map harness archetype "
            f"({profile.cvtc_model!r}, {profile.ignition_coordinator!r})"
        )
    return tuple(defines), marker


def _validate_measured_map_inputs(
    target: runtime_targets.RuntimeTarget,
    source: Path,
    map_parsed: Mapping[str, core_assembly.ParsedSource] | None,
    fixture: bytes | bytearray | None,
    composed_image: bytes | bytearray | None,
) -> str:
    if map_parsed is None or fixture is None or composed_image is None:
        raise VerificationError(
            f"{target.rom} map coverage requires typed/composed/fixture context"
        )
    if len(fixture) != len(target.stock_image.data):
        raise VerificationError(f"{target.rom} map fixture extent differs from the owned image")
    try:
        base_verifier.require_map_fixture_bindings(
            fixture, composed_image, map_parsed, target.map_layout
        )
    except base_verifier.VerificationError as error:
        raise VerificationError(f"{target.rom} map binding: {error}") from error
    return source.read_text(encoding="utf-8")


def _compile_and_run(  # noqa: PLR0913, PLR0917
    target: runtime_targets.RuntimeTarget,
    name: str,
    source: Path,
    rom_object: Path,
    objects: Sequence[Path],
    build_dir: Path,
    marker: str,
    defines: Sequence[str] = (),
    *,
    map_parsed: Mapping[str, core_assembly.ParsedSource] | None = None,
    can_parsed: Mapping[str, core_assembly.ParsedSource] | None = None,
    fixture: bytes | bytearray | None = None,
    composed_image: bytes | bytearray | None = None,
    dual_bank_mmio: bool = False,
    run_negatives: bool = True,
) -> str:
    profile = _profile_for_target(target)
    measured_target = profile is not None and not profile.is_canonical_7mfk
    measured = measured_target and name == "map-switching"
    source_snapshot = (
        _validate_measured_map_inputs(target, source, map_parsed, fixture, composed_image)
        if measured
        else None
    )
    output = build_dir / f"{target.rom.lower()}-{name}.elf"
    driver_text_base = max(
        base_verifier.DRIVER_TEXT_BASE,
        len(target.stock_image.data) + 0x10000,
    )
    command: list[str | Path] = [
        base_verifier.GCC,
        "-m2e",
        "-mb",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I",
        can_verifier.HARNESS_INCLUDE_DIR,
        "-I",
        build_dir,
    ]
    command.extend(f"-D{define}" if "=" in define else f"-D{define}=1" for define in defines)
    command.extend(
        [
            f"-Wl,-Ttext-segment={driver_text_base:#x}",
            "-Wl,--section-start=.rom=0",
            "-o",
            output,
            source,
            *objects,
            rom_object,
        ]
    )
    base_verifier.run_command(command, timeout=120)
    sim_layout = "sh7059-mmio" if (profile is not None and profile.is_sh7059) else "sh7058-mmio"
    dual_mmio_size = (
        SH7059_DUAL_BANK_MMIO_SIZE if sim_layout == "sh7059-mmio" else DUAL_BANK_MMIO_SIZE
    )
    storage_regions: tuple[tuple[int, int], ...] = (
        (
            (base_verifier.TEST_RAM_BASE, 65536),
            (base_verifier.M95320_BASE, base_verifier.M95320_SIZE),
            (DUAL_BANK_MMIO_BASE, dual_mmio_size),
        )
        if dual_bank_mmio
        else ((base_verifier.TEST_RAM_BASE, 65536),)
    )
    try:
        require_separate_storage(output, storage_regions)
    except (ELFStorageError, OSError) as error:
        raise VerificationError(f"{target.rom}.{name}: ELF storage separation: {error}") from error
    if name == "can-telemetry" and measured_target:
        if can_parsed is None or fixture is None or composed_image is None:
            raise VerificationError(
                f"{target.rom} telemetry coverage requires typed/composed/fixture context"
            )
        return _measure_can_telemetry(
            CanMeasureContext(
                target=target,
                source=source,
                command=command,
                invoke=objects[0],
                elf=output,
                fixture=fixture,
                composed=composed_image,
                parsed=can_parsed,
                build_dir=build_dir,
                marker=marker,
                run_negatives=run_negatives,
            )
        )
    if not measured:
        result = base_verifier.run_command(
            [base_verifier.RUN, f"--memory-region={base_verifier.TEST_RAM_BASE:#x},64k", output],
            timeout=180,
            env=_simulator_env(os.environ),
        )
        if marker not in result.stdout:
            raise VerificationError(
                f"{target.rom}.{name}: zero exit without exact PASS marker"
                + (f"\n{result.stdout.rstrip()}" if result.stdout else "")
            )
        return result.stdout.strip()
    if map_parsed is None or fixture is None or composed_image is None or source_snapshot is None:
        raise VerificationError(
            f"{target.rom} map coverage requires typed/composed/fixture context"
        )
    return _measure_map_switching(
        MapMeasureContext(
            target=target,
            source=source,
            source_snapshot=source_snapshot,
            command=command,
            objects=objects,
            output=output,
            fixture=fixture,
            composed_image=composed_image,
            map_parsed=map_parsed,
            build_dir=build_dir,
            marker=marker,
            dual_bank_mmio=dual_bank_mmio,
            sim_layout=sim_layout,
            dual_mmio_size=dual_mmio_size,
            storage_regions=storage_regions,
            run_negatives=run_negatives,
        )
    )


def _map_harness_config(
    target: runtime_targets.RuntimeTarget,
    composed_image: bytes | bytearray,
    map_image: bytes | bytearray | None,
    build_dir: Path,
) -> tuple[str, tuple[str, ...], bool]:
    profile = _profile_for_target(target)
    if profile is None:
        raise VerificationError(f"{target.rom}: no registered address profile")
    map_defines, map_marker = _map_harness_archetype(profile)
    if not profile.is_canonical_7mfk:
        map_marker = "VQ_SH_ELF_MAP_SWITCHING status=PASS "
        map_defines += ("VERIFY_SELECTOR_FEEDBACK_GUARDS",)
    map_header = write_map_bindings_header(target, build_dir)
    map_defines += (f'ARCH_BINDINGS_HEADER="{map_header}"',)
    has_p3 = (
        getattr(target.map_layout, "cruise_free", None) is not None
        and getattr(target.map_layout, "eeprom_persistence", None) is not None
    )
    if has_p3:
        warm_binding = _stock_warm_binding(target, composed_image, map_image=map_image)
        header_name = _write_p3_bindings_header(target, build_dir, warm_binding=warm_binding)
        map_defines += (
            "VERIFY_CRUISE_FREE",
            "VERIFY_EEPROM_PERSISTENCE",
            "ARCH_DUAL_BANK_MMIO",
            f'P3_BINDINGS_HEADER="{header_name}"',
        )
    return map_marker, map_defines, has_p3


def _run_can_harness(  # noqa: PLR0913
    target: runtime_targets.RuntimeTarget,
    fixture: bytes,
    rom_object: Path,
    objects: tuple[Path, Path],
    build_dir: Path,
    *,
    can_parsed: Mapping[str, core_assembly.ParsedSource] | None,
    composed_image: bytes,
    run_negatives: bool = True,
) -> str:
    telemetry_layout = target.telemetry_layout
    if telemetry_layout is None:
        raise VerificationError(f"{target.rom}: missing telemetry layout")
    profile = _profile_for_target(target)
    if profile is None:
        raise VerificationError(f"{target.rom}: no registered address profile")
    measured = not profile.is_canonical_7mfk
    can_source = _render_harness(target, "can_telemetry_harness.c", build_dir)
    can_header = write_can_bindings_header(target, build_dir, profile=profile)
    can_defines: tuple[str, ...] = (f'ARCH_BINDINGS_HEADER="{can_header}"',)
    can_output = _compile_and_run(
        target,
        "can-telemetry",
        can_source,
        rom_object,
        objects,
        build_dir,
        "VQ_SH_ELF_CAN_TELEMETRY status=PASS ",
        defines=can_defines,
        can_parsed=can_parsed,
        fixture=fixture,
        composed_image=composed_image,
        run_negatives=run_negatives,
    )
    if (
        measured
        and f"VQ_SH_ELF_RUNTIME_CAN_COVERAGE status=PASS rom={target.rom} " not in can_output
    ):
        raise VerificationError(f"{target.rom} telemetry lacks its measured coverage terminal")
    return can_output


def _run_harnesses(  # noqa: PLR0913
    target: runtime_targets.RuntimeTarget,
    fixture: bytes,
    build_dir: Path,
    *,
    map_parsed: Mapping[str, core_assembly.ParsedSource],
    composed_image: bytes,
    map_image: bytes | None = None,
    can_parsed: Mapping[str, core_assembly.ParsedSource] | None = None,
    map_fixture: bytes | None = None,
    run_negatives: bool = True,
) -> tuple[str, ...]:
    if map_fixture is None:
        map_fixture = fixture
    rom_object = _build_rom_object(target.rom, fixture, build_dir)
    map_rom_object = (
        rom_object
        if map_fixture is fixture
        else _build_rom_object(f"{target.rom}-map", map_fixture, build_dir)
    )
    invoke, exception = _build_invoke_objects(build_dir)
    map_source = _render_harness(target, "map_switching_harness.c", build_dir)
    map_marker, map_defines, has_p3 = _map_harness_config(
        target, composed_image, map_image, build_dir
    )
    markers = [
        _compile_and_run(
            target,
            "map-switching",
            map_source,
            map_rom_object if has_p3 else rom_object,
            (invoke,),
            build_dir,
            map_marker,
            defines=map_defines,
            map_parsed=map_parsed,
            fixture=map_fixture if has_p3 else fixture,
            composed_image=composed_image,
            dual_bank_mmio=has_p3,
            run_negatives=run_negatives,
        )
    ]
    if has_p3:
        for required_marker in (
            "VQ_SH_ELF_MAP_SWITCHING_CRUISE_FREE status=PASS ",
            "VQ_SH_ELF_MAP_SWITCHING_EEPROM status=PASS ",
            "VQ_SH_ELF_MAP_SWITCHING_WARM status=PASS ",
        ):
            if required_marker not in markers[0]:
                raise VerificationError(f"{target.rom} map lacks {required_marker.strip()}")
    if (
        _is_measured_target(target)
        and f"VQ_SH_ELF_RUNTIME_MAP_COVERAGE status=PASS rom={target.rom} " not in markers[0]
    ):
        raise VerificationError(f"{target.rom} map lacks its measured coverage terminal")
    if target.telemetry_layout is None:
        return tuple(markers)
    markers.append(
        _run_can_harness(
            target,
            fixture,
            rom_object,
            (invoke, exception),
            build_dir,
            can_parsed=can_parsed,
            composed_image=composed_image,
            run_negatives=run_negatives,
        )
    )
    return tuple(markers)


def _run_extra_target_checks(
    target: runtime_targets.RuntimeTarget,
    profile: rom_address_profiles.AddressProfile,
    *,
    effective_tier: GateTier,
    images: tuple[bytes, bytes, bytes],
    build_dir: Path,
) -> tuple[str, ...]:
    fixture, map_fixture, composed_data = images
    extra: list[str] = []
    if profile.has_fused_ignition:
        from tools.sh_elf_run import verify_ignition_consumers  # noqa: PLC0415

        if target.layout_id in verify_ignition_consumers.STOCK_SOURCES_BY_LAYOUT:
            if effective_tier == "deep":
                extra.append(str(verify_ignition_consumers.verify(target, fixture, build_dir)))
            else:
                declared = verify_ignition_consumers.declaration(target)
                recon_dir = build_dir / "ignition-consumers-static"
                recon_dir.mkdir(exist_ok=True)
                verify_ignition_consumers.require_reconstruction(
                    declared,
                    bytes(target.stock_image.data),
                    recon_dir,
                    verify_ignition_consumers.TOOL_DIR / declared["source"],
                )
                extra.append(
                    f"VQ_SH_ELF_IGNITION_LITERAL_CONSUMERS_STATIC status=PASS "
                    f"rom={target.rom} layout={target.layout_id} "
                    f"windows={len(declared['windows'])}"
                )
    if profile.sh7059_ram_test_audited:
        from tools.sh_elf_run import verify_sh7059_ram_test  # noqa: PLC0415

        if effective_tier == "deep" and target.layout_id in verify_sh7059_ram_test.SPECS_BY_LAYOUT:
            extra.append(
                str(verify_sh7059_ram_test.verify(target, map_fixture, composed_data, build_dir))
            )
        else:
            extra.append(
                str(verify_sh7059_ram_test.verify_static(target, map_fixture, composed_data))
            )
    return tuple(extra)


def verify_target(
    rom: str,
    *,
    verbose: bool = False,
    emit: bool = True,
    tier: TierSelection = "auto",
) -> RuntimeTargetResult:
    target = runtime_targets.load_runtime_target(rom)
    effective_tier: GateTier = tier_for_layout(target.layout_id) if tier == "auto" else tier
    run_negatives = effective_tier == "deep"
    map_parsed = map_switching.validate_assembly_sources(target.map_layout)
    can_parsed = (
        can_telemetry.validate_assembly_sources(target.telemetry_layout)
        if target.telemetry_layout is not None
        else None
    )
    lines: list[str] = []
    with tempfile.TemporaryDirectory(prefix=f"vq-sh-elf-{target.rom.lower()}-") as directory:
        build_dir = Path(directory)
        map_blobs = _assemble_stage(
            StageAssembleRequest(
                label="map",
                layout=target.map_layout,
                parsed_by_unit=map_parsed,
                tracked=target.map_payloads,
                build_dir=build_dir,
                verbose=verbose,
                lines=lines,
            )
        )
        can_blobs = (
            _assemble_stage(
                StageAssembleRequest(
                    label="telemetry",
                    layout=target.telemetry_layout,
                    parsed_by_unit=can_parsed,
                    tracked=target.telemetry_payloads,
                    build_dir=build_dir,
                    verbose=verbose,
                    lines=lines,
                )
            )
            if target.telemetry_layout is not None and can_parsed is not None
            else {}
        )
        map_audit = map_switching.validate_instruction_semantics(
            target.map_layout, map_parsed, map_blobs
        )
        can_audit = (
            can_telemetry.validate_instruction_semantics(
                target.telemetry_layout, can_parsed, can_blobs
            )
            if target.telemetry_layout is not None and can_parsed is not None
            else None
        )
        map_composition, composition = _compose_and_lock(target, map_blobs, can_blobs)
        _require_coherent_snapshot_hook(target, composition)
        (
            fixture,
            map_relocated,
            can_relocated,
            differentiated,
            stubs,
        ) = _build_dynamic_fixture(
            target,
            composition,
            map_parsed,
            can_parsed,
        )
        map_fixture, _, _ = _build_p3_map_fixture(target, composition)
        markers = _run_harnesses(
            target,
            fixture,
            build_dir,
            map_parsed=map_parsed,
            can_parsed=can_parsed,
            composed_image=composition.data,
            map_image=map_composition.data,
            map_fixture=map_fixture,
            run_negatives=run_negatives,
        )
        profile = rom_address_profiles.profile_for_rom(target.rom)
        markers = (
            *markers,
            *_run_extra_target_checks(
                target,
                profile,
                effective_tier=effective_tier,
                images=(fixture, map_fixture, composition.data),
                build_dir=build_dir,
            ),
        )
    lines.extend(markers)
    instructions = int(map_audit.instructions) + (
        0 if can_audit is None else int(can_audit.instructions)
    )
    dynamic_cases = sum(_marker_cases(marker) for marker in markers if "cases=" in marker)
    lines.append(
        f"VQ_SH_ELF_RUNTIME_TARGET status=PASS rom={target.rom} "
        f"layout={target.layout_id} tier={effective_tier} "
        f"family={target.family} instructions={instructions} "
        f"dynamic_cases={dynamic_cases} "
        f"map_ram_literals_relocated={map_relocated} "
        f"telemetry_ram_literals_relocated={can_relocated} "
        f"differentiated_bytes={differentiated} stock_stubs={stubs} "
        f"composition_sha256={composition.sha256}"
    )
    if emit:
        for line in lines:
            print(line)
    return RuntimeTargetResult(
        rom=target.rom,
        layout_id=target.layout_id,
        tier=effective_tier,
        instructions=instructions,
        dynamic_cases=dynamic_cases,
        lines=tuple(lines),
    )


def _verify_target_worker(
    rom: str,
    *,
    verbose: bool,
    tier: TierSelection,
) -> RuntimeTargetResult:
    return verify_target(rom, verbose=verbose, emit=False, tier=tier)


def _resolve_target_roms(
    roms: Sequence[str] | None,
    layouts: Sequence[str] | None,
) -> tuple[str, ...]:
    if roms is not None and layouts is not None:
        raise VerificationError("roms and layouts cannot both be specified")
    if layouts is not None:
        unknown = sorted(
            {lid.lower() for lid in layouts if lid.lower() not in runtime_targets.SUPPORTED_LAYOUTS}
        )
        if unknown:
            raise VerificationError(
                f"unsupported layout(s) {', '.join(unknown)}; "
                f"supported layouts: {', '.join(runtime_targets.SUPPORTED_LAYOUTS)}"
            )
        selected = sorted(
            {lid.lower() for lid in layouts if lid.lower() != runtime_targets.CANONICAL_LAYOUT}
        )
        return tuple(rom_address_profiles.profile_for_layout(lid).canonical_rom for lid in selected)
    return _non_canonical_layout_roms() if roms is None else tuple(roms)


def verify(
    *,
    verbose: bool = False,
    roms: Sequence[str] | None = None,
    layouts: Sequence[str] | None = None,
    tier: TierSelection = "auto",
) -> list[RuntimeTargetResult]:
    rom_tuple = _resolve_target_roms(roms, layouts)
    if len(rom_tuple) > 1 and verify_target.__module__ == __name__:
        workers = min(len(rom_tuple), max(1, os.cpu_count() or 1))
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(_verify_target_worker, rom, verbose=verbose, tier=tier)
                for rom in rom_tuple
            ]
            results = [future.result() for future in futures]
        for item in results:
            for line in item["lines"]:
                print(line)
    else:
        results = [verify_target(rom, verbose=verbose, tier=tier) for rom in rom_tuple]
    deep_count = sum(1 for item in results if item["tier"] == "deep")
    smoke_count = sum(1 for item in results if item["tier"] == "smoke")
    print(
        "VQ_SH_ELF_RUNTIME_TARGETS status=PASS "
        f"targets={len(results)} deep={deep_count} smoke={smoke_count} "
        f"instructions={sum(item['instructions'] for item in results)} "
        f"dynamic_cases={sum(item['dynamic_cases'] for item in results)}"
    )
    return results


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verbose", action="store_true")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--rom", action="append", dest="roms", choices=runtime_targets.SUPPORTED_ROMS
    )
    scope.add_argument(
        "--layouts",
        help="comma-separated list of layout_ids to verify",
    )
    parser.add_argument(
        "--tier",
        choices=("auto", "deep", "smoke"),
        default="auto",
        help="verification tier override (default: auto by archetype exemplar)",
    )
    args = parser.parse_args(argv)
    layouts: tuple[str, ...] | None = None
    if args.layouts is not None:
        layouts = tuple(str(part).strip() for part in str(args.layouts).split(",") if part.strip())
        if not layouts:
            parser.error("--layouts requires at least one layout_id")
    effective_tier = "deep" if (args.roms is not None and args.tier == "auto") else args.tier
    verify(verbose=args.verbose, roms=args.roms, layouts=layouts, tier=effective_tier)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
