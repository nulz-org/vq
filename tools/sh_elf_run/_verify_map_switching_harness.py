"""Harness execution helpers and ELF symbol binding for verify_map_switching."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from patches import rom_address_profiles, runtime_targets
from tools.sh_elf_run import _verify_map_switching_coverage as _coverage
from tools.sh_elf_run._verify_map_switching_consumers import NM, OBJCOPY, VerificationError
from tools.sh_elf_run.elf_storage_layout import require_separate_storage
from tools.sh_elf_run.execution_report import stage

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping, Sequence
    from pathlib import Path
    from subprocess import CompletedProcess

    from patches import map_switching
    from patches.core import assembly as core_assembly
    from tools.sh_elf_run._verify_map_switching_consumers import _RunCommandFn


@dataclass(frozen=True)
class GateScope:
    scope_label: str
    native: bool
    relocated_roms: tuple[str, ...]


def resolve_gate_scope(
    rom: str | None = None,
    layouts: Sequence[str] | None = None,
) -> GateScope:
    """Resolve CLI/API gate scope into native flag and per-layout canonical ROMs."""
    if rom is not None and layouts is not None:
        raise VerificationError("--rom and --layouts are mutually exclusive")
    if rom is not None:
        if rom not in runtime_targets.SUPPORTED_ROMS:
            raise VerificationError(
                f"unsupported ROM {rom!r}; supported ROMs: "
                f"{', '.join(runtime_targets.SUPPORTED_ROMS)}"
            )
        profile = rom_address_profiles.profile_for_rom(rom)
        native = profile.is_canonical_7mfk
        return GateScope(
            scope_label=f"rom:{rom}",
            native=native,
            relocated_roms=() if native else (rom,),
        )
    if layouts is not None:
        normalized: list[str] = []
        for token in layouts:
            for part in token.split(","):
                item = part.strip().lower()
                if item:
                    normalized.append(item)
        if not normalized:
            raise VerificationError("at least one layout_id is required for --layouts")
        selected = tuple(sorted(set(normalized)))
        unknown = [lid for lid in selected if lid not in runtime_targets.SUPPORTED_LAYOUTS]
        if unknown:
            raise VerificationError(
                f"unsupported layout(s) {', '.join(unknown)}; "
                f"supported layouts: {', '.join(runtime_targets.SUPPORTED_LAYOUTS)}"
            )
        native = runtime_targets.CANONICAL_LAYOUT in selected
        relocated_roms = tuple(
            rom_address_profiles.profile_for_layout(lid).canonical_rom
            for lid in selected
            if lid != runtime_targets.CANONICAL_LAYOUT
        )
        return GateScope(
            scope_label="layouts:" + ",".join(selected),
            native=native,
            relocated_roms=relocated_roms,
        )
    relocated_roms = tuple(
        rom_address_profiles.profile_for_layout(lid).canonical_rom
        for lid in runtime_targets.NON_CANONICAL_LAYOUTS
    )
    return GateScope(scope_label="full", native=True, relocated_roms=relocated_roms)


@dataclass(frozen=True)
class NativeFixtureSummary:
    layout: map_switching.Layout
    audit: core_assembly.InstructionAudit
    composition: map_switching.Composition
    relocated: int
    differentiated: int
    stubs: int
    dynamic_marker: str


@dataclass(frozen=True)
class NativeStageResults:
    launch: dict[str, int]
    telemetry: dict[str, int]
    rotational_idle: dict[str, int]
    live_tuning: dict[str, int]


def run_native_stages_sequential(*, verbose: bool) -> NativeStageResults:
    try:
        from tools.sh_elf_run import verify_launch_control  # noqa: PLC0415

        with stage("launch_control"):
            lc_raw = verify_launch_control.verify(verbose=verbose, check_toolchain=False)
            launch_result = {
                "instructions": _coverage.require_int_field(
                    lc_raw["instruction_count"], "instruction_count"
                ),
                "covered": _coverage.require_int_field(
                    lc_raw["covered_instructions"], "covered_instructions"
                ),
            }
    except Exception as error:
        raise VerificationError(f"Launch Control executable gate failed: {error}") from error
    try:
        from tools.sh_elf_run import verify_can_telemetry  # noqa: PLC0415

        with stage("can_telemetry"):
            telemetry_result = verify_can_telemetry.verify(verbose=verbose, check_toolchain=False)
    except Exception as error:
        raise VerificationError(f"CAN telemetry executable gate failed: {error}") from error
    try:
        from tools.sh_elf_run import verify_rotational_idle  # noqa: PLC0415

        with stage("rotational_idle"):
            rotational_idle_result = verify_rotational_idle.verify(
                verbose=verbose, check_toolchain=False
            )
    except Exception as error:
        raise VerificationError(f"Rotational Idle executable gate failed: {error}") from error
    try:
        from tools.sh_elf_run import verify_live_tuning  # noqa: PLC0415

        with stage("live_tuning"):
            live_tuning_result = verify_live_tuning.verify(verbose=verbose, check_toolchain=False)
    except Exception as error:
        raise VerificationError(f"Live Tuning executable gate failed: {error}") from error
    return NativeStageResults(
        launch=launch_result,
        telemetry={
            "instructions": _coverage.require_audit_instructions(telemetry_result["audit"]),
            "dynamic_cases": _coverage.require_int_field(
                telemetry_result["dynamic_cases"], "dynamic_cases"
            ),
        },
        rotational_idle={
            "instruction_count": _coverage.require_int_field(
                rotational_idle_result["instruction_count"], "instruction_count"
            ),
            "covered_instructions": _coverage.require_int_field(
                rotational_idle_result["covered_instructions"], "covered_instructions"
            ),
        },
        live_tuning={
            "instruction_count": _coverage.require_int_field(
                live_tuning_result["instruction_count"], "instruction_count"
            ),
            "covered_instructions": _coverage.require_int_field(
                live_tuning_result["covered_instructions"], "covered_instructions"
            ),
        },
    )


def format_verify_fields(  # noqa: PLR0913
    *,
    scope_label: str,
    simulator_version: str,
    gcc_version: str,
    native_summary: NativeFixtureSummary | None,
    native_stages: NativeStageResults | None,
    runtime_results: Sequence[Mapping[str, int]] | None,
    live_tuning_1me3b_result: Mapping[str, int] | None,
    incident_address: int,
    incident_signal: object,
) -> list[tuple[str, object]]:
    fields: list[tuple[str, object]] = [
        ("scope", scope_label),
        ("simulator", simulator_version),
        ("gcc", gcc_version),
    ]
    if native_summary is not None and native_stages is not None:
        fields += [
            ("units", len(native_summary.layout.assembly_units)),
            ("instructions", native_summary.audit.instructions),
            ("delayed_transfers", native_summary.audit.delayed_transfers),
            ("pc_relative_references", native_summary.audit.pc_relative_references),
            ("direct_branches", native_summary.audit.direct_branches),
            ("indirect_transfers", native_summary.audit.indirect_transfers),
            ("composition_sha256", native_summary.composition.sha256),
            ("launch_control_instructions", native_stages.launch["instructions"]),
            ("launch_control_covered", native_stages.launch["covered"]),
            ("can_telemetry_instructions", native_stages.telemetry["instructions"]),
            ("can_telemetry_cases", native_stages.telemetry["dynamic_cases"]),
            ("rotational_idle_instructions", native_stages.rotational_idle["instruction_count"]),
            ("rotational_idle_covered", native_stages.rotational_idle["covered_instructions"]),
            ("live_tuning_instructions", native_stages.live_tuning["instruction_count"]),
            ("live_tuning_covered", native_stages.live_tuning["covered_instructions"]),
        ]
    if runtime_results is not None:
        fields += [
            ("runtime_targets", len(runtime_results)),
            ("runtime_target_cases", sum(item["dynamic_cases"] for item in runtime_results)),
        ]
    if live_tuning_1me3b_result is not None:
        fields += [
            ("live_tuning_1me3b_instructions", live_tuning_1me3b_result["instruction_count"]),
            ("live_tuning_1me3b_covered", live_tuning_1me3b_result["covered_instructions"]),
        ]
    if native_summary is not None:
        fields += [
            ("ram_literals_relocated", native_summary.relocated),
            ("differentiated_bytes", native_summary.differentiated),
            ("stock_stubs", native_summary.stubs),
        ]
    fields += [
        ("incident_address", f"{incident_address:#x}"),
        ("unsafe_signal", incident_signal),
    ]
    return fields


@dataclass(frozen=True)
class NegativeOmissionContext:
    fixture: bytes | bytearray
    composed_image: bytes | bytearray
    parsed_by_unit: Mapping[str, core_assembly.ParsedSource]
    layout: map_switching.Layout
    build_dir: Path
    marker: str
    storage_regions: Sequence[tuple[int, int]]
    run_cmd: _RunCommandFn
    require_coverage: Callable[
        [Sequence[tuple[int, int, int]], Mapping[int, int]],
        dict[str, int],
    ]


def read_elf_section(
    path: Path,
    name: str,
    build_dir: Path,
    *,
    run_cmd: _RunCommandFn,
) -> bytes:
    output = build_dir / f"{path.stem}-{name}.raw"
    run_cmd([OBJCOPY, "-O", "binary", "--only-section", f".{name}", path, output])
    return output.read_bytes()


def read_invoke_symbols(
    path: Path,
    names: Collection[str],
    *,
    run_cmd: _RunCommandFn,
) -> dict[str, tuple[int, int]]:
    found: dict[str, tuple[int, int]] = {}
    for line in run_cmd([NM, "-S", "--defined-only", path]).stdout.splitlines():
        match = re.fullmatch(r"([0-9a-f]+)\s+([0-9a-f]+)\s+\w\s+(\S+)", line)
        if match and match.group(3) in names:
            found[match.group(3)] = (int(match.group(1), 16), int(match.group(2), 16))
    if set(found) != set(names):
        raise VerificationError("ELF lacks exact invoke function extents")
    return found


def invoke_trace_bindings(  # noqa: PLR0913
    elf: Path,
    invoke: Path,
    fixture: bytes | bytearray,
    build_dir: Path,
    *,
    names: Collection[str],
    run_cmd: _RunCommandFn,
    read_text_vma: Callable[[Path], int],
) -> tuple[list[tuple[int, int]], dict[int, int]]:
    """Bind the final ELF ROM and the named invoke functions to independently built bytes."""
    if read_elf_section(elf, "rom", build_dir, run_cmd=run_cmd) != fixture:
        raise VerificationError("final ELF ROM differs from the verified simulator fixture")
    text = read_elf_section(elf, "text", build_dir, run_cmd=run_cmd)
    original = read_elf_section(invoke, "text", build_dir, run_cmd=run_cmd)
    text_vma = read_text_vma(elf)
    linked = read_invoke_symbols(elf, names, run_cmd=run_cmd)
    assembled = read_invoke_symbols(invoke, names, run_cmd=run_cmd)
    ranges: list[tuple[int, int]] = []
    words: dict[int, int] = {}
    for name, (address, size) in linked.items():
        origin, expected_size = assembled[name]
        linked_bytes = text[address - text_vma : address - text_vma + size]
        if (
            not size
            or size % 2
            or size != expected_size
            or linked_bytes != original[origin : origin + size]
        ):
            raise VerificationError(f"linked invoke instructions differ: {name}")
        ranges.append((address, address + size))
        words.update(
            (address + offset, int.from_bytes(linked_bytes[offset : offset + 2], "big"))
            for offset in range(0, size, 2)
        )
    return ranges, words


def require_map_harness_markers(stdout: str, marker: str) -> None:
    if marker not in stdout:
        raise VerificationError(
            "dynamic harness returned zero without the semantic PASS marker"
            + (f"\n{stdout.rstrip()}" if stdout else "")
        )
    for pattern, label in (
        (
            r"^VQ_SH_ELF_MAP_SWITCHING_FUEL_CUT status=PASS cases=[1-9][0-9]* entries=1$",
            "fuel-cut consumer completion marker is missing",
        ),
        (
            r"^VQ_SH_ELF_MAP_SWITCHING_THROTTLE_SCALAR status=PASS cases=[1-9][0-9]* entries=1$",
            "throttle scalar completion marker is missing",
        ),
        (
            r"^VQ_SH_ELF_MAP_SWITCHING_THROTTLE_CLUSTER status=PASS cases=[1-9][0-9]* entries=1$",
            "throttle-cluster prefix completion marker is missing",
        ),
    ):
        if not re.search(pattern, stdout, re.MULTILINE):
            raise VerificationError(label)


def map_harness_omissions(
    layout: map_switching.Layout,
    parsed_by_unit: Mapping[str, core_assembly.ParsedSource],
) -> tuple[tuple[str, str, str, str], ...]:
    adapter_entry = layout.code_region_by_key["adapter_select_helper"].entry
    selector_entry = parsed_by_unit["selector_host"].labels["selector_host"]
    feedback_entry = parsed_by_unit["cruise_feedback_wrapper"].labels["cruise_feedback_wrapper"]
    cruise_entry = parsed_by_unit["cruise_free_selector"].labels["stationary_rx_wrapper"]
    eeprom_entry = parsed_by_unit["eeprom_persistence"].labels["eeprom_task_wrapper"]
    return (
        (
            "limiter",
            "if (!run_limiter_cases())",
            "uncovered entry 0x000d22a0",
            "VQ_SH_ELF_PAYLOAD_COVERAGE_NEGATIVE",
        ),
        (
            "adapters",
            "if (!run_adapter_cases())",
            f"uncovered entry {adapter_entry:#010x}",
            "VQ_SH_ELF_ADAPTER_COVERAGE_NEGATIVE",
        ),
        (
            "selector",
            "if (!run_selector_cases())",
            f"uncovered entry {selector_entry:#010x}",
            "VQ_SH_ELF_SELECTOR_COVERAGE_NEGATIVE",
        ),
        (
            "feedback",
            "if (!run_feedback_cases(&feedback_invocations))",
            f"uncovered entry {feedback_entry:#010x}",
            "VQ_SH_ELF_FEEDBACK_COVERAGE_NEGATIVE",
        ),
        (
            "cruise_free",
            "if (!run_cruise_free_cases())",
            f"uncovered entry {cruise_entry:#010x}",
            "VQ_SH_ELF_CRUISE_FREE_COVERAGE_NEGATIVE",
        ),
        (
            "eeprom",
            "if (!run_eeprom_cases())",
            f"uncovered entry {eeprom_entry:#010x}",
            "VQ_SH_ELF_EEPROM_COVERAGE_NEGATIVE",
        ),
    )


def run_negative_omissions(
    source: str,
    positive_source: Path,
    command: Sequence[str | Path],
    execute_fn: Callable[
        [Path], tuple[CompletedProcess[str], list[tuple[int, int, int]], dict[int, int]]
    ],
    context: NegativeOmissionContext,
) -> tuple[list[str], list[tuple[Path, str]]]:
    negative_markers: list[str] = []
    negative_sources: list[tuple[Path, str]] = []
    for name, call, expected_reason, prefix in map_harness_omissions(
        context.layout, context.parsed_by_unit
    ):
        if source.count(call) != 1:
            raise VerificationError(f"negative harness lacks its unique {name}-case call")
        negative_source = context.build_dir / f"map-switching-no-{name}-cases.c"
        negative_text = source.replace(call, call.replace("if (", "if (0 && ", 1))
        negative_source.write_text(negative_text, encoding="utf-8")
        negative_sources.append((negative_source, negative_text))
        negative_elf = context.build_dir / f"map-switching-no-{name}-cases.elf"
        negative_command = list(command)
        negative_command[negative_command.index("-o") + 1] = negative_elf
        negative_command[negative_command.index(positive_source)] = negative_source
        context.run_cmd(negative_command, timeout=120)
        require_separate_storage(negative_elf, context.storage_regions)
        negative, records, invoke_words = execute_fn(negative_elf)
        if context.marker not in negative.stdout:
            raise VerificationError(
                "negative harness does not preserve the existing semantic PASS marker"
            )
        try:
            context.require_coverage(records, invoke_words)
        except VerificationError as error:
            if str(error) != expected_reason:
                raise VerificationError(
                    f"negative harness fails outside its omitted entry: {error}"
                ) from error
        else:
            raise VerificationError(f"PC coverage accepts the omitted {name} cases")
        if negative_source.read_text(encoding="utf-8") != negative_text:
            raise VerificationError("negative harness source changes during verification")
        negative_markers.append(f"{prefix} status=PASS {expected_reason}")
    return negative_markers, negative_sources
