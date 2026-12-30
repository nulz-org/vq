"""Independently assemble and verify archetype templates and canonical feature payloads."""

from __future__ import annotations

import argparse
import os
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING

from patches import (
    can_telemetry,
    launch_control,
    live_tuning,
    rotational_idle,
    runtime_targets,
)
from tools import rom_builder
from tools.sh_elf_run import verify_eep_kernel, verify_map_switching
from tools.sh_elf_run._archetype_templates import (
    extract_all_archetype_templates,
    verify_relocation_equivalence,
)
from tools.sh_elf_run._generate_runtime_targets_locks import (
    TELEMETRY_UPDATE_COMMAND,
    _assemble,
    _checked_telemetry,
    _derive_telemetry,
    _hex_block,
    _replace_files,
    update_live_tuning,
    update_rolling,
    update_rotational_idle,
    update_telemetry,
)

TOOL_DIR = Path(__file__).resolve().parent
ROOT = TOOL_DIR.parents[1]

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

__all__ = [
    "ROOT",
    "TELEMETRY_UPDATE_COMMAND",
    "TOOL_DIR",
    "_assemble",
    "_checked_telemetry",
    "_derive_telemetry",
    "_hex_block",
    "_replace_files",
    "build_archetype_templates",
    "build_eep_kernel",
    "build_live_tuning",
    "build_live_tuning_1me3b",
    "build_live_tuning_for_rom",
    "build_rolling",
    "build_rotational_idle",
    "build_telemetry",
    "main",
    "update_live_tuning",
    "update_rolling",
    "update_rotational_idle",
    "update_telemetry",
    "verify_map_switching",
]


def build_eep_kernel() -> str:
    """Reconstruct, audit, simulate, and render the SH-2E EEPROM RAM-kernel payload module."""
    return verify_eep_kernel.build_payload_module()


def build_rotational_idle() -> str:
    """Reconstruct the canonical Rotational Idle manifest with GNU sh-elf-as."""
    layout = rotational_idle.load_layout()
    rotational_idle.validate_structure(layout)
    parsed = rotational_idle.validate_assembly_sources(layout)
    with tempfile.TemporaryDirectory(prefix="vq-ri-payloads-") as directory:
        blobs = _assemble(layout, parsed, Path(directory), canonical=True)
    rotational_idle.compose(layout=layout, blobs=blobs)
    return rotational_idle.render_payloads(layout, blobs)


def build_live_tuning_for_rom(rom: str = "JK08A") -> str:
    """Reconstruct a Live Tuning manifest for ``rom`` with GNU sh-elf-as."""
    layout = live_tuning.load_layout(rom)
    live_tuning.validate_structure(layout)
    parsed = live_tuning.validate_assembly_sources(layout)
    with tempfile.TemporaryDirectory(prefix=f"vq-lt-{layout.rom.lower()}-payloads-") as directory:
        blobs = _assemble(layout, parsed, Path(directory), canonical=True)
    live_tuning.validate_instruction_semantics(layout, parsed, blobs)
    live_tuning.compose(layout=layout, blobs=blobs)
    return live_tuning.render_payloads(layout, blobs)


def build_live_tuning() -> str:
    """Reconstruct the canonical JK08A Live Tuning manifest with GNU sh-elf-as."""
    return build_live_tuning_for_rom("JK08A")


def build_live_tuning_1me3b() -> str:
    """Reconstruct the exact 1ME3B Live Tuning manifest with GNU sh-elf-as."""
    return build_live_tuning_for_rom("1ME3B")


def build_rolling() -> str:
    """Reconstruct the canonical Launch Control manifest with GNU sh-elf-as."""
    layout = launch_control.load_layout()
    launch_control.validate_structure(layout)
    parsed = launch_control.validate_assembly_sources(layout)
    with tempfile.TemporaryDirectory(prefix="vq-launch-payloads-") as directory:
        blobs = _assemble(layout, parsed, Path(directory), canonical=True)
    launch_control.compose(layout=layout, blobs=blobs)
    return launch_control.render_payloads(layout, blobs)


def build_telemetry() -> str:
    """Reconstruct the canonical manifest with the existing GNU unit assembler."""
    layout = can_telemetry.load_layout()
    can_telemetry.validate_structure(layout)
    return _checked_telemetry(layout, _assemble)


def build_archetype_templates() -> str:
    """Extract all SH-2E archetype ELF .o templates and prove 7-layout sh-elf-as parity."""
    with tempfile.TemporaryDirectory(prefix="vq-archetype-templates-") as directory:
        build_dir = Path(directory)
        bundle = extract_all_archetype_templates(build_dir)
        verify_relocation_equivalence(bundle, build_dir)
    return rom_builder.dumps_bundle(bundle)


def _is_native_fn(func: object) -> bool:
    return bool(
        callable(func)
        and getattr(func, "__module__", None) == __name__
        and getattr(func, "__name__", "") != "<lambda>"
    )


def _worker_count(task_count: int, jobs: int | None = None) -> int:
    if jobs is not None:
        return max(1, min(task_count, jobs))
    return max(1, min(task_count, os.cpu_count() or 1))


def _run_all_builders(
    *,
    jobs: int | None = None,
    include_live_tuning: bool = False,
    include_live_tuning_1me3b: bool = False,
) -> tuple[str, str, str, str | None, str | None, str]:
    task_count = 4 + int(include_live_tuning) + int(include_live_tuning_1me3b)
    workers = _worker_count(task_count, jobs)
    builders: list[object] = [
        build_rolling,
        build_telemetry,
        build_rotational_idle,
        build_archetype_templates,
    ]
    if include_live_tuning:
        builders.append(build_live_tuning)
    if include_live_tuning_1me3b:
        builders.append(build_live_tuning_1me3b)
    if workers > 1 and all(_is_native_fn(fn) for fn in builders):
        with ProcessPoolExecutor(max_workers=workers) as pool:
            rolling_f = pool.submit(build_rolling)
            telemetry_f = pool.submit(build_telemetry)
            rotational_f = pool.submit(build_rotational_idle)
            live_tuning_f = pool.submit(build_live_tuning) if include_live_tuning else None
            live_tuning_1me3b_f = (
                pool.submit(build_live_tuning_1me3b) if include_live_tuning_1me3b else None
            )
            templates_f = pool.submit(build_archetype_templates)
            return (
                rolling_f.result(),
                telemetry_f.result(),
                rotational_f.result(),
                live_tuning_f.result() if live_tuning_f is not None else None,
                live_tuning_1me3b_f.result() if live_tuning_1me3b_f is not None else None,
                templates_f.result(),
            )
    return (
        build_rolling(),
        build_telemetry(),
        build_rotational_idle(),
        build_live_tuning() if include_live_tuning else None,
        build_live_tuning_1me3b() if include_live_tuning_1me3b else None,
        build_archetype_templates(),
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        help="manifest destination (defaults to the selected payload family)",
    )
    parser.add_argument("--check", action="store_true")
    parser.add_argument(
        "--telemetry",
        action="store_true",
        help="reconstruct canonical JK08A telemetry instead of archetype templates",
    )
    parser.add_argument(
        "--rolling",
        action="store_true",
        help="reconstruct canonical JK08A Rolling Launch instead of archetype templates",
    )
    parser.add_argument(
        "--rotational-idle",
        action="store_true",
        help="reconstruct canonical JK08A Rotational Idle instead of archetype templates",
    )
    parser.add_argument(
        "--live-tuning",
        action="store_true",
        help="reconstruct Live Tuning (JK08A and 1ME3B) instead of archetype templates",
    )
    parser.add_argument(
        "--eep-kernel",
        action="store_true",
        help="reconstruct and verify the SH-2E Serial EEPROM 10 FA RAM-kernel payload module",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="reconstruct and check or write every payload family in one container run",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=None,
        help="maximum worker processes for multi-target builds",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help=(
            "with --telemetry, --rolling, --rotational-idle, or --live-tuning, derive the "
            "layout locks from the assembled units and rewrite them with the manifest"
        ),
    )
    return parser


def _validate_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    selected_families = sum(
        bool(flag)
        for flag in (
            args.rolling,
            args.telemetry,
            args.rotational_idle,
            args.live_tuning,
            args.eep_kernel,
        )
    )
    if args.all and (selected_families > 0 or args.update or args.output):
        parser.error(
            "--all excludes --rolling, --telemetry, --rotational-idle, "
            "--live-tuning, --eep-kernel, --update, and --output"
        )
    if selected_families > 1:
        parser.error(
            "--rolling, --telemetry, --rotational-idle, --live-tuning, "
            "and --eep-kernel are mutually exclusive"
        )
    if args.update and (selected_families == 0 or args.eep_kernel or args.check):
        parser.error(
            "--update requires --telemetry, --rolling, --rotational-idle, "
            "or --live-tuning and excludes --check"
        )


def _write_or_check(
    parser: argparse.ArgumentParser,
    path: Path,
    content: str,
    *,
    check: bool,
    scope: str,
) -> None:
    encoded = content.encode("utf-8")
    if check:
        try:
            current = path.read_bytes()
        except OSError as error:
            parser.error(str(error))
        if current != encoded:
            parser.error(f"generated payloads differ: {path}")
    else:
        path.write_bytes(encoded)
    print(f"status=PASS output={path} {scope}")


def _run_all_mode(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    include_live_tuning = live_tuning.load_layout().payloads_ready
    include_live_tuning_1me3b = live_tuning.load_layout("1ME3B").payloads_ready
    try:
        (
            rolling_content,
            telemetry_content,
            rotational_content,
            live_tuning_content,
            live_tuning_1me3b_content,
            templates_content,
        ) = _run_all_builders(
            jobs=args.jobs,
            include_live_tuning=include_live_tuning,
            include_live_tuning_1me3b=include_live_tuning_1me3b,
        )
    except can_telemetry.LockError as error:
        parser.error(str(error))
    results: list[tuple[str, Path, str]] = [
        ("family=launch_control", launch_control.DEFAULT_PAYLOADS, rolling_content),
        ("family=telemetry", can_telemetry.DEFAULT_PAYLOADS, telemetry_content),
        ("family=rotational_idle", rotational_idle.DEFAULT_PAYLOADS, rotational_content),
    ]
    if include_live_tuning and live_tuning_content is not None:
        results.append(("family=live_tuning", live_tuning.DEFAULT_PAYLOADS, live_tuning_content))
    if include_live_tuning_1me3b and live_tuning_1me3b_content is not None:
        results.append(
            (
                "family=live_tuning_1me3b",
                live_tuning.ME3B_PAYLOADS,
                live_tuning_1me3b_content,
            )
        )
    results.append(
        (
            f"family=archetype_templates bytes={len(templates_content.encode('utf-8'))}",
            runtime_targets.DEFAULT_TEMPLATES,
            templates_content,
        )
    )
    for scope, path, content in results:
        _write_or_check(parser, path, content, check=args.check, scope=scope)
    return 0


def _run_live_tuning_default_mode(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    lt_targets: tuple[tuple[str, Path, Path, Callable[[], str], str], ...] = (
        (
            "JK08A",
            live_tuning.DEFAULT_MANIFEST,
            live_tuning.DEFAULT_PAYLOADS,
            build_live_tuning,
            "family=live_tuning",
        ),
        (
            "1ME3B",
            live_tuning.ME3B_MANIFEST,
            live_tuning.ME3B_PAYLOADS,
            build_live_tuning_1me3b,
            "family=live_tuning_1me3b",
        ),
    )
    if args.update:
        for rom, layout_path, payload_path, _builder, scope in lt_targets:
            try:
                layout_text, content, changed = update_live_tuning(
                    live_tuning.load_layout(layout_path),
                    layout_path.read_text(encoding="utf-8"),
                )
            except ValueError as error:
                parser.error(str(error))
            _replace_files({layout_path: layout_text, payload_path: content})
            for field, declared, derived in changed:
                print(f"lock {rom}.{field}: {declared} -> {derived}")
            print(
                f"status=PASS output={payload_path} layout={layout_path} "
                f"{scope} changed_locks={len(changed)}"
            )
        return 0
    for _rom, _layout_path, payload_path, builder, scope in lt_targets:
        _write_or_check(parser, payload_path, builder(), check=args.check, scope=scope)
    return 0


def _default_output_path(args: argparse.Namespace) -> Path:
    if args.output is not None:
        return Path(args.output)
    for flag, default_path in (
        (args.rolling, launch_control.DEFAULT_PAYLOADS),
        (args.telemetry, can_telemetry.DEFAULT_PAYLOADS),
        (args.rotational_idle, rotational_idle.DEFAULT_PAYLOADS),
        (args.live_tuning, live_tuning.DEFAULT_PAYLOADS),
        (args.eep_kernel, verify_eep_kernel.PAYLOAD_PY),
    ):
        if flag:
            return default_path
    return runtime_targets.DEFAULT_TEMPLATES


def _dispatch_update(
    args: argparse.Namespace,
) -> tuple[Path, str, str, str, Sequence[tuple[str, object, object]]]:
    if args.rolling:
        layout_path = launch_control.DEFAULT_MANIFEST
        layout_text, content, changed = update_rolling(
            launch_control.load_layout(layout_path),
            layout_path.read_text(encoding="utf-8"),
        )
        return layout_path, "launch_control", layout_text, content, changed
    if args.telemetry:
        layout_path = can_telemetry.DEFAULT_MANIFEST
        layout_text, content, changed = update_telemetry(
            can_telemetry.load_layout(layout_path),
            layout_path.read_text(encoding="utf-8"),
        )
        return layout_path, "telemetry", layout_text, content, changed
    if args.rotational_idle:
        layout_path = rotational_idle.DEFAULT_MANIFEST
        layout_text, content, changed = update_rotational_idle(
            rotational_idle.load_layout(layout_path),
            layout_path.read_text(encoding="utf-8"),
        )
        return layout_path, "rotational_idle", layout_text, content, changed
    layout_path = live_tuning.DEFAULT_MANIFEST
    layout_text, content, changed = update_live_tuning(
        live_tuning.load_layout(layout_path),
        layout_path.read_text(encoding="utf-8"),
    )
    return layout_path, "live_tuning", layout_text, content, changed


def _run_update_mode(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
    output: Path,
) -> int:
    try:
        layout_path, family, layout_text, content, changed = _dispatch_update(args)
    except ValueError as error:
        parser.error(str(error))
    _replace_files({layout_path: layout_text, output: content})
    for field, declared, derived in changed:
        print(f"lock {field}: {declared} -> {derived}")
    print(
        f"status=PASS output={output} layout={layout_path} "
        f"family={family} changed_locks={len(changed)}"
    )
    return 0


def _build_single_family(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> tuple[str, str]:
    if args.rolling:
        return build_rolling(), "family=rolling"
    if args.rotational_idle:
        return build_rotational_idle(), "family=rotational_idle"
    if args.live_tuning:
        return build_live_tuning(), "family=live_tuning"
    if args.eep_kernel:
        return build_eep_kernel(), "family=eep_kernel"
    if args.telemetry:
        try:
            return build_telemetry(), "family=telemetry"
        except can_telemetry.LockError as error:
            parser.error(str(error))
    content = build_archetype_templates()
    return content, f"family=archetype_templates bytes={len(content.encode('utf-8'))}"


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    _validate_args(parser, args)
    if args.all:
        return _run_all_mode(parser, args)
    if args.live_tuning and args.output is None:
        return _run_live_tuning_default_mode(parser, args)
    output = _default_output_path(args)
    if args.update:
        return _run_update_mode(parser, args, output)
    content, scope = _build_single_family(parser, args)
    _write_or_check(parser, output, content, check=args.check, scope=scope)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
