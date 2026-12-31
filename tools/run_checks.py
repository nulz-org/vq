"""Run composable repository check lanes with bounded read-only graph concurrency."""

from __future__ import annotations

import argparse
import json
import shlex
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence

ROOT = Path(__file__).resolve().parents[1]
CommandStep = tuple[str, list[str]]
CommandOutcome = tuple[str, list[str], int, str, str]
TimedOutcome = tuple[CommandOutcome, float]
LANE_CHOICES = ("all", "static", "source", "graph", "payloads")
_PREFLIGHT_GRAPH_STEPS = frozenset({"kb-sync"})
_SOURCE_ONLY_GRAPH_STEPS = frozenset({"kb-check"})
_HEAVY_ATLAS_STEPS = frozenset({"romviz-build", "graph-tests"})
_TERMINATE_GRACE_SECONDS = 3.0
_KILL_GRACE_SECONDS = 1.0


@dataclass(frozen=True)
class CheckLanes:
    static: list[CommandStep]
    source: list[CommandStep]
    graph: list[CommandStep]
    payloads: list[CommandStep]


@dataclass
class _RunState:
    lock: threading.Lock = field(default_factory=threading.Lock)
    completed: dict[str, TimedOutcome] = field(default_factory=dict)
    in_flight: dict[str, float] = field(default_factory=dict)
    active_procs: set[subprocess.Popen[str]] = field(default_factory=set)
    interrupted: threading.Event = field(default_factory=threading.Event)
    signal_num: int | None = None


_ACTIVE_STATE_STACK: list[_RunState] = []


def _current_state() -> _RunState | None:
    return _ACTIVE_STATE_STACK[-1] if _ACTIVE_STATE_STACK else None


def _run_command(label: str, argv: list[str]) -> CommandOutcome:
    proc = subprocess.Popen(  # noqa: S603
        argv,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    state = _current_state()
    if state is not None:
        with state.lock:
            state.active_procs.add(proc)
    try:
        stdout, stderr = proc.communicate()
    finally:
        if state is not None:
            with state.lock:
                state.active_procs.discard(proc)
    return label, argv, int(proc.returncode), stdout, stderr


def _timed_run(label: str, argv: list[str], state: _RunState | None = None) -> TimedOutcome:
    started = time.monotonic()
    if state is not None:
        with state.lock:
            state.in_flight[label] = started
    try:
        outcome = _run_command(label, argv)
    finally:
        elapsed = time.monotonic() - started
        if state is not None:
            with state.lock:
                state.in_flight.pop(label, None)
    timed = (outcome, elapsed)
    if state is not None:
        status = "PASS" if outcome[2] == 0 else f"FAIL (rc={outcome[2]})"
        with state.lock:
            state.completed[label] = timed
            print(f"progress[{label}]: {status} ({elapsed:.1f}s)", file=sys.stderr, flush=True)
    return timed


def _run_sequence(
    steps: Sequence[CommandStep],
    *,
    stop_on_failure: bool = True,
    state: _RunState | None = None,
) -> list[TimedOutcome]:
    results: list[TimedOutcome] = []
    for label, argv in steps:
        if state is not None and state.interrupted.is_set():
            break
        timed = _timed_run(label, argv, state=state)
        results.append(timed)
        if stop_on_failure and timed[0][2] != 0:
            break
    return results


def _terminate_active_procs(state: _RunState, pending: set[Future[Any]]) -> None:
    with state.lock:
        procs = list(state.active_procs)
    for proc in procs:
        with suppress(OSError):
            proc.terminate()
    if not pending:
        return
    if not procs:
        wait(pending, timeout=0.05)
        return
    _, pending = wait(pending, timeout=_TERMINATE_GRACE_SECONDS)
    if pending:
        with state.lock:
            survivors = list(state.active_procs)
        for proc in survivors:
            with suppress(OSError):
                proc.kill()
        wait(pending, timeout=_KILL_GRACE_SECONDS)


def _wait_futures(futures: Sequence[Future[Any]], state: _RunState) -> None:
    pending: set[Future[Any]] = set(futures)
    while pending and not state.interrupted.is_set():
        _, pending = wait(pending, timeout=0.1, return_when=FIRST_COMPLETED)
    if state.interrupted.is_set() and pending:
        for future in pending:
            future.cancel()
        if threading.current_thread() is threading.main_thread():
            _terminate_active_procs(state, pending)


def _graph_streams(steps: Sequence[CommandStep]) -> list[list[CommandStep]]:
    """Partition read-only graph steps into bounded concurrent streams.

    - Source-only ``kb-check`` does not query Memgraph and overlaps freely.
    - Lightweight Memgraph checks (``rom-defs``, ``validate-map-switching``)
      share one sequential stream.
    - Heavy multi-ROM atlas consumers (``romviz-build``, ``graph-tests``) stay
      serialized in one stream so two full atlases never occupy RAM at once.
    """
    source_only = [step for step in steps if step[0] in _SOURCE_ONLY_GRAPH_STEPS]
    heavy_atlas = [step for step in steps if step[0] in _HEAVY_ATLAS_STEPS]
    memgraph_light = [
        step
        for step in steps
        if step[0] not in _SOURCE_ONLY_GRAPH_STEPS and step[0] not in _HEAVY_ATLAS_STEPS
    ]
    return [stream for stream in (source_only, memgraph_light, heavy_atlas) if stream]


def _run_streams(
    streams: Sequence[Sequence[CommandStep]],
    expected_steps: Sequence[CommandStep],
    *,
    stop_on_failure: bool,
    state: _RunState,
) -> list[TimedOutcome]:
    if not streams:
        return []
    pool = ThreadPoolExecutor(max_workers=len(streams))
    try:
        futures = [
            pool.submit(_run_sequence, stream, stop_on_failure=stop_on_failure, state=state)
            for stream in streams
        ]
        _wait_futures(futures, state)
        for future in futures:
            if future.done() and not future.cancelled():
                future.result()
    finally:
        pool.shutdown(wait=not state.interrupted.is_set(), cancel_futures=True)
    with state.lock:
        return [state.completed[label] for label, _ in expected_steps if label in state.completed]


def _run_graph_lane(
    steps: Sequence[CommandStep], state: _RunState | None = None
) -> list[TimedOutcome]:
    active_state = state if state is not None else _RunState()
    preflight = [step for step in steps if step[0] in _PREFLIGHT_GRAPH_STEPS]
    readonly = [step for step in steps if step[0] not in _PREFLIGHT_GRAPH_STEPS]
    outcomes: list[TimedOutcome] = []
    if preflight:
        preflight_outcomes = _run_streams(
            [preflight],
            preflight,
            stop_on_failure=True,
            state=active_state,
        )
        outcomes.extend(preflight_outcomes)
        if active_state.interrupted.is_set() or any(
            timed[0][2] != 0 for timed in preflight_outcomes
        ):
            return outcomes
    streams = _graph_streams(readonly)
    if streams:
        outcomes.extend(_run_streams(streams, readonly, stop_on_failure=False, state=active_state))
    return outcomes


def _emit(outcome: CommandOutcome, elapsed: float | None = None) -> int:
    label, argv, returncode, stdout, stderr = outcome
    suffix = f" ({elapsed:.1f}s)" if elapsed is not None else ""
    print(f"check[{label}]: {' '.join(argv)}{suffix}", flush=True)
    if stdout:
        sys.stdout.write(stdout)
        if not stdout.endswith("\n"):
            sys.stdout.write("\n")
    if stderr:
        sys.stderr.write(stderr)
        if not stderr.endswith("\n"):
            sys.stderr.write("\n")
    sys.stdout.flush()
    sys.stderr.flush()
    return returncode


def build_lanes(  # noqa: PLR0913
    python_cmd: str,
    uv_cmd: str,
    node_cmd: str,
    romviz_output: str,
    *,
    include_kb_sync: bool = True,
    include_romviz: bool = True,
    include_graph_tests: bool = False,
) -> CheckLanes:
    py = shlex.split(python_cmd)
    uv = shlex.split(uv_cmd)
    node = shlex.split(node_cmd)

    # Static analysis checks (no Memgraph, no Docker).
    static_checks = [
        ("ruff-check", [*uv, "run", "ruff", "check", "."]),
        ("ruff-format", [*uv, "run", "ruff", "format", "--check", "."]),
        ("ty-check", [*uv, "run", "ty", "check"]),
        ("deptry-root", [*uv, "run", "deptry", "."]),
        (
            "deptry-kb",
            [*uv, "run", "deptry", "--config", "tools/kb/pyproject.toml", "tools/kb/src"],
        ),
        (
            "deptry-romcore",
            [
                *uv,
                "run",
                "deptry",
                "--config",
                "tools/romcore/pyproject.toml",
                "tools/romcore/src",
            ],
        ),
        ("vulture", [*uv, "run", "vulture"]),
        ("file-limits", [*py, "-m", "tools.check_file_limits"]),
        (
            "shellcheck",
            [
                *uv,
                "run",
                "shellcheck",
                *(
                    path.relative_to(ROOT).as_posix()
                    for directory in (ROOT / "tools" / "ghidra", ROOT / "tools" / "sh_elf_run")
                    for path in sorted(directory.glob("*.sh"))
                ),
            ],
        ),
        ("actionlint", [*uv, "run", "actionlint"]),
        ("tombi", [*uv, "run", "tombi", "lint", "--offline", "--error-on-warnings"]),
        ("check-asm", [*py, "-m", "tools.check_sh2e_asm"]),
        ("check-architecture", [*py, "-m", "tools.check_architecture"]),
    ]

    # Offline source, projection, doc, and JS syntax validators (no Memgraph, no Docker).
    source_checks = [
        ("doc-contracts", [*py, "-m", "tools.check_doc_contracts"]),
        ("projection-contract", [*py, "-m", "tools.check_projection_contract"]),
        ("vendor-catalog", [*py, "-m", "tools.vendor.build_catalog", "--check"]),
        ("extract-rom-dtc", [*py, "-m", "tools.diagnostics.extract_rom_dtc", "--check"]),
        ("import-370z-logger", [*py, "-m", "tools.diagnostics.import_370z_logger", "--check"]),
        ("import-ecudocs", [*py, "-m", "tools.diagnostics.import_ecudocs", "--check"]),
        ("single-source", [*py, "-m", "tools.single_source", "--check"]),
        ("rom-supersessions", [*py, "-m", "tools.rom_supersessions", "--check"]),
        ("rom-address-profiles", [*py, "-m", "patches.rom_address_profiles", "--check"]),
        ("runtime-targets", [*py, "-m", "patches.runtime_targets", "--check"]),
        ("dtc-group-enable", [*py, "-m", "tools.mapkit.dtc_group_enable", "--check"]),
        ("factory-switches", [*py, "-m", "tools.mapkit.factory_switches", "--check"]),
        ("stock-calibrations", [*py, "-m", "tools.mapkit.stock_calibrations", "--check"]),
        ("definition-projections", [*py, "-m", "tools.mapkit.definition_projections", "--check"]),
        ("presentation-audit", [*py, "-m", "tools.mapkit.presentation_audit", "--check"]),
        ("census-homology-1me3b", [*py, "-m", "tools.census_homology", "--check"]),
        (
            "census-homology-1ek7a",
            [
                *py,
                "-m",
                "tools.census_homology",
                "--source",
                "1ME3B",
                "--target",
                "1EK7A",
                "--check",
            ],
        ),
        ("rom-homology", [*py, "-m", "romcore.rom_homology", "--check"]),
        (
            "can-telemetry-profile",
            [*py, "-m", "patches.can_telemetry.can_telemetry_profile", "--check"],
        ),
        ("telemetry-def", [*py, "-m", "tools.logs.build_telemetry_def", "--check"]),
        ("patch-pack", [*py, "-m", "tools.mapkit.build_patch_pack", "--check"]),
        ("node-loader", [*node, "--check", "tools/romviz/loader.js"]),
        ("node-shell", [*node, "--check", "tools/romviz/shell.js"]),
        ("node-architecture", [*node, "--check", "tools/romviz/architecture.js"]),
        ("node-app", [*node, "--check", "tools/romviz/app.js"]),
    ]

    # Preflight graph sync followed by read-only KB/Memgraph checks under `.kb/lock` (`LOCK_SH`).
    graph_lane: list[CommandStep] = []
    if include_kb_sync:
        graph_lane.append(("kb-sync", [*uv, "run", "kb", "sync"]))
    graph_lane.extend(
        [
            ("kb-check", [*uv, "run", "kb", "check"]),
            ("rom-defs", [*py, "-m", "tools.mapkit.build_rom_defs", "--check"]),
            ("patch-overlays", [*py, "-m", "tools.mapkit.build_patch_overlays", "--check"]),
            ("validate-map-switching", [*py, "-m", "tools.mapkit.validate_map_switching"]),
        ]
    )
    if include_romviz:
        graph_lane.append(
            ("romviz-build", [*py, "-m", "tools.romviz.build", "all", "--output", romviz_output])
        )
    if include_graph_tests:
        graph_lane.append(
            ("graph-tests", [*uv, "run", "pytest", "-q", "-m", "graph and not hardware_record"])
        )

    # Docker container check for the GNU SH-2E payload families.
    payload_lane = [
        ("payloads", ["tools/sh_elf_run/generate-targets.sh", "--all", "--check"]),
    ]

    return CheckLanes(
        static=static_checks,
        source=source_checks,
        graph=graph_lane,
        payloads=payload_lane,
    )


def _ordered_steps(lanes: CheckLanes, lane: str) -> list[CommandStep]:
    if lane == "graph":
        return list(lanes.graph)
    if lane == "payloads":
        return list(lanes.payloads)
    ordered: list[CommandStep] = []
    if lane in ("all", "static"):
        ordered.extend(lanes.static)
    if lane in ("all", "source"):
        ordered.extend(lanes.source)
    if lane == "all":
        ordered.extend(lanes.payloads)
        ordered.extend(lanes.graph)
    return ordered


def _execute_lane(
    lanes: CheckLanes, lane: str, state: _RunState | None = None
) -> list[TimedOutcome]:
    active_state = state if state is not None else _RunState()
    if lane == "graph":
        return _run_graph_lane(lanes.graph, state=active_state)
    if lane == "payloads":
        return _run_streams(
            [lanes.payloads], lanes.payloads, stop_on_failure=True, state=active_state
        )

    parallel_steps: list[CommandStep] = []
    if lane in ("all", "static"):
        parallel_steps.extend(lanes.static)
    if lane in ("all", "source"):
        parallel_steps.extend(lanes.source)

    pool = ThreadPoolExecutor(max_workers=6)
    try:
        futures: list[Future[object]] = []
        if lane == "all":
            futures.append(pool.submit(_run_graph_lane, lanes.graph, active_state))
            futures.append(
                pool.submit(_run_sequence, lanes.payloads, stop_on_failure=True, state=active_state)
            )
        futures.extend(
            pool.submit(_timed_run, label, cmd, active_state) for label, cmd in parallel_steps
        )
        _wait_futures(futures, active_state)
        for future in futures:
            if future.done() and not future.cancelled():
                future.result()
    finally:
        pool.shutdown(wait=not active_state.interrupted.is_set(), cancel_futures=True)

    ordered = _ordered_steps(lanes, lane)
    with active_state.lock:
        return [
            active_state.completed[label] for label, _ in ordered if label in active_state.completed
        ]


def _write_status_file(path: Path, outcomes: Sequence[TimedOutcome]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {outcome[0]: outcome[2] for outcome, _ in outcomes}
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lane", choices=LANE_CHOICES, default="all")
    parser.add_argument("--python", default="uv run python")
    parser.add_argument("--uv", default="uv")
    parser.add_argument("--node", default="node")
    parser.add_argument("--romviz-output", default="tmp/romviz/rom-atlas")
    parser.add_argument(
        "--assume-synced",
        action="store_true",
        help="skip preflight kb sync when the caller already synced Memgraph",
    )
    parser.add_argument(
        "--skip-romviz",
        action="store_true",
        help="omit romviz-build from the graph lane",
    )
    parser.add_argument(
        "--with-graph-tests",
        action="store_true",
        help="run graph-marked pytest checks alongside the graph lane",
    )
    parser.add_argument(
        "--status-file",
        type=Path,
        default=None,
        help="write a JSON map of completed check labels to exit codes",
    )
    args = parser.parse_args(argv)
    if (args.assume_synced or args.skip_romviz or args.with_graph_tests) and args.lane not in (
        "all",
        "graph",
    ):
        parser.error(
            "--assume-synced, --skip-romviz, and --with-graph-tests require "
            "--lane graph or --lane all"
        )
    return args


def _finish_run(
    args: argparse.Namespace,
    state: _RunState,
    outcomes: Sequence[TimedOutcome],
) -> int:
    if args.status_file is not None:
        _write_status_file(args.status_file, outcomes)

    failed = 0
    for outcome, elapsed in outcomes:
        if _emit(outcome, elapsed) != 0:
            failed += 1

    if state.interrupted.is_set():
        now = time.monotonic()
        with state.lock:
            still_running = sorted(state.in_flight.items())
        for label, started in still_running:
            print(
                f"interrupted[{label}]: still running after {now - started:.1f}s",
                file=sys.stderr,
                flush=True,
            )
        signum = state.signal_num or signal.SIGTERM
        print(f"terminated by signal {signum}", file=sys.stderr, flush=True)
        return 128 + signum

    if failed:
        scope = "make check" if args.lane == "all" else f"make {args.lane}-check"
        print(f"{scope}: {failed} check(s) failed", file=sys.stderr)
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    lanes = build_lanes(
        args.python,
        args.uv,
        args.node,
        args.romviz_output,
        include_kb_sync=not args.assume_synced,
        include_romviz=not args.skip_romviz,
        include_graph_tests=args.with_graph_tests,
    )
    state = _RunState()
    _ACTIVE_STATE_STACK.append(state)

    previous_sigterm = None
    install_sigterm = threading.current_thread() is threading.main_thread()
    if install_sigterm:

        def _handle_sigterm(signum: int, _frame: object) -> None:
            state.signal_num = signum
            state.interrupted.set()

        previous_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)

    outcomes: list[TimedOutcome] = []
    try:
        outcomes = _execute_lane(lanes, args.lane, state=state)
    finally:
        if install_sigterm and previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)
        _ACTIVE_STATE_STACK.pop()

    return _finish_run(args, state, outcomes)


if __name__ == "__main__":
    raise SystemExit(main())
