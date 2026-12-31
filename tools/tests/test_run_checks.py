"""Composable `make check` runner isolates lanes and bounds read-only graph concurrency."""

import json
import os
import signal
import sys
import threading
import time

import pytest

from tools import run_checks


def test_lanes_partition_static_source_graph_and_payload_checks():
    lanes = run_checks.build_lanes("uv run python", "uv", "node", "tmp/romviz/rom-atlas")

    static_labels = {label for label, _ in lanes.static}
    source_labels = {label for label, _ in lanes.source}
    graph_labels = [label for label, _ in lanes.graph]
    payload_labels = {label for label, _ in lanes.payloads}

    assert static_labels == {
        "ruff-check",
        "ruff-format",
        "ty-check",
        "deptry-root",
        "deptry-kb",
        "deptry-romcore",
        "check-architecture",
        "vulture",
        "file-limits",
        "shellcheck",
        "actionlint",
        "tombi",
        "check-asm",
    }
    assert {
        "doc-contracts",
        "projection-contract",
        "single-source",
        "rom-supersessions",
        "rom-address-profiles",
        "runtime-targets",
        "definition-projections",
        "rom-homology",
        "telemetry-def",
        "patch-pack",
        "node-app",
    } <= source_labels
    assert graph_labels == [
        "kb-sync",
        "kb-check",
        "rom-defs",
        "patch-overlays",
        "validate-map-switching",
        "romviz-build",
    ]
    assert lanes.payloads == [
        ("payloads", ["tools/sh_elf_run/generate-targets.sh", "--all", "--check"]),
    ]

    # Lanes must stay mutually disjoint and exclude retired gates.
    all_sets = (static_labels, source_labels, set(graph_labels), payload_labels)
    assert sum(len(group) for group in all_sets) == len(set().union(*all_sets))
    assert "kb-bench" not in set().union(*all_sets)
    assert "version-index" not in set().union(*all_sets)
    assert "build-tracker" not in set().union(*all_sets)
    assert "architecture" not in set().union(*all_sets)


def test_main_runs_all_lanes_and_returns_nonzero_on_failure(monkeypatch, capsys):
    seen = []

    def fake_run(label, argv):
        seen.append(label)
        code = 1 if label == "single-source" else 0
        return label, argv, code, f"out {label}\n", f"err {label}\n" if code else ""

    monkeypatch.setattr(run_checks, "_run_command", fake_run)
    assert run_checks.main([]) == 1
    assert "ruff-check" in seen
    assert "doc-contracts" in seen
    assert "single-source" in seen
    assert "kb-sync" in seen
    assert "kb-check" in seen
    assert "payloads" in seen
    captured = capsys.readouterr()
    assert "1 check(s) failed" in captured.err
    assert "progress[single-source]: FAIL (rc=1)" in captured.err


def test_source_and_graph_lanes_run_independently_without_static_or_docker(monkeypatch, capsys):
    seen_source = []
    seen_graph = []

    def fake_source(label, argv):
        seen_source.append(label)
        return label, argv, 0, "", ""

    monkeypatch.setattr(run_checks, "_run_command", fake_source)
    assert run_checks.main(["--lane", "source"]) == 0
    assert "doc-contracts" in seen_source
    assert "single-source" in seen_source
    assert "ruff-check" not in seen_source
    assert "kb-sync" not in seen_source
    assert "kb-check" not in seen_source
    assert "payloads" not in seen_source

    def fake_graph(label, argv):
        seen_graph.append(label)
        return label, argv, 0, "", ""

    monkeypatch.setattr(run_checks, "_run_command", fake_graph)
    capsys.readouterr()
    assert run_checks.main(["--lane", "graph"]) == 0
    assert seen_graph[0] == "kb-sync"
    assert set(seen_graph) == {
        "kb-sync",
        "kb-check",
        "rom-defs",
        "patch-overlays",
        "validate-map-switching",
        "romviz-build",
    }
    captured = capsys.readouterr()
    emitted = [
        line.split("]:", 1)[0].removeprefix("check[")
        for line in captured.out.splitlines()
        if line.startswith("check[")
    ]
    assert emitted == [
        "kb-sync",
        "kb-check",
        "rom-defs",
        "patch-overlays",
        "validate-map-switching",
        "romviz-build",
    ]
    assert "progress[kb-sync]: PASS" in captured.err
    assert "progress[kb-check]: PASS" in captured.err


def test_graph_lane_preflights_kb_sync_before_concurrent_readers_and_aborts_on_sync_failure(
    monkeypatch,
):
    sync_done = threading.Event()
    saw_reader_before_sync = False
    barrier = threading.Barrier(3, timeout=5)
    heavy_active = 0
    heavy_overlap = False
    heavy_order: list[str] = []
    guard = threading.Lock()

    def fake_run(label, argv):
        nonlocal saw_reader_before_sync, heavy_active, heavy_overlap
        if label == "kb-sync":
            sync_done.set()
            return label, argv, 0, "", ""
        if not sync_done.is_set():
            saw_reader_before_sync = True
        if label in ("kb-check", "rom-defs", "romviz-build"):
            barrier.wait()
        if label in ("romviz-build", "graph-tests"):
            with guard:
                heavy_active += 1
                if heavy_active > 1:
                    heavy_overlap = True
                heavy_order.append(label)
            try:
                return label, argv, 0, "", ""
            finally:
                with guard:
                    heavy_active -= 1
        return label, argv, 0, "", ""

    monkeypatch.setattr(run_checks, "_run_command", fake_run)
    assert run_checks.main(["--lane", "graph", "--with-graph-tests"]) == 0
    assert not saw_reader_before_sync
    assert not heavy_overlap
    assert heavy_order == ["romviz-build", "graph-tests"]

    seen_after_fail: list[str] = []

    def fail_sync(label, argv):
        seen_after_fail.append(label)
        return label, argv, 6 if label == "kb-sync" else 0, "", "sync failed\n"

    monkeypatch.setattr(run_checks, "_run_command", fail_sync)
    assert run_checks.main(["--lane", "graph", "--with-graph-tests"]) == 1
    assert seen_after_fail == ["kb-sync"]


def test_graph_lane_flags_and_status_file_decouple_kb_check_from_graph_tests(monkeypatch, tmp_path):
    seen: list[str] = []

    def fake_run(label, argv):
        seen.append(label)
        rc = 1 if label == "graph-tests" else 0
        return label, argv, rc, "", ""

    monkeypatch.setattr(run_checks, "_run_command", fake_run)
    status_file = tmp_path / "status.json"
    assert (
        run_checks.main(
            [
                "--lane",
                "graph",
                "--assume-synced",
                "--skip-romviz",
                "--with-graph-tests",
                "--status-file",
                str(status_file),
            ]
        )
        == 1
    )
    assert set(seen) == {
        "kb-check",
        "rom-defs",
        "patch-overlays",
        "validate-map-switching",
        "graph-tests",
    }
    assert "kb-sync" not in seen
    assert "romviz-build" not in seen
    status = json.loads(status_file.read_text(encoding="utf-8"))
    assert status == {
        "kb-check": 0,
        "rom-defs": 0,
        "patch-overlays": 0,
        "validate-map-switching": 0,
        "graph-tests": 1,
    }

    with pytest.raises(SystemExit):
        run_checks.main(["--lane", "source", "--skip-romviz"])
    with pytest.raises(SystemExit):
        run_checks.main(["--lane", "source", "--assume-synced"])


def test_sigterm_flushes_completed_output_in_canonical_order_and_writes_status(
    monkeypatch, tmp_path, capsys
):
    release_stuck = threading.Event()

    def fake_run(label, argv):
        if label in ("rom-defs", "patch-overlays"):
            return label, argv, 0, f"{label} ok\n", ""
        if label == "validate-map-switching":
            return label, argv, 0, "map-switching ok\n", ""
        if label == "kb-check":
            deadline = threading.Event()
            while True:
                state = run_checks._current_state()
                if state is not None and "validate-map-switching" in state.completed:
                    break
                deadline.wait(0.01)
            os.kill(os.getpid(), signal.SIGTERM)
            release_stuck.wait(timeout=5)
            return label, argv, 143, "", ""
        release_stuck.wait(timeout=5)
        return label, argv, 143, "", ""

    monkeypatch.setattr(run_checks, "_run_command", fake_run)
    status_file = tmp_path / "sigterm-status.json"
    try:
        rc = run_checks.main(
            [
                "--lane",
                "graph",
                "--assume-synced",
                "--skip-romviz",
                "--with-graph-tests",
                "--status-file",
                str(status_file),
            ]
        )
    finally:
        release_stuck.set()

    assert rc == 128 + signal.SIGTERM
    captured = capsys.readouterr()
    emitted = [
        line.split("]:", 1)[0].removeprefix("check[")
        for line in captured.out.splitlines()
        if line.startswith("check[")
    ]
    assert emitted == ["rom-defs", "patch-overlays", "validate-map-switching"]
    assert "rom-defs ok" in captured.out
    assert "patch-overlays ok" in captured.out
    assert "map-switching ok" in captured.out
    assert "interrupted[kb-check]: still running" in captured.err
    assert "terminated by signal" in captured.err
    status = json.loads(status_file.read_text(encoding="utf-8"))
    assert status == {"rom-defs": 0, "patch-overlays": 0, "validate-map-switching": 0}


def test_sigterm_terminates_real_child_subprocess_promptly(monkeypatch, tmp_path):
    fast_cmd = [sys.executable, "-c", "print('fast-done')"]
    slow_cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
    custom_lanes = run_checks.CheckLanes(
        static=[],
        source=[],
        graph=[("kb-check", slow_cmd), ("rom-defs", fast_cmd)],
        payloads=[],
    )
    monkeypatch.setattr(run_checks, "build_lanes", lambda *a, **kw: custom_lanes)

    def send_term():
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            state = run_checks._current_state()
            if state is not None and "rom-defs" in state.completed and state.active_procs:
                os.kill(os.getpid(), signal.SIGTERM)
                return
            time.sleep(0.02)

    sender = threading.Thread(target=send_term, daemon=True)
    sender.start()
    started = time.monotonic()
    status_file = tmp_path / "real-sigterm.json"
    rc = run_checks.main(["--lane", "graph", "--assume-synced", "--status-file", str(status_file)])
    elapsed = time.monotonic() - started
    sender.join(timeout=2)

    assert rc == 128 + signal.SIGTERM
    assert elapsed < 5.0
    status = json.loads(status_file.read_text(encoding="utf-8"))
    assert status["rom-defs"] == 0
    assert status.get("kb-check") != 0
