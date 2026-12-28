"""Composable `make check` runner isolates lanes and bounds read-only graph concurrency."""

import threading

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
        "projection-contract",
        "single-source",
        "rom-supersessions",
        "rom-address-profiles",
        "runtime-targets",
        "definition-projections",
        "rom-homology",
        "telemetry-def",
        "node-app",
    } <= source_labels
    assert graph_labels == [
        "kb-check",
        "rom-defs",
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
    assert "single-source" in seen
    assert "kb-check" in seen
    assert "payloads" in seen
    captured = capsys.readouterr()
    assert "1 check(s) failed" in captured.err


def test_source_and_graph_lanes_run_independently_without_static_or_docker(monkeypatch, capsys):
    seen_source = []
    seen_graph = []

    def fake_source(label, argv):
        seen_source.append(label)
        return label, argv, 0, "", ""

    monkeypatch.setattr(run_checks, "_run_command", fake_source)
    assert run_checks.main(["--lane", "source"]) == 0
    assert "single-source" in seen_source
    assert "ruff-check" not in seen_source
    assert "kb-check" not in seen_source
    assert "payloads" not in seen_source

    def fake_graph(label, argv):
        seen_graph.append(label)
        return label, argv, 0, "", ""

    monkeypatch.setattr(run_checks, "_run_command", fake_graph)
    capsys.readouterr()
    assert run_checks.main(["--lane", "graph"]) == 0
    assert set(seen_graph) == {
        "kb-check",
        "rom-defs",
        "validate-map-switching",
        "romviz-build",
    }
    emitted = [
        line.split("]:", 1)[0].removeprefix("check[")
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("check[")
    ]
    assert emitted == [
        "kb-check",
        "rom-defs",
        "validate-map-switching",
        "romviz-build",
    ]


def test_graph_lane_overlaps_kb_check_with_memgraph_and_serializes_heavy_atlas_steps(monkeypatch):
    barrier = threading.Barrier(3, timeout=5)
    heavy_active = 0
    heavy_overlap = False
    heavy_order: list[str] = []
    guard = threading.Lock()

    def fake_run(label, argv):
        nonlocal heavy_active, heavy_overlap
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
    assert not heavy_overlap
    assert heavy_order == ["romviz-build", "graph-tests"]


def test_graph_lane_skip_romviz_and_with_graph_tests_flags(monkeypatch):
    seen: list[str] = []

    def fake_run(label, argv):
        seen.append(label)
        return label, argv, 0, "", ""

    monkeypatch.setattr(run_checks, "_run_command", fake_run)
    assert run_checks.main(["--lane", "graph", "--skip-romviz", "--with-graph-tests"]) == 0
    assert set(seen) == {"kb-check", "rom-defs", "validate-map-switching", "graph-tests"}
    assert "romviz-build" not in seen

    with pytest.raises(SystemExit):
        run_checks.main(["--lane", "source", "--skip-romviz"])
