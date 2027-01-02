"""Verify workflow path routing covers KB inputs, pytest plugins, imports, and renames."""

from __future__ import annotations

import ast
import json
import subprocess
import tomllib
from pathlib import Path

import yaml

from kb import fingerprint
from tools.ci import route_verify

ROOT = Path(__file__).resolve().parents[2]


def _module_index() -> dict[str, str]:
    index: dict[str, str] = {}
    sibling_dirs = {
        ROOT / "tools",
        ROOT / "patches",
        ROOT / "tools" / "sh_elf_run",
        ROOT / "tools" / "memgraph",
        ROOT / "tools" / "mapkit",
        ROOT / "tools" / "logs",
    }
    for base in (
        ROOT / "tools",
        ROOT / "patches",
        ROOT / "tools" / "kb" / "src",
        ROOT / "tools" / "romcore" / "src",
    ):
        for path in base.rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            rel = path.relative_to(base) if base.name == "src" else path.relative_to(ROOT)
            parts = list(rel.with_suffix("").parts)
            if parts[-1] == "__init__":
                parts = parts[:-1]
            if parts:
                index[".".join(parts)] = str(path.relative_to(ROOT))
            if path.parent in sibling_dirs:
                index.setdefault(path.stem, str(path.relative_to(ROOT)))
    return index


def _import_closure(roots: list[str], index: dict[str, str]) -> set[str]:
    seen = set(roots)
    queue = list(roots)
    while queue:
        current = queue.pop()
        tree = ast.parse((ROOT / current).read_text(encoding="utf-8"), filename=current)
        pkg = current.rsplit("/", 1)[0].replace("/", ".")
        pkg = pkg.removeprefix("tools.kb.src.").removeprefix("tools.romcore.src.")
        modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    modules.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    pkg_parts = pkg.split(".")
                    up = pkg_parts[: len(pkg_parts) - node.level + 1]
                    base = ".".join(up + ([base] if base else []))
                if base:
                    modules.add(base)
                    for alias in node.names:
                        modules.add(f"{base}.{alias.name}")
        for module in modules:
            candidate = module
            while candidate:
                target = index.get(candidate)
                if target is not None:
                    if target not in seen:
                        seen.add(target)
                        queue.append(target)
                    break
                if "." not in candidate:
                    break
                candidate = candidate.rsplit(".", 1)[0]
    return seen


def test_every_kb_fingerprint_input_triggers_graph_and_kb_tests():
    missed_graph: list[str] = []
    missed_kb: list[str] = []
    for path in sorted(fingerprint.inputs()):
        decision = route_verify.route_paths([path])
        if not decision.graph:
            missed_graph.append(path)
        if not decision.kb_tests:
            missed_kb.append(path)
    assert not missed_graph, f"KB fingerprint inputs missed by graph job: {missed_graph[:10]}"
    assert not missed_kb, f"KB fingerprint inputs missed by kb_tests shard: {missed_kb[:10]}"


def test_global_pytest_plugins_in_pyproject_trigger_all_pytest_jobs():
    with (ROOT / "pyproject.toml").open("rb") as handle:
        addopts = tomllib.load(handle)["tool"]["pytest"]["ini_options"].get("addopts", [])
    plugins: list[str] = []
    for i, opt in enumerate(addopts):
        if opt == "-p" and i + 1 < len(addopts):
            plugins.append(addopts[i + 1])
        elif opt.startswith("-p") and len(opt) > 2:
            plugins.append(opt[2:])
    assert plugins
    for plugin in plugins:
        if plugin.startswith("no:"):
            continue
        rel = plugin.replace(".", "/") + ".py"
        assert (ROOT / rel).is_file(), f"configured pytest plugin {plugin} not found at {rel}"
        decision = route_verify.route_paths([rel])
        assert decision.graph, f"{rel} must trigger graph tests"
        assert decision.kb_tests, f"{rel} must trigger kb_tests"
        assert decision.patches_tests, f"{rel} must trigger patches_tests"
        assert decision.tools_tests, f"{rel} must trigger tools_tests"


def test_transitive_import_closures_are_covered_by_each_job():
    index = _module_index()
    shards = {
        "kb_tests": (
            [str(p.relative_to(ROOT)) for p in (ROOT / "tools" / "kb" / "tests").rglob("*.py")],
            lambda d: d.kb_tests,
        ),
        "patches_tests": (
            [str(p.relative_to(ROOT)) for p in (ROOT / "patches" / "tests").rglob("*.py")],
            lambda d: d.patches_tests,
        ),
        "tools_tests": (
            [
                str(p.relative_to(ROOT))
                for rel in (
                    "tools/tests",
                    "tools/mapkit/tests",
                    "tools/memgraph/tests",
                    "tools/diagnostics/tests",
                    "tools/logs/tests",
                    "tools/hitachi_flasher/tests",
                    "tools/romviz/tests",
                )
                for p in (ROOT / rel).rglob("*.py")
            ],
            lambda d: d.tools_tests,
        ),
        "firmware": (
            [str(p.relative_to(ROOT)) for p in (ROOT / "tools" / "sh_elf_run").rglob("*.py")],
            lambda d: d.firmware,
        ),
        "graph": (
            [
                "tools/run_checks.py",
                "tools/romviz/build.py",
                "tools/diagnostic_context.py",
                "tools/projection_check.py",
                "tools/memgraph/load_vendor.py",
                "tools/memgraph/ingest_diagnostics.py",
                "tools/kb/src/kb/api.py",
                "tools/kb/src/kb/census_graph.py",
                "tools/kb/src/kb/_graph_external.py",
                "tools/kb/src/kb/cli.py",
            ],
            lambda d: d.graph,
        ),
    }
    for name, (roots, predicate) in shards.items():
        missed = sorted(
            path
            for path in _import_closure(roots, index)
            if not predicate(route_verify.route_paths([path]))
        )
        assert not missed, f"{name} missed transitive imports: {missed}"


def test_non_python_dependencies_and_docs_routing():
    assert route_verify.route_paths(["defs/rom-defs/JK08A.json"]).patches_tests
    assert route_verify.route_paths(
        ["tools/ghidra/EmulateMapSwitchingComposition.java"]
    ).patches_tests
    assert route_verify.route_paths(["patches/hardware-results.toml"]).tools_tests
    assert route_verify.route_paths(["tools/protocols/can_telemetry_wire.py"]).graph
    for kb_source in ("kb/ram/bfs.toml", "l0/7mfk/funcs.csv"):
        kb_decision = route_verify.route_paths([kb_source])
        assert kb_decision.graph, kb_source
        assert kb_decision.kb_tests, kb_source
        assert kb_decision.patches_tests, kb_source
        assert kb_decision.tools_tests, kb_source
    for layer0_path in (
        "tools/romcore/src/romcore/rom.py",
        "tools/protocols/live_tuning_protocol.py",
        "defs/telemetry/can-telemetry-schema.json",
    ):
        decision = route_verify.route_paths([layer0_path])
        assert decision.firmware, layer0_path
        assert decision.graph, layer0_path
        assert decision.patches_tests, layer0_path
        assert decision.tools_tests, layer0_path

    docs = route_verify.route_paths(["README.md", "docs/notes.md"])
    assert not docs.firmware
    assert not docs.graph
    assert not docs.kb_tests
    assert not docs.patches_tests
    assert not docs.tools_tests
    assert not docs.pin_tracer
    assert docs.github_outputs()["has_offline"] == "false"


def test_markdown_only_edits_under_patches_and_tools_skip_heavy_gates():
    pure_docs = (
        "patches/launch_control/launch-control.md",
        "patches/live_tuning/live-tuning.md",
        "patches/runtime-reservations.md",
        "tools/romviz/README.md",
        "tools/mapkit/README.md",
        "tools/kb/README.md",
        "tools/pin-tracer/README.md",
        "tools/map-analysis-pipeline.md",
        "defs/README.md",
        "defs/analysis/tcm/README.md",
        "refs/README.md",
    )
    for doc in pure_docs:
        decision = route_verify.route_paths([doc])
        assert not decision.firmware, doc
        assert not decision.graph, doc
        assert not decision.kb_tests, doc
        assert not decision.patches_tests, doc
        assert not decision.tools_tests, doc
        assert not decision.pin_tracer, doc
        assert decision.github_outputs()["has_offline"] == "false", doc

    # Markdown docs explicitly checked by offline tools tests skip firmware and graph.
    tools_tested_docs = (
        "patches/rom-builder.md",
        "tools/README.md",
        "tools/ghidra/README.md",
        "defs/analysis/ignition/JK08A.ignition-output.md",
        "defs/analysis/calibration/JK08A.notes.md",
        "rom-images/README.md",
        "rom-images/23710-JK08A/README.md",
        "rom-images/31000-JK04C/README.md",
    )
    for doc in tools_tested_docs:
        decision = route_verify.route_paths([doc])
        assert not decision.firmware, doc
        assert not decision.graph, doc
        assert not decision.kb_tests, doc
        assert not decision.patches_tests, doc
        assert decision.tools_tests, doc

    # KB specification edits run KB tests without firmware or graph gates.
    kb_spec = route_verify.route_paths(["tools/kb/SPEC.md"])
    assert not kb_spec.firmware
    assert not kb_spec.graph
    assert kb_spec.kb_tests
    assert not kb_spec.patches_tests
    assert not kb_spec.tools_tests

    # Markdown files inside kb/ remain covered by KB and graph gates.
    kb_doc = route_verify.route_paths(["kb/notes.md"])
    assert kb_doc.graph
    assert kb_doc.kb_tests
    assert not kb_doc.firmware

    # Non-Markdown code and contract edits under patches/ and tools/ still trigger heavy gates.
    patch_code = route_verify.route_paths(["patches/build_rom.py"])
    assert patch_code.firmware
    assert patch_code.graph
    assert patch_code.patches_tests

    patch_contract = route_verify.route_paths(["patches/features.toml"])
    assert patch_contract.firmware
    assert patch_contract.graph
    assert patch_contract.patches_tests

    romviz_code = route_verify.route_paths(["tools/romviz/build.py"])
    assert not romviz_code.firmware
    assert romviz_code.graph
    assert romviz_code.tools_tests

    pin_tracer_code = route_verify.route_paths(["tools/pin-tracer/index.js"])
    assert pin_tracer_code.pin_tracer

    release_workflow = route_verify.route_paths([".github/workflows/release.yml"])
    assert release_workflow.tools_tests
    assert not release_workflow.firmware
    assert not release_workflow.graph
    assert not release_workflow.kb_tests
    assert not release_workflow.patches_tests


def test_projected_markdown_files_in_projections_toml_trigger_graph():
    with (ROOT / "tools" / "kb" / "projections.toml").open("rb") as handle:
        entries = tomllib.load(handle)["projection"]
    projected_md = sorted(
        {
            target
            for entry in entries
            if (target := str(entry["path"]).split("#", 1)[0].strip()).endswith(".md")
        }
    )
    assert projected_md == [
        "AGENTS.md",
        "patches/can_telemetry/can-telemetry.md",
        "rom-images/support-matrix.md",
    ]
    for path in projected_md:
        decision = route_verify.route_paths([path])
        assert decision.graph, f"projected Markdown {path} must trigger graph checks"
        assert not decision.firmware, f"projected Markdown {path} must not trigger firmware gate"

    # AGENTS.md and rom-images/support-matrix.md are also validated by offline tools tests.
    assert route_verify.route_paths(["AGENTS.md"]).tools_tests
    assert route_verify.route_paths(["rom-images/support-matrix.md"]).tools_tests


def test_changed_files_includes_both_paths_on_rename(tmp_path):
    git = ["git", "-C", str(tmp_path)]
    subprocess.run([*git, "init", "-q"], check=True, capture_output=True)
    subprocess.run([*git, "config", "user.email", "test@example.com"], check=True)
    subprocess.run([*git, "config", "user.name", "Test"], check=True)
    (tmp_path / "patches").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "patches" / "moved.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run([*git, "add", "patches/moved.py"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "init"], check=True)
    base = subprocess.run(
        [*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    subprocess.run([*git, "mv", "patches/moved.py", "docs/moved.py"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "move"], check=True)
    head = subprocess.run(
        [*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()

    paths = route_verify.changed_files(base, head, cwd=tmp_path)
    assert paths == ["docs/moved.py", "patches/moved.py"]
    decision = route_verify.route_paths(paths)
    assert decision.firmware
    assert decision.patches_tests
    assert decision.tools_tests


def test_need_match_cache_and_warm_kb_cache_routing():
    assert route_verify.route_paths(["README.md"]).github_outputs()["need_match_cache"] == "false"
    assert (
        route_verify.route_paths(["tools/pin-tracer/index.js"]).github_outputs()["need_match_cache"]
        == "false"
    )
    assert (
        route_verify.route_paths(["tools/tests/test_foo.py"]).github_outputs()["need_match_cache"]
        == "false"
    )
    assert (
        route_verify.route_paths(["tools/kb/src/kb/sites.py"]).github_outputs()["need_match_cache"]
        == "true"
    )
    warmer = route_verify.route_paths(["tools/ci/warm_kb_cache.py"])
    assert warmer.graph
    assert warmer.kb_tests
    assert warmer.tools_tests
    assert not warmer.firmware
    assert not warmer.pin_tracer
    assert warmer.github_outputs()["need_match_cache"] == "true"


def test_pure_patch_and_patch_pack_edits_skip_kb_core_safely():
    pure_patch_files = (
        "patches/build_rom.py",
        "patches/runtime_targets.py",
        "patches/map_switching/map-switching-adapters.s",
        "patches/archetype-templates.json",
        "patches/checksum-layouts.toml",
        "tools/rom_builder/builder.py",
        "tools/protocols/live_tuning_protocol.py",
    )
    for path in pure_patch_files:
        decision = route_verify.route_paths([path])
        assert not decision.kb_tests, f"{path} should skip kb-core/kb-write shards"
        assert decision.patches_tests, f"{path} must still run patches tests"
        assert decision.firmware, f"{path} must still run firmware gate"
        shards = {shard["shard"] for shard in decision.offline_matrix()}
        assert "kb-core" not in shards
        assert "kb-write" not in shards
        assert "patches" in shards

    patch_pack_and_tests = (
        "defs/patch-pack/index.json",
        "defs/patch-pack/7mfk.json",
        "tools/mapkit/build_patch_pack.py",
        "tools/mapkit/_patch_pack_sections.py",
        "tools/mapkit/_patch_pack_overlays.py",
        "tools/mapkit/_patch_pack_overlays_live.py",
        "tools/mapkit/_patch_pack_overlays_validate.py",
        "patches/tests/core/test_sibling_roms_fleet.py",
    )
    for path in patch_pack_and_tests:
        decision = route_verify.route_paths([path])
        assert not decision.kb_tests, path
        assert not decision.graph, path
        assert not decision.firmware, path
        assert decision.patches_tests, path
        assert decision.tools_tests, path
        assert decision.github_outputs()["need_match_cache"] == "false", path

    # KB contracts, interp registries, L0 exports, and KB-referenced files still require kb-core.
    kb_coupled = (
        "defs/registries/JK08A.interp.csv",
        "l0/7mfk/funcs.csv",
        "patches/features.toml",
        "patches/rom-address-profiles.toml",
        "patches/runtime-bindings.toml",
        "patches/hardware-results.toml",
        "patches/map_switching/map-switching-layout.toml",
        "patches/tests/core/test_rom_address_profiles.py",
        "tools/mapkit/definition_projections_registry.py",
    )
    for path in kb_coupled:
        decision = route_verify.route_paths([path])
        assert decision.kb_tests, path
        assert decision.graph, path
        assert decision.github_outputs()["need_match_cache"] == "true", path


def test_every_kb_test_evidence_path_triggers_graph_and_kb_tests():
    referenced: set[str] = set()
    for toml_path in sorted((ROOT / "kb").rglob("*.toml")):
        doc = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        stack: list[object] = [doc]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                if node.get("kind") == "test" and isinstance(node.get("path"), str):
                    target = node["path"]
                    if not target.startswith("git:"):
                        referenced.add(target)
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)

    assert referenced, "expected non-git test evidence paths in kb/"
    for rel_path in sorted(referenced):
        decision = route_verify.route_paths([rel_path])
        assert decision.graph, f"KB test evidence {rel_path} must trigger graph checks"
        assert decision.kb_tests, f"KB test evidence {rel_path} must trigger kb_tests"


def test_firmware_layouts_path_level_targeting_and_non_registered_filtering():
    lt_fused = route_verify.route_paths(["patches/live_tuning/live-tuning-fused-hooks.s"])
    assert lt_fused.firmware
    assert lt_fused.firmware_layouts == (
        "1bu4a",
        "1ek7a",
        "1me3b",
        "1mh2a",
        "1my2a",
        "1nk6a",
        "1pn5a",
        "1ww3b",
        "3wj0c",
        "6ga0b",
        "6gc0b",
        "6ge0c",
        "6wa0b",
        "ey00e",
        "jl26b",
    )
    assert lt_fused.github_outputs()["firmware_layouts"] == (
        "1bu4a,1ek7a,1me3b,1mh2a,1my2a,1nk6a,1pn5a,1ww3b,3wj0c,6ga0b,6gc0b,6ge0c,6wa0b,ey00e,jl26b"
    )
    assert not lt_fused.kb_tests

    lt_shared = route_verify.route_paths(["patches/live_tuning/live-tuning-protocol.s"])
    assert lt_shared.firmware
    assert lt_shared.firmware_layouts == ()

    lc_7mfk = route_verify.route_paths(["patches/launch_control/launch-control-rpm.s"])
    assert lc_7mfk.firmware
    assert lc_7mfk.firmware_layouts == ("7mfk",)

    ri_shared = route_verify.route_paths(["patches/rotational_idle/rotational-idle-engine.s"])
    assert ri_shared.firmware
    assert ri_shared.firmware_layouts == ()

    sibling_1nd = route_verify.route_paths(["rom-images/23710-1ND3B/1ND3B.bin"])
    assert sibling_1nd.firmware
    assert sibling_1nd.firmware_layouts == ("1nd",)

    multi = route_verify.route_paths(
        [
            "tools/sh_elf_run/verify_live_tuning_1me3b.py",
            "tools/sh_elf_run/stock_1ek7a_ignition_consumers.s",
        ]
    )
    assert multi.firmware
    assert multi.firmware_layouts == ("1ek7a", "1me3b")
    assert multi.firmware_tier == "deep"
    assert multi.github_outputs()["firmware_layouts"] == "1ek7a,1me3b"
    assert multi.github_outputs()["firmware_tier"] == "deep"

    ram_test = route_verify.route_paths(["tools/sh_elf_run/verify_sh7059_ram_test.py"])
    assert ram_test.firmware
    assert ram_test.firmware_layouts == ()
    assert ram_test.firmware_tier == "deep"
    assert ram_test.github_outputs()["firmware_layouts"] == "all"
    assert ram_test.github_outputs()["firmware_tier"] == "deep"

    for deep_path in (
        "patches/ignition_literal_consumers.py",
        "tools/sh_elf_run/harness-sh7059-ram-test.c",
    ):
        deep_decision = route_verify.route_paths([deep_path])
        assert deep_decision.firmware, deep_path
        assert deep_decision.firmware_tier == "deep", deep_path
        assert deep_decision.github_outputs()["firmware_tier"] == "deep", deep_path

    assert lt_fused.firmware_tier == "auto"
    assert lt_fused.github_outputs()["firmware_tier"] == "auto"

    mixed = route_verify.route_paths(
        [
            "tools/sh_elf_run/verify_live_tuning_1me3b.py",
            "patches/build_rom.py",
        ]
    )
    assert mixed.firmware
    assert mixed.firmware_layouts == ()
    assert mixed.github_outputs()["firmware_layouts"] == "all"

    for non_target_rom in (
        "rom-images/31000-JK04C/JK04C.bin",
        "rom-images/23710-6GG0C/6GG0C.bin",
    ):
        decision = route_verify.route_paths([non_target_rom])
        assert not decision.firmware, non_target_rom
        assert decision.firmware_layouts == ()
        assert decision.github_outputs()["firmware_layouts"] == ""

    registered_1pn5a = route_verify.route_paths(["rom-images/23710-1PN5A/1PN5A.bin"])
    assert registered_1pn5a.firmware
    assert registered_1pn5a.firmware_layouts == ("1pn5a",)

    registered_6ge0c = route_verify.route_paths(["rom-images/23710-6GE0C/6GE0C.bin"])
    assert registered_6ge0c.firmware
    assert registered_6ge0c.firmware_layouts == ("6ge0c",)

    registered_jk75c = route_verify.route_paths(["rom-images/23710-JK75C/JK75C.bin"])
    assert registered_jk75c.firmware
    assert registered_jk75c.firmware_layouts == ("jk75c",)

    registered_jk71b = route_verify.route_paths(["rom-images/23710-JK71B/JK71B.bin"])
    assert registered_jk71b.firmware
    assert registered_jk71b.firmware_layouts == ("jk71b",)


def _git_commit_repo(repo: Path, files: dict[str, str], msg: str) -> str:
    git = ["git", "-C", str(repo)]
    for rel, content in files.items():
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content, encoding="utf-8")
        subprocess.run([*git, "add", rel], check=True)
    subprocess.run([*git, "commit", "-q", "-m", msg], check=True)
    return subprocess.run(
        [*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_firmware_layouts_git_diff_inspection_for_multi_layout_registries(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo)]
    subprocess.run([*git, "init", "-q"], check=True, capture_output=True)
    subprocess.run([*git, "config", "user.email", "test@example.com"], check=True)
    subprocess.run([*git, "config", "user.name", "Test"], check=True)

    base_profiles = (
        "schema_version = 4\n"
        "[layout.7mfk]\nroms = ['JK08A']\ninterp_model = 'split'\ncvtc_model = 'single_exhaust'\n"
        "[layout.7mfk.capabilities]\nrolling_launch = true\n"
        "[layout.1ek7a]\nroms = ['1EK7A']\ninterp_model = 'fused'\ncvtc_model = 'vq37'\n"
        "free_rom_start = 0x162000\n"
        "[layout.1nd]\nroms = ['1ND0A', '1ND3B']\ninterp_model = 'fused'\ncvtc_model = 'vq37'\n"
        "free_rom_start = 0x160000\n"
        "[layout.1me3b]\nroms = ['1ME3B']\ninterp_model = 'fused'\ncvtc_model = 'vq37'\n"
        "free_rom_start = 0x162000\n"
    )
    base_homology = (
        "[family.sh7058_7mfk]\nmcu = 'SH7058'\nmembers = ['JK08A']\n"
        "layouts = { 7mfk = 'JK08A' }\n"
        "[family.sh7059_1ek7a]\nmcu = 'SH7059'\nmembers = ['1EK7A']\n"
        "layouts = { 1ek7a = '1EK7A' }\n"
        "[family.sh7059_1nd]\nmcu = 'SH7059'\nmembers = ['1ND0A', '1ND3B']\n"
        "layouts = { 1nd = '1ND0A' }\n"
        "[family.sh7059_1me3b]\nmcu = 'SH7059'\nmembers = ['1ME3B']\n"
        "layouts = { 1me3b = '1ME3B' }\n"
    )
    base_bindings = (
        "schema_version = 1\ncanonical_layout = '7mfk'\n"
        "[images]\n1EK7A = '1ek7a'\n1ND0A = '1nd'\n"
        "[canonical_symbols.map_switching]\nselector = 1\n"
        "[map_hook_keys.1nd]\n'00021850' = 'stationary_rx_dispatch'\n"
        "[layouts.7mfk.field_bits]\nascd_main = 7\n"
        "[layouts.1nd.field_bits]\nascd_main = 5\n"
    )
    base_fuel_cut = (
        "schema_version = 1\n"
        "[target.1ND0A]\ncaps_values = [612, 596]\n"
        "[target.1ND3B]\ninherits = '1ND0A'\n"
        "[target.1ME3B]\ncaps_values = [612, 596]\n"
    )
    base_checksums = (
        "schema_version = 2\n"
        "[layout.sh7059_1ek7a]\nroms = ['1EK7A']\nrom_size = 0x180000\n"
        "[layout.sh7059_1nd]\nroms = ['1ND0A', '1ND3B']\nrom_size = 0x180000\n"
    )
    base_templates = json.dumps(
        {
            "schema_version": 1,
            "templates": [
                {"template_id": "live_tuning:live-tuning-fused-hooks", "v": 1},
                {"template_id": "map_switching:map-switching-adapters", "v": 1},
            ],
        }
    )

    base = _git_commit_repo(
        repo,
        {
            "patches/rom-address-profiles.toml": base_profiles,
            "rom-images/homology.toml": base_homology,
            "patches/runtime-bindings.toml": base_bindings,
            "defs/registries/vq37-native-fuel-cut.toml": base_fuel_cut,
            "patches/checksum-layouts.toml": base_checksums,
            "patches/archetype-templates.json": base_templates,
        },
        "base",
    )

    # 1. Single-layout edit in rom-address-profiles.toml targets only 1ek7a.
    h1 = _git_commit_repo(
        repo,
        {"patches/rom-address-profiles.toml": base_profiles.replace("0x162000", "0x162100", 1)},
        "edit 1ek7a profile",
    )
    d1 = route_verify.route_changes(
        route_verify.changed_files(base, h1, cwd=repo), base=base, head=h1, root=repo
    )
    assert d1.firmware
    assert d1.firmware_layouts == ("1ek7a",)

    # 2. Single-layout edits across runtime-bindings, fuel-cut, checksums, and 1me3b template.
    h2 = _git_commit_repo(
        repo,
        {
            "patches/rom-address-profiles.toml": base_profiles,
            "patches/runtime-bindings.toml": base_bindings.replace(
                "stationary_rx_dispatch", "stationary_rx_dispatch_v2"
            ),
            "defs/registries/vq37-native-fuel-cut.toml": base_fuel_cut.replace(
                "[612, 596]", "[620, 600]", 1
            ),
            "patches/checksum-layouts.toml": base_checksums.replace("0x180000", "0x180004", 1),
            "patches/archetype-templates.json": base_templates.replace('"v": 1', '"v": 2', 1),
        },
        "edit scoped 1nd + 1ek7a + 1me3b",
    )
    d2 = route_verify.route_changes(
        route_verify.changed_files(base, h2, cwd=repo), base=base, head=h2, root=repo
    )
    assert d2.firmware
    assert d2.firmware_layouts == ("1ek7a", "1me3b", "1nd")

    # 3. Canonical symbol, canonical layouts.<canonical>.field_bits, or shared template change
    # falls back safely to all layouts; non-canonical layouts.<lid>.field_bits stays scoped.
    h2b = _git_commit_repo(
        repo,
        {
            "patches/runtime-bindings.toml": base_bindings.replace(
                "ascd_main = 5", "ascd_main = 4"
            ),
        },
        "edit non-canonical 1nd field_bits",
    )
    d2b = route_verify.route_changes(
        route_verify.changed_files(h2, h2b, cwd=repo), base=h2, head=h2b, root=repo
    )
    assert d2b.firmware
    assert d2b.firmware_layouts == ("1nd",)

    h2c = _git_commit_repo(
        repo,
        {
            "patches/runtime-bindings.toml": base_bindings.replace(
                "ascd_main = 7", "ascd_main = 6"
            ),
        },
        "edit canonical 7mfk field_bits",
    )
    d2c = route_verify.route_changes(
        route_verify.changed_files(h2b, h2c, cwd=repo), base=h2b, head=h2c, root=repo
    )
    assert d2c.firmware
    assert d2c.firmware_layouts == ()
    assert d2c.github_outputs()["firmware_layouts"] == "all"

    h3 = _git_commit_repo(
        repo,
        {
            "patches/runtime-bindings.toml": base_bindings.replace("selector = 1", "selector = 2"),
        },
        "edit canonical symbol",
    )
    d3 = route_verify.route_changes(
        route_verify.changed_files(h2c, h3, cwd=repo), base=h2c, head=h3, root=repo
    )
    assert d3.firmware
    assert d3.firmware_layouts == ()
    assert d3.github_outputs()["firmware_layouts"] == "all"

    h4 = _git_commit_repo(
        repo,
        {
            "patches/archetype-templates.json": json.dumps(
                {
                    "schema_version": 1,
                    "templates": [
                        {"template_id": "live_tuning:live-tuning-fused-hooks", "v": 2},
                        {"template_id": "map_switching:map-switching-adapters", "v": 2},
                    ],
                }
            ),
        },
        "edit shared map_switching template",
    )
    d4 = route_verify.route_changes(
        route_verify.changed_files(h3, h4, cwd=repo), base=h3, head=h4, root=repo
    )
    assert d4.firmware
    assert d4.firmware_layouts == ()

    # 4. CLI emits firmware_layouts in GITHUB_OUTPUT without match cache on sh_elf_run-scoped PRs.
    h5 = _git_commit_repo(
        repo,
        {
            "tools/sh_elf_run/verify_live_tuning_1me3b.py": "# verifier update\n",
        },
        "edit 1me3b live tuning verifier",
    )
    gh_out = tmp_path / "pr_out.txt"
    assert (
        route_verify.main(
            [
                "--event",
                "pull_request",
                "--base",
                h4,
                "--head",
                h5,
                "--root",
                str(repo),
                "--github-output",
                str(gh_out),
            ]
        )
        == 0
    )
    pr_kv = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines())
    assert pr_kv["firmware"] == "true"
    assert pr_kv["firmware_layouts"] == "1me3b"
    assert pr_kv["firmware_tier"] == "auto"
    assert pr_kv["graph"] == "false"
    assert pr_kv["need_match_cache"] == "false"
    assert pr_kv["match_cache_key"] == ""


def test_route_changes_uses_merge_base_and_head_revision_without_stale_cache(tmp_path):
    from tools.ci import _route_verify_layouts

    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo)]
    subprocess.run([*git, "init", "-q"], check=True, capture_output=True)
    subprocess.run([*git, "config", "user.email", "test@example.com"], check=True)
    subprocess.run([*git, "config", "user.name", "Test"], check=True)

    common_profiles = (
        "schema_version = 4\n"
        "[layout.7mfk]\nroms = ['JK08A']\n"
        "[layout.1ek7a]\nroms = ['1EK7A']\nfree_rom_start = 0x162000\n"
        "[layout.1me3b]\nroms = ['1ME3B']\nfree_rom_start = 0x162000\n"
    )
    common = _git_commit_repo(
        repo,
        {"patches/rom-address-profiles.toml": common_profiles},
        "common base",
    )

    # 1. Working-tree updates are visible immediately (no stale path-only cache).
    assert _route_verify_layouts.registered_layouts(repo) == frozenset({"7mfk", "1ek7a", "1me3b"})
    profiles_file = repo / "patches" / "rom-address-profiles.toml"
    profiles_file.write_text(
        common_profiles + "[layout.1pn5a]\nroms = ['1PN5A']\n", encoding="utf-8"
    )
    assert "1pn5a" in _route_verify_layouts.registered_layouts(repo)
    subprocess.run([*git, "checkout", "--", "patches/rom-address-profiles.toml"], check=True)

    # 2. Diverged base vs PR head: base advances on 1me3b while PR edits 1ek7a and adds 1pn5a.
    subprocess.run([*git, "checkout", "-q", "-b", "pr-branch", common], check=True)
    pr_head = _git_commit_repo(
        repo,
        {
            "patches/rom-address-profiles.toml": (
                common_profiles.replace("0x162000", "0x162100", 1)
                + "[layout.1pn5a]\nroms = ['1PN5A']\n"
            )
        },
        "pr edits 1ek7a and adds 1pn5a",
    )
    # Switch working tree back to diverged base (so working tree does NOT contain 1pn5a).
    subprocess.run([*git, "checkout", "-q", "-B", "main-branch", common], check=True)
    diverged_base = _git_commit_repo(
        repo,
        {
            "patches/rom-address-profiles.toml": (
                common_profiles.replace(
                    "[layout.1me3b]\nroms = ['1ME3B']\nfree_rom_start = 0x162000\n",
                    "[layout.1me3b]\nroms = ['1ME3B']\nfree_rom_start = 0x163000\n",
                )
            )
        },
        "main advances 1me3b independently",
    )
    assert "1pn5a" not in _route_verify_layouts.registered_layouts(repo)
    decision = route_verify.route_changes(
        route_verify.changed_files(diverged_base, pr_head, cwd=repo),
        base=diverged_base,
        head=pr_head,
        root=repo,
    )
    assert decision.firmware
    assert decision.firmware_layouts == ("1ek7a", "1pn5a")


def test_route_verify_feature_layout_bindings_match_feature_manifests():
    from tools.ci import _route_verify_layouts
    from tools.sh_elf_run import verify_ignition_consumers

    index = _route_verify_layouts._load_layout_index(ROOT)
    assert index is not None
    features_doc = tomllib.loads((ROOT / "patches" / "features.toml").read_text(encoding="utf-8"))
    features_by_key = {entry["key"]: entry for entry in features_doc["feature"]}

    def _manifest_layout(rel_path: str) -> str:
        doc = tomllib.loads((ROOT / rel_path).read_text(encoding="utf-8"))
        rom = str(doc["rom"]).upper()
        return index.rom_to_layout[rom]

    # launch_control: payload owner matches rolling_launch capability layouts.
    lc_entry = features_by_key["launch_control"]
    lc_owner = _manifest_layout(lc_entry["manifest"])
    lc_caps = _route_verify_layouts._capability_layouts(index, "rolling_launch")
    assert lc_owner in lc_caps
    assert _route_verify_layouts._LAYOUT_EXACT_PATHS[lc_entry["payloads"]] == lc_caps

    # rotational_idle: payload lock stays on canonical owner, shared template routes to full verify.
    ri_entry = features_by_key["rotational_idle"]
    ri_owners = {_manifest_layout(ri_entry["manifest"])}
    assert _route_verify_layouts._LAYOUT_EXACT_PATHS[ri_entry["payloads"]] == frozenset(ri_owners)
    assert (
        _route_verify_layouts._template_id_layouts(index, "rotational_idle:rotational-idle-engine")
        is None
    )

    # live_tuning: base + discovered per-layout manifests match exact paths; templates use profile
    # interp_model / cvtc_model metadata rather than hardcoded layout IDs.
    from patches import registry as patch_registry

    lt_entry = features_by_key["live_tuning"]
    lt_desc = patch_registry.feature("live_tuning")
    assert "manifests_by_rom" not in lt_entry
    assert "payloads_by_rom" not in lt_entry
    lt_base = _manifest_layout(lt_entry["manifest"])
    assert _route_verify_layouts._LAYOUT_EXACT_PATHS[lt_entry["payloads"]] == frozenset({lt_base})
    split_layouts = _route_verify_layouts._profile_field_layouts(index, "interp_model", "split")
    fused_layouts = _route_verify_layouts._profile_field_layouts(index, "interp_model", "fused")
    vq37_layouts = _route_verify_layouts._profile_field_layouts(index, "cvtc_model", "vq37")
    assert split_layouts is not None and lt_base in split_layouts
    assert fused_layouts is not None and "1me3b" in fused_layouts
    assert (
        _route_verify_layouts._template_id_layouts(index, "live_tuning:live-tuning-hooks")
        == split_layouts
    )
    assert (
        _route_verify_layouts._template_id_layouts(index, "live_tuning:live-tuning-fused-hooks")
        == fused_layouts
    )
    assert (
        _route_verify_layouts._template_id_layouts(
            index, "live_tuning:live-tuning-protocol[LT_VQ37_LIMITERS=1]"
        )
        == vq37_layouts
    )
    assert (
        _route_verify_layouts._template_id_layouts(
            index, "live_tuning:live-tuning-wrappers[LT_HAS_EARLY_RAM_INIT=1,LT_STANDALONE_CAN=1]"
        )
        is None
    )
    for rom, manifest_path in lt_desc.manifest_rom_map.items():
        lid = index.rom_to_layout[rom.upper()]
        assert _route_verify_layouts._LAYOUT_EXACT_PATHS[manifest_path.as_posix()] == frozenset(
            {lid}
        )
    for rom, payload_path in lt_desc.payloads_rom_map.items():
        lid = index.rom_to_layout[rom.upper()]
        assert _route_verify_layouts._LAYOUT_EXACT_PATHS[payload_path.as_posix()] == frozenset(
            {lid}
        )

    # Every stock ignition consumer assembly source is layout-scoped AND deep-tier gated.
    for lid, filename in verify_ignition_consumers.STOCK_SOURCES_BY_LAYOUT.items():
        rel = f"tools/sh_elf_run/{filename}"
        assert _route_verify_layouts._LAYOUT_EXACT_PATHS[rel] == frozenset({lid})
        assert rel in _route_verify_layouts._DEEP_TIER_PATHS


def test_verify_workflow_passes_firmware_layouts_to_firmware_gate():
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "verify.yml").read_text(encoding="utf-8")
    )
    changes_outputs = workflow["jobs"]["changes"]["outputs"]
    assert changes_outputs["firmware_layouts"] == "${{ steps.filter.outputs.firmware_layouts }}"
    assert changes_outputs["firmware_tier"] == "${{ steps.filter.outputs.firmware_tier }}"

    firmware_steps = workflow["jobs"]["firmware"]["steps"]
    verify_step = next(s for s in firmware_steps if s.get("name") == "make verify-firmware")
    assert verify_step["env"]["FIRMWARE_LAYOUTS"] == "${{ needs.changes.outputs.firmware_layouts }}"
    assert verify_step["env"]["FIRMWARE_TIER"] == "${{ needs.changes.outputs.firmware_tier }}"
    assert "FIRMWARE_LAYOUTS=" in verify_step["run"]
    assert "FIRMWARE_TIER=" in verify_step["run"]


def test_docs_routing_and_verify_workflow_wiring():
    for trigger in (
        "docs/index.md",
        "docs/site.toml",
        "docs/guides/live-tuning.md",
        "rom-images/support-matrix.md",
        "patches/hardware-results.toml",
        "patches/features.toml",
        "tools/docs_hardware_status.py",
        "tools/projection_check.py",
        "pyproject.toml",
        "uv.lock",
        ".github/workflows/verify.yml",
    ):
        decision = route_verify.route_paths([trigger])
        assert decision.docs, f"{trigger} must trigger docs job"
        assert decision.github_outputs()["docs"] == "true", trigger

    for non_trigger in ("README.md", "tools/pin-tracer/index.js", "patches/build_rom.py"):
        decision = route_verify.route_paths([non_trigger])
        assert not decision.docs, f"{non_trigger} must not trigger docs job"
        assert decision.github_outputs()["docs"] == "false", non_trigger

    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "verify.yml").read_text(encoding="utf-8")
    )
    assert workflow["jobs"]["changes"]["outputs"]["docs"] == "${{ steps.filter.outputs.docs }}"
    docs_job = workflow["jobs"]["docs"]
    assert (
        docs_job["if"]
        == "github.event_name == 'pull_request' || needs.changes.outputs.docs == 'true'"
    )
