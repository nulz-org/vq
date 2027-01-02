"""Classify changed repository paths into Verify workflow jobs."""

from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from tools.ci._route_verify_layouts import (
    requires_deep_firmware_tier,
    resolve_firmware_layouts,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

ROOT = Path(__file__).resolve().parents[2]
PROJECTIONS_REGISTRY = ROOT / "tools" / "kb" / "projections.toml"
MATCH_CACHE_KEY_PREFIX = "kb-match-v3-"
MATCH_CACHE_CODE_FILES = (
    "tools/ci/warm_kb_cache.py",
    "tools/kb/src/kb/_derive_pairs.py",
    "tools/kb/src/kb/_l0_store_ranges.py",
    "tools/kb/src/kb/_l0_store_refs.py",
    "tools/kb/src/kb/_sh2_disasm.py",
    "tools/kb/src/kb/_sites_extract.py",
    "tools/kb/src/kb/bitmasks.py",
    "tools/kb/src/kb/l0graph.py",
    "tools/kb/src/kb/match.py",
    "tools/kb/src/kb/ppc.py",
    "tools/kb/src/kb/reconciliation.py",
    "tools/kb/src/kb/sh2.py",
    "tools/kb/src/kb/values.py",
)
MATCH_CACHE_VERSION_CONSTANTS = (
    ("tools/kb/src/kb/__init__.py", "__version__"),
    ("tools/kb/src/kb/compile.py", "SCHEMA"),
    ("tools/kb/src/kb/derive.py", "PAIRS_FORMAT"),
    ("tools/kb/src/kb/sites.py", "BODIES_FORMAT"),
    ("tools/kb/src/kb/sites.py", "SITES_FORMAT"),
    ("tools/kb/src/kb/_match_cache.py", "CODE_FORMAT"),
    ("tools/kb/src/kb/l0graph.py", "ACCESS_SITES_FORMAT"),
    ("tools/kb/src/kb/reconciliation.py", "RECONCILE_FORMAT"),
)

WORKFLOW_FILES = frozenset(
    {
        "Makefile",
        ".github/workflows/verify.yml",
        "tools/ci/route_verify.py",
        "tools/ci/_route_verify_layouts.py",
    }
)
KB_CACHE_WARMER_FILES = frozenset({"tools/ci/warm_kb_cache.py"})
PYTHON_ENV_FILES = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "tools/pytest_timeout_guard.py",
    }
)
HOOK_FILES = frozenset(
    {
        ".claude/settings.json",
        ".codex/hooks.json",
        ".agents/hooks.json",
        ".ignore",
    }
)

FIRMWARE_EXACT = frozenset(
    {
        "defs/registries/vq37-native-fuel-cut.toml",
        "defs/rom-supersessions.toml",
        "tools/rom_supersessions.py",
    }
)
FIRMWARE_PREFIXES = (
    "patches/",
    "defs/telemetry/",
    "tools/romcore/",
    "tools/protocols/",
    "tools/rom_builder/",
    "tools/sh_elf_run/",
    "rom-images/",
    ".github/actions/gate-image/",
    "tools/hitachi_flasher/",
    "tools/logs/",
    "tools/mapkit/",
)
FIRMWARE_EXCLUDED_EXACT = frozenset(
    {
        "tools/mapkit/build_patch_pack.py",
        "tools/mapkit/_patch_pack_sections.py",
        "tools/mapkit/_patch_pack_overlays.py",
        "tools/mapkit/_patch_pack_overlays_live.py",
        "tools/mapkit/_patch_pack_overlays_validate.py",
    }
)
FIRMWARE_EXCLUDED_PREFIXES = (
    "patches/tests/",
    "tools/hitachi_flasher/tests/",
    "tools/logs/tests/",
    "tools/mapkit/tests/",
)

GRAPH_PREFIXES = (
    "kb/",
    "l0/",
    "defs/",
    "rom-images/",
    "refs/",
    "patches/",
    "tools/romcore/",
    "tools/protocols/",
    "tools/rom_builder/",
    "tools/kb/",
    "tools/memgraph/",
    "tools/mapkit/",
    "tools/romviz/",
    "tools/diagnostics/",
    "tools/logs/",
)
GRAPH_EXACT = frozenset(
    {
        "patches/tests/core/test_rom_address_profiles.py",
    }
)
GRAPH_EXCLUDED_EXACT = frozenset(
    {
        "tools/mapkit/build_patch_pack.py",
        "tools/mapkit/_patch_pack_sections.py",
        "tools/mapkit/_patch_pack_overlays.py",
        "tools/mapkit/_patch_pack_overlays_live.py",
        "tools/mapkit/_patch_pack_overlays_validate.py",
    }
)
GRAPH_EXCLUDED_PREFIXES = (
    "defs/patch-pack/",
    "patches/tests/",
    "tools/mapkit/tests/",
    "tools/logs/tests/",
)
GRAPH_TOPLEVEL_RE = re.compile(
    r"^tools/(_rom_|rom_|census_homology|diagnostic_context|projection_check|run_checks)[^/]*\.py$"
)

KB_TESTS_PREFIXES = (
    "kb/",
    "l0/",
    "refs/",
    "rom-images/",
    "defs/registries/",
    "defs/analysis/",
    "tools/romcore/",
    "tools/kb/",
    "tools/ghidra/merges/",
    "tools/ghidra/symbols/",
    "tools/ghidra/seeds/",
)
KB_TESTS_EXACT = frozenset(
    {
        "defs/JK08A.overrides.toml",
        "defs/definition-projections.toml",
        "patches/features.toml",
        "patches/hardware-results.toml",
        "patches/rom-address-profiles.toml",
        "patches/runtime-bindings.toml",
        "patches/can_telemetry/can-telemetry-layout.toml",
        "patches/can_telemetry/can-telemetry-profile.toml",
        "patches/launch_control/launch-control-layout.toml",
        "patches/live_tuning/live-tuning-layout.toml",
        "patches/live_tuning/live-tuning-1me3b-layout.toml",
        "patches/map_switching/map-switching-layout.toml",
        "patches/rotational_idle/rotational-idle-layout.toml",
        "patches/tests/core/test_rom_address_profiles.py",
        "tools/diagnostics/sid22_inventory.py",
        "tools/ghidra/decompile.py",
        "tools/ghidra/decompile.sh",
        "tools/ghidra/export-l0.sh",
        "tools/ghidra/headless-analyze.sh",
        "tools/ghidra/preparation.py",
        "tools/ghidra/program_name.py",
        "tools/mapkit/__init__.py",
        "tools/mapkit/definition_projections.py",
        "tools/mapkit/definition_projections_registry.py",
        "tools/mapkit/dtc_projection.py",
        "tools/mapkit/native_targets.py",
        "tools/memgraph/docker-compose.yml",
    }
)
KB_TESTS_TOPLEVEL_RE = re.compile(r"^tools/(_rom_|rom_|census_homology)[^/]*\.py$")

PATCHES_TESTS_EXACT = frozenset(
    {
        "tools/ghidra/EmulateMapSwitchingComposition.java",
    }
)
PATCHES_TESTS_PREFIXES = (
    "kb/",
    "l0/",
    "patches/",
    "defs/",
    "rom-images/",
    "tools/romcore/",
    "tools/protocols/",
    "tools/rom_builder/",
    "tools/sh_elf_run/",
    "tools/kb/",
    "tools/logs/",
    "tools/mapkit/",
    "tools/hitachi_flasher/",
)
PATCHES_TESTS_TOPLEVEL_RE = re.compile(r"^tools/(_rom_|rom_)[^/]*\.py$")

TOOLS_TESTS_EXACT = frozenset(
    {
        ".github/workflows/release.yml",
    }
)
TOOLS_TESTS_PREFIXES = (
    "kb/",
    "l0/",
    "tools/",
    "patches/",
    "defs/",
    "refs/",
    "rom-images/",
)

PIN_TRACER_PREFIXES = ("tools/pin-tracer/",)

DOCS_PREFIXES = ("docs/",)
DOCS_EXACT = frozenset(
    {
        "rom-images/support-matrix.md",
        "patches/hardware-results.toml",
        "patches/features.toml",
        "tools/docs_hardware_status.py",
        "tools/projection_check.py",
        "pyproject.toml",
        "uv.lock",
        ".github/workflows/verify.yml",
        "Makefile",
        "tools/ci/route_verify.py",
    }
)

KB_TESTS_MARKDOWN_EXACT = frozenset(
    {
        "tools/kb/SPEC.md",
    }
)
TOOLS_TESTS_MARKDOWN_EXACT = frozenset(
    {
        "AGENTS.md",
        "patches/rom-builder.md",
        "tools/README.md",
        "tools/ghidra/README.md",
        "defs/analysis/ignition/JK08A.ignition-output.md",
        "rom-images/README.md",
        "rom-images/new-rom-intake.md",
        "rom-images/support-matrix.md",
    }
)
TOOLS_TESTS_MARKDOWN_RE = re.compile(
    r"^(?:rom-images/(?:23710|31000)-[A-Z0-9]+/(?:mods/[^/]+/)?README\.md"
    r"|defs/analysis/calibration/[^/]+\.notes\.md)$"
)


@cache
def _projected_markdown_files(path: Path = PROJECTIONS_REGISTRY) -> frozenset[str]:
    """Return tracked Markdown files declared as projections in tools/kb/projections.toml."""
    with path.open("rb") as handle:
        raw = tomllib.load(handle)
    found: set[str] = set()
    for entry in raw.get("projection", ()):
        if not isinstance(entry, dict):
            continue
        target = str(entry.get("path", "")).split("#", 1)[0].strip()
        if target.endswith(".md"):
            found.add(target)
    return frozenset(found)


def _is_non_kb_markdown(path: str) -> bool:
    return path.endswith(".md") and not path.startswith("kb/")


@dataclass(frozen=True)
class RouteDecision:
    firmware: bool
    graph: bool
    kb_tests: bool
    patches_tests: bool
    tools_tests: bool
    pin_tracer: bool
    docs: bool = False
    firmware_layouts: tuple[str, ...] = ()
    firmware_tier: str = "auto"

    def offline_matrix(self) -> list[dict[str, object]]:
        shards: list[dict[str, object]] = []
        if self.kb_tests:
            shards.append(
                {
                    "shard": "kb-core",
                    "paths": (
                        "tools/kb/tests"
                        " --ignore=tools/kb/tests/test_write.py"
                        " --ignore=tools/kb/tests/test_write_ops.py"
                        " --ignore=tools/kb/tests/test_write_probe.py"
                        " --ignore=tools/kb/tests/test_architecture_write.py"
                    ),
                    "workers": "auto",
                    "need_match_cache": True,
                }
            )
            shards.append(
                {
                    "shard": "kb-write",
                    "paths": (
                        "tools/kb/tests/test_write.py"
                        " tools/kb/tests/test_write_ops.py"
                        " tools/kb/tests/test_write_probe.py"
                        " tools/kb/tests/test_architecture_write.py"
                    ),
                    "workers": "2",
                    "need_match_cache": True,
                }
            )
        if self.patches_tests:
            shards.append(
                {
                    "shard": "patches",
                    "paths": "patches/tests",
                    "workers": "auto",
                    "need_match_cache": False,
                }
            )
        if self.tools_tests:
            shards.append(
                {
                    "shard": "tools",
                    "paths": (
                        "tools/tests tools/mapkit/tests"
                        " tools/memgraph/tests tools/diagnostics/tests"
                        " tools/logs/tests tools/hitachi_flasher/tests"
                        " tools/romviz/tests"
                    ),
                    "workers": "auto",
                    "need_match_cache": False,
                }
            )
        return shards

    def github_outputs(self) -> dict[str, str]:
        matrix = self.offline_matrix()
        need_match_cache = self.graph or any(bool(shard["need_match_cache"]) for shard in matrix)
        if not self.firmware:
            firmware_layouts = ""
            firmware_tier = ""
        else:
            firmware_layouts = (
                "all" if not self.firmware_layouts else ",".join(self.firmware_layouts)
            )
            firmware_tier = self.firmware_tier
        return {
            "firmware": str(self.firmware).lower(),
            "firmware_layouts": firmware_layouts,
            "firmware_tier": firmware_tier,
            "graph": str(self.graph).lower(),
            "pin_tracer": str(self.pin_tracer).lower(),
            "docs": str(self.docs).lower(),
            "need_match_cache": str(need_match_cache).lower(),
            "has_offline": str(bool(matrix)).lower(),
            "offline_matrix": json.dumps(matrix, separators=(",", ":")),
        }


def _matches_firmware(path: str) -> bool:
    if _is_non_kb_markdown(path):
        return False
    if path in WORKFLOW_FILES or path in FIRMWARE_EXACT:
        return True
    if path in FIRMWARE_EXCLUDED_EXACT or path.startswith(FIRMWARE_EXCLUDED_PREFIXES):
        return False
    return path.startswith(FIRMWARE_PREFIXES)


def _matches_graph(path: str) -> bool:
    if _is_non_kb_markdown(path):
        return path in _projected_markdown_files()
    if path in GRAPH_EXACT:
        return True
    if path in GRAPH_EXCLUDED_EXACT or path.startswith(GRAPH_EXCLUDED_PREFIXES):
        return False
    return (
        path in WORKFLOW_FILES
        or path in KB_CACHE_WARMER_FILES
        or path in PYTHON_ENV_FILES
        or path in HOOK_FILES
        or path.startswith(GRAPH_PREFIXES)
        or GRAPH_TOPLEVEL_RE.match(path) is not None
    )


def _matches_kb_tests(path: str) -> bool:
    if _is_non_kb_markdown(path):
        return path in KB_TESTS_MARKDOWN_EXACT
    return (
        path in WORKFLOW_FILES
        or path in KB_CACHE_WARMER_FILES
        or path in PYTHON_ENV_FILES
        or path in HOOK_FILES
        or path in KB_TESTS_EXACT
        or path.startswith(KB_TESTS_PREFIXES)
        or KB_TESTS_TOPLEVEL_RE.match(path) is not None
    )


def _matches_patches_tests(path: str) -> bool:
    if _is_non_kb_markdown(path):
        return False
    return (
        path in WORKFLOW_FILES
        or path in PYTHON_ENV_FILES
        or path in PATCHES_TESTS_EXACT
        or path.startswith(PATCHES_TESTS_PREFIXES)
        or PATCHES_TESTS_TOPLEVEL_RE.match(path) is not None
    )


def _matches_tools_tests(path: str) -> bool:
    if _is_non_kb_markdown(path):
        return path in TOOLS_TESTS_MARKDOWN_EXACT or TOOLS_TESTS_MARKDOWN_RE.match(path) is not None
    return (
        path in WORKFLOW_FILES
        or path in PYTHON_ENV_FILES
        or path in HOOK_FILES
        or path in TOOLS_TESTS_EXACT
        or path.startswith(TOOLS_TESTS_PREFIXES)
    )


def _matches_pin_tracer(path: str) -> bool:
    if _is_non_kb_markdown(path):
        return False
    return path in WORKFLOW_FILES or path.startswith(PIN_TRACER_PREFIXES)


def _matches_docs(path: str) -> bool:
    return path in DOCS_EXACT or path.startswith(DOCS_PREFIXES)


def _merge_base(root: Path, base: str, head: str) -> str:
    if not base or not head:
        return ""
    git_bin = shutil.which("git") or "git"
    result = subprocess.run(  # noqa: S603
        [git_bin, "merge-base", base, head],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return ""
    return result.stdout.strip()


def route_changes(
    paths: Iterable[str],
    *,
    base: str = "",
    head: str = "",
    root: Path = ROOT,
) -> RouteDecision:
    items = [path.strip() for path in paths if path.strip()]
    fw_paths = [path for path in items if _matches_firmware(path)]
    diff_base = _merge_base(root, base, head) if (base and head) else ""
    firmware, firmware_layouts = resolve_firmware_layouts(
        fw_paths, root=root, base=diff_base, head=head
    )
    firmware_tier = "deep" if (firmware and requires_deep_firmware_tier(fw_paths)) else "auto"
    return RouteDecision(
        firmware=firmware,
        graph=any(_matches_graph(path) for path in items),
        kb_tests=any(_matches_kb_tests(path) for path in items),
        patches_tests=any(_matches_patches_tests(path) for path in items),
        tools_tests=any(_matches_tools_tests(path) for path in items),
        pin_tracer=any(_matches_pin_tracer(path) for path in items),
        docs=any(_matches_docs(path) for path in items),
        firmware_layouts=firmware_layouts,
        firmware_tier=firmware_tier,
    )


def route_paths(paths: Iterable[str], *, root: Path = ROOT) -> RouteDecision:
    return route_changes(paths, root=root)


def changed_files(base: str, head: str, *, cwd: Path | None = None) -> list[str]:
    git_bin = shutil.which("git") or "git"
    result = subprocess.run(  # noqa: S603
        [git_bin, "diff", "--no-renames", "--name-only", f"{base}...{head}"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return [line for line in result.stdout.splitlines() if line]


def _sha256_file(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _extract_literal_constant(path: Path, name: str) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            if any(isinstance(target, ast.Name) and target.id == name for target in node.targets):
                value = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == name
        ):
            value = node.value
        if value is not None:
            return str(ast.literal_eval(value))
    msg = f"{path}: missing literal constant {name!r}"
    raise ValueError(msg)


def _active_rom_catalog_entries(path: Path) -> list[tuple[str, str, str]]:
    entries: list[tuple[str, str, str]] = []
    with path.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            rom = (row.get("rom") or "").strip()
            if not rom:
                continue
            stage = (row.get("stage") or "").strip() or "active"
            if stage == "parked":
                continue
            entries.append(
                (rom, (row.get("path") or "").strip(), (row.get("sha256") or "").strip())
            )
    entries.sort()
    return entries


def _match_cache_config_slice(path: Path) -> dict[str, object]:
    with path.open("rb") as handle:
        cfg = tomllib.load(handle)
    l0_section = cfg.get("l0")
    census = l0_section.get("census", {}) if isinstance(l0_section, dict) else {}
    return {
        "l0_census": census,
        "match": cfg.get("match", {}),
        "mcu": cfg.get("mcu", {}),
        "mpc555": cfg.get("mpc555", {}),
    }


def match_cache_key(root: Path = ROOT) -> str:
    """Compute the unified CI cache key for `.kb/cache/match` using stdlib only."""
    hasher = hashlib.sha256()

    def record(kind: str, name: str, value: str) -> None:
        hasher.update(f"{kind}\t{name}\t{value}\n".encode())

    for rel_path, const_name in MATCH_CACHE_VERSION_CONSTANTS:
        record(
            "const",
            f"{rel_path}:{const_name}",
            _extract_literal_constant(root / rel_path, const_name),
        )

    for rel_path in MATCH_CACHE_CODE_FILES:
        record("code", rel_path, _sha256_file(root / rel_path))

    l0_dir = root / "l0"
    if l0_dir.is_dir():
        for path in sorted(p for p in l0_dir.rglob("*") if p.is_file()):
            record("l0", path.relative_to(root).as_posix(), _sha256_file(path))

    registries_dir = root / "defs" / "registries"
    if registries_dir.is_dir():
        for path in sorted(p for p in registries_dir.glob("*.interp.csv") if p.is_file()):
            record("interp", path.relative_to(root).as_posix(), _sha256_file(path))

    homology = root / "rom-images" / "homology.toml"
    record("homology", "rom-images/homology.toml", _sha256_file(homology))

    catalog = root / "rom-images" / "roms.csv"
    record(
        "roms_active",
        "rom-images/roms.csv",
        json.dumps(_active_rom_catalog_entries(catalog), separators=(",", ":")),
    )

    config_path = root / "tools" / "kb" / "config.toml"
    record(
        "config",
        "tools/kb/config.toml",
        json.dumps(_match_cache_config_slice(config_path), sort_keys=True, separators=(",", ":")),
    )
    return f"{MATCH_CACHE_KEY_PREFIX}{hasher.hexdigest()}"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True, help="GitHub Actions event name")
    parser.add_argument("--base", default="", help="Pull request base SHA")
    parser.add_argument("--head", default="", help="Pull request head SHA")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root directory")
    parser.add_argument("--github-output", type=Path, help="Path to $GITHUB_OUTPUT")
    args = parser.parse_args(argv)

    if args.event != "pull_request":
        decision = RouteDecision(
            firmware=True,
            graph=True,
            kb_tests=True,
            patches_tests=True,
            tools_tests=True,
            pin_tracer=True,
            docs=True,
        )
    else:
        if not args.base or not args.head:
            parser.error("--base and --head are required for pull_request events")
        decision = route_changes(
            changed_files(args.base, args.head, cwd=args.root),
            base=args.base,
            head=args.head,
            root=args.root,
        )

    outputs = decision.github_outputs()
    outputs["match_cache_key"] = (
        match_cache_key(args.root) if outputs["need_match_cache"] == "true" else ""
    )
    lines = [f"{key}={value}\n" for key, value in outputs.items()]
    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as handle:
            handle.writelines(lines)
    else:
        sys.stdout.writelines(lines)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
