"""Fast offline documentation contract validator for `make source-check`."""

from __future__ import annotations

import argparse
import ast
import sys
import tomllib
from pathlib import Path
from typing import TYPE_CHECKING

from kb import project, repo
from patches import registry

if TYPE_CHECKING:
    from collections.abc import Sequence

ROOT = Path(__file__).resolve().parents[1]

KB_SPEC_DIRS: tuple[str, ...] = (
    "kb/block",
    "kb/chain",
    "kb/endpoint",
    "kb/feature",
)

RETIRED_DOC_PATHS: tuple[str, ...] = (
    "defs/registries/JK08A-1ME3B.interp-correspondence.csv",
    "defs/registries/JK08A-1ND0A.interp-correspondence.csv",
    "defs/registries/JK08A-1NH0C.interp-correspondence.csv",
    "defs/registries/JK08A-JK00D.interp-correspondence.csv",
    "defs/registries/JK08A-JK78C.interp-correspondence.csv",
    "defs/registries/JK08A.architecture.toml",
    "defs/registries/JK08A.axes.csv",
    "defs/registries/JK08A.diagnostic-bindings.csv",
    "defs/registries/JK08A.findings.csv",
    "defs/registries/JK08A.funcs.csv",
    "defs/registries/JK08A.maps.csv",
    "defs/registries/JK08A.vars.csv",
    "tools/kb/src/kb/_compatibility_rom.py",
    "tools/kb/src/kb/architecture_projection.py",
    "tools/kb/src/kb/compatibility.py",
    "tools/kb/src/kb/compatibility_state.py",
    "tools/kb/tests/test_architecture_projection.py",
    "tools/kb/tests/test_compatibility.py",
    "tools/kb/tests/test_compatibility_state.py",
    "tools/maps/build_tracker.py",
    "tools/maps/tests/test_build_tracker_all.py",
    "tools/memgraph/_ingest_diagnostics_catalog.py",
    "tools/memgraph/_ingest_diagnostics_projection.py",
    "tools/memgraph/_load_code_sources.py",
    "tools/memgraph/_load_maps_catalog.py",
    "tools/memgraph/ingest.py",
    "tools/memgraph/load_code.py",
    "tools/memgraph/load_diagnostic_bindings.py",
    "tools/memgraph/load_graph.py",
    "tools/memgraph/load_maps.py",
    "tools/memgraph/load_xrefs.py",
    "tools/memgraph/provenance.py",
    "tools/memgraph/provenance_report.py",
    "tools/memgraph/tests/test_ingest.py",
    "tools/memgraph/tests/test_load_maps.py",
    "tools/memgraph/tests/test_provenance.py",
    "tools/romviz/architecture.py",
    "tools/romviz/architecture_cli.py",
    "tools/romviz/architecture_loaders.py",
    "tools/romviz/architecture_queries.py",
    "tools/romviz/architecture_schema.py",
    "defs/patch-overlays",
    "defs/patch-pack.json",
    "tools/mapkit/build_patch_overlays.py",
    "vq-rom-defs.json",
    "tools/sh-elf-run",
    "patches/rolling-launch.md",
    ".github/workflows/release-artifacts.yml",
)

PLUGIN_MANIFEST_REL = "tools/nulz_vq_plugin/plugin.toml"
PLUGIN_MODULE_REL = "tools/nulz_vq_plugin/plugin.py"
PLUGIN_DEV_VERSION = "0.0.0"


def _is_repo_file(root: Path, rel: str) -> bool:
    candidate = Path(rel)
    if candidate.is_absolute():
        return False
    try:
        resolved_root = root.resolve()
        target = (resolved_root / candidate).resolve()
    except (OSError, ValueError):
        return False
    return target.is_relative_to(resolved_root) and target.is_file()


def check_retired_doc_paths(
    root: Path = ROOT,
    tracked_files: Sequence[str] | None = None,
) -> list[str]:
    """Fail if any tracked Markdown document references a retired repository path."""
    files = list(project.tracked(root) if tracked_files is None else tracked_files)
    hits: list[str] = []
    for rel in sorted(files):
        if not rel.endswith(".md"):
            continue
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        hits.extend(
            f"{rel}: references retired path {retired}"
            for retired in RETIRED_DOC_PATHS
            if retired in text
        )
    return hits


def _projection_owners(root: Path, candidates: Sequence[str]) -> tuple[set[str], list[str]]:
    try:
        entries = project.load(root)
    except (OSError, tomllib.TOMLDecodeError) as error:
        return set(), [f"{project.PATH.as_posix()}: {error}"]
    owners: set[str] = set()
    for entry in entries:
        raw_path = entry.get("path")
        if not isinstance(raw_path, str):
            continue
        file_pattern, _ = project.split(raw_path)
        owners.update(name for name in candidates if project.matches(file_pattern, name))
    return owners, []


def _declares_generated(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    try:
        with path.open(encoding="utf-8") as source:
            head = "".join(source.readline() for _ in range(project.HEAD_LINES))
    except (UnicodeDecodeError, OSError):
        return False
    return project.GENERATED.search(head) is not None


def check_unregistered_generated(
    root: Path = ROOT,
    tracked_files: Sequence[str] | None = None,
) -> list[str]:
    """Mirror `kb.project._check_unregistered_generated` offline across tracked files."""
    files = list(project.tracked(root) if tracked_files is None else tracked_files)
    trees = tuple(repo.config(root).get("guard", {}).get("trees", ()))
    candidates = [name for name in files if not name.startswith(trees)]
    owners, errors = _projection_owners(root, candidates)
    if errors:
        return errors
    fix = f"(fix: edit {project.PATH.as_posix()})"
    return [
        f"{name}: declares itself generated and no projection registers it {fix}"
        for name in candidates
        if name not in owners and _declares_generated(root / name)
    ]


def check_patch_feature_specs(root: Path = ROOT) -> list[str]:
    """Verify every feature spec path registered in `patches/registry.py` exists."""
    return [
        f"patches/registry.py: feature {desc.key} spec does not exist: {spec_rel!r}"
        for desc in registry.FEATURES
        for spec_rel in desc.specs
        if not _is_repo_file(root, spec_rel)
    ]


def _validate_spec_list(root: Path, source_rel: str, value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        return [f"{source_rel}: specs must be an array of paths"]
    return [
        f"{source_rel}: specs names no repository file: {spec!r}"
        for spec in value
        if not _is_repo_file(root, spec)
    ]


def check_kb_architecture_specs(root: Path = ROOT) -> list[str]:
    """Verify every `specs` entry declared in `kb/{block,chain,endpoint,feature}/*.toml` exists."""
    failures: list[str] = []
    for rel_dir in KB_SPEC_DIRS:
        directory = root / rel_dir
        if not directory.is_dir():
            continue
        for toml_path in sorted(directory.glob("*.toml")):
            rel_path = toml_path.relative_to(root).as_posix()
            try:
                raw_bytes = toml_path.read_bytes()
            except OSError as error:
                failures.append(f"{rel_path}: {error}")
                continue
            if b"specs" not in raw_bytes:
                continue
            try:
                doc = tomllib.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
                failures.append(f"{rel_path}: {error}")
                continue
            failures.extend(_validate_spec_list(root, rel_path, doc.get("specs")))
            raw_steps = doc.get("step", ())
            if isinstance(raw_steps, list):
                for index, step in enumerate(raw_steps, start=1):
                    if isinstance(step, dict):
                        step_label = f"{rel_path} step[{index}]"
                        failures.extend(_validate_spec_list(root, step_label, step.get("specs")))
    return failures


def _is_hardcoded_version_expr(expr: ast.expr) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return True
    try:
        ast.literal_eval(expr)
    except (SyntaxError, ValueError):
        return False
    return True


def _check_plugin_manifest_version(root: Path) -> list[str]:
    manifest_path = root / PLUGIN_MANIFEST_REL
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return [f"{PLUGIN_MANIFEST_REL}: file does not exist"]
    try:
        doc = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        return [f"{PLUGIN_MANIFEST_REL}: {error}"]
    plugin_tbl = doc.get("plugin")
    version = plugin_tbl.get("version") if isinstance(plugin_tbl, dict) else None
    if version != PLUGIN_DEV_VERSION:
        msg = (
            f"{PLUGIN_MANIFEST_REL}: [plugin].version must stay at dev placeholder "
            f"{PLUGIN_DEV_VERSION!r} in Git (got {version!r}); release versions are "
            "stamped from v*.*.* tags"
        )
        return [msg]
    return []


def _plugin_version_assignments(tree: ast.Module) -> list[ast.expr]:
    assignments: list[ast.expr] = []
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "VQ_PLUGIN_VERSION"
            and node.value is not None
        ):
            assignments.append(node.value)
        elif isinstance(node, ast.Assign):
            assignments.extend(
                node.value
                for target in node.targets
                if isinstance(target, ast.Name) and target.id == "VQ_PLUGIN_VERSION"
            )
    return assignments


def _check_plugin_module_version(root: Path) -> list[str]:
    module_path = root / PLUGIN_MODULE_REL
    if module_path.is_symlink() or not module_path.is_file():
        return [f"{PLUGIN_MODULE_REL}: file does not exist"]
    try:
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=PLUGIN_MODULE_REL)
    except (OSError, UnicodeDecodeError, SyntaxError) as error:
        return [f"{PLUGIN_MODULE_REL}: {error}"]
    assignments = _plugin_version_assignments(tree)
    if not assignments:
        return [f"{PLUGIN_MODULE_REL}: missing top-level VQ_PLUGIN_VERSION assignment"]
    if any(_is_hardcoded_version_expr(expr) for expr in assignments):
        msg = (
            f"{PLUGIN_MODULE_REL}: VQ_PLUGIN_VERSION must be loaded from sibling "
            "plugin.toml, not hardcoded as a literal"
        )
        return [msg]
    return []


def check_plugin_dev_version(root: Path = ROOT) -> list[str]:
    """Enforce static ``0.0.0`` dev version in tracked ``plugin.toml`` and dynamic plugin read."""
    return [
        *_check_plugin_manifest_version(root),
        *_check_plugin_module_version(root),
    ]


def check_all(
    root: Path = ROOT,
    tracked_files: Sequence[str] | None = None,
) -> list[str]:
    """Run every fast offline documentation contract check."""
    files = list(project.tracked(root) if tracked_files is None else tracked_files)
    return [
        *check_retired_doc_paths(root, files),
        *check_unregistered_generated(root, files),
        *check_patch_feature_specs(root),
        *check_kb_architecture_specs(root),
        *check_plugin_dev_version(root),
    ]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)

    tracked = project.tracked(args.root)
    failures = check_all(args.root, tracked)
    if failures:
        for line in failures:
            print(line, file=sys.stderr)
        return 1
    md_count = sum(1 for item in tracked if item.endswith(".md"))
    spec_files = sum(
        len(list((args.root / rel_dir).glob("*.toml")))
        for rel_dir in KB_SPEC_DIRS
        if (args.root / rel_dir).is_dir()
    )
    print(
        f"status=PASS tracked_markdown={md_count} feature_specs="
        f"{sum(len(desc.specs) for desc in registry.FEATURES)} kb_spec_files={spec_files}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
