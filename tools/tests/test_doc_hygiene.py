"""Documentation single-source and retired-path hygiene guards."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from patches import preflash
from tools.check_doc_contracts import RETIRED_DOC_PATHS, check_retired_doc_paths
from tools.diagnostics import _extract_esm_schema
from tools.sh_elf_run import verify_map_switching

ROOT = Path(__file__).resolve().parents[2]

FIRMWARE_PATH_DOCS = (
    "AGENTS.md",
    "patches/rom-builder.md",
)
FIRMWARE_PATHS_BLOCK_RE = re.compile(r"tracked firmware paths\s+\(([^)]+)\)", re.DOTALL)


def _single(text: str, pattern: str, label: str) -> str:
    matches = re.findall(pattern, text, re.MULTILINE)
    assert len(matches) == 1, f"{label}: expected 1 match for {pattern!r}, got {len(matches)}"
    return str(matches[0])


def test_preflash_firmware_paths_match_docs():
    expected = set(preflash.FIRMWARE_PATHS)
    for rel in FIRMWARE_PATH_DOCS:
        text = (ROOT / rel).read_text(encoding="utf-8")
        match = FIRMWARE_PATHS_BLOCK_RE.search(text)
        assert match is not None, f"{rel}: missing 'tracked firmware paths (...)' block"
        found = set(re.findall(r"`([^`]+)`", match.group(1)))
        assert found == expected, (
            f"{rel}: documented firmware paths {sorted(found)} != "
            f"patches.preflash.FIRMWARE_PATHS {sorted(expected)}"
        )


def test_tools_readme_version_pins_match_machine_owners():
    tools_readme = (ROOT / "tools/README.md").read_text(encoding="utf-8")
    compose = (ROOT / "tools/memgraph/docker-compose.yml").read_text(encoding="utf-8")
    dockerfile = (ROOT / "tools/sh_elf_run/Dockerfile").read_text(encoding="utf-8")
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    mage_ver = _single(compose, r"image:\s*memgraph/memgraph-mage:(\S+)", "docker-compose mage")
    lab_ver = _single(compose, r"image:\s*memgraph/lab:(\S+)", "docker-compose lab")
    gcc_ver = _single(dockerfile, r"^ARG GCC_SH_ELF_VERSION=([0-9]+\.[0-9]+\.[0-9]+)", "Dockerfile")
    binutils_ver = _single(
        dockerfile,
        r"^ARG BINUTILS_SH_ELF_VERSION=([0-9]+\.[0-9]+)",
        "Dockerfile",
    )
    sim_ver = verify_map_switching.EXPECTED_SIMULATOR_VERSION
    py_req = str(pyproject["project"]["requires-python"])
    py_minor = _single(py_req, r">=([0-9]+\.[0-9]+)", "pyproject requires-python")
    poppler_ver = _extract_esm_schema.REFERENCE_POPPLER_VERSION

    assert f"| Memgraph MAGE | {mage_ver} |" in tools_readme
    assert f"| Memgraph Lab | {lab_ver} |" in tools_readme
    assert f"GCC {gcc_ver}, binutils {binutils_ver}, GDB SH simulator {sim_ver}" in tools_readme
    assert f"| Python | {py_minor} |" in tools_readme
    assert f"| Poppler | {poppler_ver} |" in tools_readme


def test_no_dangling_retired_paths_in_tracked_markdown():
    assert RETIRED_DOC_PATHS
    hits = check_retired_doc_paths(ROOT)
    assert not hits, "\n".join(hits)
