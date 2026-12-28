"""Offline unit tests for `tools.ci.warm_kb_cache` and Verify workflow cache wiring."""

from __future__ import annotations

import hashlib
import shutil
from typing import TYPE_CHECKING

import pytest
import yaml
from kb.repo import KbError

import kb
from kb import _match_cache, derive, l0graph, match, reconciliation, repo, sites
from kb import compile as kb_compile
from tools.ci import route_verify, warm_kb_cache

if TYPE_CHECKING:
    from pathlib import Path


def _synthetic_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    rom = bytearray(0x40)
    # 0x00: mov #1, r0; 0x02: rts; 0x04: nop
    for addr, word in ((0x00, 0xE001), (0x02, 0x000B), (0x04, 0x0009)):
        rom[addr : addr + 2] = word.to_bytes(2, "big")
    rom_path = root / "rom-images" / "T1" / "T1.bin"
    rom_path.parent.mkdir(parents=True)
    rom_path.write_bytes(bytes(rom))
    sha = hashlib.sha256(bytes(rom)).hexdigest()

    (root / repo.CATALOG).parent.mkdir(parents=True, exist_ok=True)
    (root / repo.CATALOG).write_text(
        f"path,rom,stage,sha256,note\nT1/T1.bin,T1,active,{sha},synthetic\n",
        encoding="utf-8",
    )
    (root / repo.HOMOLOGY).parent.mkdir(parents=True, exist_ok=True)
    (root / repo.HOMOLOGY).write_text(
        '[family.test]\nkind = "exact-code"\nmembers = ["T1"]\ncanonical = "T1"\n'
        'mcu = "SH7058"\nsame_address_inheritance = false\nlayouts = { t1 = "T1" }\n',
        encoding="utf-8",
    )
    (root / repo.CONFIG).parent.mkdir(parents=True, exist_ok=True)
    (root / repo.CONFIG).write_text(
        '[l0.census.t1]\ninterp = "defs/registries/T1.interp.csv"\n\n'
        '[mcu.SH7058]\nrom = ["00000000", "00100000"]\n'
        'ram = ["ffff0000", "ffffc000"]\nio = ["ffffc000", "100000000"]\n',
        encoding="utf-8",
    )
    interp = root / "defs" / "registries" / "T1.interp.csv"
    interp.parent.mkdir(parents=True, exist_ok=True)
    interp.write_text(
        "addr,name\n",
        encoding="utf-8",
    )

    l0_dir = root / repo.L0 / "t1"
    l0_dir.mkdir(parents=True)
    (l0_dir / "manifest.toml").write_text(
        f'layout = "t1"\nimage = "T1"\nimage_sha256 = "{sha}"\n[census]\nkernels = []\n'
        '[files]\n"funcs.csv" = ""\n"calls.csv" = ""\n'
        '"function_ranges.csv" = ""\n"function_references.csv" = ""\n'
        '"function_signatures.csv" = ""\n',
        encoding="utf-8",
    )
    (l0_dir / "funcs.csv").write_text(
        "addr,size,is_thunk,is_external\n00000000,6,false,false\n",
        encoding="utf-8",
    )
    (l0_dir / "calls.csv").write_text("src,dst\n", encoding="utf-8")
    (l0_dir / "function_ranges.csv").write_text(
        "func_addr,start,len\n00000000,00000000,6\n",
        encoding="utf-8",
    )
    (l0_dir / "function_references.csv").write_text(
        "func_addr,ins_addr,ref_addr,ref_type\n",
        encoding="utf-8",
    )
    (l0_dir / "function_signatures.csv").write_text(
        "addr,size,instructions,exact_sha256,mnemonic_sha256,shape_sha256\n"
        f"00000000,6,3,{'a' * 64},{'b' * 64},{'c' * 64}\n",
        encoding="utf-8",
    )
    return root


def test_warm_populates_all_layout_cache_files_and_reuses_on_second_pass(tmp_path: Path) -> None:
    root = _synthetic_repo(tmp_path)

    results = warm_kb_cache.warm(root, jobs=1)
    assert [lid for lid, _ in results] == ["t1"]

    cache_dir = root / sites.CACHE
    expected_files = (
        "t1.bodies.pickle",
        "t1.pairs.pickle",
        "t1.sites.pickle",
        "t1.access-sites.pickle",
        "t1.pickle",
        "t1.reconcile.pickle",
    )
    for name in expected_files:
        assert (cache_dir / name).is_file(), f"missing warmed cache file {name}"
    assert (root / repo.STATE / "cache" / "hashes.json").is_file()

    # A second warm call must leave every persisted pickle byte-identical (cache hit).
    digests_before = {
        name: hashlib.sha256((cache_dir / name).read_bytes()).hexdigest() for name in expected_files
    }
    second = warm_kb_cache.warm(root, jobs=1)
    assert [lid for lid, _ in second] == ["t1"]
    digests_after = {
        name: hashlib.sha256((cache_dir / name).read_bytes()).hexdigest() for name in expected_files
    }
    assert digests_after == digests_before

    # Reading back through public APIs succeeds directly from cache.
    assert sites.bodies("t1", root)
    assert isinstance(derive.literal_pairs("t1", root), tuple)
    assert isinstance(l0graph.access_sites("t1", root), dict)
    assert match.code("t1", root).layout == "t1"


def test_warm_respects_no_reconcile_and_rejects_unknown_layout(tmp_path: Path) -> None:
    root = _synthetic_repo(tmp_path)

    assert warm_kb_cache.main(["--root", str(root), "--jobs", "1", "--no-reconcile"]) == 0
    cache_dir = root / sites.CACHE
    assert (cache_dir / "t1.sites.pickle").is_file()
    assert not (cache_dir / "t1.reconcile.pickle").exists()

    with pytest.raises(KbError, match="unknown layout"):
        warm_kb_cache.warm(root, layouts=["nonexistent"], jobs=1)


def test_verify_workflow_warms_narrowed_kb_match_cache_once() -> None:
    workflow_text = (warm_kb_cache.ROOT / ".github" / "workflows" / "verify.yml").read_text(
        encoding="utf-8"
    )
    workflow = yaml.safe_load(workflow_text)
    jobs = workflow["jobs"]

    assert (
        jobs["changes"]["outputs"]["match_cache_key"]
        == "${{ steps.filter.outputs.match_cache_key }}"
    )
    kb_cache = jobs["kb-cache"]
    assert kb_cache["needs"] == "changes"
    assert kb_cache["if"] == "needs.changes.outputs.need_match_cache == 'true'"
    assert jobs["checks"]["needs"] == ["changes", "kb-cache"]
    assert jobs["tests-offline"]["needs"] == ["changes", "kb-cache"]

    cache_keys: list[str] = []
    has_lookup_only = False
    has_warmer_run = False
    kb_cache_steps_by_name = {step.get("name"): step for step in kb_cache["steps"]}
    assert kb_cache_steps_by_name["Check KB match cache"].get("continue-on-error") is True
    assert (
        kb_cache_steps_by_name["Restore previous KB match cache"].get("continue-on-error") is True
    )
    assert kb_cache_steps_by_name["Save KB match index"].get("continue-on-error") is True
    assert kb_cache_steps_by_name["Warm KB match index"].get("continue-on-error") is not True

    for job_name in ("kb-cache", "checks", "tests-offline"):
        for step in jobs[job_name]["steps"]:
            if "warm_kb_cache" in str(step.get("run", "")):
                has_warmer_run = True
            with_cfg = step.get("with") or {}
            if with_cfg.get("path") == ".kb/cache/match":
                cache_keys.append(str(with_cfg["key"]))
                if job_name == "kb-cache" and with_cfg.get("lookup-only") is True:
                    has_lookup_only = True

    assert has_lookup_only, "kb-cache must check for an exact hit via lookup-only first"
    assert has_warmer_run, "kb-cache must invoke tools.ci.warm_kb_cache"
    assert len(cache_keys) == 6
    assert set(cache_keys) == {"${{ needs.changes.outputs.match_cache_key }}"}
    assert "kb-match-v2-" not in workflow_text

    # Runtime SOURCES union across every cache builder must stay aligned with route_verify.
    runtime_sources = {
        *derive.SOURCES,
        *sites.BODIES_SOURCES_SH2,
        *sites.BODIES_SOURCES_PPC,
        *sites.SOURCES,
        *_match_cache.SOURCES,
        *l0graph.ACCESS_SITES_SOURCES,
        *reconciliation.SOURCES,
    }
    expected_code_files = {
        "tools/ci/warm_kb_cache.py",
        *(f"tools/kb/src/kb/{name}" for name in runtime_sources),
    }
    assert set(route_verify.MATCH_CACHE_CODE_FILES) == expected_code_files
    for excluded in (
        "tools/kb/src/kb/repo.py",
        "tools/kb/src/kb/sites.py",
        "tools/kb/src/kb/_sites_ledger.py",
        "tools/kb/src/kb/derive.py",
        "tools/kb/src/kb/_match_cache.py",
    ):
        assert excluded not in route_verify.MATCH_CACHE_CODE_FILES

    # Version and format constants extracted via AST must match live runtime values.
    expected_constants = {
        ("tools/kb/src/kb/__init__.py", "__version__"): str(kb.__version__),
        ("tools/kb/src/kb/compile.py", "SCHEMA"): str(kb_compile.SCHEMA),
        ("tools/kb/src/kb/derive.py", "PAIRS_FORMAT"): derive.PAIRS_FORMAT,
        ("tools/kb/src/kb/sites.py", "BODIES_FORMAT"): sites.BODIES_FORMAT,
        ("tools/kb/src/kb/sites.py", "SITES_FORMAT"): sites.SITES_FORMAT,
        ("tools/kb/src/kb/_match_cache.py", "CODE_FORMAT"): _match_cache.CODE_FORMAT,
        ("tools/kb/src/kb/l0graph.py", "ACCESS_SITES_FORMAT"): l0graph.ACCESS_SITES_FORMAT,
        ("tools/kb/src/kb/reconciliation.py", "RECONCILE_FORMAT"): reconciliation.RECONCILE_FORMAT,
    }
    assert set(route_verify.MATCH_CACHE_VERSION_CONSTANTS) == set(expected_constants)
    for (rel_path, const_name), expected_value in expected_constants.items():
        actual = route_verify._extract_literal_constant(route_verify.ROOT / rel_path, const_name)
        assert actual == expected_value


def test_match_cache_key_tracks_all_runtime_inputs_and_ignores_unrelated_edits(
    tmp_path: Path,
) -> None:
    root = _synthetic_repo(tmp_path)
    # Seed the required code and version-constant files inside the synthetic repo.
    files_to_copy = {
        *route_verify.MATCH_CACHE_CODE_FILES,
        *(rel_path for rel_path, _ in route_verify.MATCH_CACHE_VERSION_CONSTANTS),
    }
    for rel_path in files_to_copy:
        dst = root / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(route_verify.ROOT / rel_path, dst)

    key_0 = route_verify.match_cache_key(root)
    assert key_0.startswith(route_verify.MATCH_CACHE_KEY_PREFIX)
    assert len(key_0) == len(route_verify.MATCH_CACHE_KEY_PREFIX) + 64

    # Non-semantic wrapper/config/catalog-note/parked edits must NOT change match_cache_key.
    for wrapper in (
        "tools/kb/src/kb/__init__.py",
        "tools/kb/src/kb/compile.py",
        "tools/kb/src/kb/derive.py",
        "tools/kb/src/kb/sites.py",
        "tools/kb/src/kb/_match_cache.py",
    ):
        path = root / wrapper
        path.write_text(
            path.read_text(encoding="utf-8") + "\n# wrapper comment\n", encoding="utf-8"
        )
    cfg_path = root / "tools" / "kb" / "config.toml"
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8") + "\n[budget]\nat = 999\n",
        encoding="utf-8",
    )
    catalog_path = root / "rom-images" / "roms.csv"
    catalog_path.write_text(
        catalog_path.read_text(encoding="utf-8").replace(",synthetic", ",updated note")
        + "PARKED/P.bin,PARKED,parked,0000,ignored\n",
        encoding="utf-8",
    )
    assert route_verify.match_cache_key(root) == key_0

    # Semantic edits to warmer, version/format constants, config slices, homology, active catalog,
    # L0 files, and interp registries MUST change match_cache_key.
    mutations: list[tuple[str, Path, str, str | None]] = [
        ("warm_kb_cache.py", root / "tools/ci/warm_kb_cache.py", "\n# warmer edit\n", None),
        (
            "__version__",
            root / "tools/kb/src/kb/__init__.py",
            '__version__ = "9.9.9"',
            f'__version__ = "{kb.__version__}"',
        ),
        (
            "SCHEMA",
            root / "tools/kb/src/kb/compile.py",
            "SCHEMA = 99",
            f"SCHEMA = {kb_compile.SCHEMA}",
        ),
        (
            "SITES_FORMAT",
            root / "tools/kb/src/kb/sites.py",
            'SITES_FORMAT = "v99"',
            f'SITES_FORMAT = "{sites.SITES_FORMAT}"',
        ),
        ("homology", root / "rom-images/homology.toml", "\n# homology edit\n", None),
        ("l0", root / "l0/t1/calls.csv", "00000000,00000000\n", None),
        ("interp", root / "defs/registries/T1.interp.csv", "00000000,k0\n", None),
        ("config_mpc555", cfg_path, '\n[mpc555.t1]\napp_r13 = "00401800"\n', None),
    ]
    for label, target, replacement, needle in mutations:
        original = target.read_text(encoding="utf-8")
        try:
            if needle is not None:
                assert needle in original, f"{label}: expected {needle!r} in {target}"
                target.write_text(original.replace(needle, replacement, 1), encoding="utf-8")
            else:
                target.write_text(original + replacement, encoding="utf-8")
            assert route_verify.match_cache_key(root) != key_0, f"{label} must invalidate key"
        finally:
            target.write_text(original, encoding="utf-8")

    # Active ROM sha256 change must invalidate the key.
    original_catalog = catalog_path.read_text(encoding="utf-8")
    catalog_path.write_text(original_catalog.replace("T1/T1.bin", "T1/T1_v2.bin"), encoding="utf-8")
    assert route_verify.match_cache_key(root) != key_0
    catalog_path.write_text(original_catalog, encoding="utf-8")

    # CLI writes match_cache_key into GITHUB_OUTPUT.
    gh_out = tmp_path / "github_output.txt"
    assert (
        route_verify.main(["--event", "push", "--root", str(root), "--github-output", str(gh_out)])
        == 0
    )
    out_lines = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines())
    assert out_lines["need_match_cache"] == "true"
    assert out_lines["match_cache_key"] == key_0
