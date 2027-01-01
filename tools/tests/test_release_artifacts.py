"""Unit tests for tag-driven SemVer releases, defs packaging, release notes, and release.yml."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

from tools.ci import package_defs, release_notes, release_version

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def repository(tmp_path):
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
                *args,
            ],
            cwd=tmp_path,
            env=clean_env,
            text=True,
        ).strip()

    git("init", "-q")
    return tmp_path, git


def test_definitions_package_contains_exact_committed_files_and_optional_version(repository):
    root, git = repository
    (root / "defs" / "rom-defs").mkdir(parents=True)
    (root / "defs" / "patch-overlays").mkdir(parents=True)
    (root / "defs" / "patch-pack").mkdir(parents=True)
    definitions = {
        "defs/rom-defs/index.json": (
            b'{"schema_version": 1, "pack_format": "sharded-v1", '
            b'"shards": [{"file": "7mfk.romdef.json", "roms": ["JK08A"]}]}\n'
        ),
        "defs/rom-defs/7mfk.romdef.json": b'{"schema_version": 1, "roms": []}\n',
        "defs/patch-overlays/index.json": (
            b'{"schema_version": 1, "pack_format": "patch-overlays-v1", '
            b'"features": {}, "layouts": []}\n'
        ),
        "defs/patch-overlays/7mfk.overlay.json": b'{"schema_version": 1, "tables": []}\n',
        "defs/patch-pack/index.json": (
            b'{"schema_version": 1, "pack_format": "patch-pack-sharded-v1", "layouts": {}}\n'
        ),
        "defs/patch-pack/7mfk.json": (
            b'{"schema_version": 1, "pack_format": "patch-pack-shard-v1", "layout_id": "7mfk"}\n'
        ),
        "defs/README.md": b"Definition documentation\n",
    }
    for name, data in definitions.items():
        (root / name).write_bytes(data)
    (root / "defs/extra.json").write_text("{}", encoding="utf-8")
    git("-c", "core.autocrlf=false", "add", "defs")
    git("commit", "-qm", "test: add definitions")
    sha = git("rev-parse", "HEAD")
    (root / "defs/rom-defs/7mfk.romdef.json").write_text("local changes", encoding="utf-8")
    (root / "defs/rom-defs/local.romdef.json").write_text("{}", encoding="utf-8")

    archive = package_defs.build_package(root / "out/defs.zip", root=root)
    other = package_defs.build_package(root / "other.zip", root=root)
    original = archive.read_bytes()
    assert original == other.read_bytes()
    with pytest.raises(FileExistsError):
        package_defs.build_package(archive, root=root)
    package_defs.build_package(archive, root=root, force=True)
    assert archive.read_bytes() == original

    payload = {**definitions, "VERSION.txt": f"{sha}\n".encode("ascii")}
    expected_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in payload.items()}
    with zipfile.ZipFile(archive) as zipped:
        assert zipped.namelist() == sorted([*payload, "MANIFEST.json"])
        assert all(member.date_time == (1980, 1, 1, 0, 0, 0) for member in zipped.infolist())
        assert {name: zipped.read(name) for name in payload} == payload
        assert json.loads(zipped.read("MANIFEST.json")) == {
            "commit": sha,
            "sha256": expected_hashes,
        }

    stamped = package_defs.build_package(
        root / "out/vq-defs-v1.24.0-rc.1.zip",
        version="v1.24.0-rc.1",
        root=root,
    )
    with zipfile.ZipFile(stamped) as zipped:
        assert json.loads(zipped.read("MANIFEST.json")) == {
            "commit": sha,
            "sha256": expected_hashes,
            "version": "1.24.0-rc.1",
        }

    with pytest.raises(ValueError, match="build metadata|invalid SemVer"):
        package_defs.build_package(root / "out/bad.zip", version="1.24.0+meta", root=root)


def test_release_version_semver_parsing_and_bump_rules():
    # Initial defaults without existing v* tags start strictly above legacy build-* (1.23.0).
    legacy_max = release_version.parse_semver("1.23.0")
    assert release_version.compute_bumped_version(None, "rc") == "1.24.0-rc.1"
    assert release_version.compute_bumped_version(None, "patch") == "1.24.0"
    assert release_version.compute_bumped_version(None, "minor") == "1.24.0"
    assert release_version.compute_bumped_version(None, "major") == "2.0.0"
    for mode in release_version.BUMP_MODES:
        initial = release_version.parse_semver(release_version.compute_bumped_version(None, mode))
        assert initial > legacy_max
        if mode != "rc":
            assert initial >= release_version.parse_semver("1.24.0")

    rc1 = release_version.parse_semver("1.24.0-rc.1")
    assert release_version.compute_bumped_version(rc1, "rc") == "1.24.0-rc.2"
    assert release_version.compute_bumped_version(rc1, "patch") == "1.24.0"
    assert release_version.compute_bumped_version(rc1, "minor") == "1.25.0"
    assert release_version.compute_bumped_version(rc1, "major") == "2.0.0"

    stable = release_version.parse_semver("1.24.0")
    assert release_version.compute_bumped_version(stable, "rc") == "1.24.1-rc.1"
    assert release_version.compute_bumped_version(stable, "patch") == "1.24.1"
    assert release_version.compute_bumped_version(stable, "minor") == "1.25.0"
    assert release_version.compute_bumped_version(stable, "major") == "2.0.0"

    beta = release_version.parse_semver("1.24.0-beta.2")
    assert release_version.compute_bumped_version(beta, "rc") == "1.24.0-rc.1"
    z_pre = release_version.parse_semver("1.24.0-z.1")
    bumped_z = release_version.compute_bumped_version(z_pre, "rc")
    assert bumped_z == "1.24.1-rc.1"
    assert release_version.parse_semver(bumped_z) > z_pre

    # SemVer validation rejects build metadata, leading zeros, double-v, and 0.0.0 dev placeholder.
    for bad in (
        "",
        "   ",
        "0.0.0",
        "v0.0.0",
        "0.0.0-rc.1",
        "1.24.0+build.1",
        "1.24.0-rc.01",
        "vv1.24.0",
        "1.24",
    ):
        with pytest.raises(ValueError):
            release_version.validate_release_version(bad)

    with pytest.raises(ValueError, match="unsupported bump mode"):
        release_version.compute_bumped_version(stable, "invalid")


def test_release_version_resolve_tags_auto_bump_collisions_and_cli(repository):
    root, git = repository
    git("commit", "--allow-empty", "-qm", "feat: legacy build")
    sha1 = git("rev-parse", "HEAD")
    git("tag", "build-20270101-040433-2787683b")
    git("tag", "archive/legacy-logs-and-history-2026-12-25")

    # With only legacy build-* tags, auto-bump starts at 1.24.0-rc.1 / 1.24.0.
    first_rc = release_version.resolve_release_metadata(bump="rc", head_sha=sha1, repo_root=root)
    assert first_rc == release_version.ReleaseMeta(
        version="1.24.0-rc.1", tag="v1.24.0-rc.1", prerelease=True
    )
    first_patch = release_version.resolve_release_metadata(
        bump="patch", head_sha=sha1, repo_root=root
    )
    assert first_patch == release_version.ReleaseMeta(
        version="1.24.0", tag="v1.24.0", prerelease=False
    )

    git("tag", "v1.24.0-rc.9")
    git("commit", "--allow-empty", "-qm", "fix: tenth rc")
    sha2 = git("rev-parse", "HEAD")
    git("tag", "v1.24.0-rc.10")
    git("tag", "v1.24.0+ignored")
    git("tag", "vnot-semver")
    git("commit", "--allow-empty", "-qm", "feat: next change")
    sha3 = git("rev-parse", "HEAD")

    # SemVer ordering picks rc.10 over rc.9 (not lexicographical).
    meta_rc = release_version.resolve_release_metadata(bump="rc", head_sha=sha3, repo_root=root)
    assert meta_rc == release_version.ReleaseMeta(
        version="1.24.0-rc.11", tag="v1.24.0-rc.11", prerelease=True
    )

    meta_grad = release_version.resolve_release_metadata(
        bump="patch", head_sha=sha3, repo_root=root
    )
    assert meta_grad == release_version.ReleaseMeta(
        version="1.24.0", tag="v1.24.0", prerelease=False
    )

    # Explicit input_tag overrides bump and ref_type="tag" (e.g. graduating an RC tag).
    meta_explicit = release_version.resolve_release_metadata(
        ref_type="tag",
        ref_name="v1.24.0-rc.10",
        input_tag="1.24.0",
        bump="rc",
        head_sha=sha2,
        repo_root=root,
    )
    assert meta_explicit == release_version.ReleaseMeta(
        version="1.24.0", tag="v1.24.0", prerelease=False
    )

    # Tag push validates canonical v<semver> tag.
    meta_tag = release_version.resolve_release_metadata(
        ref_type="tag", ref_name="v1.24.0-rc.10", head_sha=sha2, repo_root=root
    )
    assert meta_tag.version == "1.24.0-rc.10"
    assert meta_tag.prerelease is True

    for bad_tag in ("1.24.0", "v0.0.0", "v1.24.0+meta", "v1.24.0-rc.01"):
        with pytest.raises(ValueError):
            release_version.resolve_release_metadata(
                ref_type="tag", ref_name=bad_tag, repo_root=root
            )

    # Colliding existing tag on a different commit fails closed; same commit is idempotent.
    with pytest.raises(ValueError, match="already points to"):
        release_version.resolve_release_metadata(
            input_tag="v1.24.0-rc.9", head_sha=sha3, repo_root=root
        )
    same = release_version.resolve_release_metadata(
        input_tag="v1.24.0-rc.9", head_sha=sha1, repo_root=root
    )
    assert same.tag == "v1.24.0-rc.9"

    # CLI resolve writes GITHUB_OUTPUT and JSON stdout.
    gh_out = root / "gh_output.txt"
    assert (
        release_version.main(
            [
                "resolve",
                "--bump",
                "rc",
                "--head-sha",
                sha3,
                "--repo-root",
                str(root),
                "--github-output",
                str(gh_out),
            ]
        )
        == 0
    )
    out_text = gh_out.read_text(encoding="utf-8")
    assert "version=1.24.0-rc.11\n" in out_text
    assert "tag=v1.24.0-rc.11\n" in out_text
    assert "prerelease=true\n" in out_text


def test_ci_release_scripts_are_stdlib_only():
    probe = (
        "import importlib.util, sys; "
        f"sys.path.insert(0, {str(ROOT)!r}); "
        "assert importlib.util.find_spec('yaml') is None, 'site-packages visible under -I -S'; "
        "import tools.ci.release_version, tools.ci.release_notes, tools.ci.package_defs"
    )
    completed = subprocess.run(
        [sys.executable, "-I", "-S", "-c", probe],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


def package_assets(root: Path, version: str):
    assets = root / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    ver = release_version.validate_release_version(version).canonical
    packages = {
        f"nulz-plugin-vq-v{ver}.zip": b"nulz-plugin-vq",
        f"vq-defs-v{ver}.zip": b"definitions",
    }
    for name, data in packages.items():
        (assets / name).write_bytes(data)
    return assets, {name: hashlib.sha256(data).hexdigest() for name, data in packages.items()}


def test_release_notes_prefer_previous_semver_tag_and_fallback_to_build_tag(repository):
    root, git = repository
    git("commit", "--allow-empty", "-qm", "feat: ancient feature")
    git("tag", "build-20261101-abc123")
    git("commit", "--allow-empty", "-qm", "fix: previous build fix")
    git("tag", "-am", "Previous build", "build-20261102-def456")
    for subject in (
        "feat(editor): add new [table]",
        "fix: correct axis units",
        "perf(can): tighten decode loop",
        "refactor(kb): reorganize meanings",
        "kb: review a symbol",
        "docs: document the table",
        "ci(release): package the build",
        "Unstructured change",
    ):
        git("commit", "--allow-empty", "-qm", subject)
    sha_rc1 = git("rev-parse", "HEAD")
    git("tag", "v1.24.0-rc.1")
    git("commit", "--allow-empty", "-qm", "fix(plugin): polish rc")
    sha_rc2 = git("rev-parse", "HEAD")
    git("tag", "v1.24.0-rc.2")
    git("commit", "--allow-empty", "-qm", "fix(plugin): finalize stable")
    sha_stable = git("rev-parse", "HEAD")
    git("tag", "v1.24.0")
    git("commit", "--allow-empty", "-qm", "feat(plugin): post-release rc")
    sha_next_rc = git("rev-parse", "HEAD")
    git("tag", "v1.24.1-rc.1")
    git("commit", "--allow-empty", "-qm", "fix(plugin): post-release stable fix")
    sha_next_stable = git("rev-parse", "HEAD")
    git("tag", "v1.24.1")
    git("commit", "--allow-empty", "-qm", "feat: future feature")

    # 1. First v* RC release falls back to the latest ancestor build-* tag.
    assets_rc1, checksums_rc1 = package_assets(root / "rc1", "1.24.0-rc.1")
    out_rc1 = root / "release-rc1.md"
    release_notes.write_release_notes(
        assets_rc1, out_rc1, version="1.24.0-rc.1", revision=sha_rc1, root=root
    )
    notes_rc1 = out_rc1.read_text(encoding="utf-8")
    assert "# nulz vq v1.24.0-rc.1" in notes_rc1
    assert f"Build from commit `{sha_rc1}`." in notes_rc1
    assert "Changes since `build-20261102-def456`." in notes_rc1
    assert "ancient feature" not in notes_rc1
    assert "previous build fix" not in notes_rc1
    assert "polish rc" not in notes_rc1
    assert "future feature" not in notes_rc1
    features, fixes, refactoring, other, artifacts = notes_rc1.split("\n## ")[1:]
    assert features.startswith("Features\n\n- **editor** \u2013 add new \\[table\\]")
    assert fixes.startswith("Fixes\n")
    assert "correct axis units" in fixes and "tighten decode loop" in fixes
    assert refactoring.startswith("Refactoring and KB\n")
    assert "reorganize meanings" in refactoring and "review a symbol" in refactoring
    assert other.startswith("Docs, CI, and other changes\n")
    assert "document the table" in other and "package the build" in other
    assert "Unstructured change" in other
    assert "| Artifact | File | SHA-256 |" in artifacts
    assert "nulz VQ HR / Hitachi Plugin (v1.24.0-rc.1)" in artifacts
    assert "Editor definitions (v1.24.0-rc.1)" in artifacts
    for name, digest in checksums_rc1.items():
        assert f"| `{name}` | `{digest}` |" in artifacts
    assert (assets_rc1 / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines() == [
        f"{digest}  {name}" for name, digest in checksums_rc1.items()
    ]

    # 2. Subsequent RC release diffs incrementally from the previous RC tag.
    assets_rc2, _ = package_assets(root / "rc2", "1.24.0-rc.2")
    out_rc2 = root / "release-rc2.md"
    release_notes.write_release_notes(
        assets_rc2, out_rc2, version="1.24.0-rc.2", revision=sha_rc2, root=root
    )
    notes_rc2 = out_rc2.read_text(encoding="utf-8")
    assert "Changes since `v1.24.0-rc.1`." in notes_rc2
    assert "polish rc" in notes_rc2
    assert "correct axis units" not in notes_rc2

    # 3. First stable v* release skips RC tags and diffs from legacy build-* so stable channel
    # users in nulz studio see the complete changelog (including commits from rc.1/rc.2).
    assets_stable, checksums_stable = package_assets(root / "stable", "1.24.0")
    out_stable = root / "release-stable.md"
    release_notes.write_release_notes(
        assets_stable, out_stable, version="v1.24.0", revision=sha_stable, root=root
    )
    notes_stable = out_stable.read_text(encoding="utf-8")
    assert "# nulz vq v1.24.0" in notes_stable
    assert "Changes since `build-20261102-def456`." in notes_stable
    assert "correct axis units" in notes_stable
    assert "polish rc" in notes_stable
    assert "finalize stable" in notes_stable
    assert "post-release rc" not in notes_stable
    for name, digest in checksums_stable.items():
        assert f"| `{name}` | `{digest}` |" in notes_stable

    # 4. Subsequent stable v* release skips intermediate RC tags and diffs from previous stable v*.
    assets_next, _ = package_assets(root / "next-stable", "1.24.1")
    out_next = root / "release-next-stable.md"
    release_notes.write_release_notes(
        assets_next, out_next, version="1.24.1", revision=sha_next_stable, root=root
    )
    notes_next = out_next.read_text(encoding="utf-8")
    assert "Changes since `v1.24.0`." in notes_next
    assert "post-release rc" in notes_next
    assert "post-release stable fix" in notes_next
    assert "finalize stable" not in notes_next
    assert (
        release_notes.previous_release_tag(root, sha_next_rc, include_prereleases=True) == "v1.24.0"
    )

    # 5. Graduating the same commit (tagged v1.24.0-rc.1) keeps a non-empty range.
    assert (
        release_notes.previous_release_tag(root, sha_rc1, include_prereleases=False)
        == "build-20261102-def456"
    )

    # 6. Missing expected archive fails closed.
    incomplete = root / "incomplete"
    incomplete.mkdir()
    (incomplete / "nulz-plugin-vq-v1.24.0.zip").write_bytes(b"only-plugin")
    with pytest.raises(FileNotFoundError, match="vq-defs-v1.24.0.zip"):
        release_notes.write_release_notes(
            incomplete, root / "missing.md", version="1.24.0", revision=sha_stable, root=root
        )


def test_release_notes_without_release_tags_stop_at_twenty_commits(repository):
    root, git = repository
    for number in range(24):
        git("commit", "--allow-empty", "-qm", f"fix: change {number:02}")
        if number == 20:
            git("tag", "v1.2.3+not-canonical")
            git("tag", "archive/unrelated")
    assets, _ = package_assets(root / "no-tags", "1.24.0")

    output = root / "release.md"
    release_notes.write_release_notes(assets, output, version="1.24.0", root=root)
    notes = output.read_text(encoding="utf-8")
    assert "Up to 20 recent commits." in notes
    assert notes.count("\n- ") == 20
    assert "change 04" in notes and "change 23" in notes
    assert "change 03" not in notes
    assert "v1.2.3+not-canonical" not in notes


@pytest.fixture
def workflow():
    assert not (ROOT / ".github/workflows/release-artifacts.yml").exists()
    path = ROOT / ".github/workflows/release.yml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if True in data and "on" not in data:
        data["on"] = data.pop(True)
    return data


def test_release_workflow_has_tag_driven_triggers_permissions_and_wiring(workflow):
    assert "workflow_run" not in workflow["on"]
    assert workflow["on"]["push"] == {"tags": ["v*.*.*"]}
    dispatch_inputs = workflow["on"]["workflow_dispatch"]["inputs"]
    assert dispatch_inputs["bump"]["default"] == "rc"
    assert dispatch_inputs["bump"]["options"] == ["rc", "patch", "minor", "major"]
    assert dispatch_inputs["tag"]["default"] == ""
    assert workflow["permissions"] == {}
    assert workflow["concurrency"] == {"group": "release", "cancel-in-progress": False}

    jobs = workflow["jobs"]
    preflight = jobs["preflight"]
    assert preflight["permissions"] == {"actions": "read", "contents": "read"}
    assert set(preflight["outputs"]) == {"sha", "version", "tag", "prerelease"}
    assert jobs["package-defs"]["needs"] == "preflight"
    assert jobs["package-nulz-plugin"]["needs"] == "preflight"

    publish = jobs["publish-release"]
    assert publish["permissions"] == {"contents": "write"}
    assert set(publish["needs"]) == {"preflight", "package-defs", "package-nulz-plugin"}
    archives = {
        step["with"]["name"]
        for job in ("package-defs", "package-nulz-plugin")
        for step in jobs[job]["steps"]
        if step.get("uses", "").startswith("actions/upload-artifact@")
    }
    downloads = {
        step["with"]["name"]
        for step in publish["steps"]
        if step.get("uses", "").startswith("actions/download-artifact@")
    }
    assert archives == downloads == {"defs-package", "nulz-vq-plugin"}
    for job in jobs.values():
        for step in job["steps"]:
            if "run" in step:
                subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)


@pytest.mark.parametrize(
    ("runs_json", "expected_rc"),
    [
        ([{"databaseId": 12345, "event": "push"}], 0),
        ([{"databaseId": 99999, "event": "pull_request"}], 1),
        (
            [
                {"databaseId": 99999, "event": "pull_request"},
                {"databaseId": 54321, "event": "workflow_dispatch"},
            ],
            0,
        ),
        ([], 1),
    ],
)
def test_preflight_verify_gate_enforces_green_master_verify_run(
    tmp_path, workflow, runs_json, expected_rc
):
    payload_file = tmp_path / "runs.json"
    payload_file.write_text(json.dumps(runs_json), encoding="utf-8")
    gh = tmp_path / "gh"
    gh.write_text(
        "#!/bin/sh\n"
        'printf "%s\\n" "$*" >> gh.log\n'
        'jq_expr=""\n'
        'while [ "$#" -gt 0 ]; do\n'
        '  if [ "$1" = "--jq" ]; then\n'
        '    jq_expr="$2"\n'
        "    shift 2\n"
        "  else\n"
        "    shift\n"
        "  fi\n"
        "done\n"
        f'jq -r "$jq_expr" "{payload_file}"\n',
        encoding="utf-8",
    )
    gh.chmod(0o755)
    step = next(
        s for s in workflow["jobs"]["preflight"]["steps"] if "Verify" in str(s.get("name", ""))
    )
    result = subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "GITHUB_REPOSITORY": "nulz-org/vq",
            "SOURCE_SHA": "a" * 40,
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        },
        check=False,
    )
    assert result.returncode == expected_rc, result.stderr
    logged = (tmp_path / "gh.log").read_text(encoding="utf-8")
    assert "--workflow verify.yml" in logged
    assert "--branch master" in logged
    assert f"--commit {'a' * 40}" in logged
    assert "--status success" in logged
    assert 'select(.event != "pull_request")' in logged


@pytest.mark.parametrize(
    ("release_state", "version", "prerelease", "expected_commands"),
    [
        ("missing", "1.24.0", "false", ["view", "create", "upload", "edit"]),
        ("missing", "1.24.0-rc.1", "true", ["view", "create", "upload", "edit"]),
        ("draft", "1.24.0-rc.1", "true", ["view", "upload", "edit"]),
        ("published", "1.24.0", "false", ["view"]),
        ("api-error", "1.24.0", "false", ["view"]),
        ("wrong-tag", "1.24.0", "false", []),
        ("missing-asset", "1.24.0", "false", []),
    ],
)
def test_publish_step_handles_prerelease_draft_recovery_and_fail_closed_errors(
    repository,
    workflow,
    release_state,
    version,
    prerelease,
    expected_commands,
):
    root, git = repository
    git("commit", "--allow-empty", "-qm", "test: release commit")
    sha = git("rev-parse", "HEAD")
    tag = f"v{version}"
    if release_state == "wrong-tag":
        git("commit", "--allow-empty", "-qm", "test: different commit")
    if release_state in {"published", "wrong-tag"}:
        git("tag", tag)
    assets, _ = package_assets(root, version)
    (root / "tmp").mkdir()
    assets.rename(root / "tmp/release")
    output = root / "tmp/release-notes.md"
    release_notes.write_release_notes(
        root / "tmp/release", output, version=version, revision=sha, root=root
    )
    if release_state == "missing-asset":
        (root / "tmp/release" / f"vq-defs-v{version}.zip").unlink()

    gh = root / "gh"
    gh.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> gh.log\n'
        'if [ "$2" = view ]; then\n'
        '  case "$RELEASE_STATE" in\n'
        "    draft) echo '{\"isDraft\": true}' ;;\n"
        "    published) echo '{\"isDraft\": false}' ;;\n"
        '    missing) echo "release not found" >&2; exit 1 ;;\n'
        '    api-error) echo "HTTP 502 Bad Gateway" >&2; exit 1 ;;\n'
        "  esac\n"
        "fi\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    step = workflow["jobs"]["publish-release"]["steps"][-1]
    result = subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
        cwd=root,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "SOURCE_SHA": sha,
            "VERSION": version,
            "TAG": tag,
            "PRERELEASE": prerelease,
            "RELEASE_STATE": release_state,
            "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
        },
        check=False,
    )
    if release_state in {"wrong-tag", "missing-asset", "api-error"}:
        assert result.returncode == 1
        if release_state == "api-error":
            calls = [
                line.split() for line in (root / "gh.log").read_text(encoding="utf-8").splitlines()
            ]
            assert [call[1] for call in calls] == ["view"]
        else:
            assert not (root / "gh.log").exists()
        return

    assert result.returncode == 0, result.stderr
    calls = [line.split() for line in (root / "gh.log").read_text(encoding="utf-8").splitlines()]
    assert [call[1] for call in calls] == expected_commands
    assert all(call[:1] == ["release"] and call[2] == tag for call in calls)
    for call in calls:
        if call[1] == "create":
            assert call[call.index("--target") + 1] == sha
            assert ("--prerelease" in call) is (prerelease == "true")
        if call[1] == "edit":
            assert call[call.index("--target") + 1] == sha
            assert f"--prerelease={prerelease}" in call
            assert "--draft=false" in call
        if call[1] == "upload":
            assert set(call[3:-1]) == {
                f"tmp/release/nulz-plugin-vq-v{version}.zip",
                f"tmp/release/vq-defs-v{version}.zip",
                "tmp/release/SHA256SUMS.txt",
            }
            assert call[-1] == "--clobber"
