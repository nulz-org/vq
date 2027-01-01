"""Archive the project JSON ROM definitions at HEAD."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING

from tools.ci.release_version import parse_semver

if TYPE_CHECKING:
    from collections.abc import Sequence

ROOT = Path(__file__).resolve().parents[2]
_GIT_REPO_ENV_VARS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    }
)


def _clean_git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _GIT_REPO_ENV_VARS}


def _git_bin() -> str:
    return shutil.which("git") or "git"


def _normalize_package_version(raw: str) -> str:
    parsed = parse_semver(raw)
    if parsed.build:
        raise ValueError(f"package version must not include build metadata: {raw!r}")
    return parsed.canonical


def build_package(
    output: Path | str,
    *,
    force: bool = False,
    version: str | None = None,
    root: Path = ROOT,
) -> Path:
    output = Path(output)
    if output.exists() and not force:
        raise FileExistsError(f"output already exists: {output}")

    normalized_version = _normalize_package_version(version) if version is not None else None
    git_bin = _git_bin()
    clean_env = _clean_git_env()
    commit = subprocess.check_output(  # noqa: S603
        [git_bin, "rev-parse", "--verify", "HEAD"], cwd=root, env=clean_env, text=True
    ).strip()

    def read_blob(path: str) -> bytes:
        return subprocess.check_output(  # noqa: S603
            [git_bin, "cat-file", "blob", f"{commit}:{path}"], cwd=root, env=clean_env
        )

    rom_def_paths = [
        line
        for line in subprocess.check_output(  # noqa: S603
            [git_bin, "ls-tree", "-r", "--name-only", commit, "--", "defs/rom-defs"],
            cwd=root,
            env=clean_env,
            text=True,
        ).splitlines()
        if line
    ]
    if "defs/rom-defs/index.json" not in rom_def_paths:
        raise FileNotFoundError(
            f"commit {commit} is missing tracked sharded definition pack defs/rom-defs/index.json"
        )

    patch_overlay_paths = [
        line
        for line in subprocess.check_output(  # noqa: S603
            [git_bin, "ls-tree", "-r", "--name-only", commit, "--", "defs/patch-overlays"],
            cwd=root,
            env=clean_env,
            text=True,
        ).splitlines()
        if line
    ]

    patch_pack_paths = [
        line
        for line in subprocess.check_output(  # noqa: S603
            [git_bin, "ls-tree", "-r", "--name-only", commit, "--", "defs/patch-pack"],
            cwd=root,
            env=clean_env,
            text=True,
        ).splitlines()
        if line
    ]

    members = {
        "defs/README.md": read_blob("defs/README.md"),
        **{path: read_blob(path) for path in sorted(rom_def_paths)},
        **{path: read_blob(path) for path in sorted(patch_overlay_paths)},
        **{path: read_blob(path) for path in sorted(patch_pack_paths)},
    }

    members["VERSION.txt"] = f"{commit}\n".encode("ascii")
    manifest: dict[str, object] = {
        "commit": commit,
        "sha256": {path: hashlib.sha256(data).hexdigest() for path, data in members.items()},
    }
    if normalized_version is not None:
        manifest["version"] = normalized_version
    members["MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="defs-", dir=output.parent) as directory:
        temporary = Path(directory) / output.name
        with zipfile.ZipFile(temporary, "w") as archive:
            for path, data in sorted(members.items()):
                member = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
                member.create_system = 3
                member.external_attr = 0o100644 << 16
                archive.writestr(member, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        if force:
            temporary.replace(output)
        else:
            os.link(temporary, output)
    return output


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--version",
        default=None,
        help="Optional release SemVer version to record in MANIFEST.json",
    )
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    output = build_package(args.output, force=args.force, version=args.version)
    print(f"status=PASS output={output} bytes={output.stat().st_size}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
