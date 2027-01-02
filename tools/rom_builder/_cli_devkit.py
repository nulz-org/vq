"""Flexible devkit workflow (``devkit init`` / ``devkit seal``) for ``tools.rom_builder``."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ._cli_common import (
    CliError,
    PackContext,
    build_image_manifest,
    default_build_stem,
    emit_json,
    emit_out,
    parse_features_arg,
    read_image_file,
    sha256_hex,
)
from ._cli_ops import execute_modular_build
from .verify import VerificationReport, VerifyMode, verify_rom_image

if TYPE_CHECKING:
    from collections.abc import Sequence

DEVKIT_SHA256SUMS_NAME = "SHA256SUMS.txt"
DEVKIT_DEFAULT_OUTPUT_SLOTS: tuple[str, ...] = ("logs", "screens")
_DEVKIT_RESERVED_ROOT_NAMES: frozenset[str] = frozenset(
    {DEVKIT_SHA256SUMS_NAME, "firmware", "dashboard", "outputs", ".DS_Store"}
)


@dataclass(frozen=True)
class _PreparedTarget:
    data: bytes
    report: VerificationReport
    stem: str
    rolled_back: bool
    preserved: tuple[str, ...]
    superseded_from: str | None


def _validate_slot_name(raw_slot: str) -> Path:
    cleaned = raw_slot.strip().replace("\\", "/")
    if not cleaned:
        raise CliError("output --slot name must not be empty")
    rel = Path(cleaned)
    if rel.is_absolute() or any(part in ("", ".", "..") for part in rel.parts):
        raise CliError(f"invalid output --slot path {raw_slot!r} (must stay inside outputs/)")
    return rel


def _validate_json_file(path: Path) -> None:
    if not path.is_file():
        raise CliError(f"session file not found: {path}")
    try:
        json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        raise CliError(f"invalid JSON in session file {path}: {err}") from err


def _reject_symlink_or_wrong_type(path: Path, *, expect_dir: bool, label: str) -> None:
    if path.is_symlink():
        raise CliError(f"devkit {label} must not be a symlink: {path}")
    if path.exists():
        if expect_dir and not path.is_dir():
            raise CliError(f"devkit {label} is not a directory: {path}")
        if not expect_dir and not path.is_file():
            raise CliError(f"devkit {label} is not a regular file: {path}")


def _copy_if_distinct(src: Path, dst: Path) -> None:
    try:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.resolve() == dst.resolve():
            return
        shutil.copy2(src, dst)
    except OSError as err:
        raise CliError(f"failed to copy {src} -> {dst}: {err}") from err


def _rglob_sorted(root: Path, *, action: str) -> list[Path]:
    try:
        return sorted(root.rglob("*"))
    except OSError as err:
        raise CliError(f"failed to {action} devkit directory {root}: {err}") from err


def _sealable_devkit_files(root: Path) -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    for path in _rglob_sorted(root, action="scan"):
        rel = path.relative_to(root)
        if rel.parts and rel.parts[0] == "outputs":
            if len(rel.parts) == 1 and path.is_symlink():
                raise CliError("devkit must not contain symlinks: outputs")
            continue
        if rel.as_posix() == DEVKIT_SHA256SUMS_NAME:
            continue
        if path.is_symlink():
            raise CliError(f"devkit must not contain symlinks: {rel.as_posix()}")
        if path.name == ".DS_Store" or not path.is_file():
            continue
        files.append((rel.as_posix(), path))
    return files


def seal_devkit(devkit_dir: Path) -> list[tuple[str, str]]:
    """Recompute ``SHA256SUMS.txt`` for ``devkit_dir``, excluding ``outputs/`` and ``.DS_Store``."""
    root = devkit_dir.expanduser()
    if root.is_symlink() or not root.is_dir():
        raise CliError(f"devkit directory not found: {devkit_dir}")

    sums_path = root / DEVKIT_SHA256SUMS_NAME
    _reject_symlink_or_wrong_type(sums_path, expect_dir=False, label="checksum manifest")

    entries: list[tuple[str, str]] = []
    for rel_posix, path in _sealable_devkit_files(root):
        try:
            digest = sha256_hex(path.read_bytes())
        except OSError as err:
            raise CliError(f"failed to read devkit file {path}: {err}") from err
        entries.append((rel_posix, digest))

    entries.sort(key=lambda item: item[0])
    sums_text = "".join(f"{digest}  {rel}\n" for rel, digest in entries)
    try:
        sums_path.write_text(sums_text, encoding="utf-8")
    except OSError as err:
        raise CliError(f"failed to write {sums_path}: {err}") from err
    return entries


def _validate_unique_names(
    category: str,
    existing: set[str],
    paths: Sequence[Path],
) -> None:
    for path in paths:
        if path.name in existing:
            raise CliError(f"duplicate filename {path.name!r} in devkit {category}")
        existing.add(path.name)


def _validate_ancillary_inputs(
    *,
    rollbacks: Sequence[Path],
    sessions: Sequence[Path],
    slots: Sequence[str],
    docs: Sequence[Path],
    extra_firmware: Sequence[Path],
) -> list[Path]:
    slot_rels = [_validate_slot_name(slot) for slot in slots]
    for label, paths in (
        ("rollback image", rollbacks),
        ("doc file", docs),
        ("extra-firmware file", extra_firmware),
    ):
        for path in paths:
            if not path.is_file():
                raise CliError(f"{label} not found: {path}")
    for sess_path in sessions:
        _validate_json_file(sess_path)
    return slot_rels


def _prepare_target_image(  # noqa: PLR0913
    ctx: PackContext,
    *,
    image_path: Path | None,
    base_path: Path | None,
    raw_features: Sequence[str] | None,
    target_base: Path | None,
    base_can_id: int | None,
    lt_pool_size: int | None,
    enable_mspe: bool,
    preserve_existing: bool,
    name: str | None,
    ref_raw: bytes | None,
    mode: VerifyMode,
) -> _PreparedTarget:
    if image_path is not None:
        if raw_features is not None and raw_features:
            raise CliError("--features cannot be combined with prebuilt --image")
        if target_base is not None:
            raise CliError("--target-base cannot be combined with prebuilt --image")
        target_data = read_image_file(image_path, label="image")
        report = verify_rom_image(
            target_data,
            patch_pack=ctx.index_doc,
            shard_loader=ctx.load_shard,
            supersessions_doc=ctx.supersessions_doc,
            catalog=ctx.catalog,
            reference_image=ref_raw,
            mode=mode,
            verify_rollback=True,
        )
        if not report.ok:
            reasons = "; ".join(f"[{f.code}] {f.message}" for f in report.errors)
            raise CliError(f"target image failed offline verification: {reasons}")
        stem = name.strip() if name is not None and name.strip() else image_path.stem
        return _PreparedTarget(
            data=target_data,
            report=report,
            stem=stem,
            rolled_back=False,
            preserved=(),
            superseded_from=None,
        )

    if base_path is None:
        raise CliError("devkit init requires exactly one of --image or --base")
    if raw_features is None or not raw_features:
        raise CliError("--base requires --features")
    features = parse_features_arg(raw_features)
    base_raw = read_image_file(base_path, label="base")
    target_data, report, rolled_back, preserved, superseded_from = execute_modular_build(
        base_raw,
        ctx,
        features=features,
        target_base=target_base,
        base_can_id=base_can_id,
        lt_pool_size=lt_pool_size,
        enable_mspe=enable_mspe,
        preserve_existing=preserve_existing,
        reference_image=ref_raw,
        mode=mode,
    )
    stem = (
        name.strip()
        if name is not None and name.strip()
        else default_build_stem(report.rom_id, features)
    )
    return _PreparedTarget(target_data, report, stem, rolled_back, preserved, superseded_from)


def _verify_rollback_images(
    rollbacks: Sequence[Path],
    ctx: PackContext,
) -> list[dict[str, Any]]:
    verified: list[dict[str, Any]] = []
    for rb_path in rollbacks:
        rb_raw = read_image_file(rb_path, label="rollback")
        rb_report = verify_rom_image(
            rb_raw,
            patch_pack=ctx.index_doc,
            shard_loader=ctx.load_shard,
            supersessions_doc=ctx.supersessions_doc,
            catalog=ctx.catalog,
            verify_rollback=True,
        )
        if not rb_report.ok:
            reasons = "; ".join(f"[{f.code}] {f.message}" for f in rb_report.errors)
            raise CliError(f"rollback image {rb_path.name} failed verification: {reasons}")
        verified.append(
            {
                "file": rb_path.name,
                "rom_id": rb_report.rom_id,
                "status": rb_report.status,
                "sha256": rb_report.sha256,
            }
        )
    return verified


def _reject_existing_devkit_symlinks(root: Path) -> None:
    if not root.exists():
        return
    for path in _rglob_sorted(root, action="inspect"):
        rel = path.relative_to(root)
        if rel.parts and rel.parts[0] == "outputs":
            continue
        if path.is_symlink():
            raise CliError(f"devkit must not contain symlinks: {rel.as_posix()}")


def _validate_devkit_target_tree(  # noqa: PLR0913
    root: Path,
    *,
    target_stem: str,
    rollbacks: Sequence[Path],
    extra_firmware: Sequence[Path],
    sessions: Sequence[Path],
    docs: Sequence[Path],
    slot_rels: Sequence[Path],
) -> None:
    _reject_symlink_or_wrong_type(root, expect_dir=True, label="directory")
    fw_dir = root / "firmware"
    dash_dir = root / "dashboard"
    out_dir = root / "outputs"
    for label, sub in (("firmware/", fw_dir), ("dashboard/", dash_dir), ("outputs/", out_dir)):
        _reject_symlink_or_wrong_type(sub, expect_dir=True, label=label)
    for default_slot in DEVKIT_DEFAULT_OUTPUT_SLOTS:
        _reject_symlink_or_wrong_type(
            out_dir / default_slot, expect_dir=True, label=f"outputs/{default_slot}"
        )
    for extra_slot in slot_rels:
        cur = out_dir
        for part in extra_slot.parts:
            cur = cur / part
            _reject_symlink_or_wrong_type(cur, expect_dir=True, label=f"outputs/{extra_slot}")

    target_files: list[tuple[str, Path]] = [
        ("target firmware", fw_dir / f"{target_stem}.bin"),
        ("target manifest", fw_dir / f"{target_stem}.manifest.json"),
        ("checksum manifest", root / DEVKIT_SHA256SUMS_NAME),
        *((f"rollback {p.name}", fw_dir / p.name) for p in rollbacks),
        *((f"extra-firmware {p.name}", fw_dir / p.name) for p in extra_firmware),
        *((f"session {p.name}", dash_dir / p.name) for p in sessions),
        *((f"doc {p.name}", root / p.name) for p in docs),
    ]
    for label, fpath in target_files:
        _reject_symlink_or_wrong_type(fpath, expect_dir=False, label=label)
    _reject_existing_devkit_symlinks(root)


def _stage_devkit_tree(  # noqa: PLR0913
    root: Path,
    *,
    target: _PreparedTarget,
    pack_version: str,
    verified_rollbacks: list[dict[str, Any]],
    rollbacks: Sequence[Path],
    extra_firmware: Sequence[Path],
    sessions: Sequence[Path],
    docs: Sequence[Path],
    slot_rels: Sequence[Path],
) -> tuple[Path, Path]:
    fw_dir = root / "firmware"
    dash_dir = root / "dashboard"
    out_dir = root / "outputs"
    target_bin_name = f"{target.stem}.bin"
    target_bin_path = fw_dir / target_bin_name
    manifest_path = fw_dir / f"{target.stem}.manifest.json"
    manifest = build_image_manifest(
        image_name=target_bin_name,
        report=target.report,
        patch_pack_version=pack_version,
        tool="tools.rom_builder devkit init",
        rolled_back=target.rolled_back,
        preserved_sections=target.preserved,
        superseded_from=target.superseded_from,
    )
    manifest["rollback_images"] = verified_rollbacks
    try:
        fw_dir.mkdir(parents=True, exist_ok=True)
        dash_dir.mkdir(parents=True, exist_ok=True)
        for default_slot in DEVKIT_DEFAULT_OUTPUT_SLOTS:
            (out_dir / default_slot).mkdir(parents=True, exist_ok=True)
        for extra_slot in slot_rels:
            (out_dir / extra_slot).mkdir(parents=True, exist_ok=True)
        target_bin_path.write_bytes(target.data)
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
    except OSError as err:
        raise CliError(f"failed to stage devkit directory {root}: {err}") from err

    for rb_path in rollbacks:
        _copy_if_distinct(rb_path, fw_dir / rb_path.name)
    for extra_path in extra_firmware:
        _copy_if_distinct(extra_path, fw_dir / extra_path.name)
    for sess_path in sessions:
        _copy_if_distinct(sess_path, dash_dir / sess_path.name)
    for doc_path in docs:
        _copy_if_distinct(doc_path, root / doc_path.name)
    return target_bin_path, manifest_path


def cmd_devkit_init(  # noqa: PLR0913
    devkit_dir: Path,
    ctx: PackContext,
    *,
    image_path: Path | None,
    base_path: Path | None,
    raw_features: Sequence[str] | None,
    target_base: Path | None,
    base_can_id: int | None,
    lt_pool_size: int | None,
    enable_mspe: bool,
    preserve_existing: bool,
    name: str | None,
    rollbacks: Sequence[Path],
    sessions: Sequence[Path],
    slots: Sequence[str],
    docs: Sequence[Path],
    extra_firmware: Sequence[Path],
    reference_path: Path | None,
    mode: VerifyMode,
    as_json: bool,
) -> int:
    """Create a verified, sealed devkit directory for bench or vehicle test trips."""
    if (image_path is None) == (base_path is None):
        raise CliError("devkit init requires exactly one of --image or --base")

    slot_rels = _validate_ancillary_inputs(
        rollbacks=rollbacks,
        sessions=sessions,
        slots=slots,
        docs=docs,
        extra_firmware=extra_firmware,
    )
    ref_raw = (
        read_image_file(reference_path, label="reference") if reference_path is not None else None
    )
    target = _prepare_target_image(
        ctx,
        image_path=image_path,
        base_path=base_path,
        raw_features=raw_features,
        target_base=target_base,
        base_can_id=base_can_id,
        lt_pool_size=lt_pool_size,
        enable_mspe=enable_mspe,
        preserve_existing=preserve_existing,
        name=name,
        ref_raw=ref_raw,
        mode=mode,
    )
    if not target.stem or "/" in target.stem or "\\" in target.stem or target.stem in (".", ".."):
        raise CliError(f"invalid target firmware name {target.stem!r}")

    verified_rollbacks = _verify_rollback_images(rollbacks, ctx)
    _validate_unique_names(
        "firmware/",
        {f"{target.stem}.bin", f"{target.stem}.manifest.json", ".DS_Store"},
        [*rollbacks, *extra_firmware],
    )
    _validate_unique_names("dashboard/", {".DS_Store"}, sessions)
    _validate_unique_names("root", set(_DEVKIT_RESERVED_ROOT_NAMES), docs)

    root = devkit_dir.expanduser()
    _validate_devkit_target_tree(
        root,
        target_stem=target.stem,
        rollbacks=rollbacks,
        extra_firmware=extra_firmware,
        sessions=sessions,
        docs=docs,
        slot_rels=slot_rels,
    )
    target_bin_path, manifest_path = _stage_devkit_tree(
        root,
        target=target,
        pack_version=ctx.pack_version,
        verified_rollbacks=verified_rollbacks,
        rollbacks=rollbacks,
        extra_firmware=extra_firmware,
        sessions=sessions,
        docs=docs,
        slot_rels=slot_rels,
    )
    entries = seal_devkit(root)
    report = target.report
    payload: dict[str, Any] = {
        "ok": True,
        "devkit_dir": str(root),
        "firmware_image": str(target_bin_path),
        "manifest": str(manifest_path),
        "rom_id": report.rom_id,
        "code_layout_id": report.code_layout_id,
        "status": report.status,
        "write_mode": report.write_mode,
        "features": list(report.active_features),
        "sha256": report.sha256,
        "md5": report.md5,
        "rollbacks": verified_rollbacks,
        "output_slots": [*DEVKIT_DEFAULT_OUTPUT_SLOTS, *(s.as_posix() for s in slot_rels)],
        "sealed_files": len(entries),
        "sha256sums": str(root / DEVKIT_SHA256SUMS_NAME),
    }
    if as_json:
        emit_json(payload)
        return 0

    emit_out(
        f"DEVKIT_INIT status=PASS dir={root} rom={report.rom_id} "
        f"image={target_bin_path.name} write_mode={report.write_mode} "
        f"sha256={report.sha256} files={len(entries)}"
    )
    return 0


def cmd_devkit_seal(devkit_dir: Path, *, as_json: bool) -> int:
    """Recompute ``SHA256SUMS.txt`` inside ``devkit_dir``."""
    entries = seal_devkit(devkit_dir)
    sums_path = devkit_dir.expanduser() / DEVKIT_SHA256SUMS_NAME
    if as_json:
        emit_json(
            {
                "ok": True,
                "devkit_dir": str(devkit_dir.expanduser()),
                "sha256sums": str(sums_path),
                "sealed_files": len(entries),
                "entries": [{"path": rel, "sha256": dig} for rel, dig in entries],
            }
        )
        return 0

    emit_out(f"DEVKIT_SEAL status=PASS dir={devkit_dir} files={len(entries)} sums={sums_path}")
    return 0
