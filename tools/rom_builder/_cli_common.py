"""Shared Layer-0 stdlib helpers for ``python -m tools.rom_builder`` CLI (unbundled)."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .checksums import verify_checksum_layout
from .errors import RomBuilderError
from .feature_graph import FEATURE_ORDER
from .identify import (
    IdentifyCatalog,
    SupersessionRule,
    classify_rom_image,
    compute_code_fingerprint,
    extract_embedded_rom_id,
    has_valid_boot_header_flags,
    is_synthetic_donor_prefix,
    is_unqualified_1ux0e_image,
)
from .patch_pack import (
    PATCH_PACK_FORMAT,
    PATCH_PACK_INDEX_FILENAME,
    load_patch_pack,
    load_patch_pack_index,
    load_patch_pack_shard,
)
from .spec_loader import build_layout_spec_from_patch_pack
from .verify import VerificationReport, catalog_from_patch_pack
from .vqbh import parse_vqbh, vqbh_to_dict

if TYPE_CHECKING:
    from .builder import LayoutBuildSpec

DEFAULT_PATCH_PACK_DIR = Path(__file__).resolve().parents[2] / "defs" / "patch-pack"

_FEATURE_ALIASES: Mapping[str, str] = {
    "ms": "map_switching",
    "lc": "launch_control",
    "ct": "can_telemetry",
    "ri": "rotational_idle",
    "lt": "live_tuning",
}
_FEATURE_SLUGS: Mapping[str, str] = {
    "map_switching": "ms",
    "launch_control": "lc",
    "can_telemetry": "ct",
    "rotational_idle": "ri",
    "live_tuning": "lt",
}
_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")


class CliError(RomBuilderError):
    """User-facing CLI error with deterministic exit code 1."""


@dataclass(frozen=True)
class PackContext:
    """Lazily loaded patch-pack index, supersessions, catalog, and shard loader."""

    patch_pack_path: Path
    index_doc: Mapping[str, Any]
    supersessions_doc: Mapping[str, Any] | None
    catalog: IdentifyCatalog
    load_shard: Callable[[str], Mapping[str, Any]]

    @property
    def pack_version(self) -> str:
        return str(self.index_doc.get("pack_version") or "")


def emit_out(text: str) -> None:
    sys.stdout.write(text + "\n")


def emit_err(text: str) -> None:
    sys.stderr.write(text + "\n")


def emit_json(payload: Mapping[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def md5_hex(data: bytes) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def read_image_file(path: Path, *, label: str = "image") -> bytes:
    if not path.is_file():
        raise CliError(f"{label} file not found: {path}")
    try:
        return path.read_bytes()
    except OSError as err:
        raise CliError(f"failed to read {label} {path}: {err}") from err


def parse_int_arg(raw: str, *, name: str) -> int:
    text = raw.strip()
    try:
        return int(text, 0)
    except ValueError as err:
        raise CliError(f"invalid integer for {name}: {raw!r}") from err


def parse_features_arg(raw_values: Sequence[str] | None) -> tuple[str, ...]:
    """Parse repeatable / comma-separated feature names into canonical order."""
    if raw_values is None or not raw_values:
        raise CliError("--features requires at least one feature")
    selected: set[str] = set()
    for item in raw_values:
        for part in item.split(","):
            token = part.strip().lower()
            if not token:
                continue
            canonical = _FEATURE_ALIASES.get(token, token)
            if canonical not in FEATURE_ORDER:
                valid = ", ".join(FEATURE_ORDER)
                raise CliError(f"unknown feature {part.strip()!r} (expected one of: {valid})")
            selected.add(canonical)
    if not selected:
        raise CliError("--features requires at least one feature")
    return tuple(f for f in FEATURE_ORDER if f in selected)


def default_build_stem(rom_id: str, features: Sequence[str]) -> str:
    safe_rom = _SAFE_STEM_RE.sub("_", (rom_id or "rom").strip()).strip("._") or "rom"
    slugs = [_FEATURE_SLUGS.get(f, f) for f in features]
    suffix = "-".join(slugs) if slugs else "base"
    return f"{safe_rom}-{suffix}"


def _load_supersessions_doc(
    base_dir: Path,
    *,
    rom_defs_dir: Path | None,
) -> Mapping[str, Any] | None:
    if rom_defs_dir is not None:
        sup_path = (
            rom_defs_dir / "supersessions.romdef.json" if rom_defs_dir.is_dir() else rom_defs_dir
        )
        if not sup_path.is_file():
            raise CliError(f"supersessions file not found: {sup_path}")
    else:
        sup_path = base_dir.parent / "rom-defs" / "supersessions.romdef.json"
        if sup_path.is_symlink() or not sup_path.is_file():
            return None
    try:
        loaded = json.loads(sup_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        raise CliError(f"failed to load supersessions {sup_path}: {err}") from err
    if not isinstance(loaded, Mapping):
        raise CliError(f"invalid supersessions JSON root in {sup_path}")
    return loaded


def _shard_from_assembled(pack_doc: Mapping[str, Any], lid: str) -> Mapping[str, Any]:
    lay = pack_doc["layouts"].get(lid)
    if not isinstance(lay, Mapping) or "hcan1_mailbox_table" not in lay:
        raise CliError(f"layout {lid!r} shard missing in patch-pack")
    shard: dict[str, Any] = {
        "layout_id": lid,
        "hcan1_mailbox_table": lay["hcan1_mailbox_table"],
        "free_rom_windows": lay["free_rom_windows"],
        "free_ram_windows": lay["free_ram_windows"],
    }
    for key in ("mandatory_ram_exclusions", "can_telemetry_only_roms", "runtime_spec"):
        if key in lay:
            shard[key] = lay[key]
    ov = (pack_doc.get("overlay_descriptors") or {}).get("layouts") or {}
    if lid in ov:
        shard["overlay_descriptor"] = ov[lid]
    cs = (pack_doc.get("fused_live_tuning_callsites") or {}).get(lid)
    if cs is not None:
        shard["fused_live_tuning_callsites"] = cs
    return shard


def load_pack_context(
    patch_pack: Path,
    *,
    rom_defs: Path | None = None,
) -> PackContext:
    """Load patch-pack index lazily and construct an ``IdentifyCatalog``."""
    target = patch_pack.expanduser()
    try:
        if target.is_dir() or (target.is_file() and target.name == PATCH_PACK_INDEX_FILENAME):
            base_dir = target if target.is_dir() else target.parent
            idx = load_patch_pack_index(target)
            sup = _load_supersessions_doc(base_dir, rom_defs_dir=rom_defs)
            shard_cache: dict[str, Mapping[str, Any]] = {}

            def _load_shard(lid: str) -> Mapping[str, Any]:
                if lid in shard_cache:
                    return shard_cache[lid]
                lay_meta = idx["layouts"].get(lid)
                if not isinstance(lay_meta, Mapping):
                    raise CliError(f"layout {lid!r} not found in patch-pack {target}")
                loaded = load_patch_pack_shard(
                    base_dir / str(lay_meta["file"]),
                    expected_layout_id=lid,
                    index_doc=idx,
                    verify_hash=True,
                )
                shard_cache[lid] = loaded
                return loaded

            cat = catalog_from_patch_pack(idx, supersessions_doc=sup)
            return PackContext(base_dir, idx, sup, cat, _load_shard)

        full_doc = load_patch_pack(target)
        if full_doc.get("pack_format") != PATCH_PACK_FORMAT:
            raise CliError(f"unsupported patch-pack format in {target}")
        sup = _load_supersessions_doc(target.parent, rom_defs_dir=rom_defs)
        cat = catalog_from_patch_pack(full_doc, supersessions_doc=sup)
        return PackContext(
            target,
            full_doc,
            sup,
            cat,
            lambda lid: _shard_from_assembled(full_doc, lid),
        )
    except RomBuilderError as err:
        raise CliError(str(err)) from err


def _validate_target_base_header(
    target_raw: bytes,
    *,
    rule: SupersessionRule,
    target_spec: LayoutBuildSpec,
    checksum_schemas: Mapping[str, Mapping[str, Any]],
) -> None:
    if len(target_raw) != rule.flash_size:
        raise CliError(f"target-base size {len(target_raw):#x} != expected {rule.flash_size:#x}")
    if is_unqualified_1ux0e_image(target_raw):
        raise CliError("target-base image is an unqualified 1UX0E (6gg0c) image")
    try:
        existing = parse_vqbh(target_raw, target_spec.header_anchor_addr)
    except RomBuilderError as err:
        raise CliError(f"target-base image carries corrupt VQBH header: {err}") from err
    if existing is not None:
        raise CliError("target-base image must be an unpatched stock ROM (VQBH header found)")
    emb = extract_embedded_rom_id(target_raw)
    if (emb or "").upper() != rule.target.upper():
        raise CliError(
            f"target-base ROM ID {emb!r} does not match supersession target {rule.target!r}"
        )
    cs_id = target_spec.checksum_layout_by_rom.get(
        rule.target.upper(), target_spec.checksum_layout_id
    )
    cs_res = verify_checksum_layout(target_raw, cs_id, checksum_schemas)
    if not cs_res.valid:
        bad = ", ".join(d.key for d in cs_res.domains if not d.valid)
        raise CliError(f"target-base failed Hitachi checksum verification ({bad})")


def splice_superseded_target_base(
    source_raw: bytes,
    target_raw: bytes,
    *,
    rule: SupersessionRule,
    target_spec: LayoutBuildSpec,
    checksum_schemas: Mapping[str, Mapping[str, Any]],
) -> bytes:
    """Cryptographically validate ``target_raw`` and splice vehicle low-ROM."""
    _validate_target_base_header(
        target_raw,
        rule=rule,
        target_spec=target_spec,
        checksum_schemas=checksum_schemas,
    )
    spliced = source_raw[: rule.splice_offset] + target_raw[rule.splice_offset :]
    if is_synthetic_donor_prefix(spliced):
        raise CliError("spliced vehicle low-ROM carries a synthetic donor prefix")
    if target_spec.fingerprint_spec is None or target_spec.code_fingerprint_sha256 is None:
        raise CliError(f"target layout {target_spec.code_layout_id!r} lacks code fingerprint")
    actual_fp = compute_code_fingerprint(spliced, target_spec.fingerprint_spec)
    if actual_fp != target_spec.code_fingerprint_sha256:
        raise CliError(
            f"spliced target-base code_fingerprint mismatch "
            f"({actual_fp[:12]} != {target_spec.code_fingerprint_sha256[:12]})"
        )
    if not has_valid_boot_header_flags(spliced):
        raise CliError("spliced vehicle low-ROM failed boot header flags validation")
    return spliced


def resolve_build_base(
    raw: bytes,
    ctx: PackContext,
    *,
    target_base_path: Path | None,
) -> tuple[bytes, str, LayoutBuildSpec, str, str | None]:
    """Classify input ROM, handle supersession splicing, and load ``LayoutBuildSpec``."""
    cls = classify_rom_image(raw, ctx.catalog)
    if cls.match_kind == "unsupported_code":
        raise CliError(f"unsupported ROM image: {cls.reject_reason or 'unknown_code_fingerprint'}")
    if cls.match_kind == "patched" and cls.patch_format != "vq_build_header":
        raise CliError(
            "input image carries a legacy non-VQBH patch; "
            "stockless rebuild requires a stock, calibrated, superseded, or VQBH v2 base"
        )
    lid = cls.code_layout_id
    shard = ctx.load_shard(lid)
    spec = build_layout_spec_from_patch_pack(lid, ctx.index_doc, shard)

    if cls.match_kind == "superseded":
        if target_base_path is None:
            raise CliError(
                f"superseded ROM {cls.embedded_rom_id} -> {cls.base_xmlid} ({lid}) "
                "requires --target-base <target_stock.bin>"
            )
        src_id = (cls.embedded_rom_id or "").upper()
        rule = ctx.catalog.supersessions.get(src_id)
        if rule is None:
            raise CliError(f"missing supersession rule for {src_id!r}")
        target_raw = read_image_file(target_base_path, label="target-base")
        spliced = splice_superseded_target_base(
            raw,
            target_raw,
            rule=rule,
            target_spec=spec,
            checksum_schemas=ctx.index_doc["checksum_schemas"],
        )
        return spliced, lid, spec, rule.target, src_id

    if target_base_path is not None:
        raise CliError("--target-base is only valid when the input image is a superseded ROM")
    return raw, lid, spec, cls.base_xmlid or spec.canonical_rom, None


def build_image_manifest(  # noqa: PLR0913
    *,
    image_name: str,
    report: VerificationReport,
    patch_pack_version: str,
    tool: str,
    rolled_back: bool = False,
    preserved_sections: Sequence[str] = (),
    superseded_from: str | None = None,
) -> dict[str, Any]:
    """Construct the canonical JSON manifest for built and devkit-staged images."""
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "tool": tool,
        "image_file": image_name,
        "rom_id": report.rom_id,
        "embedded_rom_id": report.embedded_rom_id,
        "code_layout_id": report.code_layout_id,
        "checksum_layout_id": report.checksum_layout_id,
        "mcu": report.mcu,
        "status": report.status,
        "flash_size": report.flash_size,
        "sha256": report.sha256,
        "md5": report.md5,
        "write_mode": report.write_mode,
        "requires_full_write": report.requires_full_write,
        "cal_only_blocked_windows": [[w.start, w.end] for w in report.cal_only_blocked_windows],
        "features": list(report.active_features),
        "patch_pack_version": patch_pack_version,
        "vqbh": vqbh_to_dict(report.vqbh) if report.vqbh is not None else None,
        "rollback_verified": report.rollback_verified,
        "rolled_back_from_previous": rolled_back,
        "preserved_sections": list(preserved_sections),
        "verification": {
            "ok": report.ok,
            "checksums_valid": report.checksums.valid if report.checksums is not None else None,
            "errors": [f.to_dict() for f in report.errors],
            "warnings": [f.to_dict() for f in report.warnings],
        },
    }
    if superseded_from is not None:
        manifest["superseded_from"] = superseded_from
    return manifest
