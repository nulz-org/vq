"""Sharded ROM definition index validation and document merge helpers for ``VqDataPack``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

_DEFAULT_ROM_DEFS_INDEX = "index.json"
_SHARDED_PACK_FORMAT = "sharded-v1"
_PATCH_OVERLAYS_PACK_FORMAT = "patch-overlays-v1"


def normalize_zip_rel_path(raw: str) -> str:
    """Normalize a relative ZIP path from ``pack.toml``, rejecting traversal/absolute paths."""
    text = raw.strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    if not text or text.startswith("/"):
        return ""
    parts = text.rstrip("/").split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        raise ValueError(f"invalid relative data-pack path in manifest: {raw!r}")
    return "/".join(parts)


def is_ignored_zip_member(name: str) -> bool:
    norm = name.replace("\\", "/")
    return (
        norm.endswith("/")
        or norm.startswith("__MACOSX/")
        or "/__MACOSX/" in norm
        or Path(norm).name.startswith("._")
    )


def resolve_zip_dir_prefix(prefix: str, raw: object, default_dir_name: str) -> list[str]:
    candidates: list[str] = []
    if isinstance(raw, str) and raw.strip():
        rel = normalize_zip_rel_path(raw)
        if rel:
            if prefix and not rel.startswith(prefix):
                candidates.append(f"{prefix}{rel}/")
            candidates.append(f"{rel}/")
    default_dir = f"{prefix}{default_dir_name}/" if prefix else f"{default_dir_name}/"
    if default_dir not in candidates:
        candidates.append(default_dir)
    return candidates


def resolve_zip_patch_overlays_index_member(
    prefix: str,
    raw: object,
    names: set[str],
    *,
    default_dir_name: str = "patch-overlays",
) -> str:
    """Return the ZIP member path for ``patch-overlays/index.json`` by existence only."""
    for dir_prefix in resolve_zip_dir_prefix(prefix, raw, default_dir_name):
        cand = f"{dir_prefix}{_DEFAULT_ROM_DEFS_INDEX}"
        if cand in names and not is_ignored_zip_member(cand):
            return cand
    return ""


def patch_overlays_index_path(path: Path | None) -> Path | None:
    """Return ``path/index.json`` when present on disk (including symlinks) without reading it."""
    if path is None or not path.is_dir():
        return None
    idx = path / _DEFAULT_ROM_DEFS_INDEX
    if idx.exists() or idx.is_symlink():
        return idx
    return None


def validate_shard_filename(raw: object, *, field_name: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"sharded index {field_name} must be a non-empty filename string")
    name = raw.strip()
    if (
        "/" in name
        or "\\" in name
        or name in (".", "..")
        or ".." in name
        or name.startswith("._")
        or not name.endswith(".json")
    ):
        raise ValueError(
            f"sharded index {field_name} must be a plain .json filename without "
            f"path traversal, got {raw!r}"
        )
    return name


def _parse_shard_entry(
    idx: int,
    entry: object,
    *,
    source_label: str,
    seen_files: set[str],
    seen_roms: set[str],
) -> tuple[str, tuple[str, ...]]:
    if not isinstance(entry, dict):
        raise ValueError(f"{source_label}: shards[{idx}] must be an object")  # noqa: TRY004
    fname = validate_shard_filename(entry.get("file"), field_name=f"shards[{idx}].file")
    if fname in seen_files:
        raise ValueError(f"{source_label}: duplicate shard file {fname!r}")
    seen_files.add(fname)
    raw_roms = entry.get("roms")
    if not isinstance(raw_roms, list) or not raw_roms:
        raise ValueError(
            f"{source_label}: shards[{idx}] ({fname}) must list a non-empty 'roms' array"
        )
    shard_roms: list[str] = []
    for item in raw_roms:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{source_label}: invalid ROM id {item!r} in {fname}")
        xmlid = item.strip()
        norm = xmlid.upper()
        if norm in seen_roms:
            raise ValueError(f"{source_label}: duplicate ROM {xmlid!r} across shards")
        seen_roms.add(norm)
        shard_roms.append(xmlid)
    return fname, tuple(shard_roms)


def parse_sharded_index_doc(
    doc: object, *, source_label: str = _DEFAULT_ROM_DEFS_INDEX
) -> tuple[list[tuple[str, tuple[str, ...]]], str | None]:
    """Validate a ``sharded-v1`` index document and return ``(shards, supersessions_file)``."""
    if not isinstance(doc, dict):
        raise ValueError(f"{source_label}: sharded index root must be a JSON object")  # noqa: TRY004
    ver = doc.get("schema_version")
    if not isinstance(ver, int) or isinstance(ver, bool) or ver != 1:
        raise ValueError(f"{source_label}: unsupported schema_version {ver!r} (expected 1)")
    if doc.get("pack_format") != _SHARDED_PACK_FORMAT:
        raise ValueError(
            f"{source_label}: unsupported pack_format {doc.get('pack_format')!r} "
            f"(expected {_SHARDED_PACK_FORMAT!r})"
        )
    raw_shards = doc.get("shards")
    if not isinstance(raw_shards, list) or not raw_shards:
        raise ValueError(f"{source_label}: sharded index must contain non-empty 'shards'")
    seen_files: set[str] = set()
    seen_roms: set[str] = set()
    shards = [
        _parse_shard_entry(
            idx,
            entry,
            source_label=source_label,
            seen_files=seen_files,
            seen_roms=seen_roms,
        )
        for idx, entry in enumerate(raw_shards)
    ]

    sup_raw = doc.get("supersessions_file")
    sup_file: str | None = None
    if sup_raw is not None:
        sup_file = validate_shard_filename(sup_raw, field_name="supersessions_file")
        if sup_file in seen_files:
            raise ValueError(
                f"{source_label}: supersessions_file {sup_file!r} collides with a ROM shard"
            )
    return shards, sup_file


def _merge_rom_entries(
    roms: object,
    merged_roms: list[Any],
    seen_xmlids: set[str],
) -> None:
    if roms is None:
        return
    if not isinstance(roms, list):
        raise ValueError("split ROM definition 'roms' must be a list")  # noqa: TRY004
    for entry in roms:
        if not isinstance(entry, dict) or not isinstance(entry.get("rom_id"), dict):
            raise ValueError(  # noqa: TRY004
                "split ROM definition entry must be an object with 'rom_id'"
            )
        xmlid = str(entry["rom_id"].get("xmlid") or "").strip()
        if not xmlid:
            raise ValueError("split ROM definition entry is missing 'rom_id.xmlid'")
        norm_id = xmlid.upper()
        if norm_id in seen_xmlids:
            raise ValueError(f"duplicate ROM definition for {xmlid!r} across split ROM defs")
        seen_xmlids.add(norm_id)
        merged_roms.append(entry)


def _merge_supersessions(sup: object, merged_supersessions: dict[str, Any]) -> None:
    if sup is None:
        return
    if not isinstance(sup, dict):
        raise ValueError("split ROM definition 'supersessions' must be a dict")  # noqa: TRY004
    for key, value in sup.items():
        if key in merged_supersessions and merged_supersessions[key] != value:
            raise ValueError(f"conflicting supersession entry for {key!r} across split ROM defs")
        merged_supersessions[key] = value


def merge_rom_defs_documents(docs: list[Any]) -> dict[str, Any]:
    """Merge split ``*.romdef.json`` pack documents into one combined dict (fail-closed)."""
    if not docs:
        raise ValueError("cannot merge empty list of ROM definition documents")
    generated_by: str | None = None
    merged_roms: list[Any] = []
    seen_xmlids: set[str] = set()
    merged_supersessions: dict[str, Any] = {}
    for idx, doc in enumerate(docs):
        if not isinstance(doc, dict):
            raise ValueError(  # noqa: TRY004
                f"split ROM definition document #{idx} root must be a JSON object "
                f"(got {type(doc).__name__})"
            )
        ver = doc.get("schema_version")
        if not isinstance(ver, int) or isinstance(ver, bool) or ver != 1:
            raise ValueError(
                f"unsupported schema_version in split ROM definition document #{idx}: "
                f"{ver!r} (expected 1)"
            )
        gen = doc.get("generated_by")
        if generated_by is None and isinstance(gen, str):
            generated_by = gen
        _merge_rom_entries(doc.get("roms"), merged_roms, seen_xmlids)
        _merge_supersessions(doc.get("supersessions"), merged_supersessions)
    result: dict[str, Any] = {"schema_version": 1}
    if generated_by is not None:
        result["generated_by"] = generated_by
    result["roms"] = merged_roms
    result["supersessions"] = merged_supersessions
    return result


def _validate_sections(raw: object, *, ctx: str) -> dict[str, dict[str, int]]:
    if not isinstance(raw, dict) or not raw:
        raise ValueError(f"{ctx}: 'sections' must be a non-empty object")
    out: dict[str, dict[str, int]] = {}
    for sec_id, spec in raw.items():
        if not isinstance(sec_id, str) or not sec_id.strip():
            raise ValueError(f"{ctx}: section id must be a non-empty string")
        if not isinstance(spec, dict):
            raise ValueError(f"{ctx}: section {sec_id!r} must be an object")  # noqa: TRY004
        base = spec.get("base")
        size = spec.get("size")
        if (
            not isinstance(base, int)
            or isinstance(base, bool)
            or not isinstance(size, int)
            or isinstance(size, bool)
            or base < 0
            or size <= 0
        ):
            raise ValueError(f"{ctx}: section {sec_id!r} has invalid base/size")
        out[sec_id.strip()] = {"base": base, "size": size}
    return out


def _parse_overlay_roms(
    raw_roms: object,
    *,
    ctx: str,
    lid: str,
    source_label: str,
    seen_roms: set[str],
) -> list[str]:
    if not isinstance(raw_roms, list) or not raw_roms:
        raise ValueError(f"{ctx} ({lid}): must list a non-empty 'roms' array")
    roms: list[str] = []
    for item in raw_roms:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{ctx} ({lid}): invalid ROM id {item!r}")
        xmlid = item.strip()
        norm = xmlid.upper()
        if norm in seen_roms:
            raise ValueError(f"{source_label}: duplicate ROM {xmlid!r} across overlay layouts")
        seen_roms.add(norm)
        roms.append(xmlid)
    return roms


def _parse_overlay_layout_entry(
    idx: int,
    entry: object,
    *,
    source_label: str,
    seen: tuple[set[str], set[str], set[str]],
) -> dict[str, Any]:
    seen_layouts, seen_files, seen_roms = seen
    ctx = f"{source_label}: layouts[{idx}]"
    if not isinstance(entry, dict):
        raise ValueError(f"{ctx} must be an object")  # noqa: TRY004
    lid = entry.get("layout_id")
    if not isinstance(lid, str) or not lid.strip():
        raise ValueError(f"{ctx}: layout_id must be a non-empty string")
    lid = lid.strip()
    if lid in seen_layouts:
        raise ValueError(f"{source_label}: duplicate layout_id {lid!r}")
    seen_layouts.add(lid)

    fname = validate_shard_filename(entry.get("file"), field_name=f"layouts[{idx}].file")
    if fname in seen_files:
        raise ValueError(f"{source_label}: duplicate overlay shard file {fname!r}")
    seen_files.add(fname)

    roms = _parse_overlay_roms(
        entry.get("roms"),
        ctx=ctx,
        lid=lid,
        source_label=source_label,
        seen_roms=seen_roms,
    )
    flash_size = entry.get("flash_size")
    if not isinstance(flash_size, int) or isinstance(flash_size, bool) or flash_size <= 0:
        raise ValueError(f"{ctx} ({lid}): flash_size must be a positive integer")
    sections = _validate_sections(entry.get("sections"), ctx=f"{ctx} ({lid})")
    probes = entry.get("probes")
    if not isinstance(probes, dict) or not probes:
        raise ValueError(f"{ctx} ({lid}): 'probes' must be a non-empty object")

    return {
        "layout_id": lid,
        "file": fname,
        "canonical_rom": str(entry.get("canonical_rom") or roms[0]).strip(),
        "roms": roms,
        "flash_size": flash_size,
        "checksum_layout_id": str(entry.get("checksum_layout_id") or "").strip(),
        "sections": sections,
        "probes": probes,
    }


def parse_patch_overlays_index_doc(
    doc: object, *, source_label: str = _DEFAULT_ROM_DEFS_INDEX
) -> dict[str, Any]:
    """Validate a ``patch-overlays-v1`` patch-overlays index document fail-closed."""
    if not isinstance(doc, dict):
        raise ValueError(f"{source_label}: patch overlays index root must be a JSON object")  # noqa: TRY004
    ver = doc.get("schema_version")
    if not isinstance(ver, int) or isinstance(ver, bool) or ver != 1:
        raise ValueError(f"{source_label}: unsupported schema_version {ver!r} (expected 1)")
    if doc.get("pack_format") != _PATCH_OVERLAYS_PACK_FORMAT:
        raise ValueError(
            f"{source_label}: unsupported pack_format {doc.get('pack_format')!r} "
            f"(expected {_PATCH_OVERLAYS_PACK_FORMAT!r})"
        )
    raw_features = doc.get("features")
    if not isinstance(raw_features, dict) or not raw_features:
        raise ValueError(f"{source_label}: patch overlays index must declare non-empty 'features'")
    raw_layouts = doc.get("layouts")
    if not isinstance(raw_layouts, list) or not raw_layouts:
        raise ValueError(f"{source_label}: patch overlays index must contain non-empty 'layouts'")
    seen: tuple[set[str], set[str], set[str]] = (set(), set(), set())
    layouts = [
        _parse_overlay_layout_entry(idx, entry, source_label=source_label, seen=seen)
        for idx, entry in enumerate(raw_layouts)
    ]
    result: dict[str, Any] = {
        "schema_version": 1,
        "pack_format": _PATCH_OVERLAYS_PACK_FORMAT,
    }
    if isinstance(doc.get("generated_by"), str) and doc["generated_by"].strip():
        result["generated_by"] = doc["generated_by"].strip()
    result["features"] = dict(raw_features)
    result["layouts"] = layouts
    return result


__all__ = [
    "is_ignored_zip_member",
    "merge_rom_defs_documents",
    "normalize_zip_rel_path",
    "parse_patch_overlays_index_doc",
    "parse_sharded_index_doc",
    "patch_overlays_index_path",
    "resolve_zip_dir_prefix",
    "resolve_zip_patch_overlays_index_member",
    "validate_shard_filename",
]
