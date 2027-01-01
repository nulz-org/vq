"""Stdlib-only sharded ``patch-pack/`` & lazy single-shard ROM-def loaders for ``VqDataPack``.

Bundled at the root of ``nulz-plugin-vq``. Contains zero runtime imports from
``tools.*``, ``romcore``, ``patches``, ``kb``, or third-party packages.
"""

from __future__ import annotations

import importlib
import json
import re
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import data_pack_sharded as _sharded

if TYPE_CHECKING:
    from collections.abc import Sequence
    from types import ModuleType

DEFAULT_PATCH_PACK_DIR = "patch-pack"
DEFAULT_PATCH_PACK_INDEX = "index.json"
DEFAULT_PATCH_PACK_NAME = "patch-pack.json"
REPO_PATCH_PACK_DIR_REL = Path("defs") / DEFAULT_PATCH_PACK_DIR
REPO_PATCH_PACK_REL = Path("defs") / DEFAULT_PATCH_PACK_NAME
_DEFAULT_ROM_DEFS_INDEX = "index.json"
_SHARDED_PACK_FORMAT = "sharded-v1"
_MAP_SLOT_DESC_RE = re.compile(r":slot([2-5]):")
_INHERITED_TABLE_KEYS: tuple[str, ...] = (
    "type",
    "category",
    "description",
    "storage_type",
    "endian",
    "size_x",
    "size_y",
    "bit_mask",
    "scaling",
    "x_axis",
    "y_axis",
    "states",
    "bits",
)


def import_rom_builder_patch_pack() -> ModuleType:
    """Resolve bundled ``vq_rom_builder.patch_pack`` cleanly in zip, dir, or repo mode."""
    pkg = __package__ if (__package__ is not None and __package__) else ""
    candidates = (
        *((f"{pkg}.vq_rom_builder.patch_pack",) if pkg else ()),
        "vq_rom_builder.patch_pack",
        "tools.rom_builder.patch_pack",
    )
    for mod_name in candidates:
        try:
            return importlib.import_module(mod_name)
        except ImportError:
            continue
    raise RuntimeError(
        "vq_rom_builder.patch_pack module is not bundled or installed; "
        "rebuild the nulz.vq plugin archive"
    )


def patch_pack_index_path(path: Path | None) -> Path | None:
    """Return ``path/index.json`` when present on disk (including symlinks) without reading it."""
    if path is None or path.is_symlink() or not path.is_dir():
        return None
    idx = path / DEFAULT_PATCH_PACK_INDEX
    if idx.exists() or idx.is_symlink():
        return idx
    return None


def has_patch_pack_on_disk(path: Path | None) -> bool:
    """Return True if ``path`` points to a sharded ``patch-pack/`` dir or legacy JSON file."""
    if path is None:
        return False
    if path.is_symlink() or path.is_file():
        return True
    return patch_pack_index_path(path) is not None


def discover_patch_pack_on_disk(base_dir: Path, *, include_repo: bool = False) -> Path | None:
    """Auto-discover sharded ``patch-pack/`` (preferred) or legacy ``patch-pack.json`` on disk."""
    dir_candidates: list[Path] = [
        base_dir / DEFAULT_PATCH_PACK_DIR,
        base_dir / "data" / DEFAULT_PATCH_PACK_DIR,
    ]
    file_candidates: list[Path] = [
        base_dir / DEFAULT_PATCH_PACK_NAME,
        base_dir / "data" / DEFAULT_PATCH_PACK_NAME,
    ]
    if include_repo:
        dir_candidates.append(base_dir / REPO_PATCH_PACK_DIR_REL)
        file_candidates.append(base_dir / REPO_PATCH_PACK_REL)

    for cand_dir in dir_candidates:
        if cand_dir.is_symlink():
            return cand_dir
        if patch_pack_index_path(cand_dir) is not None:
            return cand_dir.resolve()
    for cand_file in file_candidates:
        if cand_file.is_symlink():
            return cand_file
        if cand_file.is_file():
            return cand_file.resolve()
    return None


def resolve_manifest_patch_pack_path(base_dir: Path, raw: object) -> Path | None:
    """Resolve ``patch_pack`` from ``pack.toml`` without following symlinks or ``..`` traversal."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError(  # noqa: TRY004
            f"data pack field 'patch_pack' must be a string path (got {type(raw).__name__})"
        )
    text = raw.strip()
    if not text:
        return None
    if Path(text).is_absolute() or text.startswith(("/", "\\")):
        raise ValueError(f"invalid relative data-pack path in manifest: {raw!r}")
    rel = _sharded.normalize_zip_rel_path(text)
    if not rel:
        raise ValueError(f"invalid relative data-pack path in manifest: {raw!r}")
    parts = rel.split("/")
    cur = base_dir
    for seg in parts[:-1]:
        cur = cur / seg
        if cur.is_symlink():
            raise ValueError(f"patch-pack path must not traverse a symlink: {cur}")
    return cur / parts[-1]


def _resolve_explicit_zip_patch_pack(prefix: str, rel: str, names: set[str]) -> tuple[str, str]:
    cands = [*(f"{prefix}{rel}" for _ in (0,) if prefix and not rel.startswith(prefix)), rel]
    for base in cands:
        idx_cand = f"{base}/{DEFAULT_PATCH_PACK_INDEX}"
        if idx_cand in names and not _sharded.is_ignored_zip_member(idx_cand):
            return idx_cand, ""
    for cand in cands:
        if cand in names and not _sharded.is_ignored_zip_member(cand):
            is_idx = cand == DEFAULT_PATCH_PACK_INDEX or cand.endswith(
                f"/{DEFAULT_PATCH_PACK_INDEX}"
            )
            return (cand, "") if is_idx else ("", cand)
    return "", ""


def resolve_zip_patch_pack_members(prefix: str, raw: object, names: set[str]) -> tuple[str, str]:
    """Resolve ``(zip_index_member, zip_legacy_member)`` for ``patch-pack`` inside a ZIP."""
    if isinstance(raw, str) and raw.strip():
        rel = _sharded.normalize_zip_rel_path(raw)
        return _resolve_explicit_zip_patch_pack(prefix, rel, names) if rel else ("", "")
    default_index = f"{prefix}{DEFAULT_PATCH_PACK_DIR}/{DEFAULT_PATCH_PACK_INDEX}"
    if default_index in names and not _sharded.is_ignored_zip_member(default_index):
        return default_index, ""
    default_legacy = f"{prefix}{DEFAULT_PATCH_PACK_NAME}"
    if default_legacy in names and not _sharded.is_ignored_zip_member(default_legacy):
        return "", default_legacy
    return "", ""


def _decode_disk_file_index_or_monolithic(path: Path, mod: ModuleType) -> dict[str, Any]:
    raw = path.read_bytes()
    if len(raw) > mod.MAX_PATCH_PACK_BYTES:
        raise mod.RomBuilderError(
            f"{path} is {len(raw)} bytes, exceeding MAX_PATCH_PACK_BYTES "
            f"({mod.MAX_PATCH_PACK_BYTES})"
        )
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        # Delegate to Layer-0 codec for uniform RomBuilderError formatting.
        return dict(mod.loads_patch_pack(raw, source_label=str(path)))
    if isinstance(parsed, dict) and parsed.get("pack_format") == mod.PATCH_PACK_INDEX_FORMAT:
        return dict(mod.loads_patch_pack_index(raw, source_label=str(path)))
    return dict(mod.loads_patch_pack(raw, source_label=str(path)))


def _load_patch_pack_index_from_disk(disk_path: Path, mod: ModuleType) -> dict[str, Any] | None:
    if disk_path.is_symlink():
        raise ValueError(f"patch-pack path must not be a symlink: {disk_path}")
    if disk_path.is_dir():
        idx_path = disk_path / DEFAULT_PATCH_PACK_INDEX
        if idx_path.is_symlink():
            raise ValueError(f"patch-pack index must not be a symlink: {idx_path}")
        if idx_path.is_file():
            return dict(
                mod.loads_patch_pack_index(idx_path.read_bytes(), source_label=str(idx_path))
            )
        return None
    if disk_path.is_file():
        return _decode_disk_file_index_or_monolithic(disk_path, mod)
    return None


def _load_patch_pack_index_from_zip(
    zip_archive: Path,
    *,
    zip_index_member: str,
    zip_member: str,
    mod: ModuleType,
) -> dict[str, Any] | None:
    with zipfile.ZipFile(zip_archive, "r") as archive:
        names = set(archive.namelist())
        if (
            zip_index_member
            and zip_index_member in names
            and not _sharded.is_ignored_zip_member(zip_index_member)
        ):
            raw = archive.read(zip_index_member)
            return dict(mod.loads_patch_pack_index(raw, source_label=zip_index_member))
        if zip_member and zip_member in names and not _sharded.is_ignored_zip_member(zip_member):
            raw = archive.read(zip_member)
            return dict(mod.loads_patch_pack(raw, source_label=zip_member))
    return None


def load_patch_pack_index_from_disk_or_zip(
    *,
    disk_path: Path | None,
    zip_archive: Path | None,
    zip_index_member: str,
    zip_member: str,
) -> dict[str, Any] | None:
    """Lazily load and validate ONLY ``patch-pack/index.json`` (or legacy monolithic file)."""
    mod = import_rom_builder_patch_pack()
    if disk_path is not None:
        loaded = _load_patch_pack_index_from_disk(disk_path, mod)
        if loaded is not None:
            return loaded
    if zip_archive is not None and zip_archive.is_file() and (zip_index_member or zip_member):
        return _load_patch_pack_index_from_zip(
            zip_archive,
            zip_index_member=zip_index_member,
            zip_member=zip_member,
            mod=mod,
        )
    return None


def _shard_from_monolithic_pack(
    pack: Mapping[str, Any],
    layout_id: str,
    mod: ModuleType,
) -> dict[str, Any] | None:
    lay = (pack.get("layouts") or {}).get(layout_id)
    if not isinstance(lay, Mapping):
        return None
    shard: dict[str, Any] = {
        "schema_version": int(pack.get("schema_version") or mod.PATCH_PACK_SCHEMA_VERSION),
        "pack_format": mod.PATCH_PACK_SHARD_FORMAT,
        "generated_by": str(pack.get("generated_by") or "monolithic"),
        "layout_id": layout_id,
        "hcan1_mailbox_table": lay["hcan1_mailbox_table"],
        "free_rom_windows": lay["free_rom_windows"],
        "free_ram_windows": lay["free_ram_windows"],
    }
    for opt_key in ("mandatory_ram_exclusions", "can_telemetry_only_roms", "runtime_spec"):
        if opt_key in lay:
            shard[opt_key] = lay[opt_key]
    callsites = (pack.get("fused_live_tuning_callsites") or {}).get(layout_id)
    if callsites is not None:
        shard["fused_live_tuning_callsites"] = callsites
    ov_entry = ((pack.get("overlay_descriptors") or {}).get("layouts") or {}).get(layout_id)
    if ov_entry is not None:
        shard["overlay_descriptor"] = ov_entry
    return shard


def load_patch_pack_shard_from_disk_or_zip(  # noqa: PLR0913
    layout_id: str,
    *,
    disk_path: Path | None,
    zip_archive: Path | None,
    zip_index_member: str,
    zip_member: str,
    index_doc: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Lazily load and validate ONLY one ``patch-pack/<layout_id>.json`` shard."""
    resolved_index = (
        index_doc
        if index_doc is not None
        else load_patch_pack_index_from_disk_or_zip(
            disk_path=disk_path,
            zip_archive=zip_archive,
            zip_index_member=zip_index_member,
            zip_member=zip_member,
        )
    )
    if resolved_index is None:
        return None
    mod = import_rom_builder_patch_pack()
    if resolved_index.get("pack_format") == mod.PATCH_PACK_FORMAT:
        return _shard_from_monolithic_pack(resolved_index, layout_id, mod)

    idx_lay = (resolved_index.get("layouts") or {}).get(layout_id)
    if not isinstance(idx_lay, Mapping):
        return None
    safe_name = _sharded.validate_shard_filename(
        idx_lay.get("file"), field_name=f"patch-pack layouts[{layout_id}].file"
    )

    if disk_path is not None:
        if disk_path.is_symlink():
            raise ValueError(f"patch-pack path must not be a symlink: {disk_path}")
        base_dir = disk_path if disk_path.is_dir() else disk_path.parent
        target = base_dir / safe_name
        if target.is_symlink() or not target.is_file():
            raise FileNotFoundError(f"patch-pack shard {safe_name!r} missing in {base_dir}")
        return dict(
            mod.loads_patch_pack_shard(
                target.read_bytes(),
                expected_layout_id=layout_id,
                index_doc=resolved_index,
                verify_hash=True,
                source_label=str(target),
            )
        )

    if zip_archive is not None and zip_archive.is_file() and zip_index_member:
        base_prefix = zip_index_member.rsplit("/", 1)[0] + "/" if "/" in zip_index_member else ""
        member = f"{base_prefix}{safe_name}"
        with zipfile.ZipFile(zip_archive, "r") as archive:
            if member not in archive.namelist() or _sharded.is_ignored_zip_member(member):
                raise FileNotFoundError(f"patch-pack ZIP missing shard member {member!r}")
            raw = archive.read(member)
        return dict(
            mod.loads_patch_pack_shard(
                raw,
                expected_layout_id=layout_id,
                index_doc=resolved_index,
                verify_hash=True,
                source_label=member,
            )
        )
    return None


def _load_sharded_patch_pack_from_zip(
    zip_archive: Path,
    zip_index_member: str,
    mod: ModuleType,
) -> dict[str, Any] | None:
    with zipfile.ZipFile(zip_archive, "r") as archive:
        available = set(archive.namelist())
        if zip_index_member not in available or _sharded.is_ignored_zip_member(zip_index_member):
            return None
        index_raw = archive.read(zip_index_member)
        index_doc = mod.loads_patch_pack_index(index_raw, source_label=zip_index_member)
        total_bytes = len(index_raw)
        base_prefix = zip_index_member.rsplit("/", 1)[0] + "/" if "/" in zip_index_member else ""
        shards: dict[str, dict[str, Any]] = {}
        for lid in sorted(index_doc["layouts"]):
            safe_name = _sharded.validate_shard_filename(
                index_doc["layouts"][lid].get("file"),
                field_name=f"patch-pack layouts[{lid}].file",
            )
            member = f"{base_prefix}{safe_name}"
            if member not in available or _sharded.is_ignored_zip_member(member):
                raise mod.RomBuilderError(f"patch-pack ZIP missing shard member {member!r}")
            shard_raw = archive.read(member)
            total_bytes += len(shard_raw)
            if total_bytes > mod.MAX_PATCH_PACK_BYTES:
                raise mod.RomBuilderError(
                    f"{zip_index_member} aggregate size {total_bytes} bytes exceeds "
                    f"MAX_PATCH_PACK_BYTES ({mod.MAX_PATCH_PACK_BYTES})"
                )
            shards[lid] = mod.loads_patch_pack_shard(
                shard_raw,
                expected_layout_id=lid,
                index_doc=index_doc,
                verify_hash=True,
                source_label=member,
            )
    return dict(
        mod.assemble_patch_pack_doc(
            index_doc, shards, verify_hashes=True, source_label=zip_index_member
        )
    )


def load_patch_pack_from_disk_or_zip(
    *,
    disk_path: Path | None,
    zip_archive: Path | None,
    zip_index_member: str = "",
    zip_member: str = "",
) -> dict[str, Any] | None:
    """Load and fail-closed validate the full assembled ``patch-pack-v1`` from disk or ZIP."""
    mod = import_rom_builder_patch_pack()
    if disk_path is not None:
        if disk_path.is_symlink():
            raise ValueError(f"patch-pack path must not be a symlink: {disk_path}")
        if disk_path.is_dir():
            if patch_pack_index_path(disk_path) is not None:
                return dict(mod.load_patch_pack(disk_path))
        elif disk_path.is_file():
            return dict(mod.load_patch_pack(disk_path))

    if zip_archive is not None and zip_archive.is_file():
        if zip_index_member:
            return _load_sharded_patch_pack_from_zip(zip_archive, zip_index_member, mod)
        if zip_member:
            with zipfile.ZipFile(zip_archive, "r") as archive:
                if zip_member in archive.namelist() and not _sharded.is_ignored_zip_member(
                    zip_member
                ):
                    raw = archive.read(zip_member)
                    return dict(mod.loads_patch_pack(raw, source_label=zip_member))
    return None


def load_patch_overlays_index_from_pack(
    *,
    patch_overlays_path: Path | None,
    zip_archive: Path | None,
    zip_member: str,
) -> dict[str, Any] | None:
    """Load and validate legacy ``patch-overlays/index.json`` without reading layout shards."""
    idx_path = _sharded.patch_overlays_index_path(patch_overlays_path)
    if idx_path is not None:
        if idx_path.is_symlink():
            raise ValueError(f"patch overlays index must not be a symlink: {idx_path}")
        doc = json.loads(idx_path.read_text(encoding="utf-8"))
        return _sharded.parse_patch_overlays_index_doc(doc, source_label=str(idx_path))
    if zip_archive is not None and zip_archive.is_file() and zip_member:
        with zipfile.ZipFile(zip_archive, "r") as archive:
            doc = json.loads(archive.read(zip_member).decode("utf-8"))
        return _sharded.parse_patch_overlays_index_doc(doc, source_label=zip_member)
    return None


def load_patch_overlay_shard_from_pack(
    filename: str,
    *,
    patch_overlays_path: Path | None,
    zip_archive: Path | None,
    zip_index_member: str,
) -> dict[str, Any] | None:
    """Lazily load and validate one legacy ``<layout>.overlay.json`` shard by plain filename."""
    safe_name = _sharded.validate_shard_filename(filename, field_name="overlay shard")
    if (
        _sharded.patch_overlays_index_path(patch_overlays_path) is not None
        and patch_overlays_path is not None
    ):
        target = patch_overlays_path / safe_name
        if target.is_symlink() or not target.is_file():
            raise FileNotFoundError(
                f"patch overlay shard {safe_name!r} missing in {patch_overlays_path}"
            )
        parsed = json.loads(target.read_text(encoding="utf-8"))
    elif zip_archive is not None and zip_archive.is_file() and zip_index_member:
        base_prefix = zip_index_member.rsplit("/", 1)[0] + "/" if "/" in zip_index_member else ""
        member = f"{base_prefix}{safe_name}"
        with zipfile.ZipFile(zip_archive, "r") as archive:
            if member not in archive.namelist() or _sharded.is_ignored_zip_member(member):
                raise FileNotFoundError(f"patch overlay ZIP missing shard member {member!r}")
            parsed = json.loads(archive.read(member).decode("utf-8"))
    else:
        return None
    if not isinstance(parsed, dict) or parsed.get("schema_version") != 1:
        raise ValueError(f"invalid patch overlay shard {safe_name!r}")
    return parsed


def _find_entry_in_roms(roms: object, xmlid_upper: str) -> dict[str, Any] | None:
    if not isinstance(roms, list):
        return None
    for entry in roms:
        if not isinstance(entry, dict) or not isinstance(entry.get("rom_id"), dict):
            continue
        rid = str(entry["rom_id"].get("xmlid") or "").strip().upper()
        if rid == xmlid_upper:
            return entry
    return None


def _resolve_inherited_tables(
    entry: dict[str, Any],
    same_shard_roms: list[Any],
    load_other_entry: Any,  # noqa: ANN401
    *,
    seen: set[str] | None = None,
) -> dict[str, Any]:
    """Resolve ``inherits_tables_from`` on one stock ROM entry so ``tables`` is populated."""
    if entry.get("tables"):
        return entry
    parent_id = str(entry.get("inherits_tables_from") or "").strip()
    if not parent_id:
        return entry
    visited = set() if seen is None else set(seen)
    cur_id = str(entry.get("rom_id", {}).get("xmlid") or "").strip().upper()
    if cur_id:
        visited.add(cur_id)
    parent_u = parent_id.upper()
    if parent_u in visited:
        return entry
    parent_entry = _find_entry_in_roms(same_shard_roms, parent_u)
    if parent_entry is None and callable(load_other_entry):
        parent_entry = load_other_entry(parent_id, visited)
    if parent_entry is None:
        return entry
    resolved_parent = _resolve_inherited_tables(
        parent_entry, same_shard_roms, load_other_entry, seen=visited
    )
    merged = dict(entry)
    merged["tables"] = list(resolved_parent.get("tables") or ())
    return merged


def _shard_file_for_xmlid(
    shards: list[tuple[str, tuple[str, ...]]],
    xmlid_upper: str,
) -> str | None:
    for fname, roms in shards:
        if any(r.upper() == xmlid_upper for r in roms):
            return fname
    return None


def _load_rom_def_entry_from_dir(
    rom_defs_dir: Path,
    target_u: str,
    *,
    seen: set[str] | None,
) -> dict[str, Any] | None:
    idx_path = rom_defs_dir / _DEFAULT_ROM_DEFS_INDEX
    if not idx_path.is_file() or idx_path.is_symlink():
        return None
    idx_doc = json.loads(idx_path.read_text(encoding="utf-8"))
    shards, _sup = _sharded.parse_sharded_index_doc(idx_doc, source_label=str(idx_path))
    fname = _shard_file_for_xmlid(shards, target_u)
    if fname is None:
        return None
    shard_path = rom_defs_dir / fname
    if shard_path.is_symlink() or not shard_path.is_file():
        raise FileNotFoundError(f"missing ROM definition shard {shard_path}")
    roms = json.loads(shard_path.read_text(encoding="utf-8")).get("roms") or []
    entry = _find_entry_in_roms(roms, target_u)
    if entry is None:
        return None
    return _resolve_inherited_tables(
        entry,
        roms,
        lambda pid, vis: load_rom_def_entry_from_disk(rom_defs_dir, pid, _seen=vis),
        seen=seen,
    )


def load_rom_def_entry_from_disk(
    rom_defs_path: Path,
    xmlid: str,
    *,
    _seen: set[str] | None = None,
) -> dict[str, Any] | None:
    """Lazily read ONLY the single stock ROM-def shard containing ``xmlid`` from disk."""
    target_u = xmlid.strip().upper()
    if not target_u:
        return None
    if rom_defs_path.is_dir():
        return _load_rom_def_entry_from_dir(rom_defs_path, target_u, seen=_seen)
    if rom_defs_path.is_file() and not rom_defs_path.is_symlink():
        doc = json.loads(rom_defs_path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("pack_format") == _SHARDED_PACK_FORMAT:
            return _load_rom_def_entry_from_dir(rom_defs_path.parent, target_u, seen=_seen)
        if isinstance(doc, dict):
            roms = doc.get("roms") or []
            entry = _find_entry_in_roms(roms, target_u)
            if entry is not None:
                return _resolve_inherited_tables(entry, roms, None, seen=_seen)
    return None


def load_rom_def_entry_from_zip(
    zip_archive: Path,
    *,
    index_member: str,
    single_member: str,
    xmlid: str,
    _seen: set[str] | None = None,
) -> dict[str, Any] | None:
    """Lazily read ONLY the single stock ROM-def shard containing ``xmlid`` from a ZIP."""
    target_u = xmlid.strip().upper()
    if not target_u:
        return None
    with zipfile.ZipFile(zip_archive, "r") as archive:
        if index_member:
            idx_doc = json.loads(archive.read(index_member).decode("utf-8"))
            shards, _sup = _sharded.parse_sharded_index_doc(idx_doc, source_label=index_member)
            fname = _shard_file_for_xmlid(shards, target_u)
            if fname is None:
                return None
            base_prefix = index_member.rsplit("/", 1)[0] + "/" if "/" in index_member else ""
            member = f"{base_prefix}{fname}"
            if member not in archive.namelist() or _sharded.is_ignored_zip_member(member):
                raise FileNotFoundError(f"missing ROM definition shard member {member!r}")
            shard_doc = json.loads(archive.read(member).decode("utf-8"))
            roms = shard_doc.get("roms") or []
            entry = _find_entry_in_roms(roms, target_u)
            if entry is None:
                return None
            return _resolve_inherited_tables(
                entry,
                roms,
                lambda pid, vis: load_rom_def_entry_from_zip(
                    zip_archive,
                    index_member=index_member,
                    single_member=single_member,
                    xmlid=pid,
                    _seen=vis,
                ),
                seen=_seen,
            )
        if single_member and single_member in archive.namelist():
            doc = json.loads(archive.read(single_member).decode("utf-8"))
            if isinstance(doc, dict):
                roms = doc.get("roms") or []
                entry = _find_entry_in_roms(roms, target_u)
                if entry is not None:
                    return _resolve_inherited_tables(entry, roms, None, seen=_seen)
    return None


def build_index_from_patch_pack(pack: Mapping[str, Any]) -> dict[str, Any]:
    """Adapt a validated sharded ``patch-pack/index.json`` or full doc into an overlay index."""
    ov_doc = pack.get("overlay_descriptors") or {}
    ov_layouts = ov_doc.get("layouts") or {}
    layouts: list[dict[str, Any]] = []
    for lid in sorted(pack["layouts"]):
        lay = pack["layouts"][lid]
        ov_entry = ov_layouts.get(lid) or {}
        sections = lay.get("sections") if "sections" in lay else ov_entry.get("sections")
        probes = (
            lay.get("legacy_probes") if "legacy_probes" in lay else ov_entry.get("legacy_probes")
        )
        entry: dict[str, Any] = {
            "layout_id": lid,
            "canonical_rom": lay["canonical_rom"],
            "roms": list(lay["roms"]),
            "flash_size": int(lay["flash_size"]),
            "checksum_layout_id": lay["checksum_layout_id"],
            "checksum_layout_by_rom": dict(lay["checksum_layout_by_rom"]),
            "header_anchor_addr": int(lay["header_anchor_addr"]),
            "sections": dict(sections or {}),
            "probes": dict(probes or {}),
            "source": "patch_pack",
        }
        if "file" in lay:
            entry["file"] = str(lay["file"])
        layouts.append(entry)
    return {
        "schema_version": 1,
        "pack_format": str(pack.get("pack_format") or "patch-pack-v1"),
        "features": dict(ov_doc.get("features") or {}),
        "layouts": layouts,
    }


def _slot_description(table_id: str, stock_desc: object) -> str:
    base = str(stock_desc).strip() if isinstance(stock_desc, str) else ""
    match = _MAP_SLOT_DESC_RE.search(table_id)
    if match is None:
        return base
    prefix = f"Map {match.group(1)} slot (active with the Map Switching patch)."
    return f"{prefix} {base}" if base else prefix


def _resolve_layout_overlay_descriptor(
    pack: Mapping[str, Any],
    layout_id: str,
    shard: Mapping[str, Any] | None,
) -> Mapping[str, Any] | None:
    if shard is not None:
        raw = shard.get("overlay_descriptor")
        return raw if isinstance(raw, Mapping) else None
    raw = ((pack.get("overlay_descriptors") or {}).get("layouts") or {}).get(layout_id)
    return raw if isinstance(raw, Mapping) else None


def patch_pack_layout_needs_stock_tables(
    pack: Mapping[str, Any],
    layout_id: str,
    active_features: Sequence[str],
    *,
    shard: Mapping[str, Any] | None = None,
) -> bool:
    """Return True only when materializing ``active_features`` on ``layout_id`` needs base defs."""
    ov_lay = _resolve_layout_overlay_descriptor(pack, layout_id, shard)
    if ov_lay is None:
        return False
    slots = ov_lay.get("map_slots") or ()
    if not slots:
        return False
    active_set = set(active_features)
    pp_mod = import_rom_builder_patch_pack()
    for raw_slot in slots:
        slot = pp_mod.decode_overlay_map_slot(raw_slot)
        if slot["feature_id"] in active_set:
            return True
    return False


def materialize_overlay_shard_from_patch_pack(
    pack: Mapping[str, Any],
    layout_id: str,
    *,
    active_features: Sequence[str],
    stock_tables_by_id: Mapping[str, Mapping[str, Any]] | None = None,
    shard: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Expand compact ``patch-pack`` overlay descriptors into a layout shard mapping."""
    pp_mod = import_rom_builder_patch_pack()
    ov_doc = pack.get("overlay_descriptors") or {}
    ov_lay = _resolve_layout_overlay_descriptor(pack, layout_id, shard) or {}
    active_set = set(active_features)

    tables: list[dict[str, Any]] = [
        dict(raw_tbl)
        for raw_tbl in ov_doc.get("shared_tables") or ()
        if str(raw_tbl.get("feature_id") or "") in active_set
    ]

    for raw_slot in ov_lay.get("map_slots") or ():
        slot = pp_mod.decode_overlay_map_slot(raw_slot)
        if slot["feature_id"] not in active_set:
            continue
        base_id = slot["compare_base_table_id"]
        if stock_tables_by_id is None or base_id not in stock_tables_by_id:
            raise ValueError(
                f"layout {layout_id!r} map slot {slot['id']!r} requires stock table "
                f"{base_id!r} in rom-defs"
            )
        stock_tbl = stock_tables_by_id[base_id]
        entry: dict[str, Any] = {
            key: stock_tbl[key] for key in _INHERITED_TABLE_KEYS if key in stock_tbl
        }
        entry["id"] = slot["id"]
        entry["name"] = slot["name"]
        entry["feature_id"] = slot["feature_id"]
        entry["compare_base_table_id"] = base_id
        entry["section_id"] = slot["section_id"]
        entry["offset"] = slot["offset"]
        entry["description"] = _slot_description(slot["id"], stock_tbl.get("description"))
        tables.append(entry)

    out: dict[str, Any] = {
        "schema_version": 1,
        "layout_id": layout_id,
        "sections": dict(ov_lay.get("sections") or {}),
        "table_renames": dict(ov_lay.get("table_renames") or {}),
        "tables": tables,
    }
    raw_lt = ov_lay.get("live_tuning")
    if isinstance(raw_lt, Mapping) and "live_tuning" in active_set:
        out["live_tuning"] = pp_mod.expand_live_tuning_doc(raw_lt)
    return out


__all__ = [
    "DEFAULT_PATCH_PACK_DIR",
    "DEFAULT_PATCH_PACK_INDEX",
    "DEFAULT_PATCH_PACK_NAME",
    "REPO_PATCH_PACK_DIR_REL",
    "REPO_PATCH_PACK_REL",
    "build_index_from_patch_pack",
    "discover_patch_pack_on_disk",
    "has_patch_pack_on_disk",
    "import_rom_builder_patch_pack",
    "load_patch_overlay_shard_from_pack",
    "load_patch_overlays_index_from_pack",
    "load_patch_pack_from_disk_or_zip",
    "load_patch_pack_index_from_disk_or_zip",
    "load_patch_pack_shard_from_disk_or_zip",
    "load_rom_def_entry_from_disk",
    "load_rom_def_entry_from_zip",
    "materialize_overlay_shard_from_patch_pack",
    "patch_pack_index_path",
    "patch_pack_layout_needs_stock_tables",
    "resolve_manifest_patch_pack_path",
    "resolve_zip_patch_pack_members",
]
