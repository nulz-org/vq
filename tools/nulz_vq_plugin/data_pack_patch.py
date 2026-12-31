"""Stdlib-only ``patch-pack.json`` & lazy single-shard ROM-def loaders for ``VqDataPack``.

Bundled at the root of ``nulz-plugin-vq``. Contains zero runtime imports from
``tools.*``, ``romcore``, ``patches``, ``kb``, or third-party packages.
"""

from __future__ import annotations

import importlib
import json
import re
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import data_pack_sharded as _sharded

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from types import ModuleType

DEFAULT_PATCH_PACK_NAME = "patch-pack.json"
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


def load_patch_pack_from_disk_or_zip(
    *,
    disk_path: Path | None,
    zip_archive: Path | None,
    zip_member: str,
) -> dict[str, Any] | None:
    """Load and fail-closed validate ``patch-pack.json`` from disk or a plugin ZIP."""
    raw: bytes | None = None
    source_label = DEFAULT_PATCH_PACK_NAME
    if disk_path is not None:
        if disk_path.is_symlink():
            raise ValueError(f"patch-pack file must not be a symlink: {disk_path}")
        if disk_path.is_file():
            raw = disk_path.read_bytes()
            source_label = str(disk_path)
    if raw is None and zip_archive is not None and zip_archive.is_file() and zip_member:
        with zipfile.ZipFile(zip_archive, "r") as archive:
            if zip_member in archive.namelist() and not _sharded.is_ignored_zip_member(zip_member):
                raw = archive.read(zip_member)
                source_label = zip_member
    if raw is None:
        return None
    mod = import_rom_builder_patch_pack()
    return dict(mod.loads_patch_pack(raw, source_label=source_label))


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
    """Adapt a validated ``patch-pack-v1`` document into an overlay-provider index."""
    ov_doc = pack.get("overlay_descriptors") or {}
    ov_layouts = ov_doc.get("layouts") or {}
    layouts: list[dict[str, Any]] = []
    for lid in sorted(pack["layouts"]):
        lay = pack["layouts"][lid]
        ov_entry = ov_layouts.get(lid) or {}
        layouts.append(
            {
                "layout_id": lid,
                "canonical_rom": lay["canonical_rom"],
                "roms": list(lay["roms"]),
                "flash_size": int(lay["flash_size"]),
                "checksum_layout_id": lay["checksum_layout_id"],
                "checksum_layout_by_rom": dict(lay["checksum_layout_by_rom"]),
                "header_anchor_addr": int(lay["header_anchor_addr"]),
                "sections": dict(ov_entry.get("sections") or {}),
                "probes": dict(ov_entry.get("legacy_probes") or {}),
                "source": "patch_pack",
            }
        )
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


def patch_pack_layout_needs_stock_tables(
    pack: Mapping[str, Any],
    layout_id: str,
    active_features: Sequence[str],
) -> bool:
    """Return True only when materializing ``active_features`` on ``layout_id`` needs base defs."""
    ov_lay = (pack.get("overlay_descriptors") or {}).get("layouts", {}).get(layout_id)
    if not isinstance(ov_lay, dict):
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
) -> dict[str, Any]:
    """Expand compact ``patch-pack`` overlay descriptors into a layout shard mapping."""
    pp_mod = import_rom_builder_patch_pack()
    ov_doc = pack.get("overlay_descriptors") or {}
    ov_lay = (ov_doc.get("layouts") or {}).get(layout_id) or {}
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
    if isinstance(raw_lt, dict) and "live_tuning" in active_set:
        out["live_tuning"] = pp_mod.expand_live_tuning_doc(raw_lt)
    return out


__all__ = [
    "DEFAULT_PATCH_PACK_NAME",
    "REPO_PATCH_PACK_REL",
    "build_index_from_patch_pack",
    "import_rom_builder_patch_pack",
    "load_patch_overlay_shard_from_pack",
    "load_patch_overlays_index_from_pack",
    "load_patch_pack_from_disk_or_zip",
    "load_rom_def_entry_from_disk",
    "load_rom_def_entry_from_zip",
    "materialize_overlay_shard_from_patch_pack",
    "patch_pack_layout_needs_stock_tables",
]
