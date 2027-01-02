"""Exact-code sibling deduplication and sharded pack I/O for JSON ROM definitions."""

from __future__ import annotations

import json
import os
import re
import tempfile
import tomllib
from collections.abc import Mapping
from functools import cache
from pathlib import Path
from typing import Any

from romcore import layout_model, rom_checksums, rom_defs_pack, rom_homology

from tools.mapkit import definition_model, definition_targets
from tools.rom_builder import identify as rom_identify
from tools.rom_builder import vqbh

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = rom_defs_pack.SCHEMA_VERSION
SHARDED_PACK_FORMAT = rom_defs_pack.SHARDED_PACK_FORMAT
GENERATOR_ID = "tools/mapkit/build_rom_defs.py"

# Human-readable canonical platform / chassis family labels per ECM code layout.
# Used for ROM metadata and calibration_variant inspection without leaking
# donor-specific model, year, market, transmission, or drivetrain fields.
LAYOUT_PLATFORM_FAMILIES: Mapping[str, str] = {
    "1ba0a": "Infiniti EX35 (J50)",
    "1bf0a": "Infiniti EX35 (J50)",
    "1bu4a": "Infiniti EX37 / FX37 (J50 / S51)",
    "1ca4a": "Infiniti FX35 (S51)",
    "1cj0c": "Infiniti FX35 (S51)",
    "1cj1b": "Infiniti FX35 (S51)",
    "1ek7a": "Nissan 370Z (Z34)",
    "1mb6a": "Infiniti M25 (Y51)",
    "1me3b": "Nissan Fuga (Y51)",
    "1mh2a": "Infiniti M37 (Y51)",
    "1my2a": "Infiniti M37 (Y51)",
    "1nb0a": "Infiniti G35 (V36)",
    "1nd": "Nissan Skyline / Infiniti G37 (V36 / CKV36)",
    "1nf2d": "Nissan Skyline 250GT (V36)",
    "1nh0c": "Infiniti G25 / EX25 (V36 / J50)",
    "1nh0d": "Infiniti G25 (V36)",
    "1nk6a": "Infiniti G37 Convertible (HV36)",
    "1pn5a": "Nissan 370Z / Infiniti G37 / M37 (Z34 / V36 / Y51)",
    "1ww3b": "Infiniti FX37 / QX70 (S51)",
    "3wj0c": "Nissan 370Z / Infiniti Q60 (Z34 / V36)",
    "6ga0b": "Nissan 370Z (Z34)",
    "6gc0b": "Nissan 370Z (Z34)",
    "6ge0c": "Nissan 370Z (Z34)",
    "6gg0c": "Nissan 370Z (Z34)",
    "6wa0b": "Infiniti Q40 / Q60 (V36)",
    "7mfk": "Nissan Skyline (V36)",
    "ey00e": "Nissan 370Z / Infiniti G37 (Z34 / V36)",
    "jk00c": "Nissan Skyline (PV36)",
    "jk00d": "Nissan VQ35HR Platform",
    "jk71b": "Infiniti G37 Coupe (CV36)",
    "jk75c": "Infiniti G37 Coupe (CV36)",
    "jk78c": "Infiniti G37 (V36)",
    "jl20a": "Infiniti G35 (V36)",
    "jl26b": "Nissan 370Z / Infiniti G37 (Z34 / V36)",
}


@cache
def _default_ecm_layout_map() -> Mapping[str, str]:
    return load_rom_layout_map(module="ecm")


def platform_family_for_rom(
    rom: str,
    *,
    homology_path: Path | None = None,
) -> str:
    """Return the canonical platform family label for ``rom``, or empty string if unmapped."""
    mapping = (
        _default_ecm_layout_map()
        if homology_path is None
        else load_rom_layout_map(homology_path, module="ecm")
    )
    lid = mapping.get(rom)
    if lid is None:
        return ""
    return LAYOUT_PLATFORM_FAMILIES.get(lid, "")


def _resolve_family_inheritance(
    active: list[str],
    canonical: str,
    by_xmlid: Mapping[str, dict[str, Any]],
    inherited_from: dict[str, str],
) -> None:
    bases: list[str] = []
    for member in active:
        member_entry = by_xmlid[member]
        if member == canonical:
            bases.append(member)
            continue
        matched_base = next(
            (
                base_id
                for base_id in bases
                if base_id not in inherited_from
                and member_entry["tables"] == by_xmlid[base_id]["tables"]
            ),
            None,
        )
        if matched_base is not None:
            inherited_from[member] = matched_base
        else:
            bases.append(member)


def _deduplicate_exact_code_siblings(
    roms: list[dict[str, Any]],
    *,
    homology_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Deduplicate 100%-identical ``tables`` across exact-code siblings (single-hop)."""
    families = definition_model.load_exact_code_families(homology_path)
    by_xmlid = {entry["rom_id"]["xmlid"]: entry for entry in roms}

    inherited_from: dict[str, str] = {}
    seen_families: set[str] = set()
    for entry in roms:
        xmlid = entry["rom_id"]["xmlid"]
        info = families.get(xmlid)
        if info is None:
            continue
        family_name, canonical, ordered = info
        if family_name in seen_families:
            continue
        seen_families.add(family_name)

        active = [m for m in ordered if m in by_xmlid]
        _resolve_family_inheritance(active, canonical, by_xmlid, inherited_from)

    deduped: list[dict[str, Any]] = []
    for entry in roms:
        xmlid = entry["rom_id"]["xmlid"]
        base_id = inherited_from.get(xmlid)
        if base_id is None:
            deduped.append(entry)
            continue
        compact = {k: v for k, v in entry.items() if k != "tables"}
        compact["inherits_tables_from"] = base_id
        deduped.append(compact)
    return deduped


def load_rom_layout_map(
    homology_path: Path | None = None,
    *,
    module: str | None = None,
) -> dict[str, str]:
    """Map each ROM xmlid to its layout id from ``rom-images/homology.toml``."""
    path = ROOT / "rom-images" / "homology.toml" if homology_path is None else Path(homology_path)
    if not path.is_file():
        return {}
    doc = tomllib.loads(path.read_text(encoding="utf-8"))
    mapping: dict[str, str] = {}
    for family in (doc.get("family") or {}).values():
        if module is not None and str(family.get("module") or "ecm") != module:
            continue
        layouts = family.get("layouts") or {}
        if not isinstance(layouts, dict) or not layouts:
            continue
        if len(layouts) == 1:
            layout_id = str(next(iter(layouts)))
            for member in family.get("members") or ():
                mapping[str(member)] = layout_id
        else:
            for layout_id, layout_members in layouts.items():
                members = (
                    (layout_members,) if isinstance(layout_members, str) else tuple(layout_members)
                )
                for member in members:
                    mapping[str(member)] = str(layout_id)
    return mapping


_load_rom_layout_map = load_rom_layout_map


def _layout_masked_ranges(
    info: layout_model.CodeLayoutInfo,
    cs_layout: rom_checksums.ChecksumLayout,
) -> tuple[tuple[int, int], ...]:
    masks: list[tuple[int, int]] = list(info.low_rom_stamp_masks)
    for _name, field_off, width in cs_layout.checksum_fields:
        end_off = field_off + width
        if end_off <= rom_identify.LOW_ROM_IMMUTABLE_END or (
            field_off >= rom_identify.CODE_REGION_START and end_off <= info.flash_size
        ):
            masks.append((field_off, end_off))
    return tuple(sorted(set(masks)))


def build_code_layouts_index(
    *,
    homology_path: Path | None = None,
    checksum_path: Path | None = None,
    image_registry: Path | None = None,
) -> list[dict[str, Any]]:
    """Build deterministic ``code_layouts`` entries with verified ECM fingerprints."""
    h_path = rom_homology.HOMOLOGY_REGISTRY if homology_path is None else Path(homology_path)
    c_path = rom_checksums.DEFAULT_REGISTRY if checksum_path is None else Path(checksum_path)
    img_path = rom_homology.IMAGE_REGISTRY if image_registry is None else Path(image_registry)

    model = layout_model.load_layout_model(h_path, c_path)
    images = rom_homology.load_images(img_path)
    identities = definition_targets.load_identities()

    entries: list[dict[str, Any]] = []
    seen_code_fps: dict[str, str] = {}
    for code_layout_id, info in sorted(model.by_code_layout.items()):
        platform_family = LAYOUT_PLATFORM_FAMILIES.get(code_layout_id)
        if platform_family is None or not platform_family:
            raise ValueError(
                f"code_layout_id {code_layout_id!r} missing from LAYOUT_PLATFORM_FAMILIES"
            )
        engines = sorted(
            {
                str(identities[member_rom]["submodel"])
                for member_rom in info.roms
                if member_rom in identities
            }
        )
        cs_layout = rom_checksums.layout_by_key(
            info.default_checksum_layout_id, c_path, for_build=False
        )
        masked_ranges = _layout_masked_ranges(info, cs_layout)
        spec = rom_identify.CodeFingerprintSpec(
            flash_size=info.flash_size,
            masked_ranges=masked_ranges,
        )
        canonical_bytes = images[info.canonical_rom].data
        code_fp = rom_identify.compute_code_fingerprint(canonical_bytes, spec)
        low_fp = rom_identify.compute_low_rom_fingerprint(canonical_bytes, spec)
        anchor = vqbh.default_header_anchor_addr(code_layout_id, info.flash_size)
        expected_erased = b"\xff" * vqbh.VQBH_SLOT_SIZE

        for member_rom in info.roms:
            member_bytes = images[member_rom].data
            member_code_fp = rom_identify.compute_code_fingerprint(member_bytes, spec)
            if member_code_fp != code_fp:
                raise ValueError(
                    f"code_layout_id {code_layout_id!r}: member {member_rom!r} code fingerprint "
                    f"{member_code_fp} differs from canonical {info.canonical_rom!r} ({code_fp})"
                )
            member_low_fp = rom_identify.compute_low_rom_fingerprint(member_bytes, spec)
            if member_low_fp != low_fp:
                raise ValueError(
                    f"code_layout_id {code_layout_id!r}: member {member_rom!r} low-ROM fingerprint "
                    f"{member_low_fp} differs from canonical {info.canonical_rom!r} ({low_fp})"
                )
            if member_bytes[anchor : anchor + vqbh.VQBH_SLOT_SIZE] != expected_erased:
                raise ValueError(
                    f"code_layout_id {code_layout_id!r}: member {member_rom!r} VQBH anchor slot "
                    f"[{anchor:#08x}..{anchor + vqbh.VQBH_SLOT_SIZE:#08x}) is not erased 0xFF"
                )

        if code_fp in seen_code_fps:
            raise ValueError(
                f"duplicate code_fingerprint_sha256 {code_fp} shared by "
                f"{seen_code_fps[code_fp]!r} and {code_layout_id!r}"
            )
        seen_code_fps[code_fp] = code_layout_id

        unqualified_1ux0e = all(
            rom_identify.is_unqualified_1ux0e_image(images[member_rom].data)
            for member_rom in info.roms
        )
        entry: dict[str, Any] = {
            "code_layout_id": code_layout_id,
            "family": info.family,
            "platform_family": platform_family,
            "engines": engines,
            "canonical_rom": info.canonical_rom,
            "mcu": info.mcu,
            "flash_size": info.flash_size,
            "shard_file": f"{code_layout_id}{rom_defs_pack.ROMDEF_SUFFIX}",
            "default_checksum_layout_id": info.default_checksum_layout_id,
            "checksum_layout_ids": list(info.checksum_layout_ids),
            "roms": dict(info.checksum_layout_by_rom),
            "masked_ranges": [[start, end] for start, end in masked_ranges],
            "code_fingerprint_sha256": code_fp,
            "low_rom_fingerprint_sha256": low_fp,
            "header_anchor_addr": anchor,
            "qualified": not unqualified_1ux0e,
        }
        if unqualified_1ux0e:
            entry["excluded_reason"] = "unqualified_1ux0e_image"
        entries.append(entry)
    return entries


def dump_pretty_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=True) + "\n"


def _attach_code_layouts(
    pack: Mapping[str, Any],
    files: Mapping[str, str],
    supersessions: Mapping[str, Any],
    index_payload: dict[str, Any],
) -> None:
    raw_code_layouts = pack.get("code_layouts")
    if raw_code_layouts is None:
        return
    if not isinstance(raw_code_layouts, list):
        raise TypeError("definition pack 'code_layouts' must be a list when present")
    for cl_entry in raw_code_layouts:
        if isinstance(cl_entry, Mapping):
            cl_shard = str(cl_entry.get("shard_file") or "")
            if cl_shard not in files:
                raise ValueError(
                    f"code_layouts entry {cl_entry.get('code_layout_id')!r} references "
                    f"missing shard_file {cl_shard!r}"
                )
    index_payload["code_layouts"] = list(raw_code_layouts)
    if raw_code_layouts:
        rom_identify.catalog_from_dicts(index_payload, supersessions_doc=supersessions or None)


def build_sharded_pack(
    pack: Mapping[str, Any],
    *,
    homology_path: Path | None = None,
) -> dict[str, str]:
    """Split a built ROM definition pack into deterministic ``sharded-v1`` files.

    Returns ``{filename: json_text}`` containing ``index.json``, one
    ``<layout>.romdef.json`` shard per layout, and ``supersessions.romdef.json``
    when supersessions are present.
    """
    roms = pack.get("roms") or []
    if not isinstance(roms, list) or not roms:
        raise ValueError("definition pack contains no 'roms' entries")
    schema_version = int(pack.get("schema_version", SCHEMA_VERSION))
    generated_by = pack.get("generated_by") or GENERATOR_ID
    supersessions = pack.get("supersessions") or {}

    layout_map = _load_rom_layout_map(homology_path)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for entry in roms:
        xmlid = str(entry["rom_id"]["xmlid"]).strip()
        raw_key = layout_map.get(xmlid)
        if raw_key is None or not raw_key:
            raw_key = str(entry.get("inherits_tables_from") or xmlid)
        key = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_key.strip()).lower()
        if not key or key in ("supersessions", "index"):
            raise ValueError(f"invalid layout shard key {key!r} for ROM {xmlid!r}")
        grouped.setdefault(key, []).append(entry)

    files: dict[str, str] = {}
    shards_manifest: list[dict[str, Any]] = []
    for key in sorted(grouped):
        shard_file = f"{key}{rom_defs_pack.ROMDEF_SUFFIX}"
        shard_roms = grouped[key]
        shard_payload = {
            "schema_version": schema_version,
            "generated_by": generated_by,
            "roms": shard_roms,
        }
        files[shard_file] = dump_pretty_json(shard_payload)
        shards_manifest.append(
            {
                "file": shard_file,
                "roms": [entry["rom_id"]["xmlid"] for entry in shard_roms],
            }
        )

    sup_file: str | None = None
    if supersessions:
        sup_file = rom_defs_pack.SUPERSESSIONS_FILENAME
        sup_payload = {
            "schema_version": schema_version,
            "generated_by": generated_by,
            "supersessions": supersessions,
        }
        files[sup_file] = dump_pretty_json(sup_payload)

    index_payload: dict[str, Any] = {
        "schema_version": schema_version,
        "pack_format": SHARDED_PACK_FORMAT,
        "generated_by": generated_by,
        "shards": shards_manifest,
    }
    if sup_file is not None:
        index_payload["supersessions_file"] = sup_file
    _attach_code_layouts(pack, files, supersessions, index_payload)

    # Validate the generated index before returning.
    rom_defs_pack.parse_sharded_index(index_payload)
    files[rom_defs_pack.INDEX_FILENAME] = dump_pretty_json(index_payload)
    return files


def check_sharded_pack(output_dir: Path, expected_files: Mapping[str, str]) -> list[str]:
    """Compare ``output_dir`` against ``expected_files`` and return failure descriptions."""
    if not output_dir.is_dir():
        return [f"missing directory {output_dir}"]
    failures: list[str] = []
    existing_names: set[str] = set()
    for entry in sorted(output_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("._"):
            continue
        if entry.is_symlink() or not entry.is_file():
            failures.append(f"unexpected non-file entry {entry.name}")
            continue
        existing_names.add(entry.name)
    failures.extend(f"stale file {stale}" for stale in sorted(existing_names - set(expected_files)))
    for name, expected_text in sorted(expected_files.items()):
        target = output_dir / name
        if not target.is_file() or target.is_symlink():
            failures.append(f"missing {name}")
            continue
        current = target.read_text(encoding="utf-8")
        if current != expected_text:
            failures.append(f"out of date: {name}")
    return failures


def write_sharded_pack(output_dir: Path, expected_files: Mapping[str, str]) -> tuple[int, int]:
    """Write ``expected_files`` into ``output_dir`` atomically and prune stale shards.

    Only rewrites files whose bytes changed. Returns ``(written_count, total_bytes)``.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    written = 0
    total_bytes = 0
    for name, text in sorted(expected_files.items()):
        data = text.encode("utf-8")
        total_bytes += len(data)
        target = output_dir / name
        if target.is_file() and not target.is_symlink() and target.read_bytes() == data:
            continue
        fd, tmp_name = tempfile.mkstemp(dir=output_dir, prefix=f".{name}.")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            tmp_path.chmod(0o644)
            tmp_path.replace(target)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
        written += 1

    for entry in sorted(output_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("._") or entry.name in expected_files:
            continue
        if entry.is_file() or entry.is_symlink():
            entry.unlink()
    return written, total_bytes
