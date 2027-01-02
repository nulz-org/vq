"""Generate and check sharded ``defs/patch-pack/`` completely offline (no Docker/Memgraph).

Produces a per-layout sharded, pretty-printed ``defs/patch-pack/`` directory
(``indent=2``, ``sort_keys=True``, ``ensure_ascii=True``) consumable by both
the CLI builder and ``nulz-plugin-vq``:
- ``index.json`` (``patch-pack-sharded-v1``): unified canonical ``pack_version``
  content hash, shared sections (``archetype_templates``, ``checksum_schemas``,
  ``feature_graph``, ``deferred_layouts``, ``overlay_descriptors`` shared
  catalog/tables), and lightweight per-layout identification entries with shard
  filenames and SHA-256 digests across all 33 qualified ECM layouts (with
  ``6gg0c`` deferred).
- ``<layout_id>.json`` (``patch-pack-shard-v1``): per-layout ``runtime_spec``,
  Flash/RAM windows, ``hcan1_mailbox_table``, ``fused_live_tuning_callsites``,
  and ``overlay_descriptor``.

``--check`` runs in ``Source checks`` without Docker or Memgraph, validating
consistency against templates, metadata, and ``nulz-plugin-vq.zip`` bundle limits.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from romcore import layout_model, rom_checksums, rom_homology

from kb import runtime_contract
from patches import layout_build_spec, live_tuning, rom_address_profiles
from tools._l0_extractor_windows import (
    discover_free_flash_windows,
    discover_hcan1_mailbox_table,
    mandatory_ram_exclusions_for_layout,
)
from tools.mapkit import factory_switches
from tools.mapkit._patch_pack_literals import (
    PROVEN_SAFE_FLASH_LITERAL_ALLOWLIST,
    SafeFlashLiteralProof,
    check_declared_flash_window_literal_exclusions,
)
from tools.mapkit._patch_pack_overlays import build_overlay_descriptors
from tools.mapkit._patch_pack_sections import (
    build_checksum_schemas,
    build_donor_runtime_spec,
    build_feature_graph_metadata,
    build_hardware_verified_by_layout,
)
from tools.mapkit.build_rom_defs_sharding import check_sharded_pack, write_sharded_pack
from tools.rom_builder import (
    MAX_PATCH_PACK_BYTES,
    MAX_PATCH_PACK_INDEX_BYTES,
    MAX_PATCH_PACK_SHARD_BYTES,
    PATCH_PACK_FORMAT,
    PATCH_PACK_INDEX_FILENAME,
    PATCH_PACK_INDEX_FORMAT,
    PATCH_PACK_SCHEMA_VERSION,
    PATCH_PACK_SHARD_FORMAT,
    assemble_patch_pack_doc,
    canonical_json_sha256,
    compute_patch_pack_version,
    default_header_anchor_addr,
    load_bundle,
    load_patch_pack,
    loads_patch_pack_index,
    loads_patch_pack_shard,
)
from tools.rom_builder.relocator import bundle_to_dict

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = ROOT / "defs" / "patch-pack"
LEGACY_MONOLITHIC_PATH = ROOT / "defs" / "patch-pack.json"
GENERATOR_ID = "tools/mapkit/build_patch_pack.py"

# Conservative plugin bundle safety bounds (matching tools/nulz_vq_plugin/build_plugin_zip.py).
_PLUGIN_MAX_ZIP_MEMBERS = 4096
_PLUGIN_MAX_UNCOMPRESSED_BYTES = 32 * 1024 * 1024


def _dump_canonical_pretty_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _serialize_donor_windows(
    profile: rom_address_profiles.AddressProfile,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    flash_wins = [
        {
            "name": w.name,
            "start": w.start,
            "end": w.end,
            "verified": w.verified,
            "is_tail": w.is_tail,
            **({"exclusions": [[ex.start, ex.end] for ex in w.exclusions]} if w.exclusions else {}),
        }
        for w in profile.free_rom_windows
    ]
    ram_wins = [
        {
            "name": w.name,
            "start": w.start,
            "end": w.end,
            "verified": w.verified,
        }
        for w in profile.free_ram_windows
    ]
    return flash_wins, ram_wins


def _encode_sites_wdelta(sites: Sequence[int]) -> str:
    if not sites:
        return ""
    parts = [f"{int(sites[0]):x}"]
    prev = int(sites[0])
    for addr in sites[1:]:
        cur = int(addr)
        parts.append(f"{(cur - prev) // 4:x}")
        prev = cur
    return ",".join(parts)


def _extract_fingerprint_dict(idx_entry: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(idx_entry, dict):
        return {}
    return {
        k: idx_entry[k]
        for k in ("code_fingerprint_sha256", "low_rom_fingerprint_sha256", "masked_ranges")
        if k in idx_entry
    }


def _build_one_layout_entry(  # noqa: PLR0913
    lid: str,
    lay: Any,  # noqa: ANN401
    *,
    idx_entry: dict[str, Any] | None,
    donor_profiles: dict[str, rom_address_profiles.AddressProfile],
    all_images: dict[str, rom_homology.Image],
    root: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]] | None]:
    flash_size = lay.flash_size
    mcu = "SH7059" if flash_size == 0x180000 else "SH7058"
    cs_by_rom = {
        rom: rom_checksums.layout_for_rom(rom, for_build=False).key for rom in sorted(lay.roms)
    }
    mb_disc = discover_hcan1_mailbox_table(lid, images=all_images)
    hcan_dict: dict[str, Any] = {
        "mailbox_table_start": mb_disc.spec.mailbox_table_start,
        "mailbox_record_count": mb_disc.spec.mailbox_record_count,
        "valid_tx_types": list(mb_disc.spec.valid_tx_types),
        "off_table_mb31_available": mb_disc.spec.off_table_mb31_available,
        "driver_generation": mb_disc.driver_generation,
    }
    if lid in donor_profiles:
        prof = donor_profiles[lid]
        spec_obj = layout_build_spec.build_layout_spec(prof.canonical_rom)
        anchor = prof.header_anchor_addr
        flash_wins, ram_wins = _serialize_donor_windows(prof)
        supported_features = [fid for fid, cap in spec_obj.capabilities.items() if cap.supported]
        runtime_spec: dict[str, Any] | None = build_donor_runtime_spec(lid, build_spec_obj=spec_obj)
        status = "ready"
    else:
        anchor = default_header_anchor_addr(lid, flash_size)
        flash_rep = discover_free_flash_windows(lid, root=root, images=all_images)
        flash_wins = [
            {
                "name": w.name,
                "start": w.start,
                "end": w.end,
                "verified": False,
                "is_tail": w.is_tail,
                "in_cal_region": w.in_cal_region,
                **({"exclusions": [[a, b] for a, b in w.exclusions]} if w.exclusions else {}),
            }
            for w in flash_rep.windows
        ]
        ram_wins, supported_features, runtime_spec, status = [], [], None, "planned"

    entry: dict[str, Any] = {
        "layout_id": lid,
        "canonical_rom": lay.canonical_rom,
        "roms": sorted(lay.roms),
        "mcu": mcu,
        "flash_size": flash_size,
        "status": status,
        "checksum_layout_id": cs_by_rom[lay.canonical_rom],
        "checksum_layout_by_rom": cs_by_rom,
        "header_anchor_addr": anchor,
        "supported_features": supported_features,
        "hcan1_mailbox_table": hcan_dict,
        "free_rom_windows": flash_wins,
        "free_ram_windows": ram_wins,
    }
    fp_dict = _extract_fingerprint_dict(idx_entry)
    if fp_dict:
        entry["fingerprint"] = fp_dict
    mandatory_ram_excl = [
        {"start": e.start, "end": e.end, "reason": e.reason}
        for e in mandatory_ram_exclusions_for_layout(lid, mcu)
    ]
    if mandatory_ram_excl:
        entry["mandatory_ram_exclusions"] = mandatory_ram_excl
    if mb_disc.zero_table_free_icc_roms:
        entry["can_telemetry_only_roms"] = list(mb_disc.zero_table_free_icc_roms)
    if runtime_spec is not None:
        entry["runtime_spec"] = runtime_spec

    callsites: list[dict[str, Any]] | None = None
    if lid in donor_profiles and donor_profiles[lid].interp_model == "fused":
        lt_ext = live_tuning.extract_live_tuning_layout(lid, root=root)
        if lt_ext.fused_groups:
            callsites = [
                {
                    "interp": grp.interpolator,
                    "abi": grp.abi_class,
                    "sites_wdelta": _encode_sites_wdelta(grp.sites),
                }
                for grp in lt_ext.fused_groups
            ]
    return entry, callsites


def _parse_layouts_arg(raw_values: Sequence[str] | None) -> tuple[str, ...] | None:
    """Parse repeated or comma-separated ``--layouts`` flags into unique lowercase IDs."""
    if raw_values is None:
        return None
    if not raw_values:
        raise ValueError("--layouts requires at least one layout ID")
    seen: dict[str, None] = {}
    for raw_item in raw_values:
        for part in raw_item.split(","):
            lid = part.strip().lower()
            if not lid:
                raise ValueError(f"empty layout ID in --layouts value {raw_item!r}")
            seen.setdefault(lid, None)
    return tuple(seen)


def _normalize_and_validate_layout_ids(
    layout_ids: Collection[str],
    lm: layout_model.LayoutIdentityModel,
    index_code_layouts: Mapping[str, Mapping[str, Any]],
) -> frozenset[str]:
    normalized: list[str] = []
    seen: set[str] = set()
    for raw_lid in layout_ids:
        lid = raw_lid.strip().lower()
        if not lid:
            raise ValueError("layout_ids must not contain empty layout IDs")
        if lid not in seen:
            seen.add(lid)
            normalized.append(lid)
    if not normalized:
        raise ValueError("layout_ids must specify at least one layout ID")

    known = set(lm.code_layout_ids)
    unknown = [lid for lid in normalized if lid not in known]
    if unknown:
        raise ValueError(f"unknown ECM layout ID(s): {', '.join(unknown)}")

    for lid in normalized:
        if lid in runtime_contract.DEFERRED_ECM_LAYOUTS:
            reason = runtime_contract.DEFERRED_ECM_LAYOUTS[lid]
            raise ValueError(
                f"layout {lid!r} is deferred/unqualified ({reason}) and cannot be built"
            )
        idx_entry = index_code_layouts.get(lid)
        if idx_entry is not None and idx_entry.get("qualified") is False:
            reason = str(idx_entry.get("excluded_reason") or "unqualified")
            raise ValueError(
                f"layout {lid!r} is deferred/unqualified ({reason}) and cannot be built"
            )
    return frozenset(normalized)


def _build_layout_entries(
    root: Path,
    rom_defs_index: dict[str, Any],
    *,
    layout_ids: Collection[str] | None = None,
) -> tuple[dict[str, Any], dict[str, str], dict[str, list[dict[str, Any]]]]:
    lm = layout_model.load_layout_model()
    raw_code_layouts = rom_defs_index.get("code_layouts") or []
    index_code_layouts: dict[str, dict[str, Any]] = (
        {
            str(item["code_layout_id"]): item
            for item in raw_code_layouts
            if isinstance(item, dict) and "code_layout_id" in item
        }
        if isinstance(raw_code_layouts, list)
        else dict(raw_code_layouts)
    )
    selected = (
        _normalize_and_validate_layout_ids(layout_ids, lm, index_code_layouts)
        if layout_ids is not None
        else None
    )
    all_images = rom_homology.load_images()
    donor_profiles = rom_address_profiles.load_layout_registry()

    deferred: dict[str, str] = {}
    layouts: dict[str, Any] = {}
    fused_callsites: dict[str, list[dict[str, Any]]] = {}
    qualified_rom_to_layout: dict[str, str] = {}
    for lid in sorted(lm.code_layout_ids):
        if lid in runtime_contract.DEFERRED_ECM_LAYOUTS:
            deferred[lid] = runtime_contract.DEFERRED_ECM_LAYOUTS[lid]
            continue
        idx_entry = index_code_layouts.get(lid)
        if isinstance(idx_entry, dict) and idx_entry.get("qualified") is False:
            deferred[lid] = str(idx_entry.get("excluded_reason") or "unqualified")
            continue
        lay = lm.by_code_layout[lid]
        for rom in lay.roms:
            qualified_rom_to_layout[str(rom).upper()] = lid
        if selected is not None and lid not in selected:
            continue
        entry, callsites = _build_one_layout_entry(
            lid,
            lay,
            idx_entry=idx_entry,
            donor_profiles=donor_profiles,
            all_images=all_images,
            root=root,
        )
        layouts[lid] = entry
        if callsites is not None:
            fused_callsites[lid] = callsites

    supported_by_layout = {lid: list(entry["supported_features"]) for lid, entry in layouts.items()}
    hw_verified = build_hardware_verified_by_layout(
        root,
        rom_to_layout=qualified_rom_to_layout,
        supported_by_layout=supported_by_layout,
    )
    for lid, entry in layouts.items():
        entry["hardware_verified_features"] = hw_verified.get(lid, [])
    return layouts, deferred, fused_callsites


def build_patch_pack_doc(
    root: Path = ROOT,
    *,
    layout_ids: Collection[str] | None = None,
) -> dict[str, Any]:
    """Assemble the deterministic canonical ``patch-pack-v1`` document offline.

    When ``layout_ids`` is given, only the requested qualified ECM layouts are
    compiled while keeping shared schemas, archetype templates, feature graph,
    deferred layouts, and CAN_CFG shared overlay descriptors intact.
    """
    rom_defs_index = json.loads((root / "defs" / "rom-defs" / "index.json").read_text("utf-8"))
    layouts, deferred, fused_callsites = _build_layout_entries(
        root, rom_defs_index, layout_ids=layout_ids
    )

    templates_path = root / "patches" / "archetype-templates.json"
    bundle = load_bundle(templates_path)
    templates_dict = bundle_to_dict(bundle)

    checksum_schemas = build_checksum_schemas(root)
    feature_graph = build_feature_graph_metadata(root)
    factory_config_layouts = factory_switches.build_factory_config_layouts_map()
    overlay_layout_ids = tuple(layouts) if layout_ids is not None else None
    overlay_descriptors = build_overlay_descriptors(root, layout_ids=overlay_layout_ids)

    body = {
        "archetype_templates": templates_dict,
        "checksum_schemas": checksum_schemas,
        "feature_graph": feature_graph,
        "deferred_layouts": deferred,
        "factory_config_layouts": factory_config_layouts,
        "layouts": layouts,
        "fused_live_tuning_callsites": fused_callsites,
        "overlay_descriptors": overlay_descriptors,
    }
    return {
        "schema_version": PATCH_PACK_SCHEMA_VERSION,
        "pack_format": PATCH_PACK_FORMAT,
        "generated_by": GENERATOR_ID,
        "pack_version": compute_patch_pack_version(body),
        **body,
    }


def _build_layout_shard_and_index_entry(
    doc: Mapping[str, Any],
    lid: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    lay = doc["layouts"][lid]
    ov_entry = (doc["overlay_descriptors"].get("layouts") or {}).get(lid)
    callsites = (doc.get("fused_live_tuning_callsites") or {}).get(lid)
    shard_doc: dict[str, Any] = {
        "schema_version": doc["schema_version"],
        "pack_format": PATCH_PACK_SHARD_FORMAT,
        "generated_by": doc["generated_by"],
        "layout_id": lid,
        "hcan1_mailbox_table": lay["hcan1_mailbox_table"],
        "free_rom_windows": lay["free_rom_windows"],
        "free_ram_windows": lay["free_ram_windows"],
    }
    for opt_key in ("mandatory_ram_exclusions", "can_telemetry_only_roms", "runtime_spec"):
        if opt_key in lay:
            shard_doc[opt_key] = lay[opt_key]
    if callsites is not None:
        shard_doc["fused_live_tuning_callsites"] = callsites
    if ov_entry is not None:
        shard_doc["overlay_descriptor"] = ov_entry

    idx_entry: dict[str, Any] = {
        "layout_id": lid,
        "file": f"{lid}.json",
        "shard_sha256": canonical_json_sha256(shard_doc),
        "canonical_rom": lay["canonical_rom"],
        "roms": lay["roms"],
        "mcu": lay["mcu"],
        "flash_size": lay["flash_size"],
        "status": lay["status"],
        "checksum_layout_id": lay["checksum_layout_id"],
        "checksum_layout_by_rom": lay["checksum_layout_by_rom"],
        "header_anchor_addr": lay["header_anchor_addr"],
        "supported_features": lay["supported_features"],
        "hardware_verified_features": lay.get("hardware_verified_features", []),
    }
    if "fingerprint" in lay:
        idx_entry["fingerprint"] = lay["fingerprint"]
    if ov_entry is not None:
        if ov_entry.get("sections"):
            idx_entry["sections"] = ov_entry["sections"]
        if ov_entry.get("legacy_probes"):
            idx_entry["legacy_probes"] = ov_entry["legacy_probes"]
    return shard_doc, idx_entry


def shard_patch_pack_doc(doc: Mapping[str, Any]) -> dict[str, str]:
    """Split a canonical ``patch-pack-v1`` doc into pretty-printed ``index.json`` + shards."""
    ov_doc = doc["overlay_descriptors"]
    files: dict[str, str] = {}
    index_layouts: dict[str, dict[str, Any]] = {}
    for lid in sorted(doc["layouts"]):
        shard_doc, idx_entry = _build_layout_shard_and_index_entry(doc, lid)
        files[idx_entry["file"]] = _dump_canonical_pretty_json(shard_doc)
        index_layouts[lid] = idx_entry

    index_doc: dict[str, Any] = {
        "schema_version": doc["schema_version"],
        "pack_format": PATCH_PACK_INDEX_FORMAT,
        "generated_by": doc["generated_by"],
        "pack_version": doc["pack_version"],
        "archetype_templates": doc["archetype_templates"],
        "checksum_schemas": doc["checksum_schemas"],
        "feature_graph": doc["feature_graph"],
        "deferred_layouts": doc["deferred_layouts"],
        "factory_config_layouts": doc["factory_config_layouts"],
        "overlay_descriptors": {
            "features": ov_doc["features"],
            "shared_tables": ov_doc["shared_tables"],
        },
        "layouts": index_layouts,
    }
    files[PATCH_PACK_INDEX_FILENAME] = _dump_canonical_pretty_json(index_doc)

    # Round-trip validate via Layer-0 codec before returning.
    validated_index = loads_patch_pack_index(
        files[PATCH_PACK_INDEX_FILENAME], source_label="rendered patch-pack/index.json"
    )
    validated_shards = {
        lid: loads_patch_pack_shard(
            files[f"{lid}.json"],
            expected_layout_id=lid,
            index_doc=validated_index,
            verify_hash=True,
            source_label=f"rendered patch-pack/{lid}.json",
        )
        for lid in sorted(validated_index["layouts"])
    }
    assembled = assemble_patch_pack_doc(
        validated_index,
        validated_shards,
        verify_hashes=True,
        source_label="rendered patch-pack",
    )
    if assembled != dict(doc):
        raise RuntimeError("sharded patch-pack round-trip assembly diverged from canonical doc")
    return files


def render_patch_pack_files(
    root: Path = ROOT,
    *,
    layout_ids: Collection[str] | None = None,
) -> dict[str, bytes]:
    """Render deterministic pretty-printed UTF-8 JSON bytes for ``defs/patch-pack/``."""
    doc = build_patch_pack_doc(root, layout_ids=layout_ids)
    return {name: text.encode("utf-8") for name, text in shard_patch_pack_doc(doc).items()}


def check_bundle_limits(rendered_files: Mapping[str, bytes], root: Path = ROOT) -> list[str]:
    """Verify per-shard/aggregate patch-pack sizes and projected ``nulz-plugin-vq.zip`` limits."""
    failures: list[str] = []
    if PATCH_PACK_INDEX_FILENAME not in rendered_files:
        failures.append(f"rendered patch-pack missing {PATCH_PACK_INDEX_FILENAME}")
        return failures
    index_bytes = len(rendered_files[PATCH_PACK_INDEX_FILENAME])
    if index_bytes > MAX_PATCH_PACK_INDEX_BYTES:
        failures.append(
            f"patch-pack/{PATCH_PACK_INDEX_FILENAME} size {index_bytes} exceeds "
            f"MAX_PATCH_PACK_INDEX_BYTES ({MAX_PATCH_PACK_INDEX_BYTES})"
        )
    for name, payload in sorted(rendered_files.items()):
        if name == PATCH_PACK_INDEX_FILENAME:
            continue
        if len(payload) > MAX_PATCH_PACK_SHARD_BYTES:
            failures.append(
                f"patch-pack/{name} size {len(payload)} exceeds "
                f"MAX_PATCH_PACK_SHARD_BYTES ({MAX_PATCH_PACK_SHARD_BYTES})"
            )
    total_patch_pack_bytes = sum(len(payload) for payload in rendered_files.values())
    if total_patch_pack_bytes > MAX_PATCH_PACK_BYTES:
        failures.append(
            f"aggregate patch-pack size {total_patch_pack_bytes} exceeds "
            f"MAX_PATCH_PACK_BYTES ({MAX_PATCH_PACK_BYTES})"
        )

    # Estimate total uncompressed assets packaged into nulz-plugin-vq.zip without building zip.
    rom_defs_dir = root / "defs" / "rom-defs"
    rom_defs_files = [p for p in rom_defs_dir.glob("*.json") if p.is_file()]
    rom_defs_bytes = sum(p.stat().st_size for p in rom_defs_files)
    other_assets = sum(
        (root / rel).stat().st_size
        for rel in (
            "defs/diagnostics/vq-dtc-catalog.json",
            "defs/telemetry/can-telemetry-schema.json",
            "defs/telemetry/vq-telemetry-def.json",
            "defs/telemetry/can-telemetry-watch-catalog.json",
        )
        if (root / rel).is_file()
    )
    plugin_py_files = [
        p
        for base in (
            root / "tools" / "nulz_vq_plugin",
            root / "tools" / "hitachi_flasher",
            root / "tools" / "protocols",
            root / "tools" / "rom_builder",
        )
        for p in base.glob("*.py")
        if p.is_file()
    ]
    code_bytes = sum(p.stat().st_size for p in plugin_py_files)
    projected_files = len(rom_defs_files) + len(plugin_py_files) + len(rendered_files) + 7
    projected_bytes = rom_defs_bytes + other_assets + code_bytes + total_patch_pack_bytes
    if projected_files > _PLUGIN_MAX_ZIP_MEMBERS:
        failures.append(
            f"projected nulz-plugin-vq.zip member count {projected_files} > "
            f"{_PLUGIN_MAX_ZIP_MEMBERS}"
        )
    if projected_bytes > _PLUGIN_MAX_UNCOMPRESSED_BYTES:
        failures.append(
            f"projected nulz-plugin-vq.zip uncompressed size {projected_bytes} > "
            f"{_PLUGIN_MAX_UNCOMPRESSED_BYTES}"
        )
    return failures


def _check_pack_output(
    output: Path,
    expected_texts: Mapping[str, str],
    rendered_bytes: Mapping[str, bytes],
    *,
    selected_layouts: tuple[str, ...] | None,
) -> int:
    if output.resolve() == DEFAULT_OUTPUT.resolve() and LEGACY_MONOLITHIC_PATH.exists():
        print(
            f"patch-pack: stale monolithic {LEGACY_MONOLITHIC_PATH} must be removed",
            file=sys.stderr,
        )
        return 1
    drift = check_sharded_pack(output, expected_texts)
    if drift:
        rerun = (
            f"uv run python -m tools.mapkit.build_patch_pack "
            f"--layouts {','.join(selected_layouts)} --output {output}"
            if selected_layouts is not None
            else "uv run python -m tools.mapkit.build_patch_pack"
        )
        for item in drift:
            print(f"patch-pack: {item}; run {rerun}", file=sys.stderr)
        return 1
    loaded = load_patch_pack(output)
    total_bytes = sum(len(payload) for payload in rendered_bytes.values())
    print(
        f"status=PASS output={output} files={len(expected_texts)} "
        f"bytes={total_bytes} layouts={len(loaded['layouts'])} "
        f"deferred={len(loaded['deferred_layouts'])} "
        f"checksum_schemas={len(loaded['checksum_schemas'])} "
        f"fused_callsite_layouts={len(loaded['fused_live_tuning_callsites'])} "
        f"version={loaded['pack_version']}"
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Destination directory for sharded patch-pack output (default: defs/patch-pack).",
    )
    parser.add_argument(
        "--layouts",
        action="append",
        default=None,
        help=(
            "Targeted dev mode: compile only the specified ECM layout ID(s). "
            "Supports comma-separated values and/or repeated flags; requires "
            "--output pointing outside tracked defs/patch-pack/."
        ),
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify sharded patch-pack matches sources and bundle limits.",
    )
    args = parser.parse_args(argv)
    if args.layouts is not None and args.output.resolve().is_relative_to(DEFAULT_OUTPUT.resolve()):
        print(
            f"patch-pack: refusing to write inside tracked {DEFAULT_OUTPUT} with --layouts; "
            "pass a separate --output <dir> for targeted dev builds",
            file=sys.stderr,
        )
        return 2

    try:
        selected_layouts = _parse_layouts_arg(args.layouts)
        doc = build_patch_pack_doc(ROOT, layout_ids=selected_layouts)
    except ValueError as exc:
        if args.layouts is None:
            raise
        print(f"patch-pack: {exc}", file=sys.stderr)
        return 1

    literal_failures = check_declared_flash_window_literal_exclusions(doc["layouts"], root=ROOT)
    if literal_failures:
        for msg in literal_failures:
            print(f"patch-pack: {msg}", file=sys.stderr)
        return 1
    expected_texts = shard_patch_pack_doc(doc)
    rendered_bytes = {name: text.encode("utf-8") for name, text in expected_texts.items()}
    limit_failures = check_bundle_limits(rendered_bytes, ROOT)
    if limit_failures:
        for msg in limit_failures:
            print(f"patch-pack: {msg}", file=sys.stderr)
        return 1

    if args.check:
        return _check_pack_output(
            args.output,
            expected_texts,
            rendered_bytes,
            selected_layouts=selected_layouts,
        )

    written, total_bytes = write_sharded_pack(args.output, expected_texts)
    loaded = load_patch_pack(args.output)
    print(
        f"wrote {args.output} ({written}/{len(expected_texts)} files updated, "
        f"{total_bytes} bytes total, {len(loaded['layouts'])} qualified layouts, "
        f"{len(loaded['checksum_schemas'])} checksum schemas, "
        f"{len(loaded['fused_live_tuning_callsites'])} fused call-site layouts, "
        f"version={loaded['pack_version']})"
    )
    return 0


__all__ = [
    "DEFAULT_OUTPUT",
    "GENERATOR_ID",
    "LEGACY_MONOLITHIC_PATH",
    "PROVEN_SAFE_FLASH_LITERAL_ALLOWLIST",
    "SafeFlashLiteralProof",
    "build_patch_pack_doc",
    "check_bundle_limits",
    "check_declared_flash_window_literal_exclusions",
    "main",
    "render_patch_pack_files",
    "shard_patch_pack_doc",
]


if __name__ == "__main__":
    raise SystemExit(main())
