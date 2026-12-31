"""Generate and check committed ``defs/patch-pack.json`` completely offline (no Docker/Memgraph).

Produces a compact (~350-500 KiB) ``patch-pack-v1`` artifact consumable by both
the CLI builder and ``nulz-plugin-vq``:
- ``archetype_templates`` + relocations (from ``patches/archetype-templates.json``),
- ``checksum_schemas`` (all 36 schemas from ``patches/checksum-layouts.toml``),
- ``feature_graph`` metadata,
- ``layouts`` (all 33 qualified ECM layouts, with ``6gg0c`` deferred),
- ``fused_live_tuning_callsites`` (grouped by interpolator + ABI class across all
  qualified fused SH7059 layouts),
- ``overlay_descriptors`` (address-independent logical patch tables across all 5
  features including ``can_telemetry`` / ``CAN_CFG``).

``--check`` runs in ``Source checks`` without Docker or Memgraph, validating
consistency against templates, metadata, and ``nulz-plugin-vq.zip`` bundle limits.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from romcore import layout_model, rom_checksums, rom_homology

from kb import runtime_contract
from patches import layout_build_spec, rom_address_profiles
from tools._l0_extractor_callsites import extract_fused_live_tuning_callsites
from tools._l0_extractor_windows import (
    discover_free_flash_windows,
    discover_hcan1_mailbox_table,
    mandatory_ram_exclusions_for_layout,
)
from tools.mapkit._patch_pack_sections import (
    build_checksum_schemas,
    build_donor_runtime_spec,
    build_feature_graph_metadata,
    build_overlay_descriptors,
)
from tools.rom_builder import (
    MAX_PATCH_PACK_BYTES,
    PATCH_PACK_FORMAT,
    PATCH_PACK_SCHEMA_VERSION,
    default_header_anchor_addr,
    load_bundle,
    loads_patch_pack,
)
from tools.rom_builder.relocator import bundle_to_dict

if TYPE_CHECKING:
    from collections.abc import Sequence

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = ROOT / "defs" / "patch-pack.json"
GENERATOR_ID = "tools/mapkit/build_patch_pack.py"

# Conservative plugin bundle safety bounds (matching tools/nulz_vq_plugin/build_plugin_zip.py).
_PLUGIN_MAX_ZIP_MEMBERS = 4096
_PLUGIN_MAX_UNCOMPRESSED_BYTES = 32 * 1024 * 1024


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


def _encode_sites_wdelta(sites: Sequence[int]) -> list[int]:
    if not sites:
        return []
    out = [int(sites[0])]
    prev = int(sites[0])
    for addr in sites[1:]:
        cur = int(addr)
        out.append((cur - prev) // 4)
        prev = cur
    return out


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
        runtime_spec: dict[str, Any] | None = build_donor_runtime_spec(lid)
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

    ms_exclude = {h.address for h in donor_profiles[lid].map_hooks} if lid in donor_profiles else ()
    cs_tbl = extract_fused_live_tuning_callsites(
        lid, root=root, exclude_addresses=ms_exclude, images=all_images
    )
    callsites = (
        [
            {
                "interp": grp.interpolator,
                "abi": grp.abi_class,
                "sites_wdelta": _encode_sites_wdelta(grp.sites),
            }
            for grp in cs_tbl.groups
        ]
        if cs_tbl.is_fused and cs_tbl.groups
        else None
    )
    return entry, callsites


def _build_layout_entries(
    root: Path,
    rom_defs_index: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, str], dict[str, list[dict[str, Any]]]]:
    lm = layout_model.load_layout_model()
    all_images = rom_homology.load_images()
    donor_profiles = rom_address_profiles.load_layout_registry()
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

    deferred: dict[str, str] = {}
    layouts: dict[str, Any] = {}
    fused_callsites: dict[str, list[dict[str, Any]]] = {}
    for lid in sorted(lm.code_layout_ids):
        if lid in runtime_contract.DEFERRED_ECM_LAYOUTS:
            deferred[lid] = runtime_contract.DEFERRED_ECM_LAYOUTS[lid]
            continue
        idx_entry = index_code_layouts.get(lid)
        if isinstance(idx_entry, dict) and idx_entry.get("qualified") is False:
            deferred[lid] = str(idx_entry.get("excluded_reason") or "unqualified")
            continue
        entry, callsites = _build_one_layout_entry(
            lid,
            lm.by_code_layout[lid],
            idx_entry=idx_entry,
            donor_profiles=donor_profiles,
            all_images=all_images,
            root=root,
        )
        layouts[lid] = entry
        if callsites is not None:
            fused_callsites[lid] = callsites
    return layouts, deferred, fused_callsites


def build_patch_pack_doc(root: Path = ROOT) -> dict[str, Any]:
    """Assemble the complete deterministic ``patch-pack-v1`` document offline."""
    templates_path = root / "patches" / "archetype-templates.json"
    bundle = load_bundle(templates_path)
    templates_dict = bundle_to_dict(bundle)

    rom_defs_index = json.loads((root / "defs" / "rom-defs" / "index.json").read_text("utf-8"))
    checksum_schemas = build_checksum_schemas(root)
    feature_graph = build_feature_graph_metadata(root)
    overlay_descriptors = build_overlay_descriptors(root)
    layouts, deferred, fused_callsites = _build_layout_entries(root, rom_defs_index)

    # Compute deterministic content version digest over structural sections.
    body_for_hash = {
        "archetype_templates": templates_dict,
        "checksum_schemas": checksum_schemas,
        "feature_graph": feature_graph,
        "deferred_layouts": deferred,
        "layouts": layouts,
        "fused_live_tuning_callsites": fused_callsites,
        "overlay_descriptors": overlay_descriptors,
    }
    digest = hashlib.sha256(
        json.dumps(body_for_hash, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()[:12]

    return {
        "schema_version": PATCH_PACK_SCHEMA_VERSION,
        "pack_format": PATCH_PACK_FORMAT,
        "generated_by": GENERATOR_ID,
        "pack_version": f"v1-{digest}",
        **body_for_hash,
    }


def render_patch_pack_bytes(root: Path = ROOT) -> bytes:
    """Render deterministic compact UTF-8 JSON bytes and validate via Layer-0 codec."""
    doc = build_patch_pack_doc(root)
    rendered = (
        json.dumps(doc, separators=(",", ":"), sort_keys=True, ensure_ascii=True) + "\n"
    ).encode("utf-8")
    loads_patch_pack(rendered, source_label="rendered patch-pack.json")
    return rendered


def check_bundle_limits(rendered_bytes: bytes, root: Path = ROOT) -> list[str]:
    """Verify patch-pack size and projected ``nulz-plugin-vq.zip`` limits offline."""
    failures: list[str] = []
    if len(rendered_bytes) > MAX_PATCH_PACK_BYTES:
        failures.append(
            f"patch-pack size {len(rendered_bytes)} exceeds MAX_PATCH_PACK_BYTES "
            f"({MAX_PATCH_PACK_BYTES})"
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
    projected_files = len(rom_defs_files) + len(plugin_py_files) + 8
    projected_bytes = rom_defs_bytes + other_assets + code_bytes + len(rendered_bytes)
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


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Destination path for committed patch-pack.json.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed patch-pack.json matches sources and bundle limits.",
    )
    args = parser.parse_args(argv)
    rendered = render_patch_pack_bytes(ROOT)
    limit_failures = check_bundle_limits(rendered, ROOT)
    if limit_failures:
        for msg in limit_failures:
            print(f"patch-pack: {msg}", file=sys.stderr)
        return 1

    if args.check:
        if not args.output.is_file():
            print(
                f"patch-pack: {args.output} is missing; "
                "run uv run python -m tools.mapkit.build_patch_pack",
                file=sys.stderr,
            )
            return 1
        actual = args.output.read_bytes()
        loads_patch_pack(actual, source_label=str(args.output))
        if actual != rendered:
            print(
                f"patch-pack: {args.output} is out of date ({len(actual)} B vs {len(rendered)} B); "
                "run uv run python -m tools.mapkit.build_patch_pack",
                file=sys.stderr,
            )
            return 1
        doc = json.loads(actual.decode("utf-8"))
        print(
            f"status=PASS output={args.output} bytes={len(actual)} "
            f"layouts={len(doc['layouts'])} deferred={len(doc['deferred_layouts'])} "
            f"checksum_schemas={len(doc['checksum_schemas'])} "
            f"fused_callsite_layouts={len(doc['fused_live_tuning_callsites'])} "
            f"version={doc['pack_version']}"
        )
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(rendered)
    doc = json.loads(rendered.decode("utf-8"))
    print(
        f"wrote {args.output} ({len(rendered)} bytes, {len(doc['layouts'])} qualified layouts, "
        f"{len(doc['checksum_schemas'])} checksum schemas, "
        f"{len(doc['fused_live_tuning_callsites'])} fused call-site layouts, "
        f"version={doc['pack_version']})"
    )
    return 0


__all__ = [
    "DEFAULT_OUTPUT",
    "GENERATOR_ID",
    "build_patch_pack_doc",
    "check_bundle_limits",
    "main",
    "render_patch_pack_bytes",
]


if __name__ == "__main__":
    raise SystemExit(main())
