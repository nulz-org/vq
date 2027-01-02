"""Layer-0 stdlib-only ``patch-pack`` sharded validator, loader, and adapter.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/patch_pack.py``. Contains
zero runtime imports from ``tools.*``, ``romcore``, ``patches``, ``kb``, or
third-party packages, and remains ``python -I -S`` compatible.

A committed ``defs/patch-pack/`` directory stores:
- ``index.json`` (``patch-pack-sharded-v1``): unified ``pack_version`` digest,
  shared sections (``archetype_templates``, ``checksum_schemas``,
  ``feature_graph``, ``deferred_layouts``, ``overlay_descriptors`` shared
  metadata), and lightweight per-layout identification entries with shard
  filenames and SHA-256 digests.
- ``<layout_id>.json`` (``patch-pack-shard-v1``): per-layout runtime specs,
  Flash/RAM windows, HCAN1 mailbox tables, ``fused_live_tuning_callsites``,
  and ``overlay_descriptor``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ._patch_pack_build_validate import (
    validate_hcan1_mailbox_table,
    validate_runtime_spec,
    validate_window_list,
)
from ._patch_pack_validate import (
    EXPECTED_CHECKSUM_SCHEMA_COUNT,
    MAX_PATCH_PACK_BYTES,
    MAX_PATCH_PACK_INDEX_BYTES,
    MAX_PATCH_PACK_SHARD_BYTES,
    PATCH_PACK_FORMAT,
    PATCH_PACK_INDEX_FILENAME,
    PATCH_PACK_INDEX_FORMAT,
    PATCH_PACK_SCHEMA_VERSION,
    PATCH_PACK_SHARD_FORMAT,
    VALID_FUSED_ABI_CLASSES,
    VALID_LAYOUT_STATUSES,
    canonical_json_sha256,
    compute_patch_pack_version,
    decode_fused_callsite_sites,
    decode_overlay_map_slot,
    expand_live_tuning_doc,
    materialize_overlay_tables,
    require_int,
    require_list,
    require_mapping,
    require_sha256,
    require_str,
    validate_common_sections,
    validate_layout_identity,
    validate_one_fused_callsite_list,
    validate_one_overlay_layout,
    validate_sections_map,
    validate_shard_filename,
)
from .errors import RomBuilderError
from .relocator import TemplateBundle, bundle_from_dict

__all__ = [
    "EXPECTED_CHECKSUM_SCHEMA_COUNT",
    "MAX_PATCH_PACK_BYTES",
    "MAX_PATCH_PACK_INDEX_BYTES",
    "MAX_PATCH_PACK_SHARD_BYTES",
    "PATCH_PACK_FORMAT",
    "PATCH_PACK_INDEX_FILENAME",
    "PATCH_PACK_INDEX_FORMAT",
    "PATCH_PACK_SCHEMA_VERSION",
    "PATCH_PACK_SHARD_FORMAT",
    "VALID_FUSED_ABI_CLASSES",
    "assemble_patch_pack_doc",
    "canonical_json_sha256",
    "compute_patch_pack_version",
    "decode_fused_callsite_sites",
    "decode_overlay_map_slot",
    "expand_live_tuning_doc",
    "extract_overlay_index_for_identify",
    "extract_template_bundle",
    "load_patch_pack",
    "load_patch_pack_index",
    "load_patch_pack_shard",
    "loads_patch_pack",
    "loads_patch_pack_index",
    "loads_patch_pack_shard",
    "materialize_overlay_tables",
    "validate_patch_pack_doc",
    "validate_patch_pack_index_doc",
    "validate_patch_pack_shard_doc",
]

_REQUIRED_COMMON_KEYS: tuple[str, ...] = (
    "schema_version",
    "pack_format",
    "generated_by",
    "pack_version",
    "archetype_templates",
    "checksum_schemas",
    "feature_graph",
    "deferred_layouts",
    "factory_config_layouts",
    "layouts",
    "overlay_descriptors",
)
_REQUIRED_FULL_KEYS: tuple[str, ...] = (
    *_REQUIRED_COMMON_KEYS,
    "fused_live_tuning_callsites",
)
_REQUIRED_SHARD_KEYS: tuple[str, ...] = (
    "schema_version",
    "pack_format",
    "generated_by",
    "layout_id",
    "hcan1_mailbox_table",
    "free_rom_windows",
    "free_ram_windows",
)
_ALLOWED_SHARD_KEYS: frozenset[str] = frozenset(
    {
        *_REQUIRED_SHARD_KEYS,
        "mandatory_ram_exclusions",
        "can_telemetry_only_roms",
        "runtime_spec",
        "fused_live_tuning_callsites",
        "overlay_descriptor",
    }
)
_SHARD_LAYOUT_MERGE_KEYS: tuple[str, ...] = (
    "hcan1_mailbox_table",
    "free_rom_windows",
    "free_ram_windows",
    "mandatory_ram_exclusions",
    "can_telemetry_only_roms",
    "runtime_spec",
)
_INDEX_FORBIDDEN_LAYOUT_KEYS: frozenset[str] = frozenset(
    {
        *_SHARD_LAYOUT_MERGE_KEYS,
        "fused_live_tuning_callsites",
        "overlay_descriptor",
    }
)
_INDEX_TRANSPORT_LAYOUT_KEYS: frozenset[str] = frozenset(
    {"file", "shard_sha256", "sections", "legacy_probes"}
)


def _validate_layout_feature_lists(
    lay: Mapping[str, Any],
    *,
    features: Mapping[str, Any],
    label: str,
) -> None:
    supported_set: set[str] = set()
    for fid in require_list(lay.get("supported_features"), f"{label}.supported_features"):
        f_str = require_str(fid, f"{label}.supported_features[]")
        if f_str not in features:
            raise RomBuilderError(f"{label}: unknown supported feature {f_str!r}")
        supported_set.add(f_str)
    if "hardware_verified_features" in lay:
        for fid in require_list(
            lay["hardware_verified_features"], f"{label}.hardware_verified_features"
        ):
            f_str = require_str(fid, f"{label}.hardware_verified_features[]")
            if f_str not in supported_set:
                raise RomBuilderError(
                    f"{label}: hardware_verified_features entry {f_str!r} not in supported_features"
                )


def _validate_index_layout_entry(
    lid: str,
    raw_lay: object,
    *,
    ctx: tuple[Mapping[str, Any], Mapping[str, Any], set[str], set[str], str],
) -> None:
    cs_schemas, features, seen_roms, seen_files, source_label = ctx
    label = f"{source_label}.layouts[{lid}]"
    lay = require_mapping(raw_lay, label)
    forbidden = _INDEX_FORBIDDEN_LAYOUT_KEYS.intersection(lay)
    if forbidden:
        raise RomBuilderError(f"{label}: sharded index must not embed {sorted(forbidden)!r}")
    validate_layout_identity(
        lid, lay, cs_schemas=cs_schemas, seen_roms=seen_roms, source_label=source_label
    )
    fname = validate_shard_filename(lay.get("file"), layout_id=lid, label=f"{label}.file")
    if fname in seen_files:
        raise RomBuilderError(f"{source_label}: duplicate shard file {fname!r}")
    seen_files.add(fname)
    require_sha256(lay.get("shard_sha256"), f"{label}.shard_sha256")
    status = require_str(lay.get("status"), f"{label}.status")
    if status not in VALID_LAYOUT_STATUSES:
        raise RomBuilderError(f"{label}: invalid status {status!r}")
    mcu = require_str(lay.get("mcu"), f"{label}.mcu")
    if mcu not in ("SH7058", "SH7059"):
        raise RomBuilderError(f"{label}: invalid mcu {mcu!r}")
    _validate_layout_feature_lists(lay, features=features, label=label)
    if "fingerprint" in lay:
        require_mapping(lay["fingerprint"], f"{label}.fingerprint")
    if "sections" in lay:
        validate_sections_map(lay["sections"], label=f"{label}.sections")
    if "legacy_probes" in lay:
        require_mapping(lay["legacy_probes"], f"{label}.legacy_probes")


def validate_patch_pack_index_doc(
    doc: object,
    *,
    source_label: str = "patch-pack/index.json",
) -> dict[str, Any]:
    """Fail-closed validation of a decoded sharded ``patch-pack/index.json`` document."""
    root = require_mapping(doc, source_label)
    for key in _REQUIRED_COMMON_KEYS:
        if key not in root:
            raise RomBuilderError(f"{source_label}: missing required top-level key {key!r}")
    if "fused_live_tuning_callsites" in root:
        raise RomBuilderError(
            f"{source_label}: sharded index must not embed fused_live_tuning_callsites"
        )
    cs_schemas, deferred, ov_doc, features = validate_common_sections(
        root, expected_format=PATCH_PACK_INDEX_FORMAT, source_label=source_label
    )
    if "layouts" in ov_doc:
        raise RomBuilderError(
            f"{source_label}.overlay_descriptors: sharded index must not embed layouts"
        )
    layouts_map = require_mapping(root["layouts"], f"{source_label}.layouts")
    if not layouts_map:
        raise RomBuilderError(f"{source_label}.layouts must not be empty")

    ctx = (cs_schemas, features, set(), set(), source_label)
    fc_layouts = root["factory_config_layouts"]
    for lid, raw_lay in layouts_map.items():
        if lid in deferred:
            raise RomBuilderError(
                f"{source_label}: deferred layout {lid!r} must not appear in layouts"
            )
        if lid not in fc_layouts:
            raise RomBuilderError(f"{source_label}.factory_config_layouts missing layout {lid!r}")
        _validate_index_layout_entry(lid, raw_lay, ctx=ctx)
    return dict(root)


def _cross_check_shard_overlay(
    root: Mapping[str, Any],
    idx_lay: Mapping[str, Any],
    lid: str,
    source_label: str,
) -> None:
    idx_secs = idx_lay.get("sections") or {}
    idx_probes = idx_lay.get("legacy_probes") or {}
    ov = root.get("overlay_descriptor")
    if ov is not None:
        if (ov.get("sections") or {}) != idx_secs:
            raise RomBuilderError(
                f"{source_label}: overlay_descriptor.sections differs from index.layouts[{lid}]"
            )
        if (ov.get("legacy_probes") or {}) != idx_probes:
            raise RomBuilderError(
                f"{source_label}: overlay_descriptor.legacy_probes differs from "
                f"index.layouts[{lid}]"
            )
    elif idx_secs or idx_probes:
        raise RomBuilderError(
            f"{source_label}: index.layouts[{lid}] declares sections/legacy_probes without "
            "shard overlay_descriptor"
        )


def _cross_check_shard_with_index(
    root: Mapping[str, Any],
    lid: str,
    index_doc: Mapping[str, Any],
    *,
    verify_hash: bool,
    source_label: str,
) -> None:
    deferred = require_mapping(index_doc.get("deferred_layouts"), "index.deferred_layouts")
    if lid in deferred:
        raise RomBuilderError(f"{source_label}: deferred layout {lid!r} must not have a shard")
    layouts = require_mapping(index_doc.get("layouts"), "index.layouts")
    if lid not in layouts:
        raise RomBuilderError(f"{source_label}: layout {lid!r} is missing from patch-pack index")
    idx_lay = require_mapping(layouts[lid], f"index.layouts[{lid}]")

    status = idx_lay.get("status")
    has_rspec = root.get("runtime_spec") is not None
    if status == "ready" and not has_rspec:
        raise RomBuilderError(f"{source_label}: ready layout {lid!r} requires runtime_spec")
    if status == "planned" and has_rspec:
        raise RomBuilderError(f"{source_label}: planned layout {lid!r} must not set runtime_spec")

    idx_roms = set(idx_lay.get("roms") or ())
    for rom in root.get("can_telemetry_only_roms") or ():
        if rom not in idx_roms:
            raise RomBuilderError(
                f"{source_label}: can_telemetry_only_roms entry {rom!r} not in index roms"
            )

    _cross_check_shard_overlay(root, idx_lay, lid, source_label)
    if verify_hash:
        expected_sha = require_sha256(
            idx_lay.get("shard_sha256"), f"index.layouts[{lid}].shard_sha256"
        )
        actual_sha = canonical_json_sha256(root)
        if actual_sha != expected_sha:
            raise RomBuilderError(
                f"{source_label}: shard_sha256 mismatch ({actual_sha} != {expected_sha})"
            )


def _validate_shard_optional_fields(
    root: Mapping[str, Any],
    *,
    features: Mapping[str, Any] | None,
    source_label: str,
) -> None:
    if "mandatory_ram_exclusions" in root:
        for idx, item in enumerate(
            require_list(
                root["mandatory_ram_exclusions"], f"{source_label}.mandatory_ram_exclusions"
            )
        ):
            require_mapping(item, f"{source_label}.mandatory_ram_exclusions[{idx}]")
    if "can_telemetry_only_roms" in root:
        for idx, rom in enumerate(
            require_list(root["can_telemetry_only_roms"], f"{source_label}.can_telemetry_only_roms")
        ):
            require_str(rom, f"{source_label}.can_telemetry_only_roms[{idx}]")
    if root.get("runtime_spec") is not None:
        validate_runtime_spec(root["runtime_spec"], label=f"{source_label}.runtime_spec")
    if root.get("fused_live_tuning_callsites") is not None:
        validate_one_fused_callsite_list(
            root["fused_live_tuning_callsites"],
            label=f"{source_label}.fused_live_tuning_callsites",
        )
    rspec = root.get("runtime_spec")
    bspec = rspec.get("build_spec") if isinstance(rspec, Mapping) else None
    if (
        isinstance(bspec, Mapping)
        and bspec.get("fused_hooks_from_callsites") is True
        and not root.get("fused_live_tuning_callsites")
    ):
        raise RomBuilderError(
            f"{source_label}: fused_hooks_from_callsites requires non-empty "
            "fused_live_tuning_callsites"
        )
    if root.get("overlay_descriptor") is not None:
        validate_one_overlay_layout(
            root["overlay_descriptor"],
            features=features,
            label=f"{source_label}.overlay_descriptor",
        )


def validate_patch_pack_shard_doc(
    doc: object,
    *,
    expected_layout_id: str | None = None,
    index_doc: Mapping[str, Any] | None = None,
    verify_hash: bool = True,
    source_label: str = "patch-pack-shard.json",
) -> dict[str, Any]:
    """Fail-closed validation of one ``<layout_id>.json`` patch-pack shard."""
    root = require_mapping(doc, source_label)
    for key in _REQUIRED_SHARD_KEYS:
        if key not in root:
            raise RomBuilderError(f"{source_label}: missing required shard key {key!r}")
    extra_keys = set(root) - _ALLOWED_SHARD_KEYS
    if extra_keys:
        raise RomBuilderError(f"{source_label}: unexpected shard key(s) {sorted(extra_keys)!r}")
    if (
        require_int(root["schema_version"], f"{source_label}.schema_version")
        != PATCH_PACK_SCHEMA_VERSION
    ):
        raise RomBuilderError(
            f"{source_label}: unsupported schema_version {root['schema_version']!r}"
        )
    if require_str(root["pack_format"], f"{source_label}.pack_format") != PATCH_PACK_SHARD_FORMAT:
        raise RomBuilderError(f"{source_label}: unsupported pack_format {root['pack_format']!r}")
    require_str(root["generated_by"], f"{source_label}.generated_by")
    lid = require_str(root["layout_id"], f"{source_label}.layout_id")
    if expected_layout_id is not None and lid != expected_layout_id:
        raise RomBuilderError(
            f"{source_label}: layout_id {lid!r} does not match expected {expected_layout_id!r}"
        )

    validate_hcan1_mailbox_table(
        root["hcan1_mailbox_table"], label=f"{source_label}.hcan1_mailbox_table"
    )
    validate_window_list(root["free_rom_windows"], label=f"{source_label}.free_rom_windows")
    validate_window_list(root["free_ram_windows"], label=f"{source_label}.free_ram_windows")
    features = (
        (index_doc.get("overlay_descriptors") or {}).get("features")
        if index_doc is not None
        else None
    )
    _validate_shard_optional_fields(root, features=features, source_label=source_label)
    if index_doc is not None:
        _cross_check_shard_with_index(
            root, lid, index_doc, verify_hash=verify_hash, source_label=source_label
        )
    return dict(root)


def _validate_full_layouts(
    layouts_map: Mapping[str, Any],
    *,
    deferred: Mapping[str, Any],
    cs_schemas: Mapping[str, Any],
    source_label: str,
) -> set[str]:
    if not layouts_map:
        raise RomBuilderError(f"{source_label}.layouts must not be empty")
    seen_roms: set[str] = set()
    qualified: set[str] = set()
    for lid, raw_lay in layouts_map.items():
        if lid in deferred:
            raise RomBuilderError(
                f"{source_label}: deferred layout {lid!r} must not appear in layouts"
            )
        lay = require_mapping(raw_lay, f"{source_label}.layouts[{lid}]")
        validate_layout_identity(
            lid, lay, cs_schemas=cs_schemas, seen_roms=seen_roms, source_label=source_label
        )
        supported_set = {
            require_str(fid, f"{source_label}.layouts[{lid}].supported_features[]")
            for fid in require_list(
                lay.get("supported_features", []),
                f"{source_label}.layouts[{lid}].supported_features",
            )
        }
        if "hardware_verified_features" in lay:
            for fid in require_list(
                lay["hardware_verified_features"],
                f"{source_label}.layouts[{lid}].hardware_verified_features",
            ):
                f_str = require_str(
                    fid, f"{source_label}.layouts[{lid}].hardware_verified_features[]"
                )
                if supported_set and f_str not in supported_set:
                    raise RomBuilderError(
                        f"{source_label}.layouts[{lid}]: hardware_verified_features entry "
                        f"{f_str!r} not in supported_features"
                    )
        validate_hcan1_mailbox_table(
            lay.get("hcan1_mailbox_table"),
            label=f"{source_label}.layouts[{lid}].hcan1_mailbox_table",
        )
        validate_window_list(
            lay.get("free_rom_windows"),
            label=f"{source_label}.layouts[{lid}].free_rom_windows",
        )
        validate_window_list(
            lay.get("free_ram_windows"),
            label=f"{source_label}.layouts[{lid}].free_ram_windows",
        )
        if lay.get("runtime_spec") is not None:
            validate_runtime_spec(
                lay["runtime_spec"], label=f"{source_label}.layouts[{lid}].runtime_spec"
            )
        qualified.add(lid)
    return qualified


def validate_patch_pack_doc(
    doc: object,
    *,
    source_label: str = "patch-pack.json",
) -> dict[str, Any]:
    """Fail-closed validation of a decoded canonical ``patch-pack-v1`` JSON object."""
    root = require_mapping(doc, source_label)
    for key in _REQUIRED_FULL_KEYS:
        if key not in root:
            raise RomBuilderError(f"{source_label}: missing required top-level key {key!r}")
    cs_schemas, deferred, ov_doc, features = validate_common_sections(
        root, expected_format=PATCH_PACK_FORMAT, source_label=source_label
    )
    qualified_layouts = _validate_full_layouts(
        require_mapping(root["layouts"], f"{source_label}.layouts"),
        deferred=deferred,
        cs_schemas=cs_schemas,
        source_label=source_label,
    )
    missing_fc = sorted(qualified_layouts - set(root["factory_config_layouts"]))
    if missing_fc:
        raise RomBuilderError(
            f"{source_label}.factory_config_layouts missing layout(s) {missing_fc!r}"
        )

    callsites_doc = require_mapping(
        root["fused_live_tuning_callsites"], f"{source_label}.fused_live_tuning_callsites"
    )
    for lid, raw_groups in callsites_doc.items():
        if lid not in qualified_layouts:
            raise RomBuilderError(
                f"{source_label}.fused_live_tuning_callsites references unknown/deferred "
                f"layout {lid!r}"
            )
        validate_one_fused_callsite_list(raw_groups, label=f"{source_label}.callsites[{lid}]")

    ov_layouts = require_mapping(
        ov_doc.get("layouts"), f"{source_label}.overlay_descriptors.layouts"
    )
    for lid, raw_entry in ov_layouts.items():
        if lid not in qualified_layouts:
            raise RomBuilderError(
                f"{source_label}.overlay_descriptors.layouts references unknown/deferred "
                f"layout {lid!r}"
            )
        validate_one_overlay_layout(
            raw_entry,
            features=features,
            label=f"{source_label}.overlay_descriptors.layouts[{lid}]",
        )
    return dict(root)


def assemble_patch_pack_doc(
    index_doc: Mapping[str, Any],
    shards_by_layout: Mapping[str, Mapping[str, Any]],
    *,
    verify_hashes: bool = True,
    source_label: str = "patch-pack",
) -> dict[str, Any]:
    """Validate and merge a sharded ``index.json`` and all layout shards into ``patch-pack-v1``."""
    validated_index = validate_patch_pack_index_doc(
        index_doc, source_label=f"{source_label}/{PATCH_PACK_INDEX_FILENAME}"
    )
    expected_lids = set(validated_index["layouts"])
    actual_lids = set(shards_by_layout)
    if actual_lids != expected_lids:
        missing = sorted(expected_lids - actual_lids)
        extra = sorted(actual_lids - expected_lids)
        raise RomBuilderError(
            f"{source_label}: shard layout set mismatch (missing={missing!r}, extra={extra!r})"
        )

    merged_layouts: dict[str, dict[str, Any]] = {}
    fused_callsites: dict[str, Any] = {}
    overlay_layouts: dict[str, Any] = {}

    for lid in sorted(expected_lids):
        shard = validate_patch_pack_shard_doc(
            shards_by_layout[lid],
            expected_layout_id=lid,
            index_doc=validated_index,
            verify_hash=verify_hashes,
            source_label=f"{source_label}/{lid}.json",
        )
        idx_lay = validated_index["layouts"][lid]
        merged = {k: v for k, v in idx_lay.items() if k not in _INDEX_TRANSPORT_LAYOUT_KEYS}
        for key in _SHARD_LAYOUT_MERGE_KEYS:
            if key in shard:
                merged[key] = shard[key]
        merged_layouts[lid] = merged
        if "fused_live_tuning_callsites" in shard:
            fused_callsites[lid] = shard["fused_live_tuning_callsites"]
        if "overlay_descriptor" in shard:
            overlay_layouts[lid] = shard["overlay_descriptor"]

    assembled: dict[str, Any] = {
        "schema_version": PATCH_PACK_SCHEMA_VERSION,
        "pack_format": PATCH_PACK_FORMAT,
        "generated_by": validated_index["generated_by"],
        "pack_version": validated_index["pack_version"],
        "archetype_templates": validated_index["archetype_templates"],
        "checksum_schemas": validated_index["checksum_schemas"],
        "feature_graph": validated_index["feature_graph"],
        "deferred_layouts": validated_index["deferred_layouts"],
        "factory_config_layouts": validated_index["factory_config_layouts"],
        "layouts": merged_layouts,
        "fused_live_tuning_callsites": fused_callsites,
        "overlay_descriptors": {
            "features": validated_index["overlay_descriptors"]["features"],
            "shared_tables": validated_index["overlay_descriptors"]["shared_tables"],
            "layouts": overlay_layouts,
        },
    }
    validated = validate_patch_pack_doc(assembled, source_label=source_label)
    if verify_hashes:
        expected_ver = compute_patch_pack_version(validated)
        if validated["pack_version"] != expected_ver:
            raise RomBuilderError(
                f"{source_label}: pack_version mismatch "
                f"({validated['pack_version']!r} != {expected_ver!r})"
            )
    return validated


def _decode_json_bytes(
    raw: str | bytes,
    *,
    max_bytes: int,
    limit_name: str,
    source_label: str,
) -> object:
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    if len(raw_bytes) > max_bytes:
        raise RomBuilderError(
            f"{source_label} is {len(raw_bytes)} bytes, exceeding {limit_name} ({max_bytes})"
        )
    try:
        return json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RomBuilderError(f"{source_label}: invalid JSON: {exc}") from exc


def loads_patch_pack_index(
    raw: str | bytes,
    *,
    source_label: str = "patch-pack/index.json",
) -> dict[str, Any]:
    """Decode and strictly validate a sharded ``patch-pack/index.json`` payload."""
    parsed = _decode_json_bytes(
        raw,
        max_bytes=MAX_PATCH_PACK_INDEX_BYTES,
        limit_name="MAX_PATCH_PACK_INDEX_BYTES",
        source_label=source_label,
    )
    return validate_patch_pack_index_doc(parsed, source_label=source_label)


def loads_patch_pack_shard(
    raw: str | bytes,
    *,
    expected_layout_id: str | None = None,
    index_doc: Mapping[str, Any] | None = None,
    verify_hash: bool = True,
    source_label: str = "patch-pack-shard.json",
) -> dict[str, Any]:
    """Decode and strictly validate one ``<layout_id>.json`` patch-pack shard."""
    parsed = _decode_json_bytes(
        raw,
        max_bytes=MAX_PATCH_PACK_SHARD_BYTES,
        limit_name="MAX_PATCH_PACK_SHARD_BYTES",
        source_label=source_label,
    )
    return validate_patch_pack_shard_doc(
        parsed,
        expected_layout_id=expected_layout_id,
        index_doc=index_doc,
        verify_hash=verify_hash,
        source_label=source_label,
    )


def loads_patch_pack(raw: str | bytes, *, source_label: str = "patch-pack.json") -> dict[str, Any]:
    """Decode and strictly validate a monolithic ``patch-pack-v1`` JSON payload."""
    parsed = _decode_json_bytes(
        raw,
        max_bytes=MAX_PATCH_PACK_BYTES,
        limit_name="MAX_PATCH_PACK_BYTES",
        source_label=source_label,
    )
    return validate_patch_pack_doc(parsed, source_label=source_label)


def load_patch_pack_index(path: Path | str) -> dict[str, Any]:
    """Read and validate ``patch-pack/index.json`` from a directory or index file path."""
    target = Path(path)
    if target.is_symlink():
        raise RomBuilderError(f"patch-pack index path must not be a symlink: {target}")
    idx_path = target / PATCH_PACK_INDEX_FILENAME if target.is_dir() else target
    if idx_path.is_symlink() or not idx_path.is_file():
        raise RomBuilderError(f"patch-pack index file unavailable: {idx_path}")
    return loads_patch_pack_index(idx_path.read_bytes(), source_label=str(idx_path))


def load_patch_pack_shard(
    path: Path | str,
    *,
    expected_layout_id: str | None = None,
    index_doc: Mapping[str, Any] | None = None,
    verify_hash: bool = True,
) -> dict[str, Any]:
    """Read and validate one ``<layout_id>.json`` shard file from disk."""
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise RomBuilderError(f"patch-pack shard file unavailable: {target}")
    return loads_patch_pack_shard(
        target.read_bytes(),
        expected_layout_id=expected_layout_id,
        index_doc=index_doc,
        verify_hash=verify_hash,
        source_label=str(target),
    )


def _load_sharded_patch_pack_dir(
    base_dir: Path,
    *,
    index_raw: bytes,
    index_label: str,
) -> dict[str, Any]:
    index_doc = loads_patch_pack_index(index_raw, source_label=index_label)
    total_bytes = len(index_raw)
    shards: dict[str, dict[str, Any]] = {}
    for lid in sorted(index_doc["layouts"]):
        fname = str(index_doc["layouts"][lid]["file"])
        shard_path = base_dir / fname
        if shard_path.is_symlink() or not shard_path.is_file():
            raise RomBuilderError(f"patch-pack shard file unavailable: {shard_path}")
        shard_raw = shard_path.read_bytes()
        total_bytes += len(shard_raw)
        if total_bytes > MAX_PATCH_PACK_BYTES:
            raise RomBuilderError(
                f"{base_dir} aggregate size {total_bytes} bytes exceeds "
                f"MAX_PATCH_PACK_BYTES ({MAX_PATCH_PACK_BYTES})"
            )
        shards[lid] = loads_patch_pack_shard(
            shard_raw,
            expected_layout_id=lid,
            index_doc=index_doc,
            verify_hash=True,
            source_label=str(shard_path),
        )
    return assemble_patch_pack_doc(
        index_doc, shards, verify_hashes=True, source_label=str(base_dir)
    )


def load_patch_pack(path: Path | str) -> dict[str, Any]:
    """Read and validate a sharded ``defs/patch-pack/`` directory or monolithic file from disk."""
    target = Path(path)
    if target.is_symlink():
        raise RomBuilderError(f"patch-pack path must not be a symlink: {target}")
    if target.is_dir():
        idx_path = target / PATCH_PACK_INDEX_FILENAME
        if idx_path.is_symlink() or not idx_path.is_file():
            raise RomBuilderError(f"patch-pack index file unavailable: {idx_path}")
        return _load_sharded_patch_pack_dir(
            target, index_raw=idx_path.read_bytes(), index_label=str(idx_path)
        )
    if not target.is_file():
        raise RomBuilderError(f"patch-pack path unavailable: {target}")
    raw = target.read_bytes()
    parsed = _decode_json_bytes(
        raw,
        max_bytes=MAX_PATCH_PACK_BYTES,
        limit_name="MAX_PATCH_PACK_BYTES",
        source_label=str(target),
    )
    if isinstance(parsed, Mapping) and parsed.get("pack_format") == PATCH_PACK_INDEX_FORMAT:
        return _load_sharded_patch_pack_dir(target.parent, index_raw=raw, index_label=str(target))
    return validate_patch_pack_doc(parsed, source_label=str(target))


def extract_template_bundle(pack: Mapping[str, Any]) -> TemplateBundle:
    """Materialize the Layer-0 ``TemplateBundle`` embedded in a validated ``patch-pack``."""
    return bundle_from_dict(
        dict(require_mapping(pack["archetype_templates"], "archetype_templates"))
    )


def extract_overlay_index_for_identify(pack: Mapping[str, Any]) -> dict[str, Any]:
    """Build an ``identify.catalog_from_dicts``-compatible overlay index from ``patch-pack``."""
    ov_layouts = (pack.get("overlay_descriptors") or {}).get("layouts") or {}
    entries: list[dict[str, Any]] = []
    for lid in sorted(pack["layouts"]):
        lay = pack["layouts"][lid]
        ov_entry = ov_layouts.get(lid) or {}
        sections = lay.get("sections") if "sections" in lay else ov_entry.get("sections")
        probes = (
            lay.get("legacy_probes") if "legacy_probes" in lay else ov_entry.get("legacy_probes")
        )
        entries.append(
            {
                "layout_id": lid,
                "canonical_rom": lay["canonical_rom"],
                "roms": list(lay["roms"]),
                "flash_size": int(lay["flash_size"]),
                "checksum_layout_id": lay["checksum_layout_id"],
                "checksum_layout_by_rom": dict(lay["checksum_layout_by_rom"]),
                "header_anchor_addr": int(lay["header_anchor_addr"]),
                "sections": dict(sections or {}),
                "probes": dict(probes or {}),
            }
        )
    return {
        "schema_version": 1,
        "pack_format": PATCH_PACK_FORMAT,
        "layouts": entries,
    }
