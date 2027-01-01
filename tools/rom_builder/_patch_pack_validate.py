"""Layer-0 stdlib-only primitives, decoders, and section validators for ``patch-pack``.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/_patch_pack_validate.py``.
Contains zero runtime imports from ``tools.*``, ``romcore``, ``patches``,
``kb``, or third-party packages, and remains ``python -I -S`` compatible.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from .errors import RomBuilderError
from .relocator import bundle_from_dict

PATCH_PACK_SCHEMA_VERSION = 1
PATCH_PACK_FORMAT = "patch-pack-v1"
PATCH_PACK_INDEX_FORMAT = "patch-pack-sharded-v1"
PATCH_PACK_SHARD_FORMAT = "patch-pack-shard-v1"
PATCH_PACK_INDEX_FILENAME = "index.json"

# Pretty-printed sharded size ceilings (index + per-layout shard + aggregate pack).
MAX_PATCH_PACK_INDEX_BYTES = 1024 * 1024
MAX_PATCH_PACK_SHARD_BYTES = 512 * 1024
MAX_PATCH_PACK_BYTES = 4 * 1024 * 1024
EXPECTED_CHECKSUM_SCHEMA_COUNT = 36
VALID_FUSED_ABI_CLASSES: frozenset[str] = frozenset({"exp2d", "exp1d", "r4"})
VALID_LAYOUT_STATUSES: frozenset[str] = frozenset({"ready", "planned"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

BODY_HASH_KEYS: tuple[str, ...] = (
    "archetype_templates",
    "checksum_schemas",
    "feature_graph",
    "deferred_layouts",
    "layouts",
    "fused_live_tuning_callsites",
    "overlay_descriptors",
)


def require_mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise RomBuilderError(f"{label} must be a JSON object")
    return value


def require_list(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise RomBuilderError(f"{label} must be a JSON list")
    return value


def require_int(value: object, label: str) -> int:
    if type(value) is not int:
        raise RomBuilderError(f"{label} must be an integer, got {type(value).__name__}")
    return value


def require_str(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RomBuilderError(f"{label} must be a non-empty string")
    return value


def require_sha256(value: object, label: str) -> str:
    text = require_str(value, label)
    if _SHA256_RE.fullmatch(text) is None:
        raise RomBuilderError(f"{label} must be a 64-hex lowercase SHA-256 digest")
    return text


def validate_shard_filename(value: object, *, layout_id: str, label: str) -> str:
    fname = require_str(value, label)
    if (
        "/" in fname
        or "\\" in fname
        or ".." in fname
        or fname.startswith("._")
        or fname == PATCH_PACK_INDEX_FILENAME
        or not fname.endswith(".json")
    ):
        raise RomBuilderError(f"{label}: invalid shard filename {fname!r}")
    expected = f"{layout_id}.json"
    if fname != expected:
        raise RomBuilderError(f"{label}: shard filename {fname!r} must match {expected!r}")
    return fname


def canonical_json_sha256(obj: object) -> str:
    """Compute lowercase SHA-256 hex digest over canonical compact sorted ASCII JSON."""
    payload = json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(payload).hexdigest()


def compute_patch_pack_version(doc: Mapping[str, Any]) -> str:
    """Compute canonical ``v1-<12hex>`` content version across the full patch-pack body."""
    body = {key: doc[key] for key in BODY_HASH_KEYS}
    return f"v1-{canonical_json_sha256(body)[:12]}"


def decode_fused_callsite_sites(
    grp: Mapping[str, Any],
    *,
    label: str = "fused_callsite_group",
) -> tuple[int, ...]:
    """Decode ``sites_wdelta`` (4-byte word delta) or plain ``sites`` into sorted addresses."""
    if "sites_wdelta" in grp:
        raw = require_list(grp["sites_wdelta"], f"{label}.sites_wdelta")
        if not raw:
            return ()
        base = require_int(raw[0], f"{label}.sites_wdelta[0]")
        if base < 0x20000 or base % 4 != 0:
            raise RomBuilderError(
                f"{label}: fused call-site base {base:#x} must be 4-byte aligned >= 0x20000"
            )
        addrs = [base]
        cur = base
        for idx, delta in enumerate(raw[1:], start=1):
            d = require_int(delta, f"{label}.sites_wdelta[{idx}]")
            if d <= 0:
                raise RomBuilderError(f"{label}: non-positive word delta {d} at index {idx}")
            cur += d * 4
            addrs.append(cur)
        return tuple(addrs)
    raw_sites = require_list(grp.get("sites"), f"{label}.sites")
    out: list[int] = []
    for s in raw_sites:
        addr = require_int(s, f"{label}.sites[]")
        if addr < 0x20000 or addr % 4 != 0:
            raise RomBuilderError(
                f"{label}: fused call-site {addr:#x} must be 4-byte aligned >= 0x20000"
            )
        out.append(addr)
    return tuple(out)


def decode_overlay_map_slot(
    raw_slot: object,
    *,
    label: str = "map_slot",
) -> dict[str, Any]:
    """Decode compact list or dict ``map_slot`` into canonical address-independent mapping."""
    if isinstance(raw_slot, list):
        if len(raw_slot) not in (5, 6):
            raise RomBuilderError(f"{label}: compact map_slot must have 5 or 6 items")
        tid = require_str(raw_slot[0], f"{label}[0].id")
        name = require_str(raw_slot[1], f"{label}[1].name")
        base_id = require_str(raw_slot[2], f"{label}[2].compare_base_table_id")
        sec_id = require_str(raw_slot[3], f"{label}[3].section_id")
        off = require_int(raw_slot[4], f"{label}[4].offset")
        feat_id = (
            require_str(raw_slot[5], f"{label}[5].feature_id")
            if len(raw_slot) == 6
            else "map_switching"
        )
    else:
        slot = require_mapping(raw_slot, label)
        if "address" in slot:
            raise RomBuilderError(
                f"{label}: map_slot {slot.get('id')!r} must be address-independent"
            )
        tid = require_str(slot.get("id"), f"{label}.id")
        name = require_str(slot.get("name"), f"{label}.name")
        base_id = require_str(slot.get("compare_base_table_id"), f"{label}.compare_base_table_id")
        sec_id = require_str(slot.get("section_id"), f"{label}.section_id")
        off = require_int(slot.get("offset"), f"{label}.offset")
        feat_id = require_str(slot.get("feature_id", "map_switching"), f"{label}.feature_id")
    if off < 0:
        raise RomBuilderError(f"{label}: map_slot {tid!r} has negative offset {off}")
    return {
        "id": tid,
        "name": name,
        "feature_id": feat_id,
        "compare_base_table_id": base_id,
        "section_id": sec_id,
        "offset": off,
    }


def expand_live_tuning_doc(
    lt_doc: Mapping[str, Any],
    *,
    label: str = "live_tuning",
) -> dict[str, Any]:
    """Expand preset-indexed ``live_tuning`` overlay metadata into full dict/list form."""
    presets = lt_doc.get("meta_presets")
    if presets is None:
        return dict(lt_doc)
    preset_list = require_list(presets, f"{label}.meta_presets")
    out = {k: v for k, v in lt_doc.items() if k != "meta_presets"}

    raw_tbl_lt = require_mapping(
        lt_doc.get("table_live_tuning") or {}, f"{label}.table_live_tuning"
    )
    expanded_tbl: dict[str, dict[str, Any]] = {}
    for tid, val in raw_tbl_lt.items():
        if type(val) is int:
            if not (0 <= val < len(preset_list)):
                raise RomBuilderError(f"{label}: preset index {val} out of range for {tid!r}")
            expanded_tbl[str(tid)] = dict(
                require_mapping(preset_list[val], f"{label}.preset[{val}]")
            )
        else:
            expanded_tbl[str(tid)] = dict(require_mapping(val, f"{label}.table_live_tuning[{tid}]"))
    out["table_live_tuning"] = expanded_tbl

    raw_ax_lt = require_list(lt_doc.get("axis_live_tuning") or [], f"{label}.axis_live_tuning")
    expanded_ax: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_ax_lt):
        if isinstance(item, list):
            if len(item) != 3:
                raise RomBuilderError(
                    f"{label}.axis_live_tuning[{idx}] must be [table_id, axis, preset]"
                )
            tid = require_str(item[0], f"{label}.axis[{idx}].table_id")
            axis = require_str(item[1], f"{label}.axis[{idx}].axis")
            p_idx = require_int(item[2], f"{label}.axis[{idx}].preset")
            if not (0 <= p_idx < len(preset_list)):
                raise RomBuilderError(f"{label}.axis[{idx}]: preset index {p_idx} out of range")
            entry = dict(require_mapping(preset_list[p_idx], f"{label}.preset[{p_idx}]"))
            entry["table_id"] = tid
            entry["axis"] = axis
            expanded_ax.append(entry)
        else:
            expanded_ax.append(dict(require_mapping(item, f"{label}.axis_live_tuning[{idx}]")))
    out["axis_live_tuning"] = expanded_ax
    return out


def validate_sections_map(raw: object, *, label: str) -> dict[str, dict[str, int]]:
    secs = require_mapping(raw, label)
    out: dict[str, dict[str, int]] = {}
    for sec_id, raw_spec in secs.items():
        sid = require_str(sec_id, f"{label}.section_id")
        spec = require_mapping(raw_spec, f"{label}[{sid}]")
        base = require_int(spec.get("base"), f"{label}[{sid}].base")
        size = require_int(spec.get("size"), f"{label}[{sid}].size")
        if base < 0 or size <= 0:
            raise RomBuilderError(f"{label}[{sid}]: invalid base/size ({base}, {size})")
        out[sid] = {"base": base, "size": size}
    return out


def validate_shared_tables(
    shared_tables: list[Any],
    features: Mapping[str, Any],
    label: str,
) -> None:
    if not shared_tables:
        raise RomBuilderError(f"{label}.overlay_descriptors.shared_tables must not be empty")
    seen_shared: set[str] = set()
    has_can_cfg_table = False
    for idx, raw_tbl in enumerate(shared_tables):
        tbl = require_mapping(raw_tbl, f"{label}.shared_tables[{idx}]")
        if "address" in tbl:
            raise RomBuilderError(
                f"{label}.shared_tables[{idx}] must be address-independent (found 'address')"
            )
        tid = require_str(tbl.get("id"), f"{label}.shared_tables[{idx}].id")
        if not tid.startswith("patch:"):
            raise RomBuilderError(f"{label}.shared_tables[{idx}].id must start with 'patch:'")
        if tid in seen_shared:
            raise RomBuilderError(f"{label}: duplicate shared table id {tid!r}")
        seen_shared.add(tid)
        feat_id = require_str(tbl.get("feature_id"), f"{label}.shared_tables[{idx}].feature_id")
        if feat_id not in features:
            raise RomBuilderError(
                f"{label}: shared table {tid!r} references unknown feature {feat_id!r}"
            )
        sec_id = require_str(tbl.get("section_id"), f"{label}.shared_tables[{idx}].section_id")
        off = require_int(tbl.get("offset"), f"{label}.shared_tables[{idx}].offset")
        if off < 0:
            raise RomBuilderError(f"{label}: shared table {tid!r} has negative offset {off}")
        if feat_id == "can_telemetry" and sec_id == "CAN_CFG":
            has_can_cfg_table = True
    if not has_can_cfg_table:
        raise RomBuilderError(
            f"{label}.overlay_descriptors.shared_tables missing can_telemetry/CAN_CFG descriptor"
        )


def validate_shared_overlay_section(
    ov_doc: Mapping[str, Any],
    *,
    label: str,
) -> Mapping[str, Any]:
    features = require_mapping(ov_doc.get("features"), f"{label}.overlay_descriptors.features")
    for req_feat in (
        "map_switching",
        "can_telemetry",
        "launch_control",
        "rotational_idle",
        "live_tuning",
    ):
        if req_feat not in features:
            raise RomBuilderError(
                f"{label}.overlay_descriptors.features missing required feature {req_feat!r}"
            )
    shared_tables = require_list(
        ov_doc.get("shared_tables"), f"{label}.overlay_descriptors.shared_tables"
    )
    validate_shared_tables(shared_tables, features, label)
    return features


def validate_one_overlay_layout(
    raw_entry: object,
    *,
    features: Mapping[str, Any] | None,
    label: str,
) -> Mapping[str, Any]:
    entry = require_mapping(raw_entry, label)
    if "sections" in entry:
        validate_sections_map(entry["sections"], label=f"{label}.sections")
    if "table_renames" in entry:
        require_mapping(entry["table_renames"], f"{label}.table_renames")
    if "legacy_probes" in entry:
        require_mapping(entry["legacy_probes"], f"{label}.legacy_probes")
    slots = require_list(entry.get("map_slots", []), f"{label}.map_slots")
    for s_idx, raw_slot in enumerate(slots):
        decoded = decode_overlay_map_slot(raw_slot, label=f"{label}.map_slots[{s_idx}]")
        if features is not None and decoded["feature_id"] not in features:
            raise RomBuilderError(
                f"{label}.map_slots[{s_idx}]: unknown feature {decoded['feature_id']!r}"
            )
    if "live_tuning" in entry and entry["live_tuning"] is not None:
        expand_live_tuning_doc(
            require_mapping(entry["live_tuning"], f"{label}.live_tuning"),
            label=f"{label}.live_tuning",
        )
    return entry


def validate_one_fused_callsite_list(raw_groups: object, *, label: str) -> None:
    groups = require_list(raw_groups, label)
    for g_idx, raw_grp in enumerate(groups):
        grp = require_mapping(raw_grp, f"{label}[{g_idx}]")
        interp = require_int(grp.get("interp"), f"{label}[{g_idx}].interp")
        if interp <= 0:
            raise RomBuilderError(f"{label}: invalid interpolator address {interp}")
        abi = require_str(grp.get("abi"), f"{label}[{g_idx}].abi")
        if abi not in VALID_FUSED_ABI_CLASSES:
            raise RomBuilderError(f"{label}: invalid fused ABI class {abi!r}")
        decode_fused_callsite_sites(grp, label=f"{label}[{g_idx}]")


def validate_runtime_spec(raw: object, *, label: str) -> None:
    rspec = require_mapping(raw, label)
    if (
        "live_tuning_standalone_can" in rspec
        and type(rspec["live_tuning_standalone_can"]) is not bool
    ):
        raise RomBuilderError(f"{label}.live_tuning_standalone_can must be a boolean")


def validate_window_list(raw: object, *, label: str) -> None:
    wins = require_list(raw, label)
    for idx, item in enumerate(wins):
        win = require_mapping(item, f"{label}[{idx}]")
        require_str(win.get("name"), f"{label}[{idx}].name")
        start = require_int(win.get("start"), f"{label}[{idx}].start")
        end = require_int(win.get("end"), f"{label}[{idx}].end")
        if end <= start:
            raise RomBuilderError(f"{label}[{idx}]: window end {end:#x} <= start {start:#x}")


def validate_hcan1_mailbox_table(raw: object, *, label: str) -> None:
    mb = require_mapping(raw, label)
    start = require_int(mb.get("mailbox_table_start"), f"{label}.mailbox_table_start")
    count = require_int(mb.get("mailbox_record_count"), f"{label}.mailbox_record_count")
    if start < 0 or count <= 0:
        raise RomBuilderError(f"{label}: invalid mailbox table ({start:#x}, count={count})")
    tx_types = require_list(mb.get("valid_tx_types"), f"{label}.valid_tx_types")
    if not tx_types or any(type(t) is not int for t in tx_types):
        raise RomBuilderError(f"{label}.valid_tx_types must be a non-empty list of integers")
    if type(mb.get("off_table_mb31_available")) is not bool:
        raise RomBuilderError(f"{label}.off_table_mb31_available must be a boolean")
    require_str(mb.get("driver_generation"), f"{label}.driver_generation")


def validate_layout_roms(
    lid: str,
    lay: Mapping[str, Any],
    *,
    cs_schemas: Mapping[str, Any],
    seen_roms: set[str],
    source_label: str,
) -> None:
    canonical_rom = require_str(
        lay.get("canonical_rom"), f"{source_label}.layouts[{lid}].canonical_rom"
    )
    cs_layout_id = require_str(
        lay.get("checksum_layout_id"), f"{source_label}.layouts[{lid}].checksum_layout_id"
    )
    if cs_layout_id not in cs_schemas:
        raise RomBuilderError(
            f"{source_label}: layout {lid!r} references unknown checksum_layout_id {cs_layout_id!r}"
        )
    roms = require_list(lay.get("roms"), f"{source_label}.layouts[{lid}].roms")
    if not roms:
        raise RomBuilderError(f"{source_label}.layouts[{lid}].roms must not be empty")
    cs_by_rom = require_mapping(
        lay.get("checksum_layout_by_rom"),
        f"{source_label}.layouts[{lid}].checksum_layout_by_rom",
    )
    layout_roms: set[str] = set()
    for rom in roms:
        rom_s = require_str(rom, f"{source_label}.layouts[{lid}].roms[]")
        rom_u = rom_s.upper()
        if rom_u in seen_roms:
            raise RomBuilderError(f"{source_label}: duplicate ROM {rom_u!r} across layouts")
        seen_roms.add(rom_u)
        layout_roms.add(rom_s)
        cs_key = cs_by_rom.get(rom_s)
        if not isinstance(cs_key, str) or cs_key not in cs_schemas:
            raise RomBuilderError(
                f"{source_label}: layout {lid!r} ROM {rom_s!r} references "
                f"unknown checksum schema {cs_key!r}"
            )
    if canonical_rom not in layout_roms:
        raise RomBuilderError(
            f"{source_label}: layout {lid!r} canonical_rom {canonical_rom!r} is missing from roms"
        )
    if cs_by_rom.get(canonical_rom) != cs_layout_id:
        raise RomBuilderError(
            f"{source_label}: layout {lid!r} checksum_layout_id {cs_layout_id!r} "
            f"differs from checksum_layout_by_rom[{canonical_rom!r}]="
            f"{cs_by_rom.get(canonical_rom)!r}"
        )


def validate_layout_identity(
    lid: str,
    lay: Mapping[str, Any],
    *,
    cs_schemas: Mapping[str, Any],
    seen_roms: set[str],
    source_label: str,
) -> None:
    if require_str(lay.get("layout_id"), f"{source_label}.layouts[{lid}].layout_id") != lid:
        raise RomBuilderError(f"{source_label}: mismatched layout_id for {lid!r}")
    flash_size = require_int(lay.get("flash_size"), f"{source_label}.layouts[{lid}].flash_size")
    if flash_size not in (0x100000, 0x180000):
        raise RomBuilderError(f"{source_label}: unexpected flash_size {flash_size:#x} for {lid!r}")
    anchor = require_int(
        lay.get("header_anchor_addr"), f"{source_label}.layouts[{lid}].header_anchor_addr"
    )
    if not (0x8200 <= anchor < flash_size):
        raise RomBuilderError(f"{source_label}: invalid header_anchor_addr {anchor:#x} for {lid!r}")
    validate_layout_roms(
        lid,
        lay,
        cs_schemas=cs_schemas,
        seen_roms=seen_roms,
        source_label=source_label,
    )


def validate_common_sections(
    root: Mapping[str, Any],
    *,
    expected_format: str,
    source_label: str,
) -> tuple[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]]:
    if (
        require_int(root["schema_version"], f"{source_label}.schema_version")
        != PATCH_PACK_SCHEMA_VERSION
    ):
        raise RomBuilderError(
            f"{source_label}: unsupported schema_version {root['schema_version']!r}"
        )
    if require_str(root["pack_format"], f"{source_label}.pack_format") != expected_format:
        raise RomBuilderError(f"{source_label}: unsupported pack_format {root['pack_format']!r}")
    require_str(root["generated_by"], f"{source_label}.generated_by")
    require_str(root["pack_version"], f"{source_label}.pack_version")

    bundle_from_dict(
        dict(require_mapping(root["archetype_templates"], f"{source_label}.archetype_templates"))
    )
    cs_schemas = require_mapping(root["checksum_schemas"], f"{source_label}.checksum_schemas")
    if len(cs_schemas) != EXPECTED_CHECKSUM_SCHEMA_COUNT:
        raise RomBuilderError(
            f"{source_label}.checksum_schemas has {len(cs_schemas)} schemas, "
            f"expected {EXPECTED_CHECKSUM_SCHEMA_COUNT}"
        )
    fg = require_mapping(root["feature_graph"], f"{source_label}.feature_graph")
    for fg_key in ("feature_order", "feature_bits", "chain_hook_points", "section_codes"):
        if fg_key not in fg:
            raise RomBuilderError(f"{source_label}.feature_graph missing {fg_key!r}")

    deferred = require_mapping(root["deferred_layouts"], f"{source_label}.deferred_layouts")
    ov_doc = require_mapping(root["overlay_descriptors"], f"{source_label}.overlay_descriptors")
    features = validate_shared_overlay_section(ov_doc, label=source_label)
    return cs_schemas, deferred, ov_doc, features
