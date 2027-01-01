"""Layer-0 stdlib-only primitives, decoders, and section validators for ``patch-pack``.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/_patch_pack_validate.py``.
Contains zero runtime imports from ``tools.*``, ``romcore``, ``patches``,
``kb``, or third-party packages, and remains ``python -I -S`` compatible.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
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
_VALID_SHARED_TABLE_TYPES: frozenset[str] = frozenset({"1D", "2D", "3D", "Switch", "BitwiseSwitch"})
_STORAGE_WIDTHS: Mapping[str, int] = {
    "uint8": 1,
    "int8": 1,
    "uint16": 2,
    "int16": 2,
    "uint32": 4,
    "int32": 4,
    "float": 4,
    "bloblist": 1,
    "hex": 1,
}
_ALLOWED_SCALING_KEYS: frozenset[str] = frozenset(
    {"units", "expression", "to_raw", "format", "fine", "coarse", "name"}
)
_ALLOWED_STATE_KEYS: frozenset[str] = frozenset({"name", "data", "data_hex"})
_ALLOWED_BIT_KEYS: frozenset[str] = frozenset({"name", "position", "description"})
_VALID_ENDIANS: frozenset[str] = frozenset(
    {"big", "be", "big-endian", "little", "le", "little-endian"}
)
_MAP_SLOT_DESC_RE = re.compile(r":slot([2-5]):")
_INHERITED_SLOT_TABLE_KEYS: tuple[str, ...] = (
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


def _slot_description(table_id: str, stock_desc: object) -> str:
    base = str(stock_desc).strip() if isinstance(stock_desc, str) else ""
    match = _MAP_SLOT_DESC_RE.search(table_id)
    if match is None:
        return base
    prefix = f"Map {match.group(1)} slot (active with the Map Switching patch)."
    return f"{prefix} {base}" if base else prefix


def _materialize_map_slot(
    slot: Mapping[str, Any],
    *,
    layout_id: str,
    stock_tables_by_id: Mapping[str, Mapping[str, Any]] | None,
) -> dict[str, Any]:
    base_id = str(slot["compare_base_table_id"])
    if stock_tables_by_id is None or base_id not in stock_tables_by_id:
        raise ValueError(
            f"layout {layout_id!r} map slot {slot['id']!r} requires stock table "
            f"{base_id!r} in rom-defs"
        )
    stock_tbl = stock_tables_by_id[base_id]
    entry: dict[str, Any] = {
        key: stock_tbl[key] for key in _INHERITED_SLOT_TABLE_KEYS if key in stock_tbl
    }
    entry["id"] = slot["id"]
    entry["name"] = slot["name"]
    entry["feature_id"] = slot["feature_id"]
    entry["compare_base_table_id"] = base_id
    entry["section_id"] = slot["section_id"]
    entry["offset"] = slot["offset"]
    entry["description"] = _slot_description(str(slot["id"]), stock_tbl.get("description"))
    return entry


def materialize_overlay_tables(  # noqa: PLR0913
    index_or_pack: Mapping[str, Any],
    ov_desc: Mapping[str, Any],
    *,
    layout_id: str = "",
    active_features: Sequence[str] | None = None,
    stock_tables_by_id: Mapping[str, Mapping[str, Any]] | None = None,
    resolve_addresses: bool = False,
) -> list[dict[str, Any]]:
    """Expand shared patch-pack tables and compact ``map_slots`` into canonical overlay tables."""
    ov_common = index_or_pack.get("overlay_descriptors") or {}
    sections = ov_desc.get("sections") or {}
    active_set = set(active_features) if active_features is not None else None

    tables: list[dict[str, Any]] = []
    for raw_tbl in ov_common.get("shared_tables") or ():
        if active_set is not None:
            if str(raw_tbl.get("feature_id") or "") not in active_set:
                continue
        elif str(raw_tbl.get("section_id") or "") not in sections:
            continue
        tables.append(dict(raw_tbl))

    for raw_slot in ov_desc.get("map_slots") or ():
        slot = decode_overlay_map_slot(raw_slot)
        if active_set is not None and slot["feature_id"] not in active_set:
            continue
        tables.append(
            _materialize_map_slot(slot, layout_id=layout_id, stock_tables_by_id=stock_tables_by_id)
        )

    if resolve_addresses:
        for entry in tables:
            sec_id = str(entry["section_id"])
            if sec_id not in sections:
                raise ValueError(
                    f"layout {layout_id!r} overlay table {entry['id']!r} "
                    f"references unknown section {sec_id!r}"
                )
            entry["address"] = int(sections[sec_id]["base"]) + int(entry["offset"])
    return tables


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


def _parse_hex_bytes(raw: object, label: str) -> bytes:
    text = require_str(raw, label)
    tokens = text.split()
    cleaned: list[str] = []
    for raw_tok in tokens:
        tok = raw_tok[2:] if raw_tok.lower().startswith("0x") else raw_tok
        if not tok:
            raise RomBuilderError(f"{label}: empty hex token in {text!r}")
        if len(tok) % 2 == 1:
            if len(tokens) == 1 and len(tok) > 1:
                raise RomBuilderError(f"{label}: odd-length hex string {text!r}")
            tok = "0" + tok
        cleaned.append(tok)
    try:
        payload = bytes.fromhex("".join(cleaned))
    except ValueError as exc:
        raise RomBuilderError(f"{label}: invalid hex bytes {text!r}: {exc}") from exc
    if not payload:
        raise RomBuilderError(f"{label}: empty hex payload")
    return payload


def _validate_scaling_schema(raw: object, label: str) -> None:
    sc = require_mapping(raw, label)
    extra = set(sc) - _ALLOWED_SCALING_KEYS
    if extra:
        raise RomBuilderError(f"{label}: unsupported scaling key(s) {sorted(extra)!r}")
    require_str(sc.get("units"), f"{label}.units")
    require_str(sc.get("expression"), f"{label}.expression")
    if sc.get("to_raw") is not None:
        require_str(sc["to_raw"], f"{label}.to_raw")
    fmt = require_str(sc.get("format"), f"{label}.format")
    if fmt.startswith("%"):
        raise RomBuilderError(f"{label}.format must use Studio DecimalFormat, not printf {fmt!r}")
    for step_key in ("fine", "coarse"):
        step = sc.get(step_key)
        if step is None:
            continue
        if (
            isinstance(step, bool)
            or not isinstance(step, (int, float))
            or not math.isfinite(float(step))
            or float(step) <= 0.0
        ):
            raise RomBuilderError(
                f"{label}.{step_key} must be a positive finite number, got {step!r}"
            )


def _validate_scalings_list(raw: object, label: str) -> None:
    items = require_list(raw, label)
    for idx, item in enumerate(items):
        _validate_scaling_schema(item, f"{label}[{idx}]")


def _validate_shared_axis(raw: object, label: str) -> None:
    ax = require_mapping(raw, label)
    kind = require_str(ax.get("kind"), f"{label}.kind")
    if kind != "static":
        raise RomBuilderError(
            f"{label}: shared table axis must be 'static' (address-independent), got {kind!r}"
        )
    if ax.get("address") is not None:
        raise RomBuilderError(f"{label} must be address-independent (found 'address')")
    if ax.get("mirrors"):
        raise RomBuilderError(f"{label} must be address-independent (found 'mirrors')")
    if ax.get("scaling") is not None:
        _validate_scaling_schema(ax["scaling"], f"{label}.scaling")
    if ax.get("scalings") is not None:
        _validate_scalings_list(ax["scalings"], f"{label}.scalings")


def _validate_switch_states(raw: object, *, expected_bytes: int | None, label: str) -> None:
    states = require_list(raw, label)
    if not states:
        raise RomBuilderError(f"{label}: switch states must not be empty")
    expected_len: int | None = None
    for idx, raw_st in enumerate(states):
        st_label = f"{label}[{idx}]"
        st = require_mapping(raw_st, st_label)
        extra = set(st) - _ALLOWED_STATE_KEYS
        if extra:
            raise RomBuilderError(f"{st_label}: unsupported switch state key(s) {sorted(extra)!r}")
        require_str(st.get("name"), f"{st_label}.name")
        raw_hex = st["data_hex"] if st.get("data_hex") is not None else st.get("data")
        payload = _parse_hex_bytes(raw_hex, f"{st_label}.data")
        if expected_len is None:
            expected_len = len(payload)
        elif len(payload) != expected_len:
            raise RomBuilderError(
                f"{st_label}: inconsistent switch state byte length "
                f"({len(payload)} != {expected_len})"
            )
        if expected_bytes is not None and len(payload) != expected_bytes:
            raise RomBuilderError(
                f"{st_label}: switch state byte length {len(payload)} != expected {expected_bytes}"
            )


def _validate_bitwise_bits(raw: object, *, max_bits: int, label: str) -> None:
    bits = require_list(raw, label)
    if not bits:
        raise RomBuilderError(f"{label}: bitwise switch bits must not be empty")
    for idx, raw_bit in enumerate(bits):
        b_label = f"{label}[{idx}]"
        bit = require_mapping(raw_bit, b_label)
        extra = set(bit) - _ALLOWED_BIT_KEYS
        if extra:
            raise RomBuilderError(f"{b_label}: unsupported bit key(s) {sorted(extra)!r}")
        require_str(bit.get("name"), f"{b_label}.name")
        pos = require_int(bit.get("position"), f"{b_label}.position")
        if not (0 <= pos < max_bits):
            raise RomBuilderError(f"{b_label}.position {pos} out of range 0..{max_bits - 1}")


def _validate_shared_table_geometry(
    tbl: Mapping[str, Any], label: str
) -> tuple[str, str, int, int]:
    require_str(tbl.get("name"), f"{label}.name")
    ttype = require_str(tbl.get("type"), f"{label}.type")
    if ttype not in _VALID_SHARED_TABLE_TYPES:
        raise RomBuilderError(f"{label}: unsupported table type {ttype!r}")
    storage = require_str(tbl.get("storage_type"), f"{label}.storage_type").lower()
    if storage not in _STORAGE_WIDTHS:
        raise RomBuilderError(f"{label}: unsupported storage_type {storage!r}")
    size_x = require_int(tbl.get("size_x", 1), f"{label}.size_x")
    size_y = require_int(tbl.get("size_y", 1), f"{label}.size_y")
    if size_x <= 0 or size_y <= 0:
        raise RomBuilderError(f"{label}: invalid dimensions {size_x}x{size_y}")
    if ttype in ("1D", "2D", "BitwiseSwitch") and size_y != 1:
        raise RomBuilderError(f"{label}: {ttype} table must have size_y == 1, got {size_y}")
    raw_endian = tbl.get("endian")
    if raw_endian is not None:
        if not isinstance(raw_endian, str):
            raise RomBuilderError(f"{label}.endian must be a string, got {raw_endian!r}")
        norm_endian = raw_endian.strip().lower()
        if norm_endian and norm_endian not in _VALID_ENDIANS:
            raise RomBuilderError(f"{label}: unsupported endian {raw_endian!r}")
    if tbl.get("mirrors"):
        raise RomBuilderError(f"{label} must be address-independent (found 'mirrors')")
    return ttype, storage, size_x, size_y


def _validate_shared_table_schema(tbl: Mapping[str, Any], label: str) -> None:
    ttype, storage, size_x, size_y = _validate_shared_table_geometry(tbl, label)
    if tbl.get("scaling") is not None:
        _validate_scaling_schema(tbl["scaling"], f"{label}.scaling")
    if tbl.get("scalings") is not None:
        _validate_scalings_list(tbl["scalings"], f"{label}.scalings")
    for ax_key in ("x_axis", "y_axis"):
        if tbl.get(ax_key) is not None:
            _validate_shared_axis(tbl[ax_key], f"{label}.{ax_key}")
    if ttype == "Switch":
        expected_bytes = (
            None if storage == "bloblist" else _STORAGE_WIDTHS[storage] * size_x * size_y
        )
        _validate_switch_states(
            tbl.get("states"), expected_bytes=expected_bytes, label=f"{label}.states"
        )
    elif tbl.get("states") is not None:
        raise RomBuilderError(f"{label}: non-Switch ({ttype}) table must not define states")
    if ttype == "BitwiseSwitch":
        _validate_bitwise_bits(
            tbl.get("bits"), max_bits=_STORAGE_WIDTHS[storage] * 8, label=f"{label}.bits"
        )
    elif tbl.get("bits") is not None:
        raise RomBuilderError(f"{label}: non-BitwiseSwitch ({ttype}) table must not define bits")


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
        t_label = f"{label}.shared_tables[{idx}]"
        tbl = require_mapping(raw_tbl, t_label)
        if "address" in tbl:
            raise RomBuilderError(f"{t_label} must be address-independent (found 'address')")
        tid = require_str(tbl.get("id"), f"{t_label}.id")
        if not tid.startswith("patch:"):
            raise RomBuilderError(f"{t_label}.id must start with 'patch:'")
        if tid in seen_shared:
            raise RomBuilderError(f"{label}: duplicate shared table id {tid!r}")
        seen_shared.add(tid)
        feat_id = require_str(tbl.get("feature_id"), f"{t_label}.feature_id")
        if feat_id not in features:
            raise RomBuilderError(
                f"{label}: shared table {tid!r} references unknown feature {feat_id!r}"
            )
        sec_id = require_str(tbl.get("section_id"), f"{t_label}.section_id")
        off = require_int(tbl.get("offset"), f"{t_label}.offset")
        if off < 0:
            raise RomBuilderError(f"{label}: shared table {tid!r} has negative offset {off}")
        _validate_shared_table_schema(tbl, f"{t_label}({tid})")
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
