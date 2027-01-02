"""Layer-0 stdlib-only validators for patch-pack checksum schemas and build specs.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/_patch_pack_build_validate.py``.
Contains zero runtime imports outside the Python standard library.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from ._vqbh_rollback import VALID_HOOK_KINDS
from .errors import RomBuilderError

_HEX_LOWER_RE = re.compile(r"^[0-9a-f]+$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_FIELD_KINDS = frozenset({"ecu_ram", "telemetry_state", "runtime_state", "rom_configuration"})


def _req_map(val: object, label: str) -> Mapping[str, Any]:
    if not isinstance(val, Mapping):
        raise RomBuilderError(f"{label} must be a mapping")
    return val


def _req_list(val: object, label: str) -> list[Any]:
    if not isinstance(val, list):
        raise RomBuilderError(f"{label} must be a list")
    return val


def _req_str(val: object, label: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise RomBuilderError(f"{label} must be a non-empty string")
    return val


def _req_int(val: object, label: str) -> int:
    if type(val) is not int:
        raise RomBuilderError(f"{label} must be an integer")
    return val


def _req_bool(val: object, label: str) -> bool:
    if type(val) is not bool:
        raise RomBuilderError(f"{label} must be a boolean")
    return val


def _req_hex(val: object, label: str, *, exact_bytes: int | None = None) -> str:
    if not isinstance(val, str) or len(val) % 2 != 0:
        raise RomBuilderError(f"{label} must be an even-length hex string")
    if val and not _HEX_LOWER_RE.match(val):
        raise RomBuilderError(f"{label} must be lowercase hex")
    if exact_bytes is not None and len(val) != exact_bytes * 2:
        raise RomBuilderError(f"{label} must be {exact_bytes} bytes ({exact_bytes * 2} hex chars)")
    return val


def _validate_sum16_entry(raw: object, *, rom_size: int, label: str) -> str:
    dom = _req_map(raw, label)
    key = _req_str(dom.get("key"), f"{label}.key")
    field = _req_int(dom.get("field"), f"{label}.field")
    start = _req_int(dom.get("start"), f"{label}.start")
    end = _req_int(dom.get("end"), f"{label}.end")
    if field < 0 or field + 2 > rom_size or field % 2 != 0:
        raise RomBuilderError(f"{label}: invalid sum16 field {field:#x}")
    if not (0 <= start < end <= rom_size) or start % 2 != 0 or end % 2 != 0:
        raise RomBuilderError(f"{label}: invalid sum16 range [{start:#x}..{end:#x})")
    for idx, ex in enumerate(_req_list(dom.get("exclusions"), f"{label}.exclusions")):
        ex_i = _req_int(ex, f"{label}.exclusions[{idx}]")
        if not (start <= ex_i < end) or ex_i % 2 != 0:
            raise RomBuilderError(f"{label}: invalid sum16 exclusion {ex_i:#x}")
    return key


def _validate_runtime32_entry(raw: object, *, rom_size: int, label: str) -> str:
    dom = _req_map(raw, label)
    key = _req_str(dom.get("key"), f"{label}.key")
    xor_f = _req_int(dom.get("xor_field"), f"{label}.xor_field")
    sum_f = _req_int(dom.get("sum_field"), f"{label}.sum_field")
    start = _req_int(dom.get("start"), f"{label}.start")
    end = _req_int(dom.get("end"), f"{label}.end")
    for fname, fval in (("xor_field", xor_f), ("sum_field", sum_f)):
        if fval < 0 or fval + 4 > rom_size or fval % 4 != 0:
            raise RomBuilderError(f"{label}: invalid runtime32 {fname} {fval:#x}")
    if not (0 <= start < end <= rom_size) or start % 4 != 0 or end % 4 != 0:
        raise RomBuilderError(f"{label}: invalid runtime32 range [{start:#x}..{end:#x})")
    for idx, ex in enumerate(_req_list(dom.get("exclusions"), f"{label}.exclusions")):
        ex_i = _req_int(ex, f"{label}.exclusions[{idx}]")
        if not (start <= ex_i < end) or ex_i % 4 != 0:
            raise RomBuilderError(f"{label}: invalid runtime32 exclusion {ex_i:#x}")
    return key


def _validate_one_checksum_schema(raw_entry: object, *, elabel: str) -> None:
    entry = _req_map(raw_entry, elabel)
    rom_size = _req_int(entry.get("rom_size"), f"{elabel}.rom_size")
    if rom_size not in (0x100000, 0x180000):
        raise RomBuilderError(f"{elabel}: unexpected rom_size {rom_size:#x}")
    roms = _req_list(entry.get("roms"), f"{elabel}.roms")
    if not roms or any(not isinstance(r, str) or not r.strip() for r in roms):
        raise RomBuilderError(f"{elabel}.roms must be a non-empty list of strings")

    sum16_keys = [
        _validate_sum16_entry(item, rom_size=rom_size, label=f"{elabel}.sum16[{idx}]")
        for idx, item in enumerate(_req_list(entry.get("sum16"), f"{elabel}.sum16"))
    ]
    rt32_keys = [
        _validate_runtime32_entry(item, rom_size=rom_size, label=f"{elabel}.runtime32[{idx}]")
        for idx, item in enumerate(_req_list(entry.get("runtime32"), f"{elabel}.runtime32"))
    ]
    all_keys = [*sum16_keys, *rt32_keys]
    if not sum16_keys or not rt32_keys:
        raise RomBuilderError(f"{elabel}: requires non-empty sum16 and runtime32 domains")
    if len(set(all_keys)) != len(all_keys):
        raise RomBuilderError(f"{elabel}: duplicate checksum domain keys")

    order = [
        _req_str(k, f"{elabel}.recalculation_order[{i}]")
        for i, k in enumerate(
            _req_list(entry.get("recalculation_order"), f"{elabel}.recalculation_order")
        )
    ]
    if set(order) != set(all_keys) or len(order) != len(all_keys):
        raise RomBuilderError(
            f"{elabel}.recalculation_order must be a permutation of checksum domain keys"
        )
    _validate_build_stock_prefix(entry.get("build_stock_prefix"), rom_size, sum16_keys, elabel)


def _validate_build_stock_prefix(
    raw_bsp: object,
    rom_size: int,
    sum16_keys: list[str],
    elabel: str,
) -> None:
    if raw_bsp is None:
        return
    bsp = _req_map(raw_bsp, f"{elabel}.build_stock_prefix")
    pend = _req_int(bsp.get("end"), f"{elabel}.build_stock_prefix.end")
    if not (0 < pend <= rom_size) or pend % 2 != 0:
        raise RomBuilderError(f"{elabel}.build_stock_prefix.end invalid ({pend:#x})")
    psha = _req_str(bsp.get("sha256"), f"{elabel}.build_stock_prefix.sha256")
    if not _SHA256_RE.match(psha):
        raise RomBuilderError(f"{elabel}.build_stock_prefix.sha256 must be 64-hex")
    retained = _req_str(bsp.get("retained_sum16"), f"{elabel}.build_stock_prefix.retained_sum16")
    if retained not in sum16_keys:
        raise RomBuilderError(f"{elabel}.build_stock_prefix.retained_sum16 {retained!r} unknown")


def validate_checksum_schemas(raw: object, *, label: str) -> Mapping[str, Any]:
    """Validate all checksum schemas embedded in ``patch-pack/index.json``."""
    schemas = _req_map(raw, label)
    for key, raw_entry in schemas.items():
        _validate_one_checksum_schema(raw_entry, elabel=f"{label}[{key}]")
    return schemas


def validate_can_telemetry_manifest(raw: object, *, label: str) -> None:
    """Validate shared CAN Telemetry v3 manifest embedded in ``feature_graph``."""
    doc = _req_map(raw, label)
    if _req_int(doc.get("protocol_version"), f"{label}.protocol_version") != 3:
        raise RomBuilderError(f"{label}: expected protocol_version == 3")
    crc16 = _req_int(doc.get("schema_crc16"), f"{label}.schema_crc16")
    if not (0 <= crc16 <= 0xFFFF):
        raise RomBuilderError(f"{label}.schema_crc16 out of uint16 range")
    _req_int(doc.get("configuration_address"), f"{label}.configuration_address")
    _req_int(doc.get("state_address"), f"{label}.state_address")
    frames = _req_list(doc.get("frames"), f"{label}.frames")
    if len(frames) != 9:
        raise RomBuilderError(f"{label}.frames must contain 9 frames, got {len(frames)}")
    for idx, fraw in enumerate(frames):
        fm = _req_map(fraw, f"{label}.frames[{idx}]")
        if _req_int(fm.get("frame"), f"{label}.frames[{idx}].frame") != idx:
            raise RomBuilderError(f"{label}.frames[{idx}].frame must equal index {idx}")
        _req_str(fm.get("name"), f"{label}.frames[{idx}].name")
        _req_int(fm.get("rate_div"), f"{label}.frames[{idx}].rate_div")
        _req_int(fm.get("phase"), f"{label}.frames[{idx}].phase")
    fields = _req_list(doc.get("fields"), f"{label}.fields")
    if not fields:
        raise RomBuilderError(f"{label}.fields must not be empty")
    for idx, fraw in enumerate(fields):
        fl = _req_map(fraw, f"{label}.fields[{idx}]")
        _req_str(fl.get("name"), f"{label}.fields[{idx}].name")
        fr = _req_int(fl.get("frame"), f"{label}.fields[{idx}].frame")
        off = _req_int(fl.get("offset"), f"{label}.fields[{idx}].offset")
        w = _req_int(fl.get("width"), f"{label}.fields[{idx}].width")
        if not (0 <= fr < len(frames)) or not (0 <= off <= 7) or not (1 <= w <= 4) or off + w > 8:
            raise RomBuilderError(f"{label}.fields[{idx}]: invalid frame/offset/width")
        _req_int(fl.get("source"), f"{label}.fields[{idx}].source")
        kind = _req_str(fl.get("kind"), f"{label}.fields[{idx}].kind")
        if kind not in _VALID_FIELD_KINDS:
            raise RomBuilderError(f"{label}.fields[{idx}].kind {kind!r} invalid")
        _req_bool(fl.get("signed"), f"{label}.fields[{idx}].signed")


def _validate_group_list(raw: object, *, label: str) -> None:
    for idx, graw in enumerate(_req_list(raw, label)):
        grp = _req_map(graw, f"{label}[{idx}]")
        _req_str(grp.get("key"), f"{label}[{idx}].key")
        align = _req_int(grp.get("align", 4), f"{label}[{idx}].align")
        if align <= 0:
            raise RomBuilderError(f"{label}[{idx}].align must be positive")
        units = _req_list(grp.get("units"), f"{label}[{idx}].units")
        if not units:
            raise RomBuilderError(f"{label}[{idx}].units must not be empty")
        for uidx, uraw in enumerate(units):
            unit = _req_map(uraw, f"{label}[{idx}].units[{uidx}]")
            _req_str(unit.get("key"), f"{label}[{idx}].units[{uidx}].key")
            size = _req_int(unit.get("size"), f"{label}[{idx}].units[{uidx}].size")
            if size < 0:
                raise RomBuilderError(f"{label}[{idx}].units[{uidx}].size must be >= 0")


def _validate_build_spec_maps(spec: Mapping[str, Any], label: str) -> None:
    for key in ("flash_groups", "ram_groups"):
        by_feat = _req_map(spec.get(key), f"{label}.{key}")
        for fid, groups in by_feat.items():
            _validate_group_list(groups, label=f"{label}.{key}[{fid}]")
    for key in ("mspe_flash_groups", "mspe_ram_groups"):
        _validate_group_list(spec.get(key, []), label=f"{label}.{key}")
    for key in ("templates", "chain_participants", "static_hooks", "data_sections"):
        by_feat = _req_map(spec.get(key), f"{label}.{key}")
        for fid, items in by_feat.items():
            _req_list(items, f"{label}.{key}[{fid}]")
    for key in ("base_symbols", "mscf_stock_targets", "telemetry_sources"):
        sym_map = _req_map(spec.get(key), f"{label}.{key}")
        for skey, sval in sym_map.items():
            _req_str(skey, f"{label}.{key} key")
            _req_int(sval, f"{label}.{key}[{skey}]")
    _req_map(spec.get("unit_symbol_aliases"), f"{label}.unit_symbol_aliases")
    _req_map(spec.get("chain_hook_addresses"), f"{label}.chain_hook_addresses")
    _req_map(spec.get("chain_hook_stocks"), f"{label}.chain_hook_stocks")
    _req_list(spec.get("map_families"), f"{label}.map_families")


def _validate_extra_hooks(spec: Mapping[str, Any], label: str) -> None:
    extra_hook_keys: set[str] = set()
    if "extra_hook_stocks" in spec:
        hmap = _req_map(spec["extra_hook_stocks"], f"{label}.extra_hook_stocks")
        for haddr, hhex in hmap.items():
            _req_str(haddr, f"{label}.extra_hook_stocks key")
            _req_hex(hhex, f"{label}.extra_hook_stocks[{haddr}]")
            extra_hook_keys.add(haddr)
    if "extra_hook_kinds" in spec:
        kmap = _req_map(spec["extra_hook_kinds"], f"{label}.extra_hook_kinds")
        for haddr, kind in kmap.items():
            _req_str(haddr, f"{label}.extra_hook_kinds key")
            if haddr not in extra_hook_keys:
                raise RomBuilderError(
                    f"{label}.extra_hook_kinds[{haddr}] missing from extra_hook_stocks"
                )
            if not isinstance(kind, str) or kind not in VALID_HOOK_KINDS:
                raise RomBuilderError(
                    f"{label}.extra_hook_kinds[{haddr}] invalid hook kind {kind!r}"
                )


def _validate_build_spec_optional(spec: Mapping[str, Any], label: str) -> None:
    if "fused_hooks_from_callsites" in spec:
        _req_bool(spec["fused_hooks_from_callsites"], f"{label}.fused_hooks_from_callsites")
    if "lt_scalar_table_hex" in spec:
        _req_hex(spec["lt_scalar_table_hex"], f"{label}.lt_scalar_table_hex", exact_bytes=128)
    if "bit_moves" in spec:
        for idx, bm in enumerate(_req_list(spec["bit_moves"], f"{label}.bit_moves")):
            _req_hex(bm, f"{label}.bit_moves[{idx}]", exact_bytes=4)
    if "lc_eff_curve" in spec:
        lc = _req_map(spec["lc_eff_curve"], f"{label}.lc_eff_curve")
        _req_int(lc.get("axis_addr"), f"{label}.lc_eff_curve.axis_addr")
        _req_int(lc.get("table_addr"), f"{label}.lc_eff_curve.table_addr")
        if _req_int(lc.get("points"), f"{label}.lc_eff_curve.points") != 16:
            raise RomBuilderError(f"{label}.lc_eff_curve.points must be 16")
    _validate_extra_hooks(spec, label)


def validate_build_spec(raw: object, *, label: str) -> None:
    """Validate declarative Layer-0 ``build_spec`` inside a ready shard's ``runtime_spec``."""
    spec = _req_map(raw, label)
    _req_bool(spec.get("supports_mspe"), f"{label}.supports_mspe")
    _req_bool(spec.get("live_tuning_standalone_can"), f"{label}.live_tuning_standalone_can")
    _req_bool(spec.get("use_cold_pr"), f"{label}.use_cold_pr")
    _req_bool(spec.get("is_vq37"), f"{label}.is_vq37")
    base_can = _req_int(spec.get("default_base_can_id"), f"{label}.default_base_can_id")
    if not (0x001 <= base_can <= 0x6F0):
        raise RomBuilderError(f"{label}.default_base_can_id out of range ({base_can:#x})")
    ram_bounds = _req_list(spec.get("ram_bounds"), f"{label}.ram_bounds")
    if (
        len(ram_bounds) != 2
        or type(ram_bounds[0]) is not int
        or type(ram_bounds[1]) is not int
        or ram_bounds[1] <= ram_bounds[0]
    ):
        raise RomBuilderError(f"{label}.ram_bounds must be [lo, hi] with hi > lo")
    _validate_build_spec_maps(spec, label)
    _validate_build_spec_optional(spec, label)


def validate_runtime_spec(raw: object, *, label: str) -> None:
    """Validate optional ``runtime_spec`` mapping on a layout shard."""
    rspec = _req_map(raw, label)
    if (
        "live_tuning_standalone_can" in rspec
        and type(rspec["live_tuning_standalone_can"]) is not bool
    ):
        raise RomBuilderError(f"{label}.live_tuning_standalone_can must be a boolean")
    if "build_spec" in rspec:
        validate_build_spec(rspec["build_spec"], label=f"{label}.build_spec")


def validate_window_list(raw: object, *, label: str) -> None:
    """Validate list of ``{name, start, end}`` memory window descriptors."""
    wins = _req_list(raw, label)
    for idx, item in enumerate(wins):
        win = _req_map(item, f"{label}[{idx}]")
        _req_str(win.get("name"), f"{label}[{idx}].name")
        start = _req_int(win.get("start"), f"{label}[{idx}].start")
        end = _req_int(win.get("end"), f"{label}[{idx}].end")
        if end <= start:
            raise RomBuilderError(f"{label}[{idx}]: window end {end:#x} <= start {start:#x}")


def validate_hcan1_mailbox_table(raw: object, *, label: str) -> None:
    """Validate ``hcan1_mailbox_table`` descriptor."""
    mb = _req_map(raw, label)
    start = _req_int(mb.get("mailbox_table_start"), f"{label}.mailbox_table_start")
    count = _req_int(mb.get("mailbox_record_count"), f"{label}.mailbox_record_count")
    if start < 0 or count <= 0:
        raise RomBuilderError(f"{label}: invalid mailbox table ({start:#x}, count={count})")
    tx_types = _req_list(mb.get("valid_tx_types"), f"{label}.valid_tx_types")
    if not tx_types or any(type(t) is not int for t in tx_types):
        raise RomBuilderError(f"{label}.valid_tx_types must be a non-empty list of integers")
    if type(mb.get("off_table_mb31_available")) is not bool:
        raise RomBuilderError(f"{label}.off_table_mb31_available must be a boolean")
    _req_str(mb.get("driver_generation"), f"{label}.driver_generation")


def decode_overlay_map_slot(
    raw_slot: object,
    *,
    label: str = "map_slot",
) -> dict[str, Any]:
    """Decode pipe-delimited string, compact list, or dict ``map_slot``."""
    if isinstance(raw_slot, (str, list)):
        parts: list[Any] = raw_slot.split("|") if isinstance(raw_slot, str) else raw_slot
        if len(parts) not in (5, 6):
            raise RomBuilderError(f"{label}: compact map_slot must have 5 or 6 items")
        tid = _req_str(parts[0], f"{label}[0].id")
        name = _req_str(parts[1], f"{label}[1].name")
        base_id = _req_str(parts[2], f"{label}[2].compare_base_table_id")
        sec_id = _req_str(parts[3], f"{label}[3].section_id")
        if isinstance(raw_slot, str):
            raw_off = _req_str(parts[4], f"{label}[4].offset")
            try:
                off = int(raw_off, 16)
            except ValueError as exc:
                raise RomBuilderError(f"{label}[4].offset: invalid hex {raw_off!r}") from exc
        else:
            off = _req_int(parts[4], f"{label}[4].offset")
        feat_id = (
            _req_str(parts[5], f"{label}[5].feature_id") if len(parts) == 6 else "map_switching"
        )
    else:
        slot = _req_map(raw_slot, label)
        if "address" in slot:
            raise RomBuilderError(
                f"{label}: map_slot {slot.get('id')!r} must be address-independent"
            )
        tid = _req_str(slot.get("id"), f"{label}.id")
        name = _req_str(slot.get("name"), f"{label}.name")
        base_id = _req_str(slot.get("compare_base_table_id"), f"{label}.compare_base_table_id")
        sec_id = _req_str(slot.get("section_id"), f"{label}.section_id")
        off = _req_int(slot.get("offset"), f"{label}.offset")
        feat_id = _req_str(slot.get("feature_id", "map_switching"), f"{label}.feature_id")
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
