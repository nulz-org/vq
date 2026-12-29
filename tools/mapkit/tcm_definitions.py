"""Project native ``kb/`` TCM calibrations (``JK04C`` / ``JK04D``) into ``defs/rom-defs/``.

Reads authoritative ``jk04c`` symbol addresses and geometry through ``kb.api``,
validates every table/axis/switch extent against each registered stock image
(``1JK04C-20261227-stock.bin``, ``1JK04D-20261229-stock.bin``), enforces
``COBB0202`` vs ``DAC14933`` partition boundaries and KB size parity for
``tools/romviz/``, and emits ``nulz studio`` compatible JSON ROM entries bound
to ``checksum_module = "bosch-mpc555"`` (with exact-code sibling deduplication
into ``defs/rom-defs/jk04c.romdef.json``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from romcore import bosch_gs19_codecs as bosch_codecs
from romcore import rom as romkit

from kb import api as kb_api
from tools.mapkit import (
    calibrator_descriptions,
    editor_ranges,
    stock_calibrations,
)
from tools.mapkit.build_rom_defs_tables import (
    _build_scaling,
    _build_static_axis,
    _normalize_category,
)
from tools.mapkit.tcm_jk04c_specs import build_jk04c_table_specs
from tools.mapkit.tcm_jk04c_types import (
    JK04C_COBB_CAL_RANGES,
    JK04C_DAC_CAL_RANGES,
    JK04C_WRITABLE_RANGES,
    AxisSpec,
    Desc2DAxisSpec,
    RomAxisSpec,
    ScalingSpec,
    StaticAxisSpec,
    SynchroRevVssAxisSpec,
    TcmTableSpec,
)

if TYPE_CHECKING:
    from collections.abc import Mapping


@dataclass(frozen=True)
class _TcmTargetSpec:
    """Identity metadata for one registered ``mpc555_jk04c`` TCM stock target."""

    xmlid: str
    ecu_id: str
    internal_id_string: str
    case_id: str = "1270H00242"
    make: str = "Nissan"
    model: str = "Skyline"
    submodel: str = "250GT FOUR (NV36) 5AT TCM"
    market: str = "JDM"
    transmission: str = "5AT"


_TCM_TARGET_SPECS: Mapping[str, _TcmTargetSpec] = {
    "JK04C": _TcmTargetSpec(
        xmlid="JK04C",
        ecu_id="31000-JK04C",
        internal_id_string="JK04CRX2339",
    ),
    "JK04D": _TcmTargetSpec(
        xmlid="JK04D",
        ecu_id="31000-JK04D",
        internal_id_string="JK04DRX2502",
    ),
}

TCM_REGISTERED_TARGETS: tuple[str, ...] = tuple(_TCM_TARGET_SPECS)

_JK04C_INTERNAL_ID_ADDR = 0x054EC8
_JK04C_FILE_SIZE = 0x70000
_JK04C_CHECKSUM_MODULE = "bosch-mpc555"


def _load_jk04c_kb_geometry() -> dict[str, tuple[str, int, int]]:
    """Return ``kb_symbol -> (kind, address, byte_size)`` across ``tbl``, ``axis``, ``const``."""
    model = kb_api.compiled_model()
    geometry: dict[str, tuple[str, int, int]] = {}
    for key, symbol in sorted(model.symbols.items(), key=lambda pair: pair[0].address):
        if key.layout != "jk04c" or key.kind not in ("tbl", "axis", "const"):
            continue
        if symbol.meaning is None or symbol.meaning.name is None:
            continue
        storage = symbol.value("storage")
        if not isinstance(storage, str) or storage not in editor_ranges.STORAGE_BYTES:
            continue
        unit = editor_ranges.STORAGE_BYTES[storage]
        if key.kind == "tbl":
            cols = symbol.value("cols")
            if cols is None:
                continue
            rows = symbol.value("rows")
            count = int(cols) * (int(rows) if rows is not None else 1)
        elif key.kind == "axis":
            points = symbol.value("points")
            if points is None:
                continue
            count = int(points)
        else:
            raw_count = symbol.value("count")
            count = int(raw_count) if raw_count is not None else 1
        geometry[symbol.meaning.name] = (key.kind, int(symbol.address), unit * count)
    return geometry


def _partition_ranges(partition: str) -> tuple[tuple[int, int], ...]:
    if partition == "COBB0202":
        return JK04C_COBB_CAL_RANGES
    if partition == "DAC14933":
        return JK04C_DAC_CAL_RANGES
    raise ValueError(f"unsupported JK04C partition {partition!r}")


def _require_in_partition(address: int, size: int, partition: str, label: str) -> None:
    ranges = _partition_ranges(partition)
    if not editor_ranges.contains(ranges, address, size):
        raise ValueError(
            f"JK04C: {label} at 0x{address:06X} ({size} B) is outside {partition} calibration spans"
        )


def _resolve_desc2d(
    rom_data: bytes,
    by_name: Mapping[str, Mapping[str, Any]],
    desc_ref: str,
) -> bosch_codecs.Desc2DMapU16:
    if "#" in desc_ref:
        sym_name, idx_text = desc_ref.split("#", 1)
        slot_index = int(idx_text)
    else:
        sym_name, slot_index = desc_ref, 0
    if sym_name not in by_name:
        raise KeyError(f"JK04C: missing KB Desc2D symbol {sym_name!r}")
    desc_addr = int(by_name[sym_name]["address"]) + slot_index * 16
    return bosch_codecs.decode_desc2d_u16(rom_data, desc_addr)


def _serialize_scaling(spec: ScalingSpec) -> dict[str, Any]:
    return _build_scaling(
        spec.units,
        spec.expression,
        spec.to_raw,
        "code",
        spec.fmt,
        spec.fine,
        spec.coarse,
    )


def _build_axis(
    axis_spec: AxisSpec | None,
    *,
    partition: str,
    rom_data: bytes,
    by_name: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any] | None:
    if axis_spec is None:
        return None
    if isinstance(axis_spec, StaticAxisSpec):
        return _build_static_axis(
            axis_spec.values,
            axis_spec.name,
            units=axis_spec.units,
            strict_descriptions=True,
        )
    if isinstance(axis_spec, SynchroRevVssAxisSpec):
        sym = by_name.get(axis_spec.kb_symbol)
        if sym is None:
            raise KeyError(f"JK04C: missing KB symbol {axis_spec.kb_symbol!r}")
        base = int(sym["address"]) + axis_spec.slice_offset
        vss_values = [float(b) for b in rom_data[base : base + axis_spec.length]]
        return _build_static_axis(
            vss_values,
            axis_spec.name,
            units=axis_spec.units,
            strict_descriptions=True,
        )
    if isinstance(axis_spec, Desc2DAxisSpec):
        desc = _resolve_desc2d(rom_data, by_name, axis_spec.desc_kb_symbol)
        if axis_spec.axis_slot == "x":
            axis_addr, axis_len = desc.px, len(desc.x_axis)
        elif axis_spec.axis_slot == "y":
            axis_addr, axis_len = desc.py, len(desc.y_axis)
        else:
            raise ValueError(f"invalid Desc2DAxisSpec slot {axis_spec.axis_slot!r}")
        _require_in_partition(axis_addr, axis_len * 2, partition, f"axis {axis_spec.name}")
        return {
            "kind": "rom",
            "name": axis_spec.name,
            "description": calibrator_descriptions.axis_description(axis_spec.name, strict=True),
            "address": axis_addr,
            "storage_type": "uint16",
            "endian": "big",
            "length": axis_len,
            "scaling": _serialize_scaling(axis_spec.scaling),
            "static_values": None,
            "logparam": None,
            "channel_key": None,
        }
    sym = by_name.get(axis_spec.kb_symbol)
    if sym is None:
        raise KeyError(f"JK04C: missing KB axis symbol {axis_spec.kb_symbol!r}")
    axis_addr = int(sym["address"]) + axis_spec.byte_offset
    axis_size = editor_ranges.STORAGE_BYTES[axis_spec.storage_type] * axis_spec.length
    _require_in_partition(axis_addr, axis_size, partition, f"axis {axis_spec.name}")
    return {
        "kind": "rom",
        "name": axis_spec.name,
        "description": calibrator_descriptions.axis_description(axis_spec.name, strict=True),
        "address": axis_addr,
        "storage_type": axis_spec.storage_type,
        "endian": "big",
        "length": axis_spec.length,
        "scaling": _serialize_scaling(axis_spec.scaling),
        "static_values": None,
        "logparam": None,
        "channel_key": None,
    }


def _validate_switch_bindings(spec: TcmTableSpec, address: int, rom_data: bytes) -> None:
    if not spec.switch_states:
        raise ValueError(f"JK04C: switch {spec.name!r} has no states")
    if spec.storage_type != "bloblist":
        expected_len = editor_ranges.STORAGE_BYTES[spec.storage_type] * spec.size_x * spec.size_y
        for st in spec.switch_states:
            state_len = len(bytes.fromhex(st.data_hex))
            if state_len != expected_len:
                raise ValueError(
                    f"JK04C: switch {spec.name!r} state {st.name!r} length {state_len} B != "
                    f"{spec.storage_type} ({spec.size_x}x{spec.size_y} = {expected_len} B)"
                )
    first_state = bytes.fromhex(spec.switch_states[0].data_hex)
    stock_bytes = rom_data[address : address + len(first_state)]
    if stock_bytes != first_state:
        raise ValueError(
            f"JK04C: switch {spec.name!r} stock bytes {stock_bytes.hex()} != "
            f"first state {first_state.hex()}"
        )


def _validate_stock_bindings(
    spec: TcmTableSpec,
    sym_addr: int,
    address: int,
    rom_data: bytes,
    by_name: Mapping[str, Mapping[str, Any]],
) -> None:
    if spec.kl_u16_validate:
        curve, _end = bosch_codecs.decode_kl_u16(rom_data, sym_addr)
        if len(curve.x) != spec.size_x:
            raise ValueError(
                f"JK04C: kl_u16 {spec.kb_symbol} has n={len(curve.x)} != spec size_x={spec.size_x}"
            )
        expected_y_offset = 2 + 2 * len(curve.x)
        if spec.byte_offset != expected_y_offset:
            raise ValueError(
                f"JK04C: kl_u16 {spec.kb_symbol} byte_offset={spec.byte_offset} "
                f"!= {expected_y_offset}"
            )
    if spec.desc2d_kb_symbol is not None:
        desc = _resolve_desc2d(rom_data, by_name, spec.desc2d_kb_symbol)
        if desc.pz != address:
            raise ValueError(
                f"JK04C: Desc2D {spec.desc2d_kb_symbol} pz=0x{desc.pz:06X} "
                f"!= {spec.kb_symbol} 0x{address:06X}"
            )
        if (len(desc.y_axis), len(desc.x_axis)) != (spec.size_x, spec.size_y):
            raise ValueError(
                f"JK04C: Desc2D {spec.desc2d_kb_symbol} dims "
                f"({len(desc.y_axis)}, {len(desc.x_axis)}) != spec ({spec.size_x}, {spec.size_y})"
            )
    if spec.table_type == "Switch":
        _validate_switch_bindings(spec, address, rom_data)


def _table_byte_size(table: Mapping[str, Any]) -> int:
    if table["type"] == "Switch":
        return max(len(bytes.fromhex(st["data_hex"])) for st in table["states"])
    return (
        editor_ranges.STORAGE_BYTES[str(table["storage_type"])]
        * int(table["size_x"])
        * int(table["size_y"])
    )


def _check_kb_span_isolation(
    label: str,
    addr: int,
    size: int,
    owner_kb_symbol: str | None,
    kb_geometry: Mapping[str, tuple[str, int, int]],
) -> None:
    end = addr + size
    for kb_name, (kb_kind, kb_addr, kb_size) in kb_geometry.items():
        if kb_name == owner_kb_symbol:
            continue
        kb_end = kb_addr + kb_size
        if addr < kb_end and kb_addr < end:
            raise ValueError(
                f"JK04C: {label} (0x{addr:06X}..0x{end:06X}) overlaps KB {kb_kind} "
                f"{kb_name!r} (0x{kb_addr:06X}..0x{kb_end:06X})"
            )


def _verify_axis_kb_parity(
    spec: TcmTableSpec,
    table: Mapping[str, Any],
    kb_geometry: Mapping[str, tuple[str, int, int]],
    kb_by_addr: Mapping[int, tuple[str, str, int]],
) -> None:
    for axis_key, axis_spec in (("x_axis", spec.x_axis), ("y_axis", spec.y_axis)):
        ax = table.get(axis_key)
        if not ax or ax.get("kind") != "rom" or ax.get("address") is None:
            continue
        ax_addr = int(ax["address"])
        ax_size = editor_ranges.STORAGE_BYTES[str(ax["storage_type"])] * int(ax["length"])
        owner_kb: str | None = None
        if isinstance(axis_spec, RomAxisSpec):
            owner_kb = axis_spec.kb_symbol
            kb_info = kb_geometry.get(owner_kb)
            if kb_info is not None:
                kb_kind, kb_addr, kb_size = kb_info
                if axis_spec.byte_offset == 0 and ax_size != kb_size:
                    raise ValueError(
                        f"JK04C: axis {ax['name']!r} size {ax_size} B != KB {kb_kind} "
                        f"{owner_kb!r} size {kb_size} B at 0x{ax_addr:06X}"
                    )
                if axis_spec.byte_offset > 0 and not (
                    kb_addr <= ax_addr and ax_addr + ax_size <= kb_addr + kb_size
                ):
                    raise ValueError(
                        f"JK04C: axis {ax['name']!r} "
                        f"(0x{ax_addr:06X}..0x{ax_addr + ax_size:06X}) "
                        f"exceeds KB {kb_kind} {owner_kb!r} "
                        f"(0x{kb_addr:06X}..0x{kb_addr + kb_size:06X})"
                    )
        elif isinstance(axis_spec, Desc2DAxisSpec):
            kb_hit = kb_by_addr.get(ax_addr)
            if kb_hit is not None:
                owner_kb, kb_kind, kb_size = kb_hit
                if ax_size != kb_size:
                    raise ValueError(
                        f"JK04C: axis {ax['name']!r} size {ax_size} B != KB {kb_kind} "
                        f"{owner_kb!r} size {kb_size} B at 0x{ax_addr:06X}"
                    )
        _check_kb_span_isolation(f"axis {ax['name']!r}", ax_addr, ax_size, owner_kb, kb_geometry)


def _verify_kb_geometry_parity(
    spec_entries: list[tuple[TcmTableSpec, dict[str, Any]]],
    kb_geometry: Mapping[str, tuple[str, int, int]],
) -> None:
    """Guarantee exact KB size parity across ``tbl``/``axis``/``const`` and zero overlaps."""
    kb_by_addr: dict[int, tuple[str, str, int]] = {
        kb_addr: (kb_name, kb_kind, kb_size)
        for kb_name, (kb_kind, kb_addr, kb_size) in kb_geometry.items()
    }
    body_spans: list[tuple[int, int, str]] = []
    for spec, table in spec_entries:
        name = str(table["name"])
        addr = table.get("address")
        if not isinstance(addr, int):
            raise TypeError(f"JK04C: table {name!r} has non-integer address {addr!r}")
        size = _table_byte_size(table)
        hit = stock_calibrations.span_overlaps(body_spans, addr, addr + size)
        if hit is not None:
            raise ValueError(
                f"JK04C: table {name!r} (0x{addr:06X}..0x{addr + size:06X}) overlaps {hit}"
            )
        body_spans.append((addr, addr + size, name))

        kb_info = kb_geometry.get(spec.kb_symbol)
        if kb_info is not None:
            kb_kind, kb_addr, kb_size = kb_info
            if spec.byte_offset == 0 and size != kb_size:
                raise ValueError(
                    f"JK04C: table {name!r} size {size} B != KB {kb_kind} "
                    f"{spec.kb_symbol!r} size {kb_size} B at 0x{addr:06X}"
                )
            if spec.byte_offset > 0 and not (kb_addr <= addr and addr + size <= kb_addr + kb_size):
                raise ValueError(
                    f"JK04C: table {name!r} (0x{addr:06X}..0x{addr + size:06X}) "
                    f"exceeds KB {kb_kind} {spec.kb_symbol!r} "
                    f"(0x{kb_addr:06X}..0x{kb_addr + kb_size:06X})"
                )
        _check_kb_span_isolation(f"table {name!r}", addr, size, spec.kb_symbol, kb_geometry)
        _verify_axis_kb_parity(spec, table, kb_geometry, kb_by_addr)


def _load_validated_tcm_image(rom_name: str) -> tuple[_TcmTargetSpec, bytes]:
    target = _TCM_TARGET_SPECS.get(rom_name)
    if target is None:
        raise KeyError(f"unsupported TCM target {rom_name!r}")
    rom_data = romkit.load(target.xmlid).data
    if len(rom_data) != _JK04C_FILE_SIZE:
        raise ValueError(f"{target.xmlid} stock image size {len(rom_data)} != {_JK04C_FILE_SIZE}")
    actual_id = rom_data[
        _JK04C_INTERNAL_ID_ADDR : _JK04C_INTERNAL_ID_ADDR + len(target.internal_id_string)
    ]
    if actual_id != target.internal_id_string.encode("ascii"):
        raise ValueError(
            f"{target.xmlid} internal ID mismatch at 0x{_JK04C_INTERNAL_ID_ADDR:06X}: "
            f"{actual_id!r} != {target.internal_id_string!r}"
        )
    return target, rom_data


def build_tcm_rom_entry(rom_name: str) -> dict[str, Any]:
    """Build and validate the JSON ROM definition entry for a registered ``jk04c`` TCM ROM."""
    target, rom_data = _load_validated_tcm_image(rom_name)

    kb_symbols = kb_api.layout_symbols("jk04c", kinds=("tbl", "axis", "const"))
    by_name: dict[str, Mapping[str, Any]] = {str(sym["name"]): sym for sym in kb_symbols.values()}
    kb_geometry = _load_jk04c_kb_geometry()

    seen_ids: set[str] = set()

    def _next_id(address: int, name: str) -> str:
        base_id = f"0x{address:05X}:{name}"
        table_id = base_id
        suffix = 2
        while table_id in seen_ids:
            table_id = f"{base_id}#{suffix}"
            suffix += 1
        seen_ids.add(table_id)
        return table_id

    spec_entries: list[tuple[TcmTableSpec, dict[str, Any]]] = []
    for spec in build_jk04c_table_specs():
        sym = by_name.get(spec.kb_symbol)
        if sym is None:
            raise KeyError(f"{target.xmlid}: missing KB symbol {spec.kb_symbol!r}")
        address = int(sym["address"]) + spec.byte_offset
        if spec.table_type == "Switch":
            byte_len = max(len(bytes.fromhex(st.data_hex)) for st in spec.switch_states)
        else:
            byte_len = editor_ranges.STORAGE_BYTES[spec.storage_type] * spec.size_x * spec.size_y
        _require_in_partition(address, byte_len, spec.partition, spec.name)
        _validate_stock_bindings(spec, int(sym["address"]), address, rom_data, by_name)

        if spec.table_type == "Switch":
            desc = calibrator_descriptions.switch_description(
                spec.name, target_rom=target.xmlid, strict=True
            )
            entry: dict[str, Any] = {
                "id": _next_id(address, spec.name),
                "type": "Switch",
                "name": spec.name,
                "category": _normalize_category(spec.category),
                "description": desc,
                "address": address,
                "storage_type": spec.storage_type,
                "endian": "big",
                "size_x": 1,
                "size_y": 1,
                "bit_mask": None,
                "scaling": None,
                "x_axis": None,
                "y_axis": None,
                "states": [{"name": st.name, "data_hex": st.data_hex} for st in spec.switch_states],
                "bits": None,
            }
        else:
            if spec.scaling is None:
                raise ValueError(f"{target.xmlid}: table {spec.name!r} missing scaling")
            desc = calibrator_descriptions.table_description(spec.name, strict=True)
            x_axis = _build_axis(
                spec.x_axis, partition=spec.partition, rom_data=rom_data, by_name=by_name
            )
            y_axis = _build_axis(
                spec.y_axis, partition=spec.partition, rom_data=rom_data, by_name=by_name
            )
            entry = {
                "id": _next_id(address, spec.name),
                "type": spec.table_type,
                "name": spec.name,
                "category": _normalize_category(spec.category),
                "description": desc,
                "address": address,
                "storage_type": spec.storage_type,
                "endian": "big",
                "size_x": spec.size_x,
                "size_y": spec.size_y,
                "bit_mask": None,
                "scaling": _serialize_scaling(spec.scaling),
                "x_axis": x_axis,
                "y_axis": y_axis,
                "states": None,
                "bits": None,
            }
        spec_entries.append((spec, entry))

    _verify_kb_geometry_parity(spec_entries, kb_geometry)
    tables = [entry for _spec, entry in spec_entries]
    all_ids = frozenset(str(entry["id"]) for entry in tables)
    stock_calibrations.verify_rom_entry_invariants(target.xmlid, tables, stock_table_ids=all_ids)

    rom_entry: dict[str, Any] = {
        "rom_id": {
            "xmlid": target.xmlid,
            "internal_id_address": _JK04C_INTERNAL_ID_ADDR,
            "internal_id_string": target.internal_id_string,
            "ecu_id": target.ecu_id,
            "case_id": target.case_id,
            "make": target.make,
            "model": target.model,
            "submodel": target.submodel,
            "market": target.market,
            "transmission": target.transmission,
            "memmodel": "MPC555",
            "endian": "big",
            "file_size": _JK04C_FILE_SIZE,
            "checksum_module": _JK04C_CHECKSUM_MODULE,
        },
        "checksum_layout": None,
        "tables": tables,
    }
    editor_ranges.require_json_coverage(target.xmlid, rom_entry, JK04C_WRITABLE_RANGES)
    return rom_entry


def build_jk04c_rom_entry() -> dict[str, Any]:
    """Build and validate the JSON ROM definition entry for ``31000-JK04C`` TCM."""
    return build_tcm_rom_entry("JK04C")


def registered_target_internal_ids() -> dict[str, str]:
    """Return ``{xmlid: internal_id_string}`` for every registered TCM target."""
    return {name: spec.internal_id_string for name, spec in _TCM_TARGET_SPECS.items()}


def build_tcm_rom_entries() -> list[dict[str, Any]]:
    """Return all validated TCM ROM definition entries projected from native ``kb/``."""
    return [build_tcm_rom_entry(rom_name) for rom_name in TCM_REGISTERED_TARGETS]


__all__ = [
    "TCM_REGISTERED_TARGETS",
    "build_jk04c_rom_entry",
    "build_tcm_rom_entries",
    "build_tcm_rom_entry",
    "registered_target_internal_ids",
]
