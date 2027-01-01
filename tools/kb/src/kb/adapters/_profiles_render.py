"""Rendering and projection helpers for `kb.adapters.profiles`."""

from __future__ import annotations

import csv
import io
from typing import TYPE_CHECKING

from kb import repo, store
from kb.adapters import telemetry
from kb.adapters._profiles_core import (
    EVIDENCE,
    FEATURES,
    HCAN1_MAILBOX_TABLE_ORDER,
    MAP_TABLE_ORDER,
    PROFILES,
    RUNTIME_KEYS,
)
from kb.adapters._profiles_render_profile import (
    MAPPED,
    PREFIX,
    PROFILE_SYMBOLS,
    SCHEMA_VERSION,
    SPECIFIC,
    UNSUPPORTED,
    _bytes,
    _chains,
    _field_source,
    _held,
    _profile,
    _record_word,
    _stocks,
    _targets,
    _unhexed,
    profiles_document,
    telemetry_unsupported,
)
from kb.adapters._profiles_render_rows import (
    _map_domain,
    _origin,
    _row,
    _symbol_row,
    _text,
    _to,
    correspondence_rows,
    row_item,
)
from kb.repo import KbError

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence
    from pathlib import Path

    from kb.model import Model

__all__ = [
    "BLOCK",
    "CSV_FIELDS",
    "DOMAIN_ORDER",
    "HEADER",
    "KEY_TABLES",
    "LINE",
    "LIST_NUMBER_FORMAT",
    "MAPPED",
    "NUMBER_FORMAT",
    "PREFIX",
    "PROFILE_SYMBOLS",
    "SCALAR_ORDER",
    "SCHEMA_VERSION",
    "SORTED",
    "SPECIFIC",
    "STORAGE_ORDER",
    "TABLE_ORDER",
    "UNSUPPORTED",
    "WINDOW_KEY_ORDER",
    "WINDOW_LIST_ORDER",
    "_assignment",
    "_bytes",
    "_chains",
    "_field_source",
    "_held",
    "_known",
    "_map_domain",
    "_number",
    "_origin",
    "_profile",
    "_record_word",
    "_row",
    "_stocks",
    "_symbol_row",
    "_table",
    "_targets",
    "_text",
    "_to",
    "_unhexed",
    "address_profiles",
    "correspondence_rows",
    "profiles_document",
    "render_correspondence",
    "render_profiles",
    "render_registries",
    "row_item",
    "telemetry_fields",
    "telemetry_unsupported",
]

HEADER = (
    "# Exact stock-address and runtime-allocation profiles keyed by code layout.\n"
    "#\n"
    "# JK08A (layout 7mfk) is an explicit coordinate source for the existing\n"
    "# runtime layouts. It is not a default ROM selector. Each [layout.<id>]\n"
    "# entry states its canonical ROM, member ROMs, orthogonal archetype\n"
    "# attributes, HCAN1 mailbox table geometry, and explicit stock addresses.\n"
)
# Keys of a layout profile in the order of the file: the scalars, then the tables.
SCALAR_ORDER = (
    "family",
    "canonical_rom",
    "roms",
    "layout_source",
    "mcu",
    "cvtc_model",
    "ignition_coordinator",
    "interp_model",
    "telemetry_completion",
    "sh7059_ram_test_audited",
    "rom_size",
    "header_anchor_addr",
    "free_rom_start",
    "free_rom_end",
    "injected_rom_start",
    "injected_rom_end",
    "injected_can_rom_start",
    "injected_can_rom_end",
    "free_ram_start",
    "free_ram_end",
    "injected_ram_start",
    "injected_ram_end",
    "telemetry_unavailable",
    "telemetry_zero_source",
)
WINDOW_LIST_ORDER = ("free_rom_windows", "free_ram_windows")
WINDOW_KEY_ORDER = ("name", "start", "end", "verified", "is_tail", "exclusions")
TABLE_ORDER = (
    "hcan1_mailbox_table",
    "capabilities",
    "map_families",
    "map_hooks",
    "map_symbols",
    "rolling_hooks",
    "rolling_diagnostics",
    "rolling_symbols",
    "can_hooks",
    "can_symbols",
    "telemetry_sources",
    "extra_cvtc_storage",
    "ignition_state_storage",
    "ignition_unreferenced_routine",
    "cruise_free",
    "eeprom_persistence",
    "evidence",
)
# Tables whose keys sort by name; the storage tables keep the order of their keys.
KEY_TABLES = (
    "map_families",
    "map_hooks",
    "map_symbols",
    "rolling_hooks",
    "rolling_symbols",
    "can_hooks",
    "can_symbols",
)
STORAGE_ORDER = ("adapter_start", "adapter_end", "pointer_table", "copies", "start", "end")
# Numbers that are no 32-bit words; a negative delta is decimal, since TOML
# has no signed hexadecimal integers.
NUMBER_FORMAT = {
    "rom_size": "0x{:X}",
    "feedback_payload_offset": "0x{:X}",
    "mailbox_mask": "0x{:04X}",
    "mailbox_index": "{}",
    "mailbox_record_count": "{}",
    "brake_mask": "0x{:02X}",
    "port_ready_mask": "0x{:02X}",
    "hcan1_init_mask": "0x{:02X}",
    "rx_new_frame_mask": "0x{:02X}",
    "mil_mask": "0x{:02X}",
    "ig_on_mask": "0x{:02X}",
    "start_mask": "0x{:02X}",
    "shutdown_req_mask": "0x{:02X}",
    "vbat_min_raw": "0x{:02X}",
    "page_a_address": "0x{:04X}",
    "page_b_address": "0x{:04X}",
    "pcdr_cs_mask": "0x{:04X}",
    "pldr_ig_mask": "0x{:04X}",
    "acquire_entry_word": "0x{:04X}",
    "release_entry_word": "0x{:04X}",
}
LIST_NUMBER_FORMAT = {
    "valid_tx_types": "0x{:02X}",
}
# Lists of names that sort by name.
SORTED = ("roms", "telemetry_unavailable")
LINE = 79
CSV_FIELDS = ("domain", "key", "source", "target", "stock", "variant", "status", "evidence")
# Domains in the order of their blocks; `map_native` rows share the block of `map`.
DOMAIN_ORDER = (
    "allocation",
    "map",
    "map_hook",
    "map_symbol",
    "rolling_hook",
    "rolling_symbol",
    "can_hook",
    "can_symbol",
    "telemetry",
    "capability",
)
BLOCK = {"map_native": "map"}


def telemetry_fields(model: Model) -> list[str]:
    """The `ecu_ram` fields of the CAN telemetry profile in its order: the
    stream fields, then the fields of each context."""
    return [
        entity.slug for entity in telemetry.fields(model) if entity.props.get("origin") == "ecu_ram"
    ]


def _render_layout_profile(
    layout_id: str,
    profile: Mapping[str, object],
    fields: Sequence[str],
) -> list[str]:
    _known(profile, (*SCALAR_ORDER, *WINDOW_LIST_ORDER, *TABLE_ORDER), f"layout.{layout_id}")
    lines = [f"[layout.{layout_id}]"]
    for key in SCALAR_ORDER:
        if key in profile:
            value = profile[key]
            rendered = sorted(value) if key in SORTED and isinstance(value, list) else value
            lines += _assignment(key, rendered)
    blocks: list[str] = ["\n".join(lines)]
    for window_list in WINDOW_LIST_ORDER:
        entries = profile.get(window_list)
        if isinstance(entries, list):
            blocks.extend(_window_blocks(f"layout.{layout_id}.{window_list}", entries))
    for table in TABLE_ORDER:
        table_value = profile.get(table)
        if isinstance(table_value, dict):
            blocks.extend(_table(f"layout.{layout_id}.{table}", table, table_value, fields))
    return blocks


def render_profiles(document: Mapping[str, object], fields: Sequence[str]) -> str:
    """The text of `patches/rom-address-profiles.toml` from its document: the
    layout entries sorted by layout id, the scalars and tables of each layout
    in the order of the file, the keys of a symbol or hook table and the
    unavailable fields by name, the diagnostics by DID number, and the
    telemetry sources in the order of `fields`."""
    blocks = [HEADER + f"\nschema_version = {document['schema_version']}"]
    raw_layouts = document.get("layout", {})
    layouts_map = raw_layouts if isinstance(raw_layouts, dict) else {}
    for layout_id in sorted(layouts_map):
        profile = layouts_map[layout_id]
        if isinstance(profile, dict):
            blocks += _render_layout_profile(layout_id, profile, fields)
    return "\n\n".join(blocks) + "\n"


def _window_exclusions_line(value: object, subject: str) -> str:
    if not isinstance(value, list):
        raise KbError(f"{subject}: expected list of [start, end]", code=3)
    pairs: list[str] = []
    for pair in value:
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in pair)
        ):
            raise KbError(f"{subject}: invalid range {pair!r}", code=3)
        pairs.append(f"[0x{pair[0]:08X}, 0x{pair[1]:08X}]")
    return f"exclusions = [{', '.join(pairs)}]"


def _window_blocks(header: str, entries: Sequence[object]) -> list[str]:
    found: list[str] = []
    for index, raw_entry in enumerate(entries):
        if not isinstance(raw_entry, dict):
            raise KbError(f"{header}[{index}]: expected table", code=3)
        entry = {str(k): v for k, v in raw_entry.items()}
        _known(entry, WINDOW_KEY_ORDER, f"{header}[{index}]")
        lines = [f"[[{header}]]"]
        for key in WINDOW_KEY_ORDER:
            if key not in entry:
                continue
            if key == "exclusions":
                lines.append(_window_exclusions_line(entry[key], f"{header}[{index}].exclusions"))
            else:
                lines += _assignment(key, entry[key])
        found.append("\n".join(lines))
    return found


def _storage_table(
    header: str,
    table: Mapping[str, object],
    fields: Sequence[str],
) -> list[str]:
    surfaces = sorted(key for key, value in table.items() if isinstance(value, dict))
    _known(table, (*STORAGE_ORDER, *surfaces), header)
    lines = [f"[{header}]"]
    for key in STORAGE_ORDER:
        if key in table:
            lines += _assignment(key, table[key])
    found: list[str] = ["\n".join(lines)]
    for surface in surfaces:
        nested = table[surface]
        if isinstance(nested, dict):
            found += _table(f"{header}.{surface}", "storage", nested, fields)
    return found


def _diagnostic_sort_key(table: Mapping[str, object], key: str) -> tuple[int, str]:
    value = table[key]
    first = value[0] if isinstance(value, list) and value and isinstance(value[0], int) else 0
    return first, key


def _table_order(
    header: str,
    name: str,
    table: Mapping[str, object],
    fields: Sequence[str],
) -> list[str]:
    if name == "capabilities":
        return [key for key in FEATURES if key in table]
    if name in KEY_TABLES:
        return sorted(table)
    if name == "rolling_diagnostics":
        return sorted(table, key=lambda key: _diagnostic_sort_key(table, key))
    fixed_orders: dict[str, Sequence[str]] = {
        "hcan1_mailbox_table": HCAN1_MAILBOX_TABLE_ORDER,
        "telemetry_sources": fields,
        "evidence": tuple(EVIDENCE),
        **MAP_TABLE_ORDER,
    }
    expected = fixed_orders[name]
    _known(table, expected, header)
    return [key for key in expected if key in table]


def _table(
    header: str,
    name: str,
    table: Mapping[str, object],
    fields: Sequence[str],
) -> list[str]:
    """The blocks of one table of a profile."""
    known_named = (
        name == "capabilities"
        or name in KEY_TABLES
        or name in ("hcan1_mailbox_table", "rolling_diagnostics", "telemetry_sources", "evidence")
        or name in MAP_TABLE_ORDER
    )
    if not known_named:
        return _storage_table(header, table, fields)
    order = _table_order(header, name, table, fields)
    lines = [f"[{header}]"]
    for key in order:
        value = table[key]
        if name == "rolling_diagnostics" and isinstance(value, list):
            did, pointer, target, width = value
            lines.append(f"{key} = [0x{did:04X}, 0x{pointer:08X}, 0x{target:08X}, {width}]")
        else:
            lines += _assignment(key, value)
    return ["\n".join(lines)]


def _assignment(key: str, value: object) -> list[str]:
    if isinstance(value, bool):
        return [f"{key} = {'true' if value else 'false'}"]
    if isinstance(value, str):
        return [f'{key} = "{store.escape(value)}"']
    if isinstance(value, int):
        return [f"{key} = {_number(key, value)}"]
    if isinstance(value, list):
        if all(isinstance(item, str) for item in value):
            items = [f'"{store.escape(item)}"' for item in value if isinstance(item, str)]
            inline = f"{key} = [{', '.join(items)}]"
            if len(inline) <= LINE:
                return [inline]
            return [f"{key} = [", *(f"    {item}," for item in items), "]"]
        if all(isinstance(item, int) and not isinstance(item, bool) for item in value):
            fmt = LIST_NUMBER_FORMAT.get(key, "0x{:08X}")
            rendered = ", ".join(fmt.format(item) for item in value if isinstance(item, int))
            return [f"{key} = [{rendered}]"]
    raise KbError(f"{key}: no rendering of {value!r}", code=3)


def _number(key: str, value: int) -> str:
    if value < 0:
        return str(value)
    return NUMBER_FORMAT.get(key, "0x{:08X}").format(value)


def _known(table: Mapping[str, object], order: Iterable[str], subject: str) -> None:
    unknown = sorted(set(table) - set(order))
    if unknown:
        raise KbError(f"{subject}: no rendering of {', '.join(unknown)}", code=3)


def render_correspondence(rows: Sequence[Mapping[str, str]], fields: Sequence[str]) -> str:
    """The text of a correspondence file from its rows: the blocks of the
    domains in order, the allocation rows in the order of the runtime keys,
    the telemetry rows in the order of `fields`, the capability rows in the
    order of the features, and the other rows by key and variant."""
    orders: dict[str, tuple[str, ...]] = {
        "allocation": RUNTIME_KEYS,
        "telemetry": tuple(fields),
        "capability": FEATURES,
    }

    def order(row: Mapping[str, str]) -> tuple[int, int | str, str]:
        domain = row["domain"]
        block = BLOCK.get(domain, domain)
        if block not in DOMAIN_ORDER:
            raise KbError(f"{domain}:{row['key']}: an unknown domain", code=3)
        if domain in orders:
            if row["key"] not in orders[domain]:
                raise KbError(f"{domain}:{row['key']}: an unknown key", code=3)
            return DOMAIN_ORDER.index(block), orders[domain].index(row["key"]), ""
        return DOMAIN_ORDER.index(block), row["key"], row["variant"]

    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(CSV_FIELDS)
    writer.writerows([row[field] for field in CSV_FIELDS] for row in sorted(rows, key=order))
    return out.getvalue()


def render_registries(model: Model) -> dict[str, str]:
    """{path: text} of the address profiles projection."""
    fields = telemetry_fields(model)
    targets = _targets(model)
    stocks = _stocks(model)
    return {
        PROFILES.as_posix(): render_profiles(
            profiles_document(model, fields, targets, stocks), fields
        )
    }


def _compiled_model(root: Path) -> Model:
    from kb import compile as kb_compile  # noqa: PLC0415

    return kb_compile.cached(root)


def address_profiles(root: Path = repo.ROOT) -> str:
    """The text of `patches/rom-address-profiles.toml` from the model."""
    return render_registries(_compiled_model(root))[PROFILES.as_posix()]
