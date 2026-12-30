"""Address-profile document projection helpers for `kb.adapters.profiles`."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from kb import match
from kb.adapters import layouts
from kb.adapters._profiles_core import (
    ADDRESS_KEYS,
    CAN_KEYS,
    CANONICAL,
    FEATURES,
    HCAN1_MAILBOX_TABLE_ADDRESS_KEYS,
    MAP_KEYS,
    MAP_TABLE_ADDRESS_KEYS,
    PROFILE_HOOKS,
    ROM_BYTES,
    RUNTIME,
    RUNTIME_KEYS,
    WINDOW_ADDRESS_KEYS,
)
from kb.model import SymbolKey
from kb.repo import KbError

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

    from kb.model import Meaning, Model, Symbol, Target
    from kb.repo import Layout

SCHEMA_VERSION = 4
# The prefix of the domains of the hook and symbol rows of each feature, and
# the hook and symbol tables of each feature in a profile.
PREFIX = {"map_switching": "map", "rolling_launch": "rolling", "can_telemetry": "can"}
PROFILE_SYMBOLS = {feature: f"{prefix}_symbols" for feature, prefix in PREFIX.items()}
MAPPED, SPECIFIC, UNSUPPORTED = "mapped", "target-specific", "unsupported"

ChainMap = dict[SymbolKey, list[tuple[str, str, dict[str, object]]]]


def _unhexed(value: object) -> object:
    """The addresses of a target value as integers."""
    if isinstance(value, str):
        return int(value, 16)
    if isinstance(value, dict):
        return {key: _unhexed(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_unhexed(item) for item in value]
    return value


def _held(model: Model, key: object, layout: str, subject: str) -> Symbol:
    """The symbol of a key that a target of `layout` names, on that layout."""
    symbol = model.symbols.get(key) if isinstance(key, SymbolKey) else None
    if symbol is None or symbol.layout != layout:
        raise KbError(
            f"{subject} name {getattr(key, 'key', key)}, which is no symbol of {layout}", code=3
        )
    return symbol


def _targets(model: Model) -> dict[str, dict[str, Target]]:
    """{layout: {feature: target}} of the model."""
    found: dict[str, dict[str, Target]] = defaultdict(dict)
    for (feature, layout), target in model.targets.items():
        found[layout][feature] = target
    return found


def _stocks(model: Model) -> dict[SymbolKey, int]:
    """{hook symbol key: stock word}: the address on the layout of a word of
    the symbol of the meaning that the `target` link of the word names there,
    plus the offset of the link."""
    found: dict[SymbolKey, int] = {}
    for link in model.links:
        if link.type != "target":
            continue
        for layout in link.stated:
            owner, to = link.owner.symbols.get(layout), link.to.symbols.get(layout)
            if owner is None or owner.kind != "hook" or to is None:
                continue
            word = to.address + (link.offset or 0)
            if found.setdefault(owner.key, word) != word:
                raise KbError(
                    f"{owner.key.key}: target links name the stock words "
                    f"{found[owner.key]:08x} and {word:08x}",
                    code=3,
                )
    return found


def _chains(targets: Mapping[str, Target]) -> ChainMap:
    """{word symbol key: [(feature, key, entry)]} of the hooks of the targets
    of a layout, in the order of the features."""
    found: ChainMap = defaultdict(list)
    for feature in FEATURES:
        target = targets.get(feature)
        hooks = target.props.get("hooks", {}) if target else {}
        if not isinstance(hooks, dict):
            continue
        for key, entry in hooks.items():
            if isinstance(key, str) and isinstance(entry, dict):
                hook_key = entry["hook"]
                if isinstance(hook_key, SymbolKey):
                    found[hook_key].append((feature, key, entry))
    return found


def _field_source(model: Model, field: str) -> Meaning:
    """The source meaning of a telemetry field."""
    entity = model.entities.get(("field", field))
    keys = list(entity.refs.get("source", ())) if entity is not None else []
    meaning = model.meaning_of(keys[0]) if len(keys) == 1 else None
    if meaning is None:
        raise KbError(f"the field {field} names no source meaning", code=3)
    return meaning


def _record_word(model: Model, key: SymbolKey, layout: str, subject: str) -> int:
    """The image word of a record: the value of the `rom-bytes` identity item
    at its symbol."""
    values = _bytes(_held(model, key, layout, subject))
    if not values:
        raise KbError(f"{subject}: {key.key} states no image bytes of its record", code=3)
    return int(values, 16)


def _bytes(symbol: Symbol) -> str:
    """The value of the `rom-bytes` identity item at a symbol, or ""."""
    values: set[str] = {
        str(item["value"])
        for item in symbol.evidence
        if item.get("kind") == "rom-bytes"
        and item.get("supports", "identity") == "identity"
        and match.location(item.get("at")) == (symbol.layout, symbol.address)
        and isinstance(item.get("value"), str)
    }
    if len(values) > 1:
        raise KbError(
            f"{symbol.key.key} states the image bytes {', '.join(sorted(values))}", code=3
        )
    return values.pop() if values else ""


def telemetry_unsupported(model: Model, target: Target) -> dict[str, object]:
    """Source roles that a target cannot encode in the shared wire contract.

    A reviewed native symbol can exist while its bit layout requires an
    unimplemented wire conversion. This is a feature limitation, not absence
    of the underlying meaning on that layout.
    """
    found: dict[str, object] = {}
    for entry in target.props.get("unsupported", ()):
        meaning = model.meaning_of(entry["symbol"])
        if meaning is not None:
            found[meaning.key] = entry.get("note")
    return found


def profiles_document(
    model: Model,
    fields: Sequence[str],
    targets: Mapping[str, Mapping[str, Target]],
    stocks: Mapping[SymbolKey, int],
) -> dict[str, object]:
    """The document of `patches/rom-address-profiles.toml`: one
    `[layout.<layout_id>]` entry for every layout with a `runtime` target,
    including `7mfk`."""
    found: dict[str, dict[str, object]] = {}
    for layout in model.layouts.values():
        held = targets.get(layout.id, {})
        if RUNTIME not in held:
            continue
        found[layout.id] = _profile(model, layout, held, fields, stocks)
    return {"schema_version": SCHEMA_VERSION, "layout": found}


def _manifest_int(table: Mapping[str, object], key: str, subject: str) -> int:
    value = table.get(key)
    if type(value) is not int:
        raise KbError(f"{subject}.{key}: expected integer, got {value!r}", code=3)
    return value


def _manifest_table(parent: Mapping[str, object], key: str, subject: str) -> dict[str, object]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise KbError(f"{subject}.{key}: expected table", code=3)
    return {str(k): v for k, v in value.items()}


def _manifest_indexed(
    parent: Mapping[str, object],
    section: str,
    subject: str,
) -> dict[str, dict[str, object]]:
    entries = parent.get(section)
    if not isinstance(entries, list):
        raise KbError(f"{subject}.{section}: expected table list", code=3)
    indexed: dict[str, dict[str, object]] = {}
    for item in entries:
        if isinstance(item, dict) and isinstance(item.get("key"), str):
            indexed[str(item["key"])] = {str(k): v for k, v in item.items()}
    return indexed


def _canonical_map_extensions(
    root: Path,
) -> tuple[dict[str, int], dict[str, object], dict[str, object]]:
    """Synthesize canonical 7mfk Package-3 map_symbols, cruise_free, and
    eeprom_persistence blocks from patches/map_switching/map-switching-layout.toml."""
    subject = "map-switching-layout.toml"
    doc = layouts.documents(root)["map_switching"]
    cf = _manifest_table(doc, "cruise_free", subject)
    ee = _manifest_table(doc, "eeprom_persistence", subject)
    regions = _manifest_indexed(doc, "code_region", subject)
    anchors = _manifest_indexed(doc, "anchor", subject)
    startup = regions["startup_wrapper"]
    cf_menu = regions["cruise_free_menu"]
    ee_task = regions["eeprom_task_wrapper"]
    package3_symbols: dict[str, int] = {
        "rpm_coarse_address": _manifest_int(cf, "rpm_coarse_address", f"{subject}.cruise_free"),
        "rpm_fine_address": _manifest_int(cf, "rpm_fine_address", f"{subject}.cruise_free"),
        "brake_address": _manifest_int(cf, "brake_address", f"{subject}.cruise_free"),
        "app1_address": _manifest_int(cf, "app1_address", f"{subject}.cruise_free"),
        "app2_address": _manifest_int(cf, "app2_address", f"{subject}.cruise_free"),
        "port_state_address": _manifest_int(cf, "port_state_address", f"{subject}.cruise_free"),
        "hcan1_state_address": _manifest_int(cf, "hcan1_state_address", f"{subject}.cruise_free"),
        "rx_state_address": _manifest_int(cf, "rx_state_address", f"{subject}.cruise_free"),
        "rx_raw_speed_address": _manifest_int(cf, "rx_raw_speed_address", f"{subject}.cruise_free"),
        "mil_byte_address": _manifest_int(cf, "mil_byte_address", f"{subject}.cruise_free"),
        "tach_180_payload_address": _manifest_int(
            cf, "tach_180_payload_address", f"{subject}.cruise_free"
        ),
        "tach_1f9_payload_address": _manifest_int(
            cf, "tach_1f9_payload_address", f"{subject}.cruise_free"
        ),
        "stock_busy_address": _manifest_int(
            ee, "stock_busy_address", f"{subject}.eeprom_persistence"
        ),
        "eeprom_shutdown_req_address": _manifest_int(
            ee, "shutdown_req_address", f"{subject}.eeprom_persistence"
        ),
        "eeprom_shutdown_state_address": _manifest_int(
            ee, "shutdown_state_address", f"{subject}.eeprom_persistence"
        ),
        "eeprom_reinit_mode_address": _manifest_int(
            ee, "reinit_mode_address", f"{subject}.eeprom_persistence"
        ),
        "vbat_address": _manifest_int(ee, "vbat_address", f"{subject}.eeprom_persistence"),
        "stock_sci2_acquire": _manifest_int(
            ee, "stock_sci2_acquire", f"{subject}.eeprom_persistence"
        ),
        "stock_sci2_release": _manifest_int(
            ee, "stock_sci2_release", f"{subject}.eeprom_persistence"
        ),
        "sci2_base_address": _manifest_int(
            ee, "sci2_base_address", f"{subject}.eeprom_persistence"
        ),
        "pcdr_address": _manifest_int(ee, "pcdr_address", f"{subject}.eeprom_persistence"),
        "pldr_address": _manifest_int(ee, "pldr_address", f"{subject}.eeprom_persistence"),
    }
    cf_ram_start = _manifest_int(cf, "ram_start", f"{subject}.cruise_free")
    cf_ram_size = _manifest_int(cf, "ram_size", f"{subject}.cruise_free")
    cruise_free: dict[str, object] = {
        "rom_start": _manifest_int(cf, "config_address", f"{subject}.cruise_free"),
        "rom_end": _manifest_int(cf_menu, "end", f"{subject}.code_region.cruise_free_menu"),
        "ram_start": cf_ram_start,
        "ram_end": cf_ram_start + cf_ram_size,
        "startup_wrapper_start": _manifest_int(
            startup, "start", f"{subject}.code_region.startup_wrapper"
        ),
        "startup_wrapper_end": _manifest_int(
            startup, "end", f"{subject}.code_region.startup_wrapper"
        ),
        "brake_mask": _manifest_int(cf, "brake_mask", f"{subject}.cruise_free"),
        "port_ready_mask": _manifest_int(cf, "port_ready_mask", f"{subject}.cruise_free"),
        "hcan1_init_mask": _manifest_int(cf, "hcan1_init_mask", f"{subject}.cruise_free"),
        "rx_new_frame_mask": _manifest_int(cf, "rx_new_frame_mask", f"{subject}.cruise_free"),
        "mil_mask": _manifest_int(cf, "mil_mask", f"{subject}.cruise_free"),
    }
    ee_ram_start = _manifest_int(ee, "ram_start", f"{subject}.eeprom_persistence")
    ee_ram_size = _manifest_int(ee, "ram_size", f"{subject}.eeprom_persistence")
    ee_shared = ee.get("startup_shared_pointer", True)
    if type(ee_shared) is not bool:
        raise KbError(f"{subject}.eeprom_persistence.startup_shared_pointer: expected bool", code=3)
    eeprom_persistence: dict[str, object] = {
        "rom_start": _manifest_int(ee, "config_address", f"{subject}.eeprom_persistence"),
        "rom_end": _manifest_int(ee_task, "end", f"{subject}.code_region.eeprom_task_wrapper"),
        "ram_start": ee_ram_start,
        "ram_end": ee_ram_start + ee_ram_size,
        "page_a_address": _manifest_int(ee, "page_a_address", f"{subject}.eeprom_persistence"),
        "page_b_address": _manifest_int(ee, "page_b_address", f"{subject}.eeprom_persistence"),
        "pcdr_cs_mask": _manifest_int(ee, "pcdr_cs_mask", f"{subject}.eeprom_persistence"),
        "pldr_ig_mask": _manifest_int(ee, "pldr_ig_mask", f"{subject}.eeprom_persistence"),
        "ig_on_mask": _manifest_int(
            {"v": ee.get("ig_on_mask", 0x80)}, "v", f"{subject}.eeprom_persistence.ig_on_mask"
        ),
        "start_mask": _manifest_int(
            {"v": ee.get("start_mask", 0x40)}, "v", f"{subject}.eeprom_persistence.start_mask"
        ),
        "shutdown_req_mask": _manifest_int(
            {"v": ee.get("shutdown_req_mask", 0x80)},
            "v",
            f"{subject}.eeprom_persistence.shutdown_req_mask",
        ),
        "vbat_min_raw": _manifest_int(ee, "vbat_min_raw", f"{subject}.eeprom_persistence"),
        "startup_cold_return_pc": _manifest_int(
            {"v": ee.get("startup_cold_return_pc", 0)},
            "v",
            f"{subject}.eeprom_persistence.startup_cold_return_pc",
        ),
        "startup_warm_return_pc": _manifest_int(
            {"v": ee.get("startup_warm_return_pc", 0x00027C4C)},
            "v",
            f"{subject}.eeprom_persistence.startup_warm_return_pc",
        ),
        "startup_shared_pointer": ee_shared,
        "acquire_entry_word": _manifest_int(
            anchors["stock_sci2_acquire_entry"],
            "value",
            f"{subject}.anchor.stock_sci2_acquire_entry",
        ),
        "release_entry_word": _manifest_int(
            anchors["stock_sci2_release_entry"],
            "value",
            f"{subject}.anchor.stock_sci2_release_entry",
        ),
    }
    return package3_symbols, cruise_free, eeprom_persistence


def _profile_runtime_and_maps(
    model: Model,
    layout: Layout,
    targets: Mapping[str, Target],
    subject: str,
) -> dict[str, object]:
    runtime = targets[RUNTIME].props
    profile: dict[str, object] = {
        "family": layout.family,
        "canonical_rom": layout.image,
        "roms": sorted(layout.images),
        "layout_source": model.layouts[CANONICAL].image,
    }
    for key in RUNTIME_KEYS:
        if key not in runtime:
            continue
        if key == "hcan1_mailbox_table" and isinstance(runtime[key], dict):
            profile[key] = {
                name: _unhexed(item) if name in HCAN1_MAILBOX_TABLE_ADDRESS_KEYS else item
                for name, item in runtime[key].items()
            }
        elif key in ("free_rom_windows", "free_ram_windows") and isinstance(runtime[key], list):
            profile[key] = [
                {
                    name: _unhexed(item) if name in WINDOW_ADDRESS_KEYS else item
                    for name, item in entry.items()
                }
                for entry in runtime[key]
                if isinstance(entry, dict)
            ]
        else:
            profile[key] = _unhexed(runtime[key]) if key in ADDRESS_KEYS else runtime[key]
    maps = targets.get(FEATURES[0])
    props = maps.props if maps is not None else {}
    for key in MAP_KEYS:
        if key not in props:
            continue
        if key in MAP_TABLE_ADDRESS_KEYS and isinstance(props[key], dict):
            addr_keys = MAP_TABLE_ADDRESS_KEYS[key]
            profile[key] = {
                name: _unhexed(item) if name in addr_keys else item
                for name, item in props[key].items()
            }
        else:
            profile[key] = _unhexed(props[key]) if key in ADDRESS_KEYS else props[key]
    profile["capabilities"] = {
        feature: targets[feature].status == "supported"
        for feature in FEATURES
        if feature in targets
    }
    if "families" in props and isinstance(props["families"], dict):
        profile["map_families"] = {
            key: _held(model, value, layout.id, subject).address
            for key, value in props["families"].items()
        }
    return profile


def _profile_hooks(
    model: Model,
    layout_id: str,
    targets: Mapping[str, Target],
    stocks: Mapping[SymbolKey, int],
    subject: str,
) -> dict[str, dict[str, list[int]]]:
    hook_tables: dict[str, dict[str, list[int]]] = {}
    for word, chain in _chains(targets).items():
        symbol = _held(model, word, layout_id, subject)
        if word not in stocks:
            raise KbError(f"{symbol.key.key}: no target link states the stock word", code=3)
        stock = base = stocks[word]
        for feature, key, entry in chain:
            replacement = int(str(entry["replacement"]), 16)
            value = [symbol.address, stock, replacement]
            if feature != FEATURES[0]:
                value[2:2] = [base]
            hook_tables.setdefault(PROFILE_HOOKS[feature], {})[key] = value
            base = replacement
    return hook_tables


def _profile_diagnostics(
    model: Model,
    layout_id: str,
    rolling: Target | None,
    subject: str,
) -> dict[str, list[int]]:
    diagnostics: dict[str, list[int]] = {}
    allocations = rolling.props.get("allocations", {}) if rolling is not None else {}
    if not isinstance(allocations, dict):
        return diagnostics
    for name, entry in allocations.items():
        if isinstance(name, str) and isinstance(entry, dict) and "did" in entry:
            did = _held(model, entry["did"], layout_id, subject)
            diagnostics[name] = [
                did.value("number"),
                did.address,
                int(entry["address"], 16),
                entry["width"],
            ]
    return diagnostics


def _profile_symbols(
    model: Model,
    layout_id: str,
    targets: Mapping[str, Target],
    fields: Sequence[str],
    subject: str,
) -> tuple[dict[str, dict[str, int]], dict[str, int]]:
    tables: dict[str, dict[str, int]] = {}
    sources: dict[str, int] = {}
    for feature, table in PROFILE_SYMBOLS.items():
        target = targets.get(feature)
        if target is None:
            continue
        symbols = target.props.get("symbols", {})
        found: dict[str, int] = {
            key: _held(model, value, layout_id, subject).address for key, value in symbols.items()
        }
        for key, role in target.props.get("roles", {}).items():
            address = _held(model, role["symbol"], layout_id, subject).address
            (sources if key in fields else found)[key] = address
        found.update({key: target.props[key] for key in CAN_KEYS if key in target.props})
        found.update(
            {
                key: _record_word(model, symbols[record], layout_id, subject)
                for key, record in ROM_BYTES.items()
                if record in symbols
            }
        )
        if found:
            tables[table] = found
    return tables, sources


def _profile_telemetry(
    model: Model,
    layout_id: str,
    can: Target,
    fields: Sequence[str],
    sources: dict[str, int],
) -> tuple[dict[str, int], list[str]]:
    unavailable: list[str] = []
    unsupported = telemetry_unsupported(model, can)
    for field in fields:
        meaning = _field_source(model, field)
        if meaning.key in unsupported:
            sources.pop(field, None)
            unavailable.append(field)
            continue
        if field in sources:
            continue
        symbol = meaning.symbols.get(layout_id)
        if symbol is not None:
            sources[field] = symbol.address
        elif layout_id in meaning.statuses:
            unavailable.append(field)
        else:
            raise KbError(
                f"the source {meaning.key} of the field {field} has neither a "
                f"symbol nor a status on {layout_id}",
                code=3,
            )
    return sources, unavailable


def _profile(
    model: Model,
    layout: Layout,
    targets: Mapping[str, Target],
    fields: Sequence[str],
    stocks: Mapping[SymbolKey, int],
) -> dict[str, object]:
    """The profile of a layout from its targets: the runtime and map keys, the
    capabilities, the families, the hooks with the stock word of their
    `target` link and the replacement of the previous feature as their base,
    the DID slots of the allocations, the symbol tables with the non-field
    roles, the numbers, and the record words, the telemetry sources, the
    fields whose source has a status on the layout, and the basis."""
    subject = f"the targets of {layout.id}"
    profile = _profile_runtime_and_maps(model, layout, targets, subject)
    profile.update(_profile_hooks(model, layout.id, targets, stocks, subject))
    diagnostics = _profile_diagnostics(model, layout.id, targets.get("rolling_launch"), subject)
    if diagnostics:
        profile["rolling_diagnostics"] = diagnostics
    symbol_tables, sources = _profile_symbols(model, layout.id, targets, fields, subject)
    profile.update(symbol_tables)
    if layout.id == CANONICAL:
        package3_symbols, cruise_free, eeprom_persistence = _canonical_map_extensions(model.root)
        map_symbols = profile.get("map_symbols")
        if isinstance(map_symbols, dict):
            for key, value in package3_symbols.items():
                map_symbols.setdefault(key, value)
        else:
            profile["map_symbols"] = dict(package3_symbols)
        profile.setdefault("cruise_free", cruise_free)
        profile.setdefault("eeprom_persistence", eeprom_persistence)
    if "can_telemetry" in targets:
        sources, unavailable = _profile_telemetry(
            model, layout.id, targets["can_telemetry"], fields, sources
        )
        profile["telemetry_sources"] = sources
        profile["telemetry_unavailable"] = unavailable
    basis: dict[str, object] = {}
    for feature in (RUNTIME, *FEATURES):
        if feature in targets:
            basis.update(targets[feature].props.get("basis", {}))
    if basis:
        profile["evidence"] = basis
    return profile
