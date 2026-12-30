"""Address profiles and runtime correspondence (tools/kb/SPEC.md, section 7.9).

`tools/kb/projections.toml` registers the generated profiles and
correspondences. `kb.model.TIERS` owns name precedence.

- The key tables of the `7mfk` targets of `kb/feature/` give the `7mfk`
  symbols of their keys (`kb.targets`), and the hooks of the `map_switching`
  target of a layout join the per-layout key of a map hook to the canonical
  key of its `7mfk` word.
- Each image profile of `patches/rom-address-profiles.toml` gives the symbols
  of its layout: a symbol-table key names the meaning at its address, a
  telemetry source the source meaning of its field, and a hook the ROM word
  that its features redirect, which joins the `7mfk` word of its canonical key
  (`kb.adapters.layouts`). The other keys go to the targets of `runtime`,
  `map_switching`, `rolling_launch`, and `can_telemetry`: a key of
  `map_families` enters `families` of its target and a key of another symbol
  table `symbols`, the storage tables, the numbers, and the variants their
  own keys, and each evidence topic `basis`.
- A row of `patches/<layout>-runtime-correspondence.csv` joins its target
  symbol to the meaning of its source symbol, and an `unsupported` row gives a
  status. A symbol or map row whose key names no symbol-table key of the
  address profile on its layout enters `requires` of its target with its
  symbol, and an `unsupported` map row enters `unsupported` with the `7mfk`
  symbol of its source and its text. The text of a hook row of a later
  feature than the first that redirects its word is the `note` of the hook
  key in its target, the text of an allocation or a target number the entry
  of `notes`, and the text of a capability the `note` of the target; the
  sources of the allocation rows give the `7mfk` bounds of `runtime`.
- A `target-specific` row whose target a `mapped` row, or a row that enters
  `requires`, of another key of the same file places binds a role of its
  feature: the key and the symbol enter
  `roles` of the feature target of the layout, and neither the row nor the
  profile entry of the key on that layout joins a meaning. A `target-specific`
  telemetry row binds the role of its field in the same way: the telemetry
  source of the profile is a symbol of another meaning than the source of the
  field.
- A register is physical: a `reg` key at another address than on the
  canonical layout binds a role of its feature with the register at that
  address, whose symbols on every layout form one meaning.
- The records that the image-byte keys of `can_symbols` state are one 32-bit
  word each.
- `render_profiles` and `render_correspondence` give the canonical text of the
  address profiles and of a correspondence file.

From their conversion the registries are projections of the files, which
`render_registries` gives:

- `patches/rom-address-profiles.toml` (schema_version = 4) has one
  `[layout.<layout_id>]` entry for every layout with a `runtime` target,
  including `7mfk`. Each entry states its family, canonical ROM, member ROMs,
  `layout_source`, orthogonal archetype attributes, `header_anchor_addr`,
  declarative `free_rom_windows` and `free_ram_windows`, runtime allocations,
  `hcan1_mailbox_table`, feature capabilities, map families, hook tables,
  diagnostics, symbol tables, telemetry sources and unavailability, storage
  extensions, and evidence basis.
"""

from __future__ import annotations

from kb.adapters._profiles_core import (
    ADDRESS_KEYS,
    ALLOCATION_KEYS,
    CAN_KEYS,
    CANONICAL,
    CANONICAL_TABLES,
    CORRESPONDENCE,
    CRUISE_FREE_ADDRESS_KEYS,
    CRUISE_FREE_ORDER,
    DERIVED,
    DOMAIN_FEATURE,
    EEPROM_PERSISTENCE_ADDRESS_KEYS,
    EEPROM_PERSISTENCE_ORDER,
    EVIDENCE,
    FEATURES,
    HCAN1_MAILBOX_TABLE_ADDRESS_KEYS,
    HCAN1_MAILBOX_TABLE_ORDER,
    HOOK_DOMAINS,
    HOOK_TABLES,
    KEY_TABLE,
    KIND_ORDER,
    MAP_DOMAINS,
    MAP_KEYS,
    MAP_TABLE_ADDRESS_KEYS,
    MAP_TABLE_ORDER,
    OTHER_KEYS,
    PATCHES,
    PROFILE_HOOKS,
    PROFILES,
    RECORD_STORAGE,
    RECORDS,
    REQUIRING,
    ROM_BYTES,
    RUNTIME,
    RUNTIME_KEYS,
    SYMBOL_DOMAINS,
    SYMBOL_TABLES,
    TABLE_FEATURE,
    UNRESOLVED,
    WINDOW_ADDRESS_KEYS,
    Hook,
    Profiles,
    Row,
    correspondence,
    inputs,
)
from kb.adapters._profiles_core import (
    parse_hex as _hex,
)
from kb.adapters._profiles_core import (
    profile_value as _value,
)
from kb.adapters._profiles_core import (
    unsupported_state as _state,
)
from kb.adapters._profiles_declare import (
    _allocation,
    _can_key,
    _declare_dids,
    _declare_keys,
    _declare_profiles,
    _declare_rows,
    _declare_telemetry,
    _declare_unavailable,
    _entry,
    _hook_row,
    _row_kind,
    declare,
    key_kind,
    relate,
)
from kb.adapters._profiles_render import (
    BLOCK,
    CSV_FIELDS,
    DOMAIN_ORDER,
    HEADER,
    KEY_TABLES,
    LINE,
    LIST_NUMBER_FORMAT,
    MAPPED,
    NUMBER_FORMAT,
    PREFIX,
    PROFILE_SYMBOLS,
    SCALAR_ORDER,
    SCHEMA_VERSION,
    SORTED,
    SPECIFIC,
    STORAGE_ORDER,
    TABLE_ORDER,
    UNSUPPORTED,
    WINDOW_KEY_ORDER,
    WINDOW_LIST_ORDER,
    _assignment,
    _bytes,
    _chains,
    _field_source,
    _held,
    _known,
    _map_domain,
    _number,
    _origin,
    _profile,
    _record_word,
    _row,
    _stocks,
    _symbol_row,
    _table,
    _targets,
    _text,
    _to,
    _unhexed,
    address_profiles,
    correspondence_rows,
    profiles_document,
    render_correspondence,
    render_profiles,
    render_registries,
    row_item,
    telemetry_fields,
    telemetry_unsupported,
)

__all__ = [
    "ADDRESS_KEYS",
    "ALLOCATION_KEYS",
    "BLOCK",
    "CANONICAL",
    "CANONICAL_TABLES",
    "CAN_KEYS",
    "CORRESPONDENCE",
    "CRUISE_FREE_ADDRESS_KEYS",
    "CRUISE_FREE_ORDER",
    "CSV_FIELDS",
    "DERIVED",
    "DOMAIN_FEATURE",
    "DOMAIN_ORDER",
    "EEPROM_PERSISTENCE_ADDRESS_KEYS",
    "EEPROM_PERSISTENCE_ORDER",
    "EVIDENCE",
    "FEATURES",
    "HCAN1_MAILBOX_TABLE_ADDRESS_KEYS",
    "HCAN1_MAILBOX_TABLE_ORDER",
    "HEADER",
    "HOOK_DOMAINS",
    "HOOK_TABLES",
    "KEY_TABLE",
    "KEY_TABLES",
    "KIND_ORDER",
    "LINE",
    "LIST_NUMBER_FORMAT",
    "MAPPED",
    "MAP_DOMAINS",
    "MAP_KEYS",
    "MAP_TABLE_ADDRESS_KEYS",
    "MAP_TABLE_ORDER",
    "NUMBER_FORMAT",
    "OTHER_KEYS",
    "PATCHES",
    "PREFIX",
    "PROFILES",
    "PROFILE_HOOKS",
    "PROFILE_SYMBOLS",
    "RECORDS",
    "RECORD_STORAGE",
    "REQUIRING",
    "ROM_BYTES",
    "RUNTIME",
    "RUNTIME_KEYS",
    "SCALAR_ORDER",
    "SCHEMA_VERSION",
    "SORTED",
    "SPECIFIC",
    "STORAGE_ORDER",
    "SYMBOL_DOMAINS",
    "SYMBOL_TABLES",
    "TABLE_FEATURE",
    "TABLE_ORDER",
    "UNRESOLVED",
    "UNSUPPORTED",
    "WINDOW_ADDRESS_KEYS",
    "WINDOW_KEY_ORDER",
    "WINDOW_LIST_ORDER",
    "Hook",
    "Profiles",
    "Row",
    "_allocation",
    "_assignment",
    "_bytes",
    "_can_key",
    "_chains",
    "_declare_dids",
    "_declare_keys",
    "_declare_profiles",
    "_declare_rows",
    "_declare_telemetry",
    "_declare_unavailable",
    "_entry",
    "_field_source",
    "_held",
    "_hex",
    "_hook_row",
    "_known",
    "_map_domain",
    "_number",
    "_origin",
    "_profile",
    "_record_word",
    "_row",
    "_row_kind",
    "_state",
    "_stocks",
    "_symbol_row",
    "_table",
    "_targets",
    "_text",
    "_to",
    "_unhexed",
    "_value",
    "address_profiles",
    "correspondence",
    "correspondence_rows",
    "declare",
    "inputs",
    "key_kind",
    "profiles_document",
    "relate",
    "render_correspondence",
    "render_profiles",
    "render_registries",
    "row_item",
    "telemetry_fields",
    "telemetry_unsupported",
]
