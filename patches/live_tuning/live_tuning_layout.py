"""Validated ROM, RAM, hook, and reserve model for exact JK08A Live Tuning (`LTCF` v1)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from functools import cache
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING

from patches.core import layout as common
from patches.core import romviz_export as rv
from patches.live_tuning import live_tuning
from tools.protocols import live_tuning_protocol
from tools.rom_builder import mailbox

if TYPE_CHECKING:
    from collections.abc import Iterable

normalize_rom = live_tuning.normalize_rom
_normalize_rom = normalize_rom

DEFAULT_MANIFEST = Path(__file__).with_name("live-tuning-layout.toml")
ME3B_MANIFEST = Path(__file__).with_name("live-tuning-1me3b-layout.toml")
MANIFEST_BY_ROM = {
    "JK08A": DEFAULT_MANIFEST,
    "JK00A": DEFAULT_MANIFEST,
    "JK03A": DEFAULT_MANIFEST,
    "JK03B": DEFAULT_MANIFEST,
    "1ME3B": ME3B_MANIFEST,
}
PLACEHOLDER_SHA256 = "0" * 64
EXPECTED_CONFIG_SIZE = 128
EXPECTED_SCALAR_TABLE_SIZE = 128
EXPECTED_CONTROL_STATE_SIZE = 64
EXPECTED_SCALAR_SHADOW_SIZE = 64
EXPECTED_REDIRECT_TABLE_SIZE = 128
EXPECTED_REDIRECT_META_SIZE = 64
EXPECTED_STAGING_SIZE = 64
EXPECTED_POOL_SIZE = 3008
EXPECTED_1ME3B_POOL_SIZE = 16384
_RAM_FIXED_SIZE = (
    EXPECTED_CONTROL_STATE_SIZE
    + EXPECTED_SCALAR_SHADOW_SIZE
    + EXPECTED_REDIRECT_TABLE_SIZE
    + EXPECTED_REDIRECT_META_SIZE
    + EXPECTED_STAGING_SIZE
)
EXPECTED_ACTIVE_RAM_SIZE = _RAM_FIXED_SIZE + EXPECTED_POOL_SIZE
EXPECTED_1ME3B_ACTIVE_RAM_SIZE = _RAM_FIXED_SIZE + EXPECTED_1ME3B_POOL_SIZE
EXPECTED_FUTURE_RAM_SIZE = 64


class _HcanBankMixin:
    @property
    def tx_bank_registers(self) -> mailbox.Hcan1BankRegisters:
        raise NotImplementedError

    @property
    def rx_bank_registers(self) -> mailbox.Hcan1BankRegisters:
        raise NotImplementedError

    @property
    def txpr_address(self) -> int:
        return self.tx_bank_registers.txpr

    @property
    def txcr_address(self) -> int:
        return self.tx_bank_registers.txcr

    @property
    def txack_address(self) -> int:
        return self.tx_bank_registers.txack

    @property
    def aback_address(self) -> int:
        return self.tx_bank_registers.aback

    @property
    def tx_mbimr_address(self) -> int:
        return self.tx_bank_registers.mbimr

    @property
    def rxpr_address(self) -> int:
        return self.rx_bank_registers.rxpr

    @property
    def rfpr_address(self) -> int:
        return self.rx_bank_registers.rfpr

    @property
    def rx_mbimr_address(self) -> int:
        return self.rx_bank_registers.mbimr

    @property
    def umsr_address(self) -> int:
        return self.rx_bank_registers.umsr

    def hcan_symbols(self) -> dict[str, int]:
        return mailbox.live_tuning_symbols_for_registers(
            self.tx_bank_registers, self.rx_bank_registers
        )


@dataclass(frozen=True)
class StandaloneCanConfig(_HcanBankMixin):
    base_can_id: int
    rx_mailbox_index: int
    rx_mailbox_record_address: int | None
    tx_mailbox_index: int
    tx_mailbox_record_address: int
    mailbox_table_start: int
    mailbox_record_count: int
    hardcoded_diag_ids: tuple[int, ...]

    @property
    def response_can_id(self) -> int:
        return self.base_can_id + 0x0E

    @property
    def control_can_id(self) -> int:
        return self.base_can_id + 0x0F

    @property
    def tx_bank_registers(self) -> mailbox.Hcan1BankRegisters:
        return mailbox.bank_registers(self.tx_mailbox_index)

    @property
    def rx_bank_registers(self) -> mailbox.Hcan1BankRegisters:
        return mailbox.bank_registers(self.rx_mailbox_index)

    def mailbox_table_spec(self) -> mailbox.Hcan1MailboxTableSpec:
        off_table = self.mailbox_record_count <= 30
        valid_tx_types = (
            mailbox.SH7058_VALID_TX_TYPES if off_table else mailbox.SH7059_VALID_TX_TYPES
        )
        return mailbox.Hcan1MailboxTableSpec(
            mailbox_table_start=self.mailbox_table_start,
            mailbox_record_count=self.mailbox_record_count,
            valid_tx_types=valid_tx_types,
            off_table_mb31_available=off_table,
        )


@dataclass(frozen=True)
class RamLayout:
    proven_free: common.AddressRange
    active: common.AddressRange
    future: common.AddressRange
    control_state: common.AddressRange
    scalar_shadow: common.AddressRange
    redirect_table: common.AddressRange
    redirect_meta: common.AddressRange
    staging: common.AddressRange
    pool: common.AddressRange

    @property
    def subregions(self) -> tuple[common.AddressRange, ...]:
        return (
            self.control_state,
            self.scalar_shadow,
            self.redirect_table,
            self.redirect_meta,
            self.staging,
            self.pool,
        )


@dataclass(frozen=True)
class Layout(_HcanBankMixin):
    schema_version: int
    rom: str
    byte_order: str
    payloads_ready: bool
    source_sha256: str
    base_composition_sha256: str
    expected_composition_sha256: str
    free_rom: common.AddressRange
    owned_rom: common.AddressRange
    reserved_rom: common.AddressRange
    configuration: common.AddressRange
    scalar_table: common.AddressRange
    ram: RamLayout
    code_regions: tuple[common.CodeRegion, ...]
    assembly_units: tuple[common.AssemblyUnit, ...]
    hooks: tuple[common.Hook, ...]
    standalone_can: bool = False
    can: StandaloneCanConfig | None = None
    tx_mailbox_index: int = 26
    rx_mailbox_index: int = 31

    @property
    def tx_bank_registers(self) -> mailbox.Hcan1BankRegisters:
        return (
            self.can.tx_bank_registers
            if self.can is not None
            else mailbox.bank_registers(self.tx_mailbox_index)
        )

    @property
    def rx_bank_registers(self) -> mailbox.Hcan1BankRegisters:
        return (
            self.can.rx_bank_registers
            if self.can is not None
            else mailbox.bank_registers(self.rx_mailbox_index)
        )

    @property
    def claimed_rom_ranges(self) -> tuple[common.AddressRange, ...]:
        spans = [unit.span for unit in self.assembly_units]
        spans.extend((self.configuration, self.scalar_table))
        return tuple(sorted(spans, key=lambda item: (item.start, item.end, item.key)))

    @property
    def write_ranges(self) -> tuple[common.AddressRange, ...]:
        ranges = [
            *self.claimed_rom_ranges,
            *(
                common.AddressRange(hook.address, hook.address + hook.width, f"hook.{hook.key}")
                for hook in self.hooks
            ),
        ]
        return tuple(sorted(ranges, key=lambda item: (item.start, item.end, item.key)))

    @property
    def code_region_by_key(self) -> dict[str, common.CodeRegion]:
        return {item.key: item for item in self.code_regions}

    @property
    def assembly_unit_by_key(self) -> dict[str, common.AssemblyUnit]:
        return {item.key: item for item in self.assembly_units}

    @property
    def hook_by_key(self) -> dict[str, common.Hook]:
        return {item.key: item for item in self.hooks}

    @property
    def assembled_instruction_count(self) -> int:
        return sum(item.instruction_count for item in self.assembly_units)

    @property
    def assembled_data_bytes(self) -> int:
        return sum(item.data_bytes for item in self.assembly_units)

    @property
    def source_text_by_unit(self) -> dict[str, str]:
        return {}


def _require_keys(
    table: object,
    expected: Iterable[str],
    context: str,
    *,
    optional: Iterable[str] = (),
) -> None:
    if not isinstance(table, dict):
        raise ValueError(f"{context}: expected table")  # noqa: TRY004
    actual = set(table)
    required = set(expected)
    allowed = required | set(optional)
    if not (required <= actual <= allowed):
        raise ValueError(
            f"{context}: fields differ; "
            f"missing={sorted(required - actual)}; "
            f"extra={sorted(actual - allowed)}"
        )


def _require_sha256(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(ch not in "0123456789abcdef" for ch in value)
    ):
        raise ValueError(f"{context}: expected 64-char lowercase hex SHA-256")
    return value


def load_layout(path: str | Path = DEFAULT_MANIFEST) -> Layout:
    if isinstance(path, str) and path.upper() in MANIFEST_BY_ROM:
        candidate = Path(path)
        if not candidate.exists():
            path = MANIFEST_BY_ROM[path.upper()]
    resolved_path = Path(path)
    st = resolved_path.stat()
    return _load_layout_cached(resolved_path.resolve(), st.st_mtime_ns, st.st_size)


_RAM_SUBREGION_NAMES = (
    "control_state",
    "scalar_shadow",
    "redirect_table",
    "redirect_meta",
    "staging",
    "pool",
)
_RAM_KEYS = (
    *(f"{s}_{e}" for s in ("proven_free", "active", "future") for e in ("start", "end")),
    *(f"{n}_{k}" for n in _RAM_SUBREGION_NAMES for k in ("start", "size")),
)
_ROOT_KEYS = (
    "schema_version",
    "rom",
    "byte_order",
    "payloads_ready",
    "source_sha256",
    "base_composition_sha256",
    "expected_composition_sha256",
    *(f"{s}_{e}" for s in ("free_rom", "owned_rom", "reserved_rom") for e in ("start", "end")),
    *(f"{b}_{k}" for b in ("configuration", "scalar_table") for k in ("address", "size")),
    "ram",
    "code_region",
    "assembly_unit",
    "hook",
)
_CAN_KEYS = (
    "base_can_id",
    "rx_mailbox_index",
    "tx_mailbox_index",
    "tx_mailbox_record_address",
    "mailbox_table_start",
    "mailbox_record_count",
    "hardcoded_diag_ids",
)
_UNIT_KEYS = (
    "key",
    "source",
    "start",
    "end",
    "fill",
    "language",
    "expected_sha256",
    "instruction_count",
    "data_bytes",
    "code_regions",
)
_HOOK_KEYS = ("key", "address", "width", "stock", "replacement", "purpose")


def _parse_ram_layout(ram_raw: dict[str, int], context: str) -> RamLayout:
    _require_keys(ram_raw, _RAM_KEYS, context)

    def _span(name: str) -> common.AddressRange:
        start = ram_raw[f"{name}_start"]
        return common.AddressRange(start, start + ram_raw[f"{name}_size"], f"ram.{name}")

    def _bounds(name: str) -> common.AddressRange:
        return common.AddressRange(ram_raw[f"{name}_start"], ram_raw[f"{name}_end"], f"ram.{name}")

    return RamLayout(
        proven_free=_bounds("proven_free"),
        active=_bounds("active"),
        future=_bounds("future"),
        **{name: _span(name) for name in _RAM_SUBREGION_NAMES},
    )


def _parse_standalone_can(can_raw: dict[str, object], context: str) -> StandaloneCanConfig:
    _require_keys(can_raw, _CAN_KEYS, context, optional=("rx_mailbox_record_address",))
    diag_ids = can_raw["hardcoded_diag_ids"]
    if not isinstance(diag_ids, list) or any(type(v) is not int for v in diag_ids):
        raise ValueError(f"{context}: hardcoded_diag_ids must be an integer list")
    raw_rx_addr = can_raw.get("rx_mailbox_record_address")
    if raw_rx_addr is not None and type(raw_rx_addr) is not int:
        raise ValueError(f"{context}: rx_mailbox_record_address must be an integer")

    def _int_field(key: str) -> int:
        val = can_raw[key]
        if type(val) is not int:
            raise ValueError(f"{context}: {key} must be an integer")
        return val

    return StandaloneCanConfig(
        base_can_id=_int_field("base_can_id"),
        rx_mailbox_index=_int_field("rx_mailbox_index"),
        rx_mailbox_record_address=raw_rx_addr,
        tx_mailbox_index=_int_field("tx_mailbox_index"),
        tx_mailbox_record_address=_int_field("tx_mailbox_record_address"),
        mailbox_table_start=_int_field("mailbox_table_start"),
        mailbox_record_count=_int_field("mailbox_record_count"),
        hardcoded_diag_ids=tuple(diag_ids),
    )


@cache
def _load_layout_cached(path: Path, _mtime_ns: int, _size: int) -> Layout:
    with path.open("rb") as source:
        raw = tomllib.load(source)
    _require_keys(raw, _ROOT_KEYS, path.name, optional=("standalone_can", "can"))
    standalone_can = raw.get("standalone_can", False)
    for flag_name, flag_val in (
        ("payloads_ready", raw["payloads_ready"]),
        ("standalone_can", standalone_can),
    ):
        if type(flag_val) is not bool:
            raise ValueError(f"{path.name}: {flag_name} must be a boolean")
    can_cfg = _parse_standalone_can(raw["can"], f"{path.name} [can]") if "can" in raw else None
    ram = _parse_ram_layout(raw["ram"], f"{path.name} [ram]")

    for idx, row in enumerate(raw["code_region"]):
        _require_keys(row, ("key", "start", "end", "entry"), f"code_region[{idx}]")
    code_regions = tuple(
        common.CodeRegion(
            r["key"], common.AddressRange(r["start"], r["end"], f"code.{r['key']}"), r["entry"]
        )
        for r in raw["code_region"]
    )
    for idx, row in enumerate(raw["assembly_unit"]):
        _require_keys(row, _UNIT_KEYS, f"assembly_unit[{idx}]")
    assembly_units = tuple(
        common.AssemblyUnit(
            key=r["key"],
            source=r["source"],
            span=common.AddressRange(r["start"], r["end"], f"assembly.{r['key']}"),
            fill=r["fill"],
            language=r["language"],
            expected_sha256=_require_sha256(
                r["expected_sha256"], f"assembly_unit[{i}].expected_sha256"
            ),
            instruction_count=r["instruction_count"],
            data_bytes=r["data_bytes"],
            code_regions=tuple(r["code_regions"]),
        )
        for i, r in enumerate(raw["assembly_unit"])
    )
    for idx, row in enumerate(raw["hook"]):
        _require_keys(row, _HOOK_KEYS, f"hook[{idx}]")
    hooks = tuple(common.Hook(**r) for r in raw["hook"])

    def _rom_bounds(name: str) -> common.AddressRange:
        return common.AddressRange(raw[f"{name}_start"], raw[f"{name}_end"], name)

    def _rom_block(name: str) -> common.AddressRange:
        start = raw[f"{name}_address"]
        return common.AddressRange(start, start + raw[f"{name}_size"], name)

    layout = Layout(
        schema_version=raw["schema_version"],
        rom=raw["rom"],
        byte_order=raw["byte_order"],
        payloads_ready=raw["payloads_ready"],
        source_sha256=_require_sha256(raw["source_sha256"], "source_sha256"),
        base_composition_sha256=_require_sha256(
            raw["base_composition_sha256"], "base_composition_sha256"
        ),
        expected_composition_sha256=_require_sha256(
            raw["expected_composition_sha256"], "expected_composition_sha256"
        ),
        free_rom=_rom_bounds("free_rom"),
        owned_rom=_rom_bounds("owned_rom"),
        reserved_rom=_rom_bounds("reserved_rom"),
        configuration=_rom_block("configuration"),
        scalar_table=_rom_block("scalar_table"),
        ram=ram,
        code_regions=code_regions,
        assembly_units=assembly_units,
        hooks=hooks,
        standalone_can=standalone_can,
        can=can_cfg,
        tx_mailbox_index=can_cfg.tx_mailbox_index if can_cfg is not None else 26,
        rx_mailbox_index=can_cfg.rx_mailbox_index if can_cfg is not None else 31,
    )
    validate_structure(layout)
    return layout


def _is_valid_non_diag_mailbox(mb: object, *, upper: int = 31) -> bool:
    return type(mb) is int and 1 <= mb <= upper and mb not in mailbox.RESERVED_DIAG_MAILBOXES


def _validate_standalone_can_mailboxes(can_cfg: StandaloneCanConfig) -> None:
    if can_cfg.rx_mailbox_index == can_cfg.tx_mailbox_index:
        raise ValueError("standalone_can RX and TX mailbox indices must differ")
    spec = can_cfg.mailbox_table_spec()
    if not _is_valid_non_diag_mailbox(
        can_cfg.tx_mailbox_index, upper=min(31, can_cfg.mailbox_record_count)
    ):
        raise ValueError(
            "standalone_can tx_mailbox_index must be a non-diagnostic in-table HCAN1 mailbox"
        )
    if can_cfg.tx_mailbox_record_address != spec.record_address_for(can_cfg.tx_mailbox_index):
        raise ValueError("standalone_can tx_mailbox_record_address mismatch")
    if not _is_valid_non_diag_mailbox(can_cfg.rx_mailbox_index):
        raise ValueError("standalone_can rx_mailbox_index must be a non-diagnostic HCAN1 mailbox")
    expected_rx_addr = spec.record_address_for(can_cfg.rx_mailbox_index)
    if expected_rx_addr is None:
        if not (spec.off_table_mb31_available and can_cfg.rx_mailbox_index == 31):
            raise ValueError("standalone_can rx_mailbox_index out of table range")
        if can_cfg.rx_mailbox_record_address is not None:
            raise ValueError("standalone_can off-table MB31 rx_mailbox_record_address must be None")
    elif can_cfg.rx_mailbox_record_address != expected_rx_addr:
        raise ValueError("standalone_can rx_mailbox_record_address mismatch")


def _validate_standalone_can_config(can_cfg: StandaloneCanConfig) -> None:
    if not (
        live_tuning_protocol.MIN_BASE_CAN_ID
        <= can_cfg.base_can_id
        <= live_tuning_protocol.MAX_BASE_CAN_ID
    ):
        raise ValueError(f"standalone_can base_can_id out of range: {can_cfg.base_can_id:#x}")
    if can_cfg.response_can_id >= 0x700 or can_cfg.control_can_id >= 0x700:
        raise ValueError(
            f"standalone_can IDs ({can_cfg.response_can_id:#x}, "
            f"{can_cfg.control_can_id:#x}) must be below 0x700"
        )
    if (
        can_cfg.response_can_id in can_cfg.hardcoded_diag_ids
        or can_cfg.control_can_id in can_cfg.hardcoded_diag_ids
    ):
        raise ValueError("standalone_can IDs conflict with hardcoded diagnostic IDs")
    _validate_standalone_can_mailboxes(can_cfg)


def _validate_rom_bounds(layout: Layout) -> None:
    for name, digest in (
        ("source_sha256", layout.source_sha256),
        ("base_composition_sha256", layout.base_composition_sha256),
    ):
        if digest == PLACEHOLDER_SHA256:
            raise ValueError(f"{name} cannot be placeholder")
    if layout.payloads_ready and layout.expected_composition_sha256 == PLACEHOLDER_SHA256:
        raise ValueError("expected_composition_sha256 must be locked when payloads_ready=True")
    if not layout.free_rom.contains(layout.owned_rom):
        raise ValueError("owned_rom lies outside free_rom")
    for span in (layout.reserved_rom, layout.configuration, layout.scalar_table):
        if not layout.owned_rom.contains(span):
            raise ValueError(f"{span.key} lies outside owned_rom")
    for span, expected_size in (
        (layout.configuration, EXPECTED_CONFIG_SIZE),
        (layout.scalar_table, EXPECTED_SCALAR_TABLE_SIZE),
    ):
        if span.size != expected_size:
            raise ValueError(f"{span.key} size {span.size} != {expected_size}")
    aligned = (
        layout.configuration.start,
        layout.scalar_table.start,
        layout.reserved_rom.start,
        layout.reserved_rom.end,
    )
    if any(addr % 4 != 0 for addr in aligned):
        raise ValueError("ROM configuration, scalar_table, and reserved_rom must be 4-byte aligned")


def _validate_ram_subregions(ram: RamLayout, expected_pool_size: int) -> None:
    expected_sizes = (
        EXPECTED_CONTROL_STATE_SIZE,
        EXPECTED_SCALAR_SHADOW_SIZE,
        EXPECTED_REDIRECT_TABLE_SIZE,
        EXPECTED_REDIRECT_META_SIZE,
        EXPECTED_STAGING_SIZE,
        expected_pool_size,
    )
    for span, expected_size in zip(ram.subregions, expected_sizes, strict=True):
        if span.size != expected_size:
            raise ValueError(f"{span.key} size {span.size} != {expected_size}")
        if span.start % 4 != 0 or span.end % 4 != 0:
            raise ValueError(f"{span.key} must be 4-byte aligned")
        if not ram.active.contains(span):
            raise ValueError(f"{span.key} lies outside active RAM")
    ordered = sorted(ram.subregions, key=lambda item: (item.start, item.end))
    for left, right in pairwise(ordered):
        if left.overlaps(right):
            raise ValueError(f"RAM subregions overlap: {left.key} and {right.key}")
        if left.end != right.start:
            raise ValueError(f"gap between RAM subregions {left.key} and {right.key}")
    if ordered[0].start != ram.active.start or ordered[-1].end != ram.active.end:
        raise ValueError("RAM subregions must partition active RAM exactly")


def _validate_ram_layout(
    layout: Layout, expected_active_ram_size: int, expected_pool_size: int
) -> None:
    ram = layout.ram
    for span, label in ((ram.active, "active"), (ram.future, "future")):
        if not ram.proven_free.contains(span):
            raise ValueError(f"{label} RAM lies outside proven_free")
    if ram.active.overlaps(ram.future):
        raise ValueError("active RAM overlaps future RAM")
    for span, size, label in (
        (ram.active, expected_active_ram_size, "active"),
        (ram.future, EXPECTED_FUTURE_RAM_SIZE, "future"),
    ):
        if span.size != size:
            raise ValueError(f"{label} RAM size {span.size} != {size}")
    _validate_ram_subregions(ram, expected_pool_size)


def _validate_code_regions(layout: Layout) -> dict[str, common.CodeRegion]:
    region_by_key: dict[str, common.CodeRegion] = {}
    for region in layout.code_regions:
        if region.key in region_by_key:
            raise ValueError(f"duplicate code region key {region.key!r}")
        if region.span.start % 4 != 0 or region.span.end % 4 != 0:
            raise ValueError(f"code region {region.key} must be 4-byte aligned")
        if not (region.span.start <= region.entry < region.span.end) or region.entry % 2 != 0:
            raise ValueError(f"code region {region.key} has invalid entry {region.entry:#x}")
        region_by_key[region.key] = region
    return region_by_key


def _validate_unit_regions(
    unit: common.AssemblyUnit,
    region_by_key: dict[str, common.CodeRegion],
    covered_regions: set[str],
) -> None:
    unit_region_spans = []
    for key in unit.code_regions:
        region = region_by_key.get(key)
        if region is None:
            raise ValueError(f"assembly unit {unit.key} names unknown region {key}")
        if key in covered_regions:
            raise ValueError(f"code region {key} is claimed by multiple assembly units")
        if not unit.span.contains(region.span):
            raise ValueError(f"code region {key} lies outside unit {unit.key}")
        covered_regions.add(key)
        unit_region_spans.append(region.span)
    unit_region_spans.sort(key=lambda item: (item.start, item.end))
    for left, right in pairwise(unit_region_spans):
        if left.overlaps(right):
            raise ValueError(f"code regions overlap inside {unit.key}: {left.key} and {right.key}")


def _validate_unit_metadata(unit: common.AssemblyUnit, layout: Layout) -> None:
    if unit.span.start % 4 != 0 or unit.span.end % 4 != 0:
        raise ValueError(f"assembly unit {unit.key} must be 4-byte aligned")
    if not layout.owned_rom.contains(unit.span):
        raise ValueError(f"assembly unit {unit.key} lies outside owned_rom")
    if unit.fill != 0xFF or unit.language != "SuperH:BE:32:SH-2A":
        raise ValueError(f"assembly unit {unit.key} has unsupported fill or language")
    if layout.payloads_ready:
        if unit.expected_sha256 == PLACEHOLDER_SHA256:
            raise ValueError(f"assembly unit {unit.key} missing expected_sha256")
        if unit.instruction_count <= 0:
            raise ValueError(f"assembly unit {unit.key} must have instruction_count > 0")
    elif unit.instruction_count < 0 or unit.data_bytes < 0:
        raise ValueError(f"assembly unit {unit.key} has negative counts")


def _validate_assembly_units(
    layout: Layout,
    region_by_key: dict[str, common.CodeRegion],
) -> None:
    covered_regions: set[str] = set()
    unit_keys: set[str] = set()
    rom_spans = [layout.configuration, layout.scalar_table, layout.reserved_rom]
    for unit in layout.assembly_units:
        if unit.key in unit_keys:
            raise ValueError(f"duplicate assembly unit key {unit.key!r}")
        unit_keys.add(unit.key)
        _validate_unit_metadata(unit, layout)
        rom_spans.append(unit.span)
        _validate_unit_regions(unit, region_by_key, covered_regions)
    if covered_regions != set(region_by_key):
        raise ValueError("code regions do not match assembly unit coverage")

    rom_spans.sort(key=lambda item: (item.start, item.end))
    for left, right in pairwise(rom_spans):
        if left.overlaps(right):
            raise ValueError(f"ROM spans overlap: {left.key} and {right.key}")


def _validate_hook_target(
    hook: common.Hook,
    layout: Layout,
    valid_entries: set[int],
    valid_scalar_pairs: set[tuple[int | None, int]],
) -> None:
    in_scalar_shadow = (
        layout.ram.scalar_shadow.start <= hook.replacement < layout.ram.scalar_shadow.end
    )
    if in_scalar_shadow:
        if (hook.stock, hook.replacement) not in valid_scalar_pairs:
            raise ValueError(
                f"hook {hook.key}: scalar shadow target "
                f"({hook.stock:#x} -> {hook.replacement:#x}) does not match "
                "any static direct scalar descriptor"
            )
    elif hook.replacement not in valid_entries:
        raise ValueError(
            f"hook {hook.key}: replacement {hook.replacement:#x} targets neither a code entry "
            "nor scalar_shadow"
        )


def _validate_hooks(layout: Layout) -> None:
    valid_entries = {region.entry for region in layout.code_regions}
    valid_scalar_pairs: set[tuple[int | None, int]] = {
        (spec.rom_addr, layout.ram.scalar_shadow.start + spec.shadow_off)
        for spec in live_tuning.static_scalars_for_rom(layout.rom)
    }
    hook_keys: set[str] = set()
    hook_addrs: set[int] = set()
    for hook in layout.hooks:
        if hook.key in hook_keys:
            raise ValueError(f"duplicate hook key {hook.key!r}")
        hook_keys.add(hook.key)
        if hook.width != 4 or hook.address % 4 != 0:
            raise ValueError(f"hook {hook.key}: expected 4-byte aligned 4-byte hook")
        if hook.address in hook_addrs:
            raise ValueError(f"duplicate hook address {hook.address:#x} ({hook.key})")
        hook_addrs.add(hook.address)
        if hook.stock == hook.replacement:
            raise ValueError(
                f"hook {hook.key}: stock and replacement must differ ({hook.stock:#x})"
            )
        hook_span = common.AddressRange(hook.address, hook.address + hook.width, f"hook.{hook.key}")
        if layout.owned_rom.overlaps(hook_span):
            raise ValueError(f"hook {hook.key} overlaps owned_rom")
        if not hook.purpose.strip():
            raise ValueError(f"hook {hook.key}: purpose must be non-empty")
        _validate_hook_target(hook, layout, valid_entries, valid_scalar_pairs)


def validate_structure(layout: Layout) -> None:
    if layout.schema_version != 1 or layout.byte_order != "big":
        raise ValueError("unsupported Live Tuning layout schema or endianness")
    if layout.rom not in ("JK08A", "1ME3B"):
        raise ValueError(f"unsupported Live Tuning ROM {layout.rom!r}")
    if layout.rom == "JK08A":
        if layout.standalone_can or layout.can is not None:
            raise ValueError("JK08A Live Tuning layout must not enable standalone_can")
        if not _is_valid_non_diag_mailbox(layout.tx_mailbox_index) or not (
            _is_valid_non_diag_mailbox(layout.rx_mailbox_index)
        ):
            raise ValueError("layered Live Tuning TX/RX mailboxes must be non-diagnostic in 1..31")
        if layout.tx_mailbox_index == layout.rx_mailbox_index:
            raise ValueError("layered Live Tuning TX and RX mailbox indices must differ")
        expected_pool_size, expected_active_ram_size = EXPECTED_POOL_SIZE, EXPECTED_ACTIVE_RAM_SIZE
    else:
        if not layout.standalone_can or layout.can is None:
            raise ValueError(f"{layout.rom} Live Tuning layout requires standalone_can and [can]")
        _validate_standalone_can_config(layout.can)
        expected_pool_size, expected_active_ram_size = (
            EXPECTED_1ME3B_POOL_SIZE,
            EXPECTED_1ME3B_ACTIVE_RAM_SIZE,
        )

    _validate_rom_bounds(layout)
    _validate_ram_layout(layout, expected_active_ram_size, expected_pool_size)
    region_by_key = _validate_code_regions(layout)
    _validate_assembly_units(layout, region_by_key)
    _validate_hooks(layout)


def validate_assembled_blob(
    unit: common.AssemblyUnit, blob: bytes, *, payloads_ready: bool = True
) -> bytes:
    return common.validate_assembled_blob(unit, blob, payloads_ready=payloads_ready)


def export_romviz(layout: Layout, label: str = "Live Tuning") -> rv.RomvizPatchExport:
    """Project this Live Tuning layout into a read-only ``romviz`` export DTO."""
    code_regions, data_units = rv.export_code_and_data(layout)
    cfg, tbl, act = layout.configuration, layout.scalar_table, layout.ram.active
    return rv.RomvizPatchExport(
        feature_key="live_tuning",
        slot_count=5,
        claimed_ranges=(rv.RomvizSpan(layout.owned_rom.start, layout.owned_rom.end, "owned"),),
        code_regions=code_regions,
        data_units=data_units,
        flash_blocks=(
            rv.RomvizFlashBlock(
                "patch-configuration:configuration",
                f"{label} configuration",
                f"{label} configuration",
                cfg.start,
                cfg.end,
                f"Flash configuration record for {label}.",
                is_container=True,
            ),
            rv.RomvizFlashBlock(
                "patch-data:scalar-table",
                f"{label} scalar table",
                f"{label} scalar table",
                tbl.start,
                tbl.end,
                f"Direct scalar descriptor table for {label}.",
                is_container=True,
            ),
        ),
        ram_blocks=(
            rv.RomvizRamBlock(
                "active",
                "Active RAM",
                act.start,
                act.end,
                f"Dedicated active runtime RAM allocation for {label}.",
            ),
        ),
        site_hooks=(),
        families=(),
        hooks=rv.export_hooks(layout),
        diagnostics=(),
        free_rom=rv.RomvizSpan(layout.free_rom.start, layout.free_rom.end),
        reserved_rom=rv.RomvizSpan(layout.reserved_rom.start, layout.reserved_rom.end),
    )
