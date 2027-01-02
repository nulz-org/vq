"""Layer-0 declarative build-spec and plan dataclasses for ``tools.rom_builder.builder``.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/_builder_types.py``. Contains
zero imports from ``tools.*``, ``romcore``, ``patches``, ``kb``, or third-party
packages.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from .allocator import (
    SH705X_RAM_MAX,
    SH705X_RAM_MIN,
    AllocationUnit,
    AtomicGroup,
    carve_intervals,
    pack_groups,
)
from .errors import AllocationError, BuildPlanError
from .mailbox import STOCK_INACTIVE_RECORDS, allocate_mailboxes, scan_mailbox_table
from .vqbh import JournalEntry

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from ._identify_parse import CodeFingerprintSpec
    from .allocator import AddressInterval, AllocationPlan, MemoryWindow
    from .feature_graph import FeatureCapability, ResolvedHookChain, SiblingFeatureTable
    from .mailbox import Hcan1MailboxTableSpec, MailboxAllocation
    from .vqbh import PreservedPatchState, SectionEntry, VqBuildHeader

_STOCK_INACTIVE_BYTES_SET = frozenset(v.to_bytes(4, "big") for v in STOCK_INACTIVE_RECORDS)

LIVE_TUNING_FIXED_RAM_SIZE = 0x180
LIVE_TUNING_MIN_POOL_SIZE = 256
LIVE_TUNING_MAX_POOL_SIZE = 0x8000  # 15-bit LT_WRITE_SMALL pool_off limit (32 KiB)
LIVE_TUNING_DEFAULT_POOL_ALIGN = 64


def _empty_map() -> Mapping[Any, Any]:
    return MappingProxyType({})


__all__ = [
    "LIVE_TUNING_DEFAULT_POOL_ALIGN",
    "LIVE_TUNING_FIXED_RAM_SIZE",
    "LIVE_TUNING_MAX_POOL_SIZE",
    "LIVE_TUNING_MIN_POOL_SIZE",
    "BuildPlan",
    "BuildRequest",
    "BuiltRom",
    "ChainParticipantSpec",
    "ConditionalUnitMinSize",
    "CustomDataWriter",
    "DataSectionSpec",
    "HookWrite",
    "LayoutBuildSpec",
    "MapFamilySlotSpec",
    "StaticHookSpec",
    "TemplateUnitSpec",
    "allocate_can_mailboxes",
    "auto_size_lt_ram_groups",
    "compute_live_tuning_pool_size",
    "ensure_min_unit_size",
    "live_tuning_clear_longs",
    "resize_lt_pool_ram_groups",
]


@dataclass(frozen=True)
class TemplateUnitSpec:
    """Binds one allocated Flash unit key to an archetype ELF template source."""

    unit_key: str
    feature: str
    source: str
    extra_flags: Mapping[str, int] = field(default_factory=_empty_map)
    only_when_mspe: bool = False


@dataclass(frozen=True)
class ChainParticipantSpec:
    """Declares a feature's participation in one shared chain hook point."""

    hook_point: str
    feature: str
    unit_key: str
    entry_offset: int = 0
    next_symbol: str = ""
    extra_hook_addresses: tuple[int, ...] = ()


@dataclass(frozen=True)
class StaticHookSpec:
    """Declares a feature-owned ROM hook write resolved from Flash/RAM placement."""

    key: str
    feature: str
    address: int
    stock_bytes: bytes
    target_unit_key: str | None = None
    target_offset: int = 0
    target_space: str = "flash"  # "flash" or "ram"
    fixed_bytes: bytes | None = None
    only_when_mspe: bool = False
    only_when_feature_present: str | None = None
    only_when_feature_absent: str | None = None

    def __post_init__(self) -> None:
        if self.target_space not in ("flash", "ram"):
            raise BuildPlanError(f"hook {self.key!r}: invalid target_space {self.target_space!r}")
        if self.target_unit_key is None and self.fixed_bytes is None:
            raise BuildPlanError(f"hook {self.key!r}: requires target_unit_key or fixed_bytes")
        if self.target_unit_key is not None and self.fixed_bytes is not None:
            raise BuildPlanError(
                f"hook {self.key!r}: target_unit_key and fixed_bytes are exclusive"
            )


@dataclass(frozen=True)
class DataSectionSpec:
    """Declares one atomic data section (config or slot group) recorded in VQBH."""

    section_id: str
    feature: str
    unit_key: str
    default_bytes: bytes = b""
    preservable: bool = True
    only_when_mspe: bool = False


@dataclass(frozen=True)
class MapFamilySlotSpec:
    """Declares one duplicated Map 2..5 family and its 5-slot pointer table."""

    key: str
    stock_address: int
    byte_length: int
    pointer_unit_key: str
    pointer_offset: int
    copy_unit_keys: tuple[str, str, str, str]
    copy_offsets: tuple[int, int, int, int] = (0, 0, 0, 0)
    section_id: str = "MS_SLOTS"


CustomDataWriter = Callable[
    [bytearray, bytes, "BuildPlan", "PreservedPatchState | None"],
    None,
]


@dataclass(frozen=True)
class ConditionalUnitMinSize:
    """Declarative Flash unit min-size override when ``absent_feature`` is not active."""

    feature: str
    absent_feature: str
    unit_key: str
    min_size: int


@dataclass(frozen=True)
class LayoutBuildSpec:
    """Pure-data Layer-0 specification enabling ``plan_build`` / ``build_rom`` for one layout."""

    code_layout_id: str
    checksum_layout_id: str
    canonical_rom: str
    flash_size: int
    header_anchor_addr: int
    flash_windows: tuple[MemoryWindow, ...]
    ram_windows: tuple[MemoryWindow, ...]
    capabilities: Mapping[str, FeatureCapability]
    flash_groups_by_feature: Mapping[str, tuple[AtomicGroup, ...]]
    ram_groups_by_feature: Mapping[str, tuple[AtomicGroup, ...]]
    templates_by_feature: Mapping[str, tuple[TemplateUnitSpec, ...]]
    chain_hook_addresses: Mapping[str, tuple[int, ...]]
    chain_hook_stocks: Mapping[str, int]
    chain_participants_by_feature: Mapping[str, tuple[ChainParticipantSpec, ...]]
    static_hooks_by_feature: Mapping[str, tuple[StaticHookSpec, ...]]
    data_sections_by_feature: Mapping[str, tuple[DataSectionSpec, ...]]
    base_symbols: Mapping[str, int]
    unit_symbol_aliases: Mapping[str, tuple[str, int, str]]
    hook_stock_by_address: Mapping[int, bytes]
    checksum_layout_by_rom: Mapping[str, str] = field(default_factory=_empty_map)
    hcan1_mailbox_table: Hcan1MailboxTableSpec | None = None
    live_tuning_standalone_can: bool = False
    conditional_unit_min_sizes: tuple[ConditionalUnitMinSize, ...] = ()
    supports_mspe: bool = True
    mspe_flash_groups: tuple[AtomicGroup, ...] = ()
    mspe_ram_groups: tuple[AtomicGroup, ...] = ()
    mscf_stock_targets: Mapping[str, int] = field(default_factory=_empty_map)
    mscf_lt_target_offsets: Mapping[str, tuple[str, int]] = field(default_factory=_empty_map)
    map_families: tuple[MapFamilySlotSpec, ...] = ()
    sibling_symbol_map: Mapping[str, tuple[str, str]] = field(default_factory=_empty_map)
    lt_pool_ram_unit_key: str = ""
    lt_pool_size: int = 0
    default_base_can_id: int = 0x6F0
    reserved_flash_ranges: tuple[AddressInterval, ...] = ()
    rollback_extra_flash_intervals: tuple[AddressInterval, ...] = ()
    can_cfg_read_base_id: Callable[[bytes], int] | None = None
    can_cfg_with_base_id: Callable[[bytes, int], bytes] | None = None
    ram_bounds: tuple[int, int] = (0xFFFE8000, 0xFFFFC000)
    allowed_non_window_hook_values: Mapping[int, frozenset[bytes]] = field(
        default_factory=_empty_map
    )
    hook_kinds_by_address: Mapping[int, frozenset[str]] = field(default_factory=_empty_map)
    fingerprint_spec: CodeFingerprintSpec | None = None
    code_fingerprint_sha256: str | None = None
    custom_data_writers: Mapping[str, CustomDataWriter] = field(default_factory=_empty_map)
    # Optional per-feature callback returning extra derived symbols from placements.
    extra_symbol_resolver: (
        Callable[
            [AllocationPlan, AllocationPlan, tuple[str, ...], bool, MailboxAllocation | None],
            Mapping[str, int],
        ]
        | None
    ) = None


@dataclass(frozen=True)
class BuildRequest:
    """User/caller build parameters passed to ``plan_build`` / ``build_rom``."""

    features: tuple[str, ...]
    enable_mspe: bool = True
    auto_include_requires: bool = False
    configs: Mapping[str, bytes] = field(default_factory=_empty_map)
    base_can_id: int | None = None
    patch_pack_version: str = ""
    base_xmlid: str = ""
    preserve_existing: bool = True
    allow_tail_windows: bool = True
    pin_fixed_bases: bool = False
    lt_pool_size: int | None = None


def live_tuning_clear_longs(
    pool_size: int,
    *,
    fixed_ram_size: int = LIVE_TUNING_FIXED_RAM_SIZE,
) -> int:
    """Compute SH-2E startup RAM clear longword count ``(fixed + pool_size) // 4``."""
    if type(pool_size) is not int or pool_size < 4 or pool_size > LIVE_TUNING_MAX_POOL_SIZE:
        raise BuildPlanError(
            f"live_tuning pool_size must be an integer in 4..{LIVE_TUNING_MAX_POOL_SIZE}, "
            f"got {pool_size!r}"
        )
    if pool_size % 4 != 0:
        raise BuildPlanError(f"live_tuning pool_size must be 4-byte aligned, got {pool_size}")
    if fixed_ram_size <= 0 or fixed_ram_size % 4 != 0:
        raise BuildPlanError(f"invalid live_tuning fixed_ram_size {fixed_ram_size}")
    return (fixed_ram_size + pool_size) // 4


def _binary_search_max_lt_pool(  # noqa: PLR0913
    ram_windows: tuple[MemoryWindow, ...],
    *,
    build_groups: Callable[[int], tuple[AtomicGroup, ...]],
    upper_bound: int,
    min_pool_size: int,
    align: int,
    ram_bounds: tuple[int, int],
    error_context: str,
) -> tuple[int, tuple[AtomicGroup, ...]]:
    """Find the largest aligned ``pool_size`` that ``pack_groups`` packs cleanly."""
    upper = (upper_bound // align) * align
    if upper < min_pool_size:
        raise AllocationError(
            f"{error_context}: verified free_ram_windows yield {upper} B live_tuning pool "
            f"(< minimum {min_pool_size} B)"
        )
    lo_step = (min_pool_size + align - 1) // align
    hi_step = upper // align
    best: tuple[int, tuple[AtomicGroup, ...]] | None = None
    while lo_step <= hi_step:
        mid = (lo_step + hi_step) // 2
        pool_size = mid * align
        groups = build_groups(pool_size)
        try:
            pack_groups(groups, ram_windows, space="ram", ram_bounds=ram_bounds)
            best = (pool_size, groups)
            lo_step = mid + 1
        except AllocationError:
            hi_step = mid - 1
    if best is None:
        raise AllocationError(
            f"{error_context}: unable to pack live_tuning pool (>= {min_pool_size} B) "
            "in verified free_ram_windows alongside sibling RAM groups"
        )
    return best


def compute_live_tuning_pool_size(  # noqa: PLR0913
    ram_windows: tuple[MemoryWindow, ...],
    *,
    other_ram_bytes: int = 0,
    other_group_sizes: Sequence[int] | None = None,
    fixed_ram_size: int = LIVE_TUNING_FIXED_RAM_SIZE,
    min_pool_size: int = LIVE_TUNING_MIN_POOL_SIZE,
    max_pool_size: int = LIVE_TUNING_MAX_POOL_SIZE,
    align: int = LIVE_TUNING_DEFAULT_POOL_ALIGN,
    ram_bounds: tuple[int, int] = (SH705X_RAM_MIN, SH705X_RAM_MAX),
) -> int:
    """Derive the largest safe aligned Live Tuning RAM pool fitting verified ``ram_windows``."""
    if align <= 0 or align % 4 != 0:
        raise BuildPlanError(f"pool align must be a positive multiple of 4, got {align}")
    if other_ram_bytes < 0:
        raise BuildPlanError(f"other_ram_bytes must be non-negative, got {other_ram_bytes}")
    verified = tuple(w for w in ram_windows if w.verified)
    if not verified:
        raise BuildPlanError("no verified free_ram_windows available for live_tuning pool sizing")

    sizes = (
        tuple(int(sz) for sz in other_group_sizes if int(sz) > 0)
        if other_group_sizes is not None
        else ((other_ram_bytes,) if other_ram_bytes > 0 else ())
    )
    if any(sz < 0 for sz in sizes):
        raise BuildPlanError("other_group_sizes entries must be non-negative")
    other_groups = tuple(
        AtomicGroup(
            f"lt_sizing_other_{idx}",
            units=(AllocationUnit(f"lt_sizing_other_{idx}", size=sz),),
            align=4,
            feature="other",
        )
        for idx, sz in enumerate(sizes)
    )
    try:
        carved = carve_intervals(verified, space="ram", ram_bounds=ram_bounds)
    except AllocationError as err:
        raise BuildPlanError(f"invalid verified free_ram_windows: {err}") from err
    max_win = max((iv.size for _wname, iv in carved), default=0)
    upper = min(max_win - fixed_ram_size, max_pool_size)

    def _build(pool_size: int) -> tuple[AtomicGroup, ...]:
        lt_grp = AtomicGroup(
            "lt_sizing_pool",
            units=(AllocationUnit("lt_sizing_pool", size=fixed_ram_size + pool_size),),
            align=4,
            feature="live_tuning",
        )
        return (lt_grp, *other_groups)

    pool_size, _ = _binary_search_max_lt_pool(
        verified,
        build_groups=_build,
        upper_bound=upper,
        min_pool_size=min_pool_size,
        align=align,
        ram_bounds=ram_bounds,
        error_context="live_tuning",
    )
    return pool_size


def resize_lt_pool_ram_groups(
    ram_groups: tuple[AtomicGroup, ...],
    *,
    pool_unit_key: str,
    pool_size: int,
) -> tuple[AtomicGroup, ...]:
    """Return ``ram_groups`` with the ``pool_unit_key`` unit resized to ``pool_size``."""
    if not pool_unit_key:
        return ram_groups
    live_tuning_clear_longs(pool_size)
    updated: list[AtomicGroup] = []
    for group in ram_groups:
        if any(u.key == pool_unit_key for u in group.units):
            new_units = tuple(
                replace(u, size=pool_size) if u.key == pool_unit_key else u for u in group.units
            )
            updated.append(replace(group, units=new_units))
        else:
            updated.append(group)
    return tuple(updated)


def ensure_min_unit_size(
    groups: tuple[AtomicGroup, ...],
    unit_key: str,
    min_size: int,
) -> tuple[AtomicGroup, ...]:
    """Return ``groups`` with ``unit_key`` widened to at least ``min_size`` bytes."""
    updated: list[AtomicGroup] = []
    for grp in groups:
        if any(u.key == unit_key and u.size < min_size for u in grp.units):
            new_units = tuple(
                replace(u, size=max(u.size, min_size)) if u.key == unit_key else u
                for u in grp.units
            )
            updated.append(replace(grp, units=new_units))
        else:
            updated.append(grp)
    return tuple(updated)


def auto_size_lt_ram_groups(
    spec: LayoutBuildSpec,
    ram_groups: tuple[AtomicGroup, ...],
) -> tuple[AtomicGroup, ...]:
    """Size the Live Tuning RAM pool to the exact maximum ``pack_groups`` can place."""
    pool_key = spec.lt_pool_ram_unit_key
    pool_grp = next((g for g in ram_groups if any(u.key == pool_key for u in g.units)), None)
    if pool_grp is None:
        return ram_groups
    carved = carve_intervals(spec.ram_windows, space="ram", ram_bounds=spec.ram_bounds)
    fixed_size = LIVE_TUNING_FIXED_RAM_SIZE
    non_pool_units = [u for u in pool_grp.units if u.key != pool_key]
    if non_pool_units:
        if all(u.offset_in_group is not None for u in non_pool_units):
            fixed_size = max(int(u.offset_in_group or 0) + u.size for u in non_pool_units)
        else:
            fixed_size = sum(u.size for u in non_pool_units)
    grp_align = pool_grp.align
    max_win = max(
        (
            iv.end - ((iv.start + grp_align - 1) & ~(grp_align - 1))
            for _wname, iv in carved
            if iv.end > ((iv.start + grp_align - 1) & ~(grp_align - 1))
        ),
        default=0,
    )
    upper = min(max_win - fixed_size, LIVE_TUNING_MAX_POOL_SIZE)
    _, sized = _binary_search_max_lt_pool(
        spec.ram_windows,
        build_groups=lambda ps: resize_lt_pool_ram_groups(
            ram_groups, pool_unit_key=pool_key, pool_size=ps
        ),
        upper_bound=upper,
        min_pool_size=LIVE_TUNING_MIN_POOL_SIZE,
        align=LIVE_TUNING_DEFAULT_POOL_ALIGN,
        ram_bounds=spec.ram_bounds,
        error_context=spec.code_layout_id,
    )
    return sized


def _resolve_base_can_id(
    spec: LayoutBuildSpec,
    request: BuildRequest,
    preserved: PreservedPatchState | None,
    *,
    has_ct: bool,
) -> int:
    if has_ct and "CAN_CFG" in request.configs and spec.can_cfg_read_base_id is not None:
        try:
            cfg_id = spec.can_cfg_read_base_id(bytes(request.configs["CAN_CFG"]))
        except ValueError as err:
            raise BuildPlanError(f"{spec.code_layout_id}: invalid CAN_CFG: {err}") from err
        if request.base_can_id is not None and request.base_can_id != cfg_id:
            raise BuildPlanError(
                f"{spec.code_layout_id}: base_can_id {request.base_can_id:#05x} conflicts "
                f"with CAN_CFG base ID {cfg_id:#05x}"
            )
        return cfg_id
    if request.base_can_id is not None:
        return request.base_can_id
    if (
        has_ct
        and preserved is not None
        and "CAN_CFG" in preserved.sections
        and spec.can_cfg_read_base_id is not None
    ):
        try:
            return spec.can_cfg_read_base_id(preserved.sections["CAN_CFG"])
        except ValueError as err:
            raise BuildPlanError(
                f"{spec.code_layout_id}: invalid preserved CAN_CFG: {err}"
            ) from err
    if preserved is not None and preserved.base_can_id > 0:
        return preserved.base_can_id
    return spec.default_base_can_id


def allocate_can_mailboxes(
    base_image: bytes,
    spec: LayoutBuildSpec,
    active_features: tuple[str, ...],
    request: BuildRequest,
    preserved: PreservedPatchState | None,
) -> tuple[MailboxAllocation | None, int, tuple[JournalEntry, ...], tuple[int, bytes] | None]:
    """Allocate HCAN1 TX/RX mailboxes and optional ROM table journal entry for a build."""
    has_ct = "can_telemetry" in active_features
    has_lt = "live_tuning" in active_features
    has_standalone_lt = has_lt and not has_ct and spec.live_tuning_standalone_can
    if not has_ct and not has_standalone_lt:
        return None, 0, (), None
    if spec.hcan1_mailbox_table is None:
        raise BuildPlanError(
            f"{spec.code_layout_id}: CAN features require hcan1_mailbox_table specification"
        )
    base_can_id = _resolve_base_can_id(spec, request, preserved, has_ct=has_ct)
    pre_scan = scan_mailbox_table(base_image, spec.hcan1_mailbox_table)
    use_icc_fallback = has_ct and not has_lt and not pre_scan.table_free_mailboxes
    alloc = allocate_mailboxes(
        base_image,
        spec.hcan1_mailbox_table,
        base_can_id=base_can_id,
        window_end=base_can_id + 0x0F,
        require_table_tx=has_ct and not use_icc_fallback,
        allow_off_table_mb31_mb0_fallback=use_icc_fallback,
        for_live_tuning=has_lt,
    )
    if not has_ct or alloc.tx_record_address is None:
        if has_ct and not alloc.uses_off_table_mb31_tx:
            raise BuildPlanError(
                f"{spec.code_layout_id}: CAN telemetry requires a table-backed or MB31/MB0 TX slot"
            )
        return alloc, base_can_id, (), None
    tx_addr = alloc.tx_record_address
    actual = base_image[tx_addr : tx_addr + 4]
    if actual not in _STOCK_INACTIVE_BYTES_SET:
        raise BuildPlanError(
            f"{spec.code_layout_id}: TX mailbox record at {tx_addr:#08x} is {actual.hex()}, "
            "expected stock inactive 0x05000000 or 0x00000000"
        )
    mb_record = struct.pack(">BBH", 0x04, 0x08, (base_can_id << 5) & 0xFFFF)
    return alloc, base_can_id, (JournalEntry(tx_addr, actual),), (tx_addr, mb_record)


@dataclass(frozen=True)
class HookWrite:
    """One resolved ROM hook patch to apply during ``build_rom``."""

    address: int
    stock_bytes: bytes
    replacement_bytes: bytes
    label: str


@dataclass(frozen=True)
class BuildPlan:
    """Complete deterministic plan produced by ``plan_build`` before mutating ROM bytes."""

    code_layout_id: str
    checksum_layout_id: str
    base_xmlid: str
    features: tuple[str, ...]
    has_mspe: bool
    features_mask: int
    flash_plan: AllocationPlan
    ram_plan: AllocationPlan
    mailbox_allocation: MailboxAllocation | None
    base_can_id: int
    hook_chains: Mapping[str, ResolvedHookChain]
    sibling_table: SiblingFeatureTable
    global_symbols: Mapping[str, int]
    symbols_by_feature: Mapping[str, Mapping[str, int]]
    sections: tuple[SectionEntry, ...]
    hooks_to_write: tuple[HookWrite, ...]
    journal_entries: tuple[JournalEntry, ...]
    mailbox_record_write: tuple[int, bytes] | None
    header_anchor_addr: int
    header: VqBuildHeader
    header_bytes: bytes
    cal_region_windows: tuple[AddressInterval, ...]
    requires_full_write: bool
    rolled_back_from: VqBuildHeader | None = None
    preserved: PreservedPatchState | None = None


@dataclass(frozen=True)
class BuiltRom:
    """Completed ROM bytes and metadata produced by ``build_rom``."""

    data: bytes
    plan: BuildPlan
    header: VqBuildHeader
    header_bytes: bytes
    rolled_back: bool
    preserved_sections: tuple[str, ...]
