"""Layer-0 declarative build-spec and plan dataclasses for ``tools.rom_builder.builder``.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/_builder_types.py``. Contains
zero imports from ``tools.*``, ``romcore``, ``patches``, ``kb``, or third-party
packages.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from .errors import BuildPlanError

if TYPE_CHECKING:
    from collections.abc import Mapping

    from ._identify_parse import CodeFingerprintSpec
    from .allocator import AddressInterval, AllocationPlan, AtomicGroup, MemoryWindow
    from .feature_graph import FeatureCapability, ResolvedHookChain, SiblingFeatureTable
    from .mailbox import Hcan1MailboxTableSpec, MailboxAllocation
    from .vqbh import JournalEntry, PreservedPatchState, SectionEntry, VqBuildHeader


def _empty_map() -> Mapping[Any, Any]:
    return MappingProxyType({})


__all__ = [
    "BuildPlan",
    "BuildRequest",
    "BuiltRom",
    "ChainParticipantSpec",
    "CustomDataWriter",
    "DataSectionSpec",
    "HookWrite",
    "LayoutBuildSpec",
    "MapFamilySlotSpec",
    "StaticHookSpec",
    "TemplateUnitSpec",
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
    hcan1_mailbox_table: Hcan1MailboxTableSpec | None = None
    live_tuning_standalone_can: bool = False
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
