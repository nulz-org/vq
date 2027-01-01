"""Dataclass types for layout-first ROM address profiles."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tools.rom_builder import allocator, mailbox

CAPABILITY_KEYS = frozenset({"map_switching", "rolling_launch", "can_telemetry"})
IGNITION_STATE_FAMILY_BYTES = 64


class AddressProfileError(ValueError):
    """Raised when an exact address profile is incomplete or inconsistent."""


@dataclass(frozen=True, order=True)
class AddressRange:
    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise AddressProfileError(f"invalid half-open range [{self.start:#x}, {self.end:#x})")

    @property
    def size(self) -> int:
        return self.end - self.start

    def contains(self, other: AddressRange) -> bool:
        return self.start <= other.start and other.end <= self.end

    def overlaps(self, other: AddressRange) -> bool:
        return self.start < other.end and other.start < self.end


@dataclass(frozen=True)
class HookBinding:
    key: str
    address: int
    stock: int
    base: int
    replacement: int


@dataclass(frozen=True)
class DiagnosticBinding:
    key: str
    did: int
    pointer_address: int
    target: int
    width: int


@dataclass(frozen=True)
class ExtraCvtcStorage:
    adapter: AddressRange
    pointer_table: int
    copies: tuple[int, ...]


@dataclass(frozen=True)
class FamilyStorage:
    key: str
    pointer_table: int
    copies: tuple[int, ...]


@dataclass(frozen=True)
class IgnitionStateStorage:
    adapter: AddressRange
    families: tuple[FamilyStorage, ...]

    @property
    def family_by_key(self) -> dict[str, FamilyStorage]:
        return {item.key: item for item in self.families}

    @property
    def ranges(self) -> tuple[AddressRange, ...]:
        result = [self.adapter]
        for item in self.families:
            result.append(AddressRange(item.pointer_table, item.pointer_table + 20))
            result.extend(
                AddressRange(address, address + IGNITION_STATE_FAMILY_BYTES)
                for address in item.copies
            )
        return tuple(result)


@dataclass(frozen=True)
class CruiseFreeProfile:
    rom: AddressRange
    ram: AddressRange
    startup_wrapper: AddressRange
    brake_mask: int
    port_ready_mask: int
    hcan1_init_mask: int
    rx_new_frame_mask: int
    mil_mask: int
    rpm_coarse_16bit: bool | None = None
    preserve_stock_mil: bool | None = None


@dataclass(frozen=True)
class EepromPersistenceProfile:
    rom: AddressRange
    ram: AddressRange
    page_a_address: int
    page_b_address: int
    pcdr_cs_mask: int
    pldr_ig_mask: int
    ig_on_mask: int
    start_mask: int
    shutdown_req_mask: int
    vbat_min_raw: int
    startup_cold_return_pc: int
    startup_warm_return_pc: int
    startup_shared_pointer: bool
    acquire_entry_word: int
    release_entry_word: int


@dataclass(frozen=True)
class Capabilities:
    map_switching: bool
    rolling_launch: bool
    can_telemetry: bool


@dataclass(frozen=True)
class AddressProfile:
    layout_id: str
    canonical_rom: str
    roms: tuple[str, ...]
    rom: str
    family: str
    layout_source: str
    mcu: str
    cvtc_model: str
    ignition_coordinator: str
    interp_model: str
    telemetry_completion: str
    sh7059_ram_test_audited: bool
    rom_size: int
    header_anchor_addr: int
    free_rom: AddressRange
    injected_rom: AddressRange
    free_ram: AddressRange
    injected_ram: AddressRange
    free_rom_windows: tuple[allocator.MemoryWindow, ...]
    free_ram_windows: tuple[allocator.MemoryWindow, ...]
    hcan1_mailbox_table: mailbox.Hcan1MailboxTableSpec
    capabilities: Capabilities
    map_families: tuple[tuple[str, int], ...]
    map_hooks: tuple[HookBinding, ...]
    map_symbols: tuple[tuple[str, int], ...]
    rolling_hooks: tuple[HookBinding, ...]
    rolling_diagnostics: tuple[DiagnosticBinding, ...]
    rolling_symbols: tuple[tuple[str, int], ...]
    can_hooks: tuple[HookBinding, ...]
    can_symbols: tuple[tuple[str, int], ...]
    telemetry_sources: tuple[tuple[str, int], ...]
    telemetry_unavailable: tuple[str, ...]
    telemetry_zero_source: int | None
    extra_cvtc_storage: ExtraCvtcStorage | None
    ignition_state_storage: IgnitionStateStorage | None
    evidence: tuple[tuple[str, str], ...]
    ignition_unreferenced_routine: AddressRange | None = None
    cruise_free: CruiseFreeProfile | None = None
    eeprom_persistence: EepromPersistenceProfile | None = None
    live_tuning_pool_size: int | None = None
    injected_can_rom: AddressRange | None = None

    @property
    def is_canonical_7mfk(self) -> bool:
        return self.layout_id == "7mfk"

    @property
    def throttle_container_unaligned(self) -> bool:
        """True iff the HR stock throttle container is not 4-byte aligned (requires mov.w)."""
        throttle_container = self.map_symbol_by_key.get("throttle_container")
        return throttle_container is not None and (throttle_container % 4) != 0

    @property
    def cf_rpm_coarse_16bit(self) -> bool:
        """Decoupled from cvtc_model=='single_exhaust': only frozen 7mfk reads 8-bit coarse RPM."""
        if self.cruise_free is not None and self.cruise_free.rpm_coarse_16bit is not None:
            return self.cruise_free.rpm_coarse_16bit
        return not self.is_canonical_7mfk

    @property
    def ms_feedback_preserve_stock_mil(self) -> bool:
        """Decoupled from cvtc_model=='single_exhaust': preserve stock MIL on all non-7mfk."""
        if self.cruise_free is not None and self.cruise_free.preserve_stock_mil is not None:
            return self.cruise_free.preserve_stock_mil
        return not self.is_canonical_7mfk

    @property
    def is_sh7059(self) -> bool:
        return self.mcu == "SH7059"

    @property
    def uses_mb1_alias_hcan1(self) -> bool:
        """True for 36/37-record HCAN1 drivers (SH7059 and facelift SH705828N Gen B)."""
        return self.hcan1_mailbox_table.uses_mb1_alias_driver

    @property
    def is_vq37(self) -> bool:
        return self.cvtc_model == "vvel_intake"

    @property
    def has_dual_cvtc(self) -> bool:
        return self.cvtc_model == "dual_cvtc"

    @property
    def has_gated_ignition(self) -> bool:
        return self.ignition_coordinator in ("vq37_gated_no_state", "vq37_gated_state")

    @property
    def has_fused_ignition(self) -> bool:
        return self.ignition_coordinator == "vq37_fused_state"

    @property
    def has_ignition_state_surfaces(self) -> bool:
        return self.ignition_coordinator in ("vq37_gated_state", "vq37_fused_state")

    @property
    def uses_tail_chain_completion(self) -> bool:
        return self.telemetry_completion == "tail_chain"

    @property
    def map_variant(self) -> str:
        if self.cvtc_model == "single_exhaust":
            return "single-cvtc"
        if self.cvtc_model == "dual_cvtc":
            return "dual-cvtc"
        if self.mcu == "SH7058" and self.ignition_coordinator == "vq37_gated_no_state":
            return "sh7058-jk78"
        if self.mcu == "SH7059" and self.ignition_coordinator == "vq37_gated_state":
            return "sh7059-1nd"
        if self.mcu == "SH7059" and self.ignition_coordinator == "vq37_fused_state":
            return "sh7059-fused"
        raise AddressProfileError(
            f"{self.layout_id}: unsupported archetype combination "
            f"({self.mcu!r}, {self.cvtc_model!r}, {self.ignition_coordinator!r})"
        )

    @property
    def telemetry_completion_variant(self) -> str:
        return "mailbox26-tail-chain" if self.uses_tail_chain_completion else "inline-mb28"

    @property
    def map_family_by_key(self) -> dict[str, int]:
        return dict(self.map_families)

    @property
    def map_hook_by_key(self) -> dict[str, HookBinding]:
        return {item.key: item for item in self.map_hooks}

    @property
    def map_symbol_by_key(self) -> dict[str, int]:
        return dict(self.map_symbols)

    @property
    def rolling_hook_by_key(self) -> dict[str, HookBinding]:
        return {item.key: item for item in self.rolling_hooks}

    @property
    def rolling_diagnostic_by_key(self) -> dict[str, DiagnosticBinding]:
        return {item.key: item for item in self.rolling_diagnostics}

    @property
    def rolling_symbol_by_key(self) -> dict[str, int]:
        return dict(self.rolling_symbols)

    @property
    def can_hook_by_key(self) -> dict[str, HookBinding]:
        return {item.key: item for item in self.can_hooks}

    @property
    def can_symbol_by_key(self) -> dict[str, int]:
        return dict(self.can_symbols)

    @property
    def telemetry_source_by_name(self) -> dict[str, int]:
        return dict(self.telemetry_sources)

    @property
    def enabled_capabilities(self) -> frozenset[str]:
        return frozenset(key for key in CAPABILITY_KEYS if bool(getattr(self.capabilities, key)))
