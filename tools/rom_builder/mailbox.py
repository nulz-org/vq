"""Layer-0 stdlib-only dual-bank HCAN1 mailbox scanner and TX/RX allocator.

Provides SH7058S/SH7059 HCAN-II (``0xFFFFD800``) Bank 0 (MB0..MB15) and
Bank 1 (MB16..MB31) register parameterization, stock ROM mailbox-table
scanning with SH7059 MB1 alias detection, custom CAN ID window validation,
and collision-free joint TX/RX mailbox allocation.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .errors import MailboxAllocationError

__all__ = [
    "CUSTOM_CAN_ID_MAX_BASE",
    "CUSTOM_CAN_ID_MIN",
    "CUSTOM_CAN_WINDOW_END_MAX",
    "GEN_D_MB0_RECORD_INDEX",
    "HCAN1_BASE",
    "HCAN1_GEN_B_VALID_TX_TYPES",
    "HCAN1_GEN_D_RX_TYPE",
    "HCAN1_GEN_D_TX_TYPE",
    "HCAN1_GEN_D_VALID_TX_TYPES",
    "HCAN1_INACTIVE_TYPE",
    "HCAN1_IRR1",
    "HCAN1_MAILBOX_BASE",
    "HCAN1_MAILBOX_STRIDE",
    "HCAN1_MB28_ABACK",
    "HCAN1_MB28_TXACK",
    "HCAN1_RECORD_STRIDE",
    "HCAN1_RX_TYPES",
    "HCAN1_ZERO_INACTIVE_TYPE",
    "RESERVED_DIAG_MAILBOXES",
    "SH7058_VALID_TX_TYPES",
    "SH7059_VALID_TX_TYPES",
    "STOCK_INACTIVE_RECORD",
    "STOCK_INACTIVE_RECORDS",
    "STOCK_ZERO_INACTIVE_RECORD",
    "TXCR1_PROHIBITED_TX_MAILBOX",
    "Hcan1BankRegisters",
    "Hcan1MailboxTableSpec",
    "MailboxAllocation",
    "MailboxRecord",
    "MailboxTableScan",
    "allocate_mailboxes",
    "bank_registers",
    "can_telemetry_symbols_for_registers",
    "live_tuning_symbols_for_registers",
    "scan_mailbox_table",
    "verify_can_id_window",
]

HCAN1_BASE = 0xFFFFD800
HCAN1_MAILBOX_BASE = 0xFFFFD900
HCAN1_MAILBOX_STRIDE = 0x20
HCAN1_IRR1 = 0xFFFFD808
HCAN1_MB28_TXACK = 0xFFFFD830
HCAN1_MB28_ABACK = 0xFFFFD838
HCAN1_RECORD_STRIDE = 4
HCAN1_INACTIVE_TYPE = 0x05
HCAN1_ZERO_INACTIVE_TYPE = 0x00
HCAN1_GEN_D_RX_TYPE = 0x0E
HCAN1_GEN_D_TX_TYPE = 0x0F
STOCK_INACTIVE_RECORD = 0x05000000
STOCK_ZERO_INACTIVE_RECORD = 0x00000000
STOCK_INACTIVE_RECORDS: frozenset[int] = frozenset(
    {STOCK_INACTIVE_RECORD, STOCK_ZERO_INACTIVE_RECORD}
)
GEN_D_MB0_RECORD_INDEX = 36
TXCR1_PROHIBITED_TX_MAILBOX = 31

RESERVED_DIAG_MAILBOXES: frozenset[int] = frozenset({27, 28, 29, 30})
SH7058_VALID_TX_TYPES: tuple[int, ...] = (0x03, 0x04)
HCAN1_GEN_B_VALID_TX_TYPES: tuple[int, ...] = (0x03, 0x04, 0x23, 0x53, 0xA3, 0xB3, 0xC3)
SH7059_VALID_TX_TYPES: tuple[int, ...] = (
    0x03,
    0x04,
    HCAN1_GEN_D_TX_TYPE,
    0x23,
    0x53,
    0xA3,
    0xB3,
    0xC3,
)
HCAN1_GEN_D_VALID_TX_TYPES: tuple[int, ...] = SH7059_VALID_TX_TYPES
HCAN1_RX_TYPES: frozenset[int] = frozenset({0x01, 0x02, HCAN1_GEN_D_RX_TYPE})

CUSTOM_CAN_ID_MIN = 0x001
CUSTOM_CAN_ID_MAX_BASE = 0x6F0
CUSTOM_CAN_WINDOW_END_MAX = 0x6FF

_MAX_TABLE_RECORDS = 64
_MAX_PHYSICAL_MAILBOX = 31
_BANK_SPLIT_MAILBOX = 16
_OFF_TABLE_MAX_RECORDS = 30
_MAX_BYTE = 0xFF


def _require_int(value: object, name: str) -> int:
    if type(value) is not int:
        raise MailboxAllocationError(f"{name} must be an integer, got {type(value).__name__}")
    return value


def _validate_mailbox_index(mailbox_index: int, name: str = "mailbox_index") -> int:
    idx = _require_int(mailbox_index, name)
    if not (0 <= idx <= _MAX_PHYSICAL_MAILBOX):
        raise MailboxAllocationError(f"{name} must be in 0..{_MAX_PHYSICAL_MAILBOX}, got {idx}")
    return idx


@dataclass(frozen=True)
class Hcan1MailboxTableSpec:
    """Bounds and record-type schema for a stock ROM HCAN1 mailbox table."""

    mailbox_table_start: int
    mailbox_record_count: int
    valid_tx_types: tuple[int, ...]
    off_table_mb31_available: bool

    def __post_init__(self) -> None:
        start = _require_int(self.mailbox_table_start, "mailbox_table_start")
        count = _require_int(self.mailbox_record_count, "mailbox_record_count")
        if start < 0:
            raise MailboxAllocationError(
                f"mailbox_table_start must be non-negative, got {start:#x}"
            )
        if not (1 <= count <= _MAX_TABLE_RECORDS):
            raise MailboxAllocationError(
                f"mailbox_record_count must be in 1..{_MAX_TABLE_RECORDS}, got {count}"
            )
        if not isinstance(self.valid_tx_types, tuple) or not self.valid_tx_types:
            raise MailboxAllocationError("valid_tx_types must be a non-empty tuple of ints")
        for kind in self.valid_tx_types:
            val = _require_int(kind, "valid_tx_types entry")
            if not (0 <= val <= _MAX_BYTE):
                raise MailboxAllocationError(
                    f"valid_tx_types entry must be in 0x00..0xFF, got {val:#x}"
                )
            if val in HCAN1_RX_TYPES or val in (HCAN1_INACTIVE_TYPE, HCAN1_ZERO_INACTIVE_TYPE):
                raise MailboxAllocationError(
                    f"valid_tx_types entry {val:#04x} overlaps RX/inactive firmware types"
                )
        if type(self.off_table_mb31_available) is not bool:
            raise MailboxAllocationError("off_table_mb31_available must be a boolean")
        if self.off_table_mb31_available and count > _OFF_TABLE_MAX_RECORDS:
            raise MailboxAllocationError(
                f"off_table_mb31_available requires mailbox_record_count <= "
                f"{_OFF_TABLE_MAX_RECORDS}, got {count}"
            )

    @property
    def uses_mb1_alias_driver(self) -> bool:
        """True for 36/37-record HCAN1 drivers (SH7059 and facelift SH705828N Gen B)."""
        return self.mailbox_record_count > _OFF_TABLE_MAX_RECORDS

    def record_address_for(self, mailbox_index: int) -> int | None:
        """Return the 4-byte ROM record address for ``mailbox_index`` or ``None`` if off-table."""
        idx = _validate_mailbox_index(mailbox_index)
        if idx == 0:
            if self.mailbox_record_count > GEN_D_MB0_RECORD_INDEX:
                return self.mailbox_table_start + GEN_D_MB0_RECORD_INDEX * HCAN1_RECORD_STRIDE
            return None
        table_limit = min(_MAX_PHYSICAL_MAILBOX, self.mailbox_record_count)
        if 1 <= idx <= table_limit:
            return self.mailbox_table_start + (idx - 1) * HCAN1_RECORD_STRIDE
        return None


@dataclass(frozen=True)
class Hcan1BankRegisters:
    """Resolved SH7058S/SH7059 HCAN-II bank registers and bitmask for one physical mailbox."""

    mailbox_index: int
    bank: int
    register_offset: int
    mailbox_ctrl: int
    mailbox_data: int
    mailbox_mask: int
    txpr: int
    txcr: int
    txack: int
    aback: int
    rxpr: int
    rfpr: int
    mbimr: int
    umsr: int
    irr1: int = HCAN1_IRR1


def bank_registers(mailbox_index: int) -> Hcan1BankRegisters:
    """Compute exact HCAN1 Bank 0 (MB0..15) or Bank 1 (MB16..31) register addresses."""
    idx = _validate_mailbox_index(mailbox_index)
    bank = 1 if idx >= _BANK_SPLIT_MAILBOX else 0
    register_offset = 0 if bank == 1 else 2
    mailbox_ctrl = HCAN1_MAILBOX_BASE + idx * HCAN1_MAILBOX_STRIDE
    return Hcan1BankRegisters(
        mailbox_index=idx,
        bank=bank,
        register_offset=register_offset,
        mailbox_ctrl=mailbox_ctrl,
        mailbox_data=mailbox_ctrl + 8,
        mailbox_mask=1 << (idx & 15),
        txpr=HCAN1_BASE + 0x20 + register_offset,
        txcr=HCAN1_BASE + 0x28 + register_offset,
        txack=HCAN1_BASE + 0x30 + register_offset,
        aback=HCAN1_BASE + 0x38 + register_offset,
        rxpr=HCAN1_BASE + 0x40 + register_offset,
        rfpr=HCAN1_BASE + 0x48 + register_offset,
        mbimr=HCAN1_BASE + 0x50 + register_offset,
        umsr=HCAN1_BASE + 0x58 + register_offset,
        irr1=HCAN1_IRR1,
    )


def can_telemetry_symbols_for_registers(
    tx_regs: Hcan1BankRegisters,
    rx_regs: Hcan1BankRegisters,
) -> dict[str, int]:
    """Build CAN Telemetry v3 HCAN1 symbol bindings for independent TX and RX banks."""
    return {
        "CAN_MAILBOX_CTRL": tx_regs.mailbox_ctrl,
        "CAN_TXPR": tx_regs.txpr,
        "CAN_TXCR": tx_regs.txcr,
        "CAN_TXACK": tx_regs.txack,
        "CAN_ABACK": tx_regs.aback,
        "CAN_TX_MBIMR": tx_regs.mbimr,
        "CAN_IRR1": tx_regs.irr1,
        "CAN_MAILBOX_MASK": tx_regs.mailbox_mask,
        "CAN_MB28_TXACK": HCAN1_MB28_TXACK,
        "CAN_MB28_ABACK": HCAN1_MB28_ABACK,
        "CAN_CTRL_MAILBOX": rx_regs.mailbox_ctrl,
        "CAN_CTRL_RXPR": rx_regs.rxpr,
        "CAN_CTRL_RFPR": rx_regs.rfpr,
        "CAN_CTRL_MBIMR": rx_regs.mbimr,
        "CAN_CTRL_UMSR": rx_regs.umsr,
        "CAN_CTRL_MAILBOX_MASK": rx_regs.mailbox_mask,
    }


def live_tuning_symbols_for_registers(
    tx_regs: Hcan1BankRegisters,
    rx_regs: Hcan1BankRegisters,
) -> dict[str, int]:
    """Build Live Tuning HCAN1 symbol bindings for independent TX and RX banks."""
    return {
        "LT_TX_MAILBOX": tx_regs.mailbox_ctrl,
        "LT_TX_MASK": tx_regs.mailbox_mask,
        "LT_TXPR": tx_regs.txpr,
        "LT_TXCR": tx_regs.txcr,
        "LT_TXACK": tx_regs.txack,
        "LT_ABACK": tx_regs.aback,
        "LT_TX_MBIMR": tx_regs.mbimr,
        "LT_IRR1": tx_regs.irr1,
        "LT_RX_MAILBOX": rx_regs.mailbox_ctrl,
        "LT_RX_MASK": rx_regs.mailbox_mask,
        "LT_RXPR": rx_regs.rxpr,
        "LT_RFPR": rx_regs.rfpr,
        "LT_RX_MBIMR": rx_regs.mbimr,
        "LT_UMSR": rx_regs.umsr,
    }


@dataclass(frozen=True)
class MailboxRecord:
    """One decoded 4-byte stock ROM HCAN1 mailbox configuration entry."""

    entry_index: int
    record_address: int
    raw_word: int
    firmware_type: int
    dlc: int
    can_id: int
    physical_mailbox: int
    is_inactive: bool

    @property
    def direction(self) -> str | None:
        if self.is_inactive:
            return None
        return "RX" if self.firmware_type in HCAN1_RX_TYPES else "TX"


@dataclass(frozen=True)
class MailboxTableScan:
    """Complete decoded occupancy and free-slot summary of a stock HCAN1 mailbox table."""

    spec: Hcan1MailboxTableSpec
    records: tuple[MailboxRecord, ...]
    occupied_mailboxes: frozenset[int]
    aliased_to_mb1_entries: tuple[int, ...]
    active_can_ids: frozenset[int]
    table_free_mailboxes: tuple[int, ...]
    off_table_free_mailboxes: tuple[int, ...]
    all_free_mailboxes: tuple[int, ...]
    off_table_rx_only_mailboxes: tuple[int, ...] = ()


@dataclass(frozen=True)
class MailboxAllocation:
    """Collision-free TX/RX HCAN1 mailbox assignment with independent bank registers."""

    tx_mailbox: int
    rx_mailbox: int
    tx_record_address: int | None
    rx_record_address: int | None
    tx_regs: Hcan1BankRegisters
    rx_regs: Hcan1BankRegisters
    scan: MailboxTableScan

    @property
    def uses_off_table_mb31_tx(self) -> bool:
        return self.tx_mailbox == TXCR1_PROHIBITED_TX_MAILBOX and self.tx_record_address is None

    @property
    def uses_off_table_mb0_rx(self) -> bool:
        return self.rx_mailbox == 0 and self.rx_record_address is None

    @property
    def txcr_write_prohibited(self) -> bool:
        """Renesas SH7058/SH7059 Section 17.8.3 forbids TXCR1[15] writes on MB31."""
        return self.tx_mailbox == TXCR1_PROHIBITED_TX_MAILBOX

    @property
    def live_tuning_allowed(self) -> bool:
        """Live Tuning writes TXCR on TX abort and cannot use MB31 TX or MB0 RX fallback."""
        return not self.txcr_write_prohibited and self.rx_mailbox != 0

    def can_telemetry_symbols(self) -> dict[str, int]:
        return can_telemetry_symbols_for_registers(self.tx_regs, self.rx_regs)

    def live_tuning_symbols(self) -> dict[str, int]:
        return live_tuning_symbols_for_registers(self.tx_regs, self.rx_regs)


def scan_mailbox_table(
    image: bytes | bytearray,
    spec: Hcan1MailboxTableSpec,
) -> MailboxTableScan:
    """Parse all stock HCAN1 mailbox records and determine occupied and free physical slots."""
    table_end = spec.mailbox_table_start + spec.mailbox_record_count * HCAN1_RECORD_STRIDE
    if table_end > len(image):
        raise MailboxAllocationError(
            f"stock HCAN1 mailbox table [{spec.mailbox_table_start:#x}, {table_end:#x}) "
            f"exceeds ROM image length {len(image):#x}"
        )

    allowed_types = HCAN1_RX_TYPES | {HCAN1_INACTIVE_TYPE} | set(spec.valid_tx_types)
    records: list[MailboxRecord] = []
    occupied: set[int] = set()
    aliased_to_mb1: list[int] = []
    active_can_ids: set[int] = set()

    for entry_index in range(spec.mailbox_record_count):
        record_address = spec.mailbox_table_start + entry_index * HCAN1_RECORD_STRIDE
        raw_word = struct.unpack_from(">I", image, record_address)[0]
        firmware_type = (raw_word >> 24) & 0xFF
        dlc = (raw_word >> 16) & 0xFF
        can_id = (raw_word & 0xFFFF) >> 5
        if raw_word == STOCK_ZERO_INACTIVE_RECORD:
            is_inactive = True
        else:
            if firmware_type not in allowed_types:
                raise MailboxAllocationError(
                    f"unreviewed stock HCAN1 record type {firmware_type:#04x} at "
                    f"{record_address:#x}"
                )
            is_inactive = firmware_type == HCAN1_INACTIVE_TYPE
        if entry_index == GEN_D_MB0_RECORD_INDEX:
            # Gen D rec[36] (table_start + 0x90, e.g. 0x0E08C400 CAN ID 0x620)
            # configures hardware MB0 directly and is NOT an MB1 alias.
            aliases_mb1 = False
            physical_mailbox = 0
        else:
            aliases_mb1 = (firmware_type & 0xF0) != 0 or entry_index > _OFF_TABLE_MAX_RECORDS
            physical_mailbox = 1 if aliases_mb1 else entry_index + 1
        record = MailboxRecord(
            entry_index=entry_index,
            record_address=record_address,
            raw_word=raw_word,
            firmware_type=firmware_type,
            dlc=dlc,
            can_id=can_id,
            physical_mailbox=physical_mailbox,
            is_inactive=is_inactive,
        )
        records.append(record)
        if not is_inactive:
            occupied.add(physical_mailbox)
            active_can_ids.add(can_id)
            if aliases_mb1:
                aliased_to_mb1.append(entry_index)

    table_limit = min(_MAX_PHYSICAL_MAILBOX, spec.mailbox_record_count)
    table_free = tuple(
        mb
        for mb in range(1, table_limit + 1)
        if mb not in occupied
        and mb not in RESERVED_DIAG_MAILBOXES
        and records[mb - 1].raw_word in STOCK_INACTIVE_RECORDS
    )
    off_table_free = (
        (_MAX_PHYSICAL_MAILBOX,)
        if spec.off_table_mb31_available and _MAX_PHYSICAL_MAILBOX not in occupied
        else ()
    )
    off_table_rx_only = (0,) if spec.off_table_mb31_available and 0 not in occupied else ()
    all_free = tuple(sorted((*table_free, *off_table_free)))

    return MailboxTableScan(
        spec=spec,
        records=tuple(records),
        occupied_mailboxes=frozenset(occupied),
        aliased_to_mb1_entries=tuple(aliased_to_mb1),
        active_can_ids=frozenset(active_can_ids),
        table_free_mailboxes=table_free,
        off_table_free_mailboxes=off_table_free,
        all_free_mailboxes=all_free,
        off_table_rx_only_mailboxes=off_table_rx_only,
    )


def verify_can_id_window(
    scan: MailboxTableScan,
    *,
    base_can_id: int = CUSTOM_CAN_ID_MAX_BASE,
    window_end: int = CUSTOM_CAN_WINDOW_END_MAX,
) -> None:
    """Verify ``[base_can_id, window_end]`` lies in ``0x001..0x6FF`` with zero stock collisions."""
    base = _require_int(base_can_id, "base_can_id")
    end = _require_int(window_end, "window_end")
    if not (CUSTOM_CAN_ID_MIN <= base <= end <= CUSTOM_CAN_WINDOW_END_MAX):
        raise MailboxAllocationError(
            f"custom CAN ID window [{base:#05x}, {end:#05x}] must satisfy "
            f"0x001 <= base_can_id <= window_end <= 0x6FF"
        )
    for record in scan.records:
        if record.is_inactive:
            continue
        if base <= record.can_id <= end:
            raise MailboxAllocationError(
                f"custom CAN ID {record.can_id:#05x} in window [{base:#05x}, {end:#05x}] "
                f"conflicts with stock HCAN1 mailbox {record.physical_mailbox} "
                f"({record.direction}, ROM record {record.entry_index + 1})"
            )


def _deduplicate(candidates: list[int]) -> tuple[int, ...]:
    seen: set[int] = set()
    ordered: list[int] = []
    for item in candidates:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return tuple(ordered)


def _tx_candidates(
    scan: MailboxTableScan,
    *,
    preferred_tx: int | None,
    require_table_tx: bool,
    for_live_tuning: bool = False,
) -> tuple[int, ...]:
    table_free = set(scan.table_free_mailboxes)
    eligible = table_free if require_table_tx else set(scan.all_free_mailboxes)
    if for_live_tuning:
        eligible = {mb for mb in eligible if mb != TXCR1_PROHIBITED_TX_MAILBOX}
    raw: list[int] = []
    if preferred_tx is not None and preferred_tx in eligible:
        raw.append(preferred_tx)
    raw.extend(mb for mb in range(26, 15, -1) if mb in eligible and mb in table_free)
    raw.extend(mb for mb in range(15, 0, -1) if mb in eligible and mb in table_free)
    if _MAX_PHYSICAL_MAILBOX in eligible:
        raw.append(_MAX_PHYSICAL_MAILBOX)
    return _deduplicate(raw)


def _rx_candidates(
    scan: MailboxTableScan,
    *,
    tx_mailbox: int,
    preferred_rx: int | None,
) -> tuple[int, ...]:
    free = set(scan.all_free_mailboxes)
    raw: list[int] = []
    if preferred_rx is not None and preferred_rx in free and preferred_rx != tx_mailbox:
        raw.append(preferred_rx)
    if _MAX_PHYSICAL_MAILBOX in free and tx_mailbox != _MAX_PHYSICAL_MAILBOX:
        raw.append(_MAX_PHYSICAL_MAILBOX)
    raw.extend(mb for mb in range(26, 15, -1) if mb in free and mb != tx_mailbox)
    raw.extend(mb for mb in range(15, 0, -1) if mb in free and mb != tx_mailbox)
    return _deduplicate(raw)


def allocate_mailboxes(  # noqa: PLR0913
    image: bytes | bytearray,
    spec: Hcan1MailboxTableSpec,
    *,
    preferred_tx: int | None = 26,
    preferred_rx: int | None = 31,
    base_can_id: int = CUSTOM_CAN_ID_MAX_BASE,
    window_end: int = CUSTOM_CAN_WINDOW_END_MAX,
    require_table_tx: bool = False,
    allow_off_table_mb31_mb0_fallback: bool = False,
    for_live_tuning: bool = False,
) -> MailboxAllocation:
    """Scan the stock HCAN1 table, verify CAN IDs, and jointly allocate ``tx != rx``.

    When ``allow_off_table_mb31_mb0_fallback`` is enabled (and ``for_live_tuning``
    and ``require_table_tx`` are both ``False``), zero-``table_free`` 30-record
    ICC ROMs (``1BF2A``, ``1CA5A``, ``1CJ1A``, ``1CJ1B``) fall back to off-table
    ``TX=MB31`` + ``RX=MB0`` for ``can_telemetry`` only; ``TXCR1[15]`` writes on
    MB31 remain strictly prohibited (SH7058 Section 17.8.3).
    """
    if preferred_tx is not None:
        _validate_mailbox_index(preferred_tx, "preferred_tx")
    if preferred_rx is not None:
        _validate_mailbox_index(preferred_rx, "preferred_rx")
    if type(require_table_tx) is not bool:
        raise MailboxAllocationError("require_table_tx must be a boolean")
    if type(allow_off_table_mb31_mb0_fallback) is not bool:
        raise MailboxAllocationError("allow_off_table_mb31_mb0_fallback must be a boolean")
    if type(for_live_tuning) is not bool:
        raise MailboxAllocationError("for_live_tuning must be a boolean")

    scan = scan_mailbox_table(image, spec)
    verify_can_id_window(scan, base_can_id=base_can_id, window_end=window_end)

    for tx_mb in _tx_candidates(
        scan,
        preferred_tx=preferred_tx,
        require_table_tx=require_table_tx,
        for_live_tuning=for_live_tuning,
    ):
        rx_options = _rx_candidates(scan, tx_mailbox=tx_mb, preferred_rx=preferred_rx)
        if rx_options:
            rx_mb = rx_options[0]
            return MailboxAllocation(
                tx_mailbox=tx_mb,
                rx_mailbox=rx_mb,
                tx_record_address=spec.record_address_for(tx_mb),
                rx_record_address=spec.record_address_for(rx_mb),
                tx_regs=bank_registers(tx_mb),
                rx_regs=bank_registers(rx_mb),
                scan=scan,
            )

    if (
        allow_off_table_mb31_mb0_fallback
        and not for_live_tuning
        and not require_table_tx
        and not scan.table_free_mailboxes
        and TXCR1_PROHIBITED_TX_MAILBOX in scan.off_table_free_mailboxes
        and 0 in scan.off_table_rx_only_mailboxes
    ):
        return MailboxAllocation(
            tx_mailbox=TXCR1_PROHIBITED_TX_MAILBOX,
            rx_mailbox=0,
            tx_record_address=None,
            rx_record_address=None,
            tx_regs=bank_registers(TXCR1_PROHIBITED_TX_MAILBOX),
            rx_regs=bank_registers(0),
            scan=scan,
        )

    if for_live_tuning and not scan.table_free_mailboxes:
        raise MailboxAllocationError(
            "live_tuning is disallowed on zero-table-free ICC ROMs "
            "(MB31 TX prohibits TXCR1[15] writes per SH7058 Section 17.8.3)"
        )

    raise MailboxAllocationError(
        "insufficient free HCAN1 mailboxes for distinct TX/RX allocation: "
        f"table_free={scan.table_free_mailboxes}, "
        f"off_table_free={scan.off_table_free_mailboxes}, "
        f"require_table_tx={require_table_tx}"
    )
