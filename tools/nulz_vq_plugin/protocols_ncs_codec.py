"""Nissan NCS CAN SID 0x2C / 0x21 / 0x23 wire framing helpers and standard DIDs."""

from __future__ import annotations

import contextlib
import re
import struct
import threading
from typing import TYPE_CHECKING, Protocol, Self

from nulz_studio_sdk import DtcEntry, ProtocolError, decode_j2012_dtc

from .protocols_ncs_dids import (
    NISSAN_NCS_DIDS_BY_ID,
    NISSAN_NCS_EXCLUDED_DIDS,
    NISSAN_NCS_STANDARD_DIDS,
    NISSAN_NCS_UNADVERTISED_PROBE_OVERRIDES,
)

if TYPE_CHECKING:
    from collections.abc import Collection, Generator, Mapping, Sequence

NISSAN_NCS_PROTOCOL_ID = "nissan_ncs"

NISSAN_NCS_SESSION_DEFAULT = 0x81
NISSAN_NCS_SESSION_EXTENDED = 0xC0
NISSAN_NCS_SESSION_ENGINEERING = 0xFB

# CAN ISO-TP SID 0x2C (DynamicallyDefineLocalIdentifier) verified across all 34 layouts.
NISSAN_DYNAMIC_LID = 0xE0
NISSAN_DYNAMIC_LID_MIN = 0xE0
NISSAN_DYNAMIC_LID_MAX = 0xEF
NISSAN_DYNAMIC_LID_MAX_BYTES = 62
NISSAN_DYNAMIC_MAX_REQ_PAYLOAD = 99
NISSAN_DYNAMIC_MODE_LOCAL_ID = 0x01
NISSAN_DYNAMIC_MODE_COMMON_ID = 0x02
NISSAN_DYNAMIC_MODE_MEMORY_ADDR = 0x03
NISSAN_DYNAMIC_MODE_CLEAR = 0x04
NISSAN_DYNAMIC_ALLOWED_DID_HIGH: frozenset[int] = frozenset({0x11, 0x12, 0x13, 0x15})
NISSAN_SID23_MAX_CHUNK = 63

# MCU on-chip RAM bounds (SH7058 0xFFFF0000..0xFFFFBFFF; SH7059 0xFFFE8000..0xFFFFBFFF).
NISSAN_SH7058_RAM_WINDOW: tuple[int, int] = (0xFFFF0000, 0xFFFFBFFF)
NISSAN_SH7059_RAM_WINDOW: tuple[int, int] = (0xFFFE8000, 0xFFFFBFFF)

# Legacy K-Line/DDL2 0x21 transmission-mode constants (not accepted on CAN 0x21).
NISSAN_DYNAMIC_TXM_SINGLE = 0x04
NISSAN_DYNAMIC_TXM_CONTINUOUS = 0x06

NISSAN_WORK_SUPPORT_APPLY = 0x00
NISSAN_WORK_SUPPORT_STORE = 0x55
NISSAN_WORK_SUPPORT_FINISH = 0xFF

_MAX_MODE03_SPANS_FIRST = (NISSAN_DYNAMIC_MAX_REQ_PAYLOAD - 1) // 7  # 14 (1 + 14*7 = 99 B)
_MAX_MODE03_SPANS_CHAIN = (NISSAN_DYNAMIC_MAX_REQ_PAYLOAD - 6) // 7  # 13 (1 + 5 + 13*7 = 97 B)
_MAX_MODE02_ENTRIES_FIRST = (NISSAN_DYNAMIC_MAX_REQ_PAYLOAD - 1) // 6  # 16 (1 + 16*6 = 97 B)
_MAX_MODE02_ENTRIES_CHAIN = (NISSAN_DYNAMIC_MAX_REQ_PAYLOAD - 6) // 6  # 15 (1 + 5 + 15*6 = 96 B)


def validate_ram_window(raw: object) -> tuple[int, int]:
    """Validate an on-chip SH7058/SH7059 RAM window ``(lo, hi)`` fail-closed."""
    if not isinstance(raw, (tuple, list)) or len(raw) != 2:
        raise ProtocolError(f"ram_window must be a 2-tuple (lo, hi), got {raw!r}")
    lo_raw, hi_raw = raw[0], raw[1]
    if (
        isinstance(lo_raw, bool)
        or isinstance(hi_raw, bool)
        or not isinstance(lo_raw, int)
        or not isinstance(hi_raw, int)
    ):
        raise ProtocolError(f"ram_window bounds must be integers, got {raw!r}")
    min_lo, max_hi = NISSAN_SH7059_RAM_WINDOW
    if lo_raw < min_lo or hi_raw > max_hi or lo_raw > hi_raw:
        raise ProtocolError(
            f"ram_window 0x{lo_raw:08X}..0x{hi_raw:08X} outside allowed on-chip RAM "
            f"0x{min_lo:08X}..0x{max_hi:08X}"
        )
    return (lo_raw, hi_raw)


def coalesce_ram_spans(
    addresses: Sequence[int],
    *,
    ram_window: tuple[int, int] = NISSAN_SH7059_RAM_WINDOW,
) -> tuple[tuple[int, int], ...]:
    """Validate RAM byte addresses fail-closed and coalesce contiguous ascending spans.

    Stock CAN ``0x2C`` checks ``slot_idx > 63`` only at entry start and performs zero
    address validation in mode ``0x03``; the client must enforce ``1 <= total <= 62``
    and strict on-chip RAM bounds before transmitting.
    """
    if not addresses:
        raise ProtocolError("nissan_define_dynamic_lid requires at least one byte address")
    if len(addresses) > NISSAN_DYNAMIC_LID_MAX_BYTES:
        raise ProtocolError(
            f"Nissan dynamic LID supports at most {NISSAN_DYNAMIC_LID_MAX_BYTES} bytes"
        )
    lo, hi = ram_window
    spans: list[tuple[int, int]] = []
    for raw_addr in addresses:
        addr = int(raw_addr)
        if not (lo <= addr <= hi):
            raise ProtocolError(
                f"RAM address 0x{addr:08X} outside allowed on-chip RAM window "
                f"0x{lo:08X}..0x{hi:08X}"
            )
        if spans and spans[-1][0] + spans[-1][1] == addr and spans[-1][1] < 0xFF:
            spans[-1] = (spans[-1][0], spans[-1][1] + 1)
        else:
            spans.append((addr, 1))
    return tuple(spans)


def build_0x2c_memory_requests(
    spans: Sequence[tuple[int, int]],
    *,
    start_lid: int = NISSAN_DYNAMIC_LID,
) -> tuple[tuple[int, bytes], ...]:
    """Encode ``(addr, size)`` spans into one or more chained CAN ``0x2C`` mode-``0x03`` PDUs.

    Returns ``((lid, payload_without_sid), ...)``. Fresh definitions always begin at
    ``0xE0`` (up to 14 spans); additional spans chain through ``0xE1..0xEF`` (up to 13
    spans each) using the 5-byte ``0x01`` self-reference prefix required by ECU silicon.
    """
    if start_lid != NISSAN_DYNAMIC_LID:
        raise ProtocolError(
            f"fresh CAN 0x2C dynamic LID must start at 0x{NISSAN_DYNAMIC_LID:02X}, "
            f"got 0x{int(start_lid) & 0xFF:02X}"
        )
    if not spans:
        raise ProtocolError("0x2C memory definition requires at least one span")
    total_bytes = sum(int(sz) for _addr, sz in spans)
    if not (1 <= total_bytes <= NISSAN_DYNAMIC_LID_MAX_BYTES):
        raise ProtocolError(
            f"0x2C total byte count {total_bytes} outside 1..{NISSAN_DYNAMIC_LID_MAX_BYTES}"
        )

    requests: list[tuple[int, bytes]] = []
    cursor = 0
    step_lid = NISSAN_DYNAMIC_LID
    prev_total = 0
    pos_in_rec = 1

    while cursor < len(spans):
        if step_lid > NISSAN_DYNAMIC_LID_MAX:
            raise ProtocolError("0x2C span count exceeds chained LID range 0xE0..0xEF")
        is_first = step_lid == NISSAN_DYNAMIC_LID
        limit = _MAX_MODE03_SPANS_FIRST if is_first else _MAX_MODE03_SPANS_CHAIN
        chunk = spans[cursor : cursor + limit]
        req = bytearray([step_lid])
        if not is_first:
            req.extend((NISSAN_DYNAMIC_MODE_LOCAL_ID, 0x01, prev_total, step_lid - 1, 0x01))
        for addr, size in chunk:
            sz = int(size)
            if sz <= 0 or sz > NISSAN_DYNAMIC_LID_MAX_BYTES:
                raise ProtocolError(f"invalid 0x2C span size {sz}")
            req.append(NISSAN_DYNAMIC_MODE_MEMORY_ADDR)
            req.append(pos_in_rec & 0xFF)
            req.append(sz & 0xFF)
            req.extend(struct.pack(">I", int(addr)))
            pos_in_rec += sz
            prev_total += sz
        if len(req) > NISSAN_DYNAMIC_MAX_REQ_PAYLOAD:
            raise ProtocolError(f"0x2C payload exceeds {NISSAN_DYNAMIC_MAX_REQ_PAYLOAD} bytes")
        requests.append((step_lid, bytes(req)))
        cursor += len(chunk)
        step_lid += 1

    return tuple(requests)


def build_0x2c_did_requests(
    did_entries: Sequence[tuple[int, int]],
    *,
    start_lid: int = NISSAN_DYNAMIC_LID,
) -> tuple[tuple[int, bytes], ...]:
    """Encode ``(did, size)`` pairs into CAN ``0x2C`` mode-``0x02`` (common DID) payloads."""
    if start_lid != NISSAN_DYNAMIC_LID:
        raise ProtocolError(
            f"fresh CAN 0x2C dynamic LID must start at 0x{NISSAN_DYNAMIC_LID:02X}, "
            f"got 0x{int(start_lid) & 0xFF:02X}"
        )
    if not did_entries:
        raise ProtocolError("0x2C DID definition requires at least one DID")
    total_bytes = sum(int(sz) for _did, sz in did_entries)
    if not (1 <= total_bytes <= NISSAN_DYNAMIC_LID_MAX_BYTES):
        raise ProtocolError(
            f"0x2C total byte count {total_bytes} outside 1..{NISSAN_DYNAMIC_LID_MAX_BYTES}"
        )

    requests: list[tuple[int, bytes]] = []
    cursor = 0
    step_lid = NISSAN_DYNAMIC_LID
    prev_total = 0
    pos_in_rec = 1

    while cursor < len(did_entries):
        if step_lid > NISSAN_DYNAMIC_LID_MAX:
            raise ProtocolError("0x2C DID count exceeds chained LID range 0xE0..0xEF")
        is_first = step_lid == NISSAN_DYNAMIC_LID
        limit = _MAX_MODE02_ENTRIES_FIRST if is_first else _MAX_MODE02_ENTRIES_CHAIN
        chunk = did_entries[cursor : cursor + limit]
        req = bytearray([step_lid])
        if not is_first:
            req.extend((NISSAN_DYNAMIC_MODE_LOCAL_ID, 0x01, prev_total, step_lid - 1, 0x01))
        for did, size in chunk:
            did_i = int(did) & 0xFFFF
            did_hi = (did_i >> 8) & 0xFF
            did_lo = did_i & 0xFF
            if did_hi not in NISSAN_DYNAMIC_ALLOWED_DID_HIGH:
                raise ProtocolError(
                    f"CAN 0x2C mode 0x02 does not support DID family 0x{did_hi:02X} "
                    f"(allowed: 0x11, 0x12, 0x13, 0x15)"
                )
            sz = int(size)
            if sz <= 0 or sz > NISSAN_DYNAMIC_LID_MAX_BYTES:
                raise ProtocolError(f"invalid 0x2C DID size {sz}")
            req.extend((NISSAN_DYNAMIC_MODE_COMMON_ID, pos_in_rec & 0xFF, sz, did_hi, did_lo, 0x01))
            pos_in_rec += sz
            prev_total += sz
        requests.append((step_lid, bytes(req)))
        cursor += len(chunk)
        step_lid += 1

    return tuple(requests)


def build_0x2c_clear_request(lid: int = NISSAN_DYNAMIC_LID) -> bytes:
    """Build exact 2-byte CAN ``0x2C`` mode-``0x04`` clear payload ``<lid> 0x04``."""
    lid_i = int(lid) & 0xFF
    if not (NISSAN_DYNAMIC_LID_MIN <= lid_i <= NISSAN_DYNAMIC_LID_MAX):
        raise ProtocolError(f"CAN 0x2C clear LID 0x{lid_i:02X} outside 0xE0..0xEF")
    return bytes((lid_i, NISSAN_DYNAMIC_MODE_CLEAR))


def opt_int(options: Mapping[str, object], key: str, default: int) -> int:
    val = options.get(key, default)
    if isinstance(val, (int, float, str)) and not isinstance(val, bool):
        return int(val)
    return int(default)


def opt_float(options: Mapping[str, object], key: str, default: float) -> float:
    val = options.get(key, default)
    if isinstance(val, (int, float, str)) and not isinstance(val, bool):
        return float(val)
    return float(default)


def clean_ascii(raw: bytes) -> str:
    return bytes(b for b in raw if 0x20 <= b <= 0x7E).decode("ascii", errors="ignore").strip()


_ECU_ID_2183_TOKEN_RE = re.compile(rb"[A-Za-z0-9][A-Za-z0-9-]{3,}")


def parse_nissan_2183_ecu_id(payload: bytes) -> str:
    """Extract the clean Nissan ASCII ECU/part ID from a ``21 83`` response payload."""
    tokens = [
        tok.decode("ascii", errors="ignore").strip("-")
        for tok in _ECU_ID_2183_TOKEN_RE.findall(payload)
    ]
    tokens = [tok for tok in tokens if len(tok) >= 4 and any(ch.isalpha() for ch in tok)]
    if tokens:
        return max(tokens, key=len)
    return clean_ascii(payload)


_KWP_STORAGE_LABELS: dict[int, str] = {
    0x03: "active",
    0x02: "confirmed",
    0x01: "pending",
}


def decode_kwp_dtc_status_label(status_byte: int) -> str:
    """Decode ISO 14230-3 KWP2000 statusOfDTC (with UDS low-bit fallback)."""
    st = int(status_byte) & 0xFF
    storage = (st >> 5) & 0x03
    if storage == 0x03:
        return "active"
    if storage == 0x02 or (st & 0x80):
        return "confirmed"
    if storage in _KWP_STORAGE_LABELS:
        return _KWP_STORAGE_LABELS[storage]
    for mask, label in ((0x08, "confirmed"), (0x04, "pending"), (0x01, "active")):
        if st & mask:
            return label
    return "stored"


def validate_mem_span(
    address: int,
    size: int,
    *,
    addr_bytes: int,
    size_bytes: int,
) -> tuple[int, int]:
    """Validate address/size bounds for a CAN SID ``0x23`` read request."""
    if not (1 <= addr_bytes <= 4) or not (1 <= size_bytes <= 4):
        raise ProtocolError("addr_bytes and size_bytes must be in 1..4")
    addr_i = int(address)
    size_i = int(size)
    if size_i <= 0:
        raise ProtocolError(f"size must be positive, got {size_i}")
    max_addr = 1 << (8 * addr_bytes)
    if addr_i < 0 or addr_i + size_i > max_addr:
        raise ProtocolError(
            f"memory span [0x{addr_i:X}, 0x{addr_i + size_i:X}) out of range "
            f"for addr_bytes={addr_bytes}"
        )
    return addr_i, size_i


def decode_kwp_dtc_records(body: bytes) -> list[DtcEntry]:
    if not body:
        return []
    count = min(body[0], len(body[1:]) // 3)
    records = body[1:]
    out: list[DtcEntry] = []
    for idx in range(count):
        off = idx * 3
        raw16 = (records[off] << 8) | records[off + 1]
        code = decode_j2012_dtc(raw16)
        if code is None:
            continue
        st = records[off + 2]
        out.append(
            DtcEntry(
                code=code,
                raw_code=raw16,
                status=decode_kwp_dtc_status_label(st),
                status_byte=st,
            )
        )
    return out


# Silicon-verified Group 1 concurrent allowlist from the identical 32-byte SID 0x30 conflict
# matrix across all 34 layouts (JK08A:0x022DE8 / 1EK7A:0x02331C). Every other IOLID is Group 0
# (strict single-slot: conflict returns NRC 0x22 AND resets all active tests via 0x0002E76E).
NISSAN_IO_CONCURRENT_GROUP1_LIDS: frozenset[int] = frozenset(
    {0x05, 0x06, 0x0C, 0x0D, 0x0E, 0x0F, 0x2B, 0x33, 0x34, 0x41, 0x42, 0x61, 0x62}
)


class _KeepaliveTarget(Protocol):
    def tester_present(self, *, suppress_response: bool = ..., timeout_s: float = ...) -> None: ...


class _GuardTarget(Protocol):
    def release_active_procedures(
        self, *, return_default_session: bool = ..., timeout_s: float = ...
    ) -> None: ...


def check_io_control_conflict(
    active_lids: Collection[int],
    candidate_lid: int,
) -> frozenset[int]:
    """Return active IOLIDs conflicting with ``candidate_lid`` under the 32-byte ECU mask.

    Starting any conflicting IOLID causes Hitachi CAN firmware to return NRC ``0x22``
    and immediately reset all active ``0x30`` outputs; callers must release conflicting
    LIDs with ``30 <LID> 11`` first.
    """
    cand = int(candidate_lid) & 0xFF
    others = {int(lid) & 0xFF for lid in active_lids} - {cand}
    if not others:
        return frozenset()
    if cand in NISSAN_IO_CONCURRENT_GROUP1_LIDS:
        return frozenset(lid for lid in others if lid not in NISSAN_IO_CONCURRENT_GROUP1_LIDS)
    return frozenset(others)


def decode_support_bitmap_bank(base_id: int, bitmap4: bytes) -> tuple[frozenset[int], bool]:
    """Decode one 4-byte MSB-first Nissan support bitmap bank into ``(ids, has_next_bank)``."""
    if len(bitmap4) < 4:
        raise ProtocolError(
            f"support bitmap bank 0x{base_id:X} requires 4 bytes, got {len(bitmap4)}"
        )
    supported: set[int] = set()
    for offset in range(1, 32):
        byte_idx = (offset - 1) // 8
        bit_mask = 0x80 >> ((offset - 1) % 8)
        if bitmap4[byte_idx] & bit_mask:
            supported.add(base_id + offset)
    has_next = bool(bitmap4[3] & 0x01)
    return frozenset(supported), has_next


class NissanKeepaliveLoop:
    """Background ``3E 01`` TesterPresent loop protecting extended session against S3=5.0 s."""

    def __init__(
        self,
        session: _KeepaliveTarget,
        *,
        interval_s: float = 1.5,
        timeout_s: float = 0.5,
    ) -> None:
        if interval_s <= 0.0 or interval_s >= 4.5:
            raise ValueError(f"keepalive interval must be in (0, 4.5) s, got {interval_s}")
        self._session = session
        self._interval_s = float(interval_s)
        self._timeout_s = float(timeout_s)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.sent_count = 0
        self.last_error: str = ""

    def _run(self) -> None:
        while not self._stop.wait(self._interval_s):
            if not getattr(self._session, "is_open", True):
                break
            try:
                self._session.tester_present(suppress_response=False, timeout_s=self._timeout_s)
                self.sent_count += 1
            except Exception as exc:  # noqa: BLE001
                if not getattr(self._session, "is_open", True):
                    break
                self.last_error = str(exc)

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        reg = getattr(self._session, "_register_keepalive", None)
        if callable(reg):
            reg(self)
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="nissan-ncs-keepalive", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            if self._thread is not threading.current_thread():
                self._thread.join(timeout=max(0.5, self._interval_s + 0.5))
            self._thread = None
        unreg = getattr(self._session, "_unregister_keepalive", None)
        if callable(unreg):
            unreg(self)

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


@contextlib.contextmanager
def nissan_active_procedure_guard(
    session: _GuardTarget,
    *,
    return_default_session: bool = False,
    timeout_s: float = 0.5,
) -> Generator[None]:
    """Guarantee release of tracked ``0x30`` IOLIDs and ``0x31`` routines on exit."""
    try:
        yield
    finally:
        session.release_active_procedures(
            return_default_session=return_default_session,
            timeout_s=timeout_s,
        )


__all__ = [
    "NISSAN_DYNAMIC_ALLOWED_DID_HIGH",
    "NISSAN_DYNAMIC_LID",
    "NISSAN_DYNAMIC_LID_MAX",
    "NISSAN_DYNAMIC_LID_MAX_BYTES",
    "NISSAN_DYNAMIC_LID_MIN",
    "NISSAN_DYNAMIC_MODE_CLEAR",
    "NISSAN_DYNAMIC_MODE_COMMON_ID",
    "NISSAN_DYNAMIC_MODE_LOCAL_ID",
    "NISSAN_DYNAMIC_MODE_MEMORY_ADDR",
    "NISSAN_DYNAMIC_TXM_CONTINUOUS",
    "NISSAN_DYNAMIC_TXM_SINGLE",
    "NISSAN_IO_CONCURRENT_GROUP1_LIDS",
    "NISSAN_NCS_DIDS_BY_ID",
    "NISSAN_NCS_EXCLUDED_DIDS",
    "NISSAN_NCS_PROTOCOL_ID",
    "NISSAN_NCS_SESSION_DEFAULT",
    "NISSAN_NCS_SESSION_ENGINEERING",
    "NISSAN_NCS_SESSION_EXTENDED",
    "NISSAN_NCS_STANDARD_DIDS",
    "NISSAN_NCS_UNADVERTISED_PROBE_OVERRIDES",
    "NISSAN_SH7058_RAM_WINDOW",
    "NISSAN_SH7059_RAM_WINDOW",
    "NISSAN_SID23_MAX_CHUNK",
    "NISSAN_WORK_SUPPORT_APPLY",
    "NISSAN_WORK_SUPPORT_FINISH",
    "NISSAN_WORK_SUPPORT_STORE",
    "NissanKeepaliveLoop",
    "build_0x2c_clear_request",
    "build_0x2c_did_requests",
    "build_0x2c_memory_requests",
    "check_io_control_conflict",
    "clean_ascii",
    "coalesce_ram_spans",
    "decode_kwp_dtc_records",
    "decode_kwp_dtc_status_label",
    "decode_support_bitmap_bank",
    "nissan_active_procedure_guard",
    "opt_float",
    "opt_int",
    "parse_nissan_2183_ecu_id",
    "validate_mem_span",
    "validate_ram_window",
]
