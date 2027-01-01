"""Nissan NCS CAN diagnostic service helpers: 0x30/0x31/0x32/0x3B, VIN CRC-16, keepalive."""

from __future__ import annotations

import contextlib
import importlib
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, cast

from nulz_studio_sdk import NegativeResponseError, ProtocolError

from .protocols_ncs_codec import (
    NISSAN_IO_CONCURRENT_GROUP1_LIDS,
    NISSAN_NCS_SESSION_EXTENDED,
    NISSAN_WORK_SUPPORT_APPLY,
    NISSAN_WORK_SUPPORT_FINISH,
    NISSAN_WORK_SUPPORT_STORE,
    NissanKeepaliveLoop,
    check_io_control_conflict,
    decode_support_bitmap_bank,
    nissan_active_procedure_guard,
)
from .protocols_ncs_dids import (
    NISSAN_NCS_EXCLUDED_DIDS,
    NISSAN_NCS_UNADVERTISED_PROBE_OVERRIDES,
)

if TYPE_CHECKING:
    import threading
    from collections.abc import Callable, Generator, Sequence


class _Crc16Module(Protocol):
    def vin_write_payload(self, vin: str | bytes) -> bytes: ...
    def verify_vin_readback(self, payload: bytes | bytearray | memoryview) -> tuple[str, bool]: ...


NISSAN_IO_CONTROL_STATUS = 0x01
NISSAN_IO_CONTROL_RETURN_TO_ECU = 0x11
NISSAN_IO_CONTROL_SHORT_TERM = 0x20

NISSAN_ROUTINE_START = 0x00
NISSAN_ROUTINE_POLL = 0x01
NISSAN_ROUTINE_STATUS_IN_PROGRESS = 0x01
NISSAN_ROUTINE_STATUS_COMPLETE = 0x02
NISSAN_ROUTINE_STATUS_ABORTED = 0x04

NISSAN_WORK_SUPPORT_VIN_LID = 0x81


def _import_crc16() -> _Crc16Module:
    """Resolve bundled ``crc16`` module in zip, directory, or repo mode."""
    pkg = __package__ if (__package__ is not None and __package__) else ""
    candidates = (
        *((f"{pkg}.vq_protocols.crc16",) if pkg else ()),
        "vq_protocols.crc16",
        "tools.protocols.crc16",
    )
    for mod_name in candidates:
        try:
            mod = importlib.import_module(mod_name)
        except ImportError:
            continue
        return cast("_Crc16Module", mod)
    raise RuntimeError("crc16 protocol helper is not bundled or installed")


@dataclass(frozen=True)
class NissanDiagnosticCapabilities:
    """Live capability snapshot queried via CAN ``0x30``/``0x31``/``0x32``/``0x3B``/``0x22``."""

    io_control_lids: frozenset[int]
    routine_start_rids: frozenset[int]
    routine_stop_rids: frozenset[int]
    work_support_lids: frozenset[int]
    work_support_banks: int
    supported_dids: frozenset[int]
    probed_unadvertised_dids: frozenset[int]
    nats_locked: bool


class _NissanNcsServicesMixin:
    """Service methods (0x30/0x31/0x32/0x3B/VIN/discovery/keepalive) for ``NissanNcsSession``."""

    if TYPE_CHECKING:
        _lock: threading.RLock
        _active_session: int
        _active_io_lids: set[int]
        _io_stop_candidates: dict[int, tuple[tuple[int, bytes], ...]]
        _active_rids: set[int]
        _active_ws_lids: set[int]
        _tx_attempted_actions: dict[str, tuple[str, int]]
        _keepalives: list[NissanKeepaliveLoop]
        _keepalives_lock: threading.Lock
        _sleep: Callable[[float], None]

        def _is_listen_only(self) -> bool: ...
        def _reset_extended_session_state(self) -> None: ...
        def _invalidate_session_cache(self) -> None: ...
        def _enter_after_sales_session_best_effort(self, *, timeout_s: float = ...) -> None: ...
        def start_diagnostic_session(
            self, session_type: int | None = ..., *, timeout_s: float = ...
        ) -> bytes: ...
        def uds_request(self, sid: int, data: bytes = ..., *, timeout_s: float = ...) -> bytes: ...
        def read_data_by_local_identifier(
            self, lid: int, params: bytes = ..., *, timeout_s: float = ...
        ) -> bytes: ...
        def read_data_by_identifier(self, dids: list[int], *, timeout_s: float = ...) -> bytes: ...
        def tester_present(
            self, *, suppress_response: bool = ..., timeout_s: float = ...
        ) -> None: ...

    def _require_writable(self, label: str) -> None:
        if self._is_listen_only():
            raise ProtocolError(f"cannot run {label} in listen-only mode")

    @contextlib.contextmanager
    def nissan_service_transaction(self) -> Generator[None]:
        """Serialize multi-step diagnostic service calls under the session lock."""
        with self._lock:
            yield

    def nissan_pause(self, delay_s: float) -> None:
        """Sleep for ``delay_s`` using the session's configured sleep hook."""
        if delay_s > 0.0:
            self._sleep(delay_s)

    def _effective_active_io_lids(self) -> frozenset[int]:
        """Return confirmed active ``0x30`` IOLIDs plus unresolved TX-attempted IOLIDs."""
        return frozenset(
            self._active_io_lids
            | {iid for kind, iid in self._tx_attempted_actions.values() if kind == "io_control"}
        )

    def nissan_check_io_conflict(self, lid: int) -> frozenset[int]:
        """Return currently tracked or TX-attempted ``0x30`` IOLIDs conflicting with ``lid``."""
        with self._lock:
            return check_io_control_conflict(self._effective_active_io_lids(), int(lid) & 0xFF)

    def nissan_active_io_lids(self) -> frozenset[int]:
        """Return all confirmed or TX-attempted ``0x30`` IOLIDs active on this session."""
        with self._lock:
            return self._effective_active_io_lids()

    def nissan_set_io_stop_candidates(
        self, lid: int, candidates: Sequence[tuple[int, bytes]]
    ) -> None:
        """Register ordered ``(control_option, state)`` stop fallbacks for ``lid``."""
        with self._lock:
            lid_b = int(lid) & 0xFF
            seq = tuple((int(opt) & 0xFF, bytes(data)) for opt, data in candidates)
            if seq:
                self._io_stop_candidates[lid_b] = seq
            else:
                self._io_stop_candidates.pop(lid_b, None)

    def nissan_query_io_bitmap(
        self,
        *,
        banks: tuple[int, ...] = (0x00, 0x20, 0x40, 0x60),
        timeout_s: float = 1.5,
    ) -> frozenset[int]:
        """Query live SID ``0x30`` support bitmap banks fail-closed with S3 recovery."""
        with self._lock:
            self._require_writable("Active Test bitmap (0x30)")
            self._enter_after_sales_session_best_effort(timeout_s=min(timeout_s, 1.5))
            try:
                supported, banks_read, nats_locked = self._query_local_bitmap_banks(
                    0x30, banks, strict=True, timeout_s=min(timeout_s, 1.5)
                )
            except NegativeResponseError as exc:
                if exc.nrc != 0x80 or self._active_session != NISSAN_NCS_SESSION_EXTENDED:
                    raise
                self._reset_extended_session_state()
                self.start_diagnostic_session(
                    NISSAN_NCS_SESSION_EXTENDED, timeout_s=min(timeout_s, 1.0)
                )
                supported, banks_read, nats_locked = self._query_local_bitmap_banks(
                    0x30, banks, strict=True, timeout_s=min(timeout_s, 1.5)
                )
            if nats_locked:
                raise ProtocolError(
                    "ECU denied 0x30 capability bitmap query (NATS-locked or NRC 0x22)"
                )
            if banks_read == 0:
                raise ProtocolError("ECU rejected live 0x30 0x00 support bitmap query")
            return supported

    def _try_release_io_candidates(
        self,
        lid_b: int,
        candidates: tuple[tuple[int, bytes], ...],
        *,
        timeout_s: float,
    ) -> bytes:
        last_exc: NegativeResponseError | None = None
        for idx, (opt_b, state) in enumerate(candidates):
            try:
                resp = bytes(
                    self.uds_request(0x30, bytes((lid_b, opt_b)) + state, timeout_s=timeout_s)
                )
            except NegativeResponseError as exc:
                if exc.nrc not in (0x12, 0x13, 0x31) or idx + 1 >= len(candidates):
                    raise
                last_exc = exc
            else:
                self._active_io_lids.discard(lid_b)
                self._io_stop_candidates.pop(lid_b, None)
                self._clear_stopped_tx_attempts("io_control", lid_b)
                return resp
        assert last_exc is not None  # noqa: S101
        raise last_exc

    def nissan_release_io_control(self, lid: int, *, timeout_s: float = 1.0) -> bytes:
        """Release ``lid`` via registered stop fallbacks without re-marking it active."""
        with self._lock:
            lid_b = int(lid) & 0xFF
            self._require_writable(f"Active Test stop (0x30 0x{lid_b:02X})")
            self._enter_after_sales_session_best_effort(timeout_s=timeout_s)
            candidates = self._io_stop_candidates.get(
                lid_b, ((NISSAN_IO_CONTROL_RETURN_TO_ECU, b""),)
            )
            try:
                return self._try_release_io_candidates(lid_b, candidates, timeout_s=timeout_s)
            except NegativeResponseError as exc:
                if exc.nrc != 0x80 or self._active_session != NISSAN_NCS_SESSION_EXTENDED:
                    raise
                self._reset_extended_session_state()
                self.start_diagnostic_session(
                    NISSAN_NCS_SESSION_EXTENDED, timeout_s=min(timeout_s, 1.0)
                )
                return self._try_release_io_candidates(lid_b, candidates, timeout_s=timeout_s)

    def nissan_mark_action_tx_attempted(self, action_id: str, wire_kind: str, item_id: int) -> None:
        """Record that ``action_id`` passed pre-TX guards and is about to transmit."""
        with self._lock:
            self._tx_attempted_actions[action_id] = (wire_kind, int(item_id) & 0xFF)

    def nissan_clear_action_tx_attempted(self, action_id: str) -> None:
        """Clear pending wire-TX attempt marker for ``action_id``."""
        with self._lock:
            self._tx_attempted_actions.pop(action_id, None)

    def nissan_action_needs_wire_stop(self, action_id: str, wire_kind: str, item_id: int) -> bool:
        """Return True iff ``action_id`` is active or attempted wire TX on this session."""
        with self._lock:
            if action_id in self._tx_attempted_actions:
                return True
            ident = int(item_id) & 0xFF
            if wire_kind == "io_control":
                return ident in self._active_io_lids
            if wire_kind == "routine":
                return ident in self._active_rids
            if wire_kind == "work_support":
                return ident in self._active_ws_lids
            return False

    def nissan_verify_service_supported(
        self,
        sid: int,
        item_id: int,
        *,
        label: str,
        banked: bool = True,
        timeout_s: float = 1.5,
    ) -> None:
        """Enter extended session ``0xC0`` and verify ``item_id`` in live ECU bitmaps."""
        with self._lock:
            ident = int(item_id) & 0xFF
            self._require_writable(f"{label} 0x{ident:02X}")
            self._enter_after_sales_session_best_effort(timeout_s=min(timeout_s, 1.5))
            bank_base = (((ident - 1) // 0x20) * 0x20) if (banked and ident > 0) else 0x00
            supported, banks_read, nats_locked = self._query_local_bitmap_banks(
                int(sid) & 0xFF, (bank_base,), timeout_s=min(timeout_s, 1.5)
            )
            if nats_locked:
                raise ProtocolError(
                    f"Cannot start {label} 0x{ident:02X}: ECU denied 0x{sid:02X} bitmap query "
                    "(NATS-locked or NRC 0x22)"
                )
            if banks_read == 0 or ident not in supported:
                raise ProtocolError(
                    f"{label} 0x{ident:02X} is not advertised by this "
                    f"ECU's live 0x{sid:02X} 0x{bank_base:02X} support bitmap"
                )

    def nissan_io_control(
        self,
        lid: int,
        control_option: int,
        state: bytes = b"",
        *,
        check_conflict: bool = True,
        timeout_s: float = 1.0,
    ) -> bytes:
        """Execute CAN SID ``0x30`` IO Control with Group-0/Group-1 conflict guard."""
        with self._lock:
            self._require_writable("Active Test (0x30)")
            self._enter_after_sales_session_best_effort(timeout_s=timeout_s)
            lid_b, opt_b = int(lid) & 0xFF, int(control_option) & 0xFF
            conflicts = (
                check_io_control_conflict(self._effective_active_io_lids(), lid_b)
                if opt_b == NISSAN_IO_CONTROL_SHORT_TERM
                else frozenset()
            )
            if check_conflict and conflicts:
                joined = ", ".join(f"0x{x:02X}" for x in sorted(conflicts))
                raise ProtocolError(
                    f"Active Test 0x{lid_b:02X} conflicts with active IOLIDs [{joined}]; "
                    "release via 30 <LID> 11 first to prevent ECU reset of all active outputs"
                )
            req = bytes((lid_b, opt_b)) + bytes(state)
            try:
                resp = bytes(self.uds_request(0x30, req, timeout_s=timeout_s))
            except NegativeResponseError as exc:
                if exc.nrc == 0x22 and conflicts:
                    self._active_io_lids.clear()
                    io_keys = [
                        aid
                        for aid, (kind, _iid) in self._tx_attempted_actions.items()
                        if kind == "io_control"
                    ]
                    for aid in io_keys:
                        self._tx_attempted_actions.pop(aid, None)
                raise
            if opt_b == NISSAN_IO_CONTROL_SHORT_TERM:
                self._active_io_lids.add(lid_b)
            elif opt_b == NISSAN_IO_CONTROL_RETURN_TO_ECU:
                self._active_io_lids.discard(lid_b)
            return resp

    def nissan_work_support(
        self,
        lid: int,
        value: int = 0,
        control: int = NISSAN_WORK_SUPPORT_APPLY,
        *,
        timeout_s: float = 1.0,
    ) -> bytes:
        """Execute CAN SID ``0x3B`` Work Support (bitmap banks 0..3, u8 LIDs, Bank 3 LID 0x63)."""
        with self._lock:
            self._require_writable("Work Support (0x3B)")
            self._enter_after_sales_session_best_effort(timeout_s=timeout_s)
            lid_byte = int(lid) & 0xFF
            if lid_byte in (0x00, 0x20, 0x40, 0x60):
                body = self.uds_request(0x3B, bytes((lid_byte,)), timeout_s=timeout_s)
                if not body or body[0] != lid_byte:
                    raise ProtocolError(
                        f"unexpected 0x3B 0x{lid_byte:02X} response: {body.hex(' ')}"
                    )
                return bytes(body[1:])
            ctrl_byte = int(control)
            if ctrl_byte not in (
                NISSAN_WORK_SUPPORT_APPLY,
                NISSAN_WORK_SUPPORT_STORE,
                NISSAN_WORK_SUPPORT_FINISH,
            ):
                raise ProtocolError(f"invalid Work Support control byte 0x{ctrl_byte:X}")
            payload = (
                struct.pack(">BHB", lid_byte, int(value) & 0xFFFF, ctrl_byte)
                if lid_byte == 0x63
                else bytes((lid_byte, int(value) & 0xFF, ctrl_byte))
            )
            body = self.uds_request(0x3B, payload, timeout_s=timeout_s)
            if not body or body[0] != lid_byte:
                raise ProtocolError(f"unexpected 0x3B response for LID 0x{lid_byte:02X}")
            if ctrl_byte == NISSAN_WORK_SUPPORT_APPLY:
                self._active_ws_lids.add(lid_byte)
            elif ctrl_byte in (NISSAN_WORK_SUPPORT_STORE, NISSAN_WORK_SUPPORT_FINISH):
                self._active_ws_lids.discard(lid_byte)
            return bytes(body[1:])

    def nissan_start_routine(
        self,
        rid: int,
        *,
        option: int = NISSAN_ROUTINE_START,
        params: bytes = b"",
        timeout_s: float = 1.0,
    ) -> int:
        """Start CAN SID ``0x31`` routine (``31 <RID> <opt> [params]``) and return status."""
        with self._lock:
            self._require_writable("Routine Control (0x31)")
            rid_b = int(rid) & 0xFF
            if rid_b == 0x00:
                raise ProtocolError("use nissan_discover_capabilities() to query 0x31 0x00")
            self._enter_after_sales_session_best_effort(timeout_s=timeout_s)
            req = bytes((rid_b, int(option) & 0xFF)) + bytes(params)
            body = self.uds_request(0x31, req, timeout_s=timeout_s)
            if len(body) < 2 or body[0] != rid_b:
                raise ProtocolError(
                    f"unexpected 0x31 response for RID 0x{rid_b:02X}: {body.hex(' ')}"
                )
            status = int(body[1])
            if status == NISSAN_ROUTINE_STATUS_IN_PROGRESS:
                self._active_rids.add(rid_b)
            else:
                self._active_rids.discard(rid_b)
            return status

    def nissan_poll_routine(self, rid: int, *, timeout_s: float = 1.0) -> int:
        """Poll running CAN SID ``0x31`` routine status via ``31 <RID> 01`` (no CAN 0x33)."""
        with self._lock:
            self._require_writable("Routine Control poll (0x31)")
            self._enter_after_sales_session_best_effort(timeout_s=timeout_s)
            rid_b = int(rid) & 0xFF
            if rid_b == 0x00:
                raise ProtocolError("cannot poll routine status on bitmap RID 0x00")
            body = self.uds_request(0x31, bytes((rid_b, NISSAN_ROUTINE_POLL)), timeout_s=timeout_s)
            if len(body) < 2 or body[0] != rid_b:
                raise ProtocolError(
                    f"unexpected 0x31 poll response for RID 0x{rid_b:02X}: {body.hex(' ')}"
                )
            status = int(body[1])
            if status != NISSAN_ROUTINE_STATUS_IN_PROGRESS:
                self._active_rids.discard(rid_b)
            return status

    def nissan_stop_routine(self, rid: int, *, option: int = 0x00, timeout_s: float = 1.0) -> bytes:
        """Stop CAN SID ``0x32`` routine via ``32 <RID> 00``."""
        with self._lock:
            self._require_writable("Stop Routine (0x32)")
            self._enter_after_sales_session_best_effort(timeout_s=timeout_s)
            rid_b = int(rid) & 0xFF
            if rid_b == 0x00:
                raise ProtocolError("cannot stop bitmap RID 0x00")
            body = self.uds_request(0x32, bytes((rid_b, int(option) & 0xFF)), timeout_s=timeout_s)
            if not body or body[0] != rid_b:
                raise ProtocolError(
                    f"unexpected 0x32 response for RID 0x{rid_b:02X}: {body.hex(' ')}"
                )
            self._active_rids.discard(rid_b)
            return bytes(body[1:])

    def nissan_write_vin(
        self,
        vin: str | bytes,
        *,
        verify_readback: bool = True,
        timeout_s: float = 2.0,
    ) -> str:
        """Write 17-char ASCII VIN + 2B LE CRC-16/X-25 via ``3B 81`` and verify via ``21 81``."""
        crc_mod = _import_crc16()
        payload19 = crc_mod.vin_write_payload(vin)
        expected_vin = payload19[:17].decode("ascii")
        with self._lock:
            self._require_writable("VIN Registration (0x3B 0x81)")
            self._enter_after_sales_session_best_effort(timeout_s=min(timeout_s, 1.0))
            body = self.uds_request(
                0x3B, bytes((NISSAN_WORK_SUPPORT_VIN_LID,)) + payload19, timeout_s=timeout_s
            )
            if not body or body[0] != NISSAN_WORK_SUPPORT_VIN_LID:
                raise ProtocolError(f"unexpected 0x3B 0x81 response: {body.hex(' ')}")
            if verify_readback:
                readback = self.read_data_by_local_identifier(
                    NISSAN_WORK_SUPPORT_VIN_LID, timeout_s=timeout_s
                )
                got_vin, crc_ok = crc_mod.verify_vin_readback(readback)
                if not crc_ok or got_vin != expected_vin:
                    raise ProtocolError(
                        f"VIN 0x21 0x81 readback mismatch: got {got_vin!r} (crc_ok={crc_ok}), "
                        f"expected {expected_vin!r}"
                    )
            return expected_vin

    def _query_local_bitmap_banks(
        self,
        sid: int,
        bases: tuple[int, ...],
        *,
        probe_all_banks: bool = False,
        strict: bool = False,
        timeout_s: float = 1.0,
    ) -> tuple[frozenset[int], int, bool]:
        found: set[int] = set()
        banks_read = 0
        nats_locked = False
        for idx, base in enumerate(bases):
            try:
                body = self.uds_request(sid, bytes((base,)), timeout_s=timeout_s)
            except NegativeResponseError as exc:
                if exc.nrc == 0x80:
                    raise
                if exc.nrc == 0x22 and idx == 0:
                    nats_locked = True
                elif strict and idx > 0:
                    raise ProtocolError(
                        f"ECU rejected continuation 0x{sid:02X} 0x{base:02X} support bitmap "
                        f"(NRC 0x{exc.nrc:02X})"
                    ) from exc
                break
            if len(body) < 5 or body[0] != base:
                if strict:
                    raise ProtocolError(
                        f"malformed 0x{sid:02X} 0x{base:02X} support bitmap response: "
                        f"{body.hex(' ')}"
                    )
                break
            ids, has_next = decode_support_bitmap_bank(base, body[1:5])
            found.update(ids)
            banks_read += 1
            if not has_next and not probe_all_banks:
                break
            if strict and has_next and idx + 1 >= len(bases):
                raise ProtocolError(
                    f"ECU advertised unqueried 0x{sid:02X} bitmap banks beyond 0x{base:02X}"
                )
        return frozenset(found), banks_read, nats_locked

    def _query_sid22_bitmap_family(
        self,
        family_hi: int,
        max_banks: int,
        *,
        timeout_s: float = 1.0,
    ) -> frozenset[int]:
        found: set[int] = set()
        for bank in range(max_banks):
            base_did = (family_hi << 8) | (bank * 0x20)
            try:
                body = self.read_data_by_identifier([base_did], timeout_s=timeout_s)
            except NegativeResponseError as exc:
                if exc.nrc == 0x80:
                    raise
                break
            except ProtocolError:
                break
            if len(body) < 6 or ((body[0] << 8) | body[1]) != base_did:
                break
            ids, has_next = decode_support_bitmap_bank(base_did, body[2:6])
            found.update(ids)
            if not has_next:
                break
        return frozenset(found)

    def _probe_unadvertised_dids(
        self,
        advertised: frozenset[int],
        *,
        timeout_s: float = 1.0,
    ) -> frozenset[int]:
        probed: set[int] = set()
        for did in NISSAN_NCS_UNADVERTISED_PROBE_OVERRIDES:
            if did in advertised or did in NISSAN_NCS_EXCLUDED_DIDS:
                continue
            if did == 0x1166 and not ({0x1164, 0x1165} & advertised):
                continue
            try:
                body = self.read_data_by_identifier([did], timeout_s=timeout_s)
            except (NegativeResponseError, ProtocolError):
                continue
            if len(body) >= 3 and ((body[0] << 8) | body[1]) == did:
                probed.add(did)
        return frozenset(probed)

    def _query_sid22_supported_dids(
        self,
        *,
        probe_unadvertised_dids: bool,
        timeout_s: float = 1.0,
    ) -> tuple[frozenset[int], frozenset[int]]:
        dids: set[int] = set()
        for fam, max_b in ((0x11, 5), (0x12, 5), (0x13, 1), (0x15, 1)):
            dids.update(self._query_sid22_bitmap_family(fam, max_b, timeout_s=timeout_s))
        dids.difference_update(NISSAN_NCS_EXCLUDED_DIDS)
        advertised = frozenset(dids)
        probed: frozenset[int] = (
            self._probe_unadvertised_dids(advertised, timeout_s=timeout_s)
            if probe_unadvertised_dids
            else frozenset()
        )
        return advertised, probed

    def _run_discover_capabilities_once(
        self,
        *,
        probe_unadvertised_dids: bool,
        timeout_s: float,
    ) -> NissanDiagnosticCapabilities:
        self._enter_after_sales_session_best_effort(timeout_s=timeout_s)
        io_lids, _b30, nats30 = self._query_local_bitmap_banks(
            0x30, (0x00, 0x20, 0x40, 0x60), timeout_s=timeout_s
        )
        r_start, _b31, _n31 = self._query_local_bitmap_banks(0x31, (0x00,), timeout_s=timeout_s)
        r_stop, _b32, _n32 = self._query_local_bitmap_banks(0x32, (0x00,), timeout_s=timeout_s)
        ws_lids, ws_banks, nats3b = self._query_local_bitmap_banks(
            0x3B, (0x00, 0x20, 0x40, 0x60), probe_all_banks=True, timeout_s=timeout_s
        )
        advertised, probed = self._query_sid22_supported_dids(
            probe_unadvertised_dids=probe_unadvertised_dids,
            timeout_s=timeout_s,
        )
        return NissanDiagnosticCapabilities(
            io_control_lids=io_lids,
            routine_start_rids=r_start,
            routine_stop_rids=r_stop,
            work_support_lids=ws_lids,
            work_support_banks=ws_banks,
            supported_dids=advertised | probed,
            probed_unadvertised_dids=probed,
            nats_locked=nats30 or nats3b,
        )

    def nissan_discover_capabilities(
        self,
        *,
        probe_unadvertised_dids: bool = True,
        timeout_s: float = 1.0,
    ) -> NissanDiagnosticCapabilities:
        """Query live ECU bitmaps across ``0x30``, ``0x31``, ``0x32``, ``0x3B``, and ``0x22``."""
        with self._lock:
            self._require_writable("diagnostic capability discovery")
            try:
                return self._run_discover_capabilities_once(
                    probe_unadvertised_dids=probe_unadvertised_dids,
                    timeout_s=timeout_s,
                )
            except NegativeResponseError as exc:
                if exc.nrc != 0x80 or self._active_session != NISSAN_NCS_SESSION_EXTENDED:
                    raise
                self._reset_extended_session_state()
                self.start_diagnostic_session(
                    NISSAN_NCS_SESSION_EXTENDED, timeout_s=min(timeout_s, 1.0)
                )
                return self._run_discover_capabilities_once(
                    probe_unadvertised_dids=probe_unadvertised_dids,
                    timeout_s=timeout_s,
                )

    def _stop_routine_with_retry(
        self,
        rid: int,
        *,
        timeout_s: float,
        stop_retries: int,
        stop_retry_delay_s: float,
    ) -> bool:
        for attempt in range(max(1, int(stop_retries))):
            try:
                self.nissan_stop_routine(rid, option=0x00, timeout_s=timeout_s)
            except NegativeResponseError as exc:
                if exc.nrc != 0x23 or attempt + 1 >= max(1, int(stop_retries)):
                    return False
                if stop_retry_delay_s > 0.0:
                    self._sleep(stop_retry_delay_s)
            except Exception:  # noqa: BLE001
                return False
            else:
                return True
        return False

    def _clear_stopped_tx_attempts(self, wire_kind: str, item_id: int) -> None:
        done = [
            aid
            for aid, target in self._tx_attempted_actions.items()
            if target == (wire_kind, item_id)
        ]
        for aid in done:
            self._tx_attempted_actions.pop(aid, None)

    def release_active_procedures(
        self,
        *,
        return_default_session: bool = False,
        timeout_s: float = 0.5,
        stop_retries: int = 5,
        stop_retry_delay_s: float = 0.02,
    ) -> None:
        """Best-effort release of tracked or TX-attempted ``0x30``/``0x31``/``0x3B`` procedures."""
        with self._lock:
            tx_targets = set(self._tx_attempted_actions.values())
            io_lids = sorted(
                self._active_io_lids | {iid for kind, iid in tx_targets if kind == "io_control"}
            )
            rids = sorted(
                self._active_rids | {iid for kind, iid in tx_targets if kind == "routine"}
            )
            ws_lids = sorted(
                self._active_ws_lids | {iid for kind, iid in tx_targets if kind == "work_support"}
            )
            for lid in io_lids:
                with contextlib.suppress(Exception):
                    self.nissan_release_io_control(lid, timeout_s=timeout_s)
            for rid in rids:
                if self._stop_routine_with_retry(
                    rid,
                    timeout_s=timeout_s,
                    stop_retries=stop_retries,
                    stop_retry_delay_s=stop_retry_delay_s,
                ):
                    self._clear_stopped_tx_attempts("routine", rid)
            for lid in ws_lids:
                with contextlib.suppress(Exception):
                    self.nissan_work_support(
                        lid, 0x00, NISSAN_WORK_SUPPORT_FINISH, timeout_s=timeout_s
                    )
                    self._clear_stopped_tx_attempts("work_support", lid)
            if return_default_session:
                with contextlib.suppress(Exception):
                    self.uds_request(0x10, b"\x81", timeout_s=timeout_s)
                    self._invalidate_session_cache()

    def _register_keepalive(self, loop: NissanKeepaliveLoop) -> None:
        with self._keepalives_lock:
            if loop not in self._keepalives:
                self._keepalives.append(loop)

    def _unregister_keepalive(self, loop: NissanKeepaliveLoop) -> None:
        with self._keepalives_lock:
            if loop in self._keepalives:
                self._keepalives.remove(loop)

    def _stop_attached_keepalives(self) -> None:
        with self._keepalives_lock:
            loops = list(self._keepalives)
            self._keepalives.clear()
        for loop in loops:
            with contextlib.suppress(Exception):
                loop.stop()

    def nissan_keepalive(
        self, *, interval_s: float = 1.5, timeout_s: float = 0.5
    ) -> NissanKeepaliveLoop:
        return NissanKeepaliveLoop(self, interval_s=interval_s, timeout_s=timeout_s)

    def nissan_procedure_guard(
        self,
        *,
        return_default_session: bool = False,
        timeout_s: float = 0.5,
    ) -> contextlib.AbstractContextManager[None]:
        return nissan_active_procedure_guard(
            self, return_default_session=return_default_session, timeout_s=timeout_s
        )


__all__ = [
    "NISSAN_IO_CONCURRENT_GROUP1_LIDS",
    "NISSAN_IO_CONTROL_RETURN_TO_ECU",
    "NISSAN_IO_CONTROL_SHORT_TERM",
    "NISSAN_IO_CONTROL_STATUS",
    "NISSAN_ROUTINE_POLL",
    "NISSAN_ROUTINE_START",
    "NISSAN_ROUTINE_STATUS_ABORTED",
    "NISSAN_ROUTINE_STATUS_COMPLETE",
    "NISSAN_ROUTINE_STATUS_IN_PROGRESS",
    "NISSAN_WORK_SUPPORT_VIN_LID",
    "NissanDiagnosticCapabilities",
    "NissanKeepaliveLoop",
    "_NissanNcsServicesMixin",
    "check_io_control_conflict",
    "decode_support_bitmap_bank",
    "nissan_active_procedure_guard",
]
