"""Self-contained ISO 14230-2/3 KWP2000 K-Line framing and client for Bosch MPC555 TCM."""

from __future__ import annotations

import contextlib
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from nulz_studio_sdk import NegativeResponseError, ProtocolError, TransportError

from .tcm_flasher_crypto import (
    MPC555_BAUD_CUSTOM_24BIT_ID,
    MPC555_FORBIDDEN_BAUD_IDS,
    decode_mpc555_baud_selector,
    encode_mpc555_baud_selector,
    validate_mpc555_baudrate,
)

if TYPE_CHECKING:
    from collections.abc import Callable


class _KlineConnection(Protocol):
    def read_bytes(self, size: int, *, timeout_s: float = ...) -> bytes: ...
    def write_bytes(self, data: bytes) -> object: ...


KWP_INIT_BAUDRATE = 10_400
KWP_SID_START_SESSION = 0x10
KWP_SID_ECU_RESET = 0x11
KWP_SID_READ_FREEZE_FRAME = 0x12
KWP_SID_CLEAR_DTC = 0x14
KWP_SID_READ_DTC_STATUS = 0x17
KWP_SID_READ_DTC_BY_STATUS = 0x18
KWP_SID_READ_ECU_ID = 0x1A
KWP_SID_READ_DATA_BY_LOCAL_ID = 0x21
KWP_SID_READ_DATA_BY_COMMON_ID = 0x22
KWP_SID_READ_MEM_BY_ADDR = 0x23
KWP_SID_SECURITY_ACCESS = 0x27
KWP_SID_DEFINE_DYNAMIC_LID = 0x2C
KWP_SID_START_ROUTINE_BY_LOCAL_ID = 0x31
KWP_SID_REQUEST_ROUTINE_RESULTS = 0x33
KWP_SID_REQUEST_DOWNLOAD = 0x34
KWP_SID_TRANSFER_DATA = 0x36
KWP_SID_REQUEST_TRANSFER_EXIT = 0x37
KWP_SID_TESTER_PRESENT = 0x3E
KWP_SID_NEGATIVE_RESPONSE = 0x7F
KWP_SID_START_COMM = 0x81
KWP_SID_STOP_COMM = 0x82
KWP_SID_ACCESS_TIMING = 0x83
KWP_SID_DDL2_READ_DTCS = 0xA2
KWP_SID_DDL2_READ_BYTE = 0xA4
KWP_SID_DDL2_DEFINE_MONITOR_LIST = 0xAC
KWP_NRC_RESPONSE_PENDING = 0x78

KWP_DDL2_MODE_SINGLE = 0x04
KWP_DDL2_MODE_CONTINUOUS = 0x06

KWP_TCM_TARGET_ADDR = 0x18
KWP_TESTER_SOURCE_ADDR = 0xF1
KWP_SESSION_DEFAULT = 0x81
KWP_SESSION_PROGRAMMING = 0x85
KWP_BAUD_CUSTOM_24BIT_ID = MPC555_BAUD_CUSTOM_24BIT_ID

# Conservative ISO 14230-2 K-Line framing/turnaround floor (10 bits/byte + P4 5 ms/byte
# on TX, P3_min 55 ms, P2_max 50 ms, multi-byte RX and adapter/USB jitter).
KWP_KLINE_TX_P4_MARGIN_S = 0.005
KWP_KLINE_FRAME_OVERHEAD_BYTES = 5
KWP_KLINE_BASE_TURNAROUND_S = 0.70


class KwpKlineTimeoutError(ProtocolError):
    """Raised when waiting for a KWP2000 K-Line frame or byte stream times out."""


def kline_wire_timeout_floor(
    payload_len: int,
    *,
    baudrate: int = KWP_INIT_BAUDRATE,
) -> float:
    """Return a K-Line-safe minimum single-request timeout for ``payload_len`` bytes."""
    eff_baud = max(1200, int(baudrate))
    tx_bytes = max(1, int(payload_len)) + KWP_KLINE_FRAME_OVERHEAD_BYTES
    return KWP_KLINE_BASE_TURNAROUND_S + tx_bytes * (10.0 / eff_baud + KWP_KLINE_TX_P4_MARGIN_S)


@dataclass(frozen=True)
class KwpFrame:
    target: int | None
    source: int | None
    payload: bytes


def _kwp_checksum(frame_no_cs: bytes) -> int:
    return sum(frame_no_cs) & 0xFF


def _encode_kwp2000_frame(
    payload: bytes,
    *,
    target: int,
    source: int,
    include_checksum: bool = True,
) -> bytes:
    n = len(payload)
    if n == 0 or n > 255:
        raise ProtocolError(f"KWP2000 payload length must be in 1..255, got {n}")
    header = (
        bytes((0x80 | n, target & 0xFF, source & 0xFF))
        if n <= 63
        else bytes((0x80, target & 0xFF, source & 0xFF, n))
    )
    body = header + bytes(payload)
    return (body + bytes((_kwp_checksum(body),))) if include_checksum else body


def _parse_kwp2000_header(raw: bytes) -> tuple[int | None, int | None, int, int]:
    if len(raw) < 2:
        raise ProtocolError(f"KWP2000 frame too short ({len(raw)} B)")
    fmt = raw[0]
    fmt_mode = fmt & 0xC0
    if fmt_mode == 0x40:
        raise ProtocolError(f"Unsupported CARB format byte 0x{fmt:02X}")
    idx = 1
    target: int | None = None
    source: int | None = None
    if fmt_mode in (0x80, 0xC0):
        if len(raw) < 4:
            raise ProtocolError("Truncated KWP2000 addressed header")
        target = raw[1]
        source = raw[2]
        idx += 2
    length = fmt & 0x3F
    if length == 0:
        if idx >= len(raw):
            raise ProtocolError("Truncated KWP2000 extended length byte")
        length = raw[idx]
        idx += 1
    if length == 0:
        raise ProtocolError("KWP2000 frame declared zero payload length")
    return target, source, idx, idx + length


def _decode_kwp2000_frame(raw: bytes, *, has_checksum: bool) -> KwpFrame:
    target, source, idx, payload_end = _parse_kwp2000_header(raw)
    if has_checksum:
        if len(raw) != payload_end + 1:
            raise ProtocolError(
                f"KWP2000 length mismatch: expected {payload_end + 1} B, got {len(raw)} B"
            )
        expected_cs = _kwp_checksum(raw[:payload_end])
        if raw[payload_end] != expected_cs:
            raise ProtocolError(
                f"KWP2000 checksum mismatch: got 0x{raw[payload_end]:02X}, "
                f"expected 0x{expected_cs:02X}"
            )
        return KwpFrame(target=target, source=source, payload=bytes(raw[idx:payload_end]))
    if len(raw) == payload_end or (
        len(raw) == payload_end + 1 and raw[payload_end] == _kwp_checksum(raw[:payload_end])
    ):
        return KwpFrame(target=target, source=source, payload=bytes(raw[idx:payload_end]))
    raise ProtocolError(
        f"KWP2000 message length mismatch: expected {payload_end} B, got {len(raw)} B"
    )


class Kwp2000KlineClient:
    """Self-contained ISO 14230-2/3 KWP2000 K-Line client for Bosch MPC555 TCM."""

    def __init__(  # noqa: PLR0913
        self,
        connection: _KlineConnection,
        *,
        target_addr: int,
        source_addr: int,
        init_baudrate: int = KWP_INIT_BAUDRATE,
        timeout_s: float = 1.5,
        idle_before_init_s: float = 0.35,
        post_baud_delay_s: float = 0.05,
        session_timeout_s: float = 5.2,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._conn = connection
        self.target_addr = int(target_addr) & 0xFF
        self.source_addr = int(source_addr) & 0xFF
        self.init_baudrate = int(init_baudrate)
        self.timeout_s = float(timeout_s)
        self.idle_before_init_s = float(idle_before_init_s)
        self.post_baud_delay_s = float(post_baud_delay_s)
        self.session_timeout_s = float(session_timeout_s)
        self._clock = clock
        self._sleep = sleep
        self._active_baud = int(init_baudrate)
        self._comm_started = False

    @property
    def active_baudrate(self) -> int:
        return self._active_baud

    @property
    def _has_hw_checksum(self) -> bool:
        return bool(getattr(self._conn, "has_hardware_checksum", False))

    def _read_exact_stream(self, nbytes: int, *, deadline: float) -> bytes:
        buf = bytearray()
        while len(buf) < nbytes:
            rem = deadline - self._clock()
            if rem <= 0:
                raise KwpKlineTimeoutError(f"K-Line timeout waiting for {nbytes} byte(s)")
            chunk = self._conn.read_bytes(nbytes - len(buf), timeout_s=min(0.25, rem))
            if chunk:
                buf.extend(chunk)
        return bytes(buf)

    def _recv_raw_frame(self, *, deadline: float) -> KwpFrame:
        rem = deadline - self._clock()
        if rem <= 0:
            raise KwpKlineTimeoutError("K-Line timeout waiting for KWP2000 response")
        read_msg_fn = getattr(self._conn, "read_kline_message", None)
        if callable(read_msg_fn):
            raw = read_msg_fn(timeout_s=rem)
            if not raw:
                raise KwpKlineTimeoutError("K-Line timeout waiting for KWP2000 response")
            return _decode_kwp2000_frame(bytes(raw), has_checksum=not self._has_hw_checksum)
        raw_buf = bytearray(self._read_exact_stream(1, deadline=deadline))
        fmt = raw_buf[0]
        if (fmt & 0xC0) in (0x80, 0xC0):
            raw_buf.extend(self._read_exact_stream(2, deadline=deadline))
        length = fmt & 0x3F
        if length == 0:
            lb = self._read_exact_stream(1, deadline=deadline)
            raw_buf.extend(lb)
            length = lb[0]
        raw_buf.extend(self._read_exact_stream(length + 1, deadline=deadline))
        return _decode_kwp2000_frame(bytes(raw_buf), has_checksum=True)

    def _is_tx_echo_or_foreign(self, frame: KwpFrame) -> bool:
        if frame.target is None or frame.source is None:
            return False
        if frame.target == self.target_addr and frame.source == self.source_addr:
            return True
        return frame.source != self.target_addr

    def _recv_ecu_payload(
        self,
        *,
        req_sid: int,
        timeout_s: float,
        max_pending: int = 32,
        ignore_unexpected_sid: bool = False,
    ) -> bytes:
        deadline = self._clock() + max(0.05, float(timeout_s))
        pending_count = 0
        expected_pos = (req_sid + 0x40) & 0xFF
        for _ in range(max(32, max_pending + 16)):
            frame = self._recv_raw_frame(deadline=deadline)
            if self._is_tx_echo_or_foreign(frame):
                continue
            resp = frame.payload
            if (
                len(resp) >= 3
                and resp[0] == KWP_SID_NEGATIVE_RESPONSE
                and resp[1] == req_sid
                and resp[2] == KWP_NRC_RESPONSE_PENDING
            ):
                pending_count += 1
                if pending_count >= max_pending:
                    raise ProtocolError(f"KWP2000 SID 0x{req_sid:02X} exceeded NRC 0x78 limit")
                deadline = self._clock() + max(0.05, float(timeout_s))
                continue
            if ignore_unexpected_sid:
                is_pos = bool(resp) and resp[0] == expected_pos
                is_neg = (
                    len(resp) >= 2 and resp[0] == KWP_SID_NEGATIVE_RESPONSE and resp[1] == req_sid
                )
                if not (is_pos or is_neg):
                    continue
            return resp
        raise ProtocolError(f"KWP2000 SID 0x{req_sid:02X} received only ignored/echo frames")

    def request(
        self,
        payload: bytes,
        *,
        timeout_s: float | None = None,
        ignore_unexpected_sid: bool = False,
    ) -> bytes:
        eff_timeout = float(self.timeout_s if timeout_s is None else timeout_s)
        frame = _encode_kwp2000_frame(
            payload,
            target=self.target_addr,
            source=self.source_addr,
            include_checksum=not self._has_hw_checksum,
        )
        self._conn.write_bytes(frame)
        return self._recv_ecu_payload(
            req_sid=payload[0],
            timeout_s=eff_timeout,
            ignore_unexpected_sid=ignore_unexpected_sid,
        )

    def flush(self) -> None:
        flush_fn = getattr(self._conn, "flush", None)
        if callable(flush_fn):
            with contextlib.suppress(Exception):
                flush_fn()

    def set_timings(
        self,
        *,
        p3_min_ms: float | None = None,
        p4_min_ms: float | None = None,
        loopback: int | None = None,
    ) -> None:
        set_fn = getattr(self._conn, "set_kline_timings", None)
        if not callable(set_fn):
            return
        kwargs: dict[str, int] = {}
        if p3_min_ms is not None:
            kwargs["p3_min"] = max(0, round(float(p3_min_ms) * 2.0))
        if p4_min_ms is not None:
            kwargs["p4_min"] = max(0, round(float(p4_min_ms) * 2.0))
        if loopback is not None:
            kwargs["loopback"] = int(loopback)
        if kwargs:
            with contextlib.suppress(Exception):
                set_fn(**kwargs)

    def _restore_init_baud(self) -> None:
        if self._active_baud != self.init_baudrate:
            set_baud = getattr(self._conn, "set_baudrate", None)
            if callable(set_baud):
                with contextlib.suppress(Exception):
                    set_baud(self.init_baudrate)
            self._active_baud = self.init_baudrate

    def _attempt_start_comm(
        self,
        start_frame: bytes,
        fast_init_fn: object,
    ) -> tuple[int, int]:
        resp_payload: bytes | None = None
        if callable(fast_init_fn):
            raw_rx = fast_init_fn(start_frame)
            if isinstance(raw_rx, (bytes, bytearray, memoryview)) and raw_rx:
                parsed = _decode_kwp2000_frame(
                    bytes(raw_rx), has_checksum=not self._has_hw_checksum
                )
                if not self._is_tx_echo_or_foreign(parsed):
                    resp_payload = parsed.payload
            if resp_payload is None:
                resp_payload = self._recv_ecu_payload(
                    req_sid=KWP_SID_START_COMM, timeout_s=self.timeout_s
                )
        else:
            resp_payload = self.request(bytes((KWP_SID_START_COMM,)))
        if not resp_payload or resp_payload[0] != (KWP_SID_START_COMM + 0x40):
            raise ProtocolError("StartCommunication (0x81) failed")
        self._comm_started = True
        return (
            resp_payload[1] if len(resp_payload) > 1 else 0,
            resp_payload[2] if len(resp_payload) > 2 else 0,
        )

    def start_communication(
        self,
        *,
        attempts: int = 2,
        should_stop: Callable[[], bool] | None = None,
    ) -> tuple[int, int]:
        self.set_timings(loopback=0)
        self._restore_init_baud()
        start_frame = _encode_kwp2000_frame(
            bytes((KWP_SID_START_COMM,)),
            target=self.target_addr,
            source=self.source_addr,
            include_checksum=not self._has_hw_checksum,
        )
        fast_init_fn = getattr(self._conn, "fast_init", None)
        last_err = ""
        total_attempts = max(1, int(attempts))
        for attempt in range(total_attempts):
            self.flush()
            if self.idle_before_init_s > 0:
                self._sleep(self.idle_before_init_s)
            try:
                return self._attempt_start_comm(start_frame, fast_init_fn)
            except (ProtocolError, TransportError) as exc:
                last_err = str(exc)
                if attempt + 1 >= total_attempts or (should_stop is not None and should_stop()):
                    raise
        raise ProtocolError(f"StartCommunication (0x81) failed: {last_err}")

    def stop_communication(self) -> bool:
        acked = False
        if self._comm_started:
            try:
                resp = self.request(bytes((KWP_SID_STOP_COMM,)), timeout_s=0.4)
                acked = bool(resp) and resp[0] == (KWP_SID_STOP_COMM + 0x40)
            except Exception:  # noqa: BLE001
                acked = False
            self._comm_started = False
        self._restore_init_baud()
        return acked

    def reset_to_init_baud(self) -> None:
        """Reset host link state and baud rate to ``init_baudrate`` after ECU handoff/reset."""
        self._comm_started = False
        self._restore_init_baud()

    def recover_to_init_baud(self) -> tuple[int, int]:
        was_elevated = self._active_baud != self.init_baudrate
        acked = self.stop_communication()
        if was_elevated and not acked and self.session_timeout_s > 0:
            self._sleep(self.session_timeout_s)
        return self.start_communication()

    def tester_present(self) -> bool:
        try:
            resp = self.request(bytes((KWP_SID_TESTER_PRESENT,)), timeout_s=0.8)
            return bool(resp) and resp[0] == (KWP_SID_TESTER_PRESENT + 0x40)
        except Exception:  # noqa: BLE001
            return False

    def probe_alive(self, *, timeout_s: float | None = None) -> bool:
        """Flush stale RX and probe ECU liveness with ``SID 0x3E`` without re-init."""
        self.flush()
        eff = (
            kline_wire_timeout_floor(1, baudrate=self._active_baud)
            if timeout_s is None
            else timeout_s
        )
        try:
            resp = self.request(
                bytes((KWP_SID_TESTER_PRESENT,)),
                timeout_s=eff,
                ignore_unexpected_sid=True,
            )
        except NegativeResponseError:
            return True
        except (ProtocolError, TransportError):
            return False
        return bool(resp)

    def _apply_post_baud_timing(self, timing_payload: bytes | None) -> None:
        if timing_payload is None or not timing_payload:
            return
        with contextlib.suppress(Exception):
            t_resp = self.request(timing_payload, timeout_s=0.6)
            if t_resp and t_resp[0] == (KWP_SID_ACCESS_TIMING + 0x40):
                self.set_timings(p3_min_ms=5.0, p4_min_ms=1.0)

    @staticmethod
    def _resolve_baud_selector(
        *,
        target_baud: int,
        baud_id: int | None,
        baud_selector: bytes | None,
    ) -> tuple[int, bytes]:
        baud = int(target_baud)
        target_sc1br, _actual, _err = validate_mpc555_baudrate(baud)
        if baud_selector is not None:
            selector = bytes(baud_selector)
            if len(selector) == 1 and selector[0] in MPC555_FORBIDDEN_BAUD_IDS:
                raise ValueError(
                    f"MPC555 K-Line baud_id 0x{selector[0]:02X} ({baud} bps) is forbidden "
                    "(rejected by +/-1.9% BRR check with NRC 0x31)"
                )
            decoded = decode_mpc555_baud_selector(selector)
            if decoded <= 0:
                raise ValueError(f"invalid MPC555 K-Line baud_selector: {selector.hex()}")
            sel_sc1br, _sel_actual, _sel_err = validate_mpc555_baudrate(decoded)
            if sel_sc1br != target_sc1br:
                raise ValueError(
                    f"baud_selector {selector.hex()} ({decoded} bps, SC1BR={sel_sc1br}) "
                    f"mismatches target_baud {baud} bps (SC1BR={target_sc1br})"
                )
            return baud, selector
        if baud_id is None:
            return baud, encode_mpc555_baud_selector(baud)
        bid = int(baud_id) & 0xFF
        if bid in MPC555_FORBIDDEN_BAUD_IDS:
            raise ValueError(
                f"MPC555 K-Line baud_id 0x{bid:02X} ({baud} bps) is forbidden "
                "(rejected by +/-1.9% BRR check with NRC 0x31)"
            )
        if bid == KWP_BAUD_CUSTOM_24BIT_ID:
            return baud, bytes((KWP_BAUD_CUSTOM_24BIT_ID,)) + baud.to_bytes(3, "big")
        selector = bytes((bid,))
        decoded = decode_mpc555_baud_selector(selector)
        if decoded <= 0:
            raise ValueError(f"invalid MPC555 K-Line baud_id 0x{bid:02X}")
        sel_sc1br, _sel_actual, _sel_err = validate_mpc555_baudrate(decoded)
        if sel_sc1br != target_sc1br:
            raise ValueError(
                f"baud_id 0x{bid:02X} ({decoded} bps, SC1BR={sel_sc1br}) "
                f"mismatches target_baud {baud} bps (SC1BR={target_sc1br})"
            )
        return baud, selector

    def _perform_baud_switch(  # noqa: PLR0913
        self,
        set_baud: Callable[[int], object],
        session_id: int,
        baud_selector: bytes,
        baud: int,
        timing_payload: bytes | None,
        *,
        raise_on_nrc: bool = False,
    ) -> bool:
        req = bytes((KWP_SID_START_SESSION, session_id & 0xFF)) + baud_selector
        resp = self.request(req)
        if len(resp) >= 3 and resp[0] == KWP_SID_NEGATIVE_RESPONSE:
            if raise_on_nrc:
                raise NegativeResponseError(resp[1], resp[2])
            return False
        if len(resp) < 2 or resp[0] != (KWP_SID_START_SESSION + 0x40):
            return False
        if resp[1] != (session_id & 0xFF):
            return False
        self._active_baud = baud
        if self.post_baud_delay_s > 0:
            self._sleep(self.post_baud_delay_s)
        set_baud(baud)
        self.flush()
        if self.post_baud_delay_s > 0:
            self._sleep(self.post_baud_delay_s)
        if not self.tester_present():
            raise ProtocolError(f"TesterPresent failed after switching to {baud} bps")
        self._apply_post_baud_timing(timing_payload)
        return True

    def switch_baudrate(  # noqa: PLR0913
        self,
        *,
        session_id: int,
        target_baud: int,
        baud_id: int | None = None,
        baud_selector: bytes | None = None,
        timing_payload: bytes | None = None,
        raise_on_nrc: bool = False,
    ) -> bool:
        """Switch K-Line baud rate using 1-byte or 4-byte ``0x06 + u24be`` selection.

        Validates ``target_baud`` and selector locally against MPC555 ``+/-1.9%``
        BRR tolerance (forbidding ``57600``/``115200``) BEFORE sending ``SID 0x10``.
        """
        baud, selector = self._resolve_baud_selector(
            target_baud=target_baud,
            baud_id=baud_id,
            baud_selector=baud_selector,
        )
        if baud == self._active_baud and session_id == KWP_SESSION_DEFAULT:
            return True
        set_baud = getattr(self._conn, "set_baudrate", None)
        if not callable(set_baud):
            return False
        try:
            return self._perform_baud_switch(
                set_baud,
                session_id,
                selector,
                baud,
                timing_payload,
                raise_on_nrc=raise_on_nrc,
            )
        except NegativeResponseError:
            if raise_on_nrc:
                raise
            self.recover_to_init_baud()
            return False
        except Exception:  # noqa: BLE001
            self.recover_to_init_baud()
            return False
