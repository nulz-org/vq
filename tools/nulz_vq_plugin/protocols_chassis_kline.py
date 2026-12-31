"""Nissan K-Line PR_DDL2 chassis & drivetrain diagnostic protocol (``nissan-chassis-kline``).

Supports early V36 (2007-2008) K-Line pin 7 (ISO 14230, 10400 baud, fast-init) modules:
- ALL MODE AWD / 4WD (``target=0x22``, ``src=0xF1``, C3P EV=371, field-verified on
  ``41650-JK500``: ``1A 80/81``, ``SID 0xA3`` DTCs, ``22 <DID> 04 01`` + ``AC 81``/``21 81 04 01``
  batch live polling, ``30 00`` bitmap, ``30 02 <raw> 00`` / ``30 02 00 FF`` ETS S/V Active Test).
- ABS / VDC / TCS (``target=0x28``, ``src=0xF1``, C3P EV=604, early V36 ``47660-JK51A``).
"""

from __future__ import annotations

import contextlib
import threading
import time
from typing import TYPE_CHECKING

from nulz_studio_sdk import (
    DtcEntry,
    EcuInfo,
    NegativeResponseError,
    ProtocolCapabilities,
    ProtocolError,
    ProtocolParameter,
    ProtocolProvider,
    ProtocolSample,
    ProtocolSession,
    TransportConnection,
    TransportError,
)

from .kwp2000_kline import (
    KWP_DDL2_MODE_SINGLE,
    KWP_SID_CLEAR_DTC,
    KWP_SID_DDL2_DEFINE_MONITOR_LIST,
    KWP_SID_DDL2_READ_DTCS,
    KWP_SID_READ_DATA_BY_COMMON_ID,
    KWP_SID_READ_DATA_BY_LOCAL_ID,
    KWP_SID_READ_DTC_BY_STATUS,
    KWP_SID_READ_DTC_STATUS,
    KWP_SID_READ_ECU_ID,
    KWP_SID_TESTER_PRESENT,
    Kwp2000KlineClient,
    KwpKlineTimeoutError,
    kline_wire_timeout_floor,
)
from .protocols_body_dids import resolve_platform_kline_profile
from .protocols_chassis_dids import (
    ChassisDidSpec,
    ChassisModuleProfile,
    decode_ddl2_sid_a3_dtc_records,
    pack_chassis_0xac_batches,
    unpack_chassis_0xac_batch,
)
from .protocols_chassis_kline_services import (
    DDL2_IO_CONTROL_RETURN_OPT,
    DDL2_IO_CONTROL_START_OPT,
    KWP_SID_IO_CONTROL,
    NissanChassisKlineServicesMixin,
)
from .protocols_ncs_codec import decode_kwp_dtc_records, opt_float, opt_int
from .protocols_ncs_services import decode_support_bitmap_bank
from .protocols_tcm_codec import (
    TCM_DDL2_MONITOR_CLEAR_LID,
    build_tcm_0xac_define_request,
    decode_tcm_ddl2_dtc_records,
    format_sid1a_payload,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Sequence

NISSAN_CHASSIS_KLINE_PROTOCOL_ID = "nissan-chassis-kline"

KWP_SID_DDL2_READ_DTCS_A3 = 0xA3

_FALLBACK_NRCS: tuple[int, ...] = (0x11, 0x12, 0x13, 0x31, 0x7E, 0x7F)
_FAST_FALLBACK_NRCS: tuple[int, ...] = (*_FALLBACK_NRCS, 0x22, 0x33)
_KWP_IDLE_REINIT_S = 4.5
_KLINE_MIN_POLL_BUDGET_S = 0.85
_MAX_BITMAP_BANKS = 4


class NissanChassisKlineSession(NissanChassisKlineServicesMixin, ProtocolSession):
    """ISO 14230 K-Line PR_DDL2 diagnostic & live-polling session for early-V36 AWD/ABS."""

    protocol_id = NISSAN_CHASSIS_KLINE_PROTOCOL_ID

    def __init__(  # noqa: PLR0913
        self,
        connection: TransportConnection,
        *,
        module_profile: str | None = None,
        target_id: str | None = None,
        target_addr: int | None = None,
        source_addr: int | None = None,
        init_baudrate: int = 10_400,
        fast_poll_mode: str = "auto",
        dids: Sequence[ChassisDidSpec] = (),
        timeout_s: float = 1.5,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(connection)
        profile = resolve_platform_kline_profile(module_profile, target_addr=target_addr)
        eff_target = profile.default_target_addr if target_addr is None else int(target_addr) & 0xFF
        eff_source = profile.default_source_addr if source_addr is None else int(source_addr) & 0xFF
        self.profile: ChassisModuleProfile = profile
        self.module_profile: str = profile.profile_id
        self.target_id: str = (target_id or profile.target_id).strip().lower()
        self.target_addr = eff_target
        self.source_addr = eff_source
        self.init_baudrate = int(init_baudrate)
        self.fast_poll_mode = str(fast_poll_mode).strip().lower()
        if self.fast_poll_mode not in ("auto", "0xac", "individual"):
            raise ProtocolError(
                f"invalid K-Line chassis fast_poll_mode: {fast_poll_mode!r} "
                "(expected 'auto', '0xac', or 'individual')"
            )
        self.timeout_s = max(0.3, float(timeout_s))
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.RLock()
        self._client: Kwp2000KlineClient | None = None
        self._started = False
        self._last_activity_s: float | None = None
        self._last_io_tx_attempt_s: float | None = None
        self._defer_timeout_invalidation = False
        self._active_io_lids: set[int] = set()
        self._cached_ac_sig: tuple[int, ...] = ()
        self._0xac_supported: bool | None = None
        self._discovered_dids: frozenset[int] | None = None
        self._unsupported_dids: set[int] = set()
        self._poll_cursor = 0
        self._ac_poll_cursor = 0
        self._selected_chassis_keys: tuple[str, ...] = ()

        eff_dids = tuple(dids) if dids else profile.dids
        self._specs_by_key: dict[str, tuple[ChassisDidSpec, ProtocolParameter]] = {}
        for spec in eff_dids:
            param = spec.to_parameter(prefix=profile.key_prefix)
            self._specs_by_key[param.key] = (spec, param)

    def _is_listen_only(self) -> bool:
        cfg = getattr(self.connection, "config", None)
        return True if cfg is None else bool(getattr(cfg, "listen_only", True))

    def _conn_tx_ready(self) -> bool:
        return bool(getattr(self.connection, "is_open", False)) and not self._is_listen_only()

    def _reset_link_state(self, *, clear_active_io: bool = False) -> None:
        self._started = False
        self._last_activity_s = None
        self._cached_ac_sig = ()
        if clear_active_io:
            self._active_io_lids = set()
            self._last_io_tx_attempt_s = None

    def _has_recent_io_tx_attempt(self) -> bool:
        return (
            self.is_open
            and self._client is not None
            and self._conn_tx_ready()
            and self._last_io_tx_attempt_s is not None
            and (self._clock() - self._last_io_tx_attempt_s) < _KWP_IDLE_REINIT_S
        )

    def _is_link_live(self) -> bool:
        return (
            self.is_open
            and self._client is not None
            and self._started
            and self._conn_tx_ready()
            and (
                self._last_activity_s is None
                or (self._clock() - self._last_activity_s) < _KWP_IDLE_REINIT_S
            )
        )

    def _require_open_tx(self, action: str) -> Kwp2000KlineClient:
        if not self.is_open or self._client is None:
            raise ProtocolError(f"cannot {action}: session is not open")
        if self._is_listen_only():
            raise ProtocolError(f"cannot {action} in listen-only mode")
        if not getattr(self.connection, "is_open", False):
            raise ProtocolError(f"cannot {action}: K-Line transport connection is closed")
        return self._client

    @contextlib.contextmanager
    def _deferred_timeouts(self) -> Generator[None]:
        prev = self._defer_timeout_invalidation
        self._defer_timeout_invalidation = True
        try:
            yield
        finally:
            self._defer_timeout_invalidation = prev

    def _kline_request_timeout(self, payload_len: int, budget_rem: float | None = None) -> float:
        floor = kline_wire_timeout_floor(payload_len, baudrate=self.init_baudrate)
        target = max(self.timeout_s, floor)
        if budget_rem is None:
            return target
        return max(floor, min(target, budget_rem))

    @contextlib.contextmanager
    def service_transaction(self) -> Generator[None]:
        """Serialize multi-step diagnostic service calls under the session lock."""
        with self._lock:
            yield

    def open(self) -> None:
        with self._lock:
            if self.is_open:
                return
            self._client = Kwp2000KlineClient(
                self.connection,
                target_addr=self.target_addr,
                source_addr=self.source_addr,
                init_baudrate=self.init_baudrate,
                timeout_s=self.timeout_s,
                clock=self._clock,
                sleep=self._sleep,
            )
            self._reset_link_state(clear_active_io=True)
            self._0xac_supported = None
            self._discovered_dids = None
            self._unsupported_dids = set()
            self._poll_cursor = 0
            self._ac_poll_cursor = 0
            super().open()

    def close(self) -> None:
        with self._lock:
            client = self._client
            link_live = self._is_link_live()
            can_release = bool(self._active_io_lids) and (
                link_live or self._has_recent_io_tx_attempt()
            )
            released_ok = False
            link_broken = False
            if can_release:
                released_ok = self._release_active_direct(timeout_s=0.5)
                link_broken = not released_ok
            if (link_live or released_ok) and not link_broken and client is not None:
                with contextlib.suppress(Exception):
                    client.stop_communication()
            self._reset_link_state(clear_active_io=True)
            self._client = None
            super().close()

    def _ensure_started(self, *, attempts: int = 2) -> Kwp2000KlineClient:
        client = self._require_open_tx("communicate on K-Line")
        now = self._clock()
        idle_expired = (
            self._started
            and self._last_activity_s is not None
            and (now - self._last_activity_s) >= _KWP_IDLE_REINIT_S
        )
        if not self._started or idle_expired:
            self._reset_link_state()
            client.start_communication(
                attempts=max(1, int(attempts)),
                should_stop=self.stop_requested,
            )
            self._started = True
            self._last_activity_s = self._clock()
        return client

    def _probe_after_timeout(self) -> bool:
        client = self._client
        if self.stop_requested():
            self._reset_link_state()
            if client is not None:
                client.flush()
            return False
        if (
            client is not None
            and self._started
            and self._conn_tx_ready()
            and client.probe_alive(timeout_s=self._kline_request_timeout(1))
        ):
            self._last_activity_s = self._clock()
            return True
        self._reset_link_state()
        return False

    def _kwp_request(
        self, sid: int, data: bytes = b"", *, timeout_s: float, init_attempts: int = 2
    ) -> bytes:
        client = self._ensure_started(attempts=init_attempts)
        floor = kline_wire_timeout_floor(1 + len(data), baudrate=self.init_baudrate)
        try:
            resp = client.request(
                bytes((sid & 0xFF,)) + bytes(data), timeout_s=max(float(timeout_s), floor)
            )
        except NegativeResponseError:
            self._last_activity_s = self._clock()
            raise
        except (KwpKlineTimeoutError, TransportError):
            if not self._defer_timeout_invalidation:
                self._reset_link_state()
            raise
        if not resp:
            self._reset_link_state()
            raise ProtocolError(f"empty KWP2000 response for SID 0x{sid:02X}")
        self._last_activity_s = self._clock()
        if resp[0] == 0x7F:
            raise NegativeResponseError(
                resp[1] if len(resp) >= 2 else sid, resp[2] if len(resp) >= 3 else 0
            )
        if resp[0] != ((sid + 0x40) & 0xFF):
            raise ProtocolError(f"unexpected KWP2000 response SID 0x{resp[0]:02X} for 0x{sid:02X}")
        return bytes(resp[1:])

    def tester_present(self, *, suppress_response: bool = False, timeout_s: float = 0.8) -> None:
        del suppress_response
        with self._lock:
            self._require_open_tx("send K-Line TesterPresent")
            self._kwp_request(
                KWP_SID_TESTER_PRESENT, b"", timeout_s=float(timeout_s), init_attempts=1
            )

    def available_parameters(self) -> tuple[ProtocolParameter, ...]:
        with self._lock:
            discovered = self._discovered_dids
            items = tuple(self._specs_by_key.values())
        if discovered is None:
            return tuple(param for _spec, param in items)
        return tuple(param for spec, param in items if spec.did in discovered)

    def channel_defs(self) -> tuple[ProtocolParameter, ...]:
        return self.available_parameters()

    def default_poll_keys(self) -> tuple[str, ...]:
        avail = {p.key for p in self.available_parameters()}
        return tuple(k for k in self.profile.default_poll_keys if k in avail)

    def select_parameters(self, keys: Sequence[str]) -> tuple[str, ...]:
        with self._lock:
            selected: list[str] = []
            seen: set[str] = set()
            for raw_key in keys:
                key = str(raw_key)
                if key in self._specs_by_key and key not in seen:
                    selected.append(key)
                    seen.add(key)
            self._selected_chassis_keys = tuple(selected)
            self._cached_ac_sig = ()
            self._poll_cursor = 0
            self._ac_poll_cursor = 0
            return self._selected_chassis_keys

    def selected_parameters(self) -> tuple[str, ...]:
        with self._lock:
            return self._selected_chassis_keys

    def read_dtcs(self, *, timeout_s: float = 1.5) -> list[DtcEntry]:
        """Read DTCs preferring DDL2 ``SID 0xA3`` with ``0xA2/0x18/0x17`` fallback."""
        with self._lock:
            self._require_open_tx("read K-Line DTCs")
            # Fail fast on initial connect so unequipped K-Line targets do not retry Fast-Init.
            self._ensure_started(attempts=1 if not self._started else 2)
            strategies: tuple[tuple[int, bytes, Callable[[bytes], list[DtcEntry]]], ...] = (
                (KWP_SID_DDL2_READ_DTCS_A3, b"", decode_ddl2_sid_a3_dtc_records),
                (KWP_SID_DDL2_READ_DTCS, b"\x00", decode_tcm_ddl2_dtc_records),
                (KWP_SID_READ_DTC_BY_STATUS, b"\x00\xff\x00", decode_kwp_dtc_records),
                (KWP_SID_READ_DTC_BY_STATUS, b"\x02\xff\x00", decode_kwp_dtc_records),
                (KWP_SID_READ_DTC_STATUS, b"\xff\x00", decode_kwp_dtc_records),
            )
            last_exc: NegativeResponseError | None = None
            for sid, req, decoder in strategies:
                try:
                    return decoder(self._kwp_request(sid, req, timeout_s=timeout_s))
                except NegativeResponseError as exc:
                    if exc.nrc not in _FALLBACK_NRCS:
                        raise
                    last_exc = exc
            if last_exc is not None:
                raise last_exc
            return []

    def clear_dtcs(self, *, group_of_dtc: int = 0xFF00, timeout_s: float = 2.0) -> bool:
        """Clear K-Line DTCs via ``14 FF 00`` with ``14 FF FF`` fallback."""
        with self._lock:
            self._require_open_tx("clear K-Line DTCs")
            req = (int(group_of_dtc) & 0xFFFF).to_bytes(2, "big")
            attempts = 1 if not self._started else 2
            try:
                self._kwp_request(
                    KWP_SID_CLEAR_DTC, req, timeout_s=timeout_s, init_attempts=attempts
                )
            except NegativeResponseError as exc:
                if req != b"\xff\xff" and exc.nrc in (0x12, 0x13, 0x31):
                    self._kwp_request(
                        KWP_SID_CLEAR_DTC, b"\xff\xff", timeout_s=timeout_s, init_attempts=attempts
                    )
                    return True
                raise
            return True

    def read_ecu_info(self, *, timeout_s: float = 2.0) -> EcuInfo:
        """Read Nissan DDL2 ECU ID via ``1A 80``, ``1A 81`` (e.g. ``JK500``), ``1A 84``."""
        with self._lock:
            if self._is_listen_only():
                return EcuInfo(protocol_id=self.protocol_id, extra={})
            self._ensure_started(attempts=1)
            fields: dict[str, str] = {}
            part_number = ""
            with self._deferred_timeouts():
                for sub, field_name, prefer_ascii in (
                    (0x81, "part_number", True),
                    (0x80, "ecu_id_80", False),
                    (0x84, "ecu_id_84", True),
                ):
                    if self.stop_requested():
                        break
                    try:
                        body = self._kwp_request(
                            KWP_SID_READ_ECU_ID, bytes((sub,)), timeout_s=min(timeout_s, 1.0)
                        )
                    except NegativeResponseError:
                        continue
                    except KwpKlineTimeoutError:
                        if not self._probe_after_timeout():
                            break
                        continue
                    text, is_ascii = format_sid1a_payload(sub, body, prefer_ascii=prefer_ascii)
                    if text:
                        fields[field_name] = text
                        if sub == 0x81 and (is_ascii or not part_number):
                            part_number = text
            return EcuInfo(
                protocol_id=self.protocol_id,
                ecu_id=part_number or fields.get("ecu_id_80", ""),
                part_number=part_number,
                extra=fields,
            )

    def read_did_raw(self, did: int, *, timeout_s: float | None = None) -> bytes:
        """Read one DDL2 SID ``0x22`` DID (3B bitmap ``22 hi lo`` or 5B data ``22 hi lo 04 01``)."""
        did_i = int(did) & 0xFFFF
        hi = (did_i >> 8) & 0xFF
        lo = did_i & 0xFF
        is_bitmap = (lo & 0x1F) == 0
        req = bytes((hi, lo)) if is_bitmap else bytes((hi, lo, KWP_DDL2_MODE_SINGLE, 0x01))
        eff_timeout = self._kline_request_timeout(1 + len(req), timeout_s)
        with self._lock:
            body = self._kwp_request(KWP_SID_READ_DATA_BY_COMMON_ID, req, timeout_s=eff_timeout)
            if len(body) < 3 or body[0] != hi or body[1] != lo:
                raise ProtocolError(
                    f"unexpected DDL2 SID 0x22 response for 0x{did_i:04X}: {body.hex(' ')}"
                )
            return bytes(body[2:])

    def _query_did_bitmap_family(
        self, start_bank: int, *, timeout_s: float
    ) -> tuple[set[int], bool, bool]:
        found: set[int] = set()
        any_ok = False
        timed_out = False
        bank = int(start_bank) & 0xFFFF
        for _ in range(_MAX_BITMAP_BANKS):
            try:
                raw = self.read_did_raw(bank, timeout_s=timeout_s)
            except NegativeResponseError as exc:
                if exc.nrc in _FAST_FALLBACK_NRCS:
                    break
                raise
            except KwpKlineTimeoutError:
                if not self._probe_after_timeout():
                    raise
                timed_out = True
                break
            if len(raw) < 4:
                break
            ids, has_next = decode_support_bitmap_bank(bank, raw[:4])
            found.update(ids)
            any_ok = True
            if not has_next or (bank & 0xFF) >= 0xC0:
                break
            bank += 0x20
        return found, any_ok, timed_out

    def discover_parameters(self, *, timeout_s: float = 3.5) -> tuple[ProtocolParameter, ...]:
        """Discover live supported DDL2 DIDs via 3-byte ``22 <bank_hi> <bank_lo>`` bitmaps."""
        with self._lock:
            if not self._specs_by_key or self._is_listen_only():
                return self.available_parameters()
            self._ensure_started(attempts=1 if not self._started else 2)
            found: set[int] = set()
            any_ok, completed = False, True
            with self._deferred_timeouts():
                for bank in self.profile.bitmap_banks:
                    if self.stop_requested():
                        completed = False
                        break
                    bank_ids, ok, timed_out = self._query_did_bitmap_family(
                        bank, timeout_s=min(timeout_s, 1.0)
                    )
                    completed = completed and not timed_out
                    if ok:
                        found.update(bank_ids)
                        any_ok = True
            if completed:
                self._discovered_dids = frozenset(found) if any_ok else None
            return self.available_parameters()

    def _disable_0xac(self) -> None:
        self._0xac_supported = False
        self._cached_ac_sig = ()

    def _define_and_read_0xac_batch(
        self, batch: tuple[ChassisDidSpec, ...], *, single_batch: bool, deadline: float
    ) -> bytes | None:
        sig = tuple(sp.did for sp in batch)
        was_cached = single_batch and self._cached_ac_sig == sig
        read_req = bytes((TCM_DDL2_MONITOR_CLEAR_LID, KWP_DDL2_MODE_SINGLE, 0x01))
        for attempt in range(2 if was_cached else 1):
            if not (was_cached and attempt == 0):
                d_req = build_tcm_0xac_define_request(
                    [("did", sp.did) for sp in batch], lid=TCM_DDL2_MONITOR_CLEAR_LID
                )
                resp = self._kwp_request(
                    KWP_SID_DDL2_DEFINE_MONITOR_LIST,
                    d_req,
                    timeout_s=self._kline_request_timeout(
                        1 + len(d_req), max(0.2, deadline - self._clock())
                    ),
                )
                if not resp or resp[0] != TCM_DDL2_MONITOR_CLEAR_LID:
                    self._disable_0xac()
                    return None
                self._0xac_supported = True
                self._cached_ac_sig = sig if single_batch else ()
            try:
                body = self._kwp_request(
                    KWP_SID_READ_DATA_BY_LOCAL_ID,
                    read_req,
                    timeout_s=self._kline_request_timeout(4, max(0.2, deadline - self._clock())),
                )
            except NegativeResponseError as exc:
                if was_cached and attempt == 0 and exc.nrc in _FAST_FALLBACK_NRCS:
                    self._cached_ac_sig = ()
                    continue
                raise
            if not body or body[0] != TCM_DDL2_MONITOR_CLEAR_LID:
                raise ProtocolError(f"unexpected DDL2 0x21 0x81 response: {body.hex(' ')}")
            return bytes(body[1:])
        return None

    def _poll_0xac_one_batch(
        self,
        batch: tuple[ChassisDidSpec, ...],
        *,
        single_batch: bool,
        deadline: float,
    ) -> tuple[str, bytes]:
        try:
            raw = self._define_and_read_0xac_batch(
                batch, single_batch=single_batch, deadline=deadline
            )
        except NegativeResponseError as exc:
            if exc.nrc in _FAST_FALLBACK_NRCS:
                self._disable_0xac()
                return "fallback", b""
            raise
        except KwpKlineTimeoutError:
            if not self._probe_after_timeout():
                if self.stop_requested():
                    return "stop", b""
                raise
            self._disable_0xac()
            return "fallback", b""
        if raw is None:
            return "fallback", b""
        return "ok", raw

    def _poll_0xac_batches(
        self, unique_specs: Sequence[ChassisDidSpec], *, deadline: float
    ) -> dict[int, bytes] | None:
        batches = pack_chassis_0xac_batches(unique_specs, max_entries=self.profile.max_0xac_entries)
        if not batches:
            return {}
        n_batches, single_batch = len(batches), len(batches) == 1
        start = self._ac_poll_cursor % n_batches
        polled = 0
        raw_by_did: dict[int, bytes] = {}
        with self._deferred_timeouts():
            try:
                for offset in range(n_batches):
                    if self.stop_requested() or (polled > 0 and self._clock() >= deadline):
                        break
                    batch = batches[(start + offset) % n_batches]
                    status, raw = self._poll_0xac_one_batch(
                        batch, single_batch=single_batch, deadline=deadline
                    )
                    if status == "fallback":
                        return None
                    if status == "stop":
                        return {}
                    raw_by_did.update(unpack_chassis_0xac_batch(raw, batch))
                    polled += 1
            finally:
                if n_batches > 1:
                    self._ac_poll_cursor = (start + max(1, polled)) % n_batches
        return raw_by_did

    def _poll_individual(
        self, unique_specs: Sequence[ChassisDidSpec], *, deadline: float
    ) -> dict[int, bytes]:
        if not unique_specs:
            return {}
        n = len(unique_specs)
        start = self._poll_cursor % n
        polled = 0
        raw_by_did: dict[int, bytes] = {}
        with self._deferred_timeouts():
            try:
                for offset in range(n):
                    if self.stop_requested() or (polled > 0 and self._clock() >= deadline):
                        break
                    spec = unique_specs[(start + offset) % n]
                    if spec.did in self._unsupported_dids:
                        continue
                    try:
                        raw_by_did[spec.did] = self.read_did_raw(
                            spec.did, timeout_s=max(0.2, deadline - self._clock())
                        )
                    except NegativeResponseError as exc:
                        if exc.nrc in _FAST_FALLBACK_NRCS:
                            self._unsupported_dids.add(spec.did)
                            continue
                        raise
                    except KwpKlineTimeoutError:
                        if not self._probe_after_timeout():
                            raise
                        self._unsupported_dids.add(spec.did)
                        continue
                    polled += 1
            finally:
                self._poll_cursor = (start + max(1, polled)) % n
        return raw_by_did

    def _collect_poll_raw(
        self, unique_specs: Sequence[ChassisDidSpec], *, budget_s: float
    ) -> dict[int, bytes]:
        deadline = self._clock() + budget_s
        raw_by_did: dict[int, bytes] | None = None
        use_0xac = (
            self.fast_poll_mode in ("auto", "0xac")
            and self.profile.supports_0xac
            and self._0xac_supported is not False
        )
        if use_0xac:
            raw_by_did = self._poll_0xac_batches(unique_specs, deadline=deadline)
        if raw_by_did is not None:
            return raw_by_did
        if self.fast_poll_mode == "0xac":
            return {}
        return self._poll_individual(unique_specs, deadline=self._clock() + budget_s)

    def poll_once(self, *, timeout_s: float = 1.0) -> ProtocolSample:
        """Poll DDL2 DIDs via ``SID 0xAC 81`` batching with individual ``0x22`` fallback."""
        now = self._clock()
        if self.stop_requested():
            return ProtocolSample(protocol_id=self.protocol_id, timestamp=now, values={})
        with self._lock:
            self._require_open_tx("poll K-Line live data")
            keys = self._selected_chassis_keys or self.default_poll_keys()
            selected = [(k, self._specs_by_key[k][0]) for k in keys if k in self._specs_by_key]
            if not selected:
                return ProtocolSample(protocol_id=self.protocol_id, timestamp=now, values={})
            unique_specs: list[ChassisDidSpec] = []
            seen_dids: set[int] = set()
            for _k, spec in selected:
                if spec.did not in seen_dids and spec.did not in self._unsupported_dids:
                    seen_dids.add(spec.did)
                    unique_specs.append(spec)
            if not unique_specs:
                return ProtocolSample(protocol_id=self.protocol_id, timestamp=now, values={})
            self._ensure_started()
            budget_s = max(float(timeout_s), _KLINE_MIN_POLL_BUDGET_S)
            raw_by_did = self._collect_poll_raw(unique_specs, budget_s=budget_s)
            values: dict[str, float] = {}
            for key, spec in selected:
                raw = raw_by_did.get(spec.did)
                if raw is not None and len(raw) >= spec.byte_offset + spec.wire_length:
                    values[key] = spec.decode(raw)
            return ProtocolSample(
                protocol_id=self.protocol_id, timestamp=self._clock(), values=values
            )


class NissanChassisKlineProtocol(ProtocolProvider):
    """ProtocolProvider for early-V36 K-Line PR_DDL2 chassis & lighting modules."""

    protocol_id = NISSAN_CHASSIS_KLINE_PROTOCOL_ID
    display_name = "Nissan Platform K-Line (PR_DDL2 AWD / ABS / Levelizer)"
    capabilities = ProtocolCapabilities(
        live_polling=True,
        fast_poll=True,
        read_dtc=True,
        clear_dtc=True,
        read_ecu_info=True,
        read_memory=False,
        active_tests=True,
        work_support=True,
        supported_transports=("kline", "iso14230"),
    )

    def create_session(
        self, connection: TransportConnection, **options: object
    ) -> NissanChassisKlineSession:
        raw_dids = options.get("dids", ())
        dids = (
            tuple(x for x in raw_dids if isinstance(x, ChassisDidSpec))
            if isinstance(raw_dids, (tuple, list))
            else ()
        )
        return NissanChassisKlineSession(
            connection,
            module_profile=str(options["module_profile"]) if "module_profile" in options else None,
            target_id=str(options["target_id"]) if "target_id" in options else None,
            target_addr=opt_int(options, "target_addr", 0x22) if "target_addr" in options else None,
            source_addr=opt_int(options, "source_addr", 0xF1) if "source_addr" in options else None,
            init_baudrate=opt_int(options, "init_baudrate", 10_400),
            fast_poll_mode=str(options.get("fast_poll_mode", "auto")),
            dids=dids,
            timeout_s=opt_float(options, "timeout_s", 1.5),
        )


__all__ = [
    "DDL2_IO_CONTROL_RETURN_OPT",
    "DDL2_IO_CONTROL_START_OPT",
    "KWP_SID_DDL2_READ_DTCS_A3",
    "KWP_SID_IO_CONTROL",
    "NISSAN_CHASSIS_KLINE_PROTOCOL_ID",
    "NissanChassisKlineProtocol",
    "NissanChassisKlineSession",
    "decode_ddl2_sid_a3_dtc_records",
    "pack_chassis_0xac_batches",
    "unpack_chassis_0xac_batch",
]
