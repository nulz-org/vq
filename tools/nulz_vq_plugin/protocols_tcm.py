"""Nissan RE5R05A Bosch MPC555 5AT TCM K-Line KWP2000 / DDL2 diagnostic protocol.

Implements verified ``31000-JK04C`` (``JK04CRX2339``) K-Line services:
- ``SID 0xA2 0x00`` DTC readout (39 ROM DTCs, with ``0x18``/``0x17`` legacy fallback)
- ``SID 0x12`` / ``0x1401..0x140A`` + ``0x1501`` freeze-frame readout
- ``SID 0x22`` data DIDs (DDL2 ``0x04 0x01`` framing) & support bitmaps (bare 3-byte)
- ``SID 0x21`` LIDs (bitmaps, NVM adaptation/fault rings, dynamic lists, Bosch ``0xF0``)
- Fast batched polling via Bosch ``SID 0x2C`` + ``SID 0x21 0xF0`` and Nissan DDL2
  ``SID 0xAC`` + ``SID 0x21 0x81..0x83``
- Nissan (``0x80/81/84``) and Bosch (``0x89/92/94/95/9A/9D``) ``SID 0x1A`` ECU info
- Preflight-guarded ``SID 0x14`` DTC clear (Level 2) and explicit KOEO/state-gated
  Level 11 (adaptation/history) and Level 12 (factory init) work supports
"""

from __future__ import annotations

import contextlib
import threading
import time
from typing import TYPE_CHECKING, Literal

from nulz_studio_sdk import (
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
    KWP_DDL2_MODE_CONTINUOUS,
    KWP_DDL2_MODE_SINGLE,
    KWP_SID_READ_DATA_BY_COMMON_ID,
    KWP_SID_READ_DATA_BY_LOCAL_ID,
    KWP_SID_TESTER_PRESENT,
    Kwp2000KlineClient,
    KwpKlineTimeoutError,
    kline_wire_timeout_floor,
)
from .protocols_tcm_codec import (
    TCM_BOSCH_DYNAMIC_LID,
    TCM_BOSCH_DYNAMIC_MAX_BYTES,
    TCM_BOSCH_DYNAMIC_MAX_SLICES,
    TCM_DDL2_MONITOR_CLEAR_LID,
    TcmDiagnosticCapabilities,
    TcmFreezeFrame,
    TcmResetPreconditions,
    TcmResetResult,
    pack_0x2c_batches,
    pack_0xac_batches,
    parse_tcm_session_options,
    resolve_ratio_reference,
    unpack_0x2c_batch,
    unpack_0xac_batch,
)
from .protocols_tcm_dids import (
    DEFAULT_TCM_POLL_KEYS,
    NISSAN_TCM_DIDS_BY_ID,
    NISSAN_TCM_LIDS_BY_ID,
    NISSAN_TCM_STANDARD_DIDS,
    TcmDidSpec,
    TcmLidSpec,
)
from .protocols_tcm_services import _NissanTcmServicesMixin

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

NISSAN_TCM_KLINE_PROTOCOL_ID = "nissan-tcm-kline"

_FALLBACK_NRCS: tuple[int, ...] = (0x11, 0x12, 0x13, 0x31, 0x7E, 0x7F)
_FAST_FALLBACK_NRCS: tuple[int, ...] = (*_FALLBACK_NRCS, 0x22, 0x33)
_FAST_POLL_MODES: frozenset[str] = frozenset({"auto", "0x2c", "0xac", "individual"})
_KWP_IDLE_REINIT_S = 4.5
_KLINE_MIN_POLL_BUDGET_S = 0.85
_FAST_POLL_TIMEOUT_DISABLE_THRESHOLD = 2


class NissanTcmKlineSession(_NissanTcmServicesMixin, ProtocolSession):
    """ISO 14230-2/3 KWP2000 & DDL2 K-Line session for Nissan RE5R05A Bosch MPC555 TCM."""

    protocol_id = NISSAN_TCM_KLINE_PROTOCOL_ID
    _client: Kwp2000KlineClient | None

    def __init__(  # noqa: PLR0913
        self,
        connection: TransportConnection,
        *,
        target_addr: int = 0x18,
        source_addr: int = 0xF1,
        init_baudrate: int = 10_400,
        session_type: int = 0x81,
        fast_poll_mode: str = "auto",
        dids: Sequence[TcmDidSpec] = (),
        lids: Sequence[TcmLidSpec] = (),
        timeout_s: float = 1.5,
        idle_before_init_s: float = 0.35,
        post_baud_delay_s: float = 0.05,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(connection)
        mode = str(fast_poll_mode).strip().lower()
        if mode not in _FAST_POLL_MODES:
            raise ProtocolError(
                f"invalid TCM fast_poll_mode {fast_poll_mode!r}; "
                f"expected one of {sorted(_FAST_POLL_MODES)}"
            )
        self.target_addr = int(target_addr) & 0xFF
        self.source_addr = int(source_addr) & 0xFF
        self.init_baudrate = int(init_baudrate)
        self.session_type = int(session_type) & 0xFF
        self.fast_poll_mode = mode
        self.timeout_s = float(timeout_s)
        self._idle_before_init_s = float(idle_before_init_s)
        self._post_baud_delay_s = float(post_baud_delay_s)
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.RLock()
        self._client: Kwp2000KlineClient | None = None
        self._comm_started = False
        self._last_rx_at: float | None = None
        self._ddl2_detected = False
        self._jk04c_sram_verified = False
        self._custom_dids = bool(dids)
        self._cached_2c_sig: tuple[tuple[int, int], ...] = ()
        self._cached_ac_sig: tuple[int, ...] = ()
        self._0x2c_supported: bool | None = None
        self._0xac_supported: bool | None = None
        self._fast_timeout_streaks: dict[str, int] = {"0x2c": 0, "0xac": 0}
        self._poll_cursors: dict[str, tuple[tuple[int, ...], int]] = {}
        self._last_ref_ratio: float | None = None
        self._last_discovery_complete = False
        self._defer_timeout_invalidation = False
        self._discovered_parameters: tuple[ProtocolParameter, ...] | None = None
        self._capabilities_cache: TcmDiagnosticCapabilities | None = None
        self._last_lid_payloads: dict[int, bytes] = {}

        eff_dids = tuple(dids) if dids else NISSAN_TCM_STANDARD_DIDS
        eff_lids = tuple(lids)
        self._did_specs_by_key: dict[str, tuple[TcmDidSpec, ProtocolParameter]] = {}
        self._primary_dids_by_id: dict[int, TcmDidSpec] = {}
        self._lid_specs_by_key: dict[str, tuple[TcmLidSpec, ProtocolParameter]] = {}
        for spec in eff_dids:
            param = spec.to_parameter(prefix="tcm")
            self._did_specs_by_key[param.key] = (spec, param)
            if spec.bit is None:
                self._primary_dids_by_id[spec.did] = spec
        for lid_spec in eff_lids:
            param = lid_spec.to_parameter(prefix="tcm")
            self._lid_specs_by_key[param.key] = (lid_spec, param)

    def open(self) -> None:
        with self._lock:
            self._client = Kwp2000KlineClient(
                self.connection,
                target_addr=self.target_addr,
                source_addr=self.source_addr,
                init_baudrate=self.init_baudrate,
                timeout_s=self.timeout_s,
                idle_before_init_s=self._idle_before_init_s,
                post_baud_delay_s=self._post_baud_delay_s,
                clock=self._clock,
                sleep=self._sleep,
            )
            self._reset_dynamic_state()
            self._open = True

    def _invalidate_comm_state(self) -> None:
        self._comm_started = False
        self._last_rx_at = None
        self._cached_2c_sig = ()
        self._cached_ac_sig = ()
        self._last_ref_ratio = None

    def _reset_dynamic_state(self) -> None:
        self._invalidate_comm_state()
        self._ddl2_detected = False
        self._jk04c_sram_verified = False
        self._0x2c_supported = None
        self._0xac_supported = None
        self._fast_timeout_streaks = {"0x2c": 0, "0xac": 0}
        self._poll_cursors.clear()
        self._last_discovery_complete = False
        self._discovered_parameters = None
        self._capabilities_cache = None
        self._last_lid_payloads.clear()

    def _is_listen_only(self) -> bool:
        cfg = getattr(self.connection, "config", None)
        return True if cfg is None else bool(getattr(cfg, "listen_only", True))

    def close(self) -> None:
        with self._lock:
            client = self._client
            was_started = self._comm_started
            self._comm_started = False
            self._client = None
            self._open = False
            self._reset_dynamic_state()
            if (
                client is not None
                and was_started
                and getattr(self.connection, "is_open", False)
                and not self._is_listen_only()
            ):
                with contextlib.suppress(Exception):
                    client.stop_communication()

    def _require_open_tx(self, action: str) -> Kwp2000KlineClient:
        if not self._open or self._client is None:
            raise ProtocolError(f"Nissan TCM K-Line session is closed ({action})")
        if self._is_listen_only():
            raise ProtocolError(f"cannot {action} in listen-only mode")
        if not getattr(self.connection, "is_open", False):
            raise ProtocolError(f"K-Line transport connection is not open ({action})")
        return self._client

    def _check_idle_timeout(self) -> None:
        if (
            self._comm_started
            and self._last_rx_at is not None
            and (self._clock() - self._last_rx_at) >= _KWP_IDLE_REINIT_S
        ):
            self._invalidate_comm_state()

    def _kline_request_timeout(self, payload_len: int, budget_rem: float | None = None) -> float:
        baud = self._client.active_baudrate if self._client is not None else self.init_baudrate
        floor = kline_wire_timeout_floor(payload_len, baudrate=baud)
        if budget_rem is None:
            return floor
        return max(floor, min(max(floor, self.timeout_s), float(budget_rem)))

    def _kline_setup_timeout(self, payload_len: int) -> float:
        return max(self.timeout_s, self._kline_request_timeout(payload_len))

    def _ensure_started(self, *, timeout_s: float) -> Kwp2000KlineClient:
        client = self._require_open_tx("communicate with TCM")
        self._check_idle_timeout()
        if not self._comm_started:
            client.start_communication(should_stop=self._is_stop_requested)
            self._comm_started = True
            self._last_rx_at = self._clock()
            # StartCommunication (0x81) already enters default session 0x81 on RE5R05A;
            # only issue 0x10 when an explicit non-default session type was requested.
            if self.session_type != 0x81 and not self._is_stop_requested():
                with contextlib.suppress(Exception):
                    client.request(
                        bytes((0x10, self.session_type)),
                        timeout_s=min(self._kline_request_timeout(2, timeout_s), 1.0),
                    )
                    self._last_rx_at = self._clock()
        return client

    def _kwp_request(self, sid: int, data: bytes = b"", *, timeout_s: float) -> bytes:
        client = self._ensure_started(timeout_s=timeout_s)
        req = bytes((sid & 0xFF,)) + bytes(data)
        try:
            resp = client.request(req, timeout_s=timeout_s)
        except NegativeResponseError:
            self._last_rx_at = self._clock()
            raise
        except KwpKlineTimeoutError:
            if not self._defer_timeout_invalidation:
                self._invalidate_comm_state()
            raise
        except (ProtocolError, TransportError):
            self._invalidate_comm_state()
            raise
        if not resp:
            self._invalidate_comm_state()
            raise ProtocolError(f"empty KWP2000 response for SID 0x{sid:02X}")
        self._last_rx_at = self._clock()
        if resp[0] == 0x7F:
            err_sid = resp[1] if len(resp) >= 2 else sid
            nrc = resp[2] if len(resp) >= 3 else 0x00
            raise NegativeResponseError(err_sid, nrc)
        expected = (sid + 0x40) & 0xFF
        if resp[0] != expected:
            raise ProtocolError(
                f"unexpected KWP2000 response SID 0x{resp[0]:02X} for request 0x{sid:02X}"
            )
        return bytes(resp[1:])

    def tester_present(
        self,
        *,
        suppress_response: bool = False,
        timeout_s: float = 0.8,
    ) -> None:
        """Send KWP2000 ``SID 0x3E`` keepalive to refresh S3/P3max."""
        _ = suppress_response
        with self._lock:
            self._require_open_tx("send TCM TesterPresent")
            self._kwp_request(KWP_SID_TESTER_PRESENT, b"", timeout_s=float(timeout_s))

    def _is_stop_requested(self) -> bool:
        fn = getattr(self, "stop_requested", None)
        return bool(fn()) if callable(fn) else False

    def _budget_remaining(self, deadline: float) -> float | None:
        if self._is_stop_requested():
            return None
        rem = deadline - self._clock()
        return rem if rem > 0.0 else None

    def _all_configured_parameters(self) -> tuple[ProtocolParameter, ...]:
        return (
            *(param for _spec, param in self._did_specs_by_key.values()),
            *(param for _spec, param in self._lid_specs_by_key.values()),
        )

    def available_parameters(self) -> tuple[ProtocolParameter, ...]:
        """Return discovered supported parameters, or full configured catalog before probing."""
        if self._discovered_parameters is not None:
            return self._discovered_parameters
        return self._all_configured_parameters()

    def default_poll_keys(self) -> tuple[str, ...]:
        """Return curated RE5R05A live polling keys present in ``available_parameters()``."""
        avail_keys = {param.key for param in self.available_parameters()}
        return tuple(key for key in DEFAULT_TCM_POLL_KEYS if key in avail_keys)

    def last_lid_bytes(self, lid: int) -> bytes | None:
        """Return the last raw payload read for ``SID 0x21`` ``lid``, if cached."""
        return self._last_lid_payloads.get(int(lid) & 0xFF)

    def read_did_raw(
        self,
        did: int,
        *,
        mode: int = KWP_DDL2_MODE_SINGLE,
        count: int = 1,
        timeout_s: float | None = None,
    ) -> bytes:
        """Read one ``SID 0x22`` DID using exact DDL2 framing.

        Bitmap DIDs (``(lo & 0x1F) == 0``) send bare 3-byte ``22 <hi> <lo>``.
        Data DIDs send 5-byte ``22 <hi> <lo> <mode> <count>`` (default ``04 01``).
        """
        eff_timeout = self.timeout_s if timeout_s is None else float(timeout_s)
        did_i = int(did) & 0xFFFF
        hi, lo = (did_i >> 8) & 0xFF, did_i & 0xFF
        with self._lock:
            self._require_open_tx(f"read TCM DID 0x{did_i:04X}")
            if (lo & 0x1F) == 0:
                req = bytes((hi, lo))
                is_data_did = False
            else:
                mode_b = int(mode) & 0xFF
                if mode_b not in (KWP_DDL2_MODE_SINGLE, KWP_DDL2_MODE_CONTINUOUS):
                    raise ProtocolError(f"invalid DDL2 mode 0x{mode_b:02X} (expected 0x04 or 0x06)")
                req = bytes((hi, lo, mode_b, int(count) & 0xFF))
                is_data_did = True
            body = self._kwp_request(KWP_SID_READ_DATA_BY_COMMON_ID, req, timeout_s=eff_timeout)
            if len(body) < 2 or body[0] != hi or body[1] != lo:
                raise ProtocolError(
                    f"unexpected SID 0x22 response for DID 0x{did_i:04X}: {body.hex(' ')}"
                )
            if is_data_did:
                self._ddl2_detected = True
            return bytes(body[2:])

    def read_did(
        self,
        did: int,
        *,
        reference_ratio: float | None = None,
        timeout_s: float | None = None,
    ) -> float:
        """Read and decode a verified ``SID 0x22`` data DID with silicon scaling."""
        did_i = int(did) & 0xFFFF
        spec = self._primary_dids_by_id.get(did_i) or NISSAN_TCM_DIDS_BY_ID.get(did_i)
        if spec is None:
            raise ProtocolError(f"unknown TCM DID 0x{did_i:04X}")
        raw = self.read_did_raw(did_i, timeout_s=timeout_s)
        return spec.decode(raw, reference_ratio=reference_ratio)

    def read_lid_raw(
        self,
        lid: int,
        *,
        mode: int = KWP_DDL2_MODE_SINGLE,
        count: int = 1,
        timeout_s: float | None = None,
    ) -> bytes:
        """Read one ``SID 0x21`` LID using exact silicon framing."""
        eff_timeout = self.timeout_s if timeout_s is None else float(timeout_s)
        lid_b = int(lid) & 0xFF
        with self._lock:
            self._require_open_tx(f"read TCM LID 0x{lid_b:02X}")
            if lid_b == TCM_BOSCH_DYNAMIC_LID or (lid_b & 0x1F) == 0:
                req = bytes((lid_b,))
                is_ddl2 = False
            else:
                mode_b = int(mode) & 0xFF
                if mode_b not in (KWP_DDL2_MODE_SINGLE, KWP_DDL2_MODE_CONTINUOUS):
                    raise ProtocolError(f"invalid DDL2 mode 0x{mode_b:02X} (expected 0x04 or 0x06)")
                req = bytes((lid_b, mode_b, int(count) & 0xFF))
                is_ddl2 = True
            body = self._kwp_request(KWP_SID_READ_DATA_BY_LOCAL_ID, req, timeout_s=eff_timeout)
            if not body or body[0] != lid_b:
                raise ProtocolError(
                    f"unexpected SID 0x21 response for LID 0x{lid_b:02X}: {body.hex(' ')}"
                )
            if is_ddl2:
                self._ddl2_detected = True
            payload = bytes(body[1:])
            self._last_lid_payloads[lid_b] = payload
            return payload

    def _run_cached_fast_batch(
        self,
        *,
        was_cached: bool,
        must_complete: bool,
        deadline: float,
        define_fn: Callable[[], None],
        read_fn: Callable[[float | None], bytes],
    ) -> bytes | None:
        rem = self._budget_remaining(deadline)
        if self._is_stop_requested() or (rem is None and not must_complete):
            return None
        if was_cached:
            try:
                return read_fn(rem)
            except NegativeResponseError:
                if self._is_stop_requested():
                    return None
                must_complete = True
        define_fn()
        if self._is_stop_requested():
            return None
        rem = self._budget_remaining(deadline)
        return None if (rem is None and not must_complete) else read_fn(rem)

    def _iter_round_robin(
        self,
        key: str,
        sig: tuple[int, ...],
        count: int,
        *,
        deadline: float,
    ) -> Iterator[tuple[int, float | None]]:
        entry = self._poll_cursors.get(key)
        start = 0 if (entry is None or entry[0] != sig or count <= 0) else (entry[1] % count)
        for step in range(count):
            if self._is_stop_requested():
                break
            rem = self._budget_remaining(deadline)
            if rem is None and step > 0:
                break
            idx = (start + step) % count
            yield idx, rem
            self._poll_cursors[key] = (sig, (idx + 1) % count)

    def _poll_dids_via_0x2c(
        self, unique_dids: Sequence[TcmDidSpec], *, deadline: float
    ) -> dict[int, bytes]:
        batches = pack_0x2c_batches(unique_dids)
        single_batch = len(batches) == 1
        sig = tuple(sp.did for sp in unique_dids)
        raw_by_did: dict[int, bytes] = {}
        for b_idx, _rem in self._iter_round_robin("0x2c", sig, len(batches), deadline=deadline):
            spans, specs = batches[b_idx]
            setup_timeout = self._kline_setup_timeout(2 + 6 * len(spans))

            def _define(
                sp_arg: tuple[tuple[int, int], ...] = spans, t: float = setup_timeout
            ) -> None:
                self._cached_2c_sig = ()
                self.define_dynamic_lid_0x2c(sp_arg, clear_first=True, timeout_s=t)
                self._cached_2c_sig = sp_arg if single_batch else ()

            raw = self._run_cached_fast_batch(
                was_cached=single_batch and self._cached_2c_sig == spans,
                must_complete=single_batch or not raw_by_did,
                deadline=deadline,
                define_fn=_define,
                read_fn=lambda rem: self.read_dynamic_lid_0x2c(
                    timeout_s=self._kline_request_timeout(2, rem)
                ),
            )
            if raw is None:
                break
            raw_by_did.update(unpack_0x2c_batch(raw, spans, specs))
        return raw_by_did

    def _poll_dids_via_0xac(
        self, unique_dids: Sequence[TcmDidSpec], *, deadline: float
    ) -> dict[int, bytes]:
        batches = pack_0xac_batches(unique_dids)
        single_batch = len(batches) == 1
        all_sig = tuple(sp.did for sp in unique_dids)
        raw_by_did: dict[int, bytes] = {}
        for b_idx, _rem in self._iter_round_robin("0xac", all_sig, len(batches), deadline=deadline):
            specs = batches[b_idx]
            sig = tuple(sp.did for sp in specs)
            setup_timeout = self._kline_setup_timeout(2 + 3 * len(specs))

            def _define(s_arg: tuple[int, ...] = sig, t: float = setup_timeout) -> None:
                self._cached_ac_sig = ()
                self.define_monitor_list_0xac(
                    [("did", did) for did in s_arg],
                    lid=TCM_DDL2_MONITOR_CLEAR_LID,
                    timeout_s=t,
                )
                self._cached_ac_sig = s_arg if single_batch else ()

            raw = self._run_cached_fast_batch(
                was_cached=single_batch and self._cached_ac_sig == sig,
                must_complete=single_batch or not raw_by_did,
                deadline=deadline,
                define_fn=_define,
                read_fn=lambda rem: self.read_monitor_list_0xac(
                    lid=TCM_DDL2_MONITOR_CLEAR_LID,
                    timeout_s=self._kline_request_timeout(4, rem),
                ),
            )
            if raw is None:
                break
            raw_by_did.update(unpack_0xac_batch(raw, specs))
        return raw_by_did

    def _poll_dids_individual(
        self, unique_dids: Sequence[TcmDidSpec], *, deadline: float
    ) -> dict[int, bytes]:
        if not unique_dids:
            return {}
        sig = tuple(sp.did for sp in unique_dids)
        raw_by_did: dict[int, bytes] = {}
        for idx, rem in self._iter_round_robin(
            "individual", sig, len(unique_dids), deadline=deadline
        ):
            sp = unique_dids[idx]
            try:
                raw_by_did[sp.did] = self.read_did_raw(
                    sp.did, timeout_s=self._kline_request_timeout(5, rem)
                )
            except NegativeResponseError as exc:
                if exc.nrc not in _FALLBACK_NRCS:
                    raise
        return raw_by_did

    def _probe_after_timeout(self) -> bool:
        """Handle a deferred K-Line timeout: return True only when link is still live."""
        client = self._client
        if self._is_stop_requested():
            self._invalidate_comm_state()
            if client is not None:
                client.flush()
            return False
        if (
            client is not None
            and self._comm_started
            and getattr(self.connection, "is_open", False)
            and not self._is_listen_only()
            and client.probe_alive(timeout_s=self._kline_request_timeout(1))
        ):
            self._last_rx_at = self._clock()
            return True
        self._invalidate_comm_state()
        return False

    def _clear_fast_poll_cache(self, method: Literal["0x2c", "0xac"], *, disable: bool) -> None:
        if method == "0x2c":
            self._cached_2c_sig = ()
            if disable:
                self._0x2c_supported = False
            return
        self._cached_ac_sig = ()
        if disable:
            self._0xac_supported = False

    def _try_fast_poll(
        self,
        method: Literal["0x2c", "0xac"],
        unique_dids: Sequence[TcmDidSpec],
        *,
        deadline: float,
    ) -> dict[int, bytes] | None:
        supported = self._0x2c_supported if method == "0x2c" else self._0xac_supported
        if supported is False:
            return None
        fn = self._poll_dids_via_0x2c if method == "0x2c" else self._poll_dids_via_0xac
        prev_defer = self._defer_timeout_invalidation
        self._defer_timeout_invalidation = True
        try:
            try:
                result = fn(unique_dids, deadline=deadline)
            finally:
                self._defer_timeout_invalidation = prev_defer
        except NegativeResponseError as exc:
            if exc.nrc not in _FAST_FALLBACK_NRCS:
                raise
            self._clear_fast_poll_cache(method, disable=True)
            return None
        except KwpKlineTimeoutError:
            if not self._probe_after_timeout():
                if self._is_stop_requested():
                    return None
                raise
            self._fast_timeout_streaks[method] += 1
            disable = (
                supported is None
                or self._fast_timeout_streaks[method] >= _FAST_POLL_TIMEOUT_DISABLE_THRESHOLD
            )
            self._clear_fast_poll_cache(method, disable=disable)
            return None
        self._fast_timeout_streaks[method] = 0
        return result

    def _collect_raw_dids(
        self,
        unique_dids: Sequence[TcmDidSpec],
        *,
        deadline: float,
        poll_budget_s: float,
    ) -> tuple[dict[int, bytes], float]:
        if not unique_dids or self._is_stop_requested():
            return {}, deadline
        direct_handlers = {
            "0x2c": self._poll_dids_via_0x2c,
            "0xac": self._poll_dids_via_0xac,
            "individual": self._poll_dids_individual,
        }
        direct = direct_handlers.get(self.fast_poll_mode)
        if direct is not None:
            return direct(unique_dids, deadline=deadline), deadline
        # Prefer portable DDL2 SID 0xAC; only fall back to hardcoded JK04C SRAM 0x2C
        # when caller supplied explicit DIDs or read_ecu_info() verified JK04C/RX2339.
        methods: tuple[Literal["0xac", "0x2c"], ...] = (
            ("0xac", "0x2c") if (self._custom_dids or self._jk04c_sram_verified) else ("0xac",)
        )
        cur_deadline = deadline
        for method in methods:
            if self._is_stop_requested():
                return {}, cur_deadline
            batch = self._try_fast_poll(method, unique_dids, deadline=cur_deadline)
            if batch is not None:
                return batch, cur_deadline
            cur_deadline = self._clock() + poll_budget_s
        if self._is_stop_requested():
            return {}, cur_deadline
        return self._poll_dids_individual(unique_dids, deadline=cur_deadline), cur_deadline

    def _partition_poll_targets(
        self,
        chosen: Sequence[str],
    ) -> tuple[list[tuple[str, TcmDidSpec]], tuple[TcmDidSpec, ...], list[tuple[str, TcmLidSpec]]]:
        did_items: list[tuple[str, TcmDidSpec]] = []
        lid_items: list[tuple[str, TcmLidSpec]] = []
        unique_dids_map: dict[int, TcmDidSpec] = {}
        for key in chosen:
            if key in self._did_specs_by_key:
                sp = self._did_specs_by_key[key][0]
                did_items.append((key, sp))
                if sp.did not in unique_dids_map:
                    unique_dids_map[sp.did] = self._primary_dids_by_id.get(sp.did, sp)
            elif key in self._lid_specs_by_key:
                lid_items.append((key, self._lid_specs_by_key[key][0]))
        return did_items, tuple(unique_dids_map.values()), lid_items

    def _empty_sample(self) -> ProtocolSample:
        return ProtocolSample(protocol_id=self.protocol_id, timestamp=self._clock(), values={})

    def _poll_lids(
        self, lid_items: Sequence[tuple[str, TcmLidSpec]], *, deadline: float
    ) -> dict[str, float]:
        if not lid_items:
            return {}
        sig = tuple(spec.lid for _key, spec in lid_items)
        values: dict[str, float] = {}
        for idx, rem in self._iter_round_robin("lids", sig, len(lid_items), deadline=deadline):
            key, lid_spec = lid_items[idx]
            try:
                raw_lid = self.read_lid_raw(
                    lid_spec.lid, timeout_s=self._kline_request_timeout(4, rem)
                )
            except NegativeResponseError as exc:
                if exc.nrc not in _FALLBACK_NRCS:
                    raise
            else:
                values[key] = float(len(raw_lid))
        return values

    def poll_once(
        self,
        *,
        timeout_s: float = 1.0,
    ) -> ProtocolSample:
        """Poll selected (or default) TCM ``SID 0x22`` DIDs and explicitly enabled LIDs."""
        with self._lock:
            self._require_open_tx("poll TCM live parameters")
            self._check_idle_timeout()
            if self._is_stop_requested():
                return self._empty_sample()
            chosen = (
                self.selected_parameters()
                or self.default_poll_keys()
                or tuple(p.key for p in self.available_parameters()[:12])
            )
            did_items, unique_dids, lid_items = self._partition_poll_targets(chosen)
            if not unique_dids and not lid_items:
                return self._empty_sample()
            # Run KWP2000 Fast-Init outside the caller's sample deadline so
            # idle_before_init_s (0.35 s) does not exhaust tight poll hints.
            self._ensure_started(timeout_s=self.timeout_s)
            if self._is_stop_requested():
                return self._empty_sample()
            poll_budget_s = max(_KLINE_MIN_POLL_BUDGET_S, float(timeout_s))
            deadline = self._clock() + poll_budget_s
            raw_by_did, cur_deadline = self._collect_raw_dids(
                unique_dids,
                deadline=deadline,
                poll_budget_s=poll_budget_s,
            )
            ref_ratio = resolve_ratio_reference(raw_by_did)
            if ref_ratio is not None:
                self._last_ref_ratio = ref_ratio
            else:
                ref_ratio = self._last_ref_ratio

            values: dict[str, float] = {}
            for key, sp in did_items:
                raw = raw_by_did.get(sp.did)
                if raw is not None and len(raw) >= sp.length:
                    values[key] = sp.decode(raw, reference_ratio=ref_ratio)
            values.update(self._poll_lids(lid_items, deadline=cur_deadline))
            return ProtocolSample(
                protocol_id=self.protocol_id,
                timestamp=self._clock(),
                values=values,
                logparam_values=dict(values),
            )


class NissanTcmKlineProtocol(ProtocolProvider):
    """ProtocolProvider for Nissan RE5R05A 5AT TCM K-Line KWP2000/DDL2 diagnostics (0x18)."""

    protocol_id = NISSAN_TCM_KLINE_PROTOCOL_ID
    display_name = "Nissan RE5R05A TCM K-Line KWP2000 (0x18)"
    capabilities = ProtocolCapabilities(
        live_polling=True,
        fast_poll=True,
        read_dtc=True,
        clear_dtc=True,
        read_ecu_info=True,
        read_memory=True,
        work_support=True,
        supported_transports=("kline", "iso14230"),
    )

    def create_session(
        self,
        connection: TransportConnection,
        **options: object,
    ) -> NissanTcmKlineSession:
        opts = parse_tcm_session_options(options)
        return NissanTcmKlineSession(
            connection,
            target_addr=opts.target_addr,
            source_addr=opts.source_addr,
            init_baudrate=opts.init_baudrate,
            session_type=opts.session_type,
            fast_poll_mode=opts.fast_poll_mode,
            dids=opts.dids,
            lids=opts.lids,
            timeout_s=opts.timeout_s,
        )


__all__ = [
    "DEFAULT_TCM_POLL_KEYS",
    "NISSAN_TCM_DIDS_BY_ID",
    "NISSAN_TCM_KLINE_PROTOCOL_ID",
    "NISSAN_TCM_LIDS_BY_ID",
    "NISSAN_TCM_STANDARD_DIDS",
    "TCM_BOSCH_DYNAMIC_LID",
    "TCM_BOSCH_DYNAMIC_MAX_BYTES",
    "TCM_BOSCH_DYNAMIC_MAX_SLICES",
    "NissanTcmKlineProtocol",
    "NissanTcmKlineSession",
    "TcmDiagnosticCapabilities",
    "TcmDidSpec",
    "TcmFreezeFrame",
    "TcmLidSpec",
    "TcmResetPreconditions",
    "TcmResetResult",
]
