"""Nissan NCS live polling, S3 recovery, capability summary, LTV, and reset helpers."""

from __future__ import annotations

import contextlib
import math
import struct
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import (
    UDS_STANDARD_INFO_DIDS,
    EcuInfo,
    IsoTpTimeoutError,
    NegativeResponseError,
    ProtocolError,
    ProtocolSample,
)

from .protocols_ncs_codec import (
    NISSAN_NCS_SESSION_EXTENDED,
    clean_ascii,
    parse_nissan_2183_ecu_id,
)
from .protocols_ncs_services import NISSAN_WORK_SUPPORT_VIN_LID, _import_crc16

if TYPE_CHECKING:
    import threading
    from collections.abc import Callable, Sequence

    from nulz_studio_sdk import ProtocolParameter, UdsDidSpec

    from .protocols_ncs_services import NissanDiagnosticCapabilities

# 38 primary dashboard channels (incl. JDM 7mfk probes 0x1166/0x1209/0x1117/0x1203).
NISSAN_NCS_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "ncs:rpm",
    "ncs:coolant",
    "ncs:vss",
    "ncs:battery_voltage",
    "ncs:iat",
    "ncs:ignition_timing",
    "ncs:stft_b1",
    "ncs:stft_b2",
    "ncs:ltft_b1",
    "ncs:ltft_b2",
    "ncs:exhaust_cvtc_b1",
    "ncs:exhaust_cvtc_b2",
    "ncs:exhaust_cvtc_target",
    "ncs:maf_total",
    "ncs:exhaust_vtc_duty_b1",
    "ncs:exhaust_vtc_duty_b2",
    "ncs:maf_voltage_b1",
    "ncs:maf_voltage_b2",
    "ncs:inj_pulse_b1",
    "ncs:inj_pulse_b2",
    "ncs:bfs",
    "ncs:app_voltage_1",
    "ncs:app_voltage_2",
    "ncs:tps_1_voltage_b1",
    "ncs:tps_2_voltage_b1",
    "ncs:tps_1_voltage_b2",
    "ncs:tps_2_voltage_b2",
    "ncs:afr_sensor_voltage_b1",
    "ncs:afr_sensor_voltage_b2",
    "ncs:ho2s2_voltage_b1",
    "ncs:ho2s2_voltage_b2",
    "ncs:oil_temp",
    "ncs:fuel_temp",
    "ncs:calculated_load",
    "ncs:intake_vtc_duty_b1",
    "ncs:intake_vtc_duty_b2",
    "ncs:fan_duty",
    "ncs:mil_distance",
)

NISSAN_NCS_RESET_MODES: tuple[tuple[str, str], ...] = (
    ("learned", "Clear DTCs / Diagnostic Memory"),
)

_UNSUPPORTED_DID_NRCS: frozenset[int] = frozenset({0x11, 0x12, 0x31})
_UNPROGRAMMED_VIN_BYTES: frozenset[int] = frozenset({0x00, 0xFF, 0x20})
_UNPROGRAMMED_VIN_CRCS: frozenset[int] = frozenset({0x0000, 0xFFFF})

_LTV_TRIM_KEYS: tuple[tuple[str, str], ...] = (
    ("ncs:stft_b1", "Short-Term Fuel Trim Bank 1"),
    ("ncs:stft_b2", "Short-Term Fuel Trim Bank 2"),
    ("ncs:ltft_b1", "Long-Term Fuel Trim Bank 1"),
    ("ncs:ltft_b2", "Long-Term Fuel Trim Bank 2"),
)

_LTV_SUMMARY_KEYS: tuple[str, ...] = (
    "ncs:af_adj_b1",
    "ncs:af_adj_b2",
    "ncs:ws_ign_timing_offset",
    "ncs:ws_idle_rpm_offset",
    "ncs:coolant",
    "ncs:battery_voltage",
)


def _is_unprogrammed_vin_record(record: bytes) -> bool:
    """Return True when a 19-byte ``21 81`` VIN slot is blank/unprogrammed."""
    if len(record) < 19:
        return False
    stored_crc = int.from_bytes(record[17:19], "little")
    return stored_crc in _UNPROGRAMMED_VIN_CRCS and all(
        byte in _UNPROGRAMMED_VIN_BYTES for byte in record[:17]
    )


def _format_vin_crc_status(raw_vin: bytes) -> str | None:
    """Format the ``VIN CRC-16/X-25`` status row for a ``21 81`` readback payload."""
    if len(raw_vin) < 19:
        return None
    vin_record = raw_vin[:19]
    if _is_unprogrammed_vin_record(vin_record):
        return "Not programmed"
    with contextlib.suppress(Exception):
        crc_mod = _import_crc16()
        _got_vin, crc_ok = crc_mod.verify_vin_readback(vin_record)
        stored_crc = int.from_bytes(vin_record[17:19], "little")
        return f"0x{stored_crc:04X} (OK)" if crc_ok else f"0x{stored_crc:04X} (MISMATCH)"
    return None


def _format_hex_list(ids: Sequence[int], *, width: int = 2, limit: int = 12) -> str:
    items = sorted(ids)
    if not items:
        return "none"
    fmt = [f"0x{val:0{width}X}" for val in items[:limit]]
    suffix = f" (+{len(items) - limit} more)" if len(items) > limit else ""
    return f"{len(items)} ({', '.join(fmt)}{suffix})"


def _is_isotp_timeout(exc: ProtocolError) -> bool:
    return isinstance(exc.__cause__, IsoTpTimeoutError)


class _NissanNcsPollingMixin:
    """Resilient live polling, capability summary, LTV, and reset hooks for ``NissanNcsSession``."""

    _polls_dynamic_watch_in_poll_once: bool = True

    if TYPE_CHECKING:
        protocol_id: str
        fast_poll_mode: str
        _lock: threading.RLock
        _state_lock: threading.RLock
        _stop_event: threading.Event
        _active_session: int
        _dddi_supported: bool | None
        _selected_keys: list[str]
        _specs_by_key: dict[str, tuple[UdsDidSpec, ProtocolParameter]]
        _dynamic_watch_provider: Any | None
        _unsupported_dids: set[int]
        _discovered_dids: frozenset[int] | None
        _dddi_failed_sigs: set[tuple[tuple[str, int | None, int | None, int], ...]]
        _clock: Callable[[], float]

        def _is_listen_only(self) -> bool: ...
        def _reset_extended_session_state(self) -> None: ...
        def _enter_after_sales_session_best_effort(self, *, timeout_s: float = ...) -> None: ...
        def start_diagnostic_session(
            self, session_type: int | None = ..., *, timeout_s: float = ...
        ) -> bytes: ...
        def maybe_send_tester_present(self, *, timeout_s: float = ...) -> bool: ...
        def read_data_by_local_identifier(
            self, lid: int, params: bytes = ..., *, timeout_s: float = ...
        ) -> bytes: ...
        def read_data_by_identifier(
            self, dids: Sequence[int], *, timeout_s: float = ...
        ) -> bytes: ...
        def read_memory_by_address(
            self,
            address: int,
            size: int,
            *,
            addr_bytes: int = ...,
            size_bytes: int | None = ...,
            timeout_s: float = ...,
        ) -> bytes: ...
        def clear_dtcs(self, *, timeout_s: float = ...) -> bool: ...
        def _poll_via_dddi(
            self, specs: Sequence[tuple[str, UdsDidSpec]], *, timeout_s: float
        ) -> dict[str, float] | None: ...
        def _query_sid22_supported_dids(
            self, *, probe_unadvertised_dids: bool, timeout_s: float = ...
        ) -> tuple[frozenset[int], frozenset[int]]: ...
        def nissan_discover_capabilities(
            self, *, probe_unadvertised_dids: bool = ..., timeout_s: float = ...
        ) -> NissanDiagnosticCapabilities: ...

    def _spec_supported_by_discovery(
        self, spec: UdsDidSpec, discovered: frozenset[int] | None
    ) -> bool:
        return discovered is None or spec.did is None or spec.did in discovered

    def available_parameters(self) -> tuple[ProtocolParameter, ...]:
        """Return known parameters filtered by discovered SID 0x22 DIDs when available."""
        with self._state_lock:
            discovered = self._discovered_dids
            if discovered is not None:
                filtered = tuple(
                    param
                    for spec, param in self._specs_by_key.values()
                    if self._spec_supported_by_discovery(spec, discovered)
                )
                if filtered:
                    return filtered
            return tuple(pair[1] for pair in self._specs_by_key.values())

    def discover_parameters(self, *, timeout_s: float = 1.0) -> tuple[ProtocolParameter, ...]:
        """Probe SID 0x22 bitmaps and unadvertised DIDs without touching NATS-gated services."""
        with self._lock:
            if self._is_listen_only() or self._stop_event.is_set():
                return self.available_parameters()
            self._enter_after_sales_session_best_effort(timeout_s=min(1.0, timeout_s))
            try:
                advertised, probed = self._query_sid22_supported_dids(
                    probe_unadvertised_dids=True,
                    timeout_s=timeout_s,
                )
            except NegativeResponseError as exc:
                if exc.nrc != 0x80 or not self._recover_extended_session(
                    timeout_s=min(1.0, timeout_s)
                ):
                    return self.available_parameters()
                try:
                    advertised, probed = self._query_sid22_supported_dids(
                        probe_unadvertised_dids=True,
                        timeout_s=timeout_s,
                    )
                except (NegativeResponseError, ProtocolError, IsoTpTimeoutError):
                    return self.available_parameters()
            except (ProtocolError, IsoTpTimeoutError):
                return self.available_parameters()
            supported = advertised | probed
            with self._state_lock:
                self._discovered_dids = supported or None
            return self.available_parameters()

    def default_poll_keys(self) -> tuple[str, ...]:
        """Return preferred initial ``ncs:*`` keys for live protocol polling."""
        with self._state_lock:
            discovered = self._discovered_dids
            present = tuple(
                k
                for k in NISSAN_NCS_DEFAULT_POLL_KEYS
                if k in self._specs_by_key
                and self._spec_supported_by_discovery(self._specs_by_key[k][0], discovered)
            )
            if present:
                return present
            if discovered is not None:
                fallback = tuple(
                    k
                    for k, (spec, _param) in self._specs_by_key.items()
                    if self._spec_supported_by_discovery(spec, discovered)
                )[:8]
                if fallback:
                    return fallback
            return tuple(list(self._specs_by_key.keys())[:8])

    def _recover_extended_session(self, *, timeout_s: float) -> bool:
        if self._is_listen_only():
            return False
        self._reset_extended_session_state()
        try:
            self.start_diagnostic_session(NISSAN_NCS_SESSION_EXTENDED, timeout_s=timeout_s)
        except (NegativeResponseError, ProtocolError, IsoTpTimeoutError):
            return False
        else:
            return True

    def _read_single_did_resilient(
        self,
        did: int,
        spec: UdsDidSpec,
        *,
        timeout_s: float,
        allow_s3_retry: bool,
    ) -> tuple[float | None, bool, bool]:
        """Read one DID, returning ``(value, did_replied, session_recovered)``."""
        try:
            body = self.read_data_by_identifier([did], timeout_s=timeout_s)
        except NegativeResponseError as exc:
            if (
                exc.nrc == 0x80
                and allow_s3_retry
                and self._recover_extended_session(timeout_s=min(timeout_s, 1.0))
            ):
                val, replied, _ = self._read_single_did_resilient(
                    did, spec, timeout_s=timeout_s, allow_s3_retry=False
                )
                return val, replied, True
            if exc.nrc in _UNSUPPORTED_DID_NRCS:
                self._unsupported_dids.add(did)
                return None, True, False
            if exc.nrc == 0x22:
                return None, True, False
            raise
        if len(body) < 2 + spec.length or struct.unpack(">H", body[:2])[0] != did:
            return None, True, False
        return float(spec.decode(body[2 : 2 + spec.length])), True, False

    def _watch_blocks_dddi(self, watch_prov: Any) -> bool:  # noqa: ANN401
        if watch_prov is None:
            return False
        if getattr(watch_prov, "mode", None) not in ("0x2c", "0x23_fb"):
            return False
        status_fn = getattr(watch_prov, "status", None)
        if not callable(status_fn):
            return False
        st = status_fn()
        return bool(getattr(st, "active", False) and getattr(st, "confirmed", True))

    def _poll_one_ram_spec(
        self,
        sp: UdsDidSpec,
        *,
        timeout_s: float,
        saw_reply: bool,
    ) -> float | None:
        if sp.ram_address is None:
            return None
        try:
            raw = self.read_memory_by_address(sp.ram_address, sp.length, timeout_s=timeout_s)
        except NegativeResponseError:
            if saw_reply:
                return None
            raise
        return float(sp.decode(raw))

    def _poll_direct_specs_resilient(
        self,
        specs: Sequence[tuple[str, UdsDidSpec]],
        *,
        timeout_s: float,
    ) -> dict[str, Any]:
        values: dict[str, Any] = {}
        saw_reply = False
        consecutive_timeouts = 0
        s3_retried = False

        for key, sp in specs:
            if self._stop_event.is_set():
                break
            if sp.did is None:
                ram_val = self._poll_one_ram_spec(sp, timeout_s=timeout_s, saw_reply=saw_reply)
                if ram_val is not None:
                    values[key] = ram_val
                    saw_reply, consecutive_timeouts = True, 0
                continue
            if sp.did in self._unsupported_dids:
                continue
            val, replied, recovered, timed_out = self._poll_one_did_spec(
                sp.did,
                sp,
                timeout_s=timeout_s,
                saw_reply=saw_reply,
                allow_s3_retry=not s3_retried,
            )
            if timed_out:
                consecutive_timeouts += 1
                if (
                    consecutive_timeouts >= (3 if saw_reply else 2)
                    and not self._stop_event.is_set()
                ):
                    raise ProtocolError(f"DID 0x{sp.did:04X} timed out")
                continue
            s3_retried = s3_retried or recovered
            if replied:
                saw_reply, consecutive_timeouts = True, 0
            if val is not None:
                values[key] = val
        return values

    def _poll_one_did_spec(
        self,
        did: int,
        sp: UdsDidSpec,
        *,
        timeout_s: float,
        saw_reply: bool,
        allow_s3_retry: bool,
    ) -> tuple[float | None, bool, bool, bool]:
        try:
            val, replied, recovered = self._read_single_did_resilient(
                did, sp, timeout_s=timeout_s, allow_s3_retry=allow_s3_retry
            )
        except NegativeResponseError:
            if saw_reply:
                return None, False, False, False
            raise
        except ProtocolError as exc:
            if not _is_isotp_timeout(exc):
                raise
            return None, False, False, True
        return val, replied, recovered, False

    def _poll_watch_values(self, watch_prov: Any) -> dict[str, Any]:  # noqa: ANN401
        if watch_prov is None or self._stop_event.is_set():
            return {}
        status_fn = getattr(watch_prov, "status", None)
        read_fn = getattr(watch_prov, "read_sample", None)
        if not callable(read_fn):
            return {}
        if callable(status_fn) and not getattr(status_fn(), "active", False):
            return {}
        try:
            raw = read_fn(self)
        except (NegativeResponseError, ProtocolError, IsoTpTimeoutError):
            return {}
        if not isinstance(raw, Mapping):
            return {}
        out: dict[str, Any] = {}
        for raw_key, val in raw.items():
            key = str(raw_key or "").strip()
            if not key or val is None:
                continue
            canon = key if key.startswith("watch:") else f"watch:{key}"
            out[canon] = val
        return out

    def _prepare_poll_session(self, *, timeout_s: float) -> None:
        try:
            self.maybe_send_tester_present(timeout_s=min(0.5, timeout_s))
        except NegativeResponseError as exc:
            if exc.nrc == 0x80:
                self._reset_extended_session_state()
            else:
                raise
        self._enter_after_sales_session_best_effort(timeout_s=min(1.0, timeout_s))

    def _poll_dddi_with_s3_retry(
        self,
        specs: Sequence[tuple[str, UdsDidSpec]],
        *,
        timeout_s: float,
    ) -> dict[str, float] | None:
        try:
            return self._poll_via_dddi(specs, timeout_s=timeout_s)
        except NegativeResponseError as exc:
            if exc.nrc == 0x80 and self._recover_extended_session(timeout_s=min(timeout_s, 1.0)):
                return self._poll_via_dddi(specs, timeout_s=timeout_s)
            raise

    def _try_poll_dddi(
        self,
        specs: Sequence[tuple[str, UdsDidSpec]],
        watch_prov: Any,  # noqa: ANN401
        *,
        timeout_s: float,
    ) -> dict[str, Any] | None:
        mode = self.fast_poll_mode
        spec_sig = tuple((k, sp.did, sp.ram_address, sp.length) for k, sp in specs)
        can_use_dddi = (
            mode in ("auto", "dddi")
            and (
                mode == "dddi"
                or (self._dddi_supported is not False and spec_sig not in self._dddi_failed_sigs)
            )
            and len(specs) >= 2
            and not self._watch_blocks_dddi(watch_prov)
        )
        if not can_use_dddi:
            return None
        try:
            dddi_vals = self._poll_dddi_with_s3_retry(specs, timeout_s=timeout_s)
        except NegativeResponseError as exc:
            if mode == "dddi":
                raise
            if exc.sid == 0x2C and exc.nrc in (0x11, 0x22, 0x7F):
                self._dddi_supported = False
            else:
                self._dddi_failed_sigs.add(spec_sig)
            return None
        if dddi_vals is None:
            return None
        self._dddi_supported = True
        return dict(dddi_vals)

    @staticmethod
    def _collect_logparam_values(
        specs: Sequence[tuple[str, UdsDidSpec]],
        values: Mapping[str, Any],
    ) -> dict[str, float]:
        out: dict[str, float] = {}
        for key, sp in specs:
            val = values.get(key)
            if (
                sp.logparam is not None
                and sp.logparam
                and isinstance(val, (int, float))
                and not isinstance(val, bool)
                and math.isfinite(val)
            ):
                out[sp.logparam] = float(val)
        return out

    def poll_once(self, *, timeout_s: float = 1.0) -> ProtocolSample:
        """Poll selected Nissan NCS DIDs and optional attached Dynamic Watch channels."""
        if self._stop_event.is_set():
            return ProtocolSample(protocol_id=self.protocol_id, timestamp=self._clock(), values={})
        with self._lock:
            if self._is_listen_only() or self._stop_event.is_set():
                return ProtocolSample(
                    protocol_id=self.protocol_id, timestamp=self._clock(), values={}
                )
            self._prepare_poll_session(timeout_s=timeout_s)

            with self._state_lock:
                selected = (
                    list(self._selected_keys)
                    if self._selected_keys
                    else list(self.default_poll_keys())
                )
                specs: list[tuple[str, UdsDidSpec]] = [
                    (k, self._specs_by_key[k][0]) for k in selected if k in self._specs_by_key
                ]
                watch_prov = self._dynamic_watch_provider

            poll_specs = [
                (k, sp) for k, sp in specs if sp.did is None or sp.did not in self._unsupported_dids
            ]
            values = self._try_poll_dddi(poll_specs, watch_prov, timeout_s=timeout_s)
            if values is None:
                values = self._poll_direct_specs_resilient(poll_specs, timeout_s=timeout_s)

            watch_vals = self._poll_watch_values(watch_prov)
            if watch_vals:
                values.update(watch_vals)

            return ProtocolSample(
                protocol_id=self.protocol_id,
                timestamp=self._clock(),
                values=values,
                logparam_values=self._collect_logparam_values(specs, values),
            )

    def _read_standard_info_dids(
        self, part_number: str, timeout_s: float
    ) -> tuple[str, str, str, dict[str, str]]:
        vin, cal_id = "", ""
        extra: dict[str, str] = {}
        for name, did in UDS_STANDARD_INFO_DIDS.items():
            try:
                body = self.read_data_by_identifier([did], timeout_s=timeout_s)
            except (NegativeResponseError, ProtocolError):
                continue
            if len(body) < 2 or struct.unpack(">H", body[:2])[0] != did:
                continue
            if not (val := clean_ascii(body[2:])):
                continue
            if name == "vin":
                vin = val[:17]
            elif name == "cal_id":
                cal_id = val
            elif name == "part_number" and not part_number:
                part_number = val
            else:
                extra[name] = val
        return vin, cal_id, part_number, extra

    def _read_local_id_opt(
        self, lid: int, timeout_s: float, *, retry_session: bool = True
    ) -> tuple[bytes, NegativeResponseError | None]:
        try:
            return self.read_data_by_local_identifier(lid, timeout_s=timeout_s), None
        except NegativeResponseError as exc:
            if exc.nrc != 0x80:
                return b"", None
            can_retry = retry_session and not self._is_listen_only()
            if not (can_retry and self._active_session == NISSAN_NCS_SESSION_EXTENDED):
                return b"", exc
            self._reset_extended_session_state()
            try:
                self.start_diagnostic_session(NISSAN_NCS_SESSION_EXTENDED, timeout_s=timeout_s)
            except NegativeResponseError as sess_exc:
                return b"", sess_exc
            return self._read_local_id_opt(lid, timeout_s, retry_session=False)
        except ProtocolError as exc:
            if not _is_isotp_timeout(exc):
                raise
            return b"", None

    def read_ecu_info(self, *, timeout_s: float = 1.0) -> EcuInfo:
        with self._lock:
            if not self._is_listen_only():
                self._enter_after_sales_session_best_effort(timeout_s=timeout_s)
            raw_id, err_id = self._read_local_id_opt(0x10, timeout_s)
            ecu_id = (clean_ascii(raw_id) or raw_id.hex().upper()) if raw_id else ""
            raw_2183 = b""
            if not ecu_id:
                raw_2183, err_2183 = self._read_local_id_opt(
                    0x83, timeout_s, retry_session=err_id is None
                )
                err_id = err_id or err_2183
                if raw_2183:
                    ecu_id = parse_nissan_2183_ecu_id(raw_2183) or raw_2183.hex().upper()
            raw_vin, err_vin = self._read_local_id_opt(
                NISSAN_WORK_SUPPORT_VIN_LID, timeout_s, retry_session=err_id is None
            )
            vin, cal_id, part_number, extra = self._read_standard_info_dids(ecu_id, timeout_s)
            if raw_2183:
                extra["ecu_id_2183_hex"] = raw_2183.hex().upper()
            if (vin_crc_status := _format_vin_crc_status(raw_vin)) is not None:
                extra["VIN CRC-16/X-25"] = vin_crc_status
            vin = (clean_ascii(raw_vin[:17]) if raw_vin else "") or vin
            session_err = err_id or err_vin
            if session_err is not None and not (vin or cal_id or ecu_id or part_number or extra):
                raise session_err
            return EcuInfo(
                protocol_id=self.protocol_id,
                vin=vin,
                cal_id=cal_id,
                ecu_id=ecu_id,
                part_number=part_number,
                extra=extra,
            )

    def probe_capabilities(self, *, timeout_s: float = 2.0) -> Mapping[str, str]:
        """Return read-only live Nissan NCS capability bitmap rows for ECU Tools."""
        caps = self.nissan_discover_capabilities(probe_unadvertised_dids=True, timeout_s=timeout_s)
        return {
            "NATS Gate": "Locked (NRC 0x22)" if caps.nats_locked else "Unlocked",
            "Supported SID 0x22 DIDs": f"{len(caps.supported_dids)} total",
            "Unadvertised DIDs Probed": _format_hex_list(
                sorted(caps.probed_unadvertised_dids), width=4
            ),
            "Active Tests (0x30)": _format_hex_list(sorted(caps.io_control_lids), width=2),
            "Routines Start (0x31)": _format_hex_list(sorted(caps.routine_start_rids), width=2),
            "Routines Stop (0x32)": _format_hex_list(sorted(caps.routine_stop_rids), width=2),
            "Work Support (0x3B)": (
                f"{len(caps.work_support_lids)} LIDs ({caps.work_support_banks} bank(s))"
                if caps.work_support_lids
                else f"none ({caps.work_support_banks} bank(s))"
            ),
        }

    def supported_reset_modes(self) -> tuple[tuple[str, str], ...]:
        """Return reset modes supported by Nissan NCS CAN application mode."""
        return NISSAN_NCS_RESET_MODES

    def perform_ecu_reset(self, *, mode: str = "learned", timeout_s: float = 2.0) -> str | None:
        """Clear diagnostic memory / DTCs via Nissan NCS ``0x14 FF 00``."""
        if mode != "learned":
            return None
        self.clear_dtcs(timeout_s=timeout_s)
        return "Nissan NCS DTCs / diagnostic memory cleared (0x14 FF 00)"

    def _read_ltv_did_opt(
        self,
        specs_map: Mapping[str, tuple[UdsDidSpec, ProtocolParameter]],
        key: str,
        *,
        timeout_s: float,
        allow_s3_retry: bool,
    ) -> tuple[ProtocolParameter | None, float | None, bool, bool, ProtocolError | None]:
        entry = specs_map.get(key)
        if entry is None or entry[0].did is None:
            return None, None, False, False, None
        sp, param = entry
        assert sp.did is not None  # noqa: S101
        try:
            val, replied, rec = self._read_single_did_resilient(
                sp.did, sp, timeout_s=timeout_s, allow_s3_retry=allow_s3_retry
            )
        except NegativeResponseError:
            return param, None, True, False, None
        except ProtocolError as exc:
            if not _is_isotp_timeout(exc):
                raise
            return param, None, False, False, exc
        if val is not None and math.isfinite(val):
            return param, float(val), replied, rec, None
        return param, None, replied, rec, None

    @staticmethod
    def _append_ltv_entry(
        af_bands: list[dict[str, Any]],
        summary_fields: list[dict[str, Any]],
        param: ProtocolParameter | None,
        val: float | None,
        band_label: str | None,
    ) -> None:
        if param is None or val is None:
            return
        if band_label is not None:
            af_bands.append(
                {
                    "band_label": band_label,
                    "range_label": "Closed-loop trim",
                    "value": val,
                    "unit": param.unit or "%",
                }
            )
            return
        summary_fields.append(
            {
                "label": param.label,
                "value": val,
                "unit": param.unit,
                "digits": param.digits,
            }
        )

    def read_learning_table_values(self, *, timeout_s: float = 1.0) -> dict[str, Any]:
        """Read live Nissan NCS fuel trims and work-support adaptation offsets for LTV."""
        with self._lock:
            if self._is_listen_only():
                raise ProtocolError("cannot read LTV in listen-only mode")
            self._enter_after_sales_session_best_effort(timeout_s=min(1.0, timeout_s))
            with self._state_lock:
                specs_map = dict(self._specs_by_key)

            af_bands: list[dict[str, Any]] = []
            summary_fields: list[dict[str, Any]] = []
            s3_retried = False
            saw_reply = False
            consecutive_timeouts = 0
            first_timeout_err: ProtocolError | None = None

            ltv_items: list[tuple[str, str | None]] = [
                *((k, label) for k, label in _LTV_TRIM_KEYS),
                *((k, None) for k in _LTV_SUMMARY_KEYS),
            ]
            for key, band_label in ltv_items:
                if self._stop_event.is_set():
                    break
                param, val, replied, rec, timeout_err = self._read_ltv_did_opt(
                    specs_map, key, timeout_s=timeout_s, allow_s3_retry=not s3_retried
                )
                s3_retried = s3_retried or rec
                if timeout_err is not None:
                    first_timeout_err = first_timeout_err or timeout_err
                    consecutive_timeouts += 1
                    if consecutive_timeouts >= (3 if saw_reply else 2):
                        break
                    continue
                if replied:
                    saw_reply, consecutive_timeouts = True, 0
                self._append_ltv_entry(af_bands, summary_fields, param, val, band_label)

            if not saw_reply and first_timeout_err is not None and not self._stop_event.is_set():
                raise first_timeout_err

            note = (
                ""
                if (af_bands or summary_fields)
                else "No Nissan NCS fuel trim or adaptation DIDs responded on this module."
            )
            return {
                "protocol_id": self.protocol_id,
                "summary_fields": summary_fields,
                "af_bands": af_bands,
                "note": note,
            }


__all__ = [
    "NISSAN_NCS_DEFAULT_POLL_KEYS",
    "NISSAN_NCS_RESET_MODES",
    "_NissanNcsPollingMixin",
]
