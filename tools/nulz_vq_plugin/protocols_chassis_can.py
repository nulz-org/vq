"""Nissan CAN chassis & drivetrain diagnostic protocol (``nissan-chassis-can``).

Supports FM-platform CAN modules (``PR_DiagOnCANSpecA`` / ``PR_DiagOnCANSpecB``):
- ALL MODE AWD / 4WD (``0x748/0x768``)
- ABS / VDC / TCS (``0x740/0x760``)
- TCM 7AT RE7R01A (``0x7E1/0x7E9``)
- 4WAS Main / RAS / HICAS (``0x753/0x773``) and 4WAS Front (``0x701/0x721``)
- EPS / EHPS (``0x742/0x762``)
"""

from __future__ import annotations

import contextlib
import time
from typing import TYPE_CHECKING, Literal

from nulz_studio_sdk import (
    DtcEntry,
    EcuInfo,
    IsoTpTimeoutError,
    NegativeResponseError,
    ProtocolCapabilities,
    ProtocolError,
    ProtocolParameter,
    ProtocolProvider,
    ProtocolSample,
    TransportConnection,
    UdsSession,
)

from .protocols_body_dids import resolve_platform_can_profile
from .protocols_chassis_can_services import NissanChassisCanServicesMixin
from .protocols_chassis_dids import (
    ChassisDidSpec,
    ChassisModuleProfile,
)
from .protocols_ncs_codec import (
    NISSAN_NCS_SESSION_DEFAULT,
    NISSAN_NCS_SESSION_EXTENDED,
    clean_ascii,
    decode_kwp_dtc_records,
    opt_float,
    opt_int,
    parse_nissan_2183_ecu_id,
)
from .protocols_ncs_services import decode_support_bitmap_bank
from .protocols_tcm_codec import format_sid1a_payload

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Sequence

NISSAN_CHASSIS_CAN_PROTOCOL_ID = "nissan-chassis-can"

_FALLBACK_NRCS: tuple[int, ...] = (0x11, 0x12, 0x13, 0x31, 0x7E, 0x7F)
_UNSUPPORTED_DID_NRCS: tuple[int, ...] = (*_FALLBACK_NRCS, 0x22)
_S3_RECOVERY_NRCS: tuple[int, ...] = (0x80, 0x7E, 0x7F)
_MAX_BITMAP_BANKS = 4
_UDS_SESSION_DEFAULT = 0x01
_UDS_SESSION_EXTENDED = 0x03


class NissanChassisCanSession(NissanChassisCanServicesMixin, UdsSession):
    """Profile-parameterized ISO-TP CAN diagnostic session for Nissan platform ECUs."""

    protocol_id = NISSAN_CHASSIS_CAN_PROTOCOL_ID

    def __init__(  # noqa: PLR0913
        self,
        connection: TransportConnection,
        *,
        module_profile: str | None = None,
        target_id: str | None = None,
        tx_id: int | None = None,
        rx_id: int | None = None,
        is_extended_id: bool = False,
        use_hardware_isotp: bool | None = None,
        dids: Sequence[ChassisDidSpec] = (),
        tester_present_interval_s: float = 2.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        profile = resolve_platform_can_profile(module_profile, tx_id=tx_id)
        eff_tx = profile.default_tx_id if tx_id is None else int(tx_id)
        eff_rx = profile.default_rx_id if rx_id is None else int(rx_id)
        super().__init__(
            connection,
            tx_id=eff_tx,
            rx_id=eff_rx,
            is_extended_id=is_extended_id,
            use_hardware_isotp=use_hardware_isotp,
            dids=(),
            fast_poll_mode="direct",
            tester_present_interval_s=tester_present_interval_s,
            clock=clock,
            sleep=sleep,
        )
        self.protocol_id = NISSAN_CHASSIS_CAN_PROTOCOL_ID
        self.profile: ChassisModuleProfile = profile
        self.module_profile: str = profile.profile_id
        self.target_id: str = (target_id or profile.target_id).strip().lower()
        self._active_session = NISSAN_NCS_SESSION_DEFAULT
        self._session_dialect: Literal["kwp", "uds"] = "kwp"
        self._extended_session_supported: bool | None = None
        self._active_io_lids: dict[int, tuple[int, bytes, bytes | None] | None] = {}
        self._active_rids: dict[int, bytes | None] = {}
        self._active_rid_stop_fallbacks: dict[int, tuple[bytes, ...]] = {}
        self._active_uds_rids: set[int] = set()
        self._discovered_dids: frozenset[int] | None = None
        self._unsupported_dids: set[int] = set()
        self._selected_chassis_keys: tuple[str, ...] = ()

        eff_dids = tuple(dids) if dids else profile.dids
        self._chassis_specs_by_key: dict[str, tuple[ChassisDidSpec, ProtocolParameter]] = {}
        for spec in eff_dids:
            param = spec.to_parameter(prefix=profile.key_prefix)
            self._chassis_specs_by_key[param.key] = (spec, param)

    def _is_listen_only(self) -> bool:
        cfg = getattr(self.connection, "config", None)
        return True if cfg is None else bool(getattr(cfg, "listen_only", True))

    def _require_writable(self, action: str) -> None:
        if self._is_listen_only():
            raise ProtocolError(f"cannot {action} in listen-only mode")

    def _invalidate_session_cache(self) -> None:
        super()._invalidate_session_cache()
        self._active_session = NISSAN_NCS_SESSION_DEFAULT
        self._session_dialect = "kwp"
        self._extended_session_supported = None
        self._active_io_lids = {}
        self._active_rids = {}
        self._active_rid_stop_fallbacks = {}
        self._active_uds_rids = set()
        self._unsupported_dids = set()

    def _extended_session_id(self) -> int:
        return (
            _UDS_SESSION_EXTENDED if self._session_dialect == "uds" else NISSAN_NCS_SESSION_EXTENDED
        )

    def _default_session_id(self) -> int:
        return (
            _UDS_SESSION_DEFAULT if self._session_dialect == "uds" else NISSAN_NCS_SESSION_DEFAULT
        )

    @contextlib.contextmanager
    def service_transaction(self) -> Generator[None]:
        """Serialize multi-step diagnostic service calls under the session lock."""
        with self._lock:
            yield

    def close(self) -> None:
        with self._lock:
            has_releasable_io = any(opt is not None for opt in self._active_io_lids.values())
            has_releasable_rid = any(stop is not None for stop in self._active_rids.values())
            was_active = (
                self.is_open
                and (
                    self._active_session not in (_UDS_SESSION_DEFAULT, NISSAN_NCS_SESSION_DEFAULT)
                    or has_releasable_io
                    or has_releasable_rid
                    or bool(self._active_uds_rids)
                )
                and getattr(self.connection, "is_open", False)
                and not self._is_listen_only()
            )
            if was_active:
                self.release_active_procedures(return_default_session=True, timeout_s=0.25)
            super().close()
            self._invalidate_session_cache()
            with self._state_lock:
                self._discovered_dids = None

    def start_diagnostic_session(
        self,
        session_type: int | None = None,
        *,
        timeout_s: float = 1.0,
    ) -> bytes:
        with self._lock:
            sess = self._extended_session_id() if session_type is None else int(session_type)
            body = super().start_diagnostic_session(sess, timeout_s=timeout_s)
            if sess == _UDS_SESSION_EXTENDED:
                self._session_dialect = "uds"
            elif sess == NISSAN_NCS_SESSION_EXTENDED:
                self._session_dialect = "kwp"
            if sess in (_UDS_SESSION_DEFAULT, NISSAN_NCS_SESSION_DEFAULT):
                self._active_io_lids = {}
                self._active_rids = {}
                self._active_rid_stop_fallbacks = {}
                self._active_uds_rids = set()
            return bytes(body)

    def tester_present(
        self,
        *,
        suppress_response: bool = False,
        timeout_s: float = 0.5,
    ) -> None:
        with self._lock:
            if self._session_dialect == "uds":
                sub = 0x80 if suppress_response else 0x00
            else:
                sub = 0x02 if suppress_response else 0x01
            if suppress_response:
                self._client.send_only(bytes((0x3E, sub)))
            else:
                self.uds_request(0x3E, bytes((sub,)), timeout_s=timeout_s)
            self._last_tester_present_at = self._clock()

    def _enter_extended_best_effort(self, *, timeout_s: float = 1.0) -> None:
        target_sess = self._extended_session_id()
        if self._active_session == target_sess or self._extended_session_supported is False:
            return
        # Only suppress NRC (module stays in default session when extended is unsupported);
        # let IsoTpTimeoutError / TransportError propagate immediately so unequipped
        # optional modules fail fast during multi-module DTC scans.
        try:
            self.start_diagnostic_session(target_sess, timeout_s=timeout_s)
        except NegativeResponseError as exc:
            if self._session_dialect == "kwp" and exc.nrc == 0x12:
                try:
                    self.start_diagnostic_session(_UDS_SESSION_EXTENDED, timeout_s=timeout_s)
                except NegativeResponseError as uds_exc:
                    if uds_exc.nrc in (0x11, 0x12, 0x7E, 0x7F):
                        self._extended_session_supported = False
                else:
                    self._session_dialect = "uds"
                    self._extended_session_supported = True
                return
            if exc.nrc in (0x11, 0x12, 0x7E, 0x7F):
                self._extended_session_supported = False
        else:
            self._extended_session_supported = True

    def _recover_extended_session(self, *, timeout_s: float) -> bool:
        self._active_session = self._default_session_id()
        try:
            self.start_diagnostic_session(
                self._extended_session_id(), timeout_s=min(timeout_s, 1.0)
            )
        except (NegativeResponseError, ProtocolError, IsoTpTimeoutError):
            return False
        return True

    def available_parameters(self) -> tuple[ProtocolParameter, ...]:
        with self._state_lock:
            discovered = self._discovered_dids
            items = tuple(self._chassis_specs_by_key.values())
        if discovered is None:
            return tuple(param for _spec, param in items)
        return tuple(param for spec, param in items if spec.did in discovered)

    def channel_defs(self) -> tuple[ProtocolParameter, ...]:
        return self.available_parameters()

    def default_poll_keys(self) -> tuple[str, ...]:
        avail = {p.key for p in self.available_parameters()}
        return tuple(k for k in self.profile.default_poll_keys if k in avail)

    def select_parameters(self, keys: Sequence[str]) -> tuple[str, ...]:
        with self._state_lock:
            selected: list[str] = []
            seen: set[str] = set()
            for raw_key in keys:
                key = str(raw_key)
                if key in self._chassis_specs_by_key and key not in seen:
                    selected.append(key)
                    seen.add(key)
            self._selected_chassis_keys = tuple(selected)
            return self._selected_chassis_keys

    def selected_parameters(self) -> tuple[str, ...]:
        with self._state_lock:
            return self._selected_chassis_keys

    def read_dtcs(
        self,
        *,
        status_mask: int = 0xFF,
        group_of_dtc: int = 0xFF00,
        timeout_s: float = 1.0,
    ) -> list[DtcEntry]:
        with self._lock:
            self._require_writable("read DTCs")
            self._enter_extended_best_effort(timeout_s=timeout_s)
            group_bytes = (int(group_of_dtc) & 0xFFFF).to_bytes(2, "big")
            try:
                body = self.uds_request(0x17, group_bytes, timeout_s=timeout_s)
                return decode_kwp_dtc_records(body)
            except NegativeResponseError as exc:
                if exc.nrc not in _FALLBACK_NRCS:
                    raise
            for mask in (0x00, 0x02):
                try:
                    body = self.uds_request(0x18, bytes((mask,)) + group_bytes, timeout_s=timeout_s)
                    return decode_kwp_dtc_records(body)
                except NegativeResponseError as exc:
                    if exc.nrc in (0x11, 0x7F):
                        break
                    if exc.nrc not in _FALLBACK_NRCS:
                        raise
                    if exc.nrc != 0x12:
                        break
            return super().read_dtcs(status_mask=status_mask, timeout_s=timeout_s)

    def _clear_dtcs_with_group_fallbacks(
        self,
        req: bytes,
        *,
        initial_nrc: int,
        timeout_s: float,
    ) -> bool:
        if initial_nrc != 0x13 and req != b"\xff\xff":
            try:
                self.uds_request(0x14, b"\xff\xff", timeout_s=timeout_s)
            except NegativeResponseError as fb_exc:
                if fb_exc.nrc not in (0x12, 0x13, 0x31):
                    raise
            else:
                return True
        self.uds_request(0x14, b"\xff\xff\xff", timeout_s=timeout_s)
        return True

    def clear_dtcs(
        self,
        *,
        group_of_dtc: int = 0xFF00,
        group_bytes: int = 2,
        timeout_s: float = 2.0,
    ) -> bool:
        with self._lock:
            self._require_writable("clear DTCs")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            grp = int(group_of_dtc)
            width = 3 if (grp > 0xFFFF or int(group_bytes) >= 3) else 2
            req = grp.to_bytes(width, "big")
            try:
                self.uds_request(0x14, req, timeout_s=timeout_s)
            except NegativeResponseError as exc:
                if req in (b"\xff\x00", b"\xff\xff") and exc.nrc in (0x12, 0x13, 0x31):
                    return self._clear_dtcs_with_group_fallbacks(
                        req,
                        initial_nrc=exc.nrc,
                        timeout_s=timeout_s,
                    )
                raise
            return True

    def _query_2183_ecu_id(self, fields: dict[str, str], *, timeout_s: float) -> str:
        with contextlib.suppress(NegativeResponseError, ProtocolError, IsoTpTimeoutError):
            body = self.uds_request(0x21, b"\x83", timeout_s=min(timeout_s, 0.8))
            payload = body[1:] if (len(body) > 1 and body[0] == 0x83) else body
            if payload:
                fields["ecu_id_2183_hex"] = payload.hex().upper()
                text = parse_nissan_2183_ecu_id(payload)
                if text:
                    fields["part_number"] = text
                    return text
        return ""

    def _query_2110_ecu_id(self, fields: dict[str, str], *, timeout_s: float) -> str:
        with contextlib.suppress(NegativeResponseError, ProtocolError, IsoTpTimeoutError):
            body = self.uds_request(0x21, b"\x10", timeout_s=min(timeout_s, 0.8))
            payload = body[1:] if (len(body) > 1 and body[0] == 0x10) else body
            text = clean_ascii(payload)
            if text:
                fields["part_number"] = text
                return text
        return ""

    def _query_1a81_ecu_id(self, fields: dict[str, str], *, timeout_s: float) -> str:
        with contextlib.suppress(NegativeResponseError, ProtocolError, IsoTpTimeoutError):
            body = self.uds_request(0x1A, b"\x81", timeout_s=min(timeout_s, 0.8))
            text, _is_ascii = format_sid1a_payload(0x81, body, prefer_ascii=True)
            if text:
                fields["ecu_id"] = text
                return text
        return ""

    def _query_uds_info_dids(
        self, fields: dict[str, str], part_number: str, *, timeout_s: float
    ) -> tuple[str, str]:
        vin = ""
        for did, key in ((0xF187, "part_number"), (0xF190, "vin")):
            if (key == "part_number" and part_number) or (key == "vin" and vin):
                continue
            with contextlib.suppress(NegativeResponseError, ProtocolError, IsoTpTimeoutError):
                body = self.uds_request(0x22, did.to_bytes(2, "big"), timeout_s=min(timeout_s, 0.6))
                payload = body[2:] if len(body) > 2 else b""
                text = clean_ascii(payload)
                if text:
                    fields[key] = text
                    if key == "part_number":
                        part_number = text
                    else:
                        vin = text
        return part_number, vin

    def read_ecu_info(self, *, timeout_s: float = 1.0) -> EcuInfo:
        """Query ECU ID via ``21 83``, ``21 10``, ``1A 81``, and ``22 F187``/``F190``."""
        with self._lock:
            if self._is_listen_only():
                return EcuInfo(protocol_id=self.protocol_id, extra={})
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 0.8))
            fields: dict[str, str] = {}
            if self.profile.prefer_2183_ecu_id:
                part_number = self._query_2183_ecu_id(
                    fields, timeout_s=timeout_s
                ) or self._query_2110_ecu_id(fields, timeout_s=timeout_s)
            else:
                part_number = (
                    self._query_2110_ecu_id(fields, timeout_s=timeout_s)
                    or self._query_2183_ecu_id(fields, timeout_s=timeout_s)
                    or self._query_1a81_ecu_id(fields, timeout_s=timeout_s)
                )
            part_number, vin = self._query_uds_info_dids(fields, part_number, timeout_s=timeout_s)
            return EcuInfo(
                protocol_id=self.protocol_id,
                ecu_id=part_number,
                part_number=part_number,
                vin=vin,
                extra=fields,
            )

    def _query_did_bitmap_family(
        self, start_bank: int, *, timeout_s: float
    ) -> tuple[set[int], bool]:
        found: set[int] = set()
        any_ok = False
        bank = int(start_bank) & 0xFFFF
        for _ in range(_MAX_BITMAP_BANKS):
            try:
                body = self.uds_request(0x22, bank.to_bytes(2, "big"), timeout_s=timeout_s)
            except NegativeResponseError as exc:
                if exc.nrc in _UNSUPPORTED_DID_NRCS:
                    break
                raise
            if len(body) < 6 or ((body[0] << 8) | body[1]) != bank:
                break
            ids, has_next = decode_support_bitmap_bank(bank, body[2:6])
            found.update(ids)
            any_ok = True
            if not has_next or (bank & 0xFF) >= 0xC0:
                break
            bank += 0x20
        return found, any_ok

    def _probe_configured_dids(self, *, timeout_s: float) -> tuple[set[int], bool]:
        found: set[int] = set()
        seen: set[int] = set()
        for spec, _param in self._chassis_specs_by_key.values():
            did = spec.did
            if did in seen:
                continue
            seen.add(did)
            if self.stop_requested():
                return found, False
            if did in self._unsupported_dids:
                continue
            if self._read_single_did(did, timeout_s=timeout_s) is not None:
                found.add(did)
        return found, True

    def discover_parameters(self, *, timeout_s: float = 1.0) -> tuple[ProtocolParameter, ...]:
        """Discover live supported SID ``0x22`` DIDs via bitmaps or direct read-only probe."""
        with self._lock:
            if not self._chassis_specs_by_key or self._is_listen_only():
                return self.available_parameters()
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            if not self.profile.bitmap_banks:
                found, completed = self._probe_configured_dids(timeout_s=min(timeout_s, 0.6))
                if completed:
                    with self._state_lock:
                        self._discovered_dids = frozenset(found)
                return self.available_parameters()
            found_banks: set[int] = set()
            any_ok = False
            completed = True
            for bank in self.profile.bitmap_banks:
                if self.stop_requested():
                    completed = False
                    break
                bank_ids, ok = self._query_did_bitmap_family(bank, timeout_s=min(timeout_s, 0.8))
                if ok:
                    found_banks.update(bank_ids)
                    any_ok = True
            if completed:
                with self._state_lock:
                    self._discovered_dids = frozenset(found_banks) if any_ok else None
            return self.available_parameters()

    def _read_single_did(self, did: int, *, timeout_s: float) -> bytes | None:
        req = (int(did) & 0xFFFF).to_bytes(2, "big")
        for attempt in range(2):
            try:
                body = self.uds_request(0x22, req, timeout_s=timeout_s)
            except NegativeResponseError as exc:
                if (
                    attempt == 0
                    and exc.nrc in _S3_RECOVERY_NRCS
                    and self._recover_extended_session(timeout_s=timeout_s)
                ):
                    continue
                if exc.nrc in _UNSUPPORTED_DID_NRCS:
                    self._unsupported_dids.add(did)
                    return None
                raise
            if len(body) < 3 or ((body[0] << 8) | body[1]) != (did & 0xFFFF):
                raise ProtocolError(
                    f"unexpected SID 0x22 response for DID 0x{did:04X}: {body.hex(' ')}"
                )
            return bytes(body[2:])
        return None

    def poll_once(self, *, timeout_s: float = 1.0) -> ProtocolSample:
        """Poll selected SID ``0x22`` DIDs once (deduplicating bitfields sharing one DID)."""
        now = self._clock()
        if self.stop_requested():
            return ProtocolSample(protocol_id=self.protocol_id, timestamp=now, values={})
        with self._lock:
            self._require_writable("poll live data")
            with self._state_lock:
                keys = self._selected_chassis_keys or self.default_poll_keys()
                selected = [
                    (k, self._chassis_specs_by_key[k][0])
                    for k in keys
                    if k in self._chassis_specs_by_key
                ]
            if not selected:
                return ProtocolSample(protocol_id=self.protocol_id, timestamp=now, values={})
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            by_did: dict[int, list[tuple[str, ChassisDidSpec]]] = {}
            for key, spec in selected:
                if spec.did in self._unsupported_dids:
                    continue
                by_did.setdefault(spec.did, []).append((key, spec))
            values: dict[str, float] = {}
            for did, entries in by_did.items():
                if self.stop_requested():
                    break
                raw = self._read_single_did(did, timeout_s=timeout_s)
                if raw is None:
                    continue
                for key, spec in entries:
                    if len(raw) >= spec.byte_offset + spec.wire_length:
                        values[key] = spec.decode(raw)
            return ProtocolSample(
                protocol_id=self.protocol_id,
                timestamp=self._clock(),
                values=values,
            )


class NissanChassisCanProtocol(ProtocolProvider):
    """ProtocolProvider for Nissan FM-platform CAN chassis, body, comfort, & ADAS modules."""

    protocol_id = NISSAN_CHASSIS_CAN_PROTOCOL_ID
    display_name = "Nissan Platform CAN (Chassis / Body / Comfort / ADAS)"
    capabilities = ProtocolCapabilities(
        live_polling=True,
        fast_poll=False,
        read_dtc=True,
        clear_dtc=True,
        read_ecu_info=True,
        read_memory=False,
        active_tests=True,
        work_support=True,
        supported_transports=("can", "iso15765"),
    )

    def create_session(
        self,
        connection: TransportConnection,
        **options: object,
    ) -> NissanChassisCanSession:
        raw_use_hw = options.get("use_hardware_isotp")
        use_hw = raw_use_hw if isinstance(raw_use_hw, bool) else None
        raw_profile = options.get("module_profile")
        profile_str = str(raw_profile) if raw_profile is not None else None
        raw_tid = options.get("target_id")
        target_str = str(raw_tid) if raw_tid is not None else None
        raw_tx = options.get("tx_id")
        raw_rx = options.get("rx_id")
        tx_id = opt_int(options, "tx_id", 0) if raw_tx is not None else None
        rx_id = opt_int(options, "rx_id", 0) if raw_rx is not None else None
        raw_dids = options.get("dids", ())
        dids: tuple[ChassisDidSpec, ...] = (
            tuple(item for item in raw_dids if isinstance(item, ChassisDidSpec))
            if isinstance(raw_dids, (tuple, list))
            else ()
        )
        return NissanChassisCanSession(
            connection,
            module_profile=profile_str,
            target_id=target_str,
            tx_id=tx_id,
            rx_id=rx_id,
            is_extended_id=bool(options.get("is_extended_id", False)),
            use_hardware_isotp=use_hw,
            dids=dids,
            tester_present_interval_s=opt_float(options, "tester_present_interval_s", 2.0),
        )


__all__ = [
    "NISSAN_CHASSIS_CAN_PROTOCOL_ID",
    "NissanChassisCanProtocol",
    "NissanChassisCanSession",
]
