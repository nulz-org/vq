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
from typing import TYPE_CHECKING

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

from .protocols_chassis_dids import (
    ChassisDidSpec,
    ChassisModuleProfile,
    resolve_chassis_can_profile,
)
from .protocols_ncs_codec import (
    NISSAN_NCS_SESSION_DEFAULT,
    NISSAN_NCS_SESSION_EXTENDED,
    clean_ascii,
    decode_kwp_dtc_records,
    opt_float,
    opt_int,
)
from .protocols_ncs_services import NISSAN_ROUTINE_STATUS_IN_PROGRESS, decode_support_bitmap_bank
from .protocols_tcm_codec import format_sid1a_payload

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Sequence

NISSAN_CHASSIS_CAN_PROTOCOL_ID = "nissan-chassis-can"

_FALLBACK_NRCS: tuple[int, ...] = (0x11, 0x12, 0x13, 0x31, 0x7E, 0x7F)
_UNSUPPORTED_DID_NRCS: tuple[int, ...] = (*_FALLBACK_NRCS, 0x22)
_S3_RECOVERY_NRCS: tuple[int, ...] = (0x80, 0x7E, 0x7F)
_MAX_BITMAP_BANKS = 4


class NissanChassisCanSession(UdsSession):
    """Profile-parameterized ISO-TP CAN diagnostic session for Nissan chassis/drivetrain ECUs."""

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
        profile = resolve_chassis_can_profile(module_profile, tx_id=tx_id)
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
        self._extended_session_supported: bool | None = None
        self._active_io_lids: dict[int, int | None] = {}
        self._active_rids: set[int] = set()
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
        self._extended_session_supported = None
        self._active_io_lids = {}
        self._active_rids = set()
        self._unsupported_dids = set()

    @contextlib.contextmanager
    def service_transaction(self) -> Generator[None]:
        """Serialize multi-step diagnostic service calls under the session lock."""
        with self._lock:
            yield

    def close(self) -> None:
        with self._lock:
            has_releasable_io = any(opt is not None for opt in self._active_io_lids.values())
            was_active = (
                self.is_open
                and (
                    self._active_session not in (0x01, NISSAN_NCS_SESSION_DEFAULT)
                    or has_releasable_io
                    or bool(self._active_rids)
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
            sess = NISSAN_NCS_SESSION_EXTENDED if session_type is None else int(session_type)
            body = super().start_diagnostic_session(sess, timeout_s=timeout_s)
            if sess in (0x01, NISSAN_NCS_SESSION_DEFAULT):
                self._active_io_lids = {}
                self._active_rids = set()
            return bytes(body)

    def tester_present(
        self,
        *,
        suppress_response: bool = False,
        timeout_s: float = 0.5,
    ) -> None:
        with self._lock:
            sub = 0x02 if suppress_response else 0x01
            if suppress_response:
                self._client.send_only(bytes((0x3E, sub)))
            else:
                self.uds_request(0x3E, bytes((sub,)), timeout_s=timeout_s)
            self._last_tester_present_at = self._clock()

    def _enter_extended_best_effort(self, *, timeout_s: float = 1.0) -> None:
        if (
            self._active_session == NISSAN_NCS_SESSION_EXTENDED
            or self._extended_session_supported is False
        ):
            return
        # Only suppress NRC (module stays in default session when 0xC0 is unsupported);
        # let IsoTpTimeoutError / TransportError propagate immediately so unequipped
        # optional modules fail fast during multi-module DTC scans.
        try:
            self.start_diagnostic_session(NISSAN_NCS_SESSION_EXTENDED, timeout_s=timeout_s)
        except NegativeResponseError as exc:
            if exc.nrc in (0x11, 0x12, 0x7E, 0x7F):
                self._extended_session_supported = False
        else:
            self._extended_session_supported = True

    def _recover_extended_session(self, *, timeout_s: float) -> bool:
        self._active_session = NISSAN_NCS_SESSION_DEFAULT
        try:
            self.start_diagnostic_session(
                NISSAN_NCS_SESSION_EXTENDED, timeout_s=min(timeout_s, 1.0)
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

    def read_ecu_info(self, *, timeout_s: float = 1.0) -> EcuInfo:
        """Query part number / ECU ID via ``21 10``, ``1A 81``, ``22 F187``/``F190``."""
        with self._lock:
            if self._is_listen_only():
                return EcuInfo(protocol_id=self.protocol_id, extra={})
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 0.8))
            fields: dict[str, str] = {}
            part_number = ""
            vin = ""
            # 1. Nissan SpecB part number (21 10)
            with contextlib.suppress(NegativeResponseError, ProtocolError, IsoTpTimeoutError):
                body = self.uds_request(0x21, b"\x10", timeout_s=min(timeout_s, 0.8))
                payload = body[1:] if (len(body) > 1 and body[0] == 0x10) else body
                text = clean_ascii(payload)
                if text:
                    part_number = text
                    fields["part_number"] = text
            # 2. KWP2000 ECU ID (1A 81)
            if not part_number:
                with contextlib.suppress(NegativeResponseError, ProtocolError, IsoTpTimeoutError):
                    body = self.uds_request(0x1A, b"\x81", timeout_s=min(timeout_s, 0.8))
                    text, _is_ascii = format_sid1a_payload(0x81, body, prefer_ascii=True)
                    if text:
                        part_number = text
                        fields["ecu_id"] = text
            # 3. UDS F187 / F190 fallback
            for did, key in ((0xF187, "part_number"), (0xF190, "vin")):
                if (key == "part_number" and part_number) or (key == "vin" and vin):
                    continue
                with contextlib.suppress(NegativeResponseError, ProtocolError, IsoTpTimeoutError):
                    body = self.uds_request(
                        0x22, did.to_bytes(2, "big"), timeout_s=min(timeout_s, 0.6)
                    )
                    payload = body[2:] if len(body) > 2 else b""
                    text = clean_ascii(payload)
                    if text:
                        fields[key] = text
                        if key == "part_number":
                            part_number = text
                        else:
                            vin = text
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

    def discover_parameters(self, *, timeout_s: float = 1.0) -> tuple[ProtocolParameter, ...]:
        """Discover live supported SID ``0x22`` DIDs via module capability bitmaps."""
        with self._lock:
            if not self._chassis_specs_by_key or self._is_listen_only():
                return self.available_parameters()
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            found: set[int] = set()
            any_ok = False
            completed = True
            for bank in self.profile.bitmap_banks:
                if self.stop_requested():
                    completed = False
                    break
                bank_ids, ok = self._query_did_bitmap_family(bank, timeout_s=min(timeout_s, 0.8))
                if ok:
                    found.update(bank_ids)
                    any_ok = True
            if completed:
                with self._state_lock:
                    self._discovered_dids = frozenset(found) if any_ok else None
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
                    if len(raw) >= spec.wire_length:
                        values[key] = spec.decode(raw)
            return ProtocolSample(
                protocol_id=self.protocol_id,
                timestamp=self._clock(),
                values=values,
            )

    def _uds_request_with_s3_recovery(
        self,
        sid: int,
        data: bytes,
        *,
        timeout_s: float,
    ) -> bytes:
        for attempt in range(2):
            try:
                return bytes(self.uds_request(sid, data, timeout_s=timeout_s))
            except NegativeResponseError as exc:
                if (
                    attempt == 0
                    and exc.nrc in _S3_RECOVERY_NRCS
                    and self._recover_extended_session(timeout_s=timeout_s)
                ):
                    continue
                raise
        raise ProtocolError(f"SID 0x{sid:02X} S3 recovery retry exhausted")

    def query_service_bitmap(
        self,
        sid: int,
        *,
        banked: bool = True,
        allow_unsupported: bool = False,
        timeout_s: float = 1.5,
    ) -> frozenset[int]:
        """Query live Nissan support bitmap banks for SID ``0x30`` / ``0x31`` / ``0x3B``."""
        with self._lock:
            self._require_writable(f"query SID 0x{sid:02X} support bitmap")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            supported: set[int] = set()
            bank = 0x00
            for idx in range(_MAX_BITMAP_BANKS):
                try:
                    body = self._uds_request_with_s3_recovery(
                        sid, bytes((bank,)), timeout_s=timeout_s
                    )
                except NegativeResponseError as exc:
                    if idx == 0:
                        if allow_unsupported and exc.nrc in (0x11, 0x12, 0x31):
                            return frozenset()
                        raise ProtocolError(
                            f"ECU rejected SID 0x{sid:02X} capability bitmap query "
                            f"(NRC 0x{exc.nrc:02X}); refusing action (fail-closed)"
                        ) from exc
                    break
                if len(body) < 5 or body[0] != bank:
                    raise ProtocolError(
                        f"malformed SID 0x{sid:02X} 0x{bank:02X} bitmap response: {body.hex(' ')}"
                    )
                ids, has_next = decode_support_bitmap_bank(bank, body[1:5])
                supported.update(ids)
                if not banked or not has_next:
                    break
                bank += 0x20
            return frozenset(supported)

    def verify_service_supported(
        self,
        sid: int,
        lid: int,
        *,
        label: str,
        banked: bool = True,
        timeout_s: float = 1.5,
    ) -> frozenset[int]:
        """Fail closed unless live ECU bitmap advertises ``(sid, lid)``."""
        supported = self.query_service_bitmap(sid, banked=banked, timeout_s=timeout_s)
        lid_i = int(lid) & 0xFF
        if lid_i not in supported:
            raise ProtocolError(
                f"{label} (SID 0x{sid:02X} LID 0x{lid_i:02X}) is not supported by live ECU "
                f"{self.target_id} capability bitmap"
            )
        return supported

    def chassis_io_control(  # noqa: PLR0913
        self,
        lid: int,
        control_option: int,
        data: bytes = b"",
        *,
        return_option: int | None = 0x11,
        track_active: bool | None = None,
        timeout_s: float = 2.0,
    ) -> bytes:
        """Send CAN ``SID 0x30 <lid> <control_option> [data...]`` with TX-attempted tracking."""
        lid_b = int(lid) & 0xFF
        opt_b = int(control_option) & 0xFF
        ret_opt = None if return_option is None else (int(return_option) & 0xFF)
        is_stop = ret_opt is not None and opt_b == ret_opt
        should_track = (
            (not is_stop and opt_b != 0x01 and ret_opt is not None)
            if track_active is None
            else bool(track_active)
        )
        with self._lock:
            self._require_writable(f"run SID 0x30 LID 0x{lid_b:02X}")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            had_prev = lid_b in self._active_io_lids
            prev_val = self._active_io_lids.get(lid_b)
            if should_track:
                self._active_io_lids[lid_b] = ret_opt
            try:
                body = self.uds_request(
                    0x30, bytes((lid_b, opt_b)) + bytes(data), timeout_s=timeout_s
                )
            except NegativeResponseError:
                if should_track:
                    if had_prev:
                        self._active_io_lids[lid_b] = prev_val
                    else:
                        self._active_io_lids.pop(lid_b, None)
                raise
            if not body or body[0] != lid_b:
                raise ProtocolError(
                    f"unexpected SID 0x30 response for LID 0x{lid_b:02X}: {body.hex(' ')}"
                )
            if is_stop:
                self._active_io_lids.pop(lid_b, None)
            return bytes(body)

    def chassis_start_routine(
        self,
        rid: int,
        entry_option: int = 0x00,
        data: bytes = b"",
        *,
        track_active: bool = True,
        timeout_s: float = 2.0,
    ) -> bytes:
        """Send CAN ``SID 0x31 <rid> <entry_option> [data...]`` with TX-attempted tracking."""
        rid_b = int(rid) & 0xFF
        opt_b = int(entry_option) & 0xFF
        mark_active = track_active and opt_b == 0x00
        with self._lock:
            self._require_writable(f"start SID 0x31 RID 0x{rid_b:02X}")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            had_prev = rid_b in self._active_rids
            if mark_active:
                self._active_rids.add(rid_b)
            try:
                body = self.uds_request(
                    0x31, bytes((rid_b, opt_b)) + bytes(data), timeout_s=timeout_s
                )
            except NegativeResponseError:
                if mark_active and not had_prev:
                    self._active_rids.discard(rid_b)
                raise
            if len(body) < 2 or body[0] != rid_b:
                raise ProtocolError(
                    f"unexpected SID 0x31 response for RID 0x{rid_b:02X}: {body.hex(' ')}"
                )
            if body[1] != NISSAN_ROUTINE_STATUS_IN_PROGRESS:
                self._active_rids.discard(rid_b)
            return bytes(body)

    def chassis_poll_routine(self, rid: int, *, timeout_s: float = 2.0) -> bytes:
        """Poll CAN routine status via ``SID 0x31 <rid> 0x01``."""
        return self.chassis_start_routine(rid, 0x01, track_active=False, timeout_s=timeout_s)

    def chassis_stop_routine(
        self,
        rid: int,
        data: bytes = b"\x00",
        *,
        timeout_s: float = 2.0,
    ) -> bytes:
        """Stop CAN routine via ``SID 0x32 <rid> [data...]``."""
        rid_b = int(rid) & 0xFF
        with self._lock:
            self._require_writable(f"stop SID 0x32 RID 0x{rid_b:02X}")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            body = self.uds_request(0x32, bytes((rid_b,)) + bytes(data), timeout_s=timeout_s)
            if not body or body[0] != rid_b:
                raise ProtocolError(
                    f"unexpected SID 0x32 response for RID 0x{rid_b:02X}: {body.hex(' ')}"
                )
            self._active_rids.discard(rid_b)
            return bytes(body)

    def is_io_active(self, lid: int) -> bool:
        return (int(lid) & 0xFF) in self._active_io_lids

    def clear_io_active(self, lid: int) -> None:
        self._active_io_lids.pop(int(lid) & 0xFF, None)

    def is_routine_active(self, rid: int) -> bool:
        return (int(rid) & 0xFF) in self._active_rids

    def clear_routine_active(self, rid: int) -> None:
        self._active_rids.discard(int(rid) & 0xFF)

    def release_active_procedures(
        self,
        *,
        return_default_session: bool = False,
        timeout_s: float = 0.5,
    ) -> None:
        """Best-effort release of all active ``0x30`` IOLIDs and ``0x31`` routines."""
        with self._lock:
            for lid, ret_opt in list(self._active_io_lids.items()):
                if ret_opt is not None:
                    with contextlib.suppress(Exception):
                        self.uds_request(0x30, bytes((lid, ret_opt)), timeout_s=timeout_s)
                self._active_io_lids.pop(lid, None)
            for rid in list(self._active_rids):
                with contextlib.suppress(Exception):
                    self.uds_request(0x32, bytes((rid, 0x00)), timeout_s=timeout_s)
                self._active_rids.discard(rid)
            if return_default_session and self._active_session != NISSAN_NCS_SESSION_DEFAULT:
                with contextlib.suppress(Exception):
                    self.start_diagnostic_session(NISSAN_NCS_SESSION_DEFAULT, timeout_s=timeout_s)


class NissanChassisCanProtocol(ProtocolProvider):
    """ProtocolProvider for Nissan FM-platform CAN chassis & drivetrain modules."""

    protocol_id = NISSAN_CHASSIS_CAN_PROTOCOL_ID
    display_name = "Nissan Chassis / Drivetrain CAN (AWD / ABS / 7AT / 4WAS / EPS)"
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
