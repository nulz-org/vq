"""Fail-closed CAN SID 0x30/0x31/0x32/0x3B and UDS 0x31 service mixin for platform CAN sessions."""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING

from nulz_studio_sdk import IsoTpTimeoutError, NegativeResponseError, ProtocolError

from .protocols_ncs_codec import NISSAN_NCS_SESSION_DEFAULT
from .protocols_ncs_services import NISSAN_ROUTINE_STATUS_IN_PROGRESS, decode_support_bitmap_bank

if TYPE_CHECKING:
    import threading

_S3_RECOVERY_NRCS: tuple[int, ...] = (0x80, 0x7E, 0x7F)
_MAX_BITMAP_BANKS = 4


class NissanChassisCanServicesMixin:
    """Mixin providing fail-closed CAN capability bitmaps, 0x30/0x31/0x32/0x3B, and UDS 0x31."""

    if TYPE_CHECKING:
        target_id: str
        _lock: threading.RLock
        _active_session: int
        _active_io_lids: dict[int, tuple[int, bytes, bytes | None] | None]
        _active_rids: dict[int, bytes | None]
        _active_rid_stop_fallbacks: dict[int, tuple[bytes, ...]]
        _active_uds_rids: set[int]

        def _require_writable(self, action: str) -> None: ...
        def _enter_extended_best_effort(self, *, timeout_s: float = 1.0) -> None: ...
        def _recover_extended_session(self, *, timeout_s: float) -> bool: ...
        def _default_session_id(self) -> int: ...
        def start_diagnostic_session(
            self, session_type: int | None = None, *, timeout_s: float = 1.0
        ) -> bytes: ...
        def uds_request(
            self,
            sid: int,
            data: bytes = b"",
            *,
            timeout_s: float = 1.0,
            pending_timeout_s: float = 5.0,
        ) -> bytes: ...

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
        return_data: bytes = b"",
        return_fallback_data: bytes | None = None,
        track_active: bool | None = None,
        timeout_s: float = 2.0,
    ) -> bytes:
        """Send CAN ``SID 0x30 <lid> <control_option> [data...]`` with TX-attempted tracking."""
        lid_b = int(lid) & 0xFF
        opt_b = int(control_option) & 0xFF
        ret_fb = None if return_fallback_data is None else bytes(return_fallback_data)
        ret_spec = (
            None
            if return_option is None
            else (int(return_option) & 0xFF, bytes(return_data), ret_fb)
        )
        is_stop = ret_spec is not None and opt_b == ret_spec[0]
        should_track = (
            (not is_stop and opt_b != 0x01 and ret_spec is not None)
            if track_active is None
            else bool(track_active)
        )
        with self._lock:
            self._require_writable(f"run SID 0x30 LID 0x{lid_b:02X}")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            had_prev = lid_b in self._active_io_lids
            prev_val = self._active_io_lids.get(lid_b)
            if should_track:
                self._active_io_lids[lid_b] = ret_spec
            try:
                body = self.uds_request(
                    0x30, bytes((lid_b, opt_b)) + bytes(data), timeout_s=timeout_s
                )
            except NegativeResponseError as exc:
                if is_stop and exc.nrc == 0x13 and ret_fb is not None and bytes(data) != ret_fb:
                    body = self.uds_request(
                        0x30, bytes((lid_b, opt_b)) + ret_fb, timeout_s=timeout_s
                    )
                else:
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

    def chassis_write_local_id(
        self,
        lid: int,
        data: bytes,
        *,
        timeout_s: float = 2.0,
    ) -> bytes:
        """Send CAN ``SID 0x3B <lid> <data...>`` work-support setting write with echo check."""
        lid_b = int(lid) & 0xFF
        with self._lock:
            self._require_writable(f"write SID 0x3B LID 0x{lid_b:02X}")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            body = self.uds_request(0x3B, bytes((lid_b,)) + bytes(data), timeout_s=timeout_s)
            if not body or body[0] != lid_b:
                raise ProtocolError(
                    f"unexpected SID 0x3B response for LID 0x{lid_b:02X}: {body.hex(' ')}"
                )
            return bytes(body)

    def probe_did_supported(self, did: int, *, timeout_s: float = 1.0) -> bool:
        """Read-only probe checking whether ECU responds positively to ``SID 0x22 <did>``."""
        did_i = int(did) & 0xFFFF
        with self._lock:
            self._require_writable(f"probe SID 0x22 DID 0x{did_i:04X}")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            try:
                body = self.uds_request(0x22, did_i.to_bytes(2, "big"), timeout_s=timeout_s)
            except (NegativeResponseError, IsoTpTimeoutError, ProtocolError):
                return False
            return len(body) >= 3 and ((body[0] << 8) | body[1]) == did_i

    def chassis_uds_routine_control(
        self,
        subfunction: int,
        rid16: int,
        data: bytes = b"",
        *,
        timeout_s: float = 2.0,
    ) -> bytes:
        """Send UDS 2-byte ``SID 0x31 <subfunction> <rid_hi> <rid_lo> [data...]``."""
        sub_b = int(subfunction) & 0xFF
        rid_i = int(rid16) & 0xFFFF
        prefix = bytes((sub_b, (rid_i >> 8) & 0xFF, rid_i & 0xFF))
        with self._lock:
            self._require_writable(f"run UDS SID 0x31 sub=0x{sub_b:02X} RID=0x{rid_i:04X}")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            had_prev = rid_i in self._active_uds_rids
            if sub_b == 0x01:
                self._active_uds_rids.add(rid_i)
            try:
                body = self.uds_request(0x31, prefix + bytes(data), timeout_s=timeout_s)
            except NegativeResponseError:
                if sub_b == 0x01 and not had_prev:
                    self._active_uds_rids.discard(rid_i)
                raise
            if len(body) < 3 or body[:3] != prefix:
                raise ProtocolError(
                    f"unexpected UDS SID 0x31 response for RID 0x{rid_i:04X}: {body.hex(' ')}"
                )
            if sub_b == 0x02:
                self._active_uds_rids.discard(rid_i)
            return bytes(body)

    def chassis_start_routine(  # noqa: PLR0913
        self,
        rid: int,
        entry_option: int = 0x00,
        data: bytes = b"",
        *,
        track_active: bool = True,
        stop_data: bytes | None = b"\x00",
        stop_fallbacks: tuple[bytes, ...] = (),
        timeout_s: float = 2.0,
    ) -> bytes:
        """Send CAN ``SID 0x31 <rid> <entry_option> [data...]`` with TX-attempted tracking."""
        rid_b = int(rid) & 0xFF
        opt_b = int(entry_option) & 0xFF
        mark_active = track_active and opt_b == 0x00
        eff_stop = None if stop_data is None else bytes(stop_data)
        eff_fallbacks = tuple(bytes(fb) for fb in stop_fallbacks)
        with self._lock:
            self._require_writable(f"start SID 0x31 RID 0x{rid_b:02X}")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            had_prev = rid_b in self._active_rids
            prev_stop = self._active_rids.get(rid_b)
            prev_fb = self._active_rid_stop_fallbacks.get(rid_b)
            if mark_active:
                self._active_rids[rid_b] = eff_stop
                if eff_fallbacks:
                    self._active_rid_stop_fallbacks[rid_b] = eff_fallbacks
                else:
                    self._active_rid_stop_fallbacks.pop(rid_b, None)
            try:
                body = self.uds_request(
                    0x31, bytes((rid_b, opt_b)) + bytes(data), timeout_s=timeout_s
                )
            except NegativeResponseError:
                if mark_active:
                    if had_prev:
                        self._active_rids[rid_b] = prev_stop
                        if prev_fb is not None:
                            self._active_rid_stop_fallbacks[rid_b] = prev_fb
                        else:
                            self._active_rid_stop_fallbacks.pop(rid_b, None)
                    else:
                        self._active_rids.pop(rid_b, None)
                        self._active_rid_stop_fallbacks.pop(rid_b, None)
                raise
            if len(body) < 2 or body[0] != rid_b:
                raise ProtocolError(
                    f"unexpected SID 0x31 response for RID 0x{rid_b:02X}: {body.hex(' ')}"
                )
            if body[1] != NISSAN_ROUTINE_STATUS_IN_PROGRESS:
                self._active_rids.pop(rid_b, None)
                self._active_rid_stop_fallbacks.pop(rid_b, None)
            return bytes(body)

    def chassis_poll_routine(self, rid: int, *, timeout_s: float = 2.0) -> bytes:
        """Poll CAN routine status via ``SID 0x31 <rid> 0x01``."""
        return self.chassis_start_routine(rid, 0x01, track_active=False, timeout_s=timeout_s)

    def chassis_stop_routine(
        self,
        rid: int,
        data: bytes = b"\x00",
        *,
        fallback_data: tuple[bytes, ...] = (),
        timeout_s: float = 2.0,
    ) -> bytes:
        """Stop CAN routine via ``SID 0x32 <rid> [data...]`` with optional NRC fallback."""
        rid_b = int(rid) & 0xFF
        with self._lock:
            self._require_writable(f"stop SID 0x32 RID 0x{rid_b:02X}")
            self._enter_extended_best_effort(timeout_s=min(timeout_s, 1.0))
            body = self._stop_routine_with_fallbacks(
                rid_b, bytes(data), fallback_data, timeout_s=timeout_s
            )
            if not body or body[0] != rid_b:
                raise ProtocolError(
                    f"unexpected SID 0x32 response for RID 0x{rid_b:02X}: {body.hex(' ')}"
                )
            self._active_rids.pop(rid_b, None)
            self._active_rid_stop_fallbacks.pop(rid_b, None)
            return bytes(body)

    def _stop_routine_with_fallbacks(
        self,
        rid_b: int,
        data: bytes,
        fallback_data: tuple[bytes, ...],
        *,
        timeout_s: float,
    ) -> bytes:
        try:
            return bytes(self.uds_request(0x32, bytes((rid_b,)) + data, timeout_s=timeout_s))
        except NegativeResponseError as exc:
            if exc.nrc not in (0x12, 0x13, 0x31) or not fallback_data:
                raise
            last_exc: NegativeResponseError = exc
            for fb in fallback_data:
                if fb == data:
                    continue
                try:
                    return bytes(self.uds_request(0x32, bytes((rid_b,)) + fb, timeout_s=timeout_s))
                except NegativeResponseError as fb_exc:
                    last_exc = fb_exc
            raise last_exc from exc

    def is_io_active(self, lid: int) -> bool:
        return (int(lid) & 0xFF) in self._active_io_lids

    def active_io_return_data(self, lid: int) -> bytes | None:
        spec = self._active_io_lids.get(int(lid) & 0xFF)
        return None if spec is None else spec[1]

    def clear_io_active(self, lid: int) -> None:
        self._active_io_lids.pop(int(lid) & 0xFF, None)

    def is_routine_active(self, rid: int) -> bool:
        return (int(rid) & 0xFF) in self._active_rids

    def clear_routine_active(self, rid: int) -> None:
        rid_b = int(rid) & 0xFF
        self._active_rids.pop(rid_b, None)
        self._active_rid_stop_fallbacks.pop(rid_b, None)

    def is_uds_routine_active(self, rid16: int) -> bool:
        return (int(rid16) & 0xFFFF) in self._active_uds_rids

    def clear_uds_routine_active(self, rid16: int) -> None:
        self._active_uds_rids.discard(int(rid16) & 0xFFFF)

    def release_active_procedures(
        self,
        *,
        return_default_session: bool = False,
        timeout_s: float = 0.5,
    ) -> None:
        """Best-effort release of active ``0x30`` IOLIDs, ``0x31`` routines, and UDS routines."""
        with self._lock:
            for lid, ret_spec in list(self._active_io_lids.items()):
                if ret_spec is not None:
                    ret_opt, ret_data, ret_fb = ret_spec
                    with contextlib.suppress(Exception):
                        try:
                            self.uds_request(
                                0x30, bytes((lid, ret_opt)) + ret_data, timeout_s=timeout_s
                            )
                        except NegativeResponseError as exc:
                            if exc.nrc == 0x13 and ret_fb is not None and ret_fb != ret_data:
                                self.uds_request(
                                    0x30, bytes((lid, ret_opt)) + ret_fb, timeout_s=timeout_s
                                )
                self._active_io_lids.pop(lid, None)
            for rid, stop_data in list(self._active_rids.items()):
                fallbacks = self._active_rid_stop_fallbacks.pop(rid, ())
                if stop_data is not None:
                    with contextlib.suppress(Exception):
                        self._stop_routine_with_fallbacks(
                            rid, stop_data, fallbacks, timeout_s=timeout_s
                        )
                self._active_rids.pop(rid, None)
            for rid16 in list(self._active_uds_rids):
                with contextlib.suppress(Exception):
                    self.uds_request(
                        0x31,
                        bytes((0x02, (rid16 >> 8) & 0xFF, rid16 & 0xFF)),
                        timeout_s=timeout_s,
                    )
                self._active_uds_rids.discard(rid16)
            if return_default_session and self._active_session not in (
                0x01,
                NISSAN_NCS_SESSION_DEFAULT,
            ):
                with contextlib.suppress(Exception):
                    self.start_diagnostic_session(self._default_session_id(), timeout_s=timeout_s)


__all__ = ["NissanChassisCanServicesMixin"]
