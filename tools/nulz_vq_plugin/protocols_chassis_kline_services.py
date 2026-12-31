"""Fail-closed DDL2 SID 0x30 capability bitmap and I/O control mixin for K-Line chassis sessions."""

from __future__ import annotations

from typing import TYPE_CHECKING

from nulz_studio_sdk import NegativeResponseError, ProtocolError, TransportError

from .kwp2000_kline import (
    KWP_SID_READ_DATA_BY_LOCAL_ID,
    Kwp2000KlineClient,
    KwpKlineTimeoutError,
    kline_wire_timeout_floor,
)
from .protocols_ncs_services import decode_support_bitmap_bank

if TYPE_CHECKING:
    import threading
    from collections.abc import Callable

KWP_SID_IO_CONTROL = 0x30
KWP_SID_WRITE_DATA_BY_LOCAL_ID = 0x3B
DDL2_IO_CONTROL_START_OPT = 0x00
DDL2_IO_CONTROL_RETURN_OPT = 0xFF
_MAX_IO_BITMAP_BANKS = 4


class NissanChassisKlineServicesMixin:
    """Mixin providing fail-closed DDL2 ``SID 0x30`` bitmap queries and Active Test / WS I/O."""

    if TYPE_CHECKING:
        target_id: str
        init_baudrate: int
        _lock: threading.RLock
        _client: Kwp2000KlineClient | None
        _active_io_lids: set[int]
        _last_activity_s: float | None
        _last_io_tx_attempt_s: float | None
        _clock: Callable[[], float]

        def _require_open_tx(self, action: str) -> Kwp2000KlineClient: ...
        def _ensure_started(self, *, attempts: int = 2) -> Kwp2000KlineClient: ...
        def _is_link_live(self) -> bool: ...
        def _has_recent_io_tx_attempt(self) -> bool: ...
        def _reset_link_state(self, *, clear_active_io: bool = False) -> None: ...
        def _kwp_request(
            self,
            sid: int,
            data: bytes = b"",
            *,
            timeout_s: float,
            init_attempts: int = 2,
        ) -> bytes: ...
        def read_did_raw(self, did: int, *, timeout_s: float | None = None) -> bytes: ...

    def _query_ddl2_bitmap(self, sid: int, *, label: str, timeout_s: float = 1.5) -> frozenset[int]:
        """Query DDL2 ``<sid> 0x00`` (and chained ``0x20``) support bitmaps fail-closed."""
        with self._lock:
            self._require_open_tx(f"query DDL2 SID 0x{sid:02X} support bitmap")
            supported: set[int] = set()
            bank = 0x00
            for idx in range(_MAX_IO_BITMAP_BANKS):
                try:
                    body = self._kwp_request(sid, bytes((bank,)), timeout_s=timeout_s)
                except NegativeResponseError as exc:
                    if idx == 0:
                        raise ProtocolError(
                            f"ECU rejected DDL2 {label} capability bitmap query "
                            f"(NRC 0x{exc.nrc:02X}); refusing action (fail-closed)"
                        ) from exc
                    break
                if len(body) < 5 or body[0] != bank:
                    raise ProtocolError(
                        f"malformed DDL2 SID 0x{sid:02X} 0x{bank:02X} bitmap response: "
                        f"{body.hex(' ')}"
                    )
                ids, has_next = decode_support_bitmap_bank(bank, body[1:5])
                supported.update(ids)
                if not has_next:
                    break
                bank += 0x20
            return frozenset(supported)

    def query_io_bitmap(self, *, timeout_s: float = 1.5) -> frozenset[int]:
        """Query DDL2 ``SID 0x30 0x00`` (and chained ``0x20``) I/O control support bitmaps."""
        return self._query_ddl2_bitmap(KWP_SID_IO_CONTROL, label="SID 0x30", timeout_s=timeout_s)

    def query_write_bitmap(self, *, timeout_s: float = 1.5) -> frozenset[int]:
        """Query DDL2 ``SID 0x3B 0x00`` (and chained ``0x20``) Write LID support bitmaps."""
        return self._query_ddl2_bitmap(
            KWP_SID_WRITE_DATA_BY_LOCAL_ID, label="SID 0x3B", timeout_s=timeout_s
        )

    def query_local_id_bitmap(self, *, timeout_s: float = 1.5) -> frozenset[int]:
        """Query DDL2 ``SID 0x21 0x00`` (and chained ``0x20``) Read LID support bitmaps."""
        return self._query_ddl2_bitmap(
            KWP_SID_READ_DATA_BY_LOCAL_ID, label="SID 0x21", timeout_s=timeout_s
        )

    def _probe_did_in_bitmap(self, did: int, *, timeout_s: float) -> bool:
        did_i = int(did) & 0xFFFF
        bank = did_i & 0xFFE0
        try:
            raw = self.read_did_raw(bank, timeout_s=timeout_s)
        except (NegativeResponseError, ProtocolError):
            return False
        if len(raw) < 4:
            return False
        did_ids, _has_next = decode_support_bitmap_bank(bank, raw[:4])
        return did_i in did_ids

    def verify_did_or_lid_supported(
        self,
        required_did: int,
        required_lid: int,
        *,
        label: str,
        timeout_s: float = 1.5,
    ) -> None:
        """Fail closed unless live ECU advertises either ``required_did`` or ``required_lid``."""
        did_i = int(required_did) & 0xFFFF
        lid_i = int(required_lid) & 0xFF
        if self._probe_did_in_bitmap(did_i, timeout_s=timeout_s):
            return
        try:
            lids = self.query_local_id_bitmap(timeout_s=timeout_s)
        except (NegativeResponseError, ProtocolError):
            lids = frozenset()
        if lid_i in lids:
            return
        raise ProtocolError(
            f"{label} requires either DID 0x{did_i:04X} (22 {did_i & 0xFFE0:04X}) or "
            f"LID 0x{lid_i:02X} (21 00), neither supported by {self.target_id}"
        )

    def _verify_required_did(self, did: int, *, label: str, timeout_s: float) -> None:
        did_i = int(did) & 0xFFFF
        bank = did_i & 0xFFE0
        try:
            raw = self.read_did_raw(bank, timeout_s=timeout_s)
        except (NegativeResponseError, ProtocolError) as exc:
            raise ProtocolError(
                f"{label} required DID 0x{did_i:04X} bitmap query failed; refusing action"
            ) from exc
        if len(raw) < 4:
            raise ProtocolError(f"malformed DDL2 DID bitmap 0x{bank:04X} response: {raw.hex(' ')}")
        did_ids, _has_next = decode_support_bitmap_bank(bank, raw[:4])
        if did_i not in did_ids:
            raise ProtocolError(
                f"{label} requires DID 0x{did_i:04X}, which is not supported by {self.target_id}"
            )

    def verify_io_supported(
        self,
        lid: int,
        *,
        label: str,
        required_did: int | None = None,
        timeout_s: float = 1.5,
    ) -> frozenset[int]:
        """Fail closed unless live DDL2 ``30 00`` (and optional DID) bitmap allows ``lid``."""
        supported_io = self.query_io_bitmap(timeout_s=timeout_s)
        lid_i = int(lid) & 0xFF
        if lid_i not in supported_io:
            raise ProtocolError(
                f"{label} (DDL2 SID 0x30 IOLocalID 0x{lid_i:02X}) is not supported by live "
                f"ECU {self.target_id} capability bitmap"
            )
        if required_did is not None:
            self._verify_required_did(required_did, label=label, timeout_s=timeout_s)
        return supported_io

    def verify_write_supported(
        self,
        lid: int,
        *,
        label: str,
        required_did: int | None = None,
        timeout_s: float = 1.5,
    ) -> frozenset[int]:
        """Fail closed unless live DDL2 ``3B 00`` (and optional DID) bitmap allows ``lid``."""
        supported_wd = self.query_write_bitmap(timeout_s=timeout_s)
        lid_i = int(lid) & 0xFF
        if lid_i not in supported_wd:
            raise ProtocolError(
                f"{label} (DDL2 SID 0x3B WriteLocalID 0x{lid_i:02X}) is not supported by live "
                f"ECU {self.target_id} capability bitmap"
            )
        if required_did is not None:
            self._verify_required_did(required_did, label=label, timeout_s=timeout_s)
        return supported_wd

    def ddl2_write_local_id(self, lid: int, data: bytes, *, timeout_s: float = 2.0) -> bytes:
        """Send DDL2 one-shot ``3B <lid> <data...>`` work-support write with LID echo check."""
        lid_b = int(lid) & 0xFF
        with self._lock:
            self._require_open_tx(f"write DDL2 SID 0x3B LID 0x{lid_b:02X}")
            body = self._kwp_request(
                KWP_SID_WRITE_DATA_BY_LOCAL_ID,
                bytes((lid_b,)) + bytes(data),
                timeout_s=timeout_s,
            )
            if not body or body[0] != lid_b:
                raise ProtocolError(
                    f"unexpected DDL2 SID 0x3B response for LID 0x{lid_b:02X}: {body.hex(' ')}"
                )
            return bytes(body)

    def ddl2_io_control_start(self, lid: int, value_byte: int, *, timeout_s: float = 2.0) -> bytes:
        """Send field-verified DDL2 ``30 <lid> <value_byte> 00`` with TX-attempted tracking."""
        lid_b, val_b = int(lid) & 0xFF, int(value_byte) & 0xFF
        with self._lock:
            self._require_open_tx(f"start DDL2 SID 0x30 LID 0x{lid_b:02X}")
            self._ensure_started()
            had_prev = lid_b in self._active_io_lids
            self._active_io_lids.add(lid_b)
            self._last_io_tx_attempt_s = self._clock()
            try:
                body = self._kwp_request(
                    KWP_SID_IO_CONTROL,
                    bytes((lid_b, val_b, DDL2_IO_CONTROL_START_OPT)),
                    timeout_s=timeout_s,
                )
            except NegativeResponseError:
                if not had_prev:
                    self._active_io_lids.discard(lid_b)
                self._last_io_tx_attempt_s = None
                raise
            self._last_io_tx_attempt_s = None
            if not body or body[0] != lid_b:
                raise ProtocolError(
                    f"unexpected DDL2 SID 0x30 response for LID 0x{lid_b:02X}: {body.hex(' ')}"
                )
            return bytes(body)

    def ddl2_io_control_stop(self, lid: int, *, timeout_s: float = 2.0) -> bytes:
        """Send field-verified DDL2 ``30 <lid> 00 FF`` return-control command."""
        lid_b = int(lid) & 0xFF
        with self._lock:
            self._require_open_tx(f"stop DDL2 SID 0x30 LID 0x{lid_b:02X}")
            body = self._kwp_request(
                KWP_SID_IO_CONTROL,
                bytes((lid_b, 0x00, DDL2_IO_CONTROL_RETURN_OPT)),
                timeout_s=timeout_s,
            )
            if not body or body[0] != lid_b:
                raise ProtocolError(
                    f"unexpected DDL2 SID 0x30 stop response for LID 0x{lid_b:02X}: {body.hex(' ')}"
                )
            self._active_io_lids.discard(lid_b)
            if not self._active_io_lids:
                self._last_io_tx_attempt_s = None
            return bytes(body)

    def is_io_active(self, lid: int) -> bool:
        return (int(lid) & 0xFF) in self._active_io_lids

    def _release_active_direct(self, *, timeout_s: float = 0.5) -> bool:
        """Send ``30 <lid> 00 FF`` directly on an active/recent-TX link (no Fast-Init)."""
        client = self._client
        if client is None or not (self._is_link_live() or self._has_recent_io_tx_attempt()):
            self._active_io_lids.clear()
            self._last_io_tx_attempt_s = None
            return False
        eff_t = max(float(timeout_s), kline_wire_timeout_floor(4, baudrate=self.init_baudrate))
        link_ok = True
        for lid in list(self._active_io_lids):
            try:
                client.request(
                    bytes((KWP_SID_IO_CONTROL, lid, 0, DDL2_IO_CONTROL_RETURN_OPT)),
                    timeout_s=eff_t,
                )
                self._last_activity_s = self._clock()
            except (KwpKlineTimeoutError, TransportError):
                link_ok = False
                self._reset_link_state()
                break
            except (NegativeResponseError, ProtocolError):
                self._active_io_lids.discard(lid)
                continue
            self._active_io_lids.discard(lid)
        self._active_io_lids.clear()
        self._last_io_tx_attempt_s = None
        return link_ok

    def release_active_procedures(self, *, timeout_s: float = 0.5) -> None:
        """Best-effort release of active DDL2 ``0x30`` IOLIDs on an already-live K-Line link."""
        with self._lock:
            self._release_active_direct(timeout_s=timeout_s)


__all__ = [
    "DDL2_IO_CONTROL_RETURN_OPT",
    "DDL2_IO_CONTROL_START_OPT",
    "KWP_SID_IO_CONTROL",
    "KWP_SID_WRITE_DATA_BY_LOCAL_ID",
    "NissanChassisKlineServicesMixin",
]
