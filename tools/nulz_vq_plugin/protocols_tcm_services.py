"""RE5R05A TCM K-Line diagnostic services mixin: DTCs, freeze-frame, ECU ID, SID 0x14 guards."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from nulz_studio_sdk import (
    DtcEntry,
    EcuInfo,
    NegativeResponseError,
    ProtocolError,
    ProtocolParameter,
    decode_j2012_dtc,
)

from .kwp2000_kline import (
    KWP_DDL2_MODE_SINGLE,
    KWP_SID_CLEAR_DTC,
    KWP_SID_DDL2_DEFINE_MONITOR_LIST,
    KWP_SID_DDL2_READ_DTCS,
    KWP_SID_DEFINE_DYNAMIC_LID,
    KWP_SID_READ_DTC_BY_STATUS,
    KWP_SID_READ_DTC_STATUS,
    KWP_SID_READ_ECU_ID,
    KWP_SID_READ_FREEZE_FRAME,
    KWP_SID_READ_MEM_BY_ADDR,
    Kwp2000KlineClient,
    KwpKlineTimeoutError,
)
from .protocols_ncs import decode_kwp_dtc_records
from .protocols_ncs_services import decode_support_bitmap_bank
from .protocols_tcm_codec import (
    TCM_BOSCH_DYNAMIC_LID,
    TCM_DDL2_MONITOR_CLEAR_LID,
    TCM_DDL2_MONITOR_LIDS,
    TcmDiagnosticCapabilities,
    TcmFreezeFrame,
    TcmResetPreconditions,
    TcmResetResult,
    build_tcm_0x2c_clear_request,
    build_tcm_0x2c_define_request,
    build_tcm_0xac_define_request,
    decode_tcm_ddl2_dtc_records,
    format_sid1a_payload,
    validate_tcm_memory_span,
)
from .protocols_tcm_dids import (
    NISSAN_TCM_DIDS_BY_ID,
    TCM_BOSCH_ECU_ID_SUBS,
    TCM_DID_SUPPORT_BITMAPS,
    TCM_FREEZE_FRAME_DIDS,
    TCM_LID_SUPPORT_BITMAPS,
    TCM_NISSAN_ECU_ID_SUBS,
    TCM_SELECTOR_LABELS,
    TCM_SELECTOR_REVERSE,
    TCM_SID14_LEVEL11_BLOCKS,
    TCM_SID14_LEVEL12_BLOCKS,
    TcmDidSpec,
    TcmLidSpec,
)

if TYPE_CHECKING:
    import threading
    from collections.abc import Callable, Sequence

_FALLBACK_NRCS: tuple[int, ...] = (0x11, 0x12, 0x13, 0x31, 0x7E, 0x7F)
_FAST_FALLBACK_NRCS: tuple[int, ...] = (*_FALLBACK_NRCS, 0x22, 0x33)
_SID14_LEVEL_DIDS: tuple[int, int, int] = (0x130A, 0x1306, 0x1304)
_SID23_MAX_CHUNK = 62
_KLINE_DISCOVERY_DEFAULT_BUDGET_S = 4.0
_VERIFIED_JK04C_SRAM_IDS: frozenset[tuple[str, str]] = frozenset(
    {
        ("JK04C", "RX2339"),
        ("JK04D", "RX2502"),
    }
)


class _NissanTcmServicesMixin:
    """Diagnostic service helpers mixed into ``NissanTcmKlineSession``."""

    if TYPE_CHECKING:
        protocol_id: str
        timeout_s: float
        _lock: threading.RLock
        _clock: Callable[[], float]
        _ddl2_detected: bool
        _jk04c_sram_verified: bool
        _cached_2c_sig: tuple[tuple[int, int], ...]
        _cached_ac_sig: tuple[int, ...]
        _0x2c_supported: bool | None
        _0xac_supported: bool | None
        _last_discovery_complete: bool
        _defer_timeout_invalidation: bool
        _discovered_parameters: tuple[ProtocolParameter, ...] | None
        _capabilities_cache: TcmDiagnosticCapabilities | None
        _did_specs_by_key: dict[str, tuple[TcmDidSpec, ProtocolParameter]]
        _lid_specs_by_key: dict[str, tuple[TcmLidSpec, ProtocolParameter]]

        def _require_open_tx(self, action: str) -> Kwp2000KlineClient: ...
        def _ensure_started(self, *, timeout_s: float) -> Kwp2000KlineClient: ...
        def _kline_request_timeout(
            self, payload_len: int, budget_rem: float | None = ...
        ) -> float: ...
        def _probe_after_timeout(self) -> bool: ...
        def _kwp_request(self, sid: int, data: bytes = ..., *, timeout_s: float) -> bytes: ...
        def _is_stop_requested(self) -> bool: ...
        def _budget_remaining(self, deadline: float) -> float | None: ...
        def _all_configured_parameters(self) -> tuple[ProtocolParameter, ...]: ...
        def available_parameters(self) -> tuple[ProtocolParameter, ...]: ...
        def read_did_raw(
            self,
            did: int,
            *,
            mode: int = ...,
            count: int = ...,
            timeout_s: float | None = ...,
        ) -> bytes: ...
        def read_did(
            self,
            did: int,
            *,
            reference_ratio: float | None = ...,
            timeout_s: float | None = ...,
        ) -> float: ...
        def read_lid_raw(
            self,
            lid: int,
            *,
            mode: int = ...,
            count: int = ...,
            timeout_s: float | None = ...,
        ) -> bytes: ...

    def read_memory_by_address(
        self,
        address: int,
        size: int,
        *,
        timeout_s: float | None = None,
    ) -> bytes:
        """Read MPC555 Flash/SRAM via ``SID 0x23`` (3-byte address, chunked <=62 B)."""
        eff_timeout = self.timeout_s if timeout_s is None else float(timeout_s)
        addr_i = int(address)
        size_i = int(size)
        if size_i <= 0:
            raise ProtocolError(f"SID 0x23 read size must be positive, got {size_i}")
        with self._lock:
            self._require_open_tx(f"read TCM memory at 0x{addr_i:06X}")
            out = bytearray()
            offset = 0
            while offset < size_i:
                chunk_len = min(_SID23_MAX_CHUNK, size_i - offset)
                c_addr, c_size = validate_tcm_memory_span(addr_i + offset, chunk_len)
                req = bytes(
                    ((c_addr >> 16) & 0xFF, (c_addr >> 8) & 0xFF, c_addr & 0xFF, c_size & 0xFF)
                )
                body = self._kwp_request(KWP_SID_READ_MEM_BY_ADDR, req, timeout_s=eff_timeout)
                if len(body) != c_size:
                    raise ProtocolError(
                        f"SID 0x23 at 0x{c_addr:06X} returned {len(body)} B (expected {c_size})"
                    )
                out.extend(body)
                offset += c_size
            return bytes(out)

    def define_dynamic_lid_0x2c(
        self,
        spans: Sequence[tuple[int, int]],
        *,
        lid: int = TCM_BOSCH_DYNAMIC_LID,
        clear_first: bool = True,
        timeout_s: float | None = None,
    ) -> int:
        """Define Bosch ``SID 0x2C`` dynamic LID ``0xF0`` over up to 20 MPC555 slices."""
        eff_timeout = self.timeout_s if timeout_s is None else float(timeout_s)
        lid_b = int(lid) & 0xFF
        req = build_tcm_0x2c_define_request(spans, lid=lid_b)
        with self._lock:
            self._require_open_tx(f"define TCM SID 0x2C LID 0x{lid_b:02X}")
            if clear_first:
                c_req = build_tcm_0x2c_clear_request(lid=lid_b)
                c_body = self._kwp_request(KWP_SID_DEFINE_DYNAMIC_LID, c_req, timeout_s=eff_timeout)
                if not c_body or c_body[0] != lid_b:
                    raise ProtocolError(
                        f"unexpected SID 0x2C clear resp for 0x{lid_b:02X}: {c_body.hex(' ')}"
                    )
                self._cached_2c_sig = ()
            body = self._kwp_request(KWP_SID_DEFINE_DYNAMIC_LID, req, timeout_s=eff_timeout)
            if not body or body[0] != lid_b:
                raise ProtocolError(
                    f"unexpected SID 0x2C define resp for 0x{lid_b:02X}: {body.hex(' ')}"
                )
            self._0x2c_supported = True
            return lid_b

    def clear_dynamic_lid_0x2c(
        self,
        *,
        lid: int = TCM_BOSCH_DYNAMIC_LID,
        timeout_s: float | None = None,
    ) -> None:
        """Clear Bosch ``SID 0x2C`` dynamic LID ``0xF0`` via ``2C F0 04``."""
        eff_timeout = self.timeout_s if timeout_s is None else float(timeout_s)
        lid_b = int(lid) & 0xFF
        req = build_tcm_0x2c_clear_request(lid=lid_b)
        with self._lock:
            self._require_open_tx(f"clear TCM SID 0x2C LID 0x{lid_b:02X}")
            body = self._kwp_request(KWP_SID_DEFINE_DYNAMIC_LID, req, timeout_s=eff_timeout)
            if not body or body[0] != lid_b:
                raise ProtocolError(
                    f"unexpected SID 0x2C clear resp for 0x{lid_b:02X}: {body.hex(' ')}"
                )
            self._cached_2c_sig = ()

    def read_dynamic_lid_0x2c(
        self,
        *,
        lid: int = TCM_BOSCH_DYNAMIC_LID,
        timeout_s: float | None = None,
    ) -> bytes:
        """Read Bosch ``SID 0x2C`` dynamic LID via bare 2-byte ``21 F0``."""
        return self.read_lid_raw(int(lid) & 0xFF, timeout_s=timeout_s)

    def define_monitor_list_0xac(
        self,
        entries: Sequence[tuple[str, int]],
        *,
        lid: int = TCM_DDL2_MONITOR_CLEAR_LID,
        timeout_s: float | None = None,
    ) -> int:
        """Define DDL2 ``SID 0xAC`` monitor list (``0x81`` clears; ``0x82/0x83`` append)."""
        eff_timeout = self.timeout_s if timeout_s is None else float(timeout_s)
        lid_b = int(lid) & 0xFF
        req = build_tcm_0xac_define_request(entries, lid=lid_b)
        with self._lock:
            self._require_open_tx(f"define TCM SID 0xAC list 0x{lid_b:02X}")
            body = self._kwp_request(KWP_SID_DDL2_DEFINE_MONITOR_LIST, req, timeout_s=eff_timeout)
            if not body or body[0] != lid_b:
                raise ProtocolError(
                    f"unexpected SID 0xAC response for LID 0x{lid_b:02X}: {body.hex(' ')}"
                )
            self._ddl2_detected = True
            self._0xac_supported = True
            self._cached_ac_sig = ()
            return lid_b

    def read_monitor_list_0xac(
        self,
        *,
        lid: int = TCM_DDL2_MONITOR_CLEAR_LID,
        mode: int = KWP_DDL2_MODE_SINGLE,
        count: int = 1,
        timeout_s: float | None = None,
    ) -> bytes:
        """Read Nissan DDL2 ``SID 0xAC`` monitor list via ``21 <81|82|83> 04 01``."""
        lid_b = int(lid) & 0xFF
        if lid_b not in TCM_DDL2_MONITOR_LIDS:
            raise ProtocolError(
                f"Nissan DDL2 monitor list LID must be in (0x81, 0x82, 0x83), got 0x{lid_b:02X}"
            )
        return self.read_lid_raw(lid_b, mode=mode, count=count, timeout_s=timeout_s)

    def _read_bitmap_banks(
        self,
        bases: Sequence[int],
        *,
        req_len: int,
        reader: Callable[[int, float], bytes],
        deadline: float,
    ) -> tuple[set[int], bool]:
        supported: set[int] = set()
        complete = True
        req_timeout = self._kline_request_timeout(req_len)
        for base in bases:
            if self._budget_remaining(deadline) is None:
                complete = False
                break
            prev_defer = self._defer_timeout_invalidation
            self._defer_timeout_invalidation = True
            try:
                try:
                    raw4 = reader(base, req_timeout)
                finally:
                    self._defer_timeout_invalidation = prev_defer
            except NegativeResponseError:
                continue
            except KwpKlineTimeoutError:
                complete = False
                if not self._probe_after_timeout():
                    break
                continue
            except ProtocolError:
                complete = False
                continue
            if len(raw4) >= 4:
                ids, _has_next = decode_support_bitmap_bank(base, raw4[:4])
                supported.update(ids)
        return supported, complete

    def discover_capabilities(self, *, timeout_s: float | None = None) -> TcmDiagnosticCapabilities:
        """Query live ``SID 0x22`` (8 banks) and ``SID 0x21`` (5 banks) support bitmaps."""
        eff_timeout = (
            max(self.timeout_s, _KLINE_DISCOVERY_DEFAULT_BUDGET_S)
            if timeout_s is None
            else float(timeout_s)
        )
        with self._lock:
            self._require_open_tx("discover TCM capabilities")
            self._last_discovery_complete = False
            if self._is_stop_requested():
                return TcmDiagnosticCapabilities(frozenset(), frozenset())
            try:
                self._ensure_started(timeout_s=self.timeout_s)
            except (NegativeResponseError, ProtocolError):
                return TcmDiagnosticCapabilities(frozenset(), frozenset())
            deadline = self._clock() + max(0.05, eff_timeout)
            dids, dids_ok = self._read_bitmap_banks(
                TCM_DID_SUPPORT_BITMAPS,
                req_len=3,
                reader=lambda base, t: self.read_did_raw(base, timeout_s=t),
                deadline=deadline,
            )
            lids, lids_ok = self._read_bitmap_banks(
                TCM_LID_SUPPORT_BITMAPS,
                req_len=2,
                reader=lambda base, t: self.read_lid_raw(base, timeout_s=t),
                deadline=deadline,
            )
            self._last_discovery_complete = dids_ok and lids_ok
        return TcmDiagnosticCapabilities(
            supported_dids=frozenset(dids),
            supported_lids=frozenset(lids),
        )

    def discover_parameters(self) -> tuple[ProtocolParameter, ...]:
        """Probe live ``SID 0x22`` / ``SID 0x21`` bitmaps and cache supported parameters."""
        caps = self.discover_capabilities()
        if self._is_stop_requested() or not self._last_discovery_complete:
            return self.available_parameters()
        with self._lock:
            self._capabilities_cache = caps
            if not caps.supported_dids and not caps.supported_lids:
                self._discovered_parameters = None
                return self._all_configured_parameters()
            out: list[ProtocolParameter] = [
                param
                for spec, param in self._did_specs_by_key.values()
                if spec.did in caps.supported_dids
            ]
            out.extend(
                param
                for lid_spec, param in self._lid_specs_by_key.values()
                if lid_spec.lid in caps.supported_lids or lid_spec.lid == 0x30
            )
            self._discovered_parameters = tuple(out) if out else None
            return self.available_parameters()

    def read_dtcs(
        self,
        *,
        status_mask: int = 0x00,
        group_of_dtc: int = 0xFF00,
        timeout_s: float = 1.5,
    ) -> list[DtcEntry]:
        """Read TCM DTCs via Nissan DDL2 ``SID 0xA2 0x00`` with ``0x18``/``0x17`` fallback."""
        with self._lock:
            self._require_open_tx("read TCM DTCs")
            try:
                body = self._kwp_request(KWP_SID_DDL2_READ_DTCS, b"\x00", timeout_s=timeout_s)
            except NegativeResponseError as exc:
                if exc.nrc not in _FALLBACK_NRCS:
                    raise
            else:
                self._ddl2_detected = True
                return decode_tcm_ddl2_dtc_records(body)

            group_bytes = (int(group_of_dtc) & 0xFFFF).to_bytes(2, "big")
            masks = [int(status_mask) & 0xFF]
            if masks[0] == 0x00:
                masks.append(0x02)
            for mask in masks:
                try:
                    body = self._kwp_request(
                        KWP_SID_READ_DTC_BY_STATUS,
                        bytes((mask,)) + group_bytes,
                        timeout_s=timeout_s,
                    )
                    return decode_kwp_dtc_records(body)
                except NegativeResponseError as exc:
                    if exc.nrc in (0x11, 0x7F):
                        break
                    if exc.nrc not in _FALLBACK_NRCS:
                        raise
            body = self._kwp_request(KWP_SID_READ_DTC_STATUS, group_bytes, timeout_s=timeout_s)
            return decode_kwp_dtc_records(body)

    def _read_freeze_frame_raw_dids(
        self,
        *,
        use_sid12: bool,
        timeout_s: float,
    ) -> dict[int, bytes]:
        if use_sid12:
            try:
                self.define_monitor_list_0xac(
                    [("did", did) for did in TCM_FREEZE_FRAME_DIDS],
                    lid=TCM_DDL2_MONITOR_CLEAR_LID,
                    timeout_s=timeout_s,
                )
                body = self._kwp_request(
                    KWP_SID_READ_FREEZE_FRAME,
                    bytes((0x01, KWP_DDL2_MODE_SINGLE, 0x01)),
                    timeout_s=timeout_s,
                )
            except NegativeResponseError as exc:
                if exc.nrc not in _FALLBACK_NRCS:
                    raise
            else:
                expected_payload = sum(
                    NISSAN_TCM_DIDS_BY_ID[did].wire_length for did in TCM_FREEZE_FRAME_DIDS
                )
                if not body or body[0] != 0x01 or len(body) < 1 + expected_payload:
                    raise ProtocolError(
                        f"unexpected SID 0x12 freeze-frame response: {body.hex(' ')}"
                    )
                data = body[1 : 1 + expected_payload]
                out: dict[int, bytes] = {}
                pos = 0
                for did in TCM_FREEZE_FRAME_DIDS:
                    wlen = NISSAN_TCM_DIDS_BY_ID[did].wire_length
                    out[did] = data[pos : pos + wlen]
                    pos += wlen
                return out

        out = {}
        for did in TCM_FREEZE_FRAME_DIDS:
            raw = self.read_did_raw(did, timeout_s=timeout_s)
            min_len = NISSAN_TCM_DIDS_BY_ID[did].length
            if len(raw) < min_len:
                raise ProtocolError(
                    f"TCM freeze-frame DID 0x{did:04X} returned {len(raw)} B (expected >={min_len})"
                )
            out[did] = raw
        return out

    def read_freeze_frame(
        self,
        *,
        use_sid12: bool = True,
        timeout_s: float = 1.5,
    ) -> TcmFreezeFrame | None:
        """Read RE5R05A freeze-frame (``SID 0x12`` or ``0x22 0x1401..0x140A, 0x1501``)."""
        with self._lock:
            self._require_open_tx("read TCM freeze frame")
            raw_by_did = self._read_freeze_frame_raw_dids(
                use_sid12=use_sid12, timeout_s=float(timeout_s)
            )
            dtc_raw = (raw_by_did[0x1401][0] << 8) | raw_by_did[0x1402][0]
            if dtc_raw == 0:
                return None
            dtc_code = decode_j2012_dtc(dtc_raw) or f"0x{dtc_raw:04X}"
            decoded: dict[str, float] = {}
            for did in TCM_FREEZE_FRAME_DIDS:
                sp = NISSAN_TCM_DIDS_BY_ID[did]
                decoded[f"tcm:{sp.key}"] = sp.decode(raw_by_did[did])
            psw_raw = raw_by_did[0x1501][0]
            psw_mask = raw_by_did[0x1501][1] if len(raw_by_did[0x1501]) >= 2 else 0x3F
            switches = {f"atf_pres_sw_{idx + 1}": bool(psw_raw & (1 << idx)) for idx in range(6)}
            return TcmFreezeFrame(
                dtc_code=dtc_code,
                dtc_raw=dtc_raw,
                vehicle_speed_kmh=decoded["tcm:ff_vehicle_speed"],
                input_speed_rpm=decoded["tcm:ff_input_speed"],
                engine_speed_rpm=decoded["tcm:ff_engine_speed"],
                accel_pos_eighths=decoded["tcm:ff_accel_pos"],
                gear_ratio=decoded["tcm:ff_gear_ratio"],
                atf_temp_1_c=decoded["tcm:ff_atf_temp_1"],
                atf_temp_2_c=decoded["tcm:ff_atf_temp_2"],
                tc_slip_rpm=decoded["tcm:ff_tc_slip_speed"],
                atf_pres_sw_raw=psw_raw,
                atf_pres_sw_mask=psw_mask,
                atf_pres_switches=switches,
                values=decoded,
            )

    def _read_did_u8(self, did: int, *, timeout_s: float) -> int:
        raw = self.read_did_raw(did, timeout_s=timeout_s)
        if not raw:
            raise ProtocolError(f"TCM DID 0x{did:04X} returned empty payload")
        return raw[0]

    def _read_sid14_level_switches(self, *, timeout_s: float) -> tuple[int, int, int]:
        """Read ``0x130A``, ``0x1306``, ``0x1304`` in one ``0xAC`` snapshot when supported."""
        if self._0xac_supported is not False:
            try:
                self.define_monitor_list_0xac(
                    [("did", did) for did in _SID14_LEVEL_DIDS],
                    lid=TCM_DDL2_MONITOR_CLEAR_LID,
                    timeout_s=timeout_s,
                )
                raw = self.read_monitor_list_0xac(
                    lid=TCM_DDL2_MONITOR_CLEAR_LID,
                    timeout_s=timeout_s,
                )
            except NegativeResponseError as exc:
                if exc.nrc not in _FAST_FALLBACK_NRCS:
                    raise
                self._0xac_supported = False
            else:
                w0 = NISSAN_TCM_DIDS_BY_ID[0x130A].wire_length
                w1 = NISSAN_TCM_DIDS_BY_ID[0x1306].wire_length
                w2 = NISSAN_TCM_DIDS_BY_ID[0x1304].wire_length
                if len(raw) >= w0 + w1 + w2:
                    return raw[0], raw[w0], raw[w0 + w1]
        return (
            self._read_did_u8(0x130A, timeout_s=timeout_s),
            self._read_did_u8(0x1306, timeout_s=timeout_s),
            self._read_did_u8(0x1304, timeout_s=timeout_s),
        )

    def read_reset_preconditions(
        self,
        *,
        timeout_s: float = 1.5,
    ) -> TcmResetPreconditions:
        """Read live KOEO/stationary state first, then selector/throttle/brake switches last."""
        with self._lock:
            self._require_open_tx("read TCM reset preconditions")
            engine_speed_rpm = self.read_did(0x1107, timeout_s=timeout_s)
            vss_at_kmh = self.read_did(0x1101, timeout_s=timeout_s)
            vss_mtr_kmh = self.read_did(0x1102, timeout_s=timeout_s)
            vehicle_speed_kmh = self.read_did(0x113C, timeout_s=timeout_s)
            output_rev_rpm = self.read_did(0x1103, timeout_s=timeout_s)
            input_speed_rpm = self.read_did(0x1104, timeout_s=timeout_s)
            sel_raw, thl_raw, ctl_raw = self._read_sid14_level_switches(timeout_s=timeout_s)
            return TcmResetPreconditions(
                selector_raw=sel_raw,
                selector_label=TCM_SELECTOR_LABELS.get(sel_raw, f"0x{sel_raw:02X}"),
                wot_pos=bool(thl_raw & 0x80),
                closed_throttle_pos=bool(thl_raw & 0x40),
                brake_sw=bool(ctl_raw & 0x08),
                engine_speed_rpm=engine_speed_rpm,
                vss_at_kmh=vss_at_kmh,
                vss_mtr_kmh=vss_mtr_kmh,
                vehicle_speed_kmh=vehicle_speed_kmh,
                output_rev_rpm=output_rev_rpm,
                input_speed_rpm=input_speed_rpm,
            )

    def _preflight_clear_dtcs(
        self,
        *,
        require_preflight: bool,
        timeout_s: float,
    ) -> None:
        """Refuse normal ``SID 0x14`` DTC clear if live state would trigger Level 11/12."""
        try:
            sel_raw = self._read_did_u8(0x130A, timeout_s=timeout_s)
        except NegativeResponseError as exc:
            if exc.nrc == 0x11 and not self._ddl2_detected and not require_preflight:
                return
            raise ProtocolError(
                f"refusing SID 0x14 DTC clear: selector preflight (DID 0x130A) failed "
                f"with NRC 0x{exc.nrc:02X}"
            ) from exc
        except ProtocolError as exc:
            raise ProtocolError(
                f"refusing SID 0x14 DTC clear: selector preflight (DID 0x130A) failed ({exc})"
            ) from exc

        try:
            thl_raw = self._read_did_u8(0x1306, timeout_s=timeout_s)
        except (NegativeResponseError, ProtocolError) as exc:
            raise ProtocolError(
                f"refusing SID 0x14 DTC clear: throttle preflight (DID 0x1306) failed ({exc})"
            ) from exc

        wot_pos = bool(thl_raw & 0x80)
        closed_thl = bool(thl_raw & 0x40)
        if sel_raw == TCM_SELECTOR_REVERSE and (wot_pos or not closed_thl):
            raise ProtocolError(
                "refusing SID 0x14 DTC clear in Reverse (0x8C) with throttle depressed "
                "(W/O_THL_POS=1 or CLSD_THL_POS=0): 31000-JK04C would execute hidden "
                "Level 11/12 adaptation/factory NVM reset instead of Level 2 DTC clear; "
                "shift to P/N or release accelerator pedal (or use reset_adaptations())"
            )

    def clear_dtcs(
        self,
        *,
        group_of_dtc: int = 0xFF00,
        require_preflight: bool = False,
        timeout_s: float = 2.0,
    ) -> bool:
        """Clear TCM DTCs (Level 2) after preflight-guarding against Level 11/12 execution."""
        with self._lock:
            self._require_open_tx("clear TCM DTCs")
            self._preflight_clear_dtcs(
                require_preflight=require_preflight,
                timeout_s=min(float(timeout_s), 1.5),
            )
            grp = int(group_of_dtc)
            req = grp.to_bytes(2 if grp <= 0xFFFF else 3, "big")
            try:
                self._kwp_request(KWP_SID_CLEAR_DTC, req, timeout_s=timeout_s)
            except NegativeResponseError as exc:
                if grp <= 0xFFFF and exc.nrc in (0x13, 0x31):
                    self._kwp_request(KWP_SID_CLEAR_DTC, b"\xff\xff\xff", timeout_s=timeout_s)
                    return True
                raise
            else:
                return True

    def reset_adaptations(
        self,
        *,
        level: Literal[11, 12] = 11,
        confirmed: bool = False,
        timeout_s: float = 2.0,
    ) -> TcmResetResult:
        """Execute verified ``31000-JK04C`` Level 11 (adaptation) or Level 12 (factory) reset."""
        if level not in (11, 12):
            raise ProtocolError(f"TCM adaptation reset level must be 11 or 12, got {level!r}")
        if not confirmed:
            raise ProtocolError(f"TCM Level {level} NVM reset requires explicit confirmed=True")
        with self._lock:
            self._require_open_tx(f"run TCM Level {level} NVM reset")
            pre = self.read_reset_preconditions(timeout_s=min(float(timeout_s), 1.5))
            violations = pre.violations_for_reset_level(level)
            if violations:
                joined = "; ".join(violations)
                raise ProtocolError(
                    f"refusing TCM Level {level} NVM reset (preconditions not met): {joined}"
                )
            if pre.effective_sid14_level != level:
                raise ProtocolError(
                    f"refusing TCM Level {level} NVM reset: live vehicle state maps to "
                    f"Level {pre.effective_sid14_level}"
                )
            self._kwp_request(KWP_SID_CLEAR_DTC, b"\xff\x00", timeout_s=timeout_s)
            blocks = TCM_SID14_LEVEL11_BLOCKS if level == 11 else TCM_SID14_LEVEL12_BLOCKS
            desc = (
                "SID 0x14 accepted (0x54) under Level 11 adaptation/history reset preconditions "
                "(13 NVM blocks; BLK 0x0C and valve-body trims preserved). Positive 0x54 does "
                "not confirm the executed level; TCM selects Level 2/11/12 from live "
                "selector/throttle/brake state at RX."
                if level == 11
                else "SID 0x14 accepted (0x54) under Level 12 full factory init preconditions "
                "(14 NVM blocks including 135-byte BLK 0x0C; valve-body trims preserved). "
                "Positive 0x54 does not confirm the executed level; TCM selects Level 2/11/12 "
                "from live selector/throttle/brake state at RX."
            )
            return TcmResetResult(
                level=level,
                preconditions=pre,
                cleared_nvm_blocks=blocks,
                message=desc,
            )

    def _read_sid1a_entry(
        self,
        sub: int,
        *,
        prefer_ascii: bool,
        timeout_s: float,
    ) -> tuple[str, bool, bool]:
        prev_defer = self._defer_timeout_invalidation
        self._defer_timeout_invalidation = True
        try:
            try:
                body = self._kwp_request(KWP_SID_READ_ECU_ID, bytes((sub,)), timeout_s=timeout_s)
            finally:
                self._defer_timeout_invalidation = prev_defer
        except NegativeResponseError:
            return "", False, True
        except KwpKlineTimeoutError:
            return "", False, self._probe_after_timeout()
        except ProtocolError:
            return "", False, True
        if sub == 0x80 and body == b"\x01\x08":
            self._ddl2_detected = True
        text, is_ascii = format_sid1a_payload(sub, body, prefer_ascii=prefer_ascii)
        return text, is_ascii, True

    def read_ecu_info(self, *, timeout_s: float = 1.5) -> EcuInfo:
        """Read Nissan (``0x80/81/84``) and Bosch (``0x89/92/94/95/9A/9D``) ``SID 0x1A`` IDs."""
        with self._lock:
            self._require_open_tx("read TCM ECU info")
            if self._is_stop_requested():
                return EcuInfo(protocol_id=self.protocol_id)
            self._ensure_started(timeout_s=self.timeout_s)
            if self._is_stop_requested():
                return EcuInfo(protocol_id=self.protocol_id)
            deadline = self._clock() + max(0.05, float(timeout_s))
            req_timeout = self._kline_request_timeout(2)
            ascii_by_sub: dict[int, str] = {}
            extra: dict[str, str] = {}

            for label, sub, prefer_ascii in (*TCM_NISSAN_ECU_ID_SUBS, *TCM_BOSCH_ECU_ID_SUBS):
                if self._budget_remaining(deadline) is None:
                    break
                text, is_ascii, link_ok = self._read_sid1a_entry(
                    sub, prefer_ascii=prefer_ascii, timeout_s=req_timeout
                )
                if not link_ok:
                    break
                if not text:
                    continue
                extra[label] = text
                if is_ascii:
                    ascii_by_sub[sub] = text

            hw_id = ascii_by_sub.get(0x81, "")
            cal_id = ascii_by_sub.get(0x84, "")
            self._jk04c_sram_verified = (hw_id, cal_id) in _VERIFIED_JK04C_SRAM_IDS
            part_number = hw_id or ascii_by_sub.get(0x80, "") or extra.get("bosch_hw_mfg_id", "")
            cal_id = cal_id or extra.get("bosch_cal_id", "")
            return EcuInfo(
                protocol_id=self.protocol_id,
                cal_id=cal_id,
                ecu_id=part_number or cal_id,
                part_number=part_number,
                extra=extra,
            )


__all__ = ["_NissanTcmServicesMixin"]
