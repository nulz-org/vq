"""Offline silicon-accurate tests for RE5R05A Bosch MPC555 TCM K-Line (31000-JK04C)."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pytest
from nulz_studio_sdk import (
    NegativeResponseError,
    ProtocolError,
    TransportConfig,
    TransportConnection,
    TransportError,
)

from tools.nulz_vq_plugin import diagnostics as diagnostics_mod
from tools.nulz_vq_plugin import protocols_tcm as tcm_mod
from tools.nulz_vq_plugin import protocols_tcm_codec as codec_mod
from tools.nulz_vq_plugin import protocols_tcm_dids as dids_mod
from tools.nulz_vq_plugin import service_actions

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


def _encode_j2012_code(code: str) -> int:
    prefix_map = {"P": 0, "C": 1, "B": 2, "U": 3}
    top = prefix_map[code[0]]
    return (top << 14) | int(code[1:], 16)


class _FakeJk04cTcm:
    """In-memory silicon model of Nissan RE5R05A ``31000-JK04C`` K-Line KWP2000/DDL2."""

    def __init__(self) -> None:
        self.sram: dict[int, int] = {}
        self.flash: dict[int, int] = {}
        # Seed known ROM ASCII calibration ID at 0x0602AE ("149149C3333").
        cal_bytes = b"149149C3333"
        for idx, b in enumerate(cal_bytes):
            self.flash[0x0602AE + idx] = b

        self.active_dtcs: list[str] = []
        self.lid_payloads: dict[int, bytes] = {
            0x30: bytes.fromhex("4A 4B 30 34 43 00"),
            0x31: bytes(range(16)),
            0x32: bytes(range(16, 32)),
            0x33: bytes(range(32, 48)),
            0x34: bytes(35),
            0x35: bytes(35),
            0x36: bytes(35),
            0x37: bytes(16),
            0x38: bytes(16),
        }
        self.dynamic_2c_spans: list[tuple[int, int]] = []
        self.monitor_ac_entries: list[tuple[str, int]] = []
        self.supported_dids: set[int] = set(dids_mod.NISSAN_TCM_DIDS_BY_ID)
        self.supported_lids: set[int] = {
            0x30,
            0x31,
            0x32,
            0x33,
            0x34,
            0x35,
            0x36,
            0x37,
            0x38,
            0x81,
            0x82,
            0x83,
        }
        self.allow_0x2c = True
        self.allow_0xac = True
        self.allow_0x12 = True
        self.allow_0xa2 = True
        self.hw_id: bytes = b"\x00JK04C"
        self.cal_id: bytes = b"RX2339"
        self.sid14_calls: list[tuple[bytes, int]] = []
        # Default safe KOEO / P-N / closed throttle / brake released state.
        self.set_did_bytes(0x130A, b"\x84")  # P/N
        self.set_did_bytes(0x1306, b"\x40")  # CLSD_THL_POS=1, W/O_THL_POS=0
        self.set_did_bytes(0x1304, b"\x00")  # BRAKE_SW=0

    def set_did_bytes(self, did: int, raw: bytes) -> None:
        sp = dids_mod.NISSAN_TCM_DIDS_BY_ID[did]
        assert len(raw) == sp.length
        for off, b in enumerate(raw):
            self.sram[sp.ram_address + off] = b

    def get_did_wire_bytes(self, did: int) -> bytes:
        sp = dids_mod.NISSAN_TCM_DIDS_BY_ID[did]
        raw = bytes(self.sram.get(sp.ram_address + i, 0) for i in range(sp.length))
        if sp.wire_length == 2 and sp.length == 1:
            mask = 0x3F if did == 0x1501 else 0xFF
            return raw + bytes((mask,))
        return raw

    def _read_mem(self, addr: int, size: int) -> bytes:
        out = bytearray()
        for off in range(size):
            a = addr + off
            if 0x000000 <= a <= 0x06FFFF:
                out.append(self.flash.get(a, 0xFF))
            elif 0x3F9800 <= a <= 0x3FFFFF:
                out.append(self.sram.get(a, 0x00))
            else:
                raise NegativeResponseError(0x23, 0x31)
        return bytes(out)

    @staticmethod
    def _encode_bitmap(base: int, supported: set[int]) -> bytes:
        word = 0
        for offset in range(1, 32):
            if (base + offset) in supported:
                word |= 1 << (32 - offset)
        if any(item > base + 31 for item in supported):
            word |= 1
        return struct.pack(">I", word)

    def _handle_sid1a(self, sub: int) -> bytes:
        # Nissan SID 0x1A omits sub-ID echo; Bosch SID 0x1A echoes sub-ID.
        nissan = {
            0x80: b"\x5a\x01\x08",
            0x81: b"\x5a" + self.hw_id,
            0x84: b"\x5a" + self.cal_id,
        }
        if sub in nissan:
            return nissan[sub]
        bosch = {
            0x89: b"\x5a\x89BOSCH-HW1",
            0x92: b"\x5a\x92SUPP-HW-01",
            0x94: b"\x5a\x94SW-JK04C01",
            0x95: b"\x5a\x95149149C3333",
            0x9A: b"\x5a\x9a\x02",
            0x9D: b"\x5a\x9d\x20\x06\x12\x27",
        }
        return bosch.get(sub, bytes((0x7F, 0x1A, 0x12)))

    def _handle_sid22(self, payload: bytes) -> bytes:
        if len(payload) < 3:
            return bytes((0x7F, 0x22, 0x13))
        did = (payload[1] << 8) | payload[2]
        if (payload[2] & 0x1F) == 0:
            if len(payload) != 3:
                return bytes((0x7F, 0x22, 0x13))
            if did not in dids_mod.TCM_DID_SUPPORT_BITMAPS:
                return bytes((0x7F, 0x22, 0x31))
            same_group = {d for d in self.supported_dids if (d & 0xFF00) == (did & 0xFF00)}
            return bytes((0x62, payload[1], payload[2])) + self._encode_bitmap(did, same_group)
        if len(payload) != 5 or payload[3] not in (0x04, 0x06):
            return bytes((0x7F, 0x22, 0x13))
        return (
            bytes((0x62, payload[1], payload[2])) + self.get_did_wire_bytes(did)
            if did in self.supported_dids
            else bytes((0x7F, 0x22, 0x31))
        )

    def _handle_sid21_f0(self, payload: bytes) -> bytes:
        if not self.allow_0x2c:
            return bytes((0x7F, 0x21, 0x11))
        if len(payload) != 2 or not self.dynamic_2c_spans:
            return bytes((0x7F, 0x21, 0x22))
        buf = bytearray((0x61, 0xF0))
        for addr, sz in self.dynamic_2c_spans:
            buf.extend(self._read_mem(addr, sz))
        return bytes(buf)

    def _handle_sid21_monitor(self, lid: int) -> bytes:
        if not self.allow_0xac:
            return bytes((0x7F, 0x21, 0x11))
        if not self.monitor_ac_entries:
            return bytes((0x7F, 0x21, 0x22))
        buf = bytearray((0x61, lid))
        for kind, ident in self.monitor_ac_entries:
            if kind == "did":
                buf.extend(self.get_did_wire_bytes(ident))
            elif kind == "lid":
                buf.extend(self.lid_payloads.get(ident, b""))
            else:
                buf.extend(self._read_mem(ident, 1))
        return bytes(buf)

    def _handle_sid21(self, payload: bytes) -> bytes:
        if len(payload) < 2:
            return bytes((0x7F, 0x21, 0x13))
        lid = payload[1]
        if lid == 0xF0:
            return self._handle_sid21_f0(payload)
        if (lid & 0x1F) == 0:
            return (
                bytes((0x61, lid)) + self._encode_bitmap(lid, self.supported_lids)
                if len(payload) == 2 and lid in dids_mod.TCM_LID_SUPPORT_BITMAPS
                else bytes((0x7F, 0x21, 0x13))
            )
        if len(payload) != 4 or payload[2] not in (0x04, 0x06):
            return bytes((0x7F, 0x21, 0x13))
        if lid in (0x81, 0x82, 0x83):
            return self._handle_sid21_monitor(lid)
        return (
            bytes((0x61, lid)) + self.lid_payloads[lid]
            if lid in self.supported_lids and lid in self.lid_payloads
            else bytes((0x7F, 0x21, 0x31))
        )

    def _handle_sid2c(self, payload: bytes) -> bytes:
        if not self.allow_0x2c:
            return bytes((0x7F, 0x2C, 0x11))
        if len(payload) < 3 or payload[1] != 0xF0:
            return bytes((0x7F, 0x2C, 0x12))
        if payload[2] == 0x04:
            self.dynamic_2c_spans.clear()
            return b"\x6c\xf0"
        rest = payload[2:]
        if len(rest) % 6 != 0:
            return bytes((0x7F, 0x2C, 0x13))
        spans: list[tuple[int, int]] = []
        total = 0
        for off in range(0, len(rest), 6):
            mode, _pos, sz, a2, a1, a0 = rest[off : off + 6]
            addr = (a2 << 16) | (a1 << 8) | a0
            total += sz
            if mode != 0x03 or sz == 0 or total > 62 or len(spans) >= 20:
                return bytes((0x7F, 0x2C, 0x31))
            spans.append((addr, sz))
        self.dynamic_2c_spans = spans
        return b"\x6c\xf0"

    def _handle_sidac(self, payload: bytes) -> bytes:
        if not self.allow_0xac:
            return bytes((0x7F, 0xAC, 0x11))
        if len(payload) < 2 or payload[1] not in (0x81, 0x82, 0x83):
            return bytes((0x7F, 0xAC, 0x12))
        lid = payload[1]
        if lid == 0x81:
            self.monitor_ac_entries.clear()
        pos = 2
        while pos < len(payload):
            tag = payload[pos]
            if tag == 0x02 and pos + 3 <= len(payload):
                self.monitor_ac_entries.append(("did", (payload[pos + 1] << 8) | payload[pos + 2]))
                pos += 3
            elif tag == 0x01 and pos + 2 <= len(payload):
                self.monitor_ac_entries.append(("lid", payload[pos + 1]))
                pos += 2
            elif tag == 0x83 and pos + 5 <= len(payload):
                addr = struct.unpack(">I", payload[pos + 1 : pos + 5])[0]
                self.monitor_ac_entries.append(("addr", addr))
                pos += 5
            else:
                return bytes((0x7F, 0xAC, 0x13))
        return bytes((0xEC, lid))

    def _handle_sid12(self, payload: bytes) -> bytes:
        if not self.allow_0x12:
            return bytes((0x7F, 0x12, 0x11))
        if len(payload) != 4 or payload[1] != 0x01:
            return bytes((0x7F, 0x12, 0x12))
        buf = bytearray((0x52, 0x01))
        for kind, ident in self.monitor_ac_entries:
            if kind == "did" and (ident & 0xFE00) == 0x1400:
                buf.extend(self.get_did_wire_bytes(ident))
        buf.extend(payload[2:4])
        return bytes(buf)

    def _handle_sid14(self, payload: bytes) -> bytes:
        sel = self.sram.get(dids_mod.NISSAN_TCM_DIDS_BY_ID[0x130A].ram_address, 0)
        thl = self.sram.get(dids_mod.NISSAN_TCM_DIDS_BY_ID[0x1306].ram_address, 0x40)
        ctl = self.sram.get(dids_mod.NISSAN_TCM_DIDS_BY_ID[0x1304].ram_address, 0)
        wot = bool(thl & 0x80)
        clsd = bool(thl & 0x40)
        brk = bool(ctl & 0x08)
        level = (12 if brk else 11) if sel == 0x8C and (wot or not clsd) else 2
        self.sid14_calls.append((payload, level))
        self.active_dtcs.clear()
        return b"\x54"

    def _handle_sida2(self, payload: bytes) -> bytes:
        if not self.allow_0xa2:
            return bytes((0x7F, 0xA2, 0x11))
        if payload != b"\xa2\x00":
            return bytes((0x7F, 0xA2, 0x12))
        buf = bytearray((0xE2, len(self.active_dtcs)))
        for code in self.active_dtcs:
            raw16 = _encode_j2012_code(code)
            buf.extend(((raw16 >> 8) & 0xFF, raw16 & 0xFF))
        return bytes(buf)

    def _handle_sid23(self, payload: bytes) -> bytes:
        if len(payload) != 5:
            return bytes((0x7F, 0x23, 0x13))
        addr = (payload[1] << 16) | (payload[2] << 8) | payload[3]
        sz = payload[4]
        try:
            return b"\x63" + self._read_mem(addr, sz)
        except NegativeResponseError as exc:
            return bytes((0x7F, 0x23, exc.nrc))

    def _handle_start_comm(self, _payload: bytes) -> bytes:
        self.dynamic_2c_spans.clear()
        self.monitor_ac_entries.clear()
        return bytes((0xC1, 0xEF, 0x8F))

    def handle(self, payload: bytes) -> bytes:
        sid = payload[0]
        dispatch = {
            0x81: self._handle_start_comm,
            0x82: lambda _p: b"\xc2",
            0x3E: lambda _p: b"\x7e",
            0xA2: self._handle_sida2,
            0x1A: lambda p: self._handle_sid1a(p[1]) if len(p) == 2 else bytes((0x7F, 0x1A, 0x13)),
            0x22: self._handle_sid22,
            0x21: self._handle_sid21,
            0x2C: self._handle_sid2c,
            0xAC: self._handle_sidac,
            0x12: self._handle_sid12,
            0x14: self._handle_sid14,
            0x23: self._handle_sid23,
        }
        handler = dispatch.get(sid)
        return handler(payload) if handler is not None else bytes((0x7F, sid, 0x11))


class _Jk04cKlineConnection(TransportConnection):
    """ISO 14230-2 framed in-memory connection (supports short <=63 B and extended >63 B)."""

    def __init__(self, tcm: _FakeJk04cTcm, *, listen_only: bool = False) -> None:
        super().__init__(TransportConfig(listen_only=listen_only))
        self.tcm = tcm
        self._open = True
        self.has_hardware_checksum = False
        self._rx_queue: list[bytes] = []
        self.sent_payloads: list[bytes] = []
        self.drop_next_rx = 0
        self.raise_transport_next = 0

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    @staticmethod
    def _extract_payload(frame: bytes) -> bytes:
        fmt_len = frame[0] & 0x3F
        return frame[3:-1] if fmt_len else frame[4:-1]

    @staticmethod
    def _wrap_response(payload: bytes) -> bytes:
        if not payload:
            return b""
        if len(payload) <= 63:
            hdr = bytes((0x80 | len(payload), 0xF1, 0x18)) + payload
        else:
            hdr = bytes((0x80, 0xF1, 0x18, len(payload))) + payload
        return hdr + bytes((sum(hdr) & 0xFF,))

    def fast_init(self, request: bytes | None = None, *, timeout_s: float = 1.5) -> bytes | None:
        del timeout_s
        assert request is not None
        payload = self._extract_payload(request)
        self.sent_payloads.append(payload)
        return self._wrap_response(self.tcm.handle(payload))

    def write_bytes(self, data: bytes, *, strip_echo: bool = True) -> int:
        del strip_echo
        payload = self._extract_payload(data)
        self.sent_payloads.append(payload)
        if self.raise_transport_next > 0:
            self.raise_transport_next -= 1
            raise TransportError("simulated K-Line transport drop")
        resp = self.tcm.handle(payload)
        if self.drop_next_rx > 0:
            self.drop_next_rx -= 1
            return len(data)
        if resp:
            self._rx_queue.append(self._wrap_response(resp))
        return len(data)

    def read_kline_message(self, *, timeout_s: float = 1.0) -> bytes:
        del timeout_s
        return self._rx_queue.pop(0) if self._rx_queue else b""


def _make_session(
    *,
    fast_poll_mode: str = "auto",
    dids: Sequence[dids_mod.TcmDidSpec] = (),
    lids: Sequence[dids_mod.TcmLidSpec] = (),
    clock: Callable[[], float] | None = None,
) -> tuple[_FakeJk04cTcm, _Jk04cKlineConnection, tcm_mod.NissanTcmKlineSession]:
    tcm = _FakeJk04cTcm()
    conn = _Jk04cKlineConnection(tcm)
    sess = tcm_mod.NissanTcmKlineProtocol().create_session(
        conn,
        fast_poll_mode=fast_poll_mode,
        dids=tuple(dids),
        lids=tuple(lids),
        timeout_s=1.0,
    )
    if clock is not None:
        sess._clock = clock
    sess._idle_before_init_s = 0.0
    sess._post_baud_delay_s = 0.0
    return tcm, conn, sess


def test_tcm_sid_a2_reads_zero_two_and_all_39_rom_dtcs() -> None:
    tcm, conn, sess = _make_session()
    with sess:
        assert sess.read_dtcs() == []
        assert b"\xa2\x00" in conn.sent_payloads

        tcm.active_dtcs = ["P1757", "U1000"]
        dtcs = sess.read_dtcs()
        assert [(d.code, d.status, d.status_byte) for d in dtcs] == [
            ("P1757", "confirmed", None),
            ("U1000", "confirmed", None),
        ]

        # Full 39-DTC ROM table (0x051D9C): 80-byte extended KWP2000 response frame.
        tcm.active_dtcs = list(dids_mod.TCM_ROM_DTC_CODES)
        all_dtcs = sess.read_dtcs()
        assert [d.code for d in all_dtcs] == list(dids_mod.TCM_ROM_DTC_CODES)

    # Every 31000-JK04C ROM DTC must exist in the nissan.vq.tcm_kline catalog.
    tcm_catalog = diagnostics_mod.VqDiagnosticsProvider().dtc_descriptions_for_target(
        "nissan.vq.tcm_kline"
    )
    assert not (set(dids_mod.TCM_ROM_DTC_CODES) - set(tcm_catalog))

    # Direct codec edge cases: empty body, zero raw code skipped, truncated trailing byte.
    assert codec_mod.decode_tcm_ddl2_dtc_records(b"") == []
    assert codec_mod.decode_tcm_ddl2_dtc_records(
        b"\x03\x00\x00\x17\x57\xff"
    ) == codec_mod.decode_tcm_ddl2_dtc_records(b"\x01\x17\x57")


def test_tcm_freeze_frame_sid12_and_sid22_fallback() -> None:
    tcm, conn, sess = _make_session()
    with sess:
        # 0x1401/0x1402 == 0x0000 -> no freeze frame stored.
        assert sess.read_freeze_frame() is None

        # Populate P1757 freeze frame including signed negative TC slip (-40 RPM -> 0xEC)
        # and ATF pressure switches 1, 3, 6 active (0b0010_0101 = 0x25).
        tcm.set_did_bytes(0x1401, b"\x17")
        tcm.set_did_bytes(0x1402, b"\x57")
        tcm.set_did_bytes(0x1403, bytes((70,)))  # 70 km/h (1 km/h/LSB)
        tcm.set_did_bytes(0x1404, bytes((75,)))  # 2400 RPM (32 RPM/LSB)
        tcm.set_did_bytes(0x1405, bytes((80,)))  # 2560 RPM (32 RPM/LSB)
        tcm.set_did_bytes(0x1406, bytes((255,)))  # 8.0/8 accel (8/255 per LSB)
        tcm.set_did_bytes(0x1407, bytes((98,)))  # 98/64 = 1.53125 ratio
        tcm.set_did_bytes(0x1408, bytes((125,)))  # 85 C (raw - 40)
        tcm.set_did_bytes(0x1409, bytes((128,)))  # 88 C (raw - 40)
        tcm.set_did_bytes(0x140A, bytes((0xEC,)))  # s8 -20 * 2 = -40 RPM
        tcm.set_did_bytes(0x1501, bytes((0x25,)))

        ff = sess.read_freeze_frame(use_sid12=True)
        assert ff is not None
        assert ff.dtc_code == "P1757"
        assert ff.dtc_raw == 0x1757
        assert ff.vehicle_speed_kmh == pytest.approx(70.0)
        assert ff.input_speed_rpm == pytest.approx(2400.0)
        assert ff.engine_speed_rpm == pytest.approx(2560.0)
        assert ff.accel_pos_eighths == pytest.approx(8.0)
        assert ff.gear_ratio == pytest.approx(98 / 64.0)
        assert ff.atf_temp_1_c == pytest.approx(85.0)
        assert ff.atf_temp_2_c == pytest.approx(88.0)
        assert ff.tc_slip_rpm == pytest.approx(-40.0)
        assert ff.atf_pres_sw_raw == 0x25
        assert ff.atf_pres_sw_mask == 0x3F
        assert ff.atf_pres_switches == {
            "atf_pres_sw_1": True,
            "atf_pres_sw_2": False,
            "atf_pres_sw_3": True,
            "atf_pres_sw_4": False,
            "atf_pres_sw_5": False,
            "atf_pres_sw_6": True,
        }
        assert b"\x12\x01\x04\x01" in conn.sent_payloads

        # Fallback to individual SID 0x22 14xx 04 01 when SID 0x12 returns NRC 0x11.
        tcm.allow_0x12 = False
        conn.sent_payloads.clear()
        ff2 = sess.read_freeze_frame(use_sid12=True)
        assert ff2 == ff
        assert b"\x22\x14\x0a\x04\x01" in conn.sent_payloads
        assert b"\x22\x15\x01\x04\x01" in conn.sent_payloads


def test_tcm_capabilities_and_parameter_discovery_wire_framing() -> None:
    tcm, conn, sess = _make_session()
    tcm.supported_dids = {0x1101, 0x1107, 0x1304, 0x130A}
    tcm.supported_lids = {0x30, 0x34, 0x81}

    with sess:
        # Default live catalog omits raw blob SID 0x21 LIDs (85 live DIDs + 11 switch flags).
        all_params = sess.available_parameters()
        assert len(all_params) == 96
        assert not any(p.key.startswith("tcm:lid_") for p in all_params)
        assert sess.default_poll_keys() == dids_mod.DEFAULT_TCM_POLL_KEYS

        caps = sess.discover_capabilities()
        assert caps.supported_dids == frozenset({0x1101, 0x1107, 0x1304, 0x130A})
        assert caps.supported_lids == frozenset({0x30, 0x34, 0x81})

        # Verify bare 3-byte SID 0x22 bitmap requests and bare 2-byte SID 0x21 bitmap requests.
        for base_did in dids_mod.TCM_DID_SUPPORT_BITMAPS:
            assert bytes((0x22, base_did >> 8, base_did & 0xFF)) in conn.sent_payloads
        for base_lid in dids_mod.TCM_LID_SUPPORT_BITMAPS:
            assert bytes((0x21, base_lid)) in conn.sent_payloads

        # discover_parameters() caches results into available_parameters() / channel_defs()
        # and filters default_poll_keys() to supported channels.
        discovered = sess.discover_parameters()
        assert sess.available_parameters() == discovered
        assert sess.channel_defs() == discovered
        disc_keys = {p.key for p in discovered}
        assert {
            "tcm:vss_at",
            "tcm:engine_speed",
            "tcm:control_sw_bits",
            "tcm:brake_sw",
            "tcm:selector_pos",
        }.issubset(disc_keys)
        assert "tcm:atf_temp_1" not in disc_keys
        assert sess.default_poll_keys() == (
            "tcm:vss_at",
            "tcm:engine_speed",
            "tcm:brake_sw",
            "tcm:selector_pos",
        )

        # Empty live bitmaps reset cache and fall back to full configured catalog.
        tcm.supported_dids = set()
        tcm.supported_lids = set()
        assert sess.discover_parameters() == all_params
        assert sess.available_parameters() == all_params

    # Explicit opt-in options["lids"] exposes SID 0x21 LIDs when requested.
    tcm_lids, _conn_lids, sess_lids = _make_session(lids=dids_mod.NISSAN_TCM_POLLABLE_LIDS)
    tcm_lids.supported_dids = {0x1101}
    tcm_lids.supported_lids = {0x30, 0x34}
    with sess_lids:
        assert len(sess_lids.available_parameters()) == 105
        lid_disc_keys = {p.key for p in sess_lids.discover_parameters()}
        assert {"tcm:vss_at", "tcm:lid_30_variant_key", "tcm:lid_34_fault_ring_1"} <= lid_disc_keys
        assert "tcm:lid_35_fault_ring_2" not in lid_disc_keys


def test_tcm_live_polling_0x2c_0xac_individual_auto_fallback_and_lids() -> None:
    tcm, conn, sess = _make_session(
        fast_poll_mode="0x2c",
        lids=(dids_mod.NISSAN_TCM_LIDS_BY_ID[0x30],),
    )
    tcm.set_did_bytes(0x1101, bytes((100,)))  # 100 km/h (1 km/h/LSB)
    tcm.set_did_bytes(0x1107, bytes((100,)))  # 3200 RPM (32 RPM/LSB)
    tcm.set_did_bytes(0x1108, bytes((0xEC,)))  # s8 -20 * 2 = -40 RPM
    tcm.set_did_bytes(0x1125, bytes((0xFB,)))  # s8 -5 * 6.4 = -32.0 Nm
    tcm.set_did_bytes(0x1128, bytes((200,)))  # u8 200 * 6.4 = 1280.0 Nm
    tcm.set_did_bytes(0x1235, struct.pack(">h", -50))  # s16 -50 * 10 = -500 kPa
    tcm.set_did_bytes(0x1304, bytes((0x08,)))  # BRAKE_SW=1

    selected = (
        "tcm:vss_at",
        "tcm:engine_speed",
        "tcm:tc_slip_speed",
        "tcm:engine_torque",
        "tcm:input_torque_lp",
        "tcm:offset_lu",
        "tcm:brake_sw",
        "tcm:lid_30_variant_key",
    )
    with sess:
        sess.select_parameters(selected)
        s1 = sess.poll_once()
        assert s1.values["tcm:vss_at"] == pytest.approx(100.0)
        assert s1.values["tcm:engine_speed"] == pytest.approx(3200.0)
        assert s1.values["tcm:tc_slip_speed"] == pytest.approx(-40.0)
        assert s1.values["tcm:engine_torque"] == pytest.approx(-32.0)
        assert s1.values["tcm:input_torque_lp"] == pytest.approx(1280.0)
        assert s1.values["tcm:offset_lu"] == pytest.approx(-500.0)
        assert s1.values["tcm:brake_sw"] == 1.0
        assert s1.values["tcm:lid_30_variant_key"] == 6.0
        assert sess.last_lid_bytes(0x30) == bytes.fromhex("4A 4B 30 34 43 00")

        # 2C clear + define + bare 21 F0 + 4-byte 21 30 04 01.
        assert b"\x2c\xf0\x04" in conn.sent_payloads
        assert b"\x21\xf0" in conn.sent_payloads
        assert b"\x21\x30\x04\x01" in conn.sent_payloads

        # Second poll_once() reuses cached SID 0x2C definition (zero extra 0x2C frames).
        conn.sent_payloads.clear()
        s2 = sess.poll_once()
        assert s2.values == s1.values
        assert not any(p[0] == 0x2C for p in conn.sent_payloads)
        assert conn.sent_payloads == [b"\x21\xf0", b"\x21\x30\x04\x01"]

        # If TCM clears dynamic LID (e.g. session reset), poll_once() redefines automatically.
        tcm.dynamic_2c_spans.clear()
        conn.sent_payloads.clear()
        s3 = sess.poll_once()
        assert s3.values == s1.values
        assert any(p[0] == 0x2C for p in conn.sent_payloads)

        # Multi-batch SID 0x2C over ALL 85 live DIDs (>62 B and >20 slices).
        all_did_keys = tuple(f"tcm:{sp.key}" for sp in dids_mod.NISSAN_TCM_STANDARD_DIDS)
        sess.select_parameters(all_did_keys)
        s_all = sess.poll_once()
        assert len(s_all.values) == len(all_did_keys)
        assert s_all.values["tcm:offset_lu"] == pytest.approx(-500.0)

    # Auto mode on a non-JK04C RE5R05A variant prefers portable SID 0xAC first,
    # and NEVER falls back to hardcoded JK04C SRAM SID 0x2C when 0xAC fails.
    tcm2, conn2, sess2 = _make_session(fast_poll_mode="auto")
    tcm2.hw_id = b"\x00CF40A"
    tcm2.cal_id = b"XX9999"
    tcm2.set_did_bytes(0x1101, bytes((80,)))  # 80 km/h
    tcm2.set_did_bytes(0x1107, bytes((50,)))  # 1600 RPM
    with sess2:
        sess2.read_ecu_info()
        conn2.sent_payloads.clear()
        sess2.select_parameters(("tcm:vss_at", "tcm:engine_speed"))
        sa = sess2.poll_once()
        assert sa.values == {"tcm:vss_at": 80.0, "tcm:engine_speed": 1600.0}
        assert any(p[0] == 0xAC for p in conn2.sent_payloads)
        assert not any(p[0] == 0x2C for p in conn2.sent_payloads)
        assert b"\x21\x81\x04\x01" in conn2.sent_payloads

        # Cached SID 0xAC stays reused without re-probing 0xAC or 0x2C.
        conn2.sent_payloads.clear()
        sb = sess2.poll_once()
        assert sb.values == sa.values
        assert conn2.sent_payloads == [b"\x21\x81\x04\x01"]

        # Disabling 0xAC on non-JK04C skips 0x2C completely and uses individual 0x22.
        tcm2.allow_0xac = False
        sess2._cached_ac_sig = ()
        conn2.sent_payloads.clear()
        sc = sess2.poll_once()
        assert sc.values == sa.values
        assert not any(p[0] == 0x2C for p in conn2.sent_payloads)
        assert b"\x22\x11\x01\x04\x01" in conn2.sent_payloads
        assert b"\x22\x11\x07\x04\x01" in conn2.sent_payloads

    # Auto mode on verified JK04C/RX2339: 0xAC -> 0x2C -> individual 0x22.
    tcm3, conn3, sess3 = _make_session(fast_poll_mode="auto")
    tcm3.allow_0xac = False
    tcm3.set_did_bytes(0x1101, bytes((90,)))
    tcm3.set_did_bytes(0x1107, bytes((60,)))
    with sess3:
        sess3.read_ecu_info()
        conn3.sent_payloads.clear()
        sess3.select_parameters(("tcm:vss_at", "tcm:engine_speed"))
        sd = sess3.poll_once()
        assert sd.values == {"tcm:vss_at": 90.0, "tcm:engine_speed": 1920.0}
        assert any(p[0] == 0xAC for p in conn3.sent_payloads)
        assert any(p[0] == 0x2C for p in conn3.sent_payloads)
        assert b"\x21\xf0" in conn3.sent_payloads

        # Disabling 0x2C too falls back to individual 0x22.
        tcm3.allow_0x2c = False
        sess3._cached_2c_sig = ()
        conn3.sent_payloads.clear()
        se = sess3.poll_once()
        assert se.values == sd.values
        assert b"\x22\x11\x01\x04\x01" in conn3.sent_payloads
        assert b"\x22\x11\x07\x04\x01" in conn3.sent_payloads

    # Exact-code sibling JK04D/RX2502 shares identical SRAM layout and unlocks 0x2C fallback.
    tcm4, conn4, sess4 = _make_session(fast_poll_mode="auto")
    tcm4.hw_id = b"\x00JK04D"
    tcm4.cal_id = b"RX2502"
    tcm4.allow_0xac = False
    tcm4.set_did_bytes(0x1101, bytes((75,)))
    tcm4.set_did_bytes(0x1107, bytes((40,)))
    with sess4:
        info4 = sess4.read_ecu_info()
        assert info4.part_number == "JK04D"
        assert info4.cal_id == "RX2502"
        conn4.sent_payloads.clear()
        sess4.select_parameters(("tcm:vss_at", "tcm:engine_speed"))
        sd4 = sess4.poll_once()
        assert sd4.values == {"tcm:vss_at": 75.0, "tcm:engine_speed": 1280.0}
        assert any(p[0] == 0x2C for p in conn4.sent_payloads)
        assert b"\x21\xf0" in conn4.sent_payloads

    # Cross-paired IDs (JK04D/RX2339) fail closed and never unlock hardcoded 0x2C SRAM reads.
    tcm5, conn5, sess5 = _make_session(fast_poll_mode="auto")
    tcm5.hw_id = b"\x00JK04D"
    tcm5.cal_id = b"RX2339"
    tcm5.allow_0xac = False
    tcm5.set_did_bytes(0x1101, bytes((75,)))
    with sess5:
        sess5.read_ecu_info()
        conn5.sent_payloads.clear()
        sess5.select_parameters(("tcm:vss_at",))
        sd5 = sess5.poll_once()
        assert sd5.values == {"tcm:vss_at": 75.0}
        assert not any(p[0] == 0x2C for p in conn5.sent_payloads)
        assert b"\x22\x11\x01\x04\x01" in conn5.sent_payloads

    # Custom options["dids"] override SRAM address and scaling while keeping global
    # fallback for preflight/freeze-frame DIDs.
    custom_did = dids_mod.TcmDidSpec(
        key="vss_at",
        label="Custom VSS A/T",
        group="Nissan TCM / Speeds",
        unit="km/h",
        digits=0,
        did=0x1101,
        ram_address=0x3FB000,
        length=1,
        wire_length=1,
        scale=2.0,
    )
    tcm_c, conn_c, sess_c = _make_session(fast_poll_mode="0x2c", dids=(custom_did,))
    tcm_c.sram[0x3FB000] = 35
    tcm_c.set_did_bytes(0x1101, bytes((50,)))
    tcm_c.set_did_bytes(0x130A, b"\x84")
    with sess_c:
        sess_c.select_parameters(("tcm:vss_at",))
        sample_c = sess_c.poll_once()
        assert sample_c.values == {"tcm:vss_at": 70.0}
        assert any(p[0] == 0x2C and b"\x3f\xb0\x00" in p for p in conn_c.sent_payloads)
        # read_did(0x1101) uses custom scale=2.0 (50 * 2.0 = 100.0); 0x130A falls back.
        assert sess_c.read_did(0x1101) == pytest.approx(100.0)
        assert sess_c.read_did(0x130A) == pytest.approx(0x84)


def test_tcm_did_1124_wrap_unwrapping_and_did_1305_bit_shift() -> None:
    # Exact RE5R05A gear ratios from JK04C ROM 0x054F58..0x054F63:
    # tuple fields: raw DID 0x1124 byte, nominal gear ID, expected unwrapped ratio.
    gear_cases = [
        (0, 1, 3.840),  # 1st (3.8418 -> wrap k=3: 0*0.005 + 3*1.280)
        (214, 2, 2.350),  # 2nd (2.3525 -> wrap k=1: 1.070 + 1.280)
        (49, 3, 1.525),  # 3rd (1.5293 -> wrap k=1: 0.245 + 1.280)
        (200, 4, 1.000),  # 4th (1.0000 -> wrap k=0)
        (167, 5, 0.835),  # 5th (0.8389 -> wrap k=0)
        (40, 0xFF, 2.760),  # R   (2.7646 -> wrap k=2: 0.200 + 2*1.280)
    ]
    for raw_b, gear_id, expected in gear_cases:
        nom = dids_mod.TCM_NOMINAL_GEAR_RATIOS[gear_id]
        assert dids_mod.decode_target_gear_ratio(raw_b, reference_ratio=nom) == pytest.approx(
            expected
        )
    # Without reference ratio, raw 0.005/LSB is preserved without guessing.
    assert dids_mod.decode_target_gear_ratio(214) == pytest.approx(1.070)

    # Automatic ratio unwrapping inside poll_once() via 0x111C and via 0x130D.
    tcm, _conn, sess = _make_session(fast_poll_mode="0x2c")
    tcm.set_did_bytes(0x1124, bytes((214,)))
    tcm.set_did_bytes(0x111C, bytes((150,)))  # actual gear ratio = 150/64 = 2.34375
    # DID 0x1305 silicon shift (+2 bits): b7=ABS, b6=ACC_OD_CUT, b4=TCS_GRP_KEEP, b2=TCS_SIG1.
    tcm.set_did_bytes(0x1305, bytes((0b1101_0100,)))
    with sess:
        sess.select_parameters(
            (
                "tcm:gear_ratio",
                "tcm:target_gear_ratio",
                "tcm:abs_signal_sw",
                "tcm:acc_od_cut_sw",
                "tcm:acc_signal_sw",
                "tcm:tcs_grp_keep_sw",
                "tcm:tcs_signal_2_sw",
                "tcm:tcs_signal_1_sw",
            )
        )
        sample = sess.poll_once()
        assert sample.values["tcm:target_gear_ratio"] == pytest.approx(2.350)
        assert sample.values["tcm:abs_signal_sw"] == 1.0
        assert sample.values["tcm:acc_od_cut_sw"] == 1.0
        assert sample.values["tcm:acc_signal_sw"] == 0.0
        assert sample.values["tcm:tcs_grp_keep_sw"] == 1.0
        assert sample.values["tcm:tcs_signal_2_sw"] == 0.0
        assert sample.values["tcm:tcs_signal_1_sw"] == 1.0

        # When 0x111C is not polled, fall back to nominal ratio from 0x130D (next_gear=0xFF -> R).
        tcm.set_did_bytes(0x1124, bytes((40,)))
        tcm.set_did_bytes(0x130D, bytes((0xFF,)))
        sess.select_parameters(("tcm:next_gear", "tcm:target_gear_ratio"))
        sample_r = sess.poll_once()
        assert sample_r.values["tcm:target_gear_ratio"] == pytest.approx(2.760)

    # Helper checks for DID 0x1305 bit alignment.
    flags = dids_mod.decode_did_1305_flags(0b1010_0111)
    assert flags == {
        "abs_signal": True,
        "acc_od_cut": False,
        "acc_signal": True,
        "tcs_grp_keep": False,
        "tcs_signal_2": False,
        "tcs_signal_1": True,
        "wot_pos": True,
        "closed_throttle_pos": True,
    }
    assert dids_mod.decode_did_1305_consult_aligned(0b1010_0111) == 0b0010_1001


def test_tcm_read_ecu_info_nissan_and_bosch_without_invalid_2183() -> None:
    _tcm, conn, sess = _make_session()
    with sess:
        info = sess.read_ecu_info()
    assert info.protocol_id == tcm_mod.NISSAN_TCM_KLINE_PROTOCOL_ID
    assert info.part_number == "JK04C"
    assert info.cal_id == "RX2339"
    assert info.ecu_id == "JK04C"
    assert info.extra == {
        "ddl2_id_80": "01 08",
        "hw_id": "JK04C",
        "cal_id": "RX2339",
        "bosch_hw_mfg_id": "BOSCH-HW1",
        "bosch_supplier_hw_id": "SUPP-HW-01",
        "bosch_sw_id": "SW-JK04C01",
        "bosch_cal_id": "149149C3333",
        "bosch_reprog_counter": "2",
        "bosch_prog_date_id": "20 06 12 27",
    }
    # Invalid 0x21 0x83 must never be transmitted by read_ecu_info().
    assert not any(p[:2] == b"\x21\x83" for p in conn.sent_payloads)


def test_tcm_sid14_clear_dtcs_guard_and_level11_level12_work_support() -> None:
    tcm, _conn, sess = _make_session()
    with sess:
        # 1. Safe clear_dtcs() in P/N, D, and R with closed throttle (CLSD=1, WOT=0).
        for sel_byte, thl_byte in (
            (0x84, 0x80),  # P/N + WOT -> Level 2 safe
            (0x80, 0x00),  # D + partial throttle -> Level 2 safe
            (0x8C, 0x40),  # R + closed throttle -> Level 2 safe
        ):
            tcm.set_did_bytes(0x130A, bytes((sel_byte,)))
            tcm.set_did_bytes(0x1306, bytes((thl_byte,)))
            assert sess.clear_dtcs() is True
        assert [lvl for _p, lvl in tcm.sid14_calls] == [2, 2, 2]

        # 2. clear_dtcs() MUST refuse (zero SID 0x14 TX) in R with WOT=1 or CLSD=0.
        tcm.sid14_calls.clear()
        tcm.set_did_bytes(0x130A, b"\x8c")  # R
        for danger_thl in (0x80, 0xC0, 0x00):  # WOT=1, WOT+CLSD, or partial throttle (CLSD=0)
            tcm.set_did_bytes(0x1306, bytes((danger_thl,)))
            with pytest.raises(ProtocolError, match="Level 11/12"):
                sess.clear_dtcs()
        assert tcm.sid14_calls == []

        # 3. Fail-closed if preflight fails on a detected DDL2 TCM or when require_preflight=True.
        tcm.supported_dids.discard(0x130A)
        with pytest.raises(ProtocolError, match="selector preflight"):
            sess.clear_dtcs(require_preflight=True)
        assert tcm.sid14_calls == []
        tcm.supported_dids.add(0x130A)

        # 4. Level 11 adaptation reset: KOEO + R + throttle depressed + BRAKE_SW=0 + confirmed=True.
        tcm.set_did_bytes(0x130A, b"\x8c")  # R
        tcm.set_did_bytes(0x1306, b"\x00")  # partial throttle (CLSD=0)
        tcm.set_did_bytes(0x1304, b"\x00")  # BRAKE_SW=0

        with pytest.raises(ProtocolError, match="confirmed=True"):
            sess.reset_adaptations(level=11, confirmed=False)
        assert tcm.sid14_calls == []

        res11 = sess.reset_adaptations(level=11, confirmed=True)
        assert res11.level == 11
        assert res11.cleared_nvm_blocks == dids_mod.TCM_SID14_LEVEL11_BLOCKS
        assert 0x0C not in res11.cleared_nvm_blocks
        assert tcm.sid14_calls[-1][1] == 11

        # Wrong brake state (BRAKE_SW=0) must block Level 12!
        tcm.sid14_calls.clear()
        with pytest.raises(ProtocolError, match="BRAKE_SW=1"):
            sess.reset_adaptations(level=12, confirmed=True)
        assert tcm.sid14_calls == []

        # 5. Level 12 full factory init: BRAKE_SW=1 -> 14 NVM blocks including 0x0C.
        tcm.set_did_bytes(0x1304, b"\x08")  # BRAKE_SW=1
        with pytest.raises(ProtocolError, match="BRAKE_SW=0"):
            sess.reset_adaptations(level=11, confirmed=True)
        assert tcm.sid14_calls == []

        res12 = sess.reset_adaptations(level=12, confirmed=True)
        assert res12.level == 12
        assert res12.cleared_nvm_blocks == dids_mod.TCM_SID14_LEVEL12_BLOCKS
        assert 0x0C in res12.cleared_nvm_blocks
        assert tcm.sid14_calls[-1][1] == 12

        # 6. Non-KOEO / moving vehicle violations must each refuse without sending SID 0x14.
        tcm.sid14_calls.clear()
        for did_bad, raw_bad, match_text in (
            (0x1107, b"\x19", "engine must be OFF"),  # 800 RPM
            (0x1101, b"\x05", "stationary"),  # 10 km/h VSS A/T
            (0x1102, b"\x05", "stationary"),  # 10 km/h VSS MTR
            (0x113C, b"\x05", "stationary"),  # 10 km/h Vehicle Speed
            (0x1103, b"\x02", "stationary"),  # 64 RPM output
            (0x1104, b"\x02", "stationary"),  # 64 RPM input
            (0x130A, b"\x84", "selector lever must be in R"),  # P/N
            (0x1306, b"\x40", "accelerator pedal must be depressed"),  # closed throttle
        ):
            orig = bytes(
                tcm.sram.get(dids_mod.NISSAN_TCM_DIDS_BY_ID[did_bad].ram_address, 0)
                for _ in range(1)
            )
            tcm.set_did_bytes(did_bad, raw_bad)
            with pytest.raises(ProtocolError, match=match_text):
                sess.reset_adaptations(level=12, confirmed=True)
            tcm.set_did_bytes(did_bad, orig)
        assert tcm.sid14_calls == []

        # 7. ServiceActionProvider execution for Level 11 and Level 12 work support.
        tcm.set_did_bytes(0x1304, b"\x00")  # BRAKE_SW=0 for L11
        with pytest.raises(ProtocolError, match="confirmed=True"):
            service_actions.execute_vq_service_action(
                sess, "nissan.vq.tcm.ws.adaptation_reset", "start", confirmed=False
            )
        out11 = service_actions.execute_vq_service_action(
            sess, "nissan.vq.tcm.ws.adaptation_reset", "start", confirmed=True
        )
        assert out11["status"] == "completed" and out11["completed"] is True
        assert out11["values"]["reset_level"] == 11
        assert "0x0C" not in out11["values"]["cleared_nvm_blocks"]

        tcm.set_did_bytes(0x1304, b"\x08")  # BRAKE_SW=1 for L12
        out12 = service_actions.execute_vq_service_action(
            sess, "nissan.vq.tcm.ws.factory_init", "start", confirmed=True
        )
        assert out12["status"] == "completed" and out12["completed"] is True
        assert out12["values"]["reset_level"] == 12
        assert "0x0C" in out12["values"]["cleared_nvm_blocks"]

        stop_out = service_actions.execute_vq_service_action(
            sess, "nissan.vq.tcm.ws.adaptation_reset", "stop"
        )
        assert stop_out["status"] == "stopped" and stop_out["completed"] is True
        with pytest.raises(ProtocolError, match="does not support"):
            service_actions.execute_vq_service_action(
                sess, "nissan.vq.tcm.ws.adaptation_reset", "poll"
            )
        with pytest.raises(ProtocolError, match="NissanTcmKlineSession"):
            service_actions.execute_vq_service_action(
                object(), "nissan.vq.tcm.ws.adaptation_reset", "start", confirmed=True
            )


def test_tcm_sid23_memory_read_and_codec_bounds() -> None:
    tcm, _conn, sess = _make_session()
    for i in range(80):
        tcm.sram[0x3FA69D + i] = (i * 3) & 0xFF
    with sess:
        # Flash read of Bosch calibration ASCII @ 0x0602AE.
        assert sess.read_memory_by_address(0x0602AE, 11) == b"149149C3333"
        # Multi-chunk SRAM read > 62 bytes.
        chunked = sess.read_memory_by_address(0x3FA69D, 80)
        assert chunked == bytes((i * 3) & 0xFF for i in range(80))
        # Out-of-bounds memory ranges fail closed before TX.
        for bad_addr in (0x070000, 0x3F97FF, 0x400000):
            with pytest.raises(ProtocolError, match="outside allowed MPC555"):
                sess.read_memory_by_address(bad_addr, 4)

    # Codec validation guards for SID 0x2C and SID 0xAC.
    with pytest.raises(ProtocolError, match="only LID 0xF0"):
        codec_mod.build_tcm_0x2c_define_request([(0x3FA69D, 1)], lid=0xF1)
    with pytest.raises(ProtocolError, match="exceeds 20"):
        codec_mod.build_tcm_0x2c_define_request([(0x3FA69D + i * 2, 1) for i in range(21)])
    with pytest.raises(ProtocolError, match="exceeds 62"):
        codec_mod.build_tcm_0x2c_define_request([(0x3FA69D, 40), (0x3FA700, 23)])
    with pytest.raises(ProtocolError, match="must be in"):
        codec_mod.build_tcm_0xac_define_request([("did", 0x1101)], lid=0x84)
    with pytest.raises(ProtocolError, match="unsupported SID 0xAC entry kind"):
        codec_mod.build_tcm_0xac_define_request([("bad", 0x1101)])
    req_ac = codec_mod.build_tcm_0xac_define_request(
        [("did", 0x1101), ("lid", 0x30), ("addr", 0x003FA69D)]
    )
    assert req_ac == bytes.fromhex("81 02 11 01 01 30 83 00 3F A6 9D")


def test_tcm_diagnostics_delegate_and_live_polling_alignment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ProtocolCapabilities explicitly enables live_polling + fast_poll for TCM K-Line.
    caps = tcm_mod.NissanTcmKlineProtocol.capabilities
    assert caps.live_polling is True
    assert caps.fast_poll is True
    assert caps.read_dtc is True
    assert caps.clear_dtc is True
    assert caps.read_ecu_info is True
    assert caps.read_memory is True
    assert caps.work_support is True

    # On SDK v1.1+ where DiagnosticTargetSpec exposes supports_live_polling,
    # nissan.vq.tcm_kline explicitly sets supports_live_polling=True.
    @dataclass(frozen=True)
    class _V11TargetSpec:
        target_id: str
        name: str
        protocol_id: str
        transport_hint: str = "can"
        protocol_options: dict[str, object] = field(default_factory=dict)
        supports_clear: bool = True
        supports_freeze_frame: bool = False
        supports_live_polling: bool = False
        description: str = ""
        order: int = 100

    monkeypatch.setattr(diagnostics_mod, "DiagnosticTargetSpec", _V11TargetSpec)
    v11_targets = {t.target_id: t for t in diagnostics_mod._build_vq_diagnostic_targets()}
    tcm_v11 = v11_targets["nissan.vq.tcm_kline"]
    assert isinstance(tcm_v11, _V11TargetSpec)
    assert tcm_v11.supports_live_polling is True
    assert tcm_v11.supports_freeze_frame is True

    # VqDiagnosticsProvider.create_provider() returns a TCM delegate with freeze-frame + clear gate.
    prov = diagnostics_mod.VqDiagnosticsProvider()
    assert prov.create_provider(object()) is None

    tcm, _conn, sess = _make_session()
    tcm.active_dtcs = ["P1757"]
    tcm.set_did_bytes(0x1401, b"\x17")
    tcm.set_did_bytes(0x1402, b"\x57")
    tcm.set_did_bytes(0x1403, bytes((60,)))
    tcm.set_did_bytes(0x140A, bytes((0xEC,)))
    tcm.set_did_bytes(0x1501, bytes((0x05,)))

    delegate = prov.create_provider(sess)
    assert delegate is not None
    assert delegate.protocol_id == tcm_mod.NISSAN_TCM_KLINE_PROTOCOL_ID

    @dataclass(frozen=True)
    class _FakeField:
        name: str
        value: float | str
        unit: str = ""

    @dataclass(frozen=True)
    class _FakeSnap:
        protocol_id: str
        dtc_code: str | None = None
        fields: tuple[_FakeField, ...] = ()
        raw_hex: str = ""
        note: str = ""

    import nulz_studio_sdk.diagnostics as sdk_diag

    monkeypatch.setattr(sdk_diag, "FreezeFrameField", _FakeField, raising=False)
    monkeypatch.setattr(sdk_diag, "FreezeFrameSnapshot", _FakeSnap, raising=False)

    with sess:
        assert [d.code for d in delegate.read_dtcs()] == ["P1757"]
        snap = delegate.read_freeze_frame()
        assert isinstance(snap, _FakeSnap)
        assert snap.dtc_code == "P1757"
        by_name = {f.name: (f.value, f.unit) for f in snap.fields}
        assert by_name["Vehicle Speed"] == (60.0, "km/h")
        assert by_name["TC Slip Speed"] == (-40.0, "RPM")
        assert by_name["ATF Pressure Switches (1-6)"] == ("1, 3 (0x05)", "")

        with pytest.raises(ProtocolError, match="confirmed=True"):
            delegate.clear_dtcs(confirmed=False)
        assert delegate.clear_dtcs(confirmed=True) is True
        assert delegate.read_dtcs() == []

        tcm.set_did_bytes(0x1401, b"\x00")
        tcm.set_did_bytes(0x1402, b"\x00")
        empty_snap = delegate.read_freeze_frame()
        assert isinstance(empty_snap, _FakeSnap)
        assert empty_snap.dtc_code is None
        assert "No RE5R05A TCM freeze frame" in empty_snap.note


def test_tcm_stop_requested_and_deadline_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]

    def _clock() -> float:
        return now[0]

    _tcm, conn, sess = _make_session(fast_poll_mode="individual", clock=_clock)
    with sess:
        # Cooperative stop_requested() aborts poll_once(), discover_capabilities(),
        # discover_parameters() (without caching partial state), and read_ecu_info() with 0 TX.
        monkeypatch.setattr(sess, "stop_requested", lambda: True, raising=False)
        assert sess.poll_once().values == {}
        assert sess.discover_capabilities() == codec_mod.TcmDiagnosticCapabilities(
            frozenset(), frozenset()
        )
        assert sess.discover_parameters() == sess.available_parameters()
        assert sess._discovered_parameters is None
        assert sess.read_ecu_info().ecu_id == ""
        assert conn.sent_payloads == []

        # Overall deadline bounds multi-request loops when time advances per request.
        monkeypatch.setattr(sess, "stop_requested", lambda: False, raising=False)
        orig_write = conn.write_bytes

        def _advancing_write(data: bytes, *, strip_echo: bool = True) -> int:
            now[0] += 0.35
            return orig_write(data, strip_echo=strip_echo)

        monkeypatch.setattr(conn, "write_bytes", _advancing_write)
        sess.select_parameters(
            ("tcm:vss_at", "tcm:engine_speed", "tcm:atf_temp_1", "tcm:atf_temp_2")
        )
        sample = sess.poll_once(timeout_s=0.6)
        assert len(sample.values) < 4

        conn.sent_payloads.clear()
        sess.read_ecu_info(timeout_s=0.6)
        sid1a_count = sum(1 for p in conn.sent_payloads if p and p[0] == 0x1A)
        assert 1 <= sid1a_count <= 2


def test_tcm_service_action_check_preconditions_queries_live_tcm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import types

    @dataclass(frozen=True)
    class _FakeChoice:
        value: object
        label: str
        description: str = ""

    @dataclass(frozen=True)
    class _FakeParam:
        name: str
        label: str
        kind: str = "int"
        default: object = None
        min_value: float | None = None
        max_value: float | None = None
        step: float | None = None
        unit: str = ""
        choices: tuple[_FakeChoice, ...] = ()
        required: bool = True
        description: str = ""
        min_length: int | None = None
        max_length: int | None = None

    @dataclass(frozen=True)
    class _FakePrecond:
        precondition_id: str
        label: str
        description: str = ""
        channel_key: str = ""
        min_value: float | None = None
        max_value: float | None = None
        equals: object = None
        blocking: bool = True

    @dataclass(frozen=True)
    class _FakePrecondResult:
        precondition_id: str
        label: str
        passed: bool
        blocking: bool
        detail: str = ""
        observed_value: object = None

    @dataclass(frozen=True)
    class _FakeSpec:
        action_id: str
        name: str
        category: str
        target_id: str
        description: str = ""
        group: str = ""
        exclusive_target: bool = True
        parameters: tuple[_FakeParam, ...] = ()
        preconditions: tuple[_FakePrecond, ...] = ()
        safety_warning: str = ""
        requires_confirmation: bool = False
        commits_nvm: bool = False
        requires_keepalive: bool = False
        supports_update: bool = False
        supports_poll: bool = False
        order: int = 100

    @dataclass(frozen=True)
    class _FakeResult:
        action_id: str
        status: str
        message: str = ""
        values: dict[str, object] = field(default_factory=dict)
        completed: bool = True

    class _FakeProviderBase:
        def check_preconditions(
            self,
            session: object,
            action_id: str,
            *,
            live_values: dict[str, object] | None = None,
        ) -> tuple[_FakePrecondResult, ...]:
            del session, action_id, live_values
            return ()

    fake_sdk = types.SimpleNamespace(
        ServiceActionProvider=_FakeProviderBase,
        ServiceActionResult=_FakeResult,
        ServiceActionSpec=_FakeSpec,
        ServiceActionParamSpec=_FakeParam,
        ServiceActionParamChoice=_FakeChoice,
        ServiceActionPrecondition=_FakePrecond,
        ServiceActionPreconditionResult=_FakePrecondResult,
    )
    monkeypatch.setattr(service_actions.importlib, "import_module", lambda _name: fake_sdk)
    prov = service_actions.build_vq_service_action_provider()
    assert prov is not None

    # Verify catalog channel_keys match TCM live keys.
    tcm_specs = {s.action_id: s for s in prov.actions() if s.target_id == "nissan.vq.tcm_kline"}
    for action_id in ("nissan.vq.tcm.ws.adaptation_reset", "nissan.vq.tcm.ws.factory_init"):
        by_id = {p.precondition_id: p for p in tcm_specs[action_id].preconditions}
        assert by_id["tcm_koeo_rpm_zero"].channel_key == "tcm:engine_speed"
        assert by_id["tcm_vss_zero"].channel_key == "tcm:vehicle_speed"
        assert all(p.blocking is True for p in tcm_specs[action_id].preconditions)

    tcm, conn, sess = _make_session()
    with sess:
        # Moving vehicle / running engine: check_preconditions() queries TCM live and
        # returns blocking failures for all unmet gates regardless of live_values.
        tcm.set_did_bytes(0x1107, bytes((80,)))  # 2560 RPM
        tcm.set_did_bytes(0x113C, bytes((60,)))  # 60 km/h
        tcm.set_did_bytes(0x130A, b"\x84")  # P/N
        tcm.set_did_bytes(0x1306, b"\x40")  # closed throttle
        tcm.set_did_bytes(0x1304, b"\x08")  # brake pressed
        res_bad = {
            r.precondition_id: r
            for r in prov.check_preconditions(
                sess,
                "nissan.vq.tcm.ws.adaptation_reset",
                live_values={"tcm:engine_speed": 0.0, "tcm:vehicle_speed": 0.0},
            )
        }
        assert all(r.blocking is True and r.passed is False for r in res_bad.values())

        # Valid Level 11 state: all 5 pass for adaptation_reset; brake fails for factory_init.
        tcm.set_did_bytes(0x1107, b"\x00")
        tcm.set_did_bytes(0x113C, b"\x00")
        tcm.set_did_bytes(0x130A, b"\x8c")  # R
        tcm.set_did_bytes(0x1306, b"\x80")  # WOT
        tcm.set_did_bytes(0x1304, b"\x00")  # BRAKE_SW=0
        res_l11 = prov.check_preconditions(sess, "nissan.vq.tcm.ws.adaptation_reset")
        assert all(r.blocking is True and r.passed is True for r in res_l11)

        res_l12 = {
            r.precondition_id: r
            for r in prov.check_preconditions(sess, "nissan.vq.tcm.ws.factory_init")
        }
        assert res_l12["tcm_brake_depressed"].passed is False
        assert res_l12["tcm_brake_depressed"].blocking is True

        # Protocol/transport error turns all 5 preconditions into blocking failures.
        conn.raise_transport_next = 1
        res_err = prov.check_preconditions(sess, "nissan.vq.tcm.ws.adaptation_reset")
        assert all(r.blocking is True and r.passed is False for r in res_err)
        assert all("precondition query failed" in r.detail for r in res_err)

    # Wrong session type also returns blocking failures.
    res_wrong = prov.check_preconditions(object(), "nissan.vq.tcm.ws.adaptation_reset")
    assert all(r.blocking is True and r.passed is False for r in res_wrong)


def test_tcm_sid14_toctou_read_order_and_message_disclaimer() -> None:
    tcm, conn, sess = _make_session()
    tcm.set_did_bytes(0x130A, b"\x8c")  # R
    tcm.set_did_bytes(0x1306, b"\x80")  # WOT
    tcm.set_did_bytes(0x1304, b"\x00")  # BRAKE_SW=0

    with sess:
        # Default path: 6 KOEO/stationary DIDs read first, then atomic 0xAC + 0x21 0x81
        # snapshot of (0x130A, 0x1306, 0x1304) immediately before SID 0x14 FF 00.
        sess.read_did_raw(0x1107)  # start comm before recording order
        conn.sent_payloads.clear()
        res = sess.reset_adaptations(level=11, confirmed=True)
        assert "0x54" in res.message and "does not confirm" in res.message
        assert conn.sent_payloads[:6] == [
            b"\x22\x11\x07\x04\x01",
            b"\x22\x11\x01\x04\x01",
            b"\x22\x11\x02\x04\x01",
            b"\x22\x11\x3c\x04\x01",
            b"\x22\x11\x03\x04\x01",
            b"\x22\x11\x04\x04\x01",
        ]
        assert conn.sent_payloads[6:] == [
            b"\xac\x81\x02\x13\x0a\x02\x13\x06\x02\x13\x04",
            b"\x21\x81\x04\x01",
            b"\x14\xff\x00",
        ]

        # When 0xAC is unavailable, falls back to reading 0x130A/0x1306/0x1304 last via 0x22.
        tcm.allow_0xac = False
        sess._0xac_supported = False
        conn.sent_payloads.clear()
        sess.reset_adaptations(level=11, confirmed=True)
        assert conn.sent_payloads[-4:] == [
            b"\x22\x13\x0a\x04\x01",
            b"\x22\x13\x06\x04\x01",
            b"\x22\x13\x04\x04\x01",
            b"\x14\xff\x00",
        ]


def test_tcm_kwp2000_s3_idle_reinit_transport_recovery_and_tester_present() -> None:
    now = [10.0]

    def _clock() -> float:
        return now[0]

    tcm, conn, sess = _make_session(fast_poll_mode="0xac", clock=_clock)
    tcm.set_did_bytes(0x1101, bytes((55,)))

    with sess:
        sess.select_parameters(("tcm:vss_at",))
        assert sess.poll_once().values == {"tcm:vss_at": 55.0}
        assert conn.sent_payloads.count(b"\x81") == 1

        # TesterPresent (SID 0x3E) refreshes S3 timer; 3.0 s idle does NOT re-run Fast-Init.
        now[0] += 3.0
        conn.sent_payloads.clear()
        sess.tester_present(suppress_response=False, timeout_s=0.8)
        assert conn.sent_payloads == [b"\x3e"]
        now[0] += 3.0
        conn.sent_payloads.clear()
        assert sess.poll_once().values == {"tcm:vss_at": 55.0}
        assert conn.sent_payloads == [b"\x21\x81\x04\x01"]

        # NegativeResponseError (ECU alive) keeps _comm_started and 0xAC cache intact.
        tcm.supported_dids.discard(0x1102)
        conn.sent_payloads.clear()
        with pytest.raises(NegativeResponseError):
            sess.read_did_raw(0x1102)
        assert sess._comm_started is True
        assert sess._cached_ac_sig != ()
        tcm.supported_dids.add(0x1102)

        # Idle >= 4.5 s triggers transparent Fast-Init (0x81) and redefines 0xAC cache.
        now[0] += 5.0
        conn.sent_payloads.clear()
        assert sess.poll_once().values == {"tcm:vss_at": 55.0}
        assert conn.sent_payloads[0] == b"\x81"
        assert any(p[0] == 0xAC for p in conn.sent_payloads)

        # Transport drop / timeout invalidates comm state without retrying, then next call recovers.
        conn.drop_next_rx = 1
        conn.sent_payloads.clear()
        with pytest.raises(ProtocolError):
            sess.read_did_raw(0x1101)
        assert sess._comm_started is False
        assert sess._cached_ac_sig == ()
        assert conn.sent_payloads == [b"\x22\x11\x01\x04\x01"]

        conn.sent_payloads.clear()
        assert sess.poll_once().values == {"tcm:vss_at": 55.0}
        assert conn.sent_payloads[0] == b"\x81"
        assert any(p[0] == 0xAC for p in conn.sent_payloads)
