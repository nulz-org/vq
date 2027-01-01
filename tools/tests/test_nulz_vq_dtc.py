"""Offline tests for VQ HR DTC protocols (Nissan NCS CAN, RE5R05A TCM K-Line) and diagnostics."""

from __future__ import annotations

import json
import typing
from typing import TYPE_CHECKING

import pytest
from nulz_studio_sdk import (
    IsoTpTimeoutError,
    NegativeResponseError,
    ProtocolError,
    TransportConfig,
    TransportConnection,
)

from tools.nulz_vq_plugin import data_pack as data_pack_mod
from tools.nulz_vq_plugin import diagnostics as diagnostics_mod
from tools.nulz_vq_plugin import protocols as protocols_mod

if TYPE_CHECKING:
    from pathlib import Path


class _FakeUdsConnection(TransportConnection):
    def __init__(self, handler, *, listen_only: bool = False) -> None:
        super().__init__(TransportConfig(listen_only=listen_only))
        self.uds_handler = handler
        self._open = True

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False


def _make_ncs_session(handler, *, listen_only: bool = False):
    conn = _FakeUdsConnection(handler, listen_only=listen_only)
    sess = protocols_mod.NissanNcsProtocol().create_session(conn)
    uds_calls: list[tuple[int, bytes]] = []

    def _uds_request(
        sid: int,
        data: bytes = b"",
        *,
        timeout_s: float = 1.0,
        pending_timeout_s: float = 5.0,
    ) -> bytes:
        del timeout_s, pending_timeout_s
        uds_calls.append((sid, bytes(data)))
        return bytes(handler(sid, bytes(data)))

    sess.uds_request = _uds_request
    return sess, uds_calls


class _FakeKlineConnection(TransportConnection):
    """In-memory ISO 14230 K-Line responder for RE5R05A TCM tests."""

    def __init__(self, handler, *, listen_only: bool = False) -> None:
        super().__init__(TransportConfig(listen_only=listen_only))
        self._handler = handler
        self._open = True
        self.has_hardware_checksum = False
        self._rx_queue: list[bytes] = []
        self.sent_payloads: list[bytes] = []
        self.fast_init_calls = 0

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    def fast_init(self, request: bytes | None = None, *, timeout_s: float = 1.5) -> bytes | None:
        del timeout_s
        assert request is not None
        self.fast_init_calls += 1
        payload = self._extract_payload(request)
        self.sent_payloads.append(payload)
        resp_payload = self._handler(payload)
        return self._wrap_response(resp_payload)

    def write_bytes(self, data: bytes, *, strip_echo: bool = True) -> int:
        del strip_echo
        payload = self._extract_payload(data)
        self.sent_payloads.append(payload)
        resp_payload = self._handler(payload)
        if resp_payload is not None:
            self._rx_queue.append(self._wrap_response(resp_payload))
        return len(data)

    def read_kline_message(self, *, timeout_s: float = 1.0) -> bytes:
        del timeout_s
        return self._rx_queue.pop(0) if self._rx_queue else b""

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


def test_nissan_ncs_read_and_clear_dtcs_with_kwp_and_uds_fallbacks() -> None:
    neg_resp_err = NegativeResponseError
    protocol_err = ProtocolError

    # 1) Primary Nissan NCS path: 10 C0 -> 17 FF 00 -> P1089 (current) + U1000 (past)
    def _ncs_kwp17(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data == b"\xc0":
            return b"\xc0"
        if sid == 0x17 and data == b"\xff\x00":
            # count=3: P1089 (0xE0 active), U1000 (0x40 confirmed), P0300 (0x20 pending)
            return bytes((3, 0x10, 0x89, 0xE0, 0xD0, 0x00, 0x40, 0x03, 0x00, 0x20))
        if sid == 0x14 and data == b"\xff\x00":
            return b"\xff\x00"
        raise neg_resp_err(sid, 0x11)

    sess, uds_calls = _make_ncs_session(_ncs_kwp17)
    with sess:
        dtcs = sess.read_dtcs()
        assert [(d.code, d.status) for d in dtcs] == [
            ("P1089", "active"),
            ("U1000", "confirmed"),
            ("P0300", "pending"),
        ]
        assert (0x10, b"\xc0") in uds_calls
        assert sess.clear_dtcs() is True
    # Closing an extended 0xC0 session restores default session 0x81 best-effort.
    assert (0x10, b"\x81") in uds_calls
    # Direct unit checks for KWP2000 statusOfDTC decoding (bits 7..5 + UDS low-bit fallback).
    decode_st = protocols_mod._decode_kwp_dtc_status_label
    assert decode_st(0xE0) == "active"
    assert decode_st(0x60) == "active"
    assert decode_st(0xC0) == "confirmed"
    assert decode_st(0x40) == "confirmed"
    assert decode_st(0x80) == "confirmed"
    assert decode_st(0x20) == "pending"
    assert decode_st(0x08) == "confirmed"
    assert decode_st(0x04) == "pending"
    assert decode_st(0x01) == "active"
    assert decode_st(0x00) == "stored"

    # 2) Fallback 0x17 NRC 0x13 (incorrectMessageLength) -> 0x18 00 FF 00;
    #    Clear 14 FF 00 NRC 0x13 -> 14 FF FF FF
    def _ncs_kwp18(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            raise neg_resp_err(sid, 0x12)
        if sid == 0x17:
            raise neg_resp_err(sid, 0x13)
        if sid == 0x18 and data == b"\x00\xff\x00":
            return bytes((1, 0x51, 0x30, 0xE0))  # C1130
        if sid == 0x14 and data == b"\xff\x00":
            raise neg_resp_err(sid, 0x13)
        if sid == 0x14 and data == b"\xff\xff\xff":
            return b""
        raise neg_resp_err(sid, 0x11)

    sess2, uds_calls2 = _make_ncs_session(_ncs_kwp18)
    with sess2:
        dtcs2 = sess2.read_dtcs()
        assert [d.code for d in dtcs2] == ["C1130"]
        assert sess2.clear_dtcs() is True
        assert (0x14, b"\xff\xff\xff") in uds_calls2

    # 3) Fallback 0x17 (NRC 0x31) + 0x18 0x00 (NRC 0x12) -> 0x18 0x02 FF 00
    def _ncs_kwp18_mask02(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            raise neg_resp_err(sid, 0x12)
        if sid == 0x17:
            raise neg_resp_err(sid, 0x31)
        if sid == 0x18 and data == b"\x00\xff\x00":
            raise neg_resp_err(sid, 0x12)
        if sid == 0x18 and data == b"\x02\xff\x00":
            return bytes((1, 0x10, 0x92, 0x60))  # P1092
        raise neg_resp_err(sid, 0x11)

    sess_m2, _ = _make_ncs_session(_ncs_kwp18_mask02)
    with sess_m2:
        dtcs_m2 = sess_m2.read_dtcs()
        assert [(d.code, d.status) for d in dtcs_m2] == [("P1092", "active")]

    # 4) Fallback 0x17 (NRC 0x31) + 0x18 (NRC 0x11) -> UDS 0x19 0x02 0xFF (no redundant 0x18 0x02)
    def _ncs_uds19(sid: int, data: bytes) -> bytes:
        if sid == 0x17:
            raise neg_resp_err(sid, 0x31)
        if sid in (0x10, 0x18):
            raise neg_resp_err(sid, 0x11)
        if sid == 0x19 and data[:1] == b"\x02":
            return bytes((0x02, 0xFF, 0x90, 0x15, 0x00, 0x08))  # B1015
        raise neg_resp_err(sid, 0x11)

    sess3, uds_calls3 = _make_ncs_session(_ncs_uds19)
    with sess3:
        dtcs3 = sess3.read_dtcs()
        assert [d.code for d in dtcs3] == ["B1015"]
        assert (0x18, b"\x02\xff\x00") not in uds_calls3

    # 5) Listen-only must block both read_dtcs and clear_dtcs
    lo_sess, _ = _make_ncs_session(_ncs_kwp17, listen_only=True)
    with lo_sess:
        with pytest.raises(protocol_err, match="listen-only"):
            lo_sess.read_dtcs()
        with pytest.raises(protocol_err, match="listen-only"):
            lo_sess.clear_dtcs()


def test_nissan_tcm_kline_session_read_clear_and_ecu_info() -> None:
    protocol_err = ProtocolError

    def _tcm_handler(payload: bytes) -> bytes:
        exact = {
            # count=2: P1757 (0x1757, confirmed), P1715 (0x1715, pending)
            b"\x18\x00\xff\x00": bytes((0x58, 2, 0x17, 0x57, 0xE0, 0x17, 0x15, 0x20)),
            b"\x14\xff\x00": b"\x54\xff\x00",
            b"\x1a\x80": b"\x5a\x8031036-JK00A",
            b"\x1a\x84": b"\x5a\x84CAL-JK00A",
        }
        if payload in exact:
            return exact[payload]
        sid = payload[0]
        if sid == 0x81:
            return bytes((0xC1, 0xEF, 0x8F))
        if sid == 0x10:
            return bytes((0x50, payload[1]))
        if sid == 0x82:
            return b"\xc2"
        return bytes((0x7F, sid, 0x11))

    conn = _FakeKlineConnection(_tcm_handler)
    sess = protocols_mod.NissanTcmKlineProtocol().create_session(conn)
    with sess:
        dtcs = sess.read_dtcs()
        assert [(d.code, d.status) for d in dtcs] == [("P1757", "active"), ("P1715", "pending")]
        sample = sess.poll_once()
        assert sample.protocol_id == protocols_mod.NISSAN_TCM_KLINE_PROTOCOL_ID
        assert sample.values == {}
        info = sess.read_ecu_info()
        assert info.part_number == "31036-JK00A"
        assert info.extra.get("cal_id") == "CAL-JK00A"
        assert sess.clear_dtcs() is True
    assert conn.fast_init_calls == 1
    assert b"\x10\x81" not in conn.sent_payloads
    assert b"\x82" in conn.sent_payloads

    # Fallback 0x18 0x00 (NRC 0x12) -> 0x18 0x02 FF 00
    def _tcm_mask02_handler(payload: bytes) -> bytes:
        sid = payload[0]
        if sid == 0x81:
            return bytes((0xC1, 0xEF, 0x8F))
        if sid == 0x18 and payload == b"\x18\x00\xff\x00":
            return bytes((0x7F, 0x18, 0x12))
        if sid == 0x18 and payload == b"\x18\x02\xff\x00":
            return bytes((0x58, 1, 0x17, 0x52, 0xE0))  # P1752
        if sid == 0x82:
            return b"\xc2"
        return bytes((0x7F, sid, 0x11))

    conn_m2 = _FakeKlineConnection(_tcm_mask02_handler)
    with protocols_mod.NissanTcmKlineProtocol().create_session(conn_m2) as sess_m2:
        assert [d.code for d in sess_m2.read_dtcs()] == ["P1752"]

    # Fallback 0x18 NRC 0x11 -> 0x17 FF 00 and 14 FF 00 NRC 0x13 -> 14 FF FF FF
    def _tcm_fallback_handler(payload: bytes) -> bytes:
        exact = {
            b"\x17\xff\x00": bytes((0x57, 1, 0xD0, 0x00, 0xE0)),  # U1000
            b"\x14\xff\x00": bytes((0x7F, 0x14, 0x13)),
            b"\x14\xff\xff\xff": b"\x54",
        }
        if payload in exact:
            return exact[payload]
        sid = payload[0]
        by_sid = {
            0x81: bytes((0xC1, 0xEF, 0x8F)),
            0x10: bytes((0x7F, 0x10, 0x11)),
            0x18: bytes((0x7F, 0x18, 0x11)),
            0x82: b"\xc2",
        }
        return by_sid.get(sid, bytes((0x7F, sid, 0x11)))

    conn2 = _FakeKlineConnection(_tcm_fallback_handler)
    with protocols_mod.NissanTcmKlineProtocol().create_session(conn2) as sess2:
        assert [d.code for d in sess2.read_dtcs()] == ["U1000"]
        assert sess2.clear_dtcs() is True
    # NRC 0x11 on SID 0x18 must fall back straight to 0x17 without retrying 0x18 0x02.
    assert b"\x18\x02\xff\x00" not in conn2.sent_payloads

    # Unreachable TCM must fail fast in read_ecu_info() (single start_communication, not 4x loop).
    silent_conn = _FakeKlineConnection(lambda _p: b"")
    with protocols_mod.NissanTcmKlineProtocol().create_session(
        silent_conn, timeout_s=0.05
    ) as silent_sess:
        silent_sess._idle_before_init_s = 0.0
        with pytest.raises(protocol_err):
            silent_sess.read_ecu_info(timeout_s=0.05)
    assert silent_conn.fast_init_calls == 2  # 1 start_communication(attempts=2), not 8

    # Listen-only and missing config must fail closed on K-Line reads and clears.
    lo_conn = _FakeKlineConnection(_tcm_handler, listen_only=True)
    with protocols_mod.NissanTcmKlineProtocol().create_session(lo_conn) as lo_sess:
        with pytest.raises(protocol_err, match="listen-only"):
            lo_sess.read_dtcs()
        with pytest.raises(protocol_err, match="listen-only"):
            lo_sess.clear_dtcs()
    no_cfg_conn = _FakeKlineConnection(_tcm_handler)
    no_cfg_conn.__dict__["config"] = None
    with (
        protocols_mod.NissanTcmKlineProtocol().create_session(no_cfg_conn) as no_cfg_sess,
        pytest.raises(protocol_err, match="listen-only"),
    ):
        no_cfg_sess.read_dtcs()


def test_vq_diagnostics_provider_declares_all_vq_hr_targets_and_descriptions() -> None:
    # Type annotations in diagnostics.py must resolve cleanly.
    assert typing.get_type_hints(diagnostics_mod._build_vq_diagnostic_targets)
    prov = diagnostics_mod.VqDiagnosticsProvider()

    targets = tuple(prov.diagnostic_targets())
    by_id = {t.target_id: t for t in targets}
    assert len(by_id) == len(targets) == 27
    assert "nissan.vq.srs" not in by_id
    assert by_id["nissan.vq.ecm"].protocol_id == protocols_mod.NISSAN_NCS_PROTOCOL_ID
    assert by_id["nissan.vq.ecm"].protocol_options == {"tx_id": 0x7E0, "rx_id": 0x7E8}
    assert by_id["nissan.vq.ecm"].supports_freeze_frame is False
    assert by_id["nissan.vq.tcm_can"].protocol_id == protocols_mod.NISSAN_CHASSIS_CAN_PROTOCOL_ID
    assert by_id["nissan.vq.tcm_can"].protocol_options["tx_id"] == 0x7E1
    assert by_id["nissan.vq.tcm_can"].protocol_options["rx_id"] == 0x7E9
    assert by_id["nissan.vq.awd"].protocol_id == protocols_mod.NISSAN_CHASSIS_CAN_PROTOCOL_ID
    assert by_id["nissan.vq.awd"].protocol_options["tx_id"] == 0x748
    assert by_id["nissan.vq.awd"].protocol_options["rx_id"] == 0x768
    assert by_id["nissan.vq.abs"].protocol_id == protocols_mod.NISSAN_CHASSIS_CAN_PROTOCOL_ID
    assert by_id["nissan.vq.abs"].protocol_options["tx_id"] == 0x740
    assert by_id["nissan.vq.abs"].protocol_options["rx_id"] == 0x760
    assert by_id["nissan.vq.meter"].protocol_id == protocols_mod.NISSAN_NCS_PROTOCOL_ID
    assert by_id["nissan.vq.meter"].protocol_options == {"tx_id": 0x743, "rx_id": 0x763}
    assert by_id["nissan.vq.meter"].order == 35
    assert by_id["nissan.vq.meter_early"].protocol_id == protocols_mod.NISSAN_NCS_PROTOCOL_ID
    assert by_id["nissan.vq.meter_early"].transport_hint == "can"
    assert by_id["nissan.vq.meter_early"].protocol_options == {"tx_id": 0x75B, "rx_id": 0x77B}
    assert by_id["nissan.vq.meter_early"].supports_clear is True
    assert by_id["nissan.vq.meter_early"].supports_freeze_frame is False
    assert by_id["nissan.vq.meter_early"].order == 36
    assert by_id["nissan.vq.bcm"].protocol_options == {"tx_id": 0x745, "rx_id": 0x765}
    assert by_id["nissan.vq.ipdm"].protocol_options == {"tx_id": 0x74D, "rx_id": 0x76D}
    assert by_id["nissan.vq.tcm_kline"].protocol_id == protocols_mod.NISSAN_TCM_KLINE_PROTOCOL_ID
    assert by_id["nissan.vq.tcm_kline"].transport_hint == "kline"
    assert by_id["nissan.vq.tcm_kline"].supports_freeze_frame is True
    assert by_id["nissan.vq.tcm_kline"].protocol_options["target_addr"] == 0x18
    assert (
        by_id["nissan.vq.awd_kline"].protocol_id == protocols_mod.NISSAN_CHASSIS_KLINE_PROTOCOL_ID
    )
    assert by_id["nissan.vq.awd_kline"].protocol_options["target_addr"] == 0x22
    assert (
        by_id["nissan.vq.abs_kline"].protocol_id == protocols_mod.NISSAN_CHASSIS_KLINE_PROTOCOL_ID
    )
    assert by_id["nissan.vq.abs_kline"].protocol_options["target_addr"] == 0x28
    assert by_id["nissan.vq.4was_main"].protocol_options["tx_id"] == 0x753
    assert by_id["nissan.vq.4was_front"].protocol_options["tx_id"] == 0x701
    assert by_id["nissan.vq.eps"].protocol_options["tx_id"] == 0x742

    descs = prov.dtc_descriptions()
    assert descs["P1089"] == "VVEL Position Sensor Circuit Bank 1"
    assert descs["P1092"] == "VVEL Position Sensor Circuit Bank 2"
    assert descs["P1757"] == "Front Brake Solenoid Valve Circuit (RE5R05A)"
    assert descs["P1759"] == "Front Brake Solenoid Valve Function (RE5R05A)"
    assert descs["B2013"] == "ID Discord BCM - Steering Lock"
    for code in ("P1148", "P1610", "C1130", "B260F", "U1000"):
        desc = descs.get(code)
        assert desc is not None and desc
    # Global Plugin API v1.0 flat map omits generic SAE OBD-II codes already in
    # Studio's built-in catalog so Nissan-specific wording (e.g. TPS Sensor 2/1
    # on P0122/P0222) does not override non-Nissan vehicles globally.
    from tools.nulz_vq_plugin.dtc_catalog import STUDIO_BUILTIN_GENERIC_SAE_CODES

    assert set(descs).isdisjoint(STUDIO_BUILTIN_GENERIC_SAE_CODES)
    # Target-scoped catalog resolves cross-module code collisions cleanly and
    # retains all 306/306 exact Nissan ECM descriptions (including P0122/P0222).
    ecm_descs = prov.dtc_descriptions_for_target("nissan.vq.ecm")
    tcm_can_descs = prov.dtc_descriptions_for_target("nissan.vq.tcm_can")
    tcm_kl_descs = prov.dtc_descriptions_for_target("nissan.vq.tcm_kline")
    assert ecm_descs["P0605"] != tcm_can_descs["P0605"]
    assert tcm_can_descs["P1815"] != tcm_kl_descs["P1815"]
    assert ecm_descs["P0122"] != ecm_descs["P0222"]
    assert prov.dtc_descriptions_for_target("nissan.vq.unknown") == {}
    # Every unique ECM DTC present across all 34 canonical layouts must be covered.
    import csv
    from pathlib import Path

    rom_dtc_csv = (
        Path(__file__).resolve().parents[2]
        / "refs"
        / "diagnostics"
        / "rom-dtc"
        / "rom_dtc_descriptors.csv"
    )
    with rom_dtc_csv.open(newline="", encoding="utf-8") as handle:
        rom_codes = {row["code"] for row in csv.DictReader(handle)}
    assert len(rom_codes) == 306
    missing_ecm = sorted(rom_codes - set(ecm_descs))
    missing_v1_combined = sorted(rom_codes - (set(descs) | STUDIO_BUILTIN_GENERIC_SAE_CODES))
    assert not missing_ecm, f"missing ECM DTC descriptions: {missing_ecm}"
    assert not missing_v1_combined, f"missing v1.0 combined DTC coverage: {missing_v1_combined}"
    # Human-readable module names must not clutter the UI with raw hex CAN/K-Line addresses,
    # and every declared diagnostic target must have a non-empty target-scoped DTC table.
    for tgt in targets:
        assert "0x" not in tgt.name
        assert prov.dtc_descriptions_for_target(tgt.target_id), (
            f"empty DTC catalog for target {tgt.target_id}"
        )


def test_early_v36_combination_meter_target_addressing_dtcs_and_session(tmp_path: Path) -> None:
    prov = diagnostics_mod.VqDiagnosticsProvider()
    by_id = {t.target_id: t for t in prov.diagnostic_targets()}
    assert diagnostics_mod.VQ_METER_CAN_TARGET_ID == "nissan.vq.meter"
    assert diagnostics_mod.VQ_METER_EARLY_CAN_TARGET_ID == "nissan.vq.meter_early"

    meter_later = by_id[diagnostics_mod.VQ_METER_CAN_TARGET_ID]
    meter_early = by_id[diagnostics_mod.VQ_METER_EARLY_CAN_TARGET_ID]
    assert meter_later.protocol_options == {"tx_id": 0x743, "rx_id": 0x763}
    assert meter_early.protocol_options == {"tx_id": 0x75B, "rx_id": 0x77B}

    # Early V36 Combination Meter shares the full target-scoped Combination Meter DTC catalog
    # covering all CONSULT-III Plus family_id=3 ev=102/330/357 codes (and case-insensitive lookup).
    later_dtcs = prov.dtc_descriptions_for_target("nissan.vq.meter")
    early_dtcs = prov.dtc_descriptions_for_target("nissan.vq.meter_early")
    assert early_dtcs == later_dtcs
    assert prov.dtc_descriptions_for_target(" NISSAN.VQ.METER_EARLY ") == later_dtcs
    assert diagnostics_mod.NISSAN_VQ_DTC_DESCRIPTIONS_BY_TARGET["nissan.vq.meter_early"] == (
        later_dtcs
    )
    for code in ("B2201", "B2202", "B2205", "B2267", "B2268", "B2321", "B2322", "U1000", "U1010"):
        assert code in early_dtcs, f"missing C3P early-V36 meter DTC {code}"
    assert early_dtcs["U1000"] == "CAN Communication Circuit (Meter)"

    # Explicit target entries in a custom data pack override the default alias cleanly.
    custom_catalog = tmp_path / "vq-dtc-catalog.json"
    custom_catalog.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "flat_priority_order": ["nissan.vq.meter", "nissan.vq.meter_early"],
                "targets": {
                    "nissan.vq.meter": {"U1000": "Later Meter CAN"},
                    "nissan.vq.meter_early": {"U1000": "Early V36 Meter CAN"},
                },
            }
        ),
        encoding="utf-8",
    )
    custom_pack = data_pack_mod.VqDataPack(
        pack_id="custom.meter",
        version="1.0",
        dtc_catalog_path=custom_catalog,
        source_dir=tmp_path,
    )
    custom_prov = diagnostics_mod.VqDiagnosticsProvider(data_pack=custom_pack)
    assert custom_prov.dtc_descriptions_for_target("nissan.vq.meter")["U1000"] == "Later Meter CAN"
    assert (
        custom_prov.dtc_descriptions_for_target("nissan.vq.meter_early")["U1000"]
        == "Early V36 Meter CAN"
    )

    # Session created from nissan.vq.meter_early targets 0x75B -> 0x77B and handles field-verified
    # 27760-JK100 10 C0 / 21 83 ("JK100") / 17 FF 00 DTC read / 14 FF FF body DTC clear.
    payload_2183 = bytes.fromhex("4A4B31303010420517000000000000000000000000000080")

    def _jk100_meter_handler(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\xc0", b"\x81"):
            return data
        if sid == 0x21 and data == b"\x83":
            return b"\x83" + payload_2183
        if sid == 0x17 and data == b"\xff\x00":
            # count=2: B2205 (0xA205, active) + U1000 (0xD000, confirmed)
            return bytes((2, 0xA2, 0x05, 0xE0, 0xD0, 0x00, 0x40))
        if sid == 0x14 and data == b"\xff\x00":
            raise NegativeResponseError(0x14, 0x12)
        if sid == 0x14 and data == b"\xff\xff":
            return b"\xff\xff"
        if sid == 0x21 and data in (b"\x10", b"\x81"):
            raise NegativeResponseError(0x21, 0x12)
        raise NegativeResponseError(sid, 0x11)

    conn = _FakeUdsConnection(_jk100_meter_handler)
    sess = protocols_mod.NissanNcsProtocol().create_session(
        conn, **dict(meter_early.protocol_options)
    )
    assert sess.tx_id == 0x75B
    assert sess.rx_id == 0x77B
    calls: list[tuple[int, bytes]] = []

    def _early_uds_request(
        sid: int,
        data: bytes = b"",
        *,
        timeout_s: float = 1.0,
        pending_timeout_s: float = 5.0,
    ) -> bytes:
        del timeout_s, pending_timeout_s
        calls.append((sid, bytes(data)))
        return _jk100_meter_handler(sid, bytes(data))

    sess.uds_request = _early_uds_request
    with sess:
        info = sess.read_ecu_info()
        assert info.ecu_id == "JK100"
        assert info.part_number == "JK100"
        assert info.extra["ecu_id_2183_hex"] == payload_2183.hex().upper()
        dtcs = sess.read_dtcs()
        assert [(d.code, d.status) for d in dtcs] == [
            ("B2205", "active"),
            ("U1000", "confirmed"),
        ]
        assert all(d.code in early_dtcs for d in dtcs)
        assert sess.clear_dtcs() is True
    assert (0x10, b"\xc0") in calls
    assert (0x21, b"\x83") in calls
    assert (0x14, b"\xff\xff") in calls

    # Absent 0x743/0x763 meter target on early V36 fails fast on the first 10 C0 ISO-TP timeout.
    silent_calls: list[tuple[int, bytes]] = []

    def _silent_handler(sid: int, data: bytes) -> bytes:
        del sid, data
        raise IsoTpTimeoutError("no response on 0x743/0x763")

    silent_conn = _FakeUdsConnection(_silent_handler)
    silent_sess = protocols_mod.NissanNcsProtocol().create_session(
        silent_conn, **dict(meter_later.protocol_options)
    )
    assert silent_sess.tx_id == 0x743
    assert silent_sess.rx_id == 0x763

    def _silent_uds_request(
        sid: int,
        data: bytes = b"",
        *,
        timeout_s: float = 1.0,
        pending_timeout_s: float = 5.0,
    ) -> bytes:
        del timeout_s, pending_timeout_s
        silent_calls.append((sid, bytes(data)))
        return _silent_handler(sid, bytes(data))

    silent_sess.uds_request = _silent_uds_request
    with silent_sess, pytest.raises(IsoTpTimeoutError):
        silent_sess.read_dtcs()
    assert silent_calls == [(0x10, b"\xc0")]


def test_nissan_ncs_clear_dtcs_falls_back_to_engineering_session_on_nrc22() -> None:
    neg_resp_err = NegativeResponseError
    protocol_err = ProtocolError

    # Simulate bench ECM with NATS locked:
    # - 0x10 0xC0 -> 0x14 FF 00 rejects with NRC 0x22
    # - 0x10 0xFB -> 0x14 FF 00 succeeds (matching JK08A 0x0C7A78 / 1ME3B 0x127C08)
    # - SID 0x17 is only permitted in 0xC0 (flags 0x0100 in CAN App table), NOT in 0xFB
    active_session = [0x81]

    def _bench_nats_locked_ecm(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\x81", b"\xc0", b"\xfb"):
            active_session[0] = data[0]
            return data
        if sid == 0x14 and data == b"\xff\x00":
            if active_session[0] == 0xFB:
                return b"\xff\x00"
            raise neg_resp_err(0x14, 0x22)
        if sid == 0x17 and data == b"\xff\x00":
            if active_session[0] != 0xC0:
                raise neg_resp_err(0x17, 0x7F)
            return b"\x00"
        raise neg_resp_err(sid, 0x11)

    sess, uds_calls = _make_ncs_session(_bench_nats_locked_ecm)
    with sess:
        assert sess.clear_dtcs() is True
        # Session must have been restored to 0xC0 so subsequent SID 0x17 succeeds.
        assert active_session[0] == 0xC0
        assert sess.read_dtcs() == []
    assert (0x10, b"\xc0") in uds_calls
    assert (0x10, b"\xfb") in uds_calls
    assert uds_calls.count((0x10, b"\xc0")) == 2
    assert uds_calls.count((0x14, b"\xff\x00")) == 2
    assert (0x10, b"\x81") in uds_calls

    # If the 0x14 retry fails inside 0xFB (e.g. NRC 0x21 busy), session must still restore to 0xC0.
    active_session[0] = 0x81

    def _bench_ecm_busy_in_fb(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\x81", b"\xc0", b"\xfb"):
            active_session[0] = data[0]
            return data
        if sid == 0x14 and data == b"\xff\x00":
            if active_session[0] == 0xFB:
                raise neg_resp_err(0x14, 0x21)
            raise neg_resp_err(0x14, 0x22)
        raise neg_resp_err(sid, 0x11)

    sess_busy, _ = _make_ncs_session(_bench_ecm_busy_in_fb)
    with sess_busy:
        with pytest.raises(neg_resp_err) as exc_busy:
            sess_busy.clear_dtcs()
        assert exc_busy.value.sid == 0x14
        assert exc_busy.value.nrc == 0x21
        assert active_session[0] == 0xC0

    # If a non-ECM module rejects or silently times out on 0x10 0xFB, propagate original NRC 0x22.
    for fb_err in (neg_resp_err(0x10, 0x12), protocol_err("ISO-TP timeout")):

        def _non_ecm_rejects_fb(sid: int, data: bytes, err=fb_err) -> bytes:
            if sid == 0x10 and data == b"\xc0":
                return b"\xc0"
            if sid == 0x10 and data == b"\xfb":
                raise err
            if sid == 0x14:
                raise neg_resp_err(0x14, 0x22)
            raise neg_resp_err(sid, 0x11)

        sess2, _ = _make_ncs_session(_non_ecm_rejects_fb)
        with sess2:
            with pytest.raises(neg_resp_err) as exc_info:
                sess2.clear_dtcs()
            assert exc_info.value.sid == 0x14
            assert exc_info.value.nrc == 0x22


def test_nissan_ncs_clear_dtcs_falls_back_to_kwp_ffff_and_uds_ffffff() -> None:
    neg_resp_err = NegativeResponseError

    # 1) V36 body module (BCM 0x745 / IPDM E/R 0x74D): 14 FF 00 -> NRC 0x12, 14 FF FF -> 0x54
    def _bcm_ipdm_kwp_all_groups(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\x81", b"\xc0"):
            return data
        if sid == 0x14 and data == b"\xff\x00":
            raise neg_resp_err(0x14, 0x12)
        if sid == 0x14 and data == b"\xff\xff":
            return b"\xff\xff"
        raise neg_resp_err(sid, 0x11)

    sess_bcm, calls_bcm = _make_ncs_session(_bcm_ipdm_kwp_all_groups)
    with sess_bcm:
        assert sess_bcm.clear_dtcs() is True
    clear_calls_bcm = [c for c in calls_bcm if c[0] == 0x14]
    assert clear_calls_bcm == [(0x14, b"\xff\x00"), (0x14, b"\xff\xff")]

    # 2) NRC 0x12 on 14 FF 00 and NRC 0x12/0x13/0x31 on 14 FF FF -> UDS 14 FF FF FF -> 0x54
    for second_nrc in (0x12, 0x13, 0x31):

        def _uds_after_kwp_ffff(sid: int, data: bytes, nrc2: int = second_nrc) -> bytes:
            if sid == 0x10 and data in (b"\x81", b"\xc0"):
                return data
            if sid == 0x14 and data == b"\xff\x00":
                raise neg_resp_err(0x14, 0x12)
            if sid == 0x14 and data == b"\xff\xff":
                raise neg_resp_err(0x14, nrc2)
            if sid == 0x14 and data == b"\xff\xff\xff":
                return b""
            raise neg_resp_err(sid, 0x11)

        sess_uds, calls_uds = _make_ncs_session(_uds_after_kwp_ffff)
        with sess_uds:
            assert sess_uds.clear_dtcs() is True
        clear_calls_uds = [c for c in calls_uds if c[0] == 0x14]
        assert clear_calls_uds == [
            (0x14, b"\xff\x00"),
            (0x14, b"\xff\xff"),
            (0x14, b"\xff\xff\xff"),
        ]

    # 3) NRC 0x31 on 14 FF 00 tries KWP2000 14 FF FF before UDS 14 FF FF FF
    def _nrc31_to_kwp_ffff(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\x81", b"\xc0"):
            return data
        if sid == 0x14 and data == b"\xff\x00":
            raise neg_resp_err(0x14, 0x31)
        if sid == 0x14 and data == b"\xff\xff":
            return b""
        raise neg_resp_err(sid, 0x11)

    sess_31, calls_31 = _make_ncs_session(_nrc31_to_kwp_ffff)
    with sess_31:
        assert sess_31.clear_dtcs() is True
    assert [c for c in calls_31 if c[0] == 0x14] == [(0x14, b"\xff\x00"), (0x14, b"\xff\xff")]

    # 4) NRC 0x13 (length error) on 14 FF 00 skips 2-byte 14 FF FF straight to 3-byte 14 FF FF FF
    def _nrc13_direct_uds(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\x81", b"\xc0"):
            return data
        if sid == 0x14 and data == b"\xff\x00":
            raise neg_resp_err(0x14, 0x13)
        if sid == 0x14 and data == b"\xff\xff\xff":
            return b""
        raise neg_resp_err(sid, 0x11)

    sess_13, calls_13 = _make_ncs_session(_nrc13_direct_uds)
    with sess_13:
        assert sess_13.clear_dtcs() is True
    assert [c for c in calls_13 if c[0] == 0x14] == [(0x14, b"\xff\x00"), (0x14, b"\xff\xff\xff")]

    # 5) Non-group NRC (e.g. 0x22 conditionsNotCorrect) on 14 FF FF stops immediately
    #    without sending 14 FF FF FF or ECM-only engineering session 0x10 0xFB.
    def _bcm_nrc22_on_ffff(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\x81", b"\xc0"):
            return data
        if sid == 0x14 and data == b"\xff\x00":
            raise neg_resp_err(0x14, 0x12)
        if sid == 0x14 and data == b"\xff\xff":
            raise neg_resp_err(0x14, 0x22)
        raise neg_resp_err(sid, 0x11)

    sess_stop, calls_stop = _make_ncs_session(_bcm_nrc22_on_ffff)
    with sess_stop:
        with pytest.raises(neg_resp_err) as exc_stop:
            sess_stop.clear_dtcs()
        assert exc_stop.value.sid == 0x14
        assert exc_stop.value.nrc == 0x22
    assert [c for c in calls_stop if c[0] == 0x14] == [(0x14, b"\xff\x00"), (0x14, b"\xff\xff")]
    assert (0x10, b"\xfb") not in calls_stop

    # 6) Explicit 0xFFFF skips duplicate 14 FF FF and falls back to 14 FF FF FF;
    #    explicit narrow group (e.g. 0x4000) does not widen to allGroups.
    def _explicit_group_handler(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\x81", b"\xc0"):
            return data
        if sid == 0x14 and data in (b"\xff\xff", b"\x40\x00"):
            raise neg_resp_err(0x14, 0x12)
        if sid == 0x14 and data == b"\xff\xff\xff":
            return b""
        raise neg_resp_err(sid, 0x11)

    sess_exp, calls_exp = _make_ncs_session(_explicit_group_handler)
    with sess_exp:
        assert sess_exp.clear_dtcs(group_of_dtc=0xFFFF) is True
        with pytest.raises(neg_resp_err) as exc_narrow:
            sess_exp.clear_dtcs(group_of_dtc=0x4000)
        assert exc_narrow.value.nrc == 0x12
    assert [c for c in calls_exp if c[0] == 0x14] == [
        (0x14, b"\xff\xff"),
        (0x14, b"\xff\xff\xff"),
        (0x14, b"\x40\x00"),
    ]


def test_parse_dtc_catalog_accepts_frozen_mapping_proxy() -> None:
    """parse_dtc_catalog accepts MappingProxyType inputs matching its Mapping annotation."""
    import types

    from tools.nulz_vq_plugin.dtc_catalog import parse_dtc_catalog

    doc = types.MappingProxyType(
        {
            "schema_version": 1,
            "targets": types.MappingProxyType(
                {"ecm": types.MappingProxyType({"P1234": "Test Fault"})}
            ),
            "flat_priority_order": ["ecm"],
            "extra_flat_descriptions": types.MappingProxyType({}),
        }
    )
    by_target, flat = parse_dtc_catalog(doc)
    assert by_target["ecm"]["P1234"] == "Test Fault"
    assert flat["P1234"] == "Test Fault"
