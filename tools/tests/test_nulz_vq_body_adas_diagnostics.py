"""Unit tests for V36/FM body, comfort, lighting, and ADAS ECU diagnostics (#366).

Covers:
- Registration of all 13 new body/comfort/lighting/ADAS targets (26 total; SRS 0x752 excluded).
- Target-scoped C3P DTC catalogs, hygiene invariants, and cross-module collision isolation.
- Field-verified V36 ``21 83`` ECU ID resolution on both ``NissanChassisCanSession`` and
  ``NissanNcsSession`` (without sending ``21 81`` / ``1A 80`` when ``21 83`` succeeds).
- Fail-fast absent-module handling for trim-dependent optional ECUs (CAN and K-Line).
- C3P-verified SID ``0x22`` live polling (HVAC, TPMS incl. 16B ``0x1510`` sensor IDs, Auto
  Drive Pos, I-Key, AFS, K-Line Head Lamp Levelizer, Sonar) and NRC caching.
- Fail-closed capability-bitmap-gated Service Actions across HVAC, TPMS, Auto Drive Pos,
  Intelligent Key, AFS (SpecA/SpecB dual routing), and K-Line Head Lamp Levelizer (``30 01``
  and one-shot ``3B 01 02 00 55``), plus negative security tests excluding NATS/key/ESCL/VIN/SRS.
- Self-contained plugin ZIP packaging and ``nulz_studio_sdk.verify_plugin_contract`` v1.5.
"""

from __future__ import annotations

import struct
import tomllib
import types
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
from nulz_studio_sdk import (
    IsoTpTimeoutError,
    NegativeResponseError,
    ProtocolError,
    ServiceActionRegistry,
    ServiceActionRunner,
    TransportConfig,
    TransportConnection,
    verify_plugin_contract,
)

from tools.ci import release_version
from tools.nulz_vq_plugin import (
    build_plugin_zip,
    diagnostics,
    protocols,
    protocols_body_dids,
    protocols_chassis_can,
    protocols_chassis_kline,
    service_actions,
    service_actions_body,
)
from tools.nulz_vq_plugin import plugin as plugin_mod
from tools.nulz_vq_plugin.kwp2000_kline import KwpKlineTimeoutError, _encode_kwp2000_frame

if TYPE_CHECKING:
    from collections.abc import Callable


# ---------------------------------------------------------------------------
# Fake transports (CAN ISO-TP + K-Line ISO 14230)
# ---------------------------------------------------------------------------


def _make_can_session(
    handler: Callable[[int, bytes], bytes],
    *,
    module_profile: str,
    target_id: str | None = None,
    tx_id: int | None = None,
    rx_id: int | None = None,
    listen_only: bool = False,
) -> tuple[protocols_chassis_can.NissanChassisCanSession, list[tuple[int, bytes]]]:
    conn: Any = types.SimpleNamespace(
        is_open=True,
        config=types.SimpleNamespace(listen_only=listen_only),
    )
    sess = protocols_chassis_can.NissanChassisCanSession(
        conn,
        module_profile=module_profile,
        target_id=target_id,
        tx_id=tx_id,
        rx_id=rx_id,
        use_hardware_isotp=False,
    )
    calls: list[tuple[int, bytes]] = []

    def _fake_uds(
        sid: int,
        data: bytes = b"",
        *,
        timeout_s: float = 1.0,
        pending_timeout_s: float = 5.0,
    ) -> bytes:
        del timeout_s, pending_timeout_s
        calls.append((sid, bytes(data)))
        return handler(sid, bytes(data))

    cast("Any", sess).uds_request = _fake_uds
    sess.open()
    return sess, calls


class _FakeNcsConnection(TransportConnection):
    def __init__(self, *, listen_only: bool = False) -> None:
        super().__init__(TransportConfig(listen_only=listen_only))
        self._open = True

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False


def _make_ncs_session(
    handler: Callable[[int, bytes], bytes],
) -> tuple[protocols.NissanNcsSession, list[tuple[int, bytes]]]:
    conn = _FakeNcsConnection()
    sess = protocols.NissanNcsProtocol().create_session(conn, tx_id=0x745, rx_id=0x765)
    calls: list[tuple[int, bytes]] = []

    def _fake_uds(
        sid: int,
        data: bytes = b"",
        *,
        timeout_s: float = 1.0,
        pending_timeout_s: float = 5.0,
    ) -> bytes:
        del timeout_s, pending_timeout_s
        calls.append((sid, bytes(data)))
        return handler(sid, bytes(data))

    cast("Any", sess).uds_request = _fake_uds
    sess.open()
    return sess, calls


class _FakeKlineConnection:
    def __init__(
        self,
        handler: Callable[[bytes], bytes | None],
        *,
        target_addr: int = 0x71,
        source_addr: int = 0xF1,
        listen_only: bool = False,
        fail_init: bool = False,
    ) -> None:
        self._handler = handler
        self.target_addr = target_addr
        self.source_addr = source_addr
        self.config = types.SimpleNamespace(listen_only=listen_only)
        self.is_open = True
        self.has_hardware_checksum = False
        self.fail_init = fail_init
        self.requests: list[bytes] = []
        self.fast_init_calls = 0
        self._rx_queue: list[bytes] = []
        self.baudrate = 10_400

    def set_baudrate(self, baudrate: int) -> None:
        self.baudrate = baudrate

    def set_kline_timings(self, *, p3_min_ms: int, p4_min_ms: int, loopback: int) -> None:
        del p3_min_ms, p4_min_ms, loopback

    def flush(self) -> None:
        self._rx_queue.clear()

    def _dispatch_frame(self, frame: bytes) -> None:
        fmt = frame[0]
        if fmt & 0x3F:
            hdr_len, pay_len = 3, fmt & 0x3F
        else:
            hdr_len, pay_len = 4, frame[3]
        payload = frame[hdr_len : hdr_len + pay_len]
        self.requests.append(payload)
        resp = self._handler(payload)
        if resp is not None:
            self._rx_queue.append(
                _encode_kwp2000_frame(
                    resp,
                    target=self.source_addr,
                    source=self.target_addr,
                    include_checksum=True,
                )
            )

    def fast_init(self, start_frame: bytes) -> bytes:
        self.fast_init_calls += 1
        if self.fail_init:
            return b""
        self._dispatch_frame(start_frame)
        return self._rx_queue.pop(0) if self._rx_queue else b""

    def write_bytes(self, data: bytes) -> int:
        self._dispatch_frame(bytes(data))
        return len(data)

    def read_kline_message(self, *, timeout_s: float = 1.0) -> bytes | None:
        del timeout_s
        return self._rx_queue.pop(0) if self._rx_queue else None


def _make_kline_session(
    handler: Callable[[bytes], bytes | None],
    *,
    module_profile: str = "headlamp_levelizer_kline",
    fail_init: bool = False,
) -> tuple[protocols_chassis_kline.NissanChassisKlineSession, _FakeKlineConnection]:
    prof = protocols_body_dids.resolve_platform_kline_profile(module_profile)
    conn = _FakeKlineConnection(
        handler,
        target_addr=prof.default_target_addr,
        source_addr=prof.default_source_addr,
        fail_init=fail_init,
    )
    now = [100.0]

    def _clock() -> float:
        now[0] += 0.01
        return now[0]

    sess = protocols_chassis_kline.NissanChassisKlineSession(
        cast("Any", conn),
        module_profile=module_profile,
        clock=_clock,
        sleep=lambda _s: None,
    )
    sess.open()
    return sess, conn


# ---------------------------------------------------------------------------
# 1. Target registration, SRS exclusion, & target-scoped C3P DTC catalogs
# ---------------------------------------------------------------------------


def test_body_comfort_adas_targets_and_dtc_catalogs() -> None:
    prov = diagnostics.VqDiagnosticsProvider()
    targets = tuple(prov.diagnostic_targets())
    by_id = {t.target_id: t for t in targets}
    assert len(targets) == len(by_id) == 27

    # Air Bag / SRS (0x752/0x772) MUST remain out of scope.
    assert "nissan.vq.srs" not in by_id
    for tgt in targets:
        assert tgt.protocol_options.get("tx_id") != 0x752
        assert tgt.protocol_options.get("rx_id") != 0x772
        assert "0x" not in tgt.name

    expected_can = {
        "nissan.vq.hvac": (0x744, 0x764, "hvac_can"),
        "nissan.vq.tpms": (0x758, 0x778, "tpms_can"),
        "nissan.vq.auto_drive_pos": (0x74F, 0x76F, "auto_drive_pos_can"),
        "nissan.vq.ikey": (0x74C, 0x76C, "ikey_can"),
        "nissan.vq.afs": (0x75C, 0x77C, "afs_can"),
        "nissan.vq.sonar": (0x74E, 0x76E, "sonar_can"),
        "nissan.vq.avm": (0x775, 0x776, "avm_can"),
        "nissan.vq.multi_av": (0x747, 0x767, "multi_av_can"),
        "nissan.vq.icc": (0x75D, 0x77D, "icc_can"),
        "nissan.vq.laser_radar": (0x723, 0x735, "laser_radar_can"),
        "nissan.vq.precrash_seatbelt": (0x754, 0x774, "precrash_seatbelt_can"),
        "nissan.vq.convertible_roof": (0x74B, 0x76B, "convertible_roof_can"),
    }
    for tid, (tx_id, rx_id, profile) in expected_can.items():
        spec = by_id[tid]
        assert spec.protocol_id == protocols.NISSAN_CHASSIS_CAN_PROTOCOL_ID
        assert spec.transport_hint == "can"
        assert spec.protocol_options["tx_id"] == tx_id
        assert spec.protocol_options["rx_id"] == rx_id
        assert spec.protocol_options["module_profile"] == profile
        assert spec.protocol_options["target_id"] == tid
        assert spec.supports_clear is True

    hll_spec = by_id["nissan.vq.headlamp_levelizer"]
    assert hll_spec.protocol_id == protocols.NISSAN_CHASSIS_KLINE_PROTOCOL_ID
    assert hll_spec.transport_hint == "kline"
    assert hll_spec.protocol_options["target_addr"] == 0x71
    assert hll_spec.protocol_options["module_profile"] == "headlamp_levelizer_kline"

    # Every new target has clean, non-empty, target-scoped C3P DTC descriptions.
    expected_dtcs = {
        "nissan.vq.hvac": ("B2578", "B27A0", "U1000"),
        "nissan.vq.tpms": ("C1704", "C1734", "C1765", "U1000"),
        "nissan.vq.auto_drive_pos": ("B2112", "B2116", "B2130", "U1000"),
        "nissan.vq.ikey": ("B2013", "B2552", "B2590", "U1000"),
        "nissan.vq.afs": ("B2503", "B2519", "B2520", "U0428", "U1F10", "U1000"),
        "nissan.vq.headlamp_levelizer": ("B2080", "B2081", "B208E"),
        "nissan.vq.sonar": ("B2704", "B2720", "B2724", "U1000"),
        "nissan.vq.avm": ("C1A00", "U111A", "U1304", "U1308", "U1000"),
        "nissan.vq.multi_av": ("U1200", "U1300", "U1600", "B1F0B"),
        "nissan.vq.icc": ("C1A00", "C1A04", "U0121", "U1000"),
        "nissan.vq.laser_radar": ("C1A12", "C1A16", "C1A18", "U1000"),
        "nissan.vq.precrash_seatbelt": ("B2451", "B2455", "B2472", "U1000"),
        "nissan.vq.convertible_roof": ("B1701", "B1708", "B171A", "U1000"),
    }
    for tid, sample_codes in expected_dtcs.items():
        table = prov.dtc_descriptions_for_target(tid)
        assert len(table) >= 15, f"{tid} catalog too small ({len(table)})"
        assert "U0000" not in table
        for code in sample_codes:
            assert code in table, f"{code} missing from {tid}"
        for code, desc in table.items():
            assert len(code) == 5
            assert desc and desc.isascii()
            assert "(TBD)" not in desc and "\r" not in desc and "\n" not in desc

    # Target-scoped descriptions prevent cross-module wording collisions.
    assert prov.dtc_descriptions_for_target("nissan.vq.hvac")["B27A0"] == "Intake Door Motor"
    assert (
        prov.dtc_descriptions_for_target("nissan.vq.hvac")["U1000"]
        != prov.dtc_descriptions_for_target("nissan.vq.tpms")["U1000"]
    )
    assert (
        prov.dtc_descriptions_for_target("nissan.vq.ikey")["B2013"]
        != prov.dtc_descriptions_for_target("nissan.vq.bcm")["B2013"]
    )
    # 306/306 ECM catalog remains strictly untouched.
    assert len(prov.dtc_descriptions_for_target("nissan.vq.ecm")) == 306


# ---------------------------------------------------------------------------
# 2. V36 field-verified 02 21 83 ECU ID + fail-fast unequipped optional ECUs
# ---------------------------------------------------------------------------


def test_v36_2183_ecu_id_and_absent_optional_module_fail_fast() -> None:
    # 1. Body/ADAS CAN profiles query 02 21 83 first and skip 1A 80/81 once identified.
    payload_2183 = bytes.fromhex("00010203044A4B303142000046314A000000000000000000")

    def _multi_av_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\xc0", b"\x81"):
            return data
        if sid == 0x21 and data == b"\x83":
            return b"\x83" + payload_2183
        if sid == 0x17 and data == b"\xff\x00":
            return bytes((1, 0xD2, 0x00, 0x60))  # U1200 active
        raise NegativeResponseError(sid, 0x12)

    sess, calls = _make_can_session(_multi_av_ecu, module_profile="multi_av_can")
    info = sess.read_ecu_info()
    assert info.part_number == "JK01B"
    assert info.ecu_id == "JK01B"
    assert info.extra["ecu_id_2183_hex"] == payload_2183.hex().upper()
    assert (0x21, b"\x83") in calls
    # Must NOT transmit 21 10, 21 81, or 1A 80/81 once 21 83 succeeded!
    assert (0x21, b"\x10") not in calls
    assert (0x21, b"\x81") not in calls
    assert not any(sid == 0x1A for sid, _ in calls)
    assert [d.code for d in sess.read_dtcs()] == ["U1200"]
    sess.close()

    # 2. NissanNcsSession (used by BCM 0x745, IPDM 0x74D, Meter) also falls back to 21 83.
    bcm_2183 = b"\x00\x00\x20JK00A\x00\x00\xff\xff"

    def _bcm_ncs_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\xc0", b"\x81"):
            return data
        if sid == 0x21 and data == b"\x83":
            return b"\x83" + bcm_2183
        raise NegativeResponseError(sid, 0x12)

    bcm_sess, bcm_calls = _make_ncs_session(_bcm_ncs_ecu)
    bcm_info = bcm_sess.read_ecu_info()
    assert bcm_info.ecu_id == "JK00A"
    assert bcm_info.extra["ecu_id_2183_hex"] == bcm_2183.hex().upper()
    assert (0x21, b"\x83") in bcm_calls
    bcm_sess.close()

    # 3. Unequipped trim-dependent optional CAN modules fail fast on single 10 C0 timeout.
    optional_profiles = (
        "sonar_can",
        "avm_can",
        "multi_av_can",
        "icc_can",
        "laser_radar_can",
        "precrash_seatbelt_can",
        "convertible_roof_can",
        "hvac_can",
        "tpms_can",
        "auto_drive_pos_can",
        "ikey_can",
        "afs_can",
    )
    for prof in optional_profiles:
        silent_sess, silent_calls = _make_can_session(
            lambda _s, _d: (_ for _ in ()).throw(IsoTpTimeoutError("no module")),
            module_profile=prof,
        )
        with pytest.raises(IsoTpTimeoutError):
            silent_sess.read_dtcs()
        assert silent_calls == [(0x10, b"\xc0")], f"{prof} did not fail fast: {silent_calls}"
        silent_sess.close()

    # 4. Absent K-Line Head Lamp Levelizer (0x71) fails fast on single Fast-Init.
    hll_absent, hll_conn = _make_kline_session(lambda _p: None, fail_init=True)
    with pytest.raises(KwpKlineTimeoutError):
        hll_absent.read_dtcs()
    assert hll_conn.fast_init_calls == 1
    hll_absent.close()


# ---------------------------------------------------------------------------
# 3. Verified Live Data SID 0x22 polling across HVAC, TPMS, ADP, I-Key, AFS,
#    K-Line Head Lamp Levelizer, and Sonar
# ---------------------------------------------------------------------------


def test_body_live_data_decoders_dedup_and_nrc_caching() -> None:
    # 0. Conflicting HVAC DIDs (0x4009/0x400A/0x4019) are excluded; ADP 0x0501/0x0502 use bit 7.
    hvac_did_ids = {spec.did for spec in protocols_body_dids.HVAC_CAN_DIDS}
    assert {0x4009, 0x400A, 0x4019}.isdisjoint(hvac_did_ids)
    adp_by_did = {spec.did: spec for spec in protocols_body_dids.AUTO_DRIVE_POS_CAN_DIDS}
    for did in (0x0501, 0x0502):
        assert adp_by_did[did].decode(b"\x80") == 1.0
        assert adp_by_did[did].decode(b"\x01") == 0.0
        assert adp_by_did[did].decode(b"\x00") == 0.0

    # 1. HVAC UDS live sensors + blend/mode doors + NRC caching for unsupported DIDs.
    hvac_dids: dict[int, bytes] = {
        0x4008: bytes((65,)),  # 25 degC ambient
        0x400D: bytes((62,)),  # 22 degC filtered in-vehicle
        0x400F: bytes((44,)),  # 4 degC filtered evaporator
        0x400B: bytes((120,)),  # 600 W/m2 sunload
        0x4014: bytes((0x80 | 60,)),  # 60% blower duty (masked 0x7F)
        0x4230: bytes((100,)),  # 100% intake door
        0x4231: bytes((50,)),  # 50% mode door
        0x4232: bytes((35,)),  # 35% driver mix door
        0x426C: bytes((145,)),  # 14.5 bar refrigerant pressure
        0xD001: bytes((142,)),  # 14.2 V battery
        0xF40C: struct.pack(">H", 6400),  # 800 rpm
        0xF467: bytes((128,)),  # 88 degC coolant
    }

    def _hvac_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\xc0", b"\x81"):
            return data
        if sid == 0x22:
            did = (data[0] << 8) | data[1]
            if did in hvac_dids:
                return data + hvac_dids[did]
            raise NegativeResponseError(0x22, 0x31)
        raise NegativeResponseError(sid, 0x11)

    hvac_sess, hvac_calls = _make_can_session(_hvac_ecu, module_profile="hvac_can")
    hvac_sess.select_parameters(
        [
            "hvac:ambient_temp_c",
            "hvac:in_vehicle_temp_cal_c",
            "hvac:evaporator_temp_cal_c",
            "hvac:sunload_wm2",
            "hvac:blower_duty_pct",
            "hvac:intake_door_angle_pct",
            "hvac:mode_door_angle_pct",
            "hvac:driver_mix_door_pct",
            "hvac:pass_mix_door_pct",  # unsupported -> NRC 0x31 cached
            "hvac:refrigerant_press_bar",
            "hvac:battery_v",
            "hvac:engine_rpm",
            "hvac:coolant_temp_c",
        ]
    )
    s1 = hvac_sess.poll_once()
    assert s1.values["hvac:ambient_temp_c"] == pytest.approx(25.0)
    assert s1.values["hvac:in_vehicle_temp_cal_c"] == pytest.approx(22.0)
    assert s1.values["hvac:evaporator_temp_cal_c"] == pytest.approx(4.0)
    assert s1.values["hvac:sunload_wm2"] == pytest.approx(600.0)
    assert s1.values["hvac:blower_duty_pct"] == pytest.approx(60.0)
    assert s1.values["hvac:intake_door_angle_pct"] == pytest.approx(100.0)
    assert s1.values["hvac:driver_mix_door_pct"] == pytest.approx(35.0)
    assert s1.values["hvac:refrigerant_press_bar"] == pytest.approx(14.5)
    assert s1.values["hvac:battery_v"] == pytest.approx(14.2)
    assert s1.values["hvac:engine_rpm"] == pytest.approx(800.0)
    assert s1.values["hvac:coolant_temp_c"] == pytest.approx(88.0)
    assert "hvac:pass_mix_door_pct" not in s1.values
    # Second poll skips cached unsupported DID 0x4233.
    calls_before = len(hvac_calls)
    hvac_sess.poll_once()
    assert (0x22, b"\x42\x33") not in hvac_calls[calls_before:]
    hvac_sess.close()

    # 2. TPMS 4-wheel pressures, temperatures, and deduplicated 16B 0x1510 sensor IDs.
    sensor_ids_raw = struct.pack(">4I", 0x01A2B3C4, 0x02B3C4D5, 0x03C4D5E6, 0x04D5E6F7)
    tpms_dids: dict[int, bytes] = {
        0x0201: bytes((140,)),  # 240.8 kPa
        0x0202: bytes((138,)),  # 237.36 kPa
        0x0203: bytes((135,)),  # 232.2 kPa
        0x0204: bytes((136,)),  # 233.92 kPa
        0x0224: bytes((58,)),  # 28 degC
        0x0225: bytes((59,)),  # 29 degC
        0x0226: bytes((55,)),  # 25 degC
        0x0227: bytes((56,)),  # 26 degC
        0x1510: sensor_ids_raw,
        0x1608: bytes((0x01,)),
    }

    def _tpms_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\xc0", b"\x81"):
            return data
        if sid == 0x22 and ((data[0] << 8) | data[1]) in tpms_dids:
            return data + tpms_dids[(data[0] << 8) | data[1]]
        raise NegativeResponseError(sid, 0x31)

    tpms_sess, tpms_calls = _make_can_session(_tpms_ecu, module_profile="tpms_can")
    tpms_sess.select_parameters(
        [
            "tpms:pressure_fl_kpa",
            "tpms:pressure_fr_kpa",
            "tpms:pressure_rr_kpa",
            "tpms:pressure_rl_kpa",
            "tpms:temp_fl_c",
            "tpms:temp_rr_c",
            "tpms:sensor_id_fl",
            "tpms:sensor_id_fr",
            "tpms:sensor_id_rr",
            "tpms:sensor_id_rl",
            "tpms:tpms_enabled",
        ]
    )
    tpms_s = tpms_sess.poll_once()
    assert tpms_s.values["tpms:pressure_fl_kpa"] == pytest.approx(240.8)
    assert tpms_s.values["tpms:temp_fl_c"] == pytest.approx(28.0)
    assert int(tpms_s.values["tpms:sensor_id_fl"]) == 0x01A2B3C4
    assert int(tpms_s.values["tpms:sensor_id_fr"]) == 0x02B3C4D5
    assert int(tpms_s.values["tpms:sensor_id_rr"]) == 0x03C4D5E6
    assert int(tpms_s.values["tpms:sensor_id_rl"]) == 0x04D5E6F7
    assert tpms_s.values["tpms:tpms_enabled"] == 1.0
    # All 4 sensor ID channels share a single 0x22 0x1510 wire request.
    assert tpms_calls.count((0x22, b"\x15\x10")) == 1
    tpms_sess.close()

    # 3. AFS UDS swivel/steering/speed, Sonar conflict-free DIDs, ADP & I-Key single-signal DIDs.
    afs_dids = {
        0xA000: struct.pack(">H", 6000),  # 60.00 km/h
        0xA003: struct.pack(">H", 10800),  # 0.0 deg steering
        0xA100: struct.pack(">H", 31850),  # -15.0 deg left swivel
        0xA101: struct.pack(">H", 32150),  # +15.0 deg right swivel
    }
    afs_sess, _ = _make_can_session(
        lambda s, d: (
            d
            if s == 0x10
            else (
                d + afs_dids[(d[0] << 8) | d[1]]
                if s == 0x22 and ((d[0] << 8) | d[1]) in afs_dids
                else (_ for _ in ()).throw(NegativeResponseError(s, 0x31))
            )
        ),
        module_profile="afs_can",
    )
    afs_s = afs_sess.poll_once()
    assert afs_s.values["afs:vehicle_speed_kmh"] == pytest.approx(60.0)
    assert afs_s.values["afs:steering_angle_deg"] == pytest.approx(0.0)
    assert afs_s.values["afs:swivel_lh_pos_deg"] == pytest.approx(-15.0)
    assert afs_s.values["afs:swivel_rh_pos_deg"] == pytest.approx(15.0)
    afs_sess.close()

    sonar_dids = {
        0x2031: bytes((141,)),  # 14.1 V
        0x2032: bytes((85,)),  # 8.5 V
        0x2033: bytes((1,)),
        0x2035: bytes((42,)),  # 42 cm rear
        0x2036: bytes((88,)),  # 88 cm front
    }
    sonar_sess, _ = _make_can_session(
        lambda s, d: (
            d
            if s == 0x10
            else (
                d + sonar_dids[(d[0] << 8) | d[1]]
                if s == 0x22 and ((d[0] << 8) | d[1]) in sonar_dids
                else (_ for _ in ()).throw(NegativeResponseError(s, 0x31))
            )
        ),
        module_profile="sonar_can",
    )
    sonar_s = sonar_sess.poll_once()
    assert sonar_s.values["sonar:ecu_supply_v"] == pytest.approx(14.1)
    assert sonar_s.values["sonar:rear_min_dist_cm"] == pytest.approx(42.0)
    assert sonar_s.values["sonar:front_min_dist_cm"] == pytest.approx(88.0)
    sonar_sess.close()

    # 4. K-Line Head Lamp Levelizer (0x71) DDL2 live status DIDs (0x1101, 0x1103) + DTC read.
    hll_exact: dict[bytes, bytes] = {
        b"\x81": b"\xc1\x5d\x8f",
        b"\x82": b"\xc2",
        b"\xa3": bytes((0xE3, 1, 0xA0, 0x81, 0xE0)),  # B2081 INITIAL NOT DONE
        b"\x22\x11\x00": b"\x62\x11\x00\xa0\x00\x00\x00",  # 0x1101 & 0x1103 supported
        b"\x22\x11\x01\x04\x01": b"\x62\x11\x01\x02",
        b"\x22\x11\x03\x04\x01": b"\x62\x11\x03\x01",
    }

    def _hll_kline_ecu(payload: bytes) -> bytes | None:
        return hll_exact.get(payload, bytes((0x7F, payload[0], 0x11)))

    hll_sess, hll_conn = _make_kline_session(_hll_kline_ecu)
    assert [d.code for d in hll_sess.read_dtcs()] == ["B2081"]
    assert {p.key for p in hll_sess.discover_parameters()} == {
        "hll:sensor_customize_mode",
        "hll:sensor_init_status",
    }
    hll_s = hll_sess.poll_once()
    assert hll_s.values == {"hll:sensor_customize_mode": 2.0, "hll:sensor_init_status": 1.0}
    # supports_0xac=False avoids unnecessary 0xAC probes on HLL.
    assert not any(req and req[0] == 0xAC for req in hll_conn.requests)
    hll_sess.close()


# ---------------------------------------------------------------------------
# 4. Fail-closed Service Actions (HVAC, TPMS, ADP, I-Key, AFS, K-Line HLL)
# ---------------------------------------------------------------------------


def test_hvac_and_tpms_service_actions_fail_closed() -> None:
    # HVAC: 30 02 AT, 31 03 Door Motor Reset, 3B 01/02/03 comfort writes + bitmap fail-closed.
    bm30 = [b"\x00\xc0\x00\x00\x00"]  # LID 0x01, 0x02
    bm31 = [b"\x00\x20\x00\x00\x00"]  # RID 0x03 (Door Motor Starting Position Reset)
    bm3b = [b"\x00\xe0\x00\x00\x00"]  # LID 0x01, 0x02, 0x03
    poll_count = [0]

    def _hvac_svc_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\xc0", b"\x81"):
            return data
        if sid == 0x30:
            return bm30[0] if data == b"\x00" else data[:2]
        if sid == 0x31:
            if data == b"\x00":
                return bm31[0]
            if data == b"\x03\x00":
                return b"\x03\x01"
            if data == b"\x03\x01":
                poll_count[0] += 1
                return b"\x03\x02" if poll_count[0] >= 1 else b"\x03\x01"
        if sid == 0x3B:
            return bm3b[0] if data == b"\x00" else data[:1]
        raise NegativeResponseError(sid, 0x11)

    sess, calls = _make_can_session(_hvac_svc_ecu, module_profile="hvac_can")

    # HVAC Test 30 02 20 03 -> update 04 -> stop 30 02 11
    res = service_actions.execute_vq_service_action(
        sess, "nissan.vq.hvac.at.hvac_test", "start", {"pattern": 3}
    )
    assert res["status"] == "running" and (0x30, b"\x02\x20\x03") in calls
    service_actions.execute_vq_service_action(
        sess, "nissan.vq.hvac.at.hvac_test", "update", {"pattern": 4}
    )
    assert (0x30, b"\x02\x20\x04") in calls
    stop_res = service_actions.execute_vq_service_action(
        sess, "nissan.vq.hvac.at.hvac_test", "stop"
    )
    assert stop_res["status"] == "stopped" and (0x30, b"\x02\x11") in calls

    # Door Motor Starting Position Reset 31 03 00 -> poll 31 03 01 -> complete
    r0 = service_actions.execute_vq_service_action(
        sess, "nissan.vq.hvac.ws.door_motor_reset", "start"
    )
    assert r0["status"] == "running" and (0x31, b"\x03\x00") in calls
    r1 = service_actions.execute_vq_service_action(
        sess, "nissan.vq.hvac.ws.door_motor_reset", "poll"
    )
    assert r1["status"] == "completed" and (0x31, b"\x03\x01") in calls

    # Temp Set Correct (-1.5 degC -> raw=3 -> 3B 01 01 03), REC/FRE memory
    w_temp = service_actions.execute_vq_service_action(
        sess, "nissan.vq.hvac.ws.temp_set_correct", "start", {"offset_c": -1.5}
    )
    assert w_temp["status"] == "completed" and (0x3B, b"\x01\x01\x03") in calls
    service_actions.execute_vq_service_action(
        sess, "nissan.vq.hvac.ws.rec_memory_set", "start", {"enabled": False}
    )
    assert (0x3B, b"\x02\x01\x00") in calls

    # Fail closed when bitmap drops RID 0x03 or Write LID 0x03.
    bm31[0] = b"\x00\x00\x00\x00\x00"
    with pytest.raises(ProtocolError, match="not supported"):
        service_actions.execute_vq_service_action(
            sess, "nissan.vq.hvac.ws.door_motor_reset", "start"
        )
    bm3b[0] = b"\x00\x00\x00\x00\x00"
    with pytest.raises(ProtocolError, match="not supported"):
        service_actions.execute_vq_service_action(
            sess, "nissan.vq.hvac.ws.fre_memory_set", "start", {"enabled": True}
        )
    sess.close()

    # TPMS: bitmap-routed ID Registration (SpecB 31 11 vs SpecA 31 01 vs fail-closed).
    for bm_bytes, expected_rid, expected_mode in (
        (b"\x00\x00\x00\x80\x00", 0x11, "sid31_11"),  # bit for 0x11 in 0x00 bank
        (b"\x00\x80\x00\x00\x00", 0x01, "sid31_01"),  # bit for 0x01 in 0x00 bank
    ):
        tpms_s, tpms_c = _make_can_session(
            lambda sid, data, bm=bm_bytes: (
                data
                if sid == 0x10
                else (
                    bm
                    if (sid == 0x31 and data == b"\x00")
                    else bytes((data[0], 0x01))
                    if (sid == 0x31 and data[1] == 0x00)
                    else bytes((data[0], 0x02))
                    if sid == 0x31
                    else data[:1]
                    if sid == 0x32
                    else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
                )
            ),
            module_profile="tpms_can",
        )
        start_r = service_actions.execute_vq_service_action(
            tpms_s, "nissan.vq.tpms.ws.id_registration", "start"
        )
        assert start_r["status"] == "running"
        assert start_r["values"]["wire_mode"] == expected_mode
        assert (0x31, bytes((expected_rid, 0x00))) in tpms_c
        stop_r = service_actions.execute_vq_service_action(
            tpms_s, "nissan.vq.tpms.ws.id_registration", "stop"
        )
        assert stop_r["status"] == "stopped"
        assert (0x32, bytes((expected_rid, 0x00))) in tpms_c
        tpms_s.close()


def test_adp_ikey_afs_and_kline_hll_service_actions_and_isolation() -> None:
    # 1. Auto Drive Pos: collision-free 30 01..06 motor ATs, 3B 01..03 Easy Exit, UDS 31 0402.
    def _adp_specb_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            return data
        if sid == 0x30 and data == b"\x00":
            return b"\x00\xfc\x00\x00\x00"  # LIDs 0x01..0x06
        if sid == 0x30:
            return data[:2]
        if sid == 0x3B and data == b"\x00":
            return b"\x00\xe0\x00\x00\x00"  # LIDs 0x01..0x03
        if sid == 0x3B:
            return data[:1]
        raise NegativeResponseError(sid, 0x11)

    adp_b, adp_b_calls = _make_can_session(_adp_specb_ecu, module_profile="auto_drive_pos_can")
    r_slide = service_actions.execute_vq_service_action(
        adp_b, "nissan.vq.adp.at.seat_slide", "start", {"direction": 2}
    )
    assert r_slide["status"] == "running" and (0x30, b"\x01\x20\x02\x00") in adp_b_calls
    service_actions.execute_vq_service_action(adp_b, "nissan.vq.adp.at.seat_slide", "stop")
    assert (0x30, b"\x01\x11\x00\x00") in adp_b_calls
    service_actions.execute_vq_service_action(
        adp_b, "nissan.vq.adp.ws.seat_slide_volume", "start", {"level": 2}
    )
    assert (0x3B, b"\x03\x01\x02") in adp_b_calls
    # UDS end-stop learning MUST fail closed on SpecA/SpecB ADP (DIDs 0x0140/0x0141 unsupported)!
    with pytest.raises(ProtocolError, match="0x0140"):
        service_actions.execute_vq_service_action(
            adp_b, "nissan.vq.adp.ws.end_stop_learning", "start"
        )
    assert not any(sid == 0x31 for sid, _ in adp_b_calls)
    adp_b.close()

    # UDS ADP (ev=1253) supporting DIDs 0x0140 & 0x0141 allows 31 01 04 02 / poll / stop.
    def _adp_uds_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            return data
        if sid == 0x22 and data in (b"\x01\x40", b"\x01\x41"):
            return data + b"\x01"
        if sid == 0x31 and data == b"\x01\x04\x02":
            return b"\x01\x04\x02\x01"
        if sid == 0x31 and data == b"\x03\x04\x02":
            return b"\x03\x04\x02\x02"
        if sid == 0x31 and data == b"\x02\x04\x02":
            return b"\x02\x04\x02"
        raise NegativeResponseError(sid, 0x11)

    adp_u, adp_u_calls = _make_can_session(_adp_uds_ecu, module_profile="auto_drive_pos_can")
    u_start = service_actions.execute_vq_service_action(
        adp_u, "nissan.vq.adp.ws.end_stop_learning", "start"
    )
    assert u_start["status"] == "running" and adp_u.is_uds_routine_active(0x0402)
    u_poll = service_actions.execute_vq_service_action(
        adp_u, "nissan.vq.adp.ws.end_stop_learning", "poll"
    )
    assert u_poll["status"] == "completed" and not adp_u.is_uds_routine_active(0x0402)
    assert (0x31, b"\x01\x04\x02") in adp_u_calls and (0x31, b"\x03\x04\x02") in adp_u_calls
    adp_u.close()

    # 2. Intelligent Key: safe antenna (echoes ant byte on stop) & target isolation.
    ikey_s, ikey_c = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else b"\x00\x7c\x11\x00\x00"  # Nissan FM LIDs 0x02..0x06, 0x0C, 0x10
            if (sid == 0x30 and data == b"\x00")
            else data[:2]
            if sid == 0x30
            else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
        ),
        module_profile="ikey_can",
    )
    ant_r = service_actions.execute_vq_service_action(
        ikey_s, "nissan.vq.ikey.at.antenna", "start", {"antenna": 4}
    )
    assert ant_r["status"] == "running" and (0x30, b"\x03\x20\x04") in ikey_c
    service_actions.execute_vq_service_action(ikey_s, "nissan.vq.ikey.at.antenna", "stop")
    assert (0x30, b"\x03\x11\x04") in ikey_c
    # Cross-target mismatch must fail closed.
    with pytest.raises(ProtocolError, match="target mismatch"):
        service_actions.execute_vq_service_action(
            ikey_s, "nissan.vq.hvac.at.hvac_test", "start", {"pattern": 1}
        )
    ikey_s.close()

    # 3. AFS: SpecB (31 02/03 + 32 02/03) AND SpecA (30 01/13 00 00 / 01 00 / 11 00) dual routing!
    afs_specb, afs_b_calls = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else b"\x00\x60\x00\x00\x00"  # RIDs 0x02, 0x03
            if (sid == 0x31 and data == b"\x00")
            else bytes((data[0], 0x01))
            if (sid == 0x31 and data[1] == 0x00)
            else bytes((data[0], 0x02))
            if sid == 0x31
            else data[:1]
            if sid == 0x32
            else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
        ),
        module_profile="afs_can",
    )
    b_sas = service_actions.execute_vq_service_action(
        afs_specb, "nissan.vq.afs.ws.st_angle_adjust", "start"
    )
    assert b_sas["status"] == "running" and b_sas["values"]["wire_mode"] == "sid31_02"
    service_actions.execute_vq_service_action(afs_specb, "nissan.vq.afs.ws.st_angle_adjust", "stop")
    assert (0x32, b"\x02") in afs_b_calls
    afs_specb.close()

    afs_speca, afs_a_calls = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else b"\x00\x80\x00\x20\x00"  # LIDs 0x01 and 0x13
            if (sid == 0x30 and data == b"\x00")
            else bytes((data[0], 0x01))
            if (sid == 0x30 and data[1] == 0x00)
            else bytes((data[0], 0x02))
            if (sid == 0x30 and data[1] == 0x01)
            else data[:2]
            if sid == 0x30
            else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
        ),
        module_profile="afs_can",
    )
    a_lvl = service_actions.execute_vq_service_action(
        afs_speca, "nissan.vq.afs.ws.levelizer_adjust", "start"
    )
    assert a_lvl["status"] == "running" and a_lvl["values"]["wire_mode"] == "sid30_13"
    assert (0x30, b"\x13\x00\x00") in afs_a_calls
    a_poll = service_actions.execute_vq_service_action(
        afs_speca, "nissan.vq.afs.ws.levelizer_adjust", "poll"
    )
    assert a_poll["status"] == "completed" and (0x30, b"\x13\x01\x00") in afs_a_calls
    afs_speca.close()

    # 4. K-Line Head Lamp Levelizer (0x71): DDL2 30 01 <pos> 00 / 30 01 00 FF and 3B 01 02 00 55!
    bm3b_kl = [b"\x7b\x00\x80\x00\x00\x00"]

    def _hll_svc_ecu(payload: bytes) -> bytes | None:
        sid = payload[0]
        exact = {
            b"\x81": b"\xc1\x5d\x8f",
            b"\x82": b"\xc2",
            b"\x30\x00": b"\x70\x00\x80\x00\x00\x00",
            b"\x3b\x00": bm3b_kl[0],
            b"\x22\x11\x00": b"\x62\x11\x00\xa0\x00\x00\x00",  # ev=518 DID 0x1103
            b"\x3b\x01\x02\x00\x55": b"\x7b\x01",
        }
        if payload in exact:
            return exact[payload]
        if sid == 0x30 and len(payload) == 4:
            return bytes((0x70, payload[1]))
        return bytes((0x7F, sid, 0x11))

    hll_s, hll_c = _make_kline_session(_hll_svc_ecu)
    lamp_r = service_actions.execute_vq_service_action(
        hll_s, "nissan.vq.hll.at.lamp_test", "start", {"position": 2}
    )
    assert lamp_r["status"] == "running" and b"\x30\x01\x02\x00" in hll_c.requests
    service_actions.execute_vq_service_action(hll_s, "nissan.vq.hll.at.lamp_test", "stop")
    assert b"\x30\x01\x00\xff" in hll_c.requests

    init_r = service_actions.execute_vq_service_action(
        hll_s, "nissan.vq.hll.ws.sensor_initialise", "start"
    )
    assert init_r["status"] == "completed" and b"\x3b\x01\x02\x00\x55" in hll_c.requests

    # Fail closed when 3B 00 bitmap does not advertise Write LID 0x01.
    bm3b_kl[0] = b"\x7b\x00\x00\x00\x00\x00"
    with pytest.raises(ProtocolError, match="not supported"):
        service_actions.execute_vq_service_action(
            hll_s, "nissan.vq.hll.ws.sensor_initialise", "start"
        )
    hll_s.close()


# ---------------------------------------------------------------------------
# 5. Security exclusions & SDK v1.5 ZIP packaging contract
# ---------------------------------------------------------------------------


def test_security_sensitive_and_optional_readonly_exclusions_and_packaging(
    tmp_path: Path,
) -> None:
    # 1. All 7 optional trim-dependent targets MUST remain strictly read-only (0 service actions).
    readonly_targets = {
        "nissan.vq.sonar",
        "nissan.vq.avm",
        "nissan.vq.multi_av",
        "nissan.vq.icc",
        "nissan.vq.laser_radar",
        "nissan.vq.precrash_seatbelt",
        "nissan.vq.convertible_roof",
    }
    for action in service_actions.VQ_SERVICE_ACTION_DEFS:
        assert action.target_id not in readonly_targets, (
            f"read-only optional target {action.target_id} unexpectedly exposes {action.action_id}"
        )

    # 2. Intelligent Key MUST NEVER expose key registration, NATS, ESCL, starter, or VIN actions.
    ikey_actions = [
        a for a in service_actions_body.BODY_SERVICE_ACTION_DEFS if a.target_id == "nissan.vq.ikey"
    ]
    assert len(ikey_actions) == 6
    forbidden_ikey_lids = {
        0x01,
        0x07,
        0x11,
        0x12,
        0x13,
        0x14,
        0x15,
        0x16,
        0x17,
        0x18,
        0x19,
        0x1A,
        0x1B,
    }
    for act in ikey_actions:
        assert act.wire_kind == "body_can_io"
        assert act.lid not in forbidden_ikey_lids
        low = f"{act.action_id} {act.name} {act.description}".lower()
        for banned in (
            "nats",
            "immob",
            "key reg",
            "erase",
            "escl",
            "steering lock",
            "vin",
            "crank",
        ):
            assert banned not in low, f"security-sensitive term {banned!r} found in {act.action_id}"

    # 3. No body/comfort/lighting action may expose VIN write, reprog (0x27/0x81/0x82), or SRS.
    for act in service_actions_body.BODY_SERVICE_ACTION_DEFS:
        assert act.wire_kind != "vin_write"
        assert "srs" not in act.target_id
        assert "airbag" not in act.name.lower()
        if act.wire_kind == "body_can_ws_3b":
            assert act.lid != 0x81
        if act.wire_kind == "body_can_routine":
            assert act.lid not in (0x81, 0x82)

    # 4. Self-contained plugin ZIP bundles all new modules and passes Studio SDK v1.5 contract.
    plugin_toml = tomllib.loads(
        (Path(plugin_mod.__file__).resolve().with_name("plugin.toml")).read_text(encoding="utf-8")
    )["plugin"]
    summary = build_plugin_zip.build_plugin_archive(output_dir=tmp_path)
    assert (
        release_version.parse_semver(summary.version).canonical
        == summary.version
        == plugin_mod.VQ_PLUGIN_VERSION
        == plugin_toml["version"]
    )
    with zipfile.ZipFile(summary.zip_path, "r") as zf:
        names = set(zf.namelist())
        for mod in (
            "protocols_body_dids.py",
            "protocols_chassis_can_services.py",
            "service_actions_body_catalog.py",
            "service_actions_body.py",
            "data/vq-dtc-catalog.json",
        ):
            assert mod in names, f"{mod} missing from plugin ZIP"
    report = verify_plugin_contract(summary.zip_path, api_version="1.5")
    assert report.passed is True, f"errors={report.errors}, warnings={report.warnings}"
    assert report.errors == ()
    assert report.warnings == ()


# ---------------------------------------------------------------------------
# 6. UDS dialect + ServiceActionRunner keepalive, variant gates, state guards,
#    TX-timeout teardown (CAN & K-Line), and empty-bitmap DID discovery
# ---------------------------------------------------------------------------


def test_uds_dialect_and_service_action_runner_keepalive() -> None:
    poll_replies: list[bytes] = [b"\x03\x04\x02", b"\x03\x04\x02\x00", b"\x03\x04\x02\x01"]

    def _strict_uds_adp(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data == b"\xc0":
            raise NegativeResponseError(0x10, 0x12)
        if sid == 0x10 and data in (b"\x03", b"\x01"):
            return data
        if sid == 0x3E and data == b"\x01":
            raise NegativeResponseError(0x3E, 0x12)
        if sid == 0x3E and data == b"\x00":
            return b"\x00"
        if sid == 0x22 and data in (b"\x01\x40", b"\x01\x41"):
            return data + b"\x01"
        if sid == 0x31 and data == b"\x01\x04\x02":
            return b"\x01\x04\x02\x01"
        if sid == 0x31 and data == b"\x03\x04\x02":
            return poll_replies.pop(0) if poll_replies else b"\x03\x04\x02\x02"
        if sid == 0x31 and data == b"\x02\x04\x02":
            return b"\x02\x04\x02"
        raise NegativeResponseError(sid, 0x11)

    sess, calls = _make_can_session(_strict_uds_adp, module_profile="auto_drive_pos_can")
    prov = service_actions.build_vq_service_action_provider()
    assert prov is not None
    events: list[Any] = []
    runner = ServiceActionRunner(ServiceActionRegistry([prov]), on_event=events.append)

    aid = "nissan.vq.adp.ws.end_stop_learning"
    start_res = runner.start(sess, aid, confirmed=True)
    assert start_res.status == "running" and sess._session_dialect == "uds"
    assert (0x10, b"\xc0") in calls and (0x10, b"\x03") in calls

    # Direct runner keepalive tick MUST send UDS 3E 00 (never 3E 01) and keep action active.
    active_state = runner._active[aid]
    outcome, err, count = runner._run_keepalive_tick(active_state, 0.5)
    assert outcome == "sent" and err == "" and count >= 1
    assert (0x3E, b"\x00") in calls and (0x3E, b"\x01") not in calls

    # Short poll (<4 B) raises ProtocolError without dropping _active_uds_rids.
    with pytest.raises(ProtocolError, match="missing status byte"):
        runner.poll(aid)
    assert sess.is_uds_routine_active(0x0402)
    # Unknown non-terminal status byte (0x00) also preserves _active_uds_rids.
    unk = runner.poll(aid)
    assert unk.status == "running" and not unk.completed and sess.is_uds_routine_active(0x0402)
    # Explicit stop sends 31 02 04 02; close() sends UDS default session 10 01 (not 10 81).
    stop_res = runner.stop(aid)
    assert stop_res.status == "stopped" and (0x31, b"\x02\x04\x02") in calls
    sess.close()
    assert (0x10, b"\x01") in calls and (0x10, b"\x81") not in calls

    # NRC 0x11 on 10 C0 MUST NOT probe 10 03 (preserves fail-fast for KWP-only/no-session ECUs).
    nrc11_sess, nrc11_calls = _make_can_session(
        lambda sid, _d: (_ for _ in ()).throw(NegativeResponseError(sid, 0x11)),
        module_profile="auto_drive_pos_can",
    )
    nrc11_sess._enter_extended_best_effort()
    assert nrc11_calls == [(0x10, b"\xc0")]
    nrc11_sess.close()


def test_variant_collision_gates_fallbacks_and_hll_ev519() -> None:
    # 1. TPMS SpecA (RID 0x01) blocked for warning_lamp/flasher; SpecB (RID 0x11) allowed.
    tpms_bm31 = [b"\x00\x80\x00\x00\x00"]  # SpecA RID 0x01
    tpms_s, tpms_c = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else b"\x00\x38\x00\x00\x00"  # LIDs 0x03, 0x04, 0x05
            if (sid == 0x30 and data == b"\x00")
            else data[:2]
            if sid == 0x30
            else tpms_bm31[0]
            if (sid == 0x31 and data == b"\x00")
            else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
        ),
        module_profile="tpms_can",
    )
    with pytest.raises(ProtocolError, match="SpecB"):
        service_actions.execute_vq_service_action(
            tpms_s, "nissan.vq.tpms.at.warning_lamp", "start", {"enabled": True}
        )
    assert not any(sid == 0x30 and d != b"\x00" for sid, d in tpms_c)
    tpms_bm31[0] = b"\x00\x00\x00\x80\x00"  # SpecB RID 0x11
    ok_tpms = service_actions.execute_vq_service_action(
        tpms_s, "nissan.vq.tpms.at.warning_lamp", "start", {"enabled": True}
    )
    assert ok_tpms["status"] == "running" and (0x30, b"\x03\x20\x01") in tpms_c
    tpms_s.close()

    # 2. TPMS SpecA ev=480: 32 01 00 returns NRC 0x12 -> fallback 32 01 11 (stop & teardown).
    def _tpms_ev480(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            return data
        if sid == 0x31 and data == b"\x00":
            return b"\x00\x80\x00\x00\x00"
        if sid == 0x31 and data == b"\x01\x00":
            return b"\x01\x01"
        if sid == 0x32 and data == b"\x01\x00":
            raise NegativeResponseError(0x32, 0x12)
        if sid == 0x32 and data == b"\x01\x11":
            return b"\x01"
        raise NegativeResponseError(sid, 0x11)

    t480, t480_calls = _make_can_session(_tpms_ev480, module_profile="tpms_can")
    service_actions.execute_vq_service_action(t480, "nissan.vq.tpms.ws.id_registration", "start")
    service_actions.execute_vq_service_action(t480, "nissan.vq.tpms.ws.id_registration", "stop")
    assert (0x32, b"\x01\x00") in t480_calls and (0x32, b"\x01\x11") in t480_calls
    # Also verify fallback in release_active_procedures() teardown.
    t480_calls.clear()
    service_actions.execute_vq_service_action(t480, "nissan.vq.tpms.ws.id_registration", "start")
    t480.release_active_procedures()
    assert (0x32, b"\x01\x00") in t480_calls and (0x32, b"\x01\x11") in t480_calls
    t480.close()

    # 3. Non-FM HVAC (missing 3B 0x01..0x03) blocked for all_seg / hvac_test.
    hvac_nonfm, hvac_nc = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else b"\x00\xc0\x00\x00\x00"
            if (sid == 0x30 and data == b"\x00")
            else b"\x00\x08\x00\x00\x00"  # only 3B LID 0x05 (ev=967)
            if (sid == 0x3B and data == b"\x00")
            else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
        ),
        module_profile="hvac_can",
    )
    with pytest.raises(ProtocolError, match="FM HVAC"):
        service_actions.execute_vq_service_action(
            hvac_nonfm, "nissan.vq.hvac.at.hvac_test", "start", {"pattern": 1}
        )
    assert not any(sid == 0x30 and d != b"\x00" for sid, d in hvac_nc)
    hvac_nonfm.close()

    # 4. I-Key ev=655 bitmask blocked for antenna; ev=478 NRC 0x13 stop fallback on LID 0x04/0C/10.
    ikey_655, _ = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else b"\x00\xa0\x00\x00\x00"  # only LIDs 0x01, 0x03 (ev=655)
            if (sid == 0x30 and data == b"\x00")
            else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
        ),
        module_profile="ikey_can",
    )
    with pytest.raises(ProtocolError, match="bitmask"):
        service_actions.execute_vq_service_action(
            ikey_655, "nissan.vq.ikey.at.antenna", "start", {"antenna": 1}
        )
    ikey_655.close()

    def _ikey_478(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            return data
        if sid == 0x30 and data == b"\x00":
            return b"\x00\x7c\x11\x00\x00"
        if sid == 0x30 and len(data) == 3 and data[1] == 0x11:
            raise NegativeResponseError(0x30, 0x13)  # ev=478 rejects trailing 0x00
        if sid == 0x30:
            return data[:2]
        raise NegativeResponseError(sid, 0x11)

    ik478, ik478_c = _make_can_session(_ikey_478, module_profile="ikey_can")
    service_actions.execute_vq_service_action(
        ik478, "nissan.vq.ikey.at.outside_buzzer", "start", {"enabled": True}
    )
    service_actions.execute_vq_service_action(ik478, "nissan.vq.ikey.at.outside_buzzer", "stop")
    assert (0x30, b"\x04\x11\x00") in ik478_c and (0x30, b"\x04\x11") in ik478_c
    # Also verify NRC 0x13 fallback during release_active_procedures() teardown.
    ik478_c.clear()
    service_actions.execute_vq_service_action(
        ik478, "nissan.vq.ikey.at.engine_sw_illumi", "start", {"enabled": True}
    )
    ik478.release_active_procedures()
    assert (0x30, b"\x0c\x11\x00") in ik478_c and (0x30, b"\x0c\x11") in ik478_c
    ik478.close()

    # 5. K-Line HLL WS001: ev=519 (21 00 LID 0x03) passes; missing both 0x1103 & LID 0x03 fails.
    lid_ok = [True]

    def _hll_519(payload: bytes) -> bytes | None:
        exact = {
            b"\x81": b"\xc1\x5d\x8f",
            b"\x82": b"\xc2",
            b"\x3b\x00": b"\x7b\x00\x80\x00\x00\x00",
            b"\x22\x11\x00": b"\x7f\x22\x11",  # ev=519 has no SID 0x22 data monitors
            b"\x21\x00": b"\x61\x00\x20\x00\x00\x00" if lid_ok[0] else b"\x61\x00\x00\x00\x00\x00",
            b"\x3b\x01\x02\x00\x55": b"\x7b\x01",
        }
        return exact.get(payload, bytes((0x7F, payload[0], 0x11)))

    hll519, hll519_c = _make_kline_session(_hll_519)
    res519 = service_actions.execute_vq_service_action(
        hll519, "nissan.vq.hll.ws.sensor_initialise", "start"
    )
    assert res519["status"] == "completed" and b"\x3b\x01\x02\x00\x55" in hll519_c.requests
    lid_ok[0] = False
    with pytest.raises(ProtocolError, match="0x1103"):
        service_actions.execute_vq_service_action(
            hll519, "nissan.vq.hll.ws.sensor_initialise", "start"
        )
    hll519.close()


def test_poll_state_guards_tx_timeout_teardown_and_empty_bitmap_discovery() -> None:
    # 1. poll before start fails closed across routine, dual_adjust, and UDS routine.
    for prof, aid in (
        ("hvac_can", "nissan.vq.hvac.ws.door_motor_reset"),
        ("afs_can", "nissan.vq.afs.ws.st_angle_adjust"),
        ("tpms_can", "nissan.vq.tpms.ws.id_registration"),
        ("auto_drive_pos_can", "nissan.vq.adp.ws.end_stop_learning"),
    ):
        idle_s, idle_c = _make_can_session(lambda _s, d: d, module_profile=prof)
        with pytest.raises(ProtocolError, match="before start"):
            service_actions.execute_vq_service_action(idle_s, aid, "poll")
        assert idle_c == []
        idle_s.close()

    # 2. HVAC W017 stop & teardown MUST NOT emit SID 0x32 (ECU has no 0x32 stop).
    hvac_s, hvac_c = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else b"\x00\x20\x00\x00\x00"
            if (sid == 0x31 and data == b"\x00")
            else b"\x03\x01"
            if sid == 0x31
            else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
        ),
        module_profile="hvac_can",
    )
    service_actions.execute_vq_service_action(hvac_s, "nissan.vq.hvac.ws.door_motor_reset", "start")
    service_actions.execute_vq_service_action(hvac_s, "nissan.vq.hvac.ws.door_motor_reset", "stop")
    assert not any(sid == 0x32 for sid, _ in hvac_c)
    service_actions.execute_vq_service_action(hvac_s, "nissan.vq.hvac.ws.door_motor_reset", "start")
    hvac_s.release_active_procedures()
    assert not any(sid == 0x32 for sid, _ in hvac_c)
    hvac_s.close()

    # 3. TX-timeout teardown for CAN body_can_io (antenna echoes byte), AFS SpecB (2B 32 02),
    #    and UDS ADP routine (31 02 04 02).
    ant_timeout = [True]

    def _ant_timeout_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            return data
        if sid == 0x30 and data == b"\x00":
            return b"\x00\x7c\x00\x00\x00"
        if sid == 0x30 and data == b"\x03\x20\x03" and ant_timeout[0]:
            ant_timeout[0] = False
            raise IsoTpTimeoutError("dropped ack")
        return data[:2]

    ant_s, ant_c = _make_can_session(_ant_timeout_ecu, module_profile="ikey_can")
    with pytest.raises(IsoTpTimeoutError):
        service_actions.execute_vq_service_action(
            ant_s, "nissan.vq.ikey.at.antenna", "start", {"antenna": 3}
        )
    ant_s.close()
    assert (0x30, b"\x03\x11\x03") in ant_c

    afs_timeout = [True]

    def _afs_timeout_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            return data
        if sid == 0x31 and data == b"\x00":
            return b"\x00\x60\x00\x00\x00"
        if sid == 0x31 and data == b"\x02\x00" and afs_timeout[0]:
            afs_timeout[0] = False
            raise IsoTpTimeoutError("dropped ack")
        if sid == 0x32 and data == b"\x02":
            return b"\x02"
        raise NegativeResponseError(sid, 0x13)

    afs_t, afs_tc = _make_can_session(_afs_timeout_ecu, module_profile="afs_can")
    with pytest.raises(IsoTpTimeoutError):
        service_actions.execute_vq_service_action(
            afs_t, "nissan.vq.afs.ws.st_angle_adjust", "start"
        )
    afs_t.close()
    assert (0x32, b"\x02") in afs_tc and (0x32, b"\x02\x00") not in afs_tc

    uds_timeout = [True]

    def _uds_timeout_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            return data
        if sid == 0x22 and data in (b"\x01\x40", b"\x01\x41"):
            return data + b"\x01"
        if sid == 0x31 and data == b"\x01\x04\x02" and uds_timeout[0]:
            uds_timeout[0] = False
            raise IsoTpTimeoutError("dropped ack")
        return data[:3]

    uds_t, uds_tc = _make_can_session(_uds_timeout_ecu, module_profile="auto_drive_pos_can")
    with pytest.raises(IsoTpTimeoutError):
        service_actions.execute_vq_service_action(
            uds_t, "nissan.vq.adp.ws.end_stop_learning", "start"
        )
    uds_t.close()
    assert (0x31, b"\x02\x04\x02") in uds_tc

    # 4. K-Line TX-timeout teardown: close() sends ONE direct 30 01 00 FF without Fast-Init!
    kl_timeout = [True]

    def _hll_tx_timeout(payload: bytes) -> bytes | None:
        if payload == b"\x81":
            return b"\xc1\x5d\x8f"
        if payload == b"\x82":
            return b"\xc2"
        if payload == b"\x30\x00":
            return b"\x70\x00\x80\x00\x00\x00"
        if payload == b"\x30\x01\x02\x00" and kl_timeout[0]:
            kl_timeout[0] = False
            return None  # simulate TX-attempted timeout
        if payload == b"\x30\x01\x00\xff":
            return b"\x70\x01"
        return bytes((0x7F, payload[0], 0x11))

    kl_s, kl_c = _make_kline_session(_hll_tx_timeout)
    with pytest.raises(KwpKlineTimeoutError):
        service_actions.execute_vq_service_action(
            kl_s, "nissan.vq.hll.at.lamp_test", "start", {"position": 2}
        )
    inits_before_close = kl_c.fast_init_calls
    kl_s.close()
    assert kl_c.fast_init_calls == inits_before_close
    assert b"\x30\x01\x00\xff" in kl_c.requests

    # 5. discover_parameters() with empty bitmap_banks filters dead DIDs on SpecA/SpecB ECUs.
    specb_hvac, _ = _make_can_session(
        lambda sid, data: (
            data if sid == 0x10 else (_ for _ in ()).throw(NegativeResponseError(sid, 0x31))
        ),
        module_profile="hvac_can",
    )
    assert specb_hvac.discover_parameters() == ()
    assert specb_hvac.available_parameters() == ()
    specb_hvac.close()

    specb_tpms, _ = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else (data + b"\x00" * 16)
            if (sid == 0x22 and data == b"\x15\x10")
            else (data + b"\x01")
            if (sid == 0x22 and data == b"\x16\x08")
            else (_ for _ in ()).throw(NegativeResponseError(sid, 0x31))
        ),
        module_profile="tpms_can",
    )
    discovered = {p.key for p in specb_tpms.discover_parameters()}
    assert discovered == {
        "tpms:sensor_id_fl",
        "tpms:sensor_id_fr",
        "tpms:sensor_id_rr",
        "tpms:sensor_id_rl",
        "tpms:tpms_enabled",
    }
    specb_tpms.close()
