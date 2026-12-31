"""Unit tests for FM-platform CAN & K-Line chassis/drivetrain diagnostics (#365).

Covers:
- Diagnostic target registration and delegate wiring across all 13 VQ HR / VHR targets.
- Target-scoped DTC catalog coverage (AWD CAN/K-Line, ABS CAN/K-Line, 4WAS Main/Front, EPS).
- CAN ISO-TP framing (`nissan-chassis-can`), fail-fast on unequipped optional modules,
  live capability bitmap discovery, DID decoders, and fail-closed Service Actions.
- K-Line ISO 14230 PR_DDL2 framing (`nissan-chassis-kline`), field-verified `41650-JK500`
  (`1A 80/81`, `SID 0xA3` DTCs, `0xAC 81` + `21 81 04 01` batching, `30 00` bitmap,
  `30 02 <raw> 00` / `30 02 00 FF`), and `47660-JK51A` ABS (`EV=604`) decoders & calibrations.
"""

from __future__ import annotations

import types
from typing import TYPE_CHECKING, Any, cast

import pytest
from nulz_studio_sdk import (
    IsoTpTimeoutError,
    NegativeResponseError,
    ProtocolError,
    verify_plugin_contract,
)

from tools.nulz_vq_plugin import (
    build_plugin_zip,
    diagnostics,
    protocols_chassis_can,
    protocols_chassis_dids,
    protocols_chassis_kline,
    service_actions,
    service_actions_chassis,
)
from tools.nulz_vq_plugin import plugin as plugin_mod
from tools.nulz_vq_plugin.kwp2000_kline import KwpKlineTimeoutError, _encode_kwp2000_frame

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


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


class _FakeKlineConnection:
    """In-memory ISO 14230 K-Line transport recording raw KWP2000 service requests."""

    def __init__(
        self,
        handler: Callable[[bytes], bytes | None],
        *,
        target_addr: int = 0x22,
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
        # Decode ISO 14230 header (short 0x80|len or extended 0x80 + len byte).
        fmt = frame[0]
        if fmt & 0x3F:
            hdr_len = 3
            pay_len = fmt & 0x3F
        else:
            hdr_len = 4
            pay_len = frame[3]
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
    module_profile: str,
    target_addr: int | None = None,
    fast_poll_mode: str = "auto",
    listen_only: bool = False,
    fail_init: bool = False,
) -> tuple[protocols_chassis_kline.NissanChassisKlineSession, _FakeKlineConnection]:
    prof = protocols_chassis_dids.resolve_chassis_kline_profile(
        module_profile, target_addr=target_addr
    )
    eff_addr = prof.default_target_addr if target_addr is None else target_addr
    conn = _FakeKlineConnection(
        handler,
        target_addr=eff_addr,
        source_addr=0xF1,
        listen_only=listen_only,
        fail_init=fail_init,
    )
    now = [100.0]

    def _clock() -> float:
        now[0] += 0.01
        return now[0]

    sess = protocols_chassis_kline.NissanChassisKlineSession(
        cast("Any", conn),
        module_profile=module_profile,
        target_addr=eff_addr,
        fast_poll_mode=fast_poll_mode,
        clock=_clock,
        sleep=lambda _s: None,
    )
    sess.open()
    return sess, conn


# ---------------------------------------------------------------------------
# 1. DTC catalog & target registration
# ---------------------------------------------------------------------------


def test_chassis_dtc_catalog_and_delegate_contracts() -> None:
    prov = diagnostics.VqDiagnosticsProvider()
    targets = {t.target_id: t for t in prov.diagnostic_targets()}
    assert len(targets) == 13

    # Every newly added target has non-empty target-scoped C3P DTC descriptions.
    awd_can = prov.dtc_descriptions_for_target("nissan.vq.awd")
    awd_kl = prov.dtc_descriptions_for_target("nissan.vq.awd_kline")
    abs_can = prov.dtc_descriptions_for_target("nissan.vq.abs")
    abs_kl = prov.dtc_descriptions_for_target("nissan.vq.abs_kline")
    was_main = prov.dtc_descriptions_for_target("nissan.vq.4was_main")
    was_front = prov.dtc_descriptions_for_target("nissan.vq.4was_front")
    eps = prov.dtc_descriptions_for_target("nissan.vq.eps")

    assert len(awd_can) == 18
    assert awd_can == awd_kl
    for code in ("C1201", "C1204", "C1211", "P1804", "P1826", "U1000", "U1010"):
        assert code in awd_can
    assert len(abs_can) == 122
    assert "C1B63" in abs_can and "C10D7" in abs_can
    assert len(abs_kl) == 102
    assert "C1197" in abs_kl and "C1114" in abs_kl and "C1138" in abs_kl
    assert len(was_main) == 36
    assert "C1900" in was_main and "C1933" in was_main
    assert len(was_front) == 23
    assert "C1621" in was_front and "C1686" in was_front
    assert len(eps) == 26
    assert "C1606" in eps and "C1612" in eps and "U14FE" in eps

    # Target-scoped descriptions prevent cross-module wording collisions.
    assert awd_can["U1000"] != was_main["U1000"]
    assert awd_can["U1000"] != eps["U1000"]

    # Delegates wrap both CAN and K-Line chassis sessions and require confirmed=True on clear.
    can_sess, _ = _make_can_session(lambda _s, _d: b"\x00", module_profile="awd_can")
    kl_sess, _ = _make_kline_session(
        lambda p: b"\xc1\x5d\x8f" if p == b"\x81" else b"\xe3\x00",
        module_profile="awd_kline",
    )
    for sess in (can_sess, kl_sess):
        delegate = prov.create_provider(sess)
        assert delegate is not None
        assert delegate.protocol_id == sess.protocol_id
        with pytest.raises(ProtocolError, match="confirmed=True"):
            delegate.clear_dtcs(confirmed=False)
        sess.close()


# ---------------------------------------------------------------------------
# 2. CAN chassis framing, fail-fast on unequipped optional targets, decoders
# ---------------------------------------------------------------------------


def test_chassis_can_unequipped_optional_modules_fail_fast_on_first_timeout() -> None:
    for profile, tx_id, rx_id in (
        ("4was_main", 0x753, 0x773),
        ("4was_front", 0x701, 0x721),
        ("eps_can", 0x742, 0x762),
    ):

        def _timeout_ecu(sid: int, _data: bytes) -> bytes:
            raise IsoTpTimeoutError(f"no response on 0x{sid:02X}")

        sess, calls = _make_can_session(
            _timeout_ecu, module_profile=profile, tx_id=tx_id, rx_id=rx_id
        )
        with pytest.raises(IsoTpTimeoutError):
            sess.read_dtcs(timeout_s=0.5)
        # Must fail fast on the very first 10 C0 probe without cascading 0x17/0x18/0x19.
        assert calls == [(0x10, b"\xc0")]
        sess.close()


def test_chassis_can_awd_abs_4was_eps_live_decoders_and_dtc_fallbacks() -> None:
    # 1. AWD CAN (EV=778): 0x17 NRC 0x11 -> 0x18 00 fallback, 14 FF 00 -> 14 FF FF, DID discovery.
    awd_dids: dict[int, bytes] = {
        0x1100: bytes((0xF0, 0x00, 0x00, 0x00)),  # 0x1101..0x1104 supported
        0x1200: bytes((0xF0, 0x80, 0x00, 0x00)),  # 0x1201..0x1204, 0x1209 supported
        0x1300: bytes((0x10, 0x00, 0x00, 0x00)),  # 0x1304 supported
        0x1101: bytes((120,)),  # 14.40 V
        0x1103: bytes((42,)),  # 0.84 A
        0x1104: bytes((50,)),  # 3*50 - 50 = 100 Nm
        0x1201: (12800).to_bytes(2, "big"),  # 50.00 km/h
        0x1209: (-150 & 0xFFFF).to_bytes(2, "big"),  # -15.0 deg
        0x1304: bytes((1,)),  # warn lamp ON
    }
    s3_tripped = [False]

    def _awd_can_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\xc0", b"\x81"):
            return data
        if sid == 0x17:
            raise NegativeResponseError(0x17, 0x11)
        if sid == 0x18 and data == b"\x00\xff\x00":
            return bytes((0x01, 0x52, 0x04, 0x60))  # C1204 confirmed
        if sid == 0x14 and data == b"\xff\x00":
            raise NegativeResponseError(0x14, 0x12)
        if sid == 0x14 and data == b"\xff\xff":
            return b"\xff\xff"
        if sid == 0x21 and data == b"\x10":
            return b"\x1041650JK50A"
        if sid == 0x22:
            did = (data[0] << 8) | data[1]
            if did == 0x1103 and not s3_tripped[0]:
                s3_tripped[0] = True
                raise NegativeResponseError(0x22, 0x80)
            if did in awd_dids:
                return data + awd_dids[did]
            raise NegativeResponseError(0x22, 0x31)
        raise NegativeResponseError(sid, 0x11)

    sess, _ = _make_can_session(_awd_can_ecu, module_profile="awd_can")
    dtcs = sess.read_dtcs()
    assert [d.code for d in dtcs] == ["C1204"]
    assert sess.clear_dtcs() is True
    info = sess.read_ecu_info()
    assert info.part_number == "41650JK50A"
    params = sess.discover_parameters()
    param_keys = {p.key for p in params}
    assert "awd:ets_solenoid_a" in param_keys
    assert "awd:steering_angle_deg" in param_keys
    assert "awd:wheel_speed_fr_kmh" in param_keys
    assert "awd:coupling_temp" not in param_keys

    sess.select_parameters(
        [
            "awd:battery_v",
            "awd:ets_solenoid_a",
            "awd:req_eng_torque_nm",
            "awd:wheel_speed_fr_kmh",
            "awd:steering_angle_deg",
            "awd:awd_warn_lamp",
        ]
    )
    sample = sess.poll_once()
    assert sample.values["awd:battery_v"] == pytest.approx(14.4)
    assert sample.values["awd:ets_solenoid_a"] == pytest.approx(0.84)
    assert sample.values["awd:req_eng_torque_nm"] == pytest.approx(100.0)
    assert sample.values["awd:wheel_speed_fr_kmh"] == pytest.approx(50.0)
    assert sample.values["awd:steering_angle_deg"] == pytest.approx(-15.0)
    assert sample.values["awd:awd_warn_lamp"] == pytest.approx(1.0)
    sess.close()

    # 2. ABS CAN (EV=603/681): wheel order FL/FR/RL/RR, 1/24 RPM, bitfield deduplication.
    abs_dids: dict[int, bytes] = {
        0x1102: bytes((60,)),  # FL
        0x1103: bytes((62,)),  # FR
        0x1117: bytes(((-10) & 0xFF,)),  # -1.90 m/s2
        0x111A: bytes((128,)),  # 0.00 G
        0x1208: (-450 & 0xFFFF).to_bytes(2, "big"),  # -45.0 deg
        0x1209: (100).to_bytes(2, "big"),  # 32.55 bar
        0x120C: (2400).to_bytes(2, "big"),  # 100.0 rpm FR
        0x1210: (-20 & 0xFFFF).to_bytes(2, "big"),  # -5.43 deg/s
        0x1306: bytes((0b0000_1010,)),  # MSB-0: b4=vdc(0x08)=1, b5=tcs(0x04)=0, b6=abs(0x02)=1
    }

    def _abs_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            return data
        if sid == 0x22:
            did = (data[0] << 8) | data[1]
            if did in abs_dids:
                return data + abs_dids[did]
        raise NegativeResponseError(sid, 0x31)

    abs_sess, abs_calls = _make_can_session(_abs_ecu, module_profile="abs_can")
    abs_sess.select_parameters(
        [
            "abs:wheel_speed_fl_kmh",
            "abs:wheel_speed_fr_kmh",
            "abs:side_g_ms2",
            "abs:decel_g",
            "abs:steering_angle_deg",
            "abs:brake_pressure_bar",
            "abs:wheel_rpm_fr",
            "abs:yaw_rate_deg_s",
            "abs:vdc_signal",
            "abs:tcs_signal",
            "abs:abs_signal",
        ]
    )
    abs_sample = abs_sess.poll_once()
    assert abs_sample.values["abs:wheel_speed_fl_kmh"] == pytest.approx(60.0)
    assert abs_sample.values["abs:wheel_speed_fr_kmh"] == pytest.approx(62.0)
    assert abs_sample.values["abs:side_g_ms2"] == pytest.approx(-1.9)
    assert abs_sample.values["abs:decel_g"] == pytest.approx(0.0)
    assert abs_sample.values["abs:steering_angle_deg"] == pytest.approx(-45.0)
    assert abs_sample.values["abs:brake_pressure_bar"] == pytest.approx(32.55)
    assert abs_sample.values["abs:wheel_rpm_fr"] == pytest.approx(100.0)
    assert abs_sample.values["abs:yaw_rate_deg_s"] == pytest.approx(-5.43)
    assert abs_sample.values["abs:vdc_signal"] == pytest.approx(1.0)
    assert abs_sample.values["abs:tcs_signal"] == pytest.approx(0.0)
    assert abs_sample.values["abs:abs_signal"] == pytest.approx(1.0)
    # DID 0x1306 must be requested only once despite 3 bitfield channels selected.
    assert sum(1 for sid, d in abs_calls if sid == 0x22 and d == b"\x13\x06") == 1
    abs_sess.close()

    # 3. 4WAS Main (EV=321) & EPS (EV=754/774/1032) must NOT expose 0x14xx Freeze Frame DIDs.
    for profile in ("4was_main", "4was_front", "eps_can", "tcm_can"):
        prof = protocols_chassis_dids.resolve_chassis_can_profile(profile)
        assert prof.dids == ()
        assert prof.default_poll_keys == ()
        assert prof.bitmap_banks == ()
    # No chassis profile anywhere exposes 0x14xx Freeze Frame DIDs as live telemetry.
    for prof in (
        *protocols_chassis_dids.CHASSIS_CAN_PROFILES.values(),
        *protocols_chassis_dids.CHASSIS_KLINE_PROFILES.values(),
    ):
        assert all((spec.did & 0xFF00) != 0x1400 for spec in prof.dids)


# ---------------------------------------------------------------------------
# 3. K-Line PR_DDL2 field-verified 41650-JK500 AWD & EV=604 ABS
# ---------------------------------------------------------------------------


def test_chassis_kline_awd_jk500_field_verified_wire_protocol() -> None:
    """Verify exact NV36 41650-JK500 K-Line wire contract (0x22, 1A 81, 0xA3, 0xAC, 0x30)."""
    ac_list: list[int] = []
    did_values: dict[int, bytes] = {
        0x1110: bytes((0x12,)),  # 0.36 A
        0x1202: (350).to_bytes(2, "big"),  # 1.367 km/h FR
        0x1203: (352).to_bytes(2, "big"),  # 1.375 km/h FL
        0x1204: (783).to_bytes(2, "big"),  # 3.059 km/h RR
        0x1205: (780).to_bytes(2, "big"),  # 3.047 km/h RL
        0x1206: (11418).to_bytes(2, "big"),  # 44.60 kgm ETS TETS
        # 0x1301: b2=1 (eng_speed=1, 0x20), b3=0 (stop_lamp inverted -> 1), b5=1 (snow=1, 0x04),
        # b6=1 (air_bleed inverted -> 0)
        0x1301: bytes((0x20 | 0x04 | 0x02,)),
        # 0x1302: b4=0 (warn lamp inverted -> 1), b5=1 (actuator inverted -> 0)
        0x1302: bytes((0x04,)),
        # 0x1304: b2L2=2 (0x20 -> 2), b4L2=0 (0x00 -> 1), b6L2=1 (0x01 -> 3)
        0x1304: bytes((0x20 | 0x01,)),
        0x1305: bytes((0x01,)),  # b7=1 -> parking_brake_sw=1
        0x1605: bytes((0x85,)),  # ECM CAN diag counter = 0x85 & 0x3F = 5
    }
    active_io: dict[int, int] = {}

    def _jk500(payload: bytes) -> bytes:  # noqa: PLR0911
        sid = payload[0]
        if sid == 0x81:
            return b"\xc1\x5d\x8f"
        if sid == 0x82:
            return b"\xc2"
        if sid == 0x3E:
            return b"\x7e"
        if sid == 0x1A and payload == b"\x1a\x80":
            return b"\x5a\x00\x00"
        if sid == 0x1A and payload == b"\x1a\x81":
            return b"\x5a\x00JK500"
        if sid == 0x1A:
            return bytes((0x7F, 0x1A, 0x12))
        if sid == 0xA3:
            return b"\xe3\x01\xd0\x00\x02"  # U1000, status 0x02
        if sid == 0x14 and payload == b"\x14\xff\x00":
            return b"\x54\xff\x00"
        if sid == 0x22 and len(payload) == 3:
            # Bitmap banks
            bank = (payload[1] << 8) | payload[2]
            if bank == 0x1100:
                return b"\x62\x11\x00\x00\x01\x00\x00"  # 0x1110 only (NOT 0x1101!)
            if bank == 0x1200:
                return b"\x62\x12\x00\x7c\x00\x00\x00"  # 0x1202..0x1206
            if bank == 0x1300:
                return b"\x62\x13\x00\xd8\x00\x00\x00"  # 0x1301, 0x1302, 0x1304, 0x1305
            if bank == 0x1600:
                return b"\x62\x16\x00\x08\x00\x00\x00"  # 0x1605
            return bytes((0x7F, 0x22, 0x31))
        if sid == 0x22 and len(payload) == 5 and payload[3:] == b"\x04\x01":
            did = (payload[1] << 8) | payload[2]
            if did in did_values:
                return b"\x62" + payload[1:3] + did_values[did]
            return bytes((0x7F, 0x22, 0x31))
        if sid == 0xAC and payload[1] == 0x81:
            ac_list.clear()
            idx = 2
            while idx + 2 < len(payload):
                assert payload[idx] == 0x02
                ac_list.append((payload[idx + 1] << 8) | payload[idx + 2])
                idx += 3
            return b"\xec\x81"
        if sid == 0x21 and payload == b"\x21\x81\x04\x01":
            return b"\x61\x81" + b"".join(did_values[d] for d in ac_list)
        if sid == 0x30 and payload == b"\x30\x00":
            return b"\x70\x00\x40\x00\x00\x00"  # Exact JK500: IOLocalID 0x02 ONLY!
        if sid == 0x30 and len(payload) == 4:
            lid, val, opt = payload[1], payload[2], payload[3]
            if opt == 0x00:
                active_io[lid] = val
            elif opt == 0xFF:
                active_io.pop(lid, None)
            return bytes((0x70, lid))
        return bytes((0x7F, sid, 0x11))

    sess, conn = _make_kline_session(_jk500, module_profile="awd_kline")
    info = sess.read_ecu_info()
    assert info.part_number == "JK500"

    dtcs = sess.read_dtcs()
    assert len(dtcs) == 1
    assert dtcs[0].code == "U1000"
    assert dtcs[0].status_byte == 0x02
    assert sess.clear_dtcs() is True

    # Discover live DIDs and verify 6-DID 0xAC 81 + 21 81 04 01 batch fast-poll.
    discovered = {p.key for p in sess.discover_parameters()}
    assert "awd:ets_solenoid_a" in discovered
    assert "awd:wheel_speed_fr_kmh" in discovered
    assert "awd:ets_tets_kgm" in discovered
    assert "awd:can_ecm_diag" in discovered

    sample1 = sess.poll_once(timeout_s=0.35)  # Studio _MAX_POLL_TIMEOUT_S
    assert sample1.values["awd:ets_solenoid_a"] == pytest.approx(0.36)
    assert sample1.values["awd:wheel_speed_fr_kmh"] == pytest.approx(350 / 256.0)
    assert sample1.values["awd:wheel_speed_rr_kmh"] == pytest.approx(783 / 256.0)
    assert sample1.values["awd:ets_tets_kgm"] == pytest.approx(11418 / 256.0)

    # Second poll must reuse cached 0xAC list without re-sending 0xAC 81.
    ac_count_before = sum(1 for r in conn.requests if r and r[0] == 0xAC)
    sample2 = sess.poll_once(timeout_s=0.35)
    ac_count_after = sum(1 for r in conn.requests if r and r[0] == 0xAC)
    assert ac_count_before == 1
    assert ac_count_after == 1
    assert sample2.values["awd:ets_solenoid_a"] == pytest.approx(0.36)

    # Verify bitfields, inverted bits, 2-bit mapped modes, and CAN diag masking.
    sess.select_parameters(
        [
            "awd:eng_speed_sig",
            "awd:stop_lamp_sw",
            "awd:snow_mode_sw",
            "awd:air_bleed_sw",
            "awd:awd_warn_lamp",
            "awd:ets_actuator",
            "awd:dis_tire_mon",
            "awd:awd_mode_mon",
            "awd:awd_mode_sw",
            "awd:parking_brake_sw",
            "awd:can_ecm_diag",
        ]
    )
    bf_sample = sess.poll_once()
    assert bf_sample.values["awd:eng_speed_sig"] == pytest.approx(1.0)
    assert bf_sample.values["awd:stop_lamp_sw"] == pytest.approx(1.0)
    assert bf_sample.values["awd:snow_mode_sw"] == pytest.approx(1.0)
    assert bf_sample.values["awd:air_bleed_sw"] == pytest.approx(0.0)
    assert bf_sample.values["awd:awd_warn_lamp"] == pytest.approx(1.0)
    assert bf_sample.values["awd:ets_actuator"] == pytest.approx(0.0)
    assert bf_sample.values["awd:dis_tire_mon"] == pytest.approx(2.0)
    assert bf_sample.values["awd:awd_mode_mon"] == pytest.approx(1.0)
    assert bf_sample.values["awd:awd_mode_sw"] == pytest.approx(3.0)
    assert bf_sample.values["awd:parking_brake_sw"] == pytest.approx(1.0)
    assert bf_sample.values["awd:can_ecm_diag"] == pytest.approx(5.0)

    # Fail-closed Service Action gating on JK500:
    # - ETS Air Bleeding (IOLocalID 0x01) MUST fail closed with ZERO 30 01 frames sent.
    with pytest.raises(ProtocolError, match="not supported"):
        service_actions.execute_vq_service_action(
            sess, "nissan.vq.awd_kline.ws.ets_air_bleeding", "start"
        )
    assert not any(r[:2] == b"\x30\x01" for r in conn.requests)

    # - ETS S/V (IOLocalID 0x02) succeeds: 30 02 00 00 (0.00 A) -> update 30 02 19 00 (0.50 A)
    #   and close() automatically sends 30 02 00 FF before 0x82 StopCommunication!
    res_start = service_actions.execute_vq_service_action(
        sess, "nissan.vq.awd_kline.at.ets_solenoid", "start", {"current_a": 0.0}
    )
    assert res_start["status"] == "running" and res_start["completed"] is False
    assert active_io[0x02] == 0x00
    assert b"\x30\x02\x00\x00" in conn.requests

    res_upd = service_actions.execute_vq_service_action(
        sess, "nissan.vq.awd_kline.at.ets_solenoid", "update", {"current_a": 0.5}
    )
    assert res_upd["values"]["commanded_current_a"] == pytest.approx(0.5)
    assert active_io[0x02] == 0x19
    assert b"\x30\x02\x19\x00" in conn.requests

    sess.close()
    assert 0x02 not in active_io
    assert b"\x30\x02\x00\xff" in conn.requests
    assert b"\x82" in conn.requests


def test_chassis_kline_fallback_and_unequipped_fail_fast() -> None:
    # 1. Unequipped K-Line ECU (e.g., late V36 with CAN AWD/ABS) fails fast on scan timeout.
    sess_absent, conn_absent = _make_kline_session(
        lambda _p: None,
        module_profile="abs_kline",
        fail_init=True,
    )
    with pytest.raises(KwpKlineTimeoutError):
        sess_absent.read_dtcs(timeout_s=0.8)
    assert conn_absent.fast_init_calls == 1
    sess_absent.close()

    # 2. If 0xA3/0xA2/0x18/0x17 are all rejected with NRC, read_dtcs fails closed (raises).
    sess_nrc, _ = _make_kline_session(
        lambda p: b"\xc1\x5d\x8f" if p == b"\x81" else bytes((0x7F, p[0], 0x11)),
        module_profile="abs_kline",
    )
    with pytest.raises(NegativeResponseError):
        sess_nrc.read_dtcs()
    sess_nrc.close()

    # 3. 0xAC NRC 0x11 gracefully falls back to individual 22 <DID> 04 01 polling.
    def _abs_no_ac(payload: bytes) -> bytes:
        sid = payload[0]
        if sid == 0x81:
            return b"\xc1\x5d\x8f"
        if sid == 0xAC:
            return bytes((0x7F, 0xAC, 0x11))
        if sid == 0x22 and payload == b"\x22\x11\x03\x04\x01":
            return b"\x62\x11\x03\x28"  # 40 km/h FR
        return bytes((0x7F, sid, 0x11))

    sess_abs, _ = _make_kline_session(_abs_no_ac, module_profile="abs_kline")
    sess_abs.select_parameters(["abs:wheel_speed_fr_kmh"])
    sample = sess_abs.poll_once()
    assert sample.values["abs:wheel_speed_fr_kmh"] == pytest.approx(40.0)
    assert sess_abs._0xac_supported is False
    sess_abs.close()


# ---------------------------------------------------------------------------
# 4. Fail-closed Service Action capability gating across all chassis targets
# ---------------------------------------------------------------------------


def test_chassis_service_actions_capability_gating_and_target_isolation() -> None:
    assert len(service_actions_chassis.CHASSIS_SERVICE_ACTION_DEFS) == 14
    assert "nissan.vq.abs.at.abs_motor" not in service_actions_chassis.CHASSIS_ACTIONS_BY_ID

    # 1. ABS CAN: multi-bank 31 00 + 31 20 bitmap for Roller Bench Mode (RID 0x23)
    #    plus 30 00 bitmap for one-shot SAS (0x16) and Decel-G (0x1C) calibrations.
    abs_bm30 = bytes((0x00, 0x00, 0x04, 0x10))  # 0x16, 0x1C
    abs_bm31_00 = bytes((0x00, 0x00, 0x00, 0x01))  # has_next=True
    abs_bm31_20 = bytes((0x20, 0x00, 0x00, 0x00))  # 0x20 + 3 = 0x23

    def _abs_can(sid: int, data: bytes) -> bytes:  # noqa: PLR0911
        if sid == 0x10:
            return data
        if sid == 0x30 and data == b"\x00":
            return b"\x00" + abs_bm30
        if sid == 0x30:
            return data[:2]
        if sid == 0x31 and data == b"\x00":
            return b"\x00" + abs_bm31_00
        if sid == 0x31 and data == b"\x20":
            return b"\x20" + abs_bm31_20
        if sid == 0x31 and data == b"\x23\x00\x01":
            return b"\x23\x01"  # in progress
        if sid == 0x31 and data == b"\x23\x01":
            return b"\x23\x02"  # complete
        if sid == 0x32:
            return data[:1]
        raise NegativeResponseError(sid, 0x11)

    abs_sess, abs_calls = _make_can_session(_abs_can, module_profile="abs_can")

    # Target mismatch guard: ABS session MUST NOT execute AWD CAN action!
    with pytest.raises(ProtocolError, match="target mismatch"):
        service_actions.execute_vq_service_action(
            abs_sess, "nissan.vq.awd.at.ets_solenoid", "start", {"current_a": 0.2}
        )

    # ABS CAN one-shot SAS (30 16 00 00) & Decel-G (30 1C 00 00): completed immediately, no 0x11.
    res_sas = service_actions.execute_vq_service_action(
        abs_sess, "nissan.vq.abs.ws.st_angle_adjust", "start"
    )
    assert res_sas["status"] == "completed" and res_sas["completed"] is True
    assert (0x30, b"\x16\x00\x00") in abs_calls
    assert abs_sess.is_io_active(0x16) is False
    tx_before = len(abs_calls)
    res_stop = service_actions.execute_vq_service_action(
        abs_sess, "nissan.vq.abs.ws.st_angle_adjust", "stop"
    )
    assert res_stop["status"] == "stopped" and len(abs_calls) == tx_before

    # Roller Bench Mode checks Bank 1 + Bank 2 (0x23) -> start -> poll -> complete.
    rb_start = service_actions.execute_vq_service_action(
        abs_sess, "nissan.vq.abs.ws.roller_bench_mode", "start", {"activate": True}
    )
    assert rb_start["status"] == "running" and rb_start["completed"] is False
    rb_poll = service_actions.execute_vq_service_action(
        abs_sess, "nissan.vq.abs.ws.roller_bench_mode", "poll"
    )
    assert rb_poll["status"] == "completed" and rb_poll["completed"] is True
    abs_sess.close()
    assert (0x30, b"\x16\x11") not in abs_calls
    assert (0x30, b"\x1c\x11") not in abs_calls

    # 2. TCM 7AT CAN (0x7E1/0x7E9): G-Sensor Calibration (31 01 00) gated by 31 00 bit 0x01.
    tcm_sess, tcm_calls = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else (
                b"\x00\x80\x00\x00\x00"
                if (sid == 0x31 and data == b"\x00")
                else b"\x01\x02"
                if sid == 0x31
                else b""
            )
        ),
        module_profile="tcm_can",
    )
    gcal = service_actions.execute_vq_service_action(
        tcm_sess, "nissan.vq.tcm_can.ws.g_sensor_calibration", "start"
    )
    assert gcal["status"] == "completed"
    assert (0x31, b"\x01\x00") in tcm_calls
    tcm_sess.close()

    # 3. EPS CAN (0x742/0x762): live bitmap routing (30 16 start/poll w/o 0x11 vs 31 01).
    eps_specb, eps_b_calls = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else (
                b"\x00\x00\x00\x04\x00"
                if (sid == 0x30 and data == b"\x00")
                else b"\x16\x01"
                if (sid == 0x30 and data == b"\x16\x00")
                else b"\x16\x02"
                if (sid == 0x30 and data == b"\x16\x01")
                else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
            )
        ),
        module_profile="eps_can",
    )
    res_eps_b = service_actions.execute_vq_service_action(
        eps_specb, "nissan.vq.eps.ws.st_angle_adjust", "start"
    )
    assert res_eps_b["values"]["wire_mode"] == "sid30_lid16"
    assert res_eps_b["completed"] is False
    res_eps_b_poll = service_actions.execute_vq_service_action(
        eps_specb, "nissan.vq.eps.ws.st_angle_adjust", "poll"
    )
    assert res_eps_b_poll["status"] == "completed" and res_eps_b_poll["completed"] is True
    assert eps_specb.is_io_active(0x16) is False
    eps_specb.close()
    assert (0x30, b"\x16\x11") not in eps_b_calls

    # EPS EV=774 stop/close while active clears local tracking without sending nonexistent 30 16 11.
    eps_b2, eps_b2_calls = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else (
                b"\x00\x00\x00\x04\x00"
                if (sid == 0x30 and data == b"\x00")
                else b"\x16\x01"
                if (sid == 0x30 and data == b"\x16\x00")
                else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
            )
        ),
        module_profile="eps_can",
    )
    service_actions.execute_vq_service_action(eps_b2, "nissan.vq.eps.ws.st_angle_adjust", "start")
    assert eps_b2.is_io_active(0x16) is True
    service_actions.execute_vq_service_action(eps_b2, "nissan.vq.eps.ws.st_angle_adjust", "stop")
    assert eps_b2.is_io_active(0x16) is False
    eps_b2.close()
    assert (0x30, b"\x16\x11") not in eps_b2_calls

    # Malformed 30 00 bitmap or NRC 0x22 MUST fail closed (never fall through to 0x31 0x01 NVM).
    for bad_30 in (b"\x00\x01", None):
        eps_bad, bad_calls = _make_can_session(
            lambda sid, data, _b=bad_30: (
                data
                if sid == 0x10
                else (
                    (
                        _b
                        if _b is not None
                        else (_ for _ in ()).throw(NegativeResponseError(0x30, 0x22))
                    )
                    if (sid == 0x30 and data == b"\x00")
                    else b"\x00\x80\x00\x00\x00"
                    if (sid == 0x31 and data == b"\x00")
                    else b"\x01\x02"
                )
            ),
            module_profile="eps_can",
        )
        with pytest.raises(ProtocolError):
            service_actions.execute_vq_service_action(
                eps_bad, "nissan.vq.eps.ws.st_angle_adjust", "start"
            )
        assert not any(sid == 0x31 for sid, _ in bad_calls)
        eps_bad.close()

    eps_speca, _ = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else (
                b"\x00\x80\x00\x00\x00"
                if (sid == 0x31 and data == b"\x00")
                else b"\x01\x02"
                if sid == 0x31
                else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
            )
        ),
        module_profile="eps_can",
    )
    res_eps_a = service_actions.execute_vq_service_action(
        eps_speca, "nissan.vq.eps.ws.st_angle_adjust", "start"
    )
    assert res_eps_a["values"]["wire_mode"] == "sid31_rid01"
    assert res_eps_a["completed"] is True
    eps_speca.close()

    eps_none, _ = _make_can_session(
        lambda sid, data: (
            data if sid == 0x10 else (_ for _ in ()).throw(NegativeResponseError(sid, 0x11))
        ),
        module_profile="eps_can",
    )
    with pytest.raises(ProtocolError, match="not supported"):
        service_actions.execute_vq_service_action(
            eps_none, "nissan.vq.eps.ws.st_angle_adjust", "start"
        )
    eps_none.close()

    # 4. 4WAS Main Self Diagnostic Mode (30 01 20) auto-releases 30 01 11 on close().
    was_sess, was_calls = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else (b"\x00\x80\x00\x00\x00" if (sid == 0x30 and data == b"\x00") else data[:2])
        ),
        module_profile="4was_main",
    )
    was_res = service_actions.execute_vq_service_action(
        was_sess, "nissan.vq.4was_main.at.self_diagnostic_mode", "start"
    )
    assert was_res["status"] == "running"
    assert (0x30, b"\x01\x20") in was_calls
    was_sess.close()
    assert (0x30, b"\x01\x11") in was_calls


def test_chassis_kline_abs_calibrations_and_packaging_contract(tmp_path: Path) -> None:
    # K-Line ABS (target 0x28): 30 00 with 0x16/0x1C/0x1D/0x1E + DID 0x1101.
    def _abs_kline(payload: bytes) -> bytes:
        sid = payload[0]
        if sid == 0x81:
            return b"\xc1\x5d\x8f"
        if sid == 0x82:
            return b"\xc2"
        if sid == 0x22 and payload == b"\x22\x11\x00":
            return b"\x62\x11\x00\x80\x00\x00\x00"  # DID 0x1101 supported
        if sid == 0x30 and payload == b"\x30\x00":
            return b"\x70\x00\x00\x00\x04\x1c"  # 0x16, 0x1C, 0x1D, 0x1E
        if sid == 0x30 and len(payload) == 4:
            return bytes((0x70, payload[1]))
        return bytes((0x7F, sid, 0x11))

    kl_abs, conn = _make_kline_session(_abs_kline, module_profile="abs_kline")
    for aid, lid in (
        ("nissan.vq.abs_kline.ws.st_angle_adjust", 0x16),
        ("nissan.vq.abs_kline.ws.decel_g_cal", 0x1C),
        ("nissan.vq.abs_kline.ws.side_g_cal", 0x1D),
        ("nissan.vq.abs_kline.ws.press_sen_cal", 0x1E),
    ):
        res = service_actions.execute_vq_service_action(kl_abs, aid, "start")
        assert res["status"] == "running"
        assert bytes((0x30, lid, 0x00, 0x00)) in conn.requests
        stop_res = service_actions.execute_vq_service_action(kl_abs, aid, "stop")
        assert stop_res["status"] == "stopped"
        assert bytes((0x30, lid, 0x00, 0xFF)) in conn.requests
    kl_abs.close()

    # Verify full self-contained plugin ZIP passes Studio SDK v1.5 contract cleanly.
    summary = build_plugin_zip.build_plugin_archive(output_dir=tmp_path)
    report = verify_plugin_contract(summary.zip_path, api_version="1.5")
    assert report.passed is True, f"contract errors={report.errors}, warnings={report.warnings}"
    assert report.errors == ()
    assert report.warnings == ()
    assert plugin_mod.create_plugin().chassis_can_protocol.protocol_id == "nissan-chassis-can"
    assert plugin_mod.create_plugin().chassis_kline_protocol.protocol_id == "nissan-chassis-kline"


# ---------------------------------------------------------------------------
# 5. Edge-case hardening: TX-attempted safety, update gating, echo validation,
#    K-Line 0xAC timeout/NRC recovery, tester_present, close(), and fail-fast
# ---------------------------------------------------------------------------


def test_chassis_can_hardening_tx_attempted_update_echo_and_session_cache() -> None:
    # 1. op="update" without prior active start MUST raise ProtocolError with zero 0x30 TX.
    awd_sess, awd_calls = _make_can_session(
        lambda sid, data: data if sid == 0x10 else b"\x00\x80\x00\x00\x00",
        module_profile="awd_can",
    )
    with pytest.raises(ProtocolError, match="before start"):
        service_actions.execute_vq_service_action(
            awd_sess, "nissan.vq.awd.at.ets_solenoid", "update", {"current_a": 0.4}
        )
    assert not any(sid == 0x30 for sid, _ in awd_calls)
    awd_sess.close()

    # 2. Timeout on start marks LID TX-attempted so stop() and close() still transmit 30 01 11.
    fail_start = [True]

    def _timeout_start_ecu(sid: int, data: bytes) -> bytes:
        if sid == 0x10:
            return data
        if sid == 0x30 and data == b"\x00":
            return b"\x00\x80\x00\x00\x00"
        if sid == 0x30 and data.startswith(b"\x01\x20") and fail_start[0]:
            fail_start[0] = False
            raise IsoTpTimeoutError("lost start response")
        if sid == 0x30:
            return data[:2]
        raise NegativeResponseError(sid, 0x11)

    tx_sess, tx_calls = _make_can_session(_timeout_start_ecu, module_profile="awd_can")
    with pytest.raises(IsoTpTimeoutError):
        service_actions.execute_vq_service_action(
            tx_sess, "nissan.vq.awd.at.ets_solenoid", "start", {"current_a": 0.4}
        )
    assert tx_sess.is_io_active(0x01) is True
    stop_res = service_actions.execute_vq_service_action(
        tx_sess, "nissan.vq.awd.at.ets_solenoid", "stop"
    )
    assert stop_res["status"] == "stopped"
    assert (0x30, b"\x01\x11") in tx_calls
    tx_sess.close()

    # 3. Missing LID/RID echo or missing routine status byte MUST raise ProtocolError.
    bad_echo_sess, _ = _make_can_session(
        lambda sid, data: (
            data
            if sid == 0x10
            else (
                b"\x00\x80\x00\x00\x00"
                if (sid == 0x31 and data == b"\x00")
                else b"\x01"  # missing status byte!
                if sid == 0x31
                else b"\x99"  # wrong LID echo!
            )
        ),
        module_profile="tcm_can",
    )
    with pytest.raises(ProtocolError, match="unexpected SID 0x31"):
        service_actions.execute_vq_service_action(
            bad_echo_sess, "nissan.vq.tcm_can.ws.g_sensor_calibration", "start"
        )
    bad_echo_sess.close()

    # 4. Rejected 10 C0 (NRC 0x11) is cached so subsequent poll_once() does not spam 10 C0,
    #    and interrupted discover_parameters() does not store a truncated bitmap.
    no_c0_sess, no_c0_calls = _make_can_session(
        lambda sid, data: (
            (_ for _ in ()).throw(NegativeResponseError(0x10, 0x11))
            if sid == 0x10
            else data + bytes((120,))
            if (sid == 0x22 and data == b"\x11\x01")
            else data + bytes((0x80, 0x00, 0x00, 0x00))
        ),
        module_profile="awd_can",
    )
    no_c0_sess.select_parameters(["awd:battery_v"])
    no_c0_sess.poll_once()
    no_c0_sess.poll_once()
    assert sum(1 for sid, _ in no_c0_calls if sid == 0x10) == 1
    no_c0_sess.request_stop()
    no_c0_sess.discover_parameters()
    assert no_c0_sess._discovered_dids is None
    no_c0_sess.clear_stop()
    no_c0_sess.close()


def test_chassis_kline_hardening_0xac_recovery_keepalive_close_and_fail_fast() -> None:
    # 1. tester_present() sends 0x3E via _kwp_request and propagates timeouts to keepalive.
    drop_tp = [False]

    def _tp_ecu(payload: bytes) -> bytes | None:
        if payload == b"\x81":
            return b"\xc1\x5d\x8f"
        if payload == b"\x3e":
            return None if drop_tp[0] else b"\x7e"
        if payload == b"\x82":
            return b"\xc2"
        return bytes((0x7F, payload[0], 0x11))

    tp_sess, tp_conn = _make_kline_session(_tp_ecu, module_profile="awd_kline")
    tp_sess.tester_present()
    assert b"\x3e" in tp_conn.requests
    drop_tp[0] = True
    with pytest.raises(KwpKlineTimeoutError):
        tp_sess.tester_present()
    tp_sess.close()

    # 2. clear_dtcs() and discover_parameters() fail fast (1 Fast-Init) on absent K-Line ECU.
    for fn_name in ("clear_dtcs", "discover_parameters"):
        absent, absent_conn = _make_kline_session(
            lambda _p: None, module_profile="awd_kline", fail_init=True
        )
        with pytest.raises(KwpKlineTimeoutError):
            getattr(absent, fn_name)()
        assert absent_conn.fast_init_calls == 1
        absent.close()

    # 3. Cached single-batch 21 81 NRC clears cache & re-defines 0xAC; timeout with live probe
    #    disables 0xAC and falls back to individual 0x22 with fresh budget.
    state = {"phase": "ok"}

    def _ac_recovery_ecu(payload: bytes) -> bytes | None:  # noqa: PLR0911
        sid = payload[0]
        if sid == 0x81:
            return b"\xc1\x5d\x8f"
        if sid == 0x3E:
            return b"\x7e"
        if sid == 0xAC:
            if state["phase"] == "timeout_ac":
                return None
            return b"\xec\x81"
        if sid == 0x21 and payload == b"\x21\x81\x04\x01":
            if state["phase"] == "stale_21":
                state["phase"] = "ok"
                return bytes((0x7F, 0x21, 0x31))
            return b"\x61\x81\x14"  # 0.40 A
        if sid == 0x22 and payload == b"\x22\x11\x10\x04\x01":
            return b"\x62\x11\x10\x1e"  # 0.60 A
        return bytes((0x7F, sid, 0x11))

    ac_sess, ac_conn = _make_kline_session(_ac_recovery_ecu, module_profile="awd_kline")
    ac_sess.select_parameters(["awd:ets_solenoid_a"])
    assert ac_sess.poll_once().values["awd:ets_solenoid_a"] == pytest.approx(0.4)
    state["phase"] = "stale_21"
    assert ac_sess.poll_once().values["awd:ets_solenoid_a"] == pytest.approx(0.4)
    assert sum(1 for r in ac_conn.requests if r and r[0] == 0xAC) == 2
    assert ac_sess._0xac_supported is True

    # Simulate timeout on 0xAC define with alive 0x3E probe -> falls back to individual 0x22.
    ac_sess._cached_ac_sig = ()
    state["phase"] = "timeout_ac"
    sample_fb = ac_sess.poll_once()
    assert ac_sess._0xac_supported is False
    assert sample_fb.values["awd:ets_solenoid_a"] == pytest.approx(0.6)
    ac_sess.close()

    # 4. op="update" before start fails closed; TX-attempted start timeout preserves active LID
    #    so stop() still sends 30 02 00 FF; close() on expired link does NOT trigger Fast-Init.
    timeout_start = [True]

    def _kl_io_ecu(payload: bytes) -> bytes | None:  # noqa: PLR0911
        sid = payload[0]
        if sid == 0x81:
            return b"\xc1\x5d\x8f"
        if sid == 0x82:
            return b"\xc2"
        if sid == 0x30 and payload == b"\x30\x00":
            return b"\x70\x00\x40\x00\x00\x00"
        if sid == 0x22 and payload == b"\x22\x11\x00":
            return b"\x62\x11\x00\x00\x01\x00\x00"
        if sid == 0x30 and payload == b"\x30\x02\x10\x00" and timeout_start[0]:
            timeout_start[0] = False
            return None
        if sid == 0x30 and len(payload) == 4:
            return bytes((0x70, payload[1]))
        return bytes((0x7F, sid, 0x11))

    io_sess, io_conn = _make_kline_session(_kl_io_ecu, module_profile="awd_kline")
    with pytest.raises(ProtocolError, match="before start"):
        service_actions.execute_vq_service_action(
            io_sess, "nissan.vq.awd_kline.at.ets_solenoid", "update", {"current_a": 0.32}
        )
    with pytest.raises(KwpKlineTimeoutError):
        service_actions.execute_vq_service_action(
            io_sess, "nissan.vq.awd_kline.at.ets_solenoid", "start", {"current_a": 0.32}
        )
    assert io_sess.is_io_active(0x02) is True
    service_actions.execute_vq_service_action(
        io_sess, "nissan.vq.awd_kline.at.ets_solenoid", "stop"
    )
    assert b"\x30\x02\x00\xff" in io_conn.requests

    # Start again, then expire idle clock >= 4.5s -> close() MUST NOT trigger Fast-Init or 0x82.
    service_actions.execute_vq_service_action(
        io_sess, "nissan.vq.awd_kline.at.ets_solenoid", "start", {"current_a": 0.32}
    )
    init_before = io_conn.fast_init_calls
    io_sess._last_activity_s = 0.0  # clock is around 100.x -> idle >= 4.5 s
    req_before = len(io_conn.requests)
    io_sess.close()
    assert io_conn.fast_init_calls == init_before
    assert len(io_conn.requests) == req_before
