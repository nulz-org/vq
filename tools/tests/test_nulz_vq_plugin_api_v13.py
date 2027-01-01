"""Unit tests for nulz.vq Plugin API v1.3 contracts: NCS polling, watch, and stream controls."""

from __future__ import annotations

import re
import time
import types
from typing import TYPE_CHECKING, Any

import pytest
from nulz_studio_sdk import (
    FrameRecord,
    IsoTpTimeoutError,
    NegativeResponseError,
    ProtocolError,
    TransportConfig,
    TransportConnection,
)
from nulz_telemetry import ChannelDef, DynamicBinding, DynamicSignalDef, EnumCodec

from tools.hitachi_flasher.isotp import CanFrame as HfCanFrame
from tools.hitachi_flasher.simulator import HitachiEcuSimulator, build_synthetic_rom
from tools.nulz_vq_plugin import (
    diagnostics,
    protocols,
    stream_state,
    watch,
    watch_catalog,
)

if TYPE_CHECKING:
    from collections.abc import Sequence


class _SimConnection(TransportConnection):
    def __init__(self, sim: HitachiEcuSimulator, *, listen_only: bool = False) -> None:
        super().__init__(
            TransportConfig(provider_id="sim", channel="sim0", listen_only=listen_only)
        )
        self.sim = sim
        self._open = True
        self.tx_frames: list[tuple[int, bytes]] = []

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    def send_frame(
        self,
        can_id: int,
        data: bytes,
        *,
        is_extended_id: bool = False,
        is_remote_frame: bool = False,
        timeout_s: float = 0.1,
    ) -> None:
        _ = (is_extended_id, is_remote_frame, timeout_s)
        raw = bytes(data)
        self.tx_frames.append((can_id, raw))
        self.sim.send(HfCanFrame(arbitration_id=can_id, data=raw))

    def recv_frame(self, timeout_s: float = 0.1) -> FrameRecord | None:
        frame = self.sim.recv(timeout_s)
        if frame is None:
            return None
        return FrameRecord(
            arbitration_id=frame.arbitration_id,
            data=bytes(frame.data),
            timestamp=time.monotonic(),
            is_extended_id=False,
        )


def _make_sim_session(
    *,
    rom_size: int = 0x180000,
    gen2: bool = True,
    part_number: bytes = b"11ME3B00000",
    ram_window: tuple[int, int] | None = None,
) -> tuple[HitachiEcuSimulator, _SimConnection, protocols.NissanNcsSession]:
    sim = HitachiEcuSimulator(
        build_synthetic_rom(rom_size=rom_size),
        part_number=part_number,
        gen2=gen2,
        four_bank_3b=gen2,
    )
    conn = _SimConnection(sim)
    opts: dict[str, object] = {"use_hardware_isotp": False}
    if ram_window is not None:
        opts["ram_window"] = ram_window
    sess = protocols.NissanNcsProtocol().create_session(conn, **opts)
    sess.open()
    return sim, conn, sess


def test_target_live_polling_and_ncs_reset_modes() -> None:
    targets = {t.target_id: t for t in diagnostics.NISSAN_VQ_DIAGNOSTIC_TARGETS}
    live_poll_ids = (
        "nissan.vq.ecm",
        "nissan.vq.awd",
        "nissan.vq.abs",
        "nissan.vq.tcm_kline",
        "nissan.vq.awd_kline",
        "nissan.vq.abs_kline",
        "nissan.vq.hvac",
        "nissan.vq.tpms",
        "nissan.vq.auto_drive_pos",
        "nissan.vq.ikey",
        "nissan.vq.afs",
        "nissan.vq.headlamp_levelizer",
        "nissan.vq.sonar",
    )
    non_poll_ids = (
        "nissan.vq.tcm_can",
        "nissan.vq.meter",
        "nissan.vq.meter_early",
        "nissan.vq.bcm",
        "nissan.vq.ipdm",
        "nissan.vq.4was_main",
        "nissan.vq.4was_front",
        "nissan.vq.eps",
        "nissan.vq.avm",
        "nissan.vq.multi_av",
        "nissan.vq.icc",
        "nissan.vq.laser_radar",
        "nissan.vq.precrash_seatbelt",
        "nissan.vq.convertible_roof",
    )
    assert set(live_poll_ids) | set(non_poll_ids) == set(targets)
    for tid in live_poll_ids:
        assert targets[tid].supports_live_polling is True, f"expected live_polling on {tid}"
    for tid in non_poll_ids:
        assert targets[tid].supports_live_polling is False, f"unexpected live_polling on {tid}"
    assert protocols.NissanNcsProtocol().supported_reset_modes() == (
        ("learned", "Clear DTCs / Diagnostic Memory"),
    )


def test_ncs_session_default_poll_keys_interruptible_poll_and_s3_recovery() -> None:
    sim, _conn, sess = _make_sim_session(rom_size=0x100000, gen2=False, part_number=b"1JK08A00000")
    assert sess._ram_window_explicit is False

    # 1. default_poll_keys returns 38 primary channels including JDM 7mfk probes.
    defaults = sess.default_poll_keys()
    assert len(defaults) == 38
    for expected_key in (
        "ncs:rpm",
        "ncs:coolant",
        "ncs:exhaust_cvtc_target",
        "ncs:maf_total",
        "ncs:calculated_load",
        "ncs:mil_distance",
    ):
        assert expected_key in defaults

    # 2. poll_once() enters 0xC0, decodes values, caches unsupported DIDs, and recovers S3 0x80.
    sim.engine_rpm = 2000.0
    sim.diag_did_values[0x1101] = bytes((138,))  # 88 C
    sess.select_parameters(["ncs:rpm", "ncs:coolant", "ncs:etc_stuck_count_b1"])
    sess.fast_poll_mode = "direct"

    sample = sess.poll_once()
    assert sample.values["ncs:rpm"] == pytest.approx(2000.0)
    assert sample.values["ncs:coolant"] == pytest.approx(88.0)
    assert sample.logparam_values["P8"] == pytest.approx(2000.0)
    assert 0x118A in sess._unsupported_dids

    # Simulate S3 timeout on ECU while session still caches 0xC0 -> single recovery succeeds.
    sim.session = 0x81
    sample_recovered = sess.poll_once()
    assert sim.session == 0xC0
    assert sample_recovered.values["ncs:rpm"] == pytest.approx(2000.0)

    # 3. Cooperative stop_event aborts poll_once promptly without sending frames.
    sess.request_stop()
    empty = sess.poll_once()
    assert empty.values == {}
    sess.clear_stop()

    # 4. S3 timeout recovery in nissan_discover_capabilities() and probe_capabilities().
    sim.session = 0x81
    summary = sess.probe_capabilities()
    assert sim.session == 0xC0
    assert summary["NATS Gate"] == "Unlocked"
    assert "Supported SID 0x22 DIDs" in summary
    assert "Work Support (0x3B)" in summary

    # 5. VIN CRC-16/X-25 verification in read_ecu_info().
    sess.nissan_write_vin("JN1BV7AR7EM680111")
    info = sess.read_ecu_info()
    assert info.vin == "JN1BV7AR7EM680111"
    assert "VIN CRC-16/X-25" in info.extra
    assert "(OK)" in info.extra["VIN CRC-16/X-25"]

    # 6. LTV reads live fuel trims and reset executes clear_dtcs.
    sim.diag_did_values[0x1123] = bytes((103,))  # +3% STFT B1
    sim.diag_did_values[0x1125] = bytes((101,))  # +1% LTFT B1
    ltv = sess.read_learning_table_values()
    assert ltv["protocol_id"] == "nissan_ncs"
    assert any(b["band_label"] == "Short-Term Fuel Trim Bank 1" for b in ltv["af_bands"])
    cleared: list[float] = []
    sess.clear_dtcs = lambda *, timeout_s=2.0: cleared.append(timeout_s) or True  # type: ignore[method-assign]
    msg = sess.perform_ecu_reset(mode="learned")
    assert msg is not None and "0x14" in msg and len(cleared) == 1


def test_ncs_poll_coexists_with_0x2c_watch_and_preserves_enum_watch_values() -> None:
    sim, _conn, sess = _make_sim_session(rom_size=0x180000, gen2=True, part_number=b"11ME3B00000")
    sim.engine_rpm = 2500.0
    sim.diag_did_values[0x1101] = bytes((140,))  # 90 C
    sim.diag_app_ram[0xFFFE8079] = 140  # 1ME3B coolant RAM
    sim.diag_app_ram[0xFFFE81D6] = 0x00
    sim.diag_app_ram[0xFFFE81D7] = 0x02

    # Plan with SH7059 address + enum codec on default session (_ram_window_explicit=False).
    enum_sig = DynamicSignalDef(
        channel=ChannelDef(key="mode_enum", label="Mode", unit="", group="Test", kind="enum"),
        codec=EnumCodec(values=((2, "ACTIVE"),), default="RAW"),
        binding=DynamicBinding(kind="ram", address=0xFFFE81D7, width=1),
        origin="ecu_ram_sid22",
    )
    prov = watch.NissanNcsDynamicWatchProvider()
    cat_1me3b = prov.catalog_for({"part_number": "11ME3B00000"})
    assert cat_1me3b is not None and cat_1me3b.catalog_id == "vq.ncs.1me3b"
    ect_sig = cat_1me3b.get("coolant")
    assert ect_sig is not None

    plan = prov.plan([ect_sig, enum_sig], ecu_identity={"ecu_id": "11ME3B00000", "mcu": "SH7059"})
    st = prov.apply(sess, plan)
    assert st.active is True and st.confirmed is True and prov.mode == "0x2c"

    sess.set_dynamic_watch_provider(prov)
    sess.select_parameters(["ncs:rpm", "ncs:coolant"])
    sess.fast_poll_mode = "auto"  # Must NOT clobber 0x2C LID 0xE0 with DDDI!

    sample = sess.poll_once()
    assert sample.values["ncs:rpm"] == pytest.approx(2500.0)
    assert sample.values["watch:coolant"] == pytest.approx(90.0)
    assert sample.values["watch:mode_enum"] == "ACTIVE"
    assert sess._nissan_active_lid == 0xE0

    # External session switch (e.g. clear_dtcs / 0x10 0xFB) clears _nissan_active_lid:
    # read_sample() in mode=="0x2c" MUST mark unconfirmed/lost WITHOUT silent 0x10 0xFB fallback.
    prev_rev = prov.revision
    sess._nissan_active_lid = None
    assert prov.read_sample(sess) == {}
    assert prov.mode == "0x2c"
    assert prov.status().confirmed is False
    assert prov.revision > prev_rev

    # Direct NRC 0x22/0x31 during mode=="0x2c" read_sample() stays in 0x2c (no silent 0x23_fb).
    prov.apply(sess, plan)
    assert prov.mode == "0x2c" and prov.status().confirmed is True
    sim.diag_dyn_lids.clear()  # ECU returns NRC 0x31 on 21 E0
    assert prov.read_sample(sess) == {}
    assert prov.mode == "0x2c"
    assert prov.status().confirmed is False

    prov.apply(sess, plan)
    orig_read_lid = sess.nissan_read_dynamic_lid

    def _reject_22(*_args: object, **_kwargs: object) -> bytes:
        raise NegativeResponseError(0x21, 0x22)

    sess.nissan_read_dynamic_lid = _reject_22  # type: ignore[method-assign]
    assert prov.read_sample(sess) == {}
    assert prov.mode == "0x2c"
    assert prov.status().confirmed is False
    sess.nissan_read_dynamic_lid = orig_read_lid  # type: ignore[method-assign]

    # Explicit apply() on NATS-locked bench ECU chooses 0x23_fb and stays immune to own 0xFB.
    sim.diag_nats_locked = True
    st_bench = prov.apply(sess, plan, allow_bench_fallback=True)
    assert st_bench.active is True and st_bench.confirmed is True and prov.mode == "0x23_fb"
    bench_sample = prov.read_sample(sess)
    assert bench_sample["watch:coolant"] == pytest.approx(90.0)
    assert bench_sample["watch:mode_enum"] == "ACTIVE"
    assert prov.status().confirmed is True


def test_watch_catalog_normalization_profiles_and_vq_send_batch_pacing() -> None:
    # 1. 11-char Hitachi IDs normalize cleanly across ecu_id/part_number/rom_id + MCU check.
    assert watch_catalog.resolve_ncs_watch_layout({"ecu_id": "11ME3B00000"}) is not None
    assert watch_catalog.resolve_ncs_watch_layout({"part_number": "1JK08A00000"}) is not None
    assert watch_catalog.resolve_ncs_watch_layout({"rom_id": "23710-1ME3B"}) is not None
    assert watch_catalog.resolve_ncs_watch_layout({"layout": "7mfk", "mcu": "SH7059"}) is None

    profiles = watch.NissanNcsDynamicWatchProvider().list_ecu_profiles()
    assert len(profiles) == 9
    assert any(p.profile_id == "1me3b" for p in profiles)

    # 2. VqDynamicWatchProvider uses send_batch(..., spacing_s=0.025), bumps revision on
    #    False -> True confirmation, and resets cleanly on on_bus_disconnected().
    wp = watch.VqDynamicWatchProvider(inter_frame_delay_s=0.025)
    assert wp.transport_mode == "can"
    assert wp.protocol_ids == ()
    assert len(wp.list_ecu_profiles()) == 1

    cat = wp.catalog_for({"part_number": "1JK08A00000", "mcu": "SH7058"})
    assert cat is not None
    assert wp.catalog_for({"part_number": "11ME3B00000", "mcu": "SH7059"}) is None

    plan = wp.plan([cat.signals[0], cat.signals[1]], divider=2)
    batches: list[tuple[int, tuple[bytes, ...], float]] = []

    class _BatchConn:
        config = types.SimpleNamespace(listen_only=False)

        def send_batch(
            self, arb_id: int, payloads: tuple[bytes, ...], *, spacing_s: float = 0.0
        ) -> bool:
            batches.append((arb_id, tuple(payloads), spacing_s))
            return True

    st = wp.apply(_BatchConn(), plan)
    assert st.active is True and st.confirmed is False
    assert len(batches) == 1
    assert batches[0][0] == 0x6FF
    assert len(batches[0][1]) == 3  # 2 WATCH_SLOT + 1 WATCH_COMMIT
    assert batches[0][2] == pytest.approx(0.025)

    rev_before = wp.revision
    echo = ((len(plan.groups) - 1) << 6) | plan.generation
    wp.update_watch_state_echo(echo)
    assert wp.status().confirmed is True
    assert wp.revision == rev_before + 1

    wp.on_bus_disconnected()
    assert wp.status().active is False and wp.status().confirmed is False
    assert wp.revision == rev_before + 2


def test_stream_state_wire_commands_freshness_audio_and_no_raw_hex() -> None:
    now = [10.0]
    sc = stream_state.VqStreamController(base_can_id=0x6F0, timeout_s=2.0, clock=lambda: now[0])
    sent: list[tuple[int, bytes, float, str]] = []

    class _FakeController:
        def __init__(self) -> None:
            self.source_state = "connected"
            self.demo_source = False
            self.player: Any = None
            self.pcan_listen_only = False
            self.control_active = True
            self.bus_exclusive_active = False
            self._mode = "live"

        def connection_mode(self) -> str:
            return self._mode

        def send_can_frame(
            self,
            arb_id: int,
            payload: bytes,
            *,
            spacing_s: float = 0.0,
            command: str = "",
        ) -> bool:
            sent.append((arb_id, bytes(payload), spacing_s, command))
            return True

    ctrl = _FakeController()

    # 1. Idle stream -> OFF, autostart is Unknown (stream OFF).
    snap0 = sc.snapshot(ctrl)
    assert snap0.stream_active is False
    assert snap0.autostart_enabled is None
    assert snap0.autostart_detail == "Unknown (stream OFF)"
    assert sc.consume_audio_cue(snap0) is None

    # 2. Fresh 0x6F8 frame marks stream ON and decodes autostart_enabled (0x10) + saved (0x20).
    sc.on_can_frame(0x6F8, bytes((3, 0x94, 0xE7, 0x30, 0, 0, 0, 0)))
    snap1 = sc.snapshot(ctrl)
    assert snap1.stream_active is True
    assert snap1.autostart_enabled is True
    assert snap1.autostart_saved is True
    assert snap1.autostart_badge == "Saved"
    assert sc.consume_audio_cue(snap1) == "stream_start"
    assert sc.consume_audio_cue(snap1) is None

    # 3. After > 2.0s without 0x6F8, autostart returns to Unknown (stream OFF) (never stale!).
    now[0] += 2.5
    snap2 = sc.snapshot(ctrl)
    assert snap2.stream_active is False
    assert snap2.autostart_enabled is None
    assert snap2.autostart_detail == "Unknown (stream OFF)"
    assert sc.consume_audio_cue(snap2) == "stream_stop"

    # 4. Exact paced commands via send_can_frame(..., spacing_s=0.025, command='plugin_can').
    assert sc.send_start(ctrl) is True
    assert sc.send_stop(ctrl) is True
    with pytest.raises(ValueError, match="confirmation"):
        sc.send_autostart(ctrl, enabled=True, confirmed=False)
    assert sc.send_autostart(ctrl, enabled=True, confirmed=True) is True
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    assert sent == [
        (0x6FF, stream_state.VQ_STREAM_START_PAYLOAD, 0.025, "plugin_can"),
        (0x6FF, stream_state.VQ_STREAM_STOP_PAYLOAD, 0.025, "plugin_can"),
        (0x6FF, stream_state.VQ_AUTOSTART_ON_PAYLOAD, 0.025, "plugin_can"),
        (0x6FF, stream_state.VQ_AUTOSTART_OFF_PAYLOAD, 0.025, "plugin_can"),
    ]

    # 5. Fail-closed under bus_exclusive_active, listen_only, Demo, Replay, and protocol mode.
    sent.clear()
    ctrl.bus_exclusive_active = True
    assert sc.send_start(ctrl) is False
    ctrl.bus_exclusive_active = False
    ctrl.pcan_listen_only = True
    assert sc.send_start(ctrl) is False
    ctrl.pcan_listen_only = False
    ctrl.demo_source = True
    assert sc.send_start(ctrl) is False
    ctrl.demo_source = False
    ctrl._mode = "protocol"
    assert sc.send_start(ctrl) is False
    assert sent == []

    # 6. User-facing snapshot strings contain ZERO raw hex tokens.
    hex_re = re.compile(r"0x[0-9a-fA-F]+")
    for snap in (snap0, snap1, snap2, sc.snapshot(ctrl)):
        for text in (
            snap.pill_text,
            snap.header_text,
            snap.autostart_badge,
            snap.autostart_detail,
            snap.block_reason,
            snap.last_error,
            snap.last_cmd_error_text,
        ):
            assert hex_re.search(text) is None, f"raw hex leaked into UI label: {text!r}"

    # 7. Disconnect clears transient state without emitting audio cue.
    ctrl._mode = "live"
    sc.on_can_frame(0x6F8, bytes((3, 0x94, 0xE7, 0x10, 0, 0, 0, 0)))
    assert sc.snapshot(ctrl).autostart_badge == "Pending"
    sc.on_bus_lifecycle("disconnected")
    ctrl.source_state = "disconnected"
    ctrl._mode = "idle"
    assert sc.snapshot(ctrl).autostart_enabled is None
    assert sc.consume_audio_cue(sc.snapshot(ctrl)) is None

    # 8. Connecting/error states with live mode must stay fail-closed; blocked sends
    #    must not leave sticky _last_error hiding later ECU cmd errors.
    ctrl._mode = "live"
    for bad_state in ("connecting", "error", "stopped", "disconnected"):
        ctrl.source_state = bad_state
        bad_snap = sc.snapshot(ctrl)
        assert bad_snap.connected_live_can is False
        assert bad_snap.can_tx_ready is False
    ctrl.source_state = "connected"
    ctrl.pcan_listen_only = True
    ctrl.control_active = False
    assert sc.send_start(ctrl) is False
    ctrl.pcan_listen_only = False
    ctrl.control_active = True
    sc.on_can_frame(0x6F8, bytes((3, 0x94, 0xE7, 0x30, 0, 0, 0, 0x01)))
    err_snap = sc.snapshot(ctrl)
    assert err_snap.last_error == ""
    assert "checksum mismatch" in err_snap.last_cmd_error_text


class _StreamTestController:
    def __init__(self) -> None:
        self.source_state = "connected"
        self.demo_source = False
        self.player: Any = None
        self.pcan_listen_only = False
        self.control_active = True
        self.bus_exclusive_active = False
        self.mode = "live"
        self.send_ok = True
        self.sent: list[tuple[int, bytes, float, str]] = []

    def connection_mode(self) -> str:
        return self.mode

    def send_can_frame(
        self,
        arb_id: int,
        payload: bytes,
        *,
        spacing_s: float = 0.0,
        command: str = "",
    ) -> bool:
        self.sent.append((arb_id, bytes(payload), spacing_s, command))
        return self.send_ok


def _status_frame(telemetry_status: int, cmd_status: int = 0) -> bytes:
    return bytes((3, 0x94, 0xE7, telemetry_status & 0xFF, 0, 0, 0, cmd_status & 0xFF))


def test_stream_state_autostart_off_preserves_off_across_key_on_stream_stop() -> None:
    now = [100.0]
    sc = stream_state.VqStreamController(base_can_id=0x6F0, timeout_s=2.0, clock=lambda: now[0])
    ctrl = _StreamTestController()
    hex_re = re.compile(r"0x[0-9a-fA-F]+")

    # 1. Key-on autostart is active (session_override == 0, 0x6F8 reports enabled + saved).
    sc.on_can_frame(0x6F8, _status_frame(0x30))
    s_on = sc.snapshot(ctrl)
    assert s_on.stream_active is True
    assert s_on.autostart_enabled is True
    assert s_on.autostart_saved is True
    assert sc.consume_audio_cue(s_on) == "stream_start"

    # 2. Operator disables Autostart -> immediately shows pending OFF; one in-flight pre-command
    #    0x6F8 (still 0x30) does not flip UI back to ON.
    now[0] += 0.1
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    s_pend = sc.snapshot(ctrl)
    assert s_pend.stream_active is True
    assert s_pend.autostart_enabled is False
    assert s_pend.autostart_saved is False
    assert s_pend.autostart_badge == "Pending"
    assert s_pend.autostart_detail == "Disabled (waiting for ECU save)"

    now[0] += 0.05
    sc.on_can_frame(0x6F8, _status_frame(0x30))
    assert sc.snapshot(ctrl).autostart_enabled is False
    assert sc.snapshot(ctrl).autostart_saved is False

    # 3. ECU stops emitting 0x6F0..0x6F8 immediately after AUTOSTART_OFF. Even well past both
    #    freshness (2s) and pending (3s) timeouts, Autostart settles to OFF (not Unknown!).
    now[0] += 10.0
    s_stopped = sc.snapshot(ctrl)
    assert s_stopped.stream_active is False
    assert s_stopped.autostart_enabled is False
    assert s_stopped.autostart_saved is None
    assert s_stopped.autostart_badge == "Off"
    assert s_stopped.autostart_detail == "Disabled (stream OFF)"
    assert sc.consume_audio_cue(s_stopped) == "stream_stop"
    assert hex_re.search(s_stopped.autostart_detail) is None

    # 4. Starting a new manual stream keeps OFF across Starting... and 0x6F0 before first 0x6F8,
    #    then yields to live 0x6F8; a later unrelated stream stop returns to Unknown.
    now[0] += 1.0
    assert sc.send_start(ctrl) is True
    s_starting = sc.snapshot(ctrl)
    assert s_starting.pending_stream_action == "starting"
    assert s_starting.autostart_enabled is False

    now[0] += 0.05
    sc.on_can_frame(0x6F0, bytes(8))
    s_first_data = sc.snapshot(ctrl)
    assert s_first_data.stream_active is True
    assert s_first_data.pending_stream_action is None
    assert s_first_data.autostart_enabled is False

    now[0] += 0.08
    sc.on_can_frame(0x6F8, _status_frame(0x20))
    s_confirmed = sc.snapshot(ctrl)
    assert s_confirmed.autostart_enabled is False
    assert s_confirmed.autostart_saved is True
    assert s_confirmed.autostart_detail == "Disabled (saved to ECU memory)"

    now[0] += 2.5
    s_unplanned_stop = sc.snapshot(ctrl)
    assert s_unplanned_stop.stream_active is False
    assert s_unplanned_stop.autostart_enabled is None
    assert s_unplanned_stop.autostart_detail == "Unknown (stream OFF)"

    # 5. Reconnect / ECU reset clears preserved OFF state cleanly.
    sc.on_can_frame(0x6F8, _status_frame(0x30))
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    now[0] += 2.5
    assert sc.snapshot(ctrl).autostart_enabled is False
    sc.on_bus_lifecycle("ecu_reset")
    assert sc.snapshot(ctrl).autostart_enabled is None

    # 6. AUTOSTART_OFF sent while stream is already OFF settles immediately to Off;
    #    AUTOSTART_ON with no 0x6F8 response stays Pending only until pending_timeout_s.
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    s_off_idle = sc.snapshot(ctrl)
    assert s_off_idle.autostart_enabled is False
    assert s_off_idle.autostart_badge == "Off"

    assert sc.send_autostart(ctrl, enabled=True, confirmed=True) is True
    s_on_pend = sc.snapshot(ctrl)
    assert s_on_pend.autostart_enabled is True
    assert s_on_pend.autostart_saved is False
    assert s_on_pend.autostart_badge == "Pending"
    now[0] += 3.5
    s_on_expired = sc.snapshot(ctrl)
    assert s_on_expired.autostart_enabled is None
    assert s_on_expired.autostart_detail == "Unknown (stream OFF)"

    # 7. Dropped AUTOSTART_OFF (ECU keeps streaming 0x30 past pending_timeout_s) reverts to ON;
    #    ECU command rejection clears pending immediately.
    sc.on_can_frame(0x6F8, _status_frame(0x30))
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    now[0] += 1.5
    sc.on_can_frame(0x6F8, _status_frame(0x30))
    assert sc.snapshot(ctrl).autostart_enabled is False
    now[0] += 2.0
    sc.on_can_frame(0x6F8, _status_frame(0x30))
    s_reverted = sc.snapshot(ctrl)
    assert s_reverted.autostart_enabled is True
    assert s_reverted.autostart_saved is True

    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    now[0] += 0.1
    sc.on_can_frame(0x6F8, _status_frame(0x30, cmd_status=0x11))
    s_rejected = sc.snapshot(ctrl)
    assert s_rejected.autostart_enabled is True
    assert "checksum mismatch" in s_rejected.last_cmd_error_text

    # 8. Post-command 0x6F8 confirming 0x20 before stream stops preserves saved OFF,
    #    whereas explicit STOP clears the latch back to Unknown after freshness expires.
    sc.on_can_frame(0x6F8, _status_frame(0x30, cmd_status=0x10))
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    now[0] += 0.1
    sc.on_can_frame(0x6F8, _status_frame(0x20, cmd_status=0x10))
    now[0] += 2.5
    s_saved_off = sc.snapshot(ctrl)
    assert s_saved_off.stream_active is False
    assert s_saved_off.autostart_enabled is False
    assert s_saved_off.autostart_saved is True

    sc.on_can_frame(0x6F8, _status_frame(0x30, cmd_status=0x10))
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    now[0] += 0.1
    sc.on_can_frame(0x6F8, _status_frame(0x20, cmd_status=0x10))
    assert sc.send_stop(ctrl) is True
    now[0] += 2.5
    s_after_stop = sc.snapshot(ctrl)
    assert s_after_stop.stream_active is False
    assert s_after_stop.autostart_enabled is None

    # 9. Sustained manual stream (0x6F8 = 0x20 continuing past pending_timeout_s) clears the
    #    AUTOSTART_OFF stop latch, as does bus_exclusive or losing TX while unconfirmed.
    sc.on_can_frame(0x6F8, _status_frame(0x30, cmd_status=0x10))
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    now[0] += 0.1
    sc.on_can_frame(0x6F8, _status_frame(0x20, cmd_status=0x10))
    now[0] += 1.5
    sc.on_can_frame(0x6F8, _status_frame(0x20, cmd_status=0x10))
    now[0] += 2.0  # > 3.0s since AUTOSTART_OFF, still streaming manually
    sc.on_can_frame(0x6F8, _status_frame(0x20, cmd_status=0x10))
    now[0] += 2.5
    assert sc.snapshot(ctrl).autostart_enabled is None

    sc.on_can_frame(0x6F8, _status_frame(0x30, cmd_status=0x10))
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    now[0] += 2.5
    assert sc.snapshot(ctrl).autostart_enabled is False
    ctrl.bus_exclusive_active = True
    assert sc.snapshot(ctrl).autostart_enabled is None
    ctrl.bus_exclusive_active = False
    assert sc.snapshot(ctrl).autostart_enabled is None

    # Losing TX (listen-only) while AUTOSTART_OFF is still unconfirmed also clears the latch.
    sc.on_can_frame(0x6F8, _status_frame(0x30, cmd_status=0x10))
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    ctrl.pcan_listen_only = True
    ctrl.control_active = False
    assert sc.snapshot(ctrl).autostart_enabled is True
    now[0] += 2.5
    assert sc.snapshot(ctrl).autostart_enabled is None
    ctrl.pcan_listen_only = False
    ctrl.control_active = True

    # Watch error codes (4/5) do not falsely cancel pending AUTOSTART_OFF.
    sc.on_can_frame(0x6F8, _status_frame(0x30, cmd_status=0x10))
    assert sc.send_autostart(ctrl, enabled=False, confirmed=True) is True
    now[0] += 0.1
    sc.on_can_frame(0x6F8, _status_frame(0x30, cmd_status=0x24))
    assert sc.snapshot(ctrl).autostart_enabled is False
    assert "watch slot" in sc.snapshot(ctrl).last_cmd_error_text


def test_stream_state_pending_start_stop_transitions_timeouts_and_guards() -> None:
    now = [50.0]
    sc = stream_state.VqStreamController(
        base_can_id=0x6F0,
        timeout_s=2.0,
        pending_timeout_s=3.0,
        clock=lambda: now[0],
    )
    ctrl = _StreamTestController()
    hex_re = re.compile(r"0x[0-9a-fA-F]+")

    # 1. Failed TX does not enter pending state.
    ctrl.send_ok = False
    assert sc.send_start(ctrl) is False
    s_fail = sc.snapshot(ctrl)
    assert s_fail.pending_stream_action is None
    assert "Could not queue" in s_fail.last_error
    ctrl.send_ok = True

    # 2. START enters "starting" immediately and clears on first telemetry frame.
    assert sc.send_start(ctrl) is True
    s_starting = sc.snapshot(ctrl)
    assert s_starting.stream_active is False
    assert s_starting.pending_stream_action == "starting"
    assert s_starting.pill_text == "VQ Stream: Starting..."
    assert s_starting.header_text == "VQ Telemetry Stream: Starting..."
    assert s_starting.last_error == ""

    now[0] += 0.08
    sc.on_can_frame(0x6F0, bytes(8))
    s_active = sc.snapshot(ctrl)
    assert s_active.stream_active is True
    assert s_active.pending_stream_action is None
    assert s_active.pill_text == "VQ Stream: ON"
    assert sc.consume_audio_cue(s_active) == "stream_start"

    # 3. STOP enters "stopping" immediately; in-flight frame keeps "stopping" until freshness ends.
    now[0] += 0.1
    assert sc.send_stop(ctrl) is True
    s_stopping = sc.snapshot(ctrl)
    assert s_stopping.stream_active is True
    assert s_stopping.pending_stream_action == "stopping"
    assert s_stopping.pill_text == "VQ Stream: Stopping..."
    assert s_stopping.header_text == "VQ Telemetry Stream: Stopping..."

    now[0] += 0.05
    sc.on_can_frame(0x6F1, bytes(8))
    assert sc.snapshot(ctrl).pending_stream_action == "stopping"

    now[0] += 2.1  # > 2.0s freshness, < 3.0s pending timeout
    s_stopped = sc.snapshot(ctrl)
    assert s_stopped.stream_active is False
    assert s_stopped.pending_stream_action is None
    assert s_stopped.last_error == ""
    assert s_stopped.pill_text == "VQ Stream: OFF"
    assert sc.consume_audio_cue(s_stopped) == "stream_stop"

    # 4. START timeout when ECU does not respond sets clean error, exits pending,
    #    and clears the stale timeout error if frames later arrive.
    assert sc.send_start(ctrl) is True
    assert sc.snapshot(ctrl).pending_stream_action == "starting"
    now[0] += 3.1
    s_start_to = sc.snapshot(ctrl)
    assert s_start_to.pending_stream_action is None
    assert s_start_to.stream_active is False
    assert "Timed out" in s_start_to.last_error
    assert hex_re.search(s_start_to.last_error) is None
    now[0] += 0.2
    sc.on_can_frame(0x6F0, bytes(8))
    assert sc.snapshot(ctrl).last_error == ""

    # 5. STOP timeout when ECU keeps transmitting sets clean error, reverts to active,
    #    and clears the stale timeout error if frames later stop.
    sc.on_can_frame(0x6F0, bytes(8))
    assert sc.send_stop(ctrl) is True
    for _ in range(4):
        now[0] += 0.8
        sc.on_can_frame(0x6F0, bytes(8))
    s_stop_to = sc.snapshot(ctrl)
    assert s_stop_to.pending_stream_action is None
    assert s_stop_to.stream_active is True
    assert "Timed out" in s_stop_to.last_error
    assert hex_re.search(s_stop_to.last_error) is None
    now[0] += 2.5
    assert sc.snapshot(ctrl).stream_active is False
    assert sc.snapshot(ctrl).last_error == ""

    # 6. Watch errors (4/5) do not cancel pending "stopping"; stream-control errors (1..3) do.
    sc.on_can_frame(0x6F8, _status_frame(0x20, cmd_status=0x00))
    assert sc.send_stop(ctrl) is True
    assert sc.snapshot(ctrl).pending_stream_action == "stopping"
    now[0] += 0.1
    sc.on_can_frame(0x6F8, _status_frame(0x20, cmd_status=0x15))
    assert sc.snapshot(ctrl).pending_stream_action == "stopping"
    now[0] += 0.1
    sc.on_can_frame(0x6F8, _status_frame(0x20, cmd_status=0x23))
    s_stop_rej = sc.snapshot(ctrl)
    assert s_stop_rej.pending_stream_action is None
    assert "invalid arguments" in s_stop_rej.last_cmd_error_text

    # 7. Listen-only or bus-exclusive interrupts pending cleanly.
    now[0] += 2.5
    assert sc.send_start(ctrl) is True
    assert sc.snapshot(ctrl).pending_stream_action == "starting"
    ctrl.bus_exclusive_active = True
    assert sc.snapshot(ctrl).pending_stream_action is None
    ctrl.bus_exclusive_active = False
    assert sc.snapshot(ctrl).pending_stream_action is None

    for snap in (s_starting, s_stopping, s_start_to, s_stop_to, s_stop_rej):
        for text in (
            snap.pill_text,
            snap.header_text,
            snap.autostart_badge,
            snap.autostart_detail,
            snap.block_reason,
            snap.last_error,
            snap.last_cmd_error_text,
        ):
            assert hex_re.search(text) is None, f"raw hex leaked into UI label: {text!r}"


def test_ncs_discover_parameters_dddi_recovery_s3_and_watch_isolation() -> None:
    sim, conn, sess = _make_sim_session(rom_size=0x180000, gen2=True, part_number=b"11ME3B00000")
    assert sess._polls_dynamic_watch_in_poll_once is True
    sim.engine_rpm = 1800.0
    sim.diag_did_values[0x1101] = bytes((135,))  # 85 C

    # 1. discover_parameters() probes SID 0x22 only (succeeds even with NATS locked)
    #    and filters default_poll_keys() so DDDI succeeds immediately on cycle 1.
    sim.diag_nats_locked = True
    params = sess.discover_parameters()
    assert len(params) > 0
    sim.diag_nats_locked = False
    assert all(p.key in {pp.key for pp in params} for p in sess.available_parameters())
    filtered_defaults = sess.default_poll_keys()
    assert "ncs:rpm" in filtered_defaults and "ncs:coolant" in filtered_defaults
    s1 = sess.poll_once()
    assert s1.values["ncs:rpm"] == pytest.approx(1800.0)
    assert sess._dddi_supported is True

    # 2. fast_poll_mode="dddi" recovers cleanly from S3 timeout (NRC 0x80).
    sess.select_parameters(["ncs:rpm", "ncs:coolant"])
    sess.fast_poll_mode = "dddi"
    sess.tester_present_interval_s = 10.0
    sim.session = 0x81
    s_dddi = sess.poll_once()
    assert sim.session == 0xC0
    assert s_dddi.values["ncs:rpm"] == pytest.approx(1800.0)

    # 3. Without discovery, an unsupported DID inside DDDI cleans up any defined LID
    #    and does NOT poison _dddi_supported=False permanently.
    sim2, _conn2, sess2 = _make_sim_session(
        rom_size=0x100000, gen2=False, part_number=b"1JK08A00000"
    )
    sim2.engine_rpm = 2100.0
    sim2.diag_did_values[0x1101] = bytes((138,))
    sess2.select_parameters(["ncs:rpm", "ncs:coolant", "ncs:etc_stuck_count_b1"])
    sess2.fast_poll_mode = "auto"
    orig_read_lid = sess2.nissan_read_dynamic_lid
    fail_once = [True]

    def _fail_first_lid_read(*, lid: int | None = None, timeout_s: float = 1.0) -> bytes:
        if fail_once[0]:
            fail_once[0] = False
            raise NegativeResponseError(0x21, 0x31)
        return orig_read_lid(lid=lid, timeout_s=timeout_s)

    sess2.nissan_read_dynamic_lid = _fail_first_lid_read  # type: ignore[method-assign]
    p1 = sess2.poll_once()
    assert p1.values["ncs:rpm"] == pytest.approx(2100.0)
    assert sess2._nissan_active_lid is None
    assert sim2.diag_active_dyn_lid is None
    assert sess2._dddi_supported is not False
    assert 0x118A in sess2._unsupported_dids
    # Next poll trims unsupported DID 0x118A and succeeds via DDDI.
    p2 = sess2.poll_once()
    assert p2.values["ncs:rpm"] == pytest.approx(2100.0)
    assert sess2._dddi_supported is True

    # 4. Active 0x23_fb bench watch blocks DDDI (no repeated 0x2C TX per cycle).
    prov = watch.NissanNcsDynamicWatchProvider()
    cat = prov.catalog_for({"part_number": "11ME3B00000"})
    assert cat is not None
    ect_sig = cat.get("coolant")
    assert ect_sig is not None
    plan = prov.plan([ect_sig], ecu_identity={"ecu_id": "11ME3B00000", "mcu": "SH7059"})
    sim.diag_app_ram[0xFFFE8079] = 140
    sim.diag_nats_locked = True
    prov.apply(sess, plan, allow_bench_fallback=True)
    assert prov.mode == "0x23_fb"
    sess.set_dynamic_watch_provider(prov)
    sess.fast_poll_mode = "auto"
    conn.tx_frames.clear()
    for _ in range(3):
        out = sess.poll_once()
        assert out.values["watch:coolant"] == pytest.approx(90.0)
    assert not any(len(data) >= 2 and data[1] == 0x2C for _cid, data in conn.tx_frames), (
        "0x23_fb watch must not trigger repeated 0x2C DDDI probes"
    )

    # 5. Lost 0x2C watch after S3 allows DDDI to resume without corrupting watch:* or
    #    clearing DDDI's active LID on watch.clear().
    sim.diag_nats_locked = False
    prov.apply(sess, plan)
    assert prov.mode == "0x2c" and prov.status().confirmed is True
    sim.session = 0x81
    sess.tester_present_interval_s = 10.0
    sess.poll_once()  # S3 recovers 0xC0, watch becomes unconfirmed
    assert prov.status().confirmed is False
    # Subsequent poll uses DDDI cleanly and watch_prov does NOT decode DDDI buffer as watch:coolant.
    after_s3 = sess.poll_once()
    assert after_s3.values["ncs:rpm"] == pytest.approx(1800.0)
    assert "watch:coolant" not in after_s3.values
    dddi_lid = sess._nissan_active_lid
    assert dddi_lid is not None
    prov.clear(sess)
    assert sess._nissan_active_lid == dddi_lid


def test_ncs_ltv_timeout_early_abort_and_non_timeout_propagation() -> None:
    _sim, _conn, sess = _make_sim_session(rom_size=0x100000, gen2=False, part_number=b"1JK08A00000")
    calls = 0

    def _always_timeout(dids: Sequence[int], *, timeout_s: float = 1.0) -> bytes:
        nonlocal calls
        _ = (dids, timeout_s)
        calls += 1
        err = ProtocolError("ISO-TP timeout")
        err.__cause__ = IsoTpTimeoutError("timeout")
        raise err

    sess.read_data_by_identifier = _always_timeout  # type: ignore[method-assign]
    with pytest.raises(ProtocolError, match="timeout"):
        sess.read_learning_table_values(timeout_s=0.1)
    assert calls == 2

    calls = 0

    def _hard_error(dids: Sequence[int], *, timeout_s: float = 1.0) -> bytes:
        nonlocal calls
        _ = (dids, timeout_s)
        calls += 1
        raise ProtocolError("adapter disconnected")

    sess.read_data_by_identifier = _hard_error  # type: ignore[method-assign]
    with pytest.raises(ProtocolError, match="adapter disconnected"):
        sess.read_learning_table_values(timeout_s=0.1)
    assert calls == 1


def test_ncs_discover_capabilities_raises_non_80_without_retry() -> None:
    _sim, _conn, sess = _make_sim_session(rom_size=0x100000, gen2=False, part_number=b"1JK08A00000")
    sess.start_diagnostic_session(0xC0)
    calls = 0

    def _fail_11(*_args: object, **_kwargs: object) -> bytes:
        nonlocal calls
        calls += 1
        raise NegativeResponseError(0x30, 0x11)

    sess.uds_request = _fail_11  # type: ignore[method-assign]
    caps = sess.nissan_discover_capabilities(probe_unadvertised_dids=False)
    assert caps.io_control_lids == frozenset()
    assert calls >= 1
    with pytest.raises(ProtocolError):
        sess.nissan_io_control(0x4E, 0x20)
