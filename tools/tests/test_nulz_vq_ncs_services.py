"""Tests for Nissan NCS 72-DID catalog, 9-layout watch, 0x30/0x31/0x32/0x3B/0x2C, and simulator."""

from __future__ import annotations

import struct
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest
from nulz_studio_sdk import (
    FrameRecord,
    NegativeResponseError,
    ProtocolError,
    TransportConfig,
    TransportConnection,
)

from tools.hitachi_flasher.isotp import CanFrame as HfCanFrame
from tools.hitachi_flasher.simulator import HitachiEcuSimulator, build_synthetic_rom
from tools.nulz_vq_plugin import (
    build_plugin_zip,
    plugin,
    protocols,
    protocols_ncs_dids,
    protocols_ncs_services,
    service_actions,
    watch,
    watch_catalog,
)
from tools.protocols.crc16 import crc16_x25, verify_vin_readback

ROOT = Path(__file__).resolve().parents[2]


class _SimTransportConnection(TransportConnection):
    """Real ``TransportConnection`` bridge over ``HitachiEcuSimulator`` ISO-TP CAN."""

    def __init__(self, sim: HitachiEcuSimulator, *, listen_only: bool = False) -> None:
        super().__init__(TransportConfig(listen_only=listen_only))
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
    nats_locked: bool = False,
    four_bank_3b: bool = False,
    ram_window: tuple[int, int] = protocols.NISSAN_SH7059_RAM_WINDOW,
) -> tuple[HitachiEcuSimulator, protocols.NissanNcsSession]:
    sim = HitachiEcuSimulator(
        build_synthetic_rom(rom_size=rom_size),
        part_number=b"11EK7A00000",
        gen2=gen2,
        nats_locked=nats_locked,
        four_bank_3b=four_bank_3b,
    )
    conn = _SimTransportConnection(sim)
    sess = protocols.NissanNcsSession(
        conn,
        use_hardware_isotp=False,
        ram_window=ram_window,
    )
    sess.open()
    return sim, sess


def test_ncs_72_did_catalog_exclusions_and_scalings() -> None:
    dids = protocols.NISSAN_NCS_STANDARD_DIDS
    assert len(dids) == 72
    assert len(protocols_ncs_dids.NISSAN_NCS_DIDS_BY_ID) == 72
    keys = [sp.key for sp in dids]
    assert len(set(keys)) == 72
    did_ids = {int(sp.did) for sp in dids if sp.did is not None}
    assert len(did_ids) == 72
    assert did_ids.isdisjoint(protocols_ncs_dids.NISSAN_NCS_EXCLUDED_DIDS)
    assert set(protocols_ncs_dids.NISSAN_NCS_EXCLUDED_DIDS) == {
        0x1159,
        0x115A,
        0x1231,
        0x1232,
        0x1233,
    }

    by_id = protocols_ncs_dids.NISSAN_NCS_DIDS_BY_ID
    assert by_id[0x110A].decode(bytes((95,))) == pytest.approx(15.0)
    assert by_id[0x1208].decode(struct.pack(">H", 2048)) == pytest.approx(1.0)
    assert by_id[0x124D].decode(struct.pack(">H", 32768)) == pytest.approx(0.0)
    assert by_id[0x112D].decode(struct.pack(">b", -5)) == pytest.approx(-5.0)
    assert by_id[0x112E].decode(struct.pack(">b", 4)) == pytest.approx(50.0)
    assert by_id[0x1249].decode(struct.pack(">h", -500)) == pytest.approx(-1.0)


def test_nine_layout_watch_catalog_and_ram_windows() -> None:
    expected_layouts = (
        "7mfk",
        "jk00c",
        "jk00d",
        "jk71b",
        "jk75c",
        "jk78c",
        "1nd",
        "1me3b",
        "1ek7a",
    )
    assert set(watch_catalog.NCS_WATCH_LAYOUT_PROFILES) == set(expected_layouts)

    ncs_prov = watch.NissanNcsDynamicWatchProvider()
    vq_prov = watch.VqDynamicWatchProvider()

    for layout in expected_layouts:
        prof = watch_catalog.NCS_WATCH_LAYOUT_PROFILES[layout]
        cat = ncs_prov.catalog_for({"layout": layout})
        assert cat is not None
        assert len(cat.signals) >= 58
        lo, hi = prof.ram_window
        assert ncs_prov.capabilities({"layout": layout}).address_range == (lo, hi)
        for sig in cat.signals:
            assert lo <= sig.binding.address <= hi
            assert sig.binding.address + sig.binding.width - 1 <= hi
        if layout == "7mfk":
            assert vq_prov.catalog_for({"layout": layout}) is not None
        else:
            assert vq_prov.catalog_for({"layout": layout}) is None

    # catalog_for() is read-only and does not clobber default SH7058 capabilities or SH7059 plans.
    assert ncs_prov.catalog_for({"cal_id": "23710-1EK7A"}) is not None
    assert ncs_prov.capabilities({"cal_id": "23710-1EK7A"}).address_range == (
        watch_catalog.SH7059_RAM_WINDOW
    )
    assert ncs_prov.capabilities().address_range == watch_catalog.SH7058_RAM_WINDOW
    assert ncs_prov.catalog_for({"rom_id": "JU66B"}) is not None
    assert ncs_prov.catalog_for({"layout": "1ek7a", "rom_id": "JK08A"}) is None
    assert ncs_prov.catalog_for({"layout": "unknown_layout"}) is None


def test_simulator_sessions_capability_discovery_and_nats_detection() -> None:
    # Gen1 rejects 0xDA; Gen2 accepts 0xDA.
    _sim1, sess1 = _make_sim_session(rom_size=0x100000, gen2=False)
    with pytest.raises(NegativeResponseError) as exc1:
        sess1.start_diagnostic_session(0xDA)
    assert exc1.value.nrc == 0x12

    sim2, sess2 = _make_sim_session(gen2=True, four_bank_3b=True)
    sess2.start_diagnostic_session(0xDA)
    assert sim2.session == 0xDA

    # Return to 0x81 then run full live discovery (enters 0xC0 automatically).
    sess2.start_diagnostic_session(0x81)
    caps = sess2.nissan_discover_capabilities()
    assert caps.nats_locked is False
    assert caps.work_support_banks == 4
    assert {0x01, 0x02, 0x63} <= caps.work_support_lids
    assert {0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0F} == caps.routine_start_rids
    assert caps.routine_stop_rids == caps.routine_start_rids
    assert {0x01, 0x02, 0x03, 0x0C, 0x19, 0x2B, 0x2D, 0x3A, 0x4E, 0x4F} <= caps.io_control_lids
    assert {0x1166, 0x1209, 0x1117, 0x1203} == caps.probed_unadvertised_dids
    assert caps.probed_unadvertised_dids <= caps.supported_dids
    assert caps.supported_dids.isdisjoint(protocols_ncs_dids.NISSAN_NCS_EXCLUDED_DIDS)

    # VQ37VHR (no 0x1164/0x1165 advertised) does not probe 0x1166.
    sim2.diag_bm22[0x1160] = b"\x00\x00\x00\x00"
    caps_vhr = sess2.nissan_discover_capabilities()
    assert 0x1166 not in caps_vhr.probed_unadvertised_dids
    assert 0x1166 not in caps_vhr.supported_dids

    # NATS-locked bench ECU reports nats_locked=True cleanly.
    _sim_nats, sess_nats = _make_sim_session(nats_locked=True)
    caps_nats = sess_nats.nissan_discover_capabilities()
    assert caps_nats.nats_locked is True
    assert caps_nats.io_control_lids == frozenset()
    assert caps_nats.work_support_lids == frozenset()


def test_active_tests_conflict_guard_and_silicon_destructive_reset() -> None:
    sim, sess = _make_sim_session()
    sess.start_diagnostic_session(0xC0)

    # Two Group-1 IOLIDs (0x0C Power Balance + 0x2B) run concurrently.
    sess.nissan_io_control(0x0C, protocols.NISSAN_IO_CONTROL_SHORT_TERM, b"\x01")
    sess.nissan_io_control(0x2B, protocols.NISSAN_IO_CONTROL_SHORT_TERM, b"\x01")
    assert set(sim.diag_active_io) == {0x0C, 0x2B}

    # Group-0 (0x4E Cooling Fan) is rejected client-side BEFORE resetting active outputs.
    with pytest.raises(ProtocolError, match="conflicts with active IOLIDs"):
        sess.nissan_io_control(0x4E, protocols.NISSAN_IO_CONTROL_SHORT_TERM, bytes((50,)))
    assert set(sim.diag_active_io) == {0x0C, 0x2B}

    # Bypassing guard triggers silicon reset (0x0002E76E) + NRC 0x22 and syncs session tracking.
    with pytest.raises(NegativeResponseError) as exc:
        sess.nissan_io_control(
            0x4E, protocols.NISSAN_IO_CONTROL_SHORT_TERM, bytes((50,)), check_conflict=False
        )
    assert exc.value.nrc == 0x22
    assert sim.diag_active_io == {}
    assert sess._active_io_lids == set()

    # Now Group-0 0x4E succeeds cleanly and releases via 0x11.
    sess.nissan_io_control(0x4E, protocols.NISSAN_IO_CONTROL_SHORT_TERM, bytes((75,)))
    assert sim.diag_active_io == {0x4E: bytes((75,))}
    sess.nissan_io_control(0x4E, protocols.NISSAN_IO_CONTROL_RETURN_TO_ECU)
    assert sim.diag_active_io == {}

    # 2-byte IOLID 0x63 (QSISC) uses 5-byte PDU.
    sess.nissan_io_control(0x63, protocols.NISSAN_IO_CONTROL_SHORT_TERM, struct.pack(">H", 0x0120))
    assert sim.diag_active_io[0x63] == b"\x01\x20"


def test_routines_work_support_vin_crc16_and_guards() -> None:
    sim, sess = _make_sim_session(four_bank_3b=True)
    sess.start_diagnostic_session(0xC0)

    # 0x31 start, concurrent busy NRC 0x21, poll in-progress -> complete.
    sim.diag_routine_polls_left = 1
    assert sess.nissan_start_routine(0x03) == protocols.NISSAN_ROUTINE_STATUS_IN_PROGRESS
    with pytest.raises(NegativeResponseError) as busy_exc:
        sess.nissan_start_routine(0x06)
    assert busy_exc.value.nrc == 0x21
    assert sess.nissan_poll_routine(0x03) == protocols.NISSAN_ROUTINE_STATUS_IN_PROGRESS
    assert sess.nissan_poll_routine(0x03) == protocols.NISSAN_ROUTINE_STATUS_COMPLETE
    assert sim.diag_active_routine is None

    # 0x32 stop with NRC 0x23 retry then success.
    assert sess.nissan_start_routine(0x04) == protocols.NISSAN_ROUTINE_STATUS_IN_PROGRESS
    sim.diag_routine_stop_busy_left = 1
    with pytest.raises(NegativeResponseError) as stop_exc:
        sess.nissan_stop_routine(0x04)
    assert stop_exc.value.nrc == 0x23
    assert sess.nissan_stop_routine(0x04) == b"\x00"
    assert sim.diag_active_routine is None

    # 0x3B Apply -> DID read -> Store -> Finish, plus Bank 3 0x63 u16 payload.
    sess.nissan_work_support(0x01, 0xFE, protocols.NISSAN_WORK_SUPPORT_APPLY)
    did_body = sess.read_data_by_identifier([0x112D])
    assert did_body == bytes((0x11, 0x2D, 0xFE))
    sess.nissan_work_support(0x01, 0xFE, protocols.NISSAN_WORK_SUPPORT_STORE)
    assert sim.diag_ws_eeprom[0x01] == 0xFE
    sess.nissan_work_support(0x01, 0x00, protocols.NISSAN_WORK_SUPPORT_FINISH)
    assert 0x01 not in sim.diag_ws_ram

    sess.nissan_work_support(0x63, 0x1234, protocols.NISSAN_WORK_SUPPORT_STORE)
    assert sim.diag_ws_eeprom[0x63] == 0x1234

    # 3B 81 VIN registration with CRC-16/X-25 LE trailer and 21 81 readback verification.
    vin = "jn1bv7ar7em680123"
    written = sess.nissan_write_vin(vin)
    assert written == "JN1BV7AR7EM680123"
    expected_crc = crc16_x25(b"JN1BV7AR7EM680123")
    assert bytes(sim.diag_vin_record[17:19]) == expected_crc.to_bytes(2, "little")
    # Persists across power_on_reset().
    sim.power_on_reset()
    sess.start_diagnostic_session(0xC0)
    rb = sess.read_data_by_local_identifier(0x81)
    assert verify_vin_readback(rb) == ("JN1BV7AR7EM680123", True)

    # Procedure guard guarantees cleanup on exception.
    def _run_guarded_abort() -> None:
        with sess.nissan_procedure_guard():
            sess.nissan_io_control(0x4E, protocols.NISSAN_IO_CONTROL_SHORT_TERM, bytes((60,)))
            sess.nissan_start_routine(0x03)
            raise RuntimeError("abort")

    with pytest.raises(RuntimeError, match="abort"):
        _run_guarded_abort()
    assert sim.diag_active_io == {}
    assert sim.diag_active_routine is None

    # Keepalive loop sends 3E 01 cleanly and stops without error.
    with sess.nissan_keepalive(interval_s=0.02) as ka:
        time.sleep(0.08)
    assert ka.sent_count >= 2
    assert ka.last_error == ""

    # close() releases tracked active outputs/routines before dropping to 10 81.
    sess.nissan_io_control(0x4E, protocols.NISSAN_IO_CONTROL_SHORT_TERM, bytes((40,)))
    sess.close()
    assert sim.diag_active_io == {}
    assert sim.session == 0x81


def test_end_to_end_0x2c_sh7059_watch_and_nats_bench_0x23_fallback() -> None:
    sim, sess = _make_sim_session(rom_size=0x180000, gen2=True)
    sess.start_diagnostic_session(0xC0)

    # Seed simulated 1EK7A SH7059 RAM: RPM @ 0xFFFE81FC = 2400 RPM (192 * 12.5),
    # Coolant @ 0xFFFE809D = 88 degC (138 - 50).
    sim.diag_app_ram[0xFFFE81FC] = 0x00
    sim.diag_app_ram[0xFFFE81FD] = 192
    sim.diag_app_ram[0xFFFE809D] = 138

    prov = watch.NissanNcsDynamicWatchProvider()
    cat = prov.catalog_for({"layout": "1ek7a"})
    assert cat is not None
    rpm_sig = cat.get("rpm")
    ect_sig = cat.get("coolant")
    assert rpm_sig is not None and ect_sig is not None

    plan = prov.plan([rpm_sig, ect_sig])
    st = prov.apply(sess, plan)
    assert st.active is True and st.confirmed is True
    assert prov.mode == "0x2c"
    sample = prov.read_sample(sess)
    assert sample["watch:rpm"] == pytest.approx(2400.0)
    assert sample["watch:coolant"] == pytest.approx(88.0)
    prov.clear(sess)
    assert sim.diag_dyn_lids == {}

    # NATS-locked bench ECU: 0x2C returns NRC 0x22 -> transparent 0x23 in 0xFB fallback.
    sim.diag_nats_locked = True
    st_fb = prov.apply(sess, plan)
    assert st_fb.active is True and prov.mode == "0x23_fb"
    sample_fb = prov.read_sample(sess)
    assert sample_fb["watch:rpm"] == pytest.approx(2400.0)
    assert sample_fb["watch:coolant"] == pytest.approx(88.0)
    assert sim.session == 0xC0  # session restored after 0xFB read


def test_session_transitions_ram_window_retry_keepalive_and_cache_invalidation() -> None:
    sim = HitachiEcuSimulator(
        build_synthetic_rom(rom_size=0x180000),
        part_number=b"11EK7A00000",
        gen2=True,
        four_bank_3b=True,
    )
    conn = _SimTransportConnection(sim)

    # 1. create_session forwards and validates ram_window.
    with pytest.raises(ProtocolError, match="ram_window"):
        protocols.NissanNcsProtocol().create_session(conn, ram_window=(0x00008000, 0xFFFFBFFF))
    sess = protocols.NissanNcsProtocol().create_session(
        conn, use_hardware_isotp=False, ram_window=protocols.NISSAN_SH7059_RAM_WINDOW
    )
    assert sess.ram_window == protocols.NISSAN_SH7059_RAM_WINDOW
    sess.open()

    # 2. Starting from 0x81, 0xDA, or 0xFB auto-enters 0xC0 for 0x30/0x3B/0x2C/discovery.
    sess.nissan_io_control(0x4E, protocols.NISSAN_IO_CONTROL_SHORT_TERM, bytes((25,)))
    assert sim.session == 0xC0 and 0x4E in sim.diag_active_io
    sess.nissan_io_control(0x4E, protocols.NISSAN_IO_CONTROL_RETURN_TO_ECU)

    sess.start_diagnostic_session(0xDA)
    caps_from_da = sess.nissan_discover_capabilities()
    assert 0x01 in caps_from_da.work_support_lids and sim.session == 0xC0

    sess.start_diagnostic_session(0xFB)
    sess.nissan_work_support(0x01, 0xFF, protocols.NISSAN_WORK_SUPPORT_APPLY)
    assert sim.session == 0xC0

    # 3. Temporary 0xC0 -> 0xFB -> 0xC0 in read_memory_spans preserves active 0x30 tracking.
    sess.nissan_io_control(0x4E, protocols.NISSAN_IO_CONTROL_SHORT_TERM, bytes((50,)))
    sim.diag_app_ram[0xFFFE809D] = 140
    chunks = sess.read_memory_spans([(0xFFFE809D, 1)], allow_engineering_fallback=True)
    assert chunks == [bytes((140,))]
    assert 0x4E in sess._active_io_lids and sim.session == 0xC0

    # 4. Guard retries NRC 0x23 on 0x32 stop and invalidates session/DDDI cache on 10 81.
    sess.nissan_start_routine(0x04)
    sim.diag_routine_stop_busy_left = 2
    sess.nissan_define_dynamic_lid([0xFFFE809D])
    assert sess._nissan_active_lid == 0xE0
    sess.release_active_procedures(return_default_session=True, stop_retry_delay_s=0.0)
    assert sim.diag_active_io == {}
    assert sim.diag_active_routine is None
    assert sess._active_rids == set()
    assert sess._nissan_active_lid is None
    assert sess._dddi_configured_sig == ()
    assert sim.session == 0x81

    # 5. SH7059 watch plan survives subsequent 7mfk catalog_for() and fresh provider apply().
    prov = watch.NissanNcsDynamicWatchProvider()
    cat_1ek = prov.catalog_for({"layout": "1ek7a"})
    assert cat_1ek is not None
    rpm_sig = cat_1ek.get("rpm")
    assert rpm_sig is not None
    plan_1ek = prov.plan([rpm_sig])
    assert prov.catalog_for({"layout": "7mfk"}) is not None
    st1 = prov.apply(sess, plan_1ek)
    assert st1.active is True and sim.session == 0xC0
    fresh = watch.NissanNcsDynamicWatchProvider()
    st2 = fresh.apply(sess, plan_1ek)
    assert st2.active is True

    # 6. Attached keepalive loop stops cleanly without deadlock on sess.close().
    ka = sess.nissan_keepalive(interval_s=0.02)
    ka.start()
    time.sleep(0.05)
    sess.close()
    assert ka._thread is None
    assert ka.last_error == ""
    assert sim.session == 0x81


def test_plugin_zip_bundles_new_modules_self_contained(tmp_path: Path) -> None:
    summary = build_plugin_zip.build_plugin_archive(output_dir=tmp_path / "dist", repo_root=ROOT)
    assert summary.version == plugin.VQ_PLUGIN_VERSION
    assert summary.file_count <= build_plugin_zip.MAX_ZIP_MEMBERS
    assert summary.uncompressed_bytes <= build_plugin_zip.MAX_ZIP_UNCOMPRESSED_BYTES

    with zipfile.ZipFile(summary.zip_path, "r") as zf:
        names = set(zf.namelist())
        for required in (
            "protocols_ncs_dids.py",
            "protocols_ncs_services.py",
            "protocols_tcm.py",
            "protocols_tcm_dids.py",
            "protocols_tcm_codec.py",
            "protocols_tcm_services.py",
            "service_actions_catalog.py",
            "service_actions.py",
            "watch_catalog.py",
            "hitachi_flasher/simulator_app_diag.py",
            "vq_protocols/crc16.py",
        ):
            assert required in names

    extract_dir = tmp_path / "ext"
    with zipfile.ZipFile(summary.zip_path, "r") as zf:
        zf.extractall(extract_dir)
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "import hitachi_flasher.simulator, vq_protocols.crc16; "
                "assert vq_protocols.crc16.crc16_x25(b'123456789') == 0x906E"
            ),
            str(extract_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert protocols_ncs_services.check_io_control_conflict({0x0C}, 0x2B) == frozenset()


def test_vq_service_actions_active_tests_routines_work_support_and_vin() -> None:
    assert len(service_actions.VQ_SERVICE_ACTION_DEFS) == 89
    ids = [d.action_id for d in service_actions.VQ_SERVICE_ACTION_DEFS]
    assert len(set(ids)) == 89
    ecm_actions = [
        d for d in service_actions.VQ_SERVICE_ACTION_DEFS if d.target_id == "nissan.vq.ecm"
    ]
    tcm_actions = [
        d for d in service_actions.VQ_SERVICE_ACTION_DEFS if d.target_id == "nissan.vq.tcm_kline"
    ]
    assert len(ecm_actions) == 18
    assert {d.action_id for d in tcm_actions} == {
        "nissan.vq.tcm.ws.adaptation_reset",
        "nissan.vq.tcm.ws.factory_init",
    }

    sim, sess = _make_sim_session(rom_size=0x180000, gen2=True)
    sess.start_diagnostic_session(0xC0)

    # 1. Active Test (0x30): Cooling Fan start -> update -> stop.
    res_start = service_actions.execute_vq_service_action(
        sess, "nissan.vq.at.cooling_fan", "start", {"duty_pct": 55}
    )
    assert res_start["status"] == "running"
    assert res_start["completed"] is False
    assert sim.diag_active_io[0x4E] == bytes((55,))

    res_upd = service_actions.execute_vq_service_action(
        sess, "nissan.vq.at.cooling_fan", "update", {"duty_pct": 85}
    )
    assert res_upd["status"] == "running"
    assert sim.diag_active_io[0x4E] == bytes((85,))

    res_stop = service_actions.execute_vq_service_action(sess, "nissan.vq.at.cooling_fan", "stop")
    assert res_stop["status"] == "stopped"
    assert res_stop["completed"] is True
    assert 0x4E not in sim.diag_active_io

    # Power Balance cylinder bitmask encoding (cylinder 3 -> 0x04).
    service_actions.execute_vq_service_action(
        sess, "nissan.vq.at.power_balance", "start", {"cylinder": 3}
    )
    assert sim.diag_active_io[0x0C] == bytes((0x04,))
    service_actions.execute_vq_service_action(sess, "nissan.vq.at.power_balance", "stop")
    assert 0x0C not in sim.diag_active_io

    # 2. Work Support Routine (0x31/0x32): IAVL start -> poll -> complete, CTPL stop.
    r_start = service_actions.execute_vq_service_action(sess, "nissan.vq.rt.iavl", "start")
    assert r_start["status"] == "running" and r_start["completed"] is False
    sim.diag_routine_polls_left = 1
    r_poll1 = service_actions.execute_vq_service_action(sess, "nissan.vq.rt.iavl", "poll")
    assert r_poll1["status"] == "running" and r_poll1["completed"] is False
    r_poll2 = service_actions.execute_vq_service_action(sess, "nissan.vq.rt.iavl", "poll")
    assert r_poll2["status"] == "completed" and r_poll2["completed"] is True

    service_actions.execute_vq_service_action(sess, "nissan.vq.rt.ctpl", "start")
    r_stop = service_actions.execute_vq_service_action(sess, "nissan.vq.rt.ctpl", "stop")
    assert r_stop["status"] == "stopped" and r_stop["completed"] is True
    assert sim.diag_active_routine is None

    # 3. Write Work Support (0x3B): apply keeps action running -> update -> store/clear/stop.
    sleeps: list[float] = []
    sess._sleep = sleeps.append

    w_apply = service_actions.execute_vq_service_action(
        sess,
        "nissan.vq.ws.target_idle_rpm",
        "start",
        {"offset_rpm": 50, "mode": "apply"},
    )
    assert w_apply["status"] == "running" and w_apply["completed"] is False
    assert sim.diag_ws_ram[0x02] == 4  # 50 / 12.5
    assert 0x02 not in sim.diag_ws_eeprom

    w_upd_apply = service_actions.execute_vq_service_action(
        sess,
        "nissan.vq.ws.target_idle_rpm",
        "update",
        {"offset_rpm": 100, "mode": "apply"},
    )
    assert w_upd_apply["status"] == "running" and w_upd_apply["completed"] is False
    assert sim.diag_ws_ram[0x02] == 8

    w_store = service_actions.execute_vq_service_action(
        sess,
        "nissan.vq.ws.target_idle_rpm",
        "update",
        {"offset_rpm": 100, "mode": "store"},
    )
    assert w_store["status"] == "completed" and w_store["completed"] is True
    assert sim.diag_ws_eeprom[0x02] == 8  # 100 / 12.5
    assert sleeps == [0.15]

    # Stopping an already-stored work support sends zero bus frames.
    conn = sess.connection
    assert isinstance(conn, _SimTransportConnection)
    tx_before = len(conn.tx_frames)
    w_idle_stop = service_actions.execute_vq_service_action(
        sess, "nissan.vq.ws.target_idle_rpm", "stop"
    )
    assert w_idle_stop["status"] == "stopped" and w_idle_stop["completed"] is True
    assert len(conn.tx_frames) == tx_before

    # Starting apply then stopping sends exact 3B 01 00 FF to clear RAM.
    w_ign = service_actions.execute_vq_service_action(
        sess,
        "nissan.vq.ws.target_ign_timing",
        "start",
        {"offset_deg": -2, "mode": "apply"},
    )
    assert w_ign["status"] == "running" and w_ign["completed"] is False
    assert sim.diag_ws_ram[0x01] == 0xFE
    w_ign_stop = service_actions.execute_vq_service_action(
        sess, "nissan.vq.ws.target_ign_timing", "stop"
    )
    assert w_ign_stop["status"] == "stopped" and w_ign_stop["completed"] is True
    assert 0x01 not in sim.diag_ws_ram

    # 4. VIN registration (3B 81 + CRC-16/X-25 LE + 21 81 readback).
    v_res = service_actions.execute_vq_service_action(
        sess,
        "nissan.vq.ws.vin_registration",
        "start",
        {"vin": "jn1bv7ar7em680999"},
    )
    assert v_res["status"] == "completed"
    assert v_res["values"]["vin"] == "JN1BV7AR7EM680999"
    assert v_res["values"]["crc16_x25_verified"] is True

    # 5. Error paths: unknown action, non-NCS session, unsupported op on routine.
    with pytest.raises(ProtocolError, match="unknown VQ service action"):
        service_actions.execute_vq_service_action(sess, "nissan.vq.unknown", "start")
    with pytest.raises(ProtocolError, match="NissanNcsSession"):
        service_actions.execute_vq_service_action(object(), "nissan.vq.at.cooling_fan", "start")
    with pytest.raises(ProtocolError, match="does not support"):
        service_actions.execute_vq_service_action(sess, "nissan.vq.rt.iavl", "update")
    sess.close()


def test_vq_service_actions_fail_closed_gen1_bitmaps_and_valid_channel_keys() -> None:
    import json

    # Every non-empty PrecondDef.channel_key must exist in vq-telemetry-def.json, NCS DIDs,
    # or RE5R05A TCM K-Line DIDs.
    tdef = json.loads((ROOT / "defs/telemetry/vq-telemetry-def.json").read_text(encoding="utf-8"))
    tdef_keys: set[str] = {
        str(sig["key"])
        for frame in tdef.get("frames", [])
        if isinstance(frame, dict)
        for sig in frame.get("signals", [])
        if isinstance(sig, dict) and "key" in sig
    } | {str(d["key"]) for d in tdef.get("derived", []) if isinstance(d, dict) and "key" in d}
    from tools.nulz_vq_plugin.protocols_body_dids import ALL_BODY_CHANNEL_KEYS
    from tools.nulz_vq_plugin.protocols_chassis_dids import ALL_CHASSIS_CHANNEL_KEYS

    did_keys = {sp.key for sp in protocols.NISSAN_NCS_STANDARD_DIDS}
    tcm_did_keys = {f"tcm:{sp.key}" for sp in protocols.NISSAN_TCM_STANDARD_DIDS}
    known_keys = (
        tdef_keys | did_keys | tcm_did_keys | ALL_CHASSIS_CHANNEL_KEYS | ALL_BODY_CHANNEL_KEYS
    )
    for action in service_actions.VQ_SERVICE_ACTION_DEFS:
        for pre in action.preconditions:
            if pre.channel_key:
                assert pre.channel_key in known_keys, (
                    f"{action.action_id} precondition {pre.precondition_id!r} references unknown "
                    f"channel_key {pre.channel_key!r}"
                )

    # Keepalive and update capability invariants across the service action catalog.
    for action in service_actions.VQ_SERVICE_ACTION_DEFS:
        if action.wire_kind in ("routine", "io_control", "work_support", "bcm_ipdm_ncs_io"):
            assert action.requires_keepalive is True, (
                f"{action.action_id} ({action.wire_kind}) must set requires_keepalive=True"
            )
        if action.wire_kind in ("work_support", "bcm_ipdm_ncs_io"):
            assert action.supports_update is True, (
                f"{action.action_id} ({action.wire_kind}) must set supports_update=True"
            )

    # Gen1 ECU simulator (bm31=ae100000 without RID 0x04; bm30 without 0x1D / 0x36).
    sim_g1, sess_g1 = _make_sim_session(rom_size=0x100000, gen2=False)
    conn_g1 = sess_g1.connection
    assert isinstance(conn_g1, _SimTransportConnection)
    sess_g1.start_diagnostic_session(0xC0)

    # RID 0x04 (CTPL on Gen2, 50-step EEPROM test on Gen1) MUST fail closed on Gen1,
    # and a runner fallback stop_action MUST transmit ZERO 32 04 00 frames.
    with pytest.raises(ProtocolError, match="0x31 0x00"):
        service_actions.execute_vq_service_action(sess_g1, "nissan.vq.rt.ctpl", "start")
    assert sim_g1.diag_active_routine is None
    tx_after_ctpl_fail = len(conn_g1.tx_frames)
    stop_ctpl = service_actions.execute_vq_service_action(sess_g1, "nissan.vq.rt.ctpl", "stop")
    assert stop_ctpl["status"] == "stopped" and stop_ctpl["completed"] is True
    assert len(conn_g1.tx_frames) == tx_after_ctpl_fail

    # Unadvertised Active Tests (0x1D Exhaust VTC, 0x36 EVAP Vent) MUST fail closed,
    # and runner fallback stop_action MUST transmit ZERO 30 <LID> 11 frames.
    with pytest.raises(ProtocolError, match="0x30 0x00"):
        service_actions.execute_vq_service_action(
            sess_g1, "nissan.vq.at.exhaust_vtc", "start", {"angle_deg": 0}
        )
    tx_after_1d_fail = len(conn_g1.tx_frames)
    service_actions.execute_vq_service_action(sess_g1, "nissan.vq.at.exhaust_vtc", "stop")
    assert len(conn_g1.tx_frames) == tx_after_1d_fail

    with pytest.raises(ProtocolError, match="0x30 0x20"):
        service_actions.execute_vq_service_action(
            sess_g1, "nissan.vq.at.evap_vent_valve", "start", {"closed": True}
        )
    tx_after_36_fail = len(conn_g1.tx_frames)
    service_actions.execute_vq_service_action(sess_g1, "nissan.vq.at.evap_vent_valve", "stop")
    assert len(conn_g1.tx_frames) == tx_after_36_fail
    assert sim_g1.diag_active_io == {}

    # Local Group-0 IOLID conflict rejection also emits ZERO spurious 30 <LID> 11 on fallback stop.
    service_actions.execute_vq_service_action(
        sess_g1, "nissan.vq.at.cooling_fan", "start", {"duty_pct": 40}
    )
    with pytest.raises(ProtocolError, match="conflicts with active IOLIDs"):
        service_actions.execute_vq_service_action(
            sess_g1, "nissan.vq.at.fuel_injection", "start", {"trim_pct": 5}
        )
    tx_after_conflict = len(conn_g1.tx_frames)
    service_actions.execute_vq_service_action(sess_g1, "nissan.vq.at.fuel_injection", "stop")
    assert len(conn_g1.tx_frames) == tx_after_conflict
    assert 0x4E in sim_g1.diag_active_io
    service_actions.execute_vq_service_action(sess_g1, "nissan.vq.at.cooling_fan", "stop")

    # Unadvertised VIN registration (3B 81) must NOT be blocked by 0x3B bitmaps.
    v_res = service_actions.execute_vq_service_action(
        sess_g1, "nissan.vq.ws.vin_registration", "start", {"vin": "JN1BV7AR7EM680111"}
    )
    assert v_res["status"] == "completed"

    # Timeout after TX on start leaves _tx_attempted_actions populated while _active_io_lids
    # is empty; release_active_procedures(return_default_session=False) must still stop it.
    sim_t, sess_t = _make_sim_session(rom_size=0x180000, gen2=True)
    sess_t.start_diagnostic_session(0xC0)
    orig_io = sess_t.nissan_io_control

    def _timeout_after_ecu_start(
        lid: int,
        control_option: int,
        state: bytes = b"",
        *,
        check_conflict: bool = True,
        timeout_s: float = 1.0,
    ) -> bytes:
        orig_io(
            lid,
            control_option,
            state,
            check_conflict=check_conflict,
            timeout_s=timeout_s,
        )
        sess_t._active_io_lids.clear()  # simulate reply lost before local tracking updated
        raise ProtocolError("simulated timeout after ECU accepted 30 4E 20")

    monkeypatch_orig = sess_t.nissan_io_control
    sess_t.nissan_io_control = _timeout_after_ecu_start  # type: ignore[method-assign]
    with pytest.raises(ProtocolError, match="simulated timeout"):
        service_actions.execute_vq_service_action(
            sess_t, "nissan.vq.at.cooling_fan", "start", {"duty_pct": 60}
        )
    assert 0x4E in sim_t.diag_active_io
    assert sess_t._active_io_lids == set()
    assert "nissan.vq.at.cooling_fan" in sess_t._tx_attempted_actions

    # Conflict check MUST consider unresolved TX-attempted IOLIDs (0x4E conflicts with 0x02),
    # while retrying the same IOLID (0x4E) stays allowed and NRC 0x22 clears IO attempts only.
    sess_t.nissan_io_control = monkeypatch_orig  # type: ignore[method-assign]
    assert sess_t.nissan_check_io_conflict(0x02) == frozenset({0x4E})
    assert sess_t.nissan_check_io_conflict(0x4E) == frozenset()
    with pytest.raises(ProtocolError, match="conflicts with active IOLIDs"):
        service_actions.execute_vq_service_action(
            sess_t, "nissan.vq.at.fuel_injection", "start", {"trim_pct": 5}
        )
    assert 0x4E in sim_t.diag_active_io  # ECU active output was NOT reset by conflicting 30 02 20

    # Forced conflicting 0x30 (check_conflict=False) hitting NRC 0x22 clears IO attempts only.
    sess_t._tx_attempted_actions["nissan.vq.rt.iavl"] = ("routine", 0x03)
    with pytest.raises(NegativeResponseError) as nrc_exc:
        sess_t.nissan_io_control(0x02, 0x20, b"\x69", check_conflict=False)
    assert nrc_exc.value.nrc == 0x22
    assert sess_t._active_io_lids == set()
    assert "nissan.vq.at.cooling_fan" not in sess_t._tx_attempted_actions
    assert sess_t._tx_attempted_actions == {"nissan.vq.rt.iavl": ("routine", 0x03)}
    sess_t._tx_attempted_actions.clear()

    # Retrying same IOLID after timeout succeeds and release_active_procedures cleans up cleanly.
    sess_t.nissan_mark_action_tx_attempted("nissan.vq.at.cooling_fan", "io_control", 0x4E)
    service_actions.execute_vq_service_action(
        sess_t, "nissan.vq.at.cooling_fan", "start", {"duty_pct": 50}
    )
    assert 0x4E in sim_t.diag_active_io
    sess_t.release_active_procedures(return_default_session=False)
    assert 0x4E not in sim_t.diag_active_io
    assert sess_t._tx_attempted_actions == {}

    # Routine stop (0x32) in service_actions MUST retry NRC 0x23 up to 5 times with 0.02s pause.
    service_actions.execute_vq_service_action(sess_t, "nissan.vq.rt.iavl", "start")
    orig_stop_rt = sess_t.nissan_stop_routine
    stop_attempts = 0
    stop_sleeps: list[float] = []
    sess_t._sleep = stop_sleeps.append

    def _flaky_stop_23(rid: int, option: int = 0x00, *, timeout_s: float = 1.0) -> bytes:
        nonlocal stop_attempts
        stop_attempts += 1
        if stop_attempts < 3:
            raise NegativeResponseError(0x32, 0x23)
        return orig_stop_rt(rid, option=option, timeout_s=timeout_s)

    sess_t.nissan_stop_routine = _flaky_stop_23  # type: ignore[method-assign]
    r_stopped = service_actions.execute_vq_service_action(sess_t, "nissan.vq.rt.iavl", "stop")
    assert r_stopped["status"] == "stopped" and r_stopped["completed"] is True
    assert stop_attempts == 3
    assert stop_sleeps == [0.02, 0.02]
    assert "nissan.vq.rt.iavl" not in sess_t._tx_attempted_actions

    # Exhausting all 5 NRC 0x23 attempts re-raises without swallowing; non-0x23 fails on attempt 1.
    service_actions.execute_vq_service_action(sess_t, "nissan.vq.rt.iavl", "start")
    always23_calls = 0

    def _always_23(rid: int, option: int = 0x00, *, timeout_s: float = 1.0) -> bytes:
        nonlocal always23_calls
        del rid, option, timeout_s
        always23_calls += 1
        raise NegativeResponseError(0x32, 0x23)

    sess_t.nissan_stop_routine = _always_23  # type: ignore[method-assign]
    with pytest.raises(NegativeResponseError) as ex23:
        service_actions.execute_vq_service_action(sess_t, "nissan.vq.rt.iavl", "stop")
    assert ex23.value.nrc == 0x23 and always23_calls == 5

    other_nrc_calls = 0

    def _always_22(rid: int, option: int = 0x00, *, timeout_s: float = 1.0) -> bytes:
        nonlocal other_nrc_calls
        del rid, option, timeout_s
        other_nrc_calls += 1
        raise NegativeResponseError(0x32, 0x22)

    sess_t.nissan_stop_routine = _always_22  # type: ignore[method-assign]
    with pytest.raises(NegativeResponseError) as ex22:
        service_actions.execute_vq_service_action(sess_t, "nissan.vq.rt.iavl", "stop")
    assert ex22.value.nrc == 0x22 and other_nrc_calls == 1
    sess_t.nissan_stop_routine = orig_stop_rt  # type: ignore[method-assign]

    sess_t.close()
    sess_g1.close()


def test_ncs_read_ecu_info_enters_0xc0_and_reads_2181_vin() -> None:
    """read_ecu_info() auto-enters 0x10 0xC0 on fresh sessions and decodes 21 81 VIN[:17]."""
    sim, sess = _make_sim_session(gen2=False, nats_locked=False)
    try:
        # Silicon behavior: 21 10 in default session 0x81 is rejected with NRC 0x80.
        assert sim.session == 0x81
        with pytest.raises(NegativeResponseError) as exc_80:
            sess.read_data_by_local_identifier(0x10)
        assert exc_80.value.nrc == 0x80

        # Blank JDM 21 81 (17 NUL bytes + non-zero printable trailing CRC) must yield vin="".
        sim.diag_vin_record[:] = b"\x00" * 17 + b"7X"
        info_blank = sess.read_ecu_info()
        assert sim.session == 0xC0
        assert info_blank.part_number == "11EK7A00000"
        assert info_blank.ecu_id == "11EK7A00000"
        assert info_blank.vin == ""

        # Populate VIN via 3B 81 (CRC-16/X-25 LE = 0x5837 -> ASCII b"7X") and verify on fresh 0x81.
        sess.nissan_write_vin("JN1CV6AR0BM400001")
        sess.start_diagnostic_session(0x81)
        assert sim.session == 0x81
        info_vin = sess.read_ecu_info()
        assert sim.session == 0xC0
        assert info_vin.part_number == "11EK7A00000"
        assert info_vin.ecu_id == "11EK7A00000"
        assert info_vin.vin == "JN1CV6AR0BM400001"

        # Healthy 0xC0 session must not send redundant 0x10 0xC0 (preserves active dynamic LID).
        sess._nissan_active_lid = 0xE0
        info_cached = sess.read_ecu_info()
        assert info_cached.part_number == "11EK7A00000"
        assert sess._nissan_active_lid == 0xE0

        # S3 timeout: ECU silently drops to 0x81 while session cache still holds 0xC0.
        sim.session = 0x81
        assert sess._active_session == 0xC0
        info_recovered = sess.read_ecu_info()
        assert sim.session == 0xC0
        assert sess._active_session == 0xC0
        assert sess._nissan_active_lid is None
        assert info_recovered.part_number == "11EK7A00000"
        assert info_recovered.ecu_id == "11EK7A00000"
        assert info_recovered.vin == "JN1CV6AR0BM400001"

        # If S3 re-entry into 0xC0 fails and no info was read, keep cache 0x81 and raise NRC.
        sim.session = 0x81
        assert sess._active_session == 0xC0
        orig_start_sess = sess.start_diagnostic_session
        reentry_calls = 0

        def _reject_reentry(session_type: int | None = None, *, timeout_s: float = 1.0) -> bytes:
            nonlocal reentry_calls
            del session_type, timeout_s
            reentry_calls += 1
            raise NegativeResponseError(0x10, 0x22)

        sess.start_diagnostic_session = _reject_reentry  # type: ignore[method-assign]
        try:
            with pytest.raises(NegativeResponseError) as exc_reentry:
                sess.read_ecu_info()
            assert exc_reentry.value.nrc == 0x22
            assert reentry_calls == 1
            assert sess._active_session == 0x81
        finally:
            sess.start_diagnostic_session = orig_start_sess  # type: ignore[method-assign]
    finally:
        sess.close()


def test_ncs_read_ecu_info_vin_crc_status_unprogrammed_and_corrupted() -> None:
    """read_ecu_info() reports Not programmed for blank 21 81 slots and OK/MISMATCH otherwise."""
    sim, sess = _make_sim_session(gen2=True, nats_locked=False)
    try:
        # Unprogrammed / erased 19-byte 21 81 slots must not raise a false CRC mismatch.
        for blank_payload in (
            b"\x00" * 19,
            b"\xff" * 19,
            b" " * 17 + b"\x00\x00",
            b" " * 17 + b"\xff\xff",
        ):
            sim.diag_vin_record[:] = blank_payload
            info = sess.read_ecu_info()
            assert info.vin == ""
            assert info.extra["VIN CRC-16/X-25"] == "Not programmed"

        # Valid programmed VIN reports exact 0xXXXX (OK).
        vin = "JN1BV7AR7EM680123"
        sess.nissan_write_vin(vin)
        expected_crc = crc16_x25(vin.encode("ascii"))
        info_ok = sess.read_ecu_info()
        assert info_ok.vin == vin
        assert info_ok.extra["VIN CRC-16/X-25"] == f"0x{expected_crc:04X} (OK)"

        # Non-blank VIN with corrupted CRC (including zeroed/erased CRC) reports MISMATCH.
        bad_crc = expected_crc ^ 0x00FF
        for crc_val in (bad_crc, 0x0000, 0xFFFF):
            sim.diag_vin_record[:] = vin.encode("ascii") + crc_val.to_bytes(2, "little")
            info_bad = sess.read_ecu_info()
            assert info_bad.vin == vin
            assert info_bad.extra["VIN CRC-16/X-25"] == f"0x{crc_val:04X} (MISMATCH)"

        # Blank VIN body with non-blank CRC, mixed CRC, or stray non-blank byte stays MISMATCH.
        for corrupt_blank, want_crc in (
            (b"\x00" * 17 + b"7X", 0x5837),
            (b"\x00" * 17 + b"\x00\xff", 0xFF00),
            (b"\x01" + b"\x00" * 16 + b"\x00\x00", 0x0000),
        ):
            sim.diag_vin_record[:] = corrupt_blank
            info_corrupt = sess.read_ecu_info()
            assert info_corrupt.vin == ""
            assert info_corrupt.extra["VIN CRC-16/X-25"] == f"0x{want_crc:04X} (MISMATCH)"
    finally:
        sess.close()


def test_ncs_poll_watch_values_accepts_mapping_proxy() -> None:
    """_poll_watch_values accepts frozen MappingProxyType samples from DynamicWatchProvider."""
    import types

    _sim, sess = _make_sim_session(gen2=True, nats_locked=False)
    try:
        watch_prov = types.SimpleNamespace(
            status=lambda: types.SimpleNamespace(active=True),
            read_sample=lambda _conn: types.MappingProxyType(
                {"afr_target": 14.7, "watch:rpm": 850.0, "empty": None}
            ),
        )
        assert sess._poll_watch_values(watch_prov) == {
            "watch:afr_target": 14.7,
            "watch:rpm": 850.0,
        }
    finally:
        sess.close()
