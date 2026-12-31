"""Unit tests for 10400 baud K-Line polling budgets and timeout recovery (vq#402)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from nulz_studio_sdk import ProtocolError, TransportConfig, TransportConnection

from tools.nulz_vq_plugin import kwp2000_kline as kwp_mod
from tools.nulz_vq_plugin import protocols_tcm as tcm_mod
from tools.nulz_vq_plugin import protocols_tcm_dids as dids_mod
from tools.tests.test_nulz_vq_tcm_kline import _FakeJk04cTcm

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


class _Timed10400KlineConnection(TransportConnection):
    """In-memory ISO 14230-2 K-Line link modeling 10400 baud framing + P2/P3/P4 delays."""

    def __init__(
        self,
        tcm: _FakeJk04cTcm,
        *,
        clock_box: list[float],
        baudrate: int = 10_400,
        p2_s: float = 0.045,
        p3_s: float = 0.055,
        p4_s: float = 0.005,
        rx_p1_s: float = 0.001,
        fast_init_s: float = 0.10,
    ) -> None:
        super().__init__(TransportConfig(listen_only=False))
        self.tcm = tcm
        self._clock_box = clock_box
        self.baudrate = baudrate
        self.p2_s = p2_s
        self.p3_s = p3_s
        self.p4_s = p4_s
        self.rx_p1_s = rx_p1_s
        self.fast_init_s = fast_init_s
        self._open = True
        self.has_hardware_checksum = False

        self.sent_payloads: list[bytes] = []
        self.read_timeouts: list[tuple[int, float]] = []
        self.fast_init_calls = 0
        self.flush_calls = 0
        self.silent = False
        self.fail_fast_init = False
        self.drop_sids: set[int] = set()
        self.drop_next_sids: dict[int, int] = {}
        self.drop_payloads: set[bytes] = set()
        self.stale_before_next_rx: list[bytes] = []
        self.on_write: Callable[[bytes], None] | None = None
        self.on_fast_init: Callable[[], None] | None = None

        self._pending_rx: list[tuple[bytes, float]] = []
        self._last_tx_sid: int = 0

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    def flush(self) -> None:
        self.flush_calls += 1
        self._pending_rx.clear()
        self.stale_before_next_rx.clear()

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

    def _turnaround_s(self, tx_len: int, rx_len: int) -> float:
        byte_s = 10.0 / float(self.baudrate)
        tx_s = self.p3_s + tx_len * (byte_s + self.p4_s)
        rx_s = rx_len * (byte_s + self.rx_p1_s)
        return tx_s + self.p2_s + rx_s

    def fast_init(self, request: bytes | None = None, *, timeout_s: float = 1.5) -> bytes | None:
        del timeout_s
        assert request is not None
        self.fast_init_calls += 1
        payload = self._extract_payload(request)
        self.sent_payloads.append(payload)
        self._clock_box[0] += self.fast_init_s
        if self.on_fast_init is not None:
            self.on_fast_init()
        if self.silent or self.fail_fast_init:
            return b""
        return self._wrap_response(self.tcm.handle(payload))

    def write_bytes(self, data: bytes, *, strip_echo: bool = True) -> int:
        del strip_echo
        payload = self._extract_payload(data)
        sid = payload[0]
        self._last_tx_sid = sid
        self.sent_payloads.append(payload)
        if self.on_write is not None:
            self.on_write(payload)
        if self.silent or sid in self.drop_sids or payload in self.drop_payloads:
            return len(data)
        remaining_drops = self.drop_next_sids.get(sid, 0)
        if remaining_drops > 0:
            self.drop_next_sids[sid] = remaining_drops - 1
            return len(data)
        resp = self.tcm.handle(payload)
        if resp:
            wrapped = self._wrap_response(resp)
            delay = self._turnaround_s(len(data), len(wrapped))
            self._pending_rx.append((wrapped, delay))
        return len(data)

    def read_kline_message(self, *, timeout_s: float = 1.0) -> bytes:
        self.read_timeouts.append((self._last_tx_sid, float(timeout_s)))
        if self.stale_before_next_rx:
            return self._wrap_response(self.stale_before_next_rx.pop(0))
        if not self._pending_rx:
            self._clock_box[0] += float(timeout_s)
            return b""
        frame, delay = self._pending_rx[0]
        if delay > float(timeout_s):
            self._clock_box[0] += float(timeout_s)
            self._pending_rx.pop(0)
            return b""
        self._clock_box[0] += delay
        self._pending_rx.pop(0)
        return frame


def _make_timed_session(
    *,
    fast_poll_mode: str = "auto",
    lids: Sequence[dids_mod.TcmLidSpec] = (),
    timeout_s: float = 1.5,
    idle_before_init_s: float = 0.35,
    p2_s: float = 0.045,
    p3_s: float = 0.055,
    p4_s: float = 0.005,
) -> tuple[
    _FakeJk04cTcm,
    _Timed10400KlineConnection,
    tcm_mod.NissanTcmKlineSession,
    list[float],
]:
    clock_box = [100.0]

    def _clock() -> float:
        return clock_box[0]

    def _sleep(dt: float) -> None:
        clock_box[0] += max(0.0, float(dt))

    tcm = _FakeJk04cTcm()
    tcm.set_did_bytes(0x1101, bytes((88,)))  # 88 km/h
    tcm.set_did_bytes(0x1107, bytes((75,)))  # 2400 RPM
    tcm.set_did_bytes(0x110B, bytes((115,)))  # 75 degC ATF1
    tcm.set_did_bytes(0x111C, bytes((150,)))  # 150/64 ratio
    tcm.set_did_bytes(0x1124, bytes((214,)))  # 2nd gear target ratio -> 2.350
    tcm.set_did_bytes(0x130B, bytes((2,)))  # 2nd gear

    conn = _Timed10400KlineConnection(tcm, clock_box=clock_box, p2_s=p2_s, p3_s=p3_s, p4_s=p4_s)
    sess = tcm_mod.NissanTcmKlineSession(
        conn,
        fast_poll_mode=fast_poll_mode,
        lids=lids,
        timeout_s=timeout_s,
        idle_before_init_s=idle_before_init_s,
        post_baud_delay_s=0.0,
        clock=_clock,
        sleep=_sleep,
    )
    return tcm, conn, sess, clock_box


def test_tcm_poll_once_035s_cold_start_initial_0xac_and_cached_steady_state() -> None:
    _tcm, conn, sess, clock_box = _make_timed_session()
    with sess:
        # Cold start with Studio's default 0.35 s hint:
        # start_communication() (0.35 s idle + 0.10 s init = 0.45 s)
        # + 60-byte 0xAC define (~0.47 s) + 21 81 04 01 (~0.20 s) = ~1.12 s > 0.35 s.
        t0 = clock_box[0]
        s1 = sess.poll_once(timeout_s=0.35)
        elapsed_cold = clock_box[0] - t0
        assert elapsed_cold > 1.0
        assert set(s1.values) == set(dids_mod.DEFAULT_TCM_POLL_KEYS)
        assert s1.values["tcm:vss_at"] == pytest.approx(88.0)
        assert s1.values["tcm:engine_speed"] == pytest.approx(2400.0)
        assert s1.values["tcm:atf_temp_1"] == pytest.approx(75.0)
        assert s1.values["tcm:target_gear_ratio"] == pytest.approx(2.350)
        assert conn.fast_init_calls == 1
        assert sum(1 for p in conn.sent_payloads if p[0] == 0xAC) == 1
        assert b"\x21\x81\x04\x01" in conn.sent_payloads

        # Verify K-Line-safe per-request wire timeouts were passed (never clipped to 0.35 s).
        ac_timeouts = [t for sid, t in conn.read_timeouts if sid == 0xAC]
        read_timeouts = [t for sid, t in conn.read_timeouts if sid == 0x21]
        assert ac_timeouts and ac_timeouts[0] >= 1.5
        assert read_timeouts and read_timeouts[0] >= 0.70

        # Steady-state poll_once(timeout_s=0.35) reuses cached 0xAC with 1 single 21 81 frame.
        conn.sent_payloads.clear()
        s2 = sess.poll_once(timeout_s=0.35)
        assert s2.values == s1.values
        assert conn.fast_init_calls == 1
        assert conn.sent_payloads == [b"\x21\x81\x04\x01"]

    # Also verify Studio's exact live-connect sequence:
    # discover_parameters() -> read_ecu_info(1.0) -> poll_once(0.35) with 1 single Fast-Init.
    _tcm2, conn2, sess2, clock_box2 = _make_timed_session()
    with sess2:
        discovered = sess2.discover_parameters()
        assert discovered
        assert sess2._comm_started is True
        info = sess2.read_ecu_info(timeout_s=1.0)
        assert info.part_number == "JK04C"
        assert info.cal_id == "RX2339"
        assert sess2._comm_started is True
        assert conn2.fast_init_calls == 1
        t_poll = clock_box2[0]
        s_live = sess2.poll_once(timeout_s=0.35)
        assert clock_box2[0] - t_poll > 0.60  # 0xAC + 21 81 > 0.35 s
        assert set(s_live.values) == set(dids_mod.DEFAULT_TCM_POLL_KEYS)
        assert conn2.fast_init_calls == 1


def test_tcm_poll_once_035s_reconnect_after_idle_and_link_loss() -> None:
    _tcm, conn, sess, clock_box = _make_timed_session()
    with sess:
        s1 = sess.poll_once(timeout_s=0.35)
        assert len(s1.values) == len(dids_mod.DEFAULT_TCM_POLL_KEYS)
        assert conn.fast_init_calls == 1

        # 1. S3 idle >= 4.5 s triggers Fast-Init (0.35 s idle + 0.10 s init) + 0xAC + 21 81.
        clock_box[0] += 5.0
        conn.sent_payloads.clear()
        s2 = sess.poll_once(timeout_s=0.35)
        assert s2.values == s1.values
        assert conn.fast_init_calls == 2
        assert conn.sent_payloads[0] == b"\x81"
        assert any(p[0] == 0xAC for p in conn.sent_payloads)

        # 2. Genuine link loss (both 21 81 and 0x3E silent) invalidates comm without
        # falsely blacklisting 0xAC, then next poll_once(0.35) recovers in a single attempt.
        conn.silent = True
        with pytest.raises(kwp_mod.KwpKlineTimeoutError):
            sess.poll_once(timeout_s=0.35)
        assert sess._comm_started is False
        assert sess._0xac_supported is True

        conn.silent = False
        conn.sent_payloads.clear()
        s3 = sess.poll_once(timeout_s=0.35)
        assert s3.values == s1.values
        assert conn.fast_init_calls == 3
        assert conn.sent_payloads[0] == b"\x81"
        assert any(p[0] == 0xAC for p in conn.sent_payloads)


def test_tcm_0xac_timeout_on_live_link_falls_back_without_reinit_loop() -> None:
    # A. Verified JK04C/RX2339: 0xAC times out while 0x81/0x3E/0x2C respond.
    _tcm, conn, sess, _clock_box = _make_timed_session()
    with sess:
        sess.read_ecu_info(timeout_s=1.5)
        assert sess._jk04c_sram_verified is True
        init_count = conn.fast_init_calls
        conn.drop_sids = {0xAC}
        conn.sent_payloads.clear()

        s1 = sess.poll_once(timeout_s=0.35)
        assert set(s1.values) == set(dids_mod.DEFAULT_TCM_POLL_KEYS)
        assert s1.values["tcm:engine_speed"] == pytest.approx(2400.0)
        assert sess._comm_started is True
        assert sess._0xac_supported is False
        assert conn.fast_init_calls == init_count  # zero Fast-Init re-runs on live link
        assert b"\x3e" in conn.sent_payloads
        assert b"\x21\xf0" in conn.sent_payloads

        # Subsequent polls stay on cached 0x2C (21 F0) with zero 0xAC or 0x81 retries.
        conn.sent_payloads.clear()
        s2 = sess.poll_once(timeout_s=0.35)
        assert s2.values == s1.values
        assert conn.fast_init_calls == init_count
        assert conn.sent_payloads == [b"\x21\xf0"]

    # B. Non-JK04C variant (0x2C disallowed): 0xAC times out -> 0x3E confirms live link ->
    # immediate fallback to individual 0x22 with fresh sample budget, no endless re-init loop.
    tcm2, conn2, sess2, _clock_box2 = _make_timed_session()
    tcm2.hw_id = b"\x00CF40A"
    tcm2.cal_id = b"XX9999"
    with sess2:
        sess2.read_ecu_info(timeout_s=1.5)
        assert sess2._jk04c_sram_verified is False
        init_count2 = conn2.fast_init_calls
        conn2.drop_sids = {0xAC}
        sess2.select_parameters(("tcm:vss_at", "tcm:engine_speed", "tcm:atf_temp_1"))
        conn2.sent_payloads.clear()

        sa = sess2.poll_once(timeout_s=0.35)
        assert sa.values == {
            "tcm:vss_at": pytest.approx(88.0),
            "tcm:engine_speed": pytest.approx(2400.0),
            "tcm:atf_temp_1": pytest.approx(75.0),
        }
        assert sess2._comm_started is True
        assert sess2._0xac_supported is False
        assert conn2.fast_init_calls == init_count2
        assert not any(p[0] == 0x2C for p in conn2.sent_payloads)
        assert b"\x22\x11\x01\x04\x01" in conn2.sent_payloads

        conn2.sent_payloads.clear()
        sb = sess2.poll_once(timeout_s=0.35)
        assert sb.values == sa.values
        assert conn2.fast_init_calls == init_count2
        assert not any(p[0] == 0xAC for p in conn2.sent_payloads)


def test_tcm_stale_late_frame_resync_and_transient_vs_persistent_2181_timeout() -> None:
    # A. Late 0xEC 0x81 arriving during 0x3E liveness probe is drained without corrupting fallback.
    _tcm, conn, sess, _clock_box = _make_timed_session()
    with sess:
        sess.select_parameters(("tcm:vss_at", "tcm:engine_speed"))
        sess.read_did_raw(0x1101)  # establish link
        init_count = conn.fast_init_calls
        conn.drop_sids = {0xAC}

        def _inject_late_ac_on_tester_present(payload: bytes) -> None:
            if payload == b"\x3e":
                conn.stale_before_next_rx.append(b"\xec\x81")

        conn.on_write = _inject_late_ac_on_tester_present
        s1 = sess.poll_once(timeout_s=0.35)
        assert s1.values == {
            "tcm:vss_at": pytest.approx(88.0),
            "tcm:engine_speed": pytest.approx(2400.0),
        }
        assert sess._comm_started is True
        assert sess._0xac_supported is False
        assert conn.fast_init_calls == init_count
        assert conn.flush_calls >= 1

    # B. After 0xAC has succeeded once, a single transient 21 81 drop falls back for one
    # sample and recovers on the next poll; 2 consecutive drops disable 0xAC cleanly.
    _tcm2, conn2, sess2, _clock_box2 = _make_timed_session()
    with sess2:
        sess2.select_parameters(("tcm:vss_at", "tcm:engine_speed"))
        assert sess2.poll_once(timeout_s=0.35).values["tcm:vss_at"] == pytest.approx(88.0)
        assert sess2._0xac_supported is True

        # Single transient drop on 21 81 -> fallback succeeds, 0xAC remains enabled.
        conn2.drop_next_sids = {0x21: 1}
        s_glitch = sess2.poll_once(timeout_s=0.35)
        assert s_glitch.values["tcm:vss_at"] == pytest.approx(88.0)
        assert sess2._0xac_supported is True

        # Next poll re-establishes 0xAC and resets timeout streak.
        conn2.sent_payloads.clear()
        s_rec = sess2.poll_once(timeout_s=0.35)
        assert s_rec.values["tcm:vss_at"] == pytest.approx(88.0)
        assert any(p[0] == 0xAC for p in conn2.sent_payloads)
        assert sess2._fast_timeout_streaks["0xac"] == 0

        # Persistent 21 81 silence disables 0xAC after 2 consecutive timeouts.
        conn2.drop_sids = {0x21}
        assert sess2.poll_once(timeout_s=0.35).values["tcm:vss_at"] == pytest.approx(88.0)
        assert sess2._0xac_supported is True
        assert sess2.poll_once(timeout_s=0.35).values["tcm:vss_at"] == pytest.approx(88.0)
        assert sess2._0xac_supported is False

        conn2.sent_payloads.clear()
        assert sess2.poll_once(timeout_s=0.35).values["tcm:vss_at"] == pytest.approx(88.0)
        assert not any(p[0] == 0xAC for p in conn2.sent_payloads)


def test_tcm_stop_requested_aborts_reinit_and_timeout_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. stop_requested() raised during a failed fast_init skips the 2nd attempt.
    _tcm, conn, sess, _clock_box = _make_timed_session()
    stopped = [False]
    monkeypatch.setattr(sess, "stop_requested", lambda: stopped[0], raising=False)

    def _stop_on_fast_init() -> None:
        stopped[0] = True

    conn.fail_fast_init = True
    conn.on_fast_init = _stop_on_fast_init
    with sess, pytest.raises(ProtocolError):
        sess.poll_once(timeout_s=0.35)
    assert conn.fast_init_calls == 1

    # 2. stop_requested() raised during an 0xAC timeout skips 0x3E probe and fallback TX.
    _tcm2, conn2, sess2, _clock_box2 = _make_timed_session()
    stopped2 = [False]
    monkeypatch.setattr(sess2, "stop_requested", lambda: stopped2[0], raising=False)
    with sess2:
        sess2.select_parameters(("tcm:vss_at",))
        sess2.read_did_raw(0x1101)
        conn2.drop_sids = {0xAC}
        conn2.sent_payloads.clear()

        def _stop_on_ac(payload: bytes) -> None:
            if payload[0] == 0xAC:
                stopped2[0] = True

        conn2.on_write = _stop_on_ac
        flushes_before = conn2.flush_calls
        sample = sess2.poll_once(timeout_s=0.35)
        assert sample.values == {}
        assert b"\x3e" not in conn2.sent_payloads
        assert not any(p[0] == 0x22 for p in conn2.sent_payloads)
        # Deferred timeout during stop_requested must invalidate comm and flush RX so a
        # subsequent borrowed DTC/service session cannot ingest a late 0xEC 0x81 frame.
        assert sess2._comm_started is False
        assert conn2.flush_calls > flushes_before

        stopped2[0] = False
        _tcm2.active_dtcs = ["P1757"]
        conn2.drop_sids.clear()
        conn2.stale_before_next_rx.append(b"\xec\x81")
        dtcs = sess2.read_dtcs()
        assert [d.code for d in dtcs] == ["P1757"]


def test_tcm_round_robin_prevents_starvation_in_individual_multibatch_and_lids() -> None:
    # 1. Individual fallback over all 18 DEFAULT_TCM_POLL_KEYS + opt-in LIDs rotates through
    # every channel without starving DIDs 7..18 or LIDs, and keeps DID 0x1124 unwrap intact.
    tcm, conn, sess, _clock_box = _make_timed_session(
        lids=(dids_mod.NISSAN_TCM_LIDS_BY_ID[0x30], dids_mod.NISSAN_TCM_LIDS_BY_ID[0x31]),
    )
    tcm.hw_id = b"\x00CF40A"
    tcm.cal_id = b"XX9999"
    with sess:
        sess.read_ecu_info(timeout_s=1.5)
        conn.drop_sids = {0xAC}
        selected = (
            *dids_mod.DEFAULT_TCM_POLL_KEYS,
            "tcm:lid_30_variant_key",
            "tcm:lid_31_nvm_adapt_1",
        )
        sess.select_parameters(selected)
        merged: dict[str, float] = {}
        for _ in range(4):
            merged.update(sess.poll_once(timeout_s=0.35).values)
        assert set(merged) == set(selected)
        assert merged["tcm:target_gear_ratio"] == pytest.approx(2.350)
        assert merged["tcm:lid_30_variant_key"] == 6.0
        assert merged["tcm:lid_31_nvm_adapt_1"] == 16.0

    # 2. Multi-batch 0xAC and 0x2C over all 85 live DIDs (96 keys) rotate batches across ticks.
    all_did_keys = tuple(f"tcm:{sp.key}" for sp in dids_mod.NISSAN_TCM_STANDARD_DIDS)
    for mode in ("0xac", "0x2c"):
        _tcm_m, _conn_m, sess_m, _clock_m = _make_timed_session(fast_poll_mode=mode)
        with sess_m:
            sess_m.select_parameters(all_did_keys)
            seen: set[str] = set()
            for _ in range(4):
                seen.update(sess_m.poll_once(timeout_s=0.35).values)
            assert seen == set(all_did_keys)

    # 3. Opt-in LIDs still get polled on the same tick after 0xAC -> 0x2C fallback.
    _tcm3, conn3, sess3, _clock3 = _make_timed_session(
        lids=(dids_mod.NISSAN_TCM_LIDS_BY_ID[0x30],),
    )
    with sess3:
        sess3.read_ecu_info(timeout_s=1.5)
        conn3.drop_sids = {0xAC}
        sess3.select_parameters(("tcm:vss_at", "tcm:engine_speed", "tcm:lid_30_variant_key"))
        s_fb = sess3.poll_once(timeout_s=0.35)
        assert s_fb.values["tcm:vss_at"] == pytest.approx(88.0)
        assert s_fb.values["tcm:lid_30_variant_key"] == 6.0


def test_tcm_discovery_and_read_ecu_info_slow_kline_budgets_and_single_timeout() -> None:
    # 1. Slow 10400 baud K-Line timings (P2=110 ms, P3=65 ms, P4=8 ms): default
    # discover_parameters() completes all 8 DID + 5 LID bitmap banks without truncation.
    _tcm, conn, sess, _clock_box = _make_timed_session(
        lids=dids_mod.NISSAN_TCM_POLLABLE_LIDS,
        p2_s=0.110,
        p3_s=0.065,
        p4_s=0.008,
    )
    with sess:
        params = sess.discover_parameters()
        assert sess._last_discovery_complete is True
        assert sess._discovered_parameters == params
        assert sess._comm_started is True
        assert conn.fast_init_calls == 1
        assert any(p.key == "tcm:lid_34_fault_ring_1" for p in params)
        assert len(params) == 105

    # 2. A single silent bitmap bank keeps the link alive via 0x3E and refuses to cache
    # a partial _discovered_parameters set.
    _tcm2, conn2, sess2, _clock2 = _make_timed_session()
    with sess2:
        conn2.drop_payloads.add(b"\x22\x12\x00")
        sess2.discover_parameters()
        assert sess2._comm_started is True
        assert sess2._last_discovery_complete is False
        assert sess2._discovered_parameters is None

    # 3. Single silent SID 0x1A sub-ID (0x89) under read_ecu_info(timeout_s=3.0) uses a
    # bounded short per-request timeout (not 3.0 s), keeps link live, and reads later IDs.
    _tcm3, conn3, sess3, _clock3 = _make_timed_session()
    with sess3:
        conn3.drop_payloads.add(b"\x1a\x89")
        info = sess3.read_ecu_info(timeout_s=3.0)
        assert sess3._comm_started is True
        assert info.part_number == "JK04C"
        assert info.cal_id == "RX2339"
        assert "bosch_hw_mfg_id" not in info.extra
        assert info.extra["bosch_cal_id"] == "149149C3333"
        assert info.extra["bosch_reprog_counter"] == "2"
        assert info.extra["bosch_prog_date_id"] == "20 06 12 27"
        sid1a_timeouts = [t for sid, t in conn3.read_timeouts if sid == 0x1A]
        assert sid1a_timeouts and max(sid1a_timeouts) < 1.0
