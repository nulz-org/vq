"""Offline unit tests for Nissan V36/FM BCM and IPDM E/R Active Tests (SID 0x30).

Replays real JDM 11/2007 V36 Skyline (``23710-JK08A``) field captures for BCM
(``0x745 -> 0x765``, ``284B2-JK00A``) and IPDM E/R (``0x74D -> 0x76D``, ``JA000``),
verifies fail-closed variant signature gating against conflicting C3P v202 modules,
tests multi-dialect stop fallbacks, CAN ID isolation, TX-timeout teardown, Clear DTCs
NRC 0x12 fallback on body modules, and Plugin API v1.5 archive packaging.
"""

from __future__ import annotations

import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from nulz_studio_sdk import (
    NegativeResponseError,
    ProtocolError,
    ServiceActionRegistry,
    ServiceActionRunner,
    TransportConfig,
    TransportConnection,
    TransportError,
    verify_plugin_contract,
)

from tools.ci import release_version
from tools.nulz_vq_plugin import (
    build_plugin_zip,
    diagnostics,
    protocols,
    protocols_ncs_services,
    service_actions,
    service_actions_bcm_ipdm,
    service_actions_bcm_ipdm_catalog,
)
from tools.nulz_vq_plugin import plugin as plugin_mod

if TYPE_CHECKING:
    from collections.abc import Callable

# Live captured JDM 11/2007 V36 Skyline (23710-JK08A) SID 0x30 bitmaps (2026-12-27 / 2026-12-30).
_V36_BCM_BITMAPS: dict[int, bytes] = {
    0x00: bytes.fromhex("45 E6 8A 51"),
    0x20: bytes.fromhex("D4 32 82 69"),
    0x40: bytes.fromhex("28 0F E0 01"),
    0x60: bytes.fromhex("00 00 03 FA"),
}
_V36_IPDM_JA000_BITMAPS: dict[int, bytes] = {
    0x00: bytes.fromhex("89 D2 00 00"),
}


def _encode_bitmap_banks(lids: set[int], *, max_bank: int | None = None) -> dict[int, bytes]:
    """Encode a set of 1-based IOLIDs into Nissan MSB-first 0x00/0x20/0x40/0x60 bitmap banks."""
    highest = max(lids) if lids else 0
    last_bank = ((highest - 1) // 0x20) * 0x20 if highest > 0 else 0x00
    if max_bank is not None:
        last_bank = max(last_bank, max_bank)
    banks: dict[int, bytes] = {}
    for base in (0x00, 0x20, 0x40, 0x60):
        if base > last_bank:
            break
        word = 0
        for lid in lids:
            if base + 1 <= lid <= base + 0x1F:
                bit_pos = 31 - (lid - base - 1)
                word |= 1 << bit_pos
        if base < last_bank:
            word |= 1  # has_next bit (LSB)
        banks[base] = word.to_bytes(4, "big")
    return banks


class _FakeCanConnection(TransportConnection):
    def __init__(self, *, listen_only: bool = False) -> None:
        super().__init__(TransportConfig(listen_only=listen_only))
        self._open = True

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False


def _make_ncs_session(
    handler: Callable[[int, bytes], bytes],
    *,
    tx_id: int,
    rx_id: int,
    listen_only: bool = False,
) -> tuple[protocols.NissanNcsSession, list[tuple[int, bytes]]]:
    conn = _FakeCanConnection(listen_only=listen_only)
    sess = protocols.NissanNcsProtocol().create_session(conn, tx_id=tx_id, rx_id=rx_id)
    calls: list[tuple[int, bytes]] = []

    def _uds_request(
        sid: int,
        data: bytes = b"",
        *,
        timeout_s: float = 1.0,
        pending_timeout_s: float = 5.0,
    ) -> bytes:
        del timeout_s, pending_timeout_s
        payload = bytes(data)
        calls.append((sid, payload))
        return bytes(handler(sid, payload))

    sess.uds_request = _uds_request  # type: ignore[method-assign]
    return sess, calls


def _handle_io_sid30(
    data: bytes,
    bitmaps: dict[int, bytes],
    active: dict[int, bytes],
    stop_mode: str,
) -> bytes:
    if len(data) == 1:
        bank = data[0]
        if bank in bitmaps:
            return bytes((bank,)) + bitmaps[bank]
        raise NegativeResponseError(0x30, 0x12)
    if len(data) < 2:
        raise NegativeResponseError(0x30, 0x13)
    lid, opt, rest = data[0], data[1], data[2:]
    if opt == 0x20 and len(rest) == 1:
        if rest == b"\x00":
            active.pop(lid, None)
        else:
            active[lid] = rest
        return bytes((lid, opt)) + rest
    if opt == 0x11:
        if stop_mode == "specb_11_00" and rest == b"\x00":
            active.pop(lid, None)
            return bytes((lid, 0x11, 0x00))
        if stop_mode == "speca_11" and rest == b"":
            active.pop(lid, None)
            return bytes((lid, 0x11))
        if stop_mode == "short_term_off":
            raise NegativeResponseError(0x30, 0x12)
        raise NegativeResponseError(0x30, 0x13)
    raise NegativeResponseError(0x30, 0x12)


def _make_io_handler(
    bitmaps: dict[int, bytes],
    *,
    stop_mode: str = "specb_11_00",
    active_out: dict[int, bytes] | None = None,
    extra: Callable[[int, bytes], bytes | None] | None = None,
) -> Callable[[int, bytes], bytes]:
    """Build a mock BCM/IPDM NCS handler supporting SID 0x10/0x3E/0x30."""
    active = active_out if active_out is not None else {}

    def _handle(sid: int, data: bytes) -> bytes:
        if extra is not None:
            override = extra(sid, data)
            if override is not None:
                return override
        if sid == 0x10 and data in (b"\xc0", b"\x81"):
            return data
        if sid == 0x3E and data == b"\x01":
            return b"\x01"
        if sid == 0x30:
            return _handle_io_sid30(data, bitmaps, active, stop_mode)
        raise NegativeResponseError(sid, 0x11)

    return _handle


# ---------------------------------------------------------------------------
# 1. Catalog invariants and safety / security exclusion gates
# ---------------------------------------------------------------------------


def test_bcm_ipdm_catalog_invariants_and_safety_exclusions() -> None:
    defs = service_actions_bcm_ipdm.BCM_IPDM_SERVICE_ACTION_DEFS
    assert len(defs) == 23
    assert len(service_actions_bcm_ipdm.BCM_IPDM_ACTIONS_BY_ID) == 23
    assert (
        service_actions_bcm_ipdm.BCM_IPDM_ACTIONS_BY_ID
        == service_actions_bcm_ipdm_catalog.BCM_IPDM_ACTIONS_BY_ID
    )

    bcm_defs = [d for d in defs if d.target_id == "nissan.vq.bcm"]
    ipdm_defs = [d for d in defs if d.target_id == "nissan.vq.ipdm"]
    assert len(bcm_defs) == 19
    assert len(ipdm_defs) == 4

    # All BCM/IPDM targets exist in VqDiagnosticsProvider and match expected CAN IDs.
    targets = {t.target_id: t for t in diagnostics.VqDiagnosticsProvider().diagnostic_targets()}
    assert targets["nissan.vq.bcm"].protocol_options["tx_id"] == 0x745
    assert targets["nissan.vq.bcm"].protocol_options["rx_id"] == 0x765
    assert targets["nissan.vq.ipdm"].protocol_options["tx_id"] == 0x74D
    assert targets["nissan.vq.ipdm"].protocol_options["rx_id"] == 0x76D

    # Unique IDs, orders, and LIDs per target; strict active-test flags.
    assert len({d.action_id for d in defs}) == 23
    assert len({d.order for d in defs}) == 23
    assert len({d.lid for d in bcm_defs}) == 19
    assert len({d.lid for d in ipdm_defs}) == 4
    for d in defs:
        assert d.category == "active_test"
        assert d.wire_kind == "bcm_ipdm_ncs_io"
        assert d.requires_keepalive is True
        assert d.supports_update is True
        assert d.supports_poll is False
        assert d.exclusive_target is True
        assert d.commits_nvm is False
        assert d.requires_confirmation is True
        assert len(d.parameters) == 1
        assert d.parameters[0].name == "enabled"
        assert d.parameters[0].kind == "bool"
        assert d.action_id in service_actions.VQ_ACTIONS_BY_ID

    # Safety-excluded BCM IOLIDs (locks, trunk, horn, power-rails, NATS/ESCL, NRC 0x12 0x11)
    # and deferred multi-state enum IOLIDs must NEVER be exposed.
    bcm_lids = {d.lid for d in bcm_defs}
    excluded_bcm_lids = {
        0x02,  # DOOR LOCK
        0x06,  # INSIDE ANT DIAGNOSIS
        0x11,  # LIGHT WARN ALM (rejected NRC 0x12 on V36 2026-12-27)
        0x22,  # VEHICLE SECURITY HORN
        0x24,  # TRUNK/BACK DOOR
        0x26,  # TRUNK/GLASS HATCH
        0x31,  # IGN CONT2
        0x37,  # Absent in ev=130/322/307/675; DDL2 RETAINED PWR
        0x43,  # ILL DIM SIGNAL (ESM untestable)
        0x4D,  # P RANGE
        0x4E,  # MIRROR+5
        0x78,  # BRAKE SW
        0x79,  # ACC CONT
        0x7A,  # IGN CONT1 / STARTER CUT RELAY
        0x7B,  # IGNITION RELAY
        0x7C,  # ST CONT LOW
        0x7D,  # SL 12V CPU / ESCL
        0x7F,  # CONFIRM KEY FOB ID
    }
    deferred_bcm_enum_lids = {0x09, 0x0A, 0x1C, 0x2F, 0x45}
    assert bcm_lids.isdisjoint(excluded_bcm_lids)
    assert bcm_lids.isdisjoint(deferred_bcm_enum_lids)

    # Deferred / unverified IPDM E/R IOLIDs must NEVER be exposed.
    ipdm_lids = {d.lid for d in ipdm_defs}
    deferred_ipdm_lids = {0x01, 0x05, 0x08, 0x09, 0x0C, 0x0F}
    assert ipdm_lids == {0x03, 0x04, 0x07, 0x0A}
    assert ipdm_lids.isdisjoint(deferred_ipdm_lids)

    # No action title or description may expose NATS/ESCL/door-lock/VIN/airbag procedures.
    for d in defs:
        low = f"{d.action_id} {d.name} {d.description}".lower()
        for banned in ("door lock", "trunk", "escl", "nats", "key fob", "starter", "vin", "airbag"):
            if d.action_id == "nissan.vq.bcm.at.luggage_lamp" and banned == "trunk":
                continue
            assert banned not in low, f"unsafe term {banned!r} found in {d.action_id}"


# ---------------------------------------------------------------------------
# 2. Live V36 284B2-JK00A BCM & JA000 IPDM bitmap replay
# ---------------------------------------------------------------------------


def test_v36_bcm_captured_bitmaps_all_19_actions_and_bank60_terminal() -> None:
    # Verify decoded live capture matches all 42 captured IOLIDs across banks 0x00..0x60.
    decoded_all: set[int] = set()
    for base, raw in _V36_BCM_BITMAPS.items():
        ids, has_next = protocols_ncs_services.decode_support_bitmap_bank(base, raw)
        decoded_all.update(ids)
        assert has_next is (base != 0x60)
    assert len(decoded_all) == 42
    assert {0x3B, 0x3A, 0x3D, 0x77, 0x4F, 0x53} <= decoded_all

    active: dict[int, bytes] = {}
    sess, calls = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, stop_mode="specb_11_00", active_out=active),
        tx_id=0x745,
        rx_id=0x765,
    )

    bcm_defs = [
        d
        for d in service_actions_bcm_ipdm.BCM_IPDM_SERVICE_ACTION_DEFS
        if d.target_id == "nissan.vq.bcm"
    ]
    for action in bcm_defs:
        calls.clear()
        start_res = service_actions.execute_vq_service_action(
            sess, action.action_id, "start", {"enabled": True}
        )
        assert start_res["status"] == "running"
        assert start_res["completed"] is False
        assert start_res["values"] == {"enabled": True}
        assert active[action.lid] == b"\x01"
        # Terminal bank 0x60 has LSB=0 -> must NEVER probe 0x80.
        assert (0x30, b"\x80") not in calls
        assert (0x30, bytes((action.lid, 0x20, 0x01))) in calls

        # Update toggle OFF -> ON while running.
        upd_off = service_actions.execute_vq_service_action(
            sess, action.action_id, "update", {"enabled": False}
        )
        assert upd_off["status"] == "running"
        assert upd_off["values"] == {"enabled": False}
        assert action.lid not in active
        assert (0x30, bytes((action.lid, 0x20, 0x00))) in calls

        stop_res = service_actions.execute_vq_service_action(sess, action.action_id, "stop")
        assert stop_res["status"] == "stopped"
        assert stop_res["completed"] is True
        assert (0x30, bytes((action.lid, 0x11, 0x00))) in calls
        assert sess.nissan_active_io_lids() == frozenset()

        # Idempotent second stop emits ZERO wire frames.
        before_noop = len(calls)
        noop_stop = service_actions.execute_vq_service_action(sess, action.action_id, "stop")
        assert noop_stop["status"] == "stopped"
        assert len(calls) == before_noop


def test_v36_ipdm_ja000_live_gating_and_fm_ev34_relay_unlock() -> None:
    # 1) Live V36 JA000 bitmap (89 D2 00 00) -> 0x0A AC COMPRESSOR allowed; 0x03/0x04/0x07 blocked.
    ja000_ids, ja000_next = protocols_ncs_services.decode_support_bitmap_bank(
        0x00, _V36_IPDM_JA000_BITMAPS[0x00]
    )
    assert ja000_ids == frozenset({0x01, 0x05, 0x08, 0x09, 0x0A, 0x0C, 0x0F})
    assert ja000_next is False

    active_ja: dict[int, bytes] = {}
    sess_ja, calls_ja = _make_ncs_session(
        _make_io_handler(_V36_IPDM_JA000_BITMAPS, stop_mode="short_term_off", active_out=active_ja),
        tx_id=0x74D,
        rx_id=0x76D,
    )

    res_ac = service_actions.execute_vq_service_action(
        sess_ja, "nissan.vq.ipdm.at.ac_compressor", "start", {"enabled": True}
    )
    assert res_ac["status"] == "running"
    assert active_ja[0x0A] == b"\x01"
    # Terminal bank 0x00 must not probe bank 0x20.
    assert (0x30, b"\x20") not in calls_ja

    stop_ac = service_actions.execute_vq_service_action(
        sess_ja, "nissan.vq.ipdm.at.ac_compressor", "stop"
    )
    assert stop_ac["status"] == "stopped"
    assert 0x0A not in active_ja
    # short_term_off dialect tried 11 00 -> 11 -> 20 00.
    assert (0x30, b"\x0a\x11\x00") in calls_ja
    assert (0x30, b"\x0a\x11") in calls_ja
    assert (0x30, b"\x0a\x20\x00") in calls_ja

    for unadvertised_id in (
        "nissan.vq.ipdm.at.tail_lamp",
        "nissan.vq.ipdm.at.front_fog_lamp",
        "nissan.vq.ipdm.at.rear_defogger",
    ):
        with pytest.raises(ProtocolError, match="not advertised"):
            service_actions.execute_vq_service_action(
                sess_ja, unadvertised_id, "start", {"enabled": True}
            )
        before_stop = len(calls_ja)
        service_actions.execute_vq_service_action(sess_ja, unadvertised_id, "stop")
        assert len(calls_ja) == before_stop

    # 2) FM IPDM ev=34 (advertises 0x03, 0x04, 0x07, 0x09, 0x0A in bank 0x00) unlocks all 4 tests.
    ev34_bitmaps = _encode_bitmap_banks({0x01, 0x02, 0x03, 0x04, 0x05, 0x07, 0x08, 0x09, 0x0A})
    active_ev34: dict[int, bytes] = {}
    sess_ev34, _ = _make_ncs_session(
        _make_io_handler(ev34_bitmaps, stop_mode="specb_11_00", active_out=active_ev34),
        tx_id=0x74D,
        rx_id=0x76D,
    )
    for aid, lid in (
        ("nissan.vq.ipdm.at.ac_compressor", 0x0A),
        ("nissan.vq.ipdm.at.tail_lamp", 0x04),
        ("nissan.vq.ipdm.at.front_fog_lamp", 0x03),
        ("nissan.vq.ipdm.at.rear_defogger", 0x07),
    ):
        res = service_actions.execute_vq_service_action(sess_ev34, aid, "start", {"enabled": True})
        assert res["status"] == "running"
        assert active_ev34[lid] == b"\x01"
        service_actions.execute_vq_service_action(sess_ev34, aid, "stop")
        assert lid not in active_ev34


# ---------------------------------------------------------------------------
# 3. Stop dialect fallbacks, NRC 0x22 non-swallowing, and S3 NRC 0x80 recovery
# ---------------------------------------------------------------------------


def test_stop_fallbacks_and_s3_recovery() -> None:
    # A) SpecA 30 <LID> 11 00 (NRC 0x13) -> 30 <LID> 11 (OK), never sends 30 <LID> 20 00.
    sess_a, calls_a = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, stop_mode="speca_11"),
        tx_id=0x745,
        rx_id=0x765,
    )
    service_actions.execute_vq_service_action(
        sess_a, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
    )
    calls_a.clear()
    stop_a = service_actions.execute_vq_service_action(sess_a, "nissan.vq.bcm.at.head_lamp", "stop")
    assert stop_a["status"] == "stopped"
    assert calls_a == [(0x30, b"\x3b\x11\x00"), (0x30, b"\x3b\x11")]

    # B) Short-term OFF fallback: 11 00 (NRC 0x12) -> 11 (NRC 0x12) -> 20 00 (OK).
    sess_off, calls_off = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, stop_mode="short_term_off"),
        tx_id=0x745,
        rx_id=0x765,
    )
    service_actions.execute_vq_service_action(
        sess_off, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
    )
    calls_off.clear()
    stop_off = service_actions.execute_vq_service_action(
        sess_off, "nissan.vq.bcm.at.head_lamp", "stop"
    )
    assert stop_off["status"] == "stopped"
    assert calls_off == [(0x30, b"\x3b\x11\x00"), (0x30, b"\x3b\x11"), (0x30, b"\x3b\x20\x00")]
    assert sess_off.nissan_active_io_lids() == frozenset()

    # C) Non-fallback NRC 0x22 on stop must propagate immediately without trying next candidates.
    def _nrc22_on_stop(sid: int, data: bytes) -> bytes | None:
        if sid == 0x30 and len(data) >= 2 and data[1] == 0x11:
            raise NegativeResponseError(0x30, 0x22)
        return None

    sess_22, calls_22 = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, extra=_nrc22_on_stop),
        tx_id=0x745,
        rx_id=0x765,
    )
    service_actions.execute_vq_service_action(
        sess_22, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
    )
    calls_22.clear()
    with pytest.raises(NegativeResponseError) as exc_info:
        service_actions.execute_vq_service_action(sess_22, "nissan.vq.bcm.at.head_lamp", "stop")
    assert exc_info.value.nrc == 0x22
    assert calls_22 == [(0x30, b"\x3b\x11\x00")]

    # D) S3 timeout (NRC 0x80) during bitmap query AND during stop recovers by re-entering 10 C0.
    bitmap_nrc80_left = [1]
    stop_nrc80_left = [1]

    def _s3_glitch(sid: int, data: bytes) -> bytes | None:
        if sid == 0x30 and data == b"\x00" and bitmap_nrc80_left[0] > 0:
            bitmap_nrc80_left[0] -= 1
            raise NegativeResponseError(0x30, 0x80)
        if sid == 0x30 and data == b"\x3b\x11\x00" and stop_nrc80_left[0] > 0:
            stop_nrc80_left[0] -= 1
            raise NegativeResponseError(0x30, 0x80)
        return None

    sess_s3, calls_s3 = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, extra=_s3_glitch),
        tx_id=0x745,
        rx_id=0x765,
    )
    sess_s3.start_diagnostic_session(0xC0)
    calls_s3.clear()
    res_s3 = service_actions.execute_vq_service_action(
        sess_s3, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
    )
    assert res_s3["status"] == "running"
    assert (0x10, b"\xc0") in calls_s3
    calls_s3.clear()
    stop_s3 = service_actions.execute_vq_service_action(
        sess_s3, "nissan.vq.bcm.at.head_lamp", "stop"
    )
    assert stop_s3["status"] == "stopped"
    assert (0x10, b"\xc0") in calls_s3
    assert sess_s3.nissan_active_io_lids() == frozenset()

    # E) S3 timeout (NRC 0x80) followed by TransportError during stop MUST NOT erase active
    #    tracking or stop candidates, so a subsequent retry / close() still executes teardown.
    stop_fail_stage = [0]

    def _s3_then_transport_fail(sid: int, data: bytes) -> bytes | None:
        if sid == 0x30 and data == b"\x3b\x11\x00" and stop_fail_stage[0] == 0:
            stop_fail_stage[0] = 1
            raise NegativeResponseError(0x30, 0x80)
        if sid == 0x10 and data == b"\xc0" and stop_fail_stage[0] == 1:
            stop_fail_stage[0] = 2
            raise TransportError("transient CAN drop during S3 re-entry")
        return None

    sess_keep, calls_keep = _make_ncs_session(
        _make_io_handler(
            _V36_BCM_BITMAPS, stop_mode="short_term_off", extra=_s3_then_transport_fail
        ),
        tx_id=0x745,
        rx_id=0x765,
    )
    sess_keep.open()
    service_actions.execute_vq_service_action(
        sess_keep, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
    )
    with pytest.raises(TransportError, match="transient CAN drop"):
        service_actions.execute_vq_service_action(sess_keep, "nissan.vq.bcm.at.head_lamp", "stop")
    assert sess_keep.nissan_active_io_lids() == frozenset({0x3B})
    assert sess_keep.nissan_action_needs_wire_stop("nissan.vq.bcm.at.head_lamp", "io_control", 0x3B)
    calls_keep.clear()
    sess_keep.close()
    assert (0x30, b"\x3b\x11\x00") in calls_keep
    assert (0x30, b"\x3b\x11") in calls_keep
    assert (0x30, b"\x3b\x20\x00") in calls_keep
    assert sess_keep.nissan_active_io_lids() == frozenset()


# ---------------------------------------------------------------------------
# 4. Fail-closed variant signatures, CAN ID isolation, and NATS/listen-only
# ---------------------------------------------------------------------------


def test_fail_closed_variant_signatures_reject_renault_cabrio_and_post_fm() -> None:
    # 1) Renault BCM (ev=906) and Cabrio BCM (ev=461) advertise IOLID 0x01 -> MUST fail closed.
    renault_bcm = _encode_bitmap_banks({0x01, 0x08, 0x0B, 0x15, 0x17, 0x21, 0x3B, 0x3D, 0x45})
    sess_ren, calls_ren = _make_ncs_session(_make_io_handler(renault_bcm), tx_id=0x745, rx_id=0x765)
    with pytest.raises(ProtocolError, match="FM BCM SID 0x30 signature"):
        service_actions.execute_vq_service_action(
            sess_ren, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
        )
    assert (0x30, b"\x3b\x20\x01") not in calls_ren

    # 2) BCM missing required FM signature LID (e.g. 0x45 FR WIPER absent) -> fail closed.
    partial_bcm = _encode_bitmap_banks({0x0B, 0x3B, 0x3D})
    sess_part, calls_part = _make_ncs_session(
        _make_io_handler(partial_bcm), tx_id=0x745, rx_id=0x765
    )
    with pytest.raises(ProtocolError, match="FM BCM SID 0x30 signature"):
        service_actions.execute_vq_service_action(
            sess_part, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
        )
    assert (0x30, b"\x3b\x20\x01") not in calls_part

    # 2b) Base-trim FM BCM without optional 0x3D (FR FOG LAMP) allows 0x3B but gates 0x3D.
    no_fog_bcm = _encode_bitmap_banks({0x0B, 0x3B, 0x45})
    sess_nf, calls_nf = _make_ncs_session(_make_io_handler(no_fog_bcm), tx_id=0x745, rx_id=0x765)
    res_nf = service_actions.execute_vq_service_action(
        sess_nf, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
    )
    assert res_nf["status"] == "running"
    service_actions.execute_vq_service_action(sess_nf, "nissan.vq.bcm.at.head_lamp", "stop")
    with pytest.raises(ProtocolError, match="not advertised"):
        service_actions.execute_vq_service_action(
            sess_nf, "nissan.vq.bcm.at.front_fog_lamp", "start", {"enabled": True}
        )
    assert (0x30, b"\x3d\x20\x01") not in calls_nf

    # 3) Renault IPDM (ev=656/728 with 0x06 or 0x10) -> fail closed.
    renault_ipdm = _encode_bitmap_banks({0x06, 0x09, 0x0A, 0x10})
    sess_ripdm, calls_ripdm = _make_ncs_session(
        _make_io_handler(renault_ipdm), tx_id=0x74D, rx_id=0x76D
    )
    with pytest.raises(ProtocolError, match="FM IPDM E/R SID 0x30 signature"):
        service_actions.execute_vq_service_action(
            sess_ripdm, "nissan.vq.ipdm.at.ac_compressor", "start", {"enabled": True}
        )
    assert (0x30, b"\x0a\x20\x01") not in calls_ripdm

    # 4a) Post-FM IPDM (bank 0x00 contains conflicting 0x0B) -> fail closed by signature.
    post_fm_ipdm_0b = _encode_bitmap_banks({0x04, 0x09, 0x0A, 0x0B})
    sess_post0b, calls_post0b = _make_ncs_session(
        _make_io_handler(post_fm_ipdm_0b), tx_id=0x74D, rx_id=0x76D
    )
    with pytest.raises(ProtocolError, match="FM IPDM E/R SID 0x30 signature"):
        service_actions.execute_vq_service_action(
            sess_post0b, "nissan.vq.ipdm.at.ac_compressor", "start", {"enabled": True}
        )
    assert (0x30, b"\x0a\x20\x01") not in calls_post0b

    # 4b) Post-FM IPDM advertising has_next=1 on bank 0x00 (even if 30 20 returns NRC 0x22)
    #     MUST fail closed without querying bank 0x20 or sending 30 0A 20 01.
    def _ipdm_has_next_and_nrc22(sid: int, data: bytes) -> bytes | None:
        if sid == 0x30 and data == b"\x00":
            return b"\x00\x00\xc0\x00\x01"  # 0x09, 0x0A, has_next=1
        if sid == 0x30 and data == b"\x20":
            raise NegativeResponseError(0x30, 0x22)
        return None

    sess_ipdm_next, calls_ipdm_next = _make_ncs_session(
        _make_io_handler({}, extra=_ipdm_has_next_and_nrc22), tx_id=0x74D, rx_id=0x76D
    )
    with pytest.raises(ProtocolError, match="unqueried 0x30 bitmap banks beyond 0x00"):
        service_actions.execute_vq_service_action(
            sess_ipdm_next, "nissan.vq.ipdm.at.ac_compressor", "start", {"enabled": True}
        )
    assert (0x30, b"\x20") not in calls_ipdm_next
    assert (0x30, b"\x0a\x20\x01") not in calls_ipdm_next

    # 4c) Truncated BCM continuation bank (30 20 -> NRC 0x22), malformed bank, and
    #     has_next=1 past bank 0x60 MUST all fail closed.
    def _bcm_trunc_bank20(sid: int, data: bytes) -> bytes | None:
        if sid == 0x30 and data == b"\x20":
            raise NegativeResponseError(0x30, 0x22)
        return None

    sess_t20, calls_t20 = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, extra=_bcm_trunc_bank20), tx_id=0x745, rx_id=0x765
    )
    with pytest.raises(ProtocolError, match="continuation 0x30 0x20"):
        service_actions.execute_vq_service_action(
            sess_t20, "nissan.vq.bcm.at.rear_defogger", "start", {"enabled": True}
        )
    assert (0x30, b"\x0b\x20\x01") not in calls_t20

    def _bcm_malformed_bank00(sid: int, data: bytes) -> bytes | None:
        if sid == 0x30 and data == b"\x00":
            return b"\x00\x45\xe6"  # too short (<5 B)
        return None

    sess_mal, calls_mal = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, extra=_bcm_malformed_bank00), tx_id=0x745, rx_id=0x765
    )
    with pytest.raises(ProtocolError, match="malformed 0x30 0x00"):
        service_actions.execute_vq_service_action(
            sess_mal, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
        )
    assert (0x30, b"\x3b\x20\x01") not in calls_mal

    non_term_bcm = dict(_V36_BCM_BITMAPS)
    non_term_bcm[0x60] = bytes.fromhex("00 00 03 FB")  # LSB=1 (has_next=True beyond 0x60)
    sess_b80, calls_b80 = _make_ncs_session(
        _make_io_handler(non_term_bcm), tx_id=0x745, rx_id=0x765
    )
    with pytest.raises(ProtocolError, match="unqueried 0x30 bitmap banks beyond 0x60"):
        service_actions.execute_vq_service_action(
            sess_b80, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
        )
    assert (0x30, b"\x3b\x20\x01") not in calls_b80

    # 5) NATS / NRC 0x22 on 30 00 bitmap query -> fail closed with clear diagnostic.
    def _nats_lock(sid: int, data: bytes) -> bytes | None:
        if sid == 0x30 and data == b"\x00":
            raise NegativeResponseError(0x30, 0x22)
        return None

    sess_nats, _ = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, extra=_nats_lock), tx_id=0x745, rx_id=0x765
    )
    with pytest.raises(ProtocolError, match="NATS-locked or NRC 0x22"):
        service_actions.execute_vq_service_action(
            sess_nats, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
        )


def test_can_id_session_isolation_across_ecm_bcm_ipdm_meter_and_non_ncs() -> None:
    bcm_sess, bcm_calls = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS), tx_id=0x745, rx_id=0x765
    )
    ipdm_sess, ipdm_calls = _make_ncs_session(
        _make_io_handler(_V36_IPDM_JA000_BITMAPS), tx_id=0x74D, rx_id=0x76D
    )
    ecm_sess, ecm_calls = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS), tx_id=0x7E0, rx_id=0x7E8
    )
    meter_sess, meter_calls = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS), tx_id=0x743, rx_id=0x763
    )

    # BCM action rejected on IPDM, ECM, Meter, and non-NCS sessions (ZERO frames emitted).
    for wrong_sess, wrong_calls in (
        (ipdm_sess, ipdm_calls),
        (ecm_sess, ecm_calls),
        (meter_sess, meter_calls),
    ):
        with pytest.raises(ProtocolError, match="CAN ID mismatch"):
            service_actions.execute_vq_service_action(
                wrong_sess, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
            )
        assert wrong_calls == []

    # IPDM action rejected on BCM, ECM, and Meter sessions (ZERO frames emitted).
    for wrong_sess, wrong_calls in (
        (bcm_sess, bcm_calls),
        (ecm_sess, ecm_calls),
        (meter_sess, meter_calls),
    ):
        with pytest.raises(ProtocolError, match="CAN ID mismatch"):
            service_actions.execute_vq_service_action(
                wrong_sess, "nissan.vq.ipdm.at.ac_compressor", "start", {"enabled": True}
            )
        assert wrong_calls == []

    # ECM action rejected on BCM, IPDM, and Meter NCS sessions (ZERO frames emitted).
    for wrong_sess, wrong_calls in (
        (bcm_sess, bcm_calls),
        (ipdm_sess, ipdm_calls),
        (meter_sess, meter_calls),
    ):
        with pytest.raises(ProtocolError, match="CAN ID mismatch"):
            service_actions.execute_vq_service_action(
                wrong_sess, "nissan.vq.at.cooling_fan", "start", {"duty_pct": 50}
            )
        assert wrong_calls == []

    # Non-NCS session rejected fail-closed.
    chassis_sess = protocols.NissanChassisCanProtocol().create_session(
        _FakeCanConnection(), tx_id=0x745, rx_id=0x765, module_profile="hvac_can"
    )
    with pytest.raises(ProtocolError, match="NissanNcsSession"):
        service_actions.execute_vq_service_action(
            chassis_sess, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
        )

    # Listen-only mode blocks BCM and IPDM Active Tests with zero TX.
    lo_bcm, lo_calls = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS), tx_id=0x745, rx_id=0x765, listen_only=True
    )
    with pytest.raises(ProtocolError, match="listen-only"):
        service_actions.execute_vq_service_action(
            lo_bcm, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
        )
    assert lo_calls == []


# ---------------------------------------------------------------------------
# 5. Exclusivity, update-before-start, TX-timeout teardown, and Runner keepalive
# ---------------------------------------------------------------------------


def test_strict_exclusivity_update_guard_tx_timeout_teardown_and_runner() -> None:
    sess, calls = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, stop_mode="short_term_off"),
        tx_id=0x745,
        rx_id=0x765,
    )

    # 1) update before start and poll are rejected without sending 0x30 frames.
    with pytest.raises(ProtocolError, match="before start"):
        service_actions.execute_vq_service_action(
            sess, "nissan.vq.bcm.at.head_lamp", "update", {"enabled": True}
        )
    with pytest.raises(ProtocolError, match="does not support 'poll'"):
        service_actions.execute_vq_service_action(sess, "nissan.vq.bcm.at.head_lamp", "poll")
    assert calls == []

    # 2) Strict exclusivity (NO ECM Group-1 exemption: 0x0E and 0x0F MUST conflict on BCM).
    #    Conflict check runs locally BEFORE any wire bitmap query (ZERO frames emitted).
    service_actions.execute_vq_service_action(
        sess, "nissan.vq.bcm.at.ign_key_warn_alm", "start", {"enabled": True}
    )
    calls_before_conflict = len(calls)
    with pytest.raises(ProtocolError, match="conflicts with active nissan.vq.bcm IOLIDs"):
        service_actions.execute_vq_service_action(
            sess, "nissan.vq.bcm.at.seat_belt_warn", "start", {"enabled": True}
        )
    assert len(calls) == calls_before_conflict
    # Fallback stop on rejected conflicting action must NOT transmit or disrupt active 0x0E.
    calls_before = len(calls)
    service_actions.execute_vq_service_action(sess, "nissan.vq.bcm.at.seat_belt_warn", "stop")
    assert len(calls) == calls_before
    assert sess.nissan_active_io_lids() == frozenset({0x0E})
    service_actions.execute_vq_service_action(sess, "nissan.vq.bcm.at.ign_key_warn_alm", "stop")

    # 3) TX-timeout during start keeps TX-attempted tracking so close() runs full stop fallback.
    timeout_once = [True]

    def _timeout_on_start(sid: int, data: bytes) -> bytes | None:
        if sid == 0x30 and data == b"\x3b\x20\x01" and timeout_once[0]:
            timeout_once[0] = False
            raise TransportError("simulated CAN RX timeout after TX")
        return None

    sess_to, calls_to = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, stop_mode="short_term_off", extra=_timeout_on_start),
        tx_id=0x745,
        rx_id=0x765,
    )
    sess_to.open()
    with pytest.raises(TransportError, match="simulated CAN RX timeout"):
        service_actions.execute_vq_service_action(
            sess_to, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
        )
    assert sess_to.nissan_active_io_lids() == frozenset({0x3B})
    calls_to.clear()
    sess_to.close()
    assert (0x30, b"\x3b\x11\x00") in calls_to
    assert (0x30, b"\x3b\x11") in calls_to
    assert (0x30, b"\x3b\x20\x00") in calls_to
    assert sess_to.nissan_active_io_lids() == frozenset()

    # 3b) Even when 10 C0 is unsupported (NRC 0x11), close() releases active 0x30 procedures.
    def _no_10_c0(sid: int, _data: bytes) -> bytes | None:
        if sid == 0x10:
            raise NegativeResponseError(0x10, 0x11)
        return None

    sess_ns, calls_ns = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, stop_mode="specb_11_00", extra=_no_10_c0),
        tx_id=0x745,
        rx_id=0x765,
    )
    sess_ns.open()
    service_actions.execute_vq_service_action(
        sess_ns, "nissan.vq.bcm.at.head_lamp", "start", {"enabled": True}
    )
    calls_ns.clear()
    sess_ns.close()
    assert (0x30, b"\x3b\x11\x00") in calls_ns
    assert (0x10, b"\x81") not in calls_ns

    # 4) ServiceActionRunner keepalive sends 3E 01 and stops cleanly.
    sess_r, calls_r = _make_ncs_session(
        _make_io_handler(_V36_BCM_BITMAPS, stop_mode="specb_11_00"),
        tx_id=0x745,
        rx_id=0x765,
    )
    prov = service_actions.build_vq_service_action_provider()
    assert prov is not None
    events: list[Any] = []
    runner = ServiceActionRunner(ServiceActionRegistry([prov]), on_event=events.append)
    aid = "nissan.vq.bcm.at.head_lamp"
    with sess_r:
        res = runner.start(sess_r, aid, {"enabled": True}, confirmed=True)
        assert res.status == "running"
        active_state = runner._active[aid]
        outcome, err, count = runner._run_keepalive_tick(active_state, 0.5)
        assert outcome == "sent" and err == "" and count >= 1
        assert (0x3E, b"\x01") in calls_r
        stop_res = runner.stop(aid)
        assert stop_res.status == "stopped"
        assert (0x30, b"\x3b\x11\x00") in calls_r


# ---------------------------------------------------------------------------
# 6. Regression: BCM (0x745) & IPDM (0x74D) Clear DTCs NRC 0x12 -> 14 FF FF + 21 83 ID
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tx_id", "rx_id", "part_number"),
    [
        (0x745, 0x765, "284B2-JK00A"),
        (0x74D, 0x76D, "JA000"),
    ],
)
def test_bcm_and_ipdm_clear_dtcs_nrc12_fallback_and_ecu_info(
    tx_id: int, rx_id: int, part_number: str
) -> None:
    def _body_module_handler(sid: int, data: bytes) -> bytes:
        if sid == 0x10 and data in (b"\xc0", b"\x81"):
            return data
        if sid == 0x14 and data == b"\xff\x00":
            raise NegativeResponseError(0x14, 0x12)
        if sid == 0x14 and data == b"\xff\xff":
            return b""
        if sid == 0x21 and data == b"\x83":
            return b"\x83" + part_number.encode("ascii")
        raise NegativeResponseError(sid, 0x11)

    sess, calls = _make_ncs_session(_body_module_handler, tx_id=tx_id, rx_id=rx_id)
    with sess:
        assert sess.clear_dtcs() is True
        info = sess.read_ecu_info()
        assert info.part_number == part_number
    assert [c for c in calls if c[0] == 0x14] == [(0x14, b"\xff\x00"), (0x14, b"\xff\xff")]


# ---------------------------------------------------------------------------
# 7. Self-contained plugin ZIP packaging & Plugin API v1.5 contract check
# ---------------------------------------------------------------------------


def test_bcm_ipdm_plugin_archive_packaging_and_contract(tmp_path: Path) -> None:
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
        assert "service_actions_bcm_ipdm_catalog.py" in names
        assert "service_actions_bcm_ipdm.py" in names

    report = verify_plugin_contract(summary.zip_path, api_version="1.5")
    assert report.passed is True, f"errors={report.errors}, warnings={report.warnings}"
    assert report.errors == ()
    assert report.warnings == ()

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
                "import plugin; p = plugin.create_plugin(); "
                "import plugin.service_actions as sa; "
                "import plugin.service_actions_bcm_ipdm as bi; "
                "assert len(sa.VQ_SERVICE_ACTION_DEFS) == 89; "
                "assert len(bi.BCM_IPDM_SERVICE_ACTION_DEFS) == 23"
            ),
            str(extract_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
