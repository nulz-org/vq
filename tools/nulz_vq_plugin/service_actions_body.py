"""Execution handlers for fail-closed Nissan body, comfort, & lighting Service Actions.

Enforces exact session-class and ``target_id`` isolation, live ECU capability bitmap gates
(``30 00``, ``31 00``, ``3B 00``, or read-only UDS DID probes), and TX-attempted safe teardown.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from nulz_studio_sdk import ProtocolError

from .protocols_chassis_can import NissanChassisCanSession
from .protocols_chassis_kline import NissanChassisKlineSession
from .protocols_ncs_services import (
    NISSAN_IO_CONTROL_RETURN_TO_ECU,
    NISSAN_IO_CONTROL_SHORT_TERM,
    NISSAN_ROUTINE_STATUS_ABORTED,
    NISSAN_ROUTINE_STATUS_COMPLETE,
    NISSAN_ROUTINE_STATUS_IN_PROGRESS,
)
from .service_actions_body_catalog import (
    BODY_ACTIONS_BY_ID,
    BODY_SERVICE_ACTION_DEFS,
    BODY_WIRE_KINDS,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .service_actions_catalog import VqActionDef


@dataclass(frozen=True)
class _DualAdjustRoute:
    """Declarative SpecB/SpecA bitmap-routed Work Support wire mapping."""

    primary_sid: int
    primary_id: int
    secondary_sid: int
    secondary_id: int
    stop_trailer: bytes = b"\x00"
    secondary_stop_fallbacks: tuple[bytes, ...] = ()


_DUAL_ADJUST_ROUTES: dict[str, _DualAdjustRoute] = {
    # AFS ST ANG SEN ADJUSTMENT: SpecB 31 02 00/01 + 32 02  vs  SpecA 30 01 00 00 / 01 00 / 11 00
    "nissan.vq.afs.ws.st_angle_adjust": _DualAdjustRoute(0x31, 0x02, 0x30, 0x01, b""),
    # AFS LEVELIZER ADJUSTMENT: SpecB 31 03 00/01 + 32 03  vs  SpecA 30 13 00 00 / 01 00 / 11 00
    "nissan.vq.afs.ws.levelizer_adjust": _DualAdjustRoute(0x31, 0x03, 0x30, 0x13, b""),
    # TPMS ID REGIST: SpecB 31 11 00/01 + 32 11 00  vs  SpecA 31 01 00/01 + 32 01 00 (or 32 01 11)
    "nissan.vq.tpms.ws.id_registration": _DualAdjustRoute(
        0x31, 0x11, 0x31, 0x01, b"\x00", secondary_stop_fallbacks=(b"\x11",)
    ),
}

# Routines that have no SID 0x32 stop command in C3P (e.g. HVAC W017 door motor reset).
_NO_STOP_ROUTINE_ACTIONS: frozenset[str] = frozenset({"nissan.vq.hvac.ws.door_motor_reset"})

# Read-only UDS DIDs that must respond positively before UDS 2-byte routine control is allowed.
_UDS_ROUTINE_REQUIRED_DIDS: dict[str, tuple[int, ...]] = {
    "nissan.vq.adp.ws.end_stop_learning": (0x0140, 0x0141),
}

# Fixed stop trailer bytes for CAN SID 0x30 ReturnControlToECU where ODX appends 0x00.
_CAN_IO_STOP_TRAILER: dict[str, bytes] = {
    "nissan.vq.tpms.at.warning_lamp": b"\x00",
    "nissan.vq.tpms.at.flasher": b"\x00",
    "nissan.vq.adp.at.seat_slide": b"\x00\x00",
    "nissan.vq.adp.at.seat_recline": b"\x00\x00",
    "nissan.vq.adp.at.seat_lifter_fr": b"\x00\x00",
    "nissan.vq.adp.at.seat_lifter_rr": b"\x00\x00",
    "nissan.vq.adp.at.steering_tilt": b"\x00\x00",
    "nissan.vq.adp.at.steering_telesco": b"\x00\x00",
    "nissan.vq.ikey.at.outside_buzzer": b"\x00",
    "nissan.vq.ikey.at.inside_buzzer": b"\x00",
    "nissan.vq.ikey.at.indicator": b"\x00",
    "nissan.vq.ikey.at.engine_sw_illumi": b"\x00",
    "nissan.vq.ikey.at.key_slot_illumi": b"\x00",
}

# I-Key variants (e.g. ev=478) omit the 0x00 stop trailer on these LIDs -> fallback on NRC 0x13.
_CAN_IO_STOP_FALLBACK_NO_TRAILER: frozenset[str] = frozenset(
    {
        "nissan.vq.ikey.at.outside_buzzer",
        "nissan.vq.ikey.at.engine_sw_illumi",
        "nissan.vq.ikey.at.key_slot_illumi",
    }
)


def _require_can_session(session: object, action: VqActionDef) -> NissanChassisCanSession:
    if not isinstance(session, NissanChassisCanSession):
        raise ProtocolError(
            f"{action.action_id!r} requires an active NissanChassisCanSession "
            f"(got {type(session).__name__})"
        )
    if session.target_id != action.target_id.strip().lower():
        raise ProtocolError(
            f"session target mismatch: action {action.action_id!r} targets "
            f"{action.target_id!r}, but session is bound to {session.target_id!r}"
        )
    return session


def _require_kline_session(session: object, action: VqActionDef) -> NissanChassisKlineSession:
    if not isinstance(session, NissanChassisKlineSession):
        raise ProtocolError(
            f"{action.action_id!r} requires an active NissanChassisKlineSession "
            f"(got {type(session).__name__})"
        )
    if session.target_id != action.target_id.strip().lower():
        raise ProtocolError(
            f"session target mismatch: action {action.action_id!r} targets "
            f"{action.target_id!r}, but session is bound to {session.target_id!r}"
        )
    return session


def _encode_body_can_io(
    action: VqActionDef, params: Mapping[str, Any]
) -> tuple[bytes, dict[str, Any]]:
    aid = action.action_id
    values = dict(params)
    if aid == "nissan.vq.hvac.at.hvac_test":
        pat = max(1, min(6, int(params.get("pattern", 1))))
        values["pattern"] = pat
        return bytes((pat,)), values
    if aid == "nissan.vq.ikey.at.antenna":
        ant = max(1, min(5, int(params.get("antenna", 1))))
        values["antenna"] = ant
        return bytes((ant,)), values
    if aid in ("nissan.vq.afs.at.low_beam_right", "nissan.vq.afs.at.low_beam_left"):
        direction = max(0, min(2, int(params.get("direction", 0))))
        values["direction"] = direction
        return bytes((direction,)), values
    if aid == "nissan.vq.afs.at.levelizer_test":
        pos = max(0, min(2, int(params.get("position", 0))))
        values["position"] = pos
        return bytes((pos,)), values
    if aid.startswith("nissan.vq.adp.at."):
        direction = 2 if int(params.get("direction", 1)) == 2 else 1
        values["direction"] = direction
        return bytes((direction, 0x00)), values
    # Boolean indicator / buzzer / display / flasher active tests
    flag = 1 if bool(params.get("enabled", True)) else 0
    values["enabled"] = bool(flag)
    return bytes((flag,)), values


def _encode_body_ws_3b(
    action: VqActionDef, params: Mapping[str, Any]
) -> tuple[bytes, dict[str, Any]]:
    aid = action.action_id
    values = dict(params)
    if aid == "nissan.vq.hvac.ws.temp_set_correct":
        offset_c = max(-3.0, min(3.0, float(params.get("offset_c", 0.0))))
        raw = max(0, min(12, round((offset_c + 3.0) * 2.0)))
        values["offset_c"] = round(raw * 0.5 - 3.0, 1)
        return bytes((0x01, raw)), values
    if aid == "nissan.vq.adp.ws.seat_slide_volume":
        level = max(0, min(3, int(params.get("level", 1))))
        values["level"] = level
        return bytes((0x01, level)), values
    flag = 1 if bool(params.get("enabled", True)) else 0
    values["enabled"] = bool(flag)
    return bytes((0x01, flag)), values


def _res(  # noqa: PLR0913
    action_id: str,
    status: str,
    message: str,
    *,
    completed: bool,
    values: dict[str, Any] | None = None,
    raw: bytes | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "action_id": action_id,
        "status": status,
        "message": message,
        "completed": completed,
    }
    if values is not None:
        out["values"] = values
    if raw is not None:
        out["raw_hex"] = raw.hex(" ").upper()
    return out


def _decode_can_status(
    action_id: str,
    rid: int,
    body: bytes,
    sess: NissanChassisCanSession,
    *,
    wire_mode: str = "",
) -> dict[str, Any]:
    clear_io = wire_mode.startswith("sid30_")
    sid_label = "SID 0x30" if clear_io else "Routine"
    rid_b = int(rid) & 0xFF
    if len(body) < 2 or body[0] != rid_b:
        raise ProtocolError(
            f"{sid_label} 0x{rid_b:02X} response missing ID echo or status byte: {body.hex(' ')}"
        )
    status_byte = body[1]
    vals: dict[str, Any] = {"routine_status": f"0x{status_byte:02X}"}
    if wire_mode:
        vals["wire_mode"] = wire_mode
    if status_byte == NISSAN_ROUTINE_STATUS_IN_PROGRESS:
        return _res(
            action_id,
            "running",
            f"{sid_label} 0x{rid_b:02X} in progress",
            completed=False,
            values=vals,
            raw=body,
        )
    if clear_io:
        sess.clear_io_active(rid_b)
    else:
        sess.clear_routine_active(rid_b)
    if status_byte == NISSAN_ROUTINE_STATUS_ABORTED:
        return _res(
            action_id,
            "failed",
            f"{sid_label} 0x{rid_b:02X} aborted by ECU (check preconditions)",
            completed=True,
            values=vals,
            raw=body,
        )
    label = (
        f"{sid_label} 0x{rid_b:02X} completed"
        if status_byte == NISSAN_ROUTINE_STATUS_COMPLETE
        else f"{sid_label} 0x{rid_b:02X} returned status 0x{status_byte:02X}"
    )
    return _res(action_id, "completed", label, completed=True, values=vals, raw=body)


def _verify_body_can_io_variant(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    supported_io: frozenset[int],
    timeout_s: float,
) -> None:
    """Block cross-variant SID 0x30 LID collisions fail-closed using secondary bitmaps."""
    aid = action.action_id
    bm_t = min(timeout_s, 1.5)
    if aid in ("nissan.vq.tpms.at.warning_lamp", "nissan.vq.tpms.at.flasher"):
        # SpecB (ev=753) advertises RID 0x11; SpecA (ev=62) advertises RID 0x01 and maps
        # LID 0x03 to HAZARD LAMP instead of WARNING LAMP.
        bm31 = sess.query_service_bitmap(0x31, banked=True, allow_unsupported=True, timeout_s=bm_t)
        if 0x11 not in bm31 or 0x01 in bm31:
            raise ProtocolError(
                f"{action.name} requires TPMS SpecB bitmap signature (SID 0x31 RID 0x11 without "
                f"SpecA RID 0x01); refusing action on {sess.target_id} (fail-closed)"
            )
    elif aid in ("nissan.vq.hvac.at.all_seg", "nissan.vq.hvac.at.hvac_test"):
        # FM HVAC (ev=230/231/643) advertises 3B LIDs 0x01..0x03; conflicting non-FM HVAC
        # variants map 0x30 LID 0x01/0x02 to air flaps/blowers and omit 3B 0x01..0x03.
        bm3b = sess.query_service_bitmap(0x3B, banked=True, allow_unsupported=True, timeout_s=bm_t)
        if not {0x01, 0x02, 0x03}.issubset(bm3b):
            raise ProtocolError(
                f"{action.name} requires FM HVAC SID 0x3B bitmap signature (LIDs 0x01..0x03); "
                f"refusing action on {sess.target_id} (fail-closed)"
            )
    elif aid == "nissan.vq.ikey.at.antenna" and not {0x02, 0x06}.issubset(supported_io):
        # Nissan 1..5 antenna variants advertise 0x30 LIDs 0x02 & 0x06; bitmask hands-free
        # card variants (1/2/8/16/32 encoding) only expose LIDs 0x01 & 0x03.
        raise ProtocolError(
            f"{action.name} requires Nissan I-Key SID 0x30 bitmap signature (LIDs 0x02 & 0x06); "
            f"refusing incompatible bitmask variant on {sess.target_id} (fail-closed)"
        )


def _exec_body_can_io(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    aid = action.action_id
    stop_fb = b"" if aid in _CAN_IO_STOP_FALLBACK_NO_TRAILER else None
    if op == "stop":
        if not sess.is_io_active(action.lid):
            return _res(aid, "stopped", f"{action.name} not active (no stop sent)", completed=True)
        tracked_ret = sess.active_io_return_data(action.lid)
        stop_data = tracked_ret if tracked_ret is not None else _CAN_IO_STOP_TRAILER.get(aid, b"")
        resp = sess.chassis_io_control(
            action.lid,
            NISSAN_IO_CONTROL_RETURN_TO_ECU,
            stop_data,
            return_option=NISSAN_IO_CONTROL_RETURN_TO_ECU,
            return_data=stop_data,
            return_fallback_data=stop_fb,
            timeout_s=timeout_s,
        )
        return _res(aid, "stopped", "Control returned to ECU", completed=True, raw=resp)
    if op not in ("start", "update"):
        raise ProtocolError(f"action {aid!r} does not support {op!r}")
    if op == "start":
        supported_io = sess.verify_service_supported(
            0x30, action.lid, label=action.name, timeout_s=min(timeout_s, 1.5)
        )
        _verify_body_can_io_variant(sess, action, supported_io, timeout_s)
    elif not sess.is_io_active(action.lid):
        raise ProtocolError(
            f"cannot update {aid!r} before start (SID 0x30 LID 0x{action.lid:02X} is not active)"
        )
    payload, values = _encode_body_can_io(action, params)
    # I-Key antenna stop/teardown must echo the selected antenna byte (30 03 11 <ant>).
    stop_data = (
        payload if aid == "nissan.vq.ikey.at.antenna" else _CAN_IO_STOP_TRAILER.get(aid, b"")
    )
    resp = sess.chassis_io_control(
        action.lid,
        NISSAN_IO_CONTROL_SHORT_TERM,
        payload,
        return_option=NISSAN_IO_CONTROL_RETURN_TO_ECU,
        return_data=stop_data,
        return_fallback_data=stop_fb,
        timeout_s=timeout_s,
    )
    return _res(
        aid,
        "running",
        f"{action.name} active (0x30 0x{action.lid:02X})",
        completed=False,
        values=values,
        raw=resp,
    )


def _exec_body_can_ws_3b(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        return _res(
            action.action_id,
            "stopped",
            f"{action.name} is one-shot (no stop frame required)",
            completed=True,
        )
    if op != "start":
        raise ProtocolError(f"action {action.action_id!r} does not support {op!r}")
    sess.verify_service_supported(
        0x3B, action.lid, label=action.name, banked=True, timeout_s=min(timeout_s, 1.5)
    )
    payload, values = _encode_body_ws_3b(action, params)
    resp = sess.chassis_write_local_id(action.lid, payload, timeout_s=timeout_s)
    return _res(
        action.action_id,
        "completed",
        f"{action.name} written (3B {action.lid:02X} {payload.hex(' ').upper()})",
        completed=True,
        values=values,
        raw=resp,
    )


def _exec_body_can_routine(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    timeout_s: float,
) -> dict[str, Any]:
    no_stop = action.action_id in _NO_STOP_ROUTINE_ACTIONS
    if op == "start":
        sess.verify_service_supported(
            0x31, action.lid, label=action.name, banked=True, timeout_s=min(timeout_s, 1.5)
        )
        resp = sess.chassis_start_routine(
            action.lid, 0x00, b"", stop_data=None if no_stop else b"\x00", timeout_s=timeout_s
        )
        return _decode_can_status(action.action_id, action.lid, resp, sess)
    if op == "poll":
        if not sess.is_routine_active(action.lid):
            raise ProtocolError(
                f"cannot poll {action.action_id!r} before start "
                f"(SID 0x31 RID 0x{action.lid:02X} is not active)"
            )
        resp = sess.chassis_poll_routine(action.lid, timeout_s=timeout_s)
        return _decode_can_status(action.action_id, action.lid, resp, sess)
    if op == "stop":
        if not sess.is_routine_active(action.lid):
            return _res(
                action.action_id, "stopped", "Routine not active (no stop sent)", completed=True
            )
        if no_stop:
            sess.clear_routine_active(action.lid)
            return _res(
                action.action_id,
                "stopped",
                f"Routine 0x{action.lid:02X} tracking cleared (ECU has no SID 0x32)",
                completed=True,
            )
        resp = sess.chassis_stop_routine(action.lid, timeout_s=timeout_s)
        return _res(
            action.action_id,
            "stopped",
            f"Routine 0x{action.lid:02X} stopped",
            completed=True,
            raw=resp,
        )
    raise ProtocolError(f"routine {action.action_id!r} does not support {op!r}")


def _dual_start(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    route: _DualAdjustRoute,
    timeout_s: float,
) -> dict[str, Any]:
    bm_timeout = min(timeout_s, 1.5)
    bm_cache: dict[int, frozenset[int]] = {}
    for is_secondary, sid, item_id, mode_tag in (
        (
            False,
            route.primary_sid,
            route.primary_id,
            f"sid{route.primary_sid:02x}_{route.primary_id:02x}",
        ),
        (
            True,
            route.secondary_sid,
            route.secondary_id,
            f"sid{route.secondary_sid:02x}_{route.secondary_id:02x}",
        ),
    ):
        if sid not in bm_cache:
            bm_cache[sid] = sess.query_service_bitmap(
                sid, banked=True, allow_unsupported=True, timeout_s=bm_timeout
            )
        if item_id not in bm_cache[sid]:
            continue
        if sid == 0x31:
            resp = sess.chassis_start_routine(
                item_id,
                0x00,
                b"",
                stop_data=route.stop_trailer,
                stop_fallbacks=route.secondary_stop_fallbacks if is_secondary else (),
                timeout_s=timeout_s,
            )
            return _decode_can_status(
                action.action_id,
                item_id,
                resp,
                sess,
                wire_mode=mode_tag,
            )
        resp = sess.chassis_io_control(
            item_id,
            0x00,
            b"\x00",
            return_option=NISSAN_IO_CONTROL_RETURN_TO_ECU,
            return_data=b"\x00",
            track_active=True,
            timeout_s=timeout_s,
        )
        return _decode_can_status(
            action.action_id,
            item_id,
            resp,
            sess,
            wire_mode=mode_tag,
        )
    raise ProtocolError(
        f"{action.name} is not supported by live ECU {sess.target_id} capability bitmaps "
        f"(neither SID 0x{route.primary_sid:02X} 0x{route.primary_id:02X} nor "
        f"SID 0x{route.secondary_sid:02X} 0x{route.secondary_id:02X} advertised)"
    )


def _dual_poll(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    route: _DualAdjustRoute,
    timeout_s: float,
) -> dict[str, Any]:
    if route.secondary_sid == 0x30 and sess.is_io_active(route.secondary_id):
        resp = sess.chassis_io_control(
            route.secondary_id,
            0x01,
            b"\x00",
            return_option=NISSAN_IO_CONTROL_RETURN_TO_ECU,
            return_data=b"\x00",
            track_active=False,
            timeout_s=timeout_s,
        )
        return _decode_can_status(
            action.action_id,
            route.secondary_id,
            resp,
            sess,
            wire_mode=f"sid30_{route.secondary_id:02x}",
        )
    for sid, rid in (
        (route.secondary_sid, route.secondary_id),
        (route.primary_sid, route.primary_id),
    ):
        if sid == 0x31 and sess.is_routine_active(rid):
            resp = sess.chassis_poll_routine(rid, timeout_s=timeout_s)
            return _decode_can_status(
                action.action_id,
                rid,
                resp,
                sess,
                wire_mode=f"sid31_{rid:02x}",
            )
    raise ProtocolError(
        f"cannot poll {action.action_id!r} before start (no active procedure on {sess.target_id})"
    )


def _dual_stop(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    route: _DualAdjustRoute,
    timeout_s: float,
) -> dict[str, Any]:
    if route.secondary_sid == 0x30 and sess.is_io_active(route.secondary_id):
        resp = sess.chassis_io_control(
            route.secondary_id,
            NISSAN_IO_CONTROL_RETURN_TO_ECU,
            b"\x00",
            return_option=NISSAN_IO_CONTROL_RETURN_TO_ECU,
            return_data=b"\x00",
            timeout_s=timeout_s,
        )
        return _res(
            action.action_id,
            "stopped",
            f"{action.name} stopped (30 {route.secondary_id:02X} 11 00)",
            completed=True,
            raw=resp,
        )
    for is_secondary, sid, rid in (
        (False, route.primary_sid, route.primary_id),
        (True, route.secondary_sid, route.secondary_id),
    ):
        if sid == 0x31 and sess.is_routine_active(rid):
            resp = sess.chassis_stop_routine(
                rid,
                route.stop_trailer,
                fallback_data=route.secondary_stop_fallbacks if is_secondary else (),
                timeout_s=timeout_s,
            )
            return _res(
                action.action_id,
                "stopped",
                f"{action.name} stopped (0x32 0x{rid:02X})",
                completed=True,
                raw=resp,
            )
    return _res(action.action_id, "stopped", f"{action.name} idle (no stop sent)", completed=True)


def _exec_body_can_dual_adjust(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    timeout_s: float,
) -> dict[str, Any]:
    route = _DUAL_ADJUST_ROUTES.get(action.action_id)
    if route is None:
        raise ProtocolError(f"missing dual-adjust route for {action.action_id!r}")
    if op == "start":
        return _dual_start(sess, action, route, timeout_s)
    if op == "poll":
        return _dual_poll(sess, action, route, timeout_s)
    if op == "stop":
        return _dual_stop(sess, action, route, timeout_s)
    raise ProtocolError(f"action {action.action_id!r} does not support {op!r}")


def _exec_body_can_uds_routine(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    timeout_s: float,
) -> dict[str, Any]:
    rid16 = int(action.lid) & 0xFFFF
    if op == "start":
        for req_did in _UDS_ROUTINE_REQUIRED_DIDS.get(action.action_id, ()):
            if not sess.probe_did_supported(req_did, timeout_s=min(timeout_s, 1.0)):
                raise ProtocolError(
                    f"{action.name} (UDS RID 0x{rid16:04X}) requires UDS DID 0x{req_did:04X}; "
                    f"refusing action on {sess.target_id} (fail-closed)"
                )
        resp = sess.chassis_uds_routine_control(0x01, rid16, timeout_s=timeout_s)
        return _res(
            action.action_id,
            "running",
            f"{action.name} started (UDS 31 01 {rid16:04X})",
            completed=False,
            values={"routine_id": f"0x{rid16:04X}"},
            raw=resp,
        )
    if op == "poll":
        if not sess.is_uds_routine_active(rid16):
            raise ProtocolError(
                f"cannot poll {action.action_id!r} before start "
                f"(UDS RID 0x{rid16:04X} is not active)"
            )
        resp = sess.chassis_uds_routine_control(0x03, rid16, timeout_s=timeout_s)
        if len(resp) < 4:
            raise ProtocolError(
                f"UDS routine 0x{rid16:04X} poll response missing status byte: {resp.hex(' ')}"
            )
        status_byte = resp[3]
        vals = {"routine_status": f"0x{status_byte:02X}"}
        if status_byte in (NISSAN_ROUTINE_STATUS_COMPLETE, NISSAN_ROUTINE_STATUS_ABORTED):
            sess.clear_uds_routine_active(rid16)
            failed = status_byte == NISSAN_ROUTINE_STATUS_ABORTED
            return _res(
                action.action_id,
                "failed" if failed else "completed",
                f"{action.name} aborted by ECU" if failed else f"{action.name} completed",
                completed=True,
                values=vals,
                raw=resp,
            )
        msg = (
            f"{action.name} in progress"
            if status_byte == NISSAN_ROUTINE_STATUS_IN_PROGRESS
            else f"{action.name} returned non-terminal status 0x{status_byte:02X}"
        )
        return _res(action.action_id, "running", msg, completed=False, values=vals, raw=resp)
    if op == "stop":
        if not sess.is_uds_routine_active(rid16):
            return _res(
                action.action_id,
                "stopped",
                f"{action.name} not active (no stop sent)",
                completed=True,
            )
        resp = sess.chassis_uds_routine_control(0x02, rid16, timeout_s=timeout_s)
        return _res(
            action.action_id,
            "stopped",
            f"{action.name} stopped (UDS 31 02 {rid16:04X})",
            completed=True,
            raw=resp,
        )
    raise ProtocolError(f"UDS routine {action.action_id!r} does not support {op!r}")


def _exec_body_kline_io(
    sess: NissanChassisKlineSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        if not sess.is_io_active(action.lid):
            return _res(
                action.action_id, "stopped", f"{action.name} idle (no stop sent)", completed=True
            )
        resp = sess.ddl2_io_control_stop(action.lid, timeout_s=timeout_s)
        return _res(
            action.action_id,
            "stopped",
            f"Control returned to ECU (30 {action.lid:02X} 00 FF)",
            completed=True,
            raw=resp,
        )
    if op not in ("start", "update"):
        raise ProtocolError(f"action {action.action_id!r} does not support {op!r}")
    if op == "start":
        sess.verify_io_supported(action.lid, label=action.name, timeout_s=min(timeout_s, 1.5))
    elif not sess.is_io_active(action.lid):
        raise ProtocolError(
            f"cannot update {action.action_id!r} before start "
            f"(DDL2 SID 0x30 LID 0x{action.lid:02X} is not active)"
        )
    pos = max(0, min(2, int(params.get("position", 1))))
    resp = sess.ddl2_io_control_start(action.lid, pos, timeout_s=timeout_s)
    return _res(
        action.action_id,
        "running",
        f"{action.name} active (30 {action.lid:02X} {pos:02X} 00)",
        completed=False,
        values={"position": pos},
        raw=resp,
    )


def _exec_body_kline_ws_3b(
    sess: NissanChassisKlineSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        return _res(
            action.action_id,
            "stopped",
            f"{action.name} is one-shot (no stop frame required)",
            completed=True,
        )
    if op != "start":
        raise ProtocolError(f"action {action.action_id!r} does not support {op!r}")
    bm_t = min(timeout_s, 1.5)
    sess.verify_write_supported(action.lid, label=action.name, timeout_s=bm_t)
    # C3P ev=518 requires DID 0x1103 (22 11 00); ev=519 requires LID 0x03 (21 00).
    sess.verify_did_or_lid_supported(0x1103, 0x03, label=action.name, timeout_s=bm_t)
    # C3P ev=518/519 WS001 SENSOR INITIALISE: exact one-shot DDL2 frame 3B 01 02 00 55.
    resp = sess.ddl2_write_local_id(action.lid, b"\x02\x00\x55", timeout_s=timeout_s)
    return _res(
        action.action_id,
        "completed",
        f"{action.name} completed (3B {action.lid:02X} 02 00 55)",
        completed=True,
        values={"initialized": True},
        raw=resp,
    )


def _execute_can_body_action(
    can_sess: NissanChassisCanSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    with can_sess.service_transaction():
        if action.wire_kind == "body_can_io":
            return _exec_body_can_io(can_sess, action, op, params, timeout_s)
        if action.wire_kind == "body_can_ws_3b":
            return _exec_body_can_ws_3b(can_sess, action, op, params, timeout_s)
        if action.wire_kind == "body_can_routine":
            return _exec_body_can_routine(can_sess, action, op, timeout_s)
        if action.wire_kind == "body_can_dual_adjust":
            return _exec_body_can_dual_adjust(can_sess, action, op, timeout_s)
        if action.wire_kind == "body_can_uds_routine":
            return _exec_body_can_uds_routine(can_sess, action, op, timeout_s)
    raise ProtocolError(f"unsupported body wire_kind: {action.wire_kind!r}")


def execute_body_service_action(
    session: object,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any] | None = None,
    *,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Execute one body/comfort/lighting service action against a CAN or K-Line session."""
    eff_params = params or {}
    if action.wire_kind in ("body_kline_ddl2_io", "body_kline_ddl2_ws_3b"):
        kl_sess = _require_kline_session(session, action)
        with kl_sess.service_transaction():
            if action.wire_kind == "body_kline_ddl2_io":
                return _exec_body_kline_io(kl_sess, action, op, eff_params, timeout_s)
            return _exec_body_kline_ws_3b(kl_sess, action, op, timeout_s)
    return _execute_can_body_action(
        _require_can_session(session, action), action, op, eff_params, timeout_s
    )


__all__ = [
    "BODY_ACTIONS_BY_ID",
    "BODY_SERVICE_ACTION_DEFS",
    "BODY_WIRE_KINDS",
    "execute_body_service_action",
]
