"""Execution handlers for fail-closed Nissan CAN & K-Line chassis/drivetrain Service Actions.

Every action verifies live ECU capability bitmaps (``30 00``, ``31 00``/``31 20``, and DDL2
``22 <bank>``) and enforces an exact session-type and ``target_id`` match before transmitting
any actuation or calibration frame.
"""

from __future__ import annotations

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
from .service_actions_chassis_catalog import (
    CHASSIS_ACTIONS_BY_ID,
    CHASSIS_SERVICE_ACTION_DEFS,
    CHASSIS_WIRE_KINDS,
    KLINE_REQUIRED_DIDS,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .service_actions_catalog import VqActionDef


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


def _encode_awd_current_byte(params: Mapping[str, Any]) -> int:
    amps = float(params.get("current_a", 0.0))
    return max(0, min(125, round(amps / 0.02)))


def _decode_routine_response(
    action_id: str,
    rid: int,
    body: bytes,
    sess: NissanChassisCanSession,
) -> dict[str, Any]:
    rid_b = int(rid) & 0xFF
    if len(body) < 2 or body[0] != rid_b:
        raise ProtocolError(
            f"routine 0x{rid_b:02X} response missing RID echo or status byte: {body.hex(' ')}"
        )
    raw_hex = body.hex(" ").upper()
    status_byte = body[1]
    if status_byte == NISSAN_ROUTINE_STATUS_IN_PROGRESS:
        return {
            "action_id": action_id,
            "status": "running",
            "message": f"Routine 0x{rid_b:02X} in progress",
            "values": {"routine_status": f"0x{status_byte:02X}"},
            "raw_hex": raw_hex,
            "completed": False,
        }
    sess.clear_routine_active(rid_b)
    if status_byte == NISSAN_ROUTINE_STATUS_ABORTED:
        return {
            "action_id": action_id,
            "status": "failed",
            "message": f"Routine 0x{rid_b:02X} aborted by ECU (check preconditions)",
            "values": {"routine_status": f"0x{status_byte:02X}"},
            "raw_hex": raw_hex,
            "completed": True,
        }
    if status_byte == NISSAN_ROUTINE_STATUS_COMPLETE:
        return {
            "action_id": action_id,
            "status": "completed",
            "message": f"Routine 0x{rid_b:02X} completed",
            "values": {"routine_status": f"0x{status_byte:02X}"},
            "raw_hex": raw_hex,
            "completed": True,
        }
    return {
        "action_id": action_id,
        "status": "completed",
        "message": f"Routine 0x{rid_b:02X} returned status 0x{status_byte:02X}",
        "values": {"routine_status": f"0x{status_byte:02X}"},
        "raw_hex": raw_hex,
        "completed": True,
    }


def _exec_can_io(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        if not sess.is_io_active(action.lid):
            return {
                "action_id": action.action_id,
                "status": "stopped",
                "message": "Active Test not active (no stop sent)",
                "completed": True,
            }
        resp = sess.chassis_io_control(
            action.lid, NISSAN_IO_CONTROL_RETURN_TO_ECU, b"", timeout_s=timeout_s
        )
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": "Control returned to ECU",
            "raw_hex": resp.hex(" ").upper(),
            "completed": True,
        }
    if op not in ("start", "update"):
        raise ProtocolError(f"action {action.action_id!r} does not support {op!r}")
    if op == "start":
        sess.verify_service_supported(
            0x30, action.lid, label=action.name, timeout_s=min(timeout_s, 1.5)
        )
    elif not sess.is_io_active(action.lid):
        raise ProtocolError(
            f"cannot update {action.action_id!r} before start "
            f"(SID 0x30 LID 0x{action.lid:02X} is not active)"
        )
    payload = b""
    values: dict[str, Any] = dict(params)
    if action.action_id == "nissan.vq.awd.at.ets_solenoid":
        raw = _encode_awd_current_byte(params)
        payload = bytes((raw,))
        values["commanded_current_a"] = round(raw * 0.02, 2)
    resp = sess.chassis_io_control(
        action.lid,
        NISSAN_IO_CONTROL_SHORT_TERM,
        payload,
        return_option=NISSAN_IO_CONTROL_RETURN_TO_ECU,
        timeout_s=timeout_s,
    )
    return {
        "action_id": action.action_id,
        "status": "running",
        "message": f"{action.name} active (0x30 0x{action.lid:02X})",
        "values": values,
        "raw_hex": resp.hex(" ").upper(),
        "completed": False,
    }


def _exec_can_io_specb00(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": f"{action.name} is one-shot (no stop frame required)",
            "completed": True,
        }
    if op != "start":
        raise ProtocolError(f"action {action.action_id!r} does not support {op!r}")
    sess.verify_service_supported(
        0x30, action.lid, label=action.name, timeout_s=min(timeout_s, 1.5)
    )
    resp = sess.chassis_io_control(
        action.lid,
        0x00,
        b"\x00",
        return_option=None,
        track_active=False,
        timeout_s=timeout_s,
    )
    return {
        "action_id": action.action_id,
        "status": "completed",
        "message": f"{action.name} completed (30 {action.lid:02X} 00 00)",
        "values": dict(params),
        "raw_hex": resp.hex(" ").upper(),
        "completed": True,
    }


def _exec_can_routine(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "start":
        sess.verify_service_supported(
            0x31, action.lid, label=action.name, banked=True, timeout_s=min(timeout_s, 1.5)
        )
        data = b""
        if action.action_id == "nissan.vq.abs.ws.roller_bench_mode":
            data = bytes((1 if bool(params.get("activate", True)) else 0,))
        resp = sess.chassis_start_routine(action.lid, 0x00, data, timeout_s=timeout_s)
        return _decode_routine_response(action.action_id, action.lid, resp, sess)
    if op == "poll":
        resp = sess.chassis_poll_routine(action.lid, timeout_s=timeout_s)
        return _decode_routine_response(action.action_id, action.lid, resp, sess)
    if op == "stop":
        if not sess.is_routine_active(action.lid):
            return {
                "action_id": action.action_id,
                "status": "stopped",
                "message": "Routine not active (no stop sent)",
                "completed": True,
            }
        resp = sess.chassis_stop_routine(action.lid, timeout_s=timeout_s)
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": f"Routine 0x{action.lid:02X} stopped",
            "raw_hex": resp.hex(" ").upper(),
            "completed": True,
        }
    raise ProtocolError(f"routine {action.action_id!r} does not support {op!r}")


def _decode_eps_sid30_status(
    sess: NissanChassisCanSession, action_id: str, resp: bytes
) -> dict[str, Any]:
    if len(resp) < 2 or resp[0] != 0x16:
        raise ProtocolError(
            f"EPS SID 0x30 0x16 status response missing LID echo or status byte: {resp.hex(' ')}"
        )
    status_byte = resp[1]
    raw_hex = resp.hex(" ").upper()
    if status_byte == NISSAN_ROUTINE_STATUS_IN_PROGRESS:
        return {
            "action_id": action_id,
            "status": "running",
            "message": "EPS SAS adjustment in progress (0x30 0x16 0x01)",
            "values": {"wire_mode": "sid30_lid16", "io_status": f"0x{status_byte:02X}"},
            "raw_hex": raw_hex,
            "completed": False,
        }
    sess.clear_io_active(0x16)
    if status_byte == NISSAN_ROUTINE_STATUS_ABORTED:
        return {
            "action_id": action_id,
            "status": "failed",
            "message": "EPS SAS adjustment aborted by ECU (0x30 0x16)",
            "values": {"wire_mode": "sid30_lid16", "io_status": f"0x{status_byte:02X}"},
            "raw_hex": raw_hex,
            "completed": True,
        }
    return {
        "action_id": action_id,
        "status": "completed",
        "message": f"EPS SAS adjustment completed (0x30 0x16 status 0x{status_byte:02X})",
        "values": {"wire_mode": "sid30_lid16", "io_status": f"0x{status_byte:02X}"},
        "raw_hex": raw_hex,
        "completed": True,
    }


def _exec_can_eps_sas_stop(
    sess: NissanChassisCanSession, action_id: str, timeout_s: float
) -> dict[str, Any]:
    if sess.is_io_active(0x16):
        # C3P EV=774 exposes only 30 16 00 (start) and 30 16 01 (poll); no 0x11 stop exists.
        sess.clear_io_active(0x16)
        return {
            "action_id": action_id,
            "status": "stopped",
            "message": "EPS SAS adjustment tracking cleared (EV=774 0x30 0x16 has no 0x11 stop)",
            "completed": True,
        }
    if sess.is_routine_active(0x01):
        resp = sess.chassis_stop_routine(0x01, timeout_s=timeout_s)
        return {
            "action_id": action_id,
            "status": "stopped",
            "message": "EPS SAS adjustment stopped (0x32 0x01)",
            "raw_hex": resp.hex(" ").upper(),
            "completed": True,
        }
    return {
        "action_id": action_id,
        "status": "stopped",
        "message": "EPS SAS adjustment idle (no stop sent)",
        "completed": True,
    }


def _exec_can_eps_sas_start(
    sess: NissanChassisCanSession, action_id: str, timeout_s: float
) -> dict[str, Any]:
    bm_timeout = min(timeout_s, 1.5)
    bm30 = sess.query_service_bitmap(
        0x30, banked=True, allow_unsupported=True, timeout_s=bm_timeout
    )
    if 0x16 in bm30:
        resp = sess.chassis_io_control(
            0x16, 0x00, b"", return_option=None, track_active=True, timeout_s=timeout_s
        )
        if len(resp) >= 2 and resp[1] in (
            NISSAN_ROUTINE_STATUS_COMPLETE,
            NISSAN_ROUTINE_STATUS_ABORTED,
        ):
            return _decode_eps_sid30_status(sess, action_id, resp)
        return {
            "action_id": action_id,
            "status": "running",
            "message": "EPS Steering Angle Sensor Adjustment active (0x30 0x16 0x00)",
            "values": {"wire_mode": "sid30_lid16"},
            "raw_hex": resp.hex(" ").upper(),
            "completed": False,
        }
    bm31 = sess.query_service_bitmap(
        0x31, banked=True, allow_unsupported=True, timeout_s=bm_timeout
    )
    if 0x01 in bm31:
        resp = sess.chassis_start_routine(0x01, 0x00, b"", timeout_s=timeout_s)
        out = _decode_routine_response(action_id, 0x01, resp, sess)
        out.setdefault("values", {})["wire_mode"] = "sid31_rid01"
        return out
    raise ProtocolError(
        "EPS Steering Angle Sensor Adjustment is not supported by live ECU "
        f"{sess.target_id} capability bitmaps (neither 0x30 LID 0x16 nor 0x31 RID 0x01 advertised)"
    )


def _exec_can_eps_sas(
    sess: NissanChassisCanSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        return _exec_can_eps_sas_stop(sess, action.action_id, timeout_s)
    if op == "poll":
        if sess.is_io_active(0x16):
            resp = sess.chassis_io_control(
                0x16, 0x01, return_option=None, track_active=False, timeout_s=timeout_s
            )
            return _decode_eps_sid30_status(sess, action.action_id, resp)
        resp = sess.chassis_poll_routine(0x01, timeout_s=timeout_s)
        return _decode_routine_response(action.action_id, 0x01, resp, sess)
    if op == "start":
        return _exec_can_eps_sas_start(sess, action.action_id, timeout_s)
    raise ProtocolError(f"action {action.action_id!r} does not support {op!r}")


def _exec_kline_ddl2_io(
    sess: NissanChassisKlineSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        if not sess.is_io_active(action.lid):
            return {
                "action_id": action.action_id,
                "status": "stopped",
                "message": f"{action.name} idle (no stop sent)",
                "completed": True,
            }
        resp = sess.ddl2_io_control_stop(action.lid, timeout_s=timeout_s)
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": f"Control returned to ECU (30 {action.lid:02X} 00 FF)",
            "raw_hex": resp.hex(" ").upper(),
            "completed": True,
        }
    if op not in ("start", "update"):
        raise ProtocolError(f"action {action.action_id!r} does not support {op!r}")
    if op == "start":
        sess.verify_io_supported(
            action.lid,
            label=action.name,
            required_did=KLINE_REQUIRED_DIDS.get(action.action_id),
            timeout_s=min(timeout_s, 1.5),
        )
    elif not sess.is_io_active(action.lid):
        raise ProtocolError(
            f"cannot update {action.action_id!r} before start "
            f"(DDL2 SID 0x30 LID 0x{action.lid:02X} is not active)"
        )
    val_byte = 0x00
    values: dict[str, Any] = dict(params)
    if action.action_id == "nissan.vq.awd_kline.at.ets_solenoid":
        val_byte = _encode_awd_current_byte(params)
        values["commanded_current_a"] = round(val_byte * 0.02, 2)
    resp = sess.ddl2_io_control_start(action.lid, val_byte, timeout_s=timeout_s)
    return {
        "action_id": action.action_id,
        "status": "running",
        "message": f"{action.name} active (30 {action.lid:02X} {val_byte:02X} 00)",
        "values": values,
        "raw_hex": resp.hex(" ").upper(),
        "completed": False,
    }


def execute_chassis_service_action(
    session: object,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any] | None = None,
    *,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Execute one chassis/drivetrain service action against a CAN or K-Line session."""
    eff_params = params or {}
    if action.wire_kind == "chassis_kline_ddl2_io":
        kl_sess = _require_kline_session(session, action)
        with kl_sess.service_transaction():
            return _exec_kline_ddl2_io(kl_sess, action, op, eff_params, timeout_s)
    can_sess = _require_can_session(session, action)
    with can_sess.service_transaction():
        if action.wire_kind == "chassis_can_io":
            return _exec_can_io(can_sess, action, op, eff_params, timeout_s)
        if action.wire_kind == "chassis_can_io_specb00":
            return _exec_can_io_specb00(can_sess, action, op, eff_params, timeout_s)
        if action.wire_kind == "chassis_can_routine":
            return _exec_can_routine(can_sess, action, op, eff_params, timeout_s)
        if action.wire_kind == "chassis_can_eps_sas":
            return _exec_can_eps_sas(can_sess, action, op, timeout_s)
    raise ProtocolError(f"unsupported chassis wire_kind: {action.wire_kind!r}")


__all__ = [
    "CHASSIS_ACTIONS_BY_ID",
    "CHASSIS_SERVICE_ACTION_DEFS",
    "CHASSIS_WIRE_KINDS",
    "execute_chassis_service_action",
]
