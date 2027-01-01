"""Plugin API v1.1 ServiceActionProvider exposing silicon-verified Nissan VQ HR CAN procedures.

Supports Plugin API v1.1 hosts natively (Active Tests ``0x30``, Work Support ``0x3B``,
VIN Registration ``3B 81`` with CRC-16/X-25 LE, and Routine Control ``0x31``/``0x32``)
while degrading gracefully to a no-op on Plugin API v1.0 hosts where
``nulz_studio_sdk.ServiceActionProvider`` is absent.
"""

from __future__ import annotations

import importlib
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal

from nulz_studio_sdk import NegativeResponseError, ProtocolError, TransportError

from .protocols_ncs import NissanNcsSession
from .protocols_ncs_codec import (
    NISSAN_WORK_SUPPORT_APPLY,
    NISSAN_WORK_SUPPORT_FINISH,
    NISSAN_WORK_SUPPORT_STORE,
)
from .protocols_ncs_services import (
    NISSAN_IO_CONTROL_RETURN_TO_ECU,
    NISSAN_IO_CONTROL_SHORT_TERM,
    NISSAN_ROUTINE_STATUS_ABORTED,
    NISSAN_ROUTINE_STATUS_COMPLETE,
    NISSAN_ROUTINE_STATUS_IN_PROGRESS,
)
from .protocols_tcm import NissanTcmKlineSession
from .service_actions_bcm_ipdm import (
    BCM_IPDM_SERVICE_ACTION_DEFS,
    BCM_IPDM_WIRE_KINDS,
    execute_bcm_ipdm_service_action,
)
from .service_actions_body import (
    BODY_SERVICE_ACTION_DEFS,
    BODY_WIRE_KINDS,
    execute_body_service_action,
)
from .service_actions_catalog import (
    VQ_ECM_TARGET_ID,
    VQ_TCM_KLINE_TARGET_ID,
    WS_MODE_MAP,
    VqActionDef,
)
from .service_actions_catalog import (
    VQ_SERVICE_ACTION_DEFS as _CORE_VQ_SERVICE_ACTION_DEFS,
)
from .service_actions_chassis import (
    CHASSIS_SERVICE_ACTION_DEFS,
    CHASSIS_WIRE_KINDS,
    execute_chassis_service_action,
)

VQ_SERVICE_ACTION_DEFS: tuple[VqActionDef, ...] = (
    *_CORE_VQ_SERVICE_ACTION_DEFS,
    *CHASSIS_SERVICE_ACTION_DEFS,
    *BODY_SERVICE_ACTION_DEFS,
    *BCM_IPDM_SERVICE_ACTION_DEFS,
)
VQ_ACTIONS_BY_ID: dict[str, VqActionDef] = {item.action_id: item for item in VQ_SERVICE_ACTION_DEFS}

if TYPE_CHECKING:
    from collections.abc import Mapping

VQ_SERVICE_ACTION_PROVIDER_ID = "nulz.vq.service_actions"
VQ_SERVICE_ACTION_DISPLAY_NAME = "Nissan VQ HR / Hitachi Service Functions"
# Wait after 0x3B STORE so the ECU's periodic EEPROM commit task (0x000683CC) flushes
# record 0x74 before the host dialog drops back to default session 0x10 0x81.
_WS_STORE_COMMIT_DELAY_S = 0.15
_EMPTY_MAPPING: Mapping[str, Any] = MappingProxyType({})


def _encode_io_state(action: VqActionDef, params: Mapping[str, Any]) -> bytes:
    encoders = {
        0x0C: lambda p: bytes((1 << (int(p["cylinder"]) - 1),)),
        0x4E: lambda p: bytes((max(0, min(100, int(p["duty_pct"]))),)),
        0x02: lambda p: bytes((max(75, min(125, int(p["trim_pct"]) + 100)),)),
        0x03: lambda p: bytes((max(-10, min(0, int(p["offset_deg"]))) & 0xFF,)),
        0x19: lambda p: bytes((max(-20, min(20, int(p["angle_deg"]))) & 0xFF,)),
        0x1D: lambda p: bytes((max(-20, min(20, int(p["angle_deg"]))) & 0xFF,)),
        0x09: lambda p: bytes((max(0, min(200, round(float(p["duty_pct"]) * 2.0))),)),
        0x2D: lambda p: bytes((1 if bool(p["enabled"]) else 0,)),
        0x36: lambda p: bytes((1 if bool(p["closed"]) else 0,)),
    }
    encoder = encoders.get(action.lid)
    if encoder is None:
        raise ProtocolError(f"unsupported Active Test IOLID 0x{action.lid:02X}")
    return encoder(params)


def _encode_work_support(action: VqActionDef, params: Mapping[str, Any]) -> tuple[int, int]:
    mode = str(params.get("mode", "apply"))
    if mode not in WS_MODE_MAP:
        raise ProtocolError(f"unsupported Work Support mode: {mode!r}")
    ctrl = WS_MODE_MAP[mode]
    if ctrl == NISSAN_WORK_SUPPORT_FINISH:
        return 0x00, ctrl
    if action.lid == 0x01:
        raw = max(-5, min(0, int(params["offset_deg"]))) & 0xFF
        return raw, ctrl
    if action.lid == 0x02:
        counts = max(0, min(20, round(int(params["offset_rpm"]) / 12.5)))
        return counts, ctrl
    raise ProtocolError(f"unsupported Work Support LID 0x{action.lid:02X}")


_ECM_CAN_IDS: tuple[int, int] = (0x7E0, 0x7E8)


def _require_ncs_session(session: object, action: VqActionDef) -> NissanNcsSession:
    if not isinstance(session, NissanNcsSession):
        raise ProtocolError(
            "Nissan VQ service actions require an active NissanNcsSession "
            f"(got {type(session).__name__})"
        )
    if action.target_id == VQ_ECM_TARGET_ID and (session.tx_id, session.rx_id) != _ECM_CAN_IDS:
        raise ProtocolError(
            f"session CAN ID mismatch: {action.action_id!r} targets {action.target_id!r} "
            f"(0x{_ECM_CAN_IDS[0]:03X}/0x{_ECM_CAN_IDS[1]:03X}), but session is bound to "
            f"0x{session.tx_id:03X}/0x{session.rx_id:03X}"
        )
    return session


def _require_tcm_kline_session(session: object) -> NissanTcmKlineSession:
    if not isinstance(session, NissanTcmKlineSession):
        raise ProtocolError(
            "Nissan TCM K-Line service actions require an active NissanTcmKlineSession "
            f"(got {type(session).__name__})"
        )
    return session


def _exec_tcm_sid14_reset(
    tcm: NissanTcmKlineSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    *,
    confirmed: bool,
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": "TCM NVM reset idle",
            "completed": True,
        }
    if op != "start":
        raise ProtocolError(f"TCM NVM reset {action.action_id!r} does not support {op!r}")
    level: Literal[11, 12] = 11 if action.lid == 11 else 12
    res = tcm.reset_adaptations(level=level, confirmed=confirmed, timeout_s=timeout_s)
    return {
        "action_id": action.action_id,
        "status": "completed",
        "message": res.message,
        "values": {
            "reset_level": res.level,
            "cleared_nvm_blocks": [f"0x{b:02X}" for b in res.cleared_nvm_blocks],
            "selector": res.preconditions.selector_label,
            "brake_sw": res.preconditions.brake_sw,
        },
        "completed": True,
    }


def _routine_status_dict(action_id: str, status_byte: int) -> dict[str, Any]:
    if status_byte == NISSAN_ROUTINE_STATUS_COMPLETE:
        return {
            "action_id": action_id,
            "status": "completed",
            "message": "Routine completed",
            "values": {"routine_status": f"0x{status_byte:02X}"},
            "completed": True,
        }
    if status_byte == NISSAN_ROUTINE_STATUS_ABORTED:
        return {
            "action_id": action_id,
            "status": "failed",
            "message": "Routine aborted by ECU (check preconditions)",
            "values": {"routine_status": f"0x{status_byte:02X}"},
            "completed": True,
        }
    if status_byte == NISSAN_ROUTINE_STATUS_IN_PROGRESS:
        return {
            "action_id": action_id,
            "status": "running",
            "message": "Routine in progress",
            "values": {"routine_status": f"0x{status_byte:02X}"},
            "completed": False,
        }
    return {
        "action_id": action_id,
        "status": "completed",
        "message": f"Routine returned status 0x{status_byte:02X}",
        "values": {"routine_status": f"0x{status_byte:02X}"},
        "completed": True,
    }


def _exec_io_control(
    ncs: NissanNcsSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        if not ncs.nissan_action_needs_wire_stop(action.action_id, "io_control", action.lid):
            return {
                "action_id": action.action_id,
                "status": "stopped",
                "message": "Active Test not active (no stop sent)",
                "completed": True,
            }
        resp = ncs.nissan_io_control(
            action.lid,
            NISSAN_IO_CONTROL_RETURN_TO_ECU,
            b"",
            check_conflict=False,
            timeout_s=timeout_s,
        )
        ncs.nissan_clear_action_tx_attempted(action.action_id)
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": "Control returned to ECU",
            "raw_hex": resp.hex(" ").upper(),
            "completed": True,
        }
    if op not in ("start", "update"):
        raise ProtocolError(f"active test {action.action_id!r} does not support {op!r}")
    state = _encode_io_state(action, params)
    if op == "start":
        conflicts = ncs.nissan_check_io_conflict(action.lid)
        if conflicts:
            joined = ", ".join(f"0x{x:02X}" for x in sorted(conflicts))
            raise ProtocolError(
                f"Active Test 0x{action.lid:02X} conflicts with active IOLIDs [{joined}]; "
                "release via 30 <LID> 11 first to prevent ECU reset of all active outputs"
            )
    ncs.nissan_mark_action_tx_attempted(action.action_id, "io_control", action.lid)
    try:
        resp = ncs.nissan_io_control(
            action.lid,
            NISSAN_IO_CONTROL_SHORT_TERM,
            state,
            check_conflict=(op == "start"),
            timeout_s=timeout_s,
        )
    except NegativeResponseError:
        if op == "start":
            ncs.nissan_clear_action_tx_attempted(action.action_id)
        raise
    return {
        "action_id": action.action_id,
        "status": "running",
        "message": f"Active Test 0x{action.lid:02X} active",
        "values": dict(params),
        "raw_hex": resp.hex(" ").upper(),
        "completed": False,
    }


def _stop_routine_retrying_nrc23(
    ncs: NissanNcsSession, rid: int, *, timeout_s: float, max_attempts: int = 5
) -> bytes:
    for attempt in range(max_attempts):
        try:
            return ncs.nissan_stop_routine(rid, timeout_s=timeout_s)
        except NegativeResponseError as exc:
            if exc.nrc != 0x23 or attempt + 1 >= max_attempts:
                raise
            ncs.nissan_pause(0.02)
    raise ProtocolError(f"Routine 0x{rid:02X} stop exhausted retry budget")


def _exec_routine(
    ncs: NissanNcsSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "start":
        ncs.nissan_mark_action_tx_attempted(action.action_id, "routine", action.lid)
        try:
            status = ncs.nissan_start_routine(action.lid, timeout_s=timeout_s)
        except NegativeResponseError:
            ncs.nissan_clear_action_tx_attempted(action.action_id)
            raise
        if status != NISSAN_ROUTINE_STATUS_IN_PROGRESS:
            ncs.nissan_clear_action_tx_attempted(action.action_id)
        return _routine_status_dict(action.action_id, status)
    if op == "poll":
        status = ncs.nissan_poll_routine(action.lid, timeout_s=timeout_s)
        if status != NISSAN_ROUTINE_STATUS_IN_PROGRESS:
            ncs.nissan_clear_action_tx_attempted(action.action_id)
        return _routine_status_dict(action.action_id, status)
    if op == "stop":
        if not ncs.nissan_action_needs_wire_stop(action.action_id, "routine", action.lid):
            return {
                "action_id": action.action_id,
                "status": "stopped",
                "message": "Routine not active (no stop sent)",
                "completed": True,
            }
        resp = _stop_routine_retrying_nrc23(ncs, action.lid, timeout_s=timeout_s)
        ncs.nissan_clear_action_tx_attempted(action.action_id)
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": "Routine stopped",
            "raw_hex": resp.hex(" ").upper(),
            "completed": True,
        }
    raise ProtocolError(f"routine {action.action_id!r} does not support {op!r}")


def _exec_work_support(
    ncs: NissanNcsSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        if not ncs.nissan_action_needs_wire_stop(action.action_id, "work_support", action.lid):
            return {
                "action_id": action.action_id,
                "status": "stopped",
                "message": "Work Support idle",
                "completed": True,
            }
        resp = ncs.nissan_work_support(
            action.lid, 0x00, NISSAN_WORK_SUPPORT_FINISH, timeout_s=timeout_s
        )
        ncs.nissan_clear_action_tx_attempted(action.action_id)
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": f"Work Support 0x{action.lid:02X} cleared (3B {action.lid:02X} 00 FF)",
            "raw_hex": resp.hex(" ").upper(),
            "completed": True,
        }
    if op not in ("start", "update"):
        raise ProtocolError(f"work support {action.action_id!r} does not support {op!r}")
    raw_val, ctrl = _encode_work_support(action, params)
    if ctrl == NISSAN_WORK_SUPPORT_APPLY:
        ncs.nissan_mark_action_tx_attempted(action.action_id, "work_support", action.lid)
        try:
            resp = ncs.nissan_work_support(action.lid, raw_val, ctrl, timeout_s=timeout_s)
        except NegativeResponseError:
            if op == "start":
                ncs.nissan_clear_action_tx_attempted(action.action_id)
            raise
        return {
            "action_id": action.action_id,
            "status": "running",
            "message": (
                f"Work Support 0x{action.lid:02X} applied in RAM "
                "(session 0xC0 kept alive until Store or Stop)"
            ),
            "values": dict(params),
            "raw_hex": resp.hex(" ").upper(),
            "completed": False,
        }
    resp = ncs.nissan_work_support(action.lid, raw_val, ctrl, timeout_s=timeout_s)
    if ctrl == NISSAN_WORK_SUPPORT_STORE:
        ncs.nissan_pause(_WS_STORE_COMMIT_DELAY_S)
    ncs.nissan_clear_action_tx_attempted(action.action_id)
    label = "stored to EEPROM" if ctrl == NISSAN_WORK_SUPPORT_STORE else "cleared"
    return {
        "action_id": action.action_id,
        "status": "completed",
        "message": f"Work Support 0x{action.lid:02X} {label}",
        "values": dict(params),
        "raw_hex": resp.hex(" ").upper(),
        "completed": True,
    }


def _exec_vin_write(
    ncs: NissanNcsSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "stop":
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": "VIN registration idle",
            "completed": True,
        }
    if op != "start":
        raise ProtocolError(f"VIN registration does not support {op!r}")
    written_vin = ncs.nissan_write_vin(
        str(params["vin"]), verify_readback=True, timeout_s=timeout_s
    )
    return {
        "action_id": action.action_id,
        "status": "completed",
        "message": f"VIN {written_vin} written and verified via 21 81",
        "values": {"vin": written_vin, "crc16_x25_verified": True},
        "completed": True,
    }


def _verify_live_bitmap_support(
    ncs: NissanNcsSession,
    action: VqActionDef,
    timeout_s: float,
) -> None:
    """Fail closed against live ECU 0x31 0x00 / 0x30 <bank> / 0x3B <bank> bitmaps on start.

    Prevents running layout-gated routines or active tests (for example RID 0x04,
    which maps to CTPL on Gen2 layouts but an EEPROM test on older Gen1 ECUs).
    Unadvertised ``vin_write`` (3B 81) is intentionally excluded because Nissan
    firmware does not expose LID 0x81 in the 0x3B support bitmaps.
    """
    wire_map: dict[str, tuple[int, str, bool]] = {
        "routine": (0x31, "Routine RID", False),
        "io_control": (0x30, "Active Test IOLID", True),
        "work_support": (0x3B, "Work Support LID", True),
    }
    cfg = wire_map.get(action.wire_kind)
    if cfg is None:
        return
    sid, label, banked = cfg
    ncs.nissan_verify_service_supported(
        sid,
        action.lid,
        label=f"{label} ({action.name})",
        banked=banked,
        timeout_s=min(timeout_s, 1.5),
    )


def _execute_ncs_service_action(
    ncs: NissanNcsSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    with ncs.nissan_service_transaction():
        if op == "start":
            _verify_live_bitmap_support(ncs, action, timeout_s)
        if action.wire_kind == "io_control":
            return _exec_io_control(ncs, action, op, params, timeout_s)
        if action.wire_kind == "routine":
            return _exec_routine(ncs, action, op, timeout_s)
        if action.wire_kind == "work_support":
            return _exec_work_support(ncs, action, op, params, timeout_s)
        return _exec_vin_write(ncs, action, op, params, timeout_s)


def execute_vq_service_action(  # noqa: PLR0913
    session: object,
    action_id: str,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any] | None = None,
    *,
    confirmed: bool = False,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Execute one VQ service action operation against an active platform diagnostic session."""
    action = VQ_ACTIONS_BY_ID.get(action_id)
    if action is None:
        raise ProtocolError(f"unknown VQ service action: {action_id!r}")
    if action.wire_kind in CHASSIS_WIRE_KINDS:
        return execute_chassis_service_action(session, action, op, params, timeout_s=timeout_s)
    if action.wire_kind in BODY_WIRE_KINDS:
        return execute_body_service_action(session, action, op, params, timeout_s=timeout_s)
    if action.wire_kind in BCM_IPDM_WIRE_KINDS:
        return execute_bcm_ipdm_service_action(session, action, op, params, timeout_s=timeout_s)
    if action.wire_kind == "tcm_sid14_reset":
        tcm = _require_tcm_kline_session(session)
        return _exec_tcm_sid14_reset(tcm, action, op, confirmed=confirmed, timeout_s=timeout_s)
    return _execute_ncs_service_action(
        _require_ncs_session(session, action), action, op, params or {}, timeout_s
    )


def _to_sdk_spec(sdk: Any, item: VqActionDef) -> Any:  # noqa: ANN401
    params = tuple(
        sdk.ServiceActionParamSpec(
            name=p.name,
            label=p.label,
            kind=p.kind,
            default=p.default,
            min_value=p.min_value,
            max_value=p.max_value,
            step=p.step,
            unit=p.unit,
            choices=tuple(
                sdk.ServiceActionParamChoice(c.value, c.label, c.description) for c in p.choices
            ),
            required=p.required,
            description=p.description,
            min_length=p.min_length,
            max_length=p.max_length,
        )
        for p in item.parameters
    )
    preconds = tuple(
        sdk.ServiceActionPrecondition(
            precondition_id=pr.precondition_id,
            label=pr.label,
            description=pr.description,
            channel_key=pr.channel_key,
            min_value=pr.min_value,
            max_value=pr.max_value,
            equals=pr.equals,
            blocking=pr.blocking,
        )
        for pr in item.preconditions
    )
    return sdk.ServiceActionSpec(
        action_id=item.action_id,
        name=item.name,
        category=item.category,
        target_id=item.target_id,
        description=item.description,
        group=item.group,
        exclusive_target=item.exclusive_target,
        parameters=params,
        preconditions=preconds,
        safety_warning=item.safety_warning,
        requires_confirmation=item.requires_confirmation,
        commits_nvm=item.commits_nvm,
        requires_keepalive=item.requires_keepalive,
        supports_update=item.supports_update,
        supports_poll=item.supports_poll,
        order=item.order,
    )


def _evaluate_tcm_sid14_preconditions(
    sdk: Any,  # noqa: ANN401
    session: object,
    action: VqActionDef,
) -> tuple[Any, ...]:
    """Query live RE5R05A TCM K-Line state and return blocking precondition results."""
    res_cls = sdk.ServiceActionPreconditionResult
    if not isinstance(session, NissanTcmKlineSession):
        detail = f"requires active NissanTcmKlineSession (got {type(session).__name__})"
        return tuple(
            res_cls(
                precondition_id=pr.precondition_id,
                label=pr.label,
                passed=False,
                blocking=True,
                detail=detail,
            )
            for pr in action.preconditions
        )
    try:
        pre = session.read_reset_preconditions()
    except (ProtocolError, NegativeResponseError, TransportError) as exc:
        detail = f"TCM K-Line precondition query failed: {exc}"
        return tuple(
            res_cls(
                precondition_id=pr.precondition_id,
                label=pr.label,
                passed=False,
                blocking=True,
                detail=detail,
            )
            for pr in action.preconditions
        )

    stationary = (
        pre.vss_at_kmh == 0.0
        and pre.vss_mtr_kmh == 0.0
        and pre.vehicle_speed_kmh == 0.0
        and pre.output_rev_rpm == 0.0
        and pre.input_speed_rpm == 0.0
    )
    stationary_detail = (
        "0 km/h, 0 shaft RPM"
        if stationary
        else (
            f"vss_at={pre.vss_at_kmh:.0f}, vss_mtr={pre.vss_mtr_kmh:.0f}, "
            f"vss={pre.vehicle_speed_kmh:.0f} km/h, out={pre.output_rev_rpm:.0f}, "
            f"in={pre.input_speed_rpm:.0f} RPM"
        )
    )
    checks: dict[str, tuple[bool, str, Any]] = {
        "tcm_koeo_rpm_zero": (
            pre.engine_speed_rpm == 0.0,
            f"engine_speed={pre.engine_speed_rpm:.0f} RPM"
            + ("" if pre.engine_speed_rpm == 0.0 else " (must be 0 RPM / KOEO)"),
            pre.engine_speed_rpm,
        ),
        "tcm_vss_zero": (stationary, stationary_detail, pre.vehicle_speed_kmh),
        "tcm_selector_reverse": (
            pre.in_reverse,
            f"selector={pre.selector_label} (0x{pre.selector_raw:02X})"
            + ("" if pre.in_reverse else "; must be R (0x8C)"),
            pre.selector_label,
        ),
        "tcm_throttle_depressed": (
            pre.throttle_depressed,
            f"W/O_THL_POS={int(pre.wot_pos)}, CLSD_THL_POS={int(pre.closed_throttle_pos)}"
            + ("" if pre.throttle_depressed else "; depress accelerator pedal"),
            pre.throttle_depressed,
        ),
        "tcm_brake_released": (
            not pre.brake_sw,
            f"BRAKE_SW={int(pre.brake_sw)}"
            + ("" if not pre.brake_sw else "; release brake pedal (BRAKE_SW=1 runs Level 12)"),
            pre.brake_sw,
        ),
        "tcm_brake_depressed": (
            pre.brake_sw,
            f"BRAKE_SW={int(pre.brake_sw)}"
            + ("" if pre.brake_sw else "; depress brake pedal (BRAKE_SW=0 runs Level 11)"),
            pre.brake_sw,
        ),
    }
    out: list[Any] = []
    for pr in action.preconditions:
        passed, detail, observed = checks.get(
            pr.precondition_id, (False, "unrecognized TCM precondition", None)
        )
        out.append(
            res_cls(
                precondition_id=pr.precondition_id,
                label=pr.label,
                passed=passed,
                blocking=True,
                detail=detail,
                observed_value=observed,
            )
        )
    return tuple(out)


def build_vq_service_action_provider() -> Any | None:  # noqa: ANN401
    """Instantiate a Plugin API v1.1 ``ServiceActionProvider`` when SDK v1.1+ is active."""
    try:
        sdk = importlib.import_module("nulz_studio_sdk")
    except ImportError:
        return None
    base_cls = getattr(sdk, "ServiceActionProvider", None)
    result_cls = getattr(sdk, "ServiceActionResult", None)
    if base_cls is None or result_cls is None:
        return None

    specs = tuple(_to_sdk_spec(sdk, item) for item in VQ_SERVICE_ACTION_DEFS)

    class _VqServiceActionProvider(base_cls):
        provider_id = VQ_SERVICE_ACTION_PROVIDER_ID
        display_name = VQ_SERVICE_ACTION_DISPLAY_NAME

        def actions(self) -> tuple[Any, ...]:
            return specs

        def check_preconditions(
            self,
            session: Any,  # noqa: ANN401
            action_id: str,
            *,
            live_values: Mapping[str, Any] = _EMPTY_MAPPING,
        ) -> tuple[Any, ...]:
            action = VQ_ACTIONS_BY_ID.get(action_id)
            if action is not None and action.wire_kind == "tcm_sid14_reset":
                return _evaluate_tcm_sid14_preconditions(sdk, session, action)
            return tuple(super().check_preconditions(session, action_id, live_values=live_values))

        def start_action(
            self,
            session: Any,  # noqa: ANN401
            action_id: str,
            params: Mapping[str, Any],
            *,
            confirmed: bool = False,
            timeout_s: float | None = None,
        ) -> Any:  # noqa: ANN401
            out = execute_vq_service_action(
                session,
                action_id,
                "start",
                params,
                confirmed=confirmed,
                timeout_s=timeout_s or 2.0,
            )
            return result_cls(**out)

        def update_action(
            self,
            session: Any,  # noqa: ANN401
            action_id: str,
            params: Mapping[str, Any],
            *,
            timeout_s: float | None = None,
        ) -> Any:  # noqa: ANN401
            out = execute_vq_service_action(
                session, action_id, "update", params, timeout_s=timeout_s or 2.0
            )
            return result_cls(**out)

        def poll_action(
            self,
            session: Any,  # noqa: ANN401
            action_id: str,
            *,
            timeout_s: float | None = None,
        ) -> Any:  # noqa: ANN401
            out = execute_vq_service_action(
                session, action_id, "poll", None, timeout_s=timeout_s or 2.0
            )
            return result_cls(**out)

        def stop_action(
            self,
            session: Any,  # noqa: ANN401
            action_id: str,
            *,
            timeout_s: float | None = None,
        ) -> Any:  # noqa: ANN401
            out = execute_vq_service_action(
                session, action_id, "stop", None, timeout_s=timeout_s or 2.0
            )
            return result_cls(**out)

    return _VqServiceActionProvider()


__all__ = [
    "VQ_ECM_TARGET_ID",
    "VQ_SERVICE_ACTION_DEFS",
    "VQ_SERVICE_ACTION_DISPLAY_NAME",
    "VQ_SERVICE_ACTION_PROVIDER_ID",
    "VQ_TCM_KLINE_TARGET_ID",
    "build_vq_service_action_provider",
    "execute_vq_service_action",
]
