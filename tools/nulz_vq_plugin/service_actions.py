"""Plugin API v1.1 ServiceActionProvider exposing silicon-verified Nissan VQ HR CAN procedures.

Supports Plugin API v1.1 hosts natively (Active Tests ``0x30``, Work Support ``0x3B``,
VIN Registration ``3B 81`` with CRC-16/X-25 LE, and Routine Control ``0x31``/``0x32``)
while degrading gracefully to a no-op on Plugin API v1.0 hosts where
``nulz_studio_sdk.ServiceActionProvider`` is absent.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any, Literal

from nulz_studio_sdk import ProtocolError

from .protocols_ncs import NissanNcsSession
from .protocols_ncs_services import (
    NISSAN_IO_CONTROL_RETURN_TO_ECU,
    NISSAN_IO_CONTROL_SHORT_TERM,
    NISSAN_ROUTINE_STATUS_ABORTED,
    NISSAN_ROUTINE_STATUS_COMPLETE,
    NISSAN_ROUTINE_STATUS_IN_PROGRESS,
)
from .service_actions_catalog import (
    VQ_ACTIONS_BY_ID,
    VQ_ECM_TARGET_ID,
    VQ_SERVICE_ACTION_DEFS,
    WS_MODE_MAP,
    VqActionDef,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

VQ_SERVICE_ACTION_PROVIDER_ID = "nulz.vq.service_actions"
VQ_SERVICE_ACTION_DISPLAY_NAME = "Nissan VQ HR / Hitachi Service Functions"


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
    if action.lid == 0x01:
        raw = max(-5, min(0, int(params["offset_deg"]))) & 0xFF
        return raw, ctrl
    if action.lid == 0x02:
        counts = max(0, min(20, round(int(params["offset_rpm"]) / 12.5)))
        return counts, ctrl
    raise ProtocolError(f"unsupported Work Support LID 0x{action.lid:02X}")


def _require_ncs_session(session: object) -> NissanNcsSession:
    if not isinstance(session, NissanNcsSession):
        raise ProtocolError(
            "Nissan VQ service actions require an active NissanNcsSession "
            f"(got {type(session).__name__})"
        )
    return session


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
        resp = ncs.nissan_io_control(
            action.lid,
            NISSAN_IO_CONTROL_RETURN_TO_ECU,
            b"",
            check_conflict=False,
            timeout_s=timeout_s,
        )
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": "Control returned to ECU",
            "raw_hex": resp.hex(" ").upper(),
            "completed": True,
        }
    state = _encode_io_state(action, params)
    resp = ncs.nissan_io_control(
        action.lid,
        NISSAN_IO_CONTROL_SHORT_TERM,
        state,
        check_conflict=(op == "start"),
        timeout_s=timeout_s,
    )
    return {
        "action_id": action.action_id,
        "status": "running",
        "message": f"Active Test 0x{action.lid:02X} active",
        "values": dict(params),
        "raw_hex": resp.hex(" ").upper(),
        "completed": False,
    }


def _exec_routine(
    ncs: NissanNcsSession,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    timeout_s: float,
) -> dict[str, Any]:
    if op == "start":
        return _routine_status_dict(
            action.action_id, ncs.nissan_start_routine(action.lid, timeout_s=timeout_s)
        )
    if op == "poll":
        return _routine_status_dict(
            action.action_id, ncs.nissan_poll_routine(action.lid, timeout_s=timeout_s)
        )
    if op == "stop":
        resp = ncs.nissan_stop_routine(action.lid, timeout_s=timeout_s)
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
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": "Work Support idle",
            "completed": True,
        }
    raw_val, ctrl = _encode_work_support(action, params)
    resp = ncs.nissan_work_support(action.lid, raw_val, ctrl, timeout_s=timeout_s)
    return {
        "action_id": action.action_id,
        "status": "completed",
        "message": f"Work Support 0x{action.lid:02X} ({params.get('mode', 'apply')}) ok",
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
    bank_base = (((action.lid - 1) // 0x20) * 0x20) if (banked and action.lid > 0) else 0x00
    supported, banks_read, nats_locked = ncs._query_local_bitmap_banks(  # noqa: SLF001
        sid, (bank_base,), timeout_s=min(timeout_s, 1.5)
    )
    if nats_locked:
        raise ProtocolError(
            f"Cannot start {label} 0x{action.lid:02X}: ECU denied 0x{sid:02X} bitmap query "
            "(NATS-locked or NRC 0x22)"
        )
    if banks_read == 0 or action.lid not in supported:
        raise ProtocolError(
            f"{label} 0x{action.lid:02X} ({action.name}) is not advertised by this "
            f"ECU's live 0x{sid:02X} 0x{bank_base:02X} support bitmap"
        )


def execute_vq_service_action(
    session: object,
    action_id: str,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any] | None = None,
    *,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Execute one VQ service action operation against a ``NissanNcsSession``."""
    action = VQ_ACTIONS_BY_ID.get(action_id)
    if action is None:
        raise ProtocolError(f"unknown VQ service action: {action_id!r}")
    ncs = _require_ncs_session(session)
    eff_params = params or {}
    if op == "start":
        ncs._enter_after_sales_session_best_effort(timeout_s=min(timeout_s, 1.5))  # noqa: SLF001
        _verify_live_bitmap_support(ncs, action, timeout_s)

    if action.wire_kind == "io_control":
        return _exec_io_control(ncs, action, op, eff_params, timeout_s)
    if action.wire_kind == "routine":
        return _exec_routine(ncs, action, op, timeout_s)
    if action.wire_kind == "work_support":
        return _exec_work_support(ncs, action, op, eff_params, timeout_s)
    return _exec_vin_write(ncs, action, op, eff_params, timeout_s)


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
        target_id=VQ_ECM_TARGET_ID,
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

        def start_action(
            self,
            session: Any,  # noqa: ANN401
            action_id: str,
            params: Mapping[str, Any],
            *,
            confirmed: bool = False,
            timeout_s: float | None = None,
        ) -> Any:  # noqa: ANN401
            del confirmed
            out = execute_vq_service_action(
                session, action_id, "start", params, timeout_s=timeout_s or 2.0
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
    "build_vq_service_action_provider",
    "execute_vq_service_action",
]
