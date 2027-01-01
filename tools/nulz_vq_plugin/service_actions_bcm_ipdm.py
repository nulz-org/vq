"""Execution handlers for fail-closed Nissan BCM and IPDM E/R Active Tests (SID 0x30).

Enforces exact ``NissanNcsSession`` CAN ID isolation (``0x745/0x765`` for BCM,
``0x74D/0x76D`` for IPDM E/R), live multi-bank SID ``0x30`` bitmap verification,
fail-closed FM-platform variant signature guards preventing cross-model collisions,
strict single-slot exclusivity, and multi-variant stop/teardown fallbacks
(SpecB ``30 <LID> 11 00`` -> SpecA ``30 <LID> 11`` -> ``30 <LID> 20 00``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from nulz_studio_sdk import NegativeResponseError, ProtocolError

from .protocols_ncs import NissanNcsSession
from .protocols_ncs_services import (
    NISSAN_IO_CONTROL_RETURN_TO_ECU,
    NISSAN_IO_CONTROL_SHORT_TERM,
)
from .service_actions_bcm_ipdm_catalog import (
    BCM_IPDM_ACTIONS_BY_ID,
    BCM_IPDM_SERVICE_ACTION_DEFS,
    BCM_IPDM_WIRE_KINDS,
    VQ_BCM_TARGET_ID,
    VQ_IPDM_TARGET_ID,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .service_actions_catalog import VqActionDef

_TARGET_CAN_IDS: dict[str, tuple[int, int]] = {
    VQ_BCM_TARGET_ID: (0x745, 0x765),
    VQ_IPDM_TARGET_ID: (0x74D, 0x76D),
}

# FM/Nissan BCM (all 20 C3P Nissan SpecA/SpecB variants + live V36 284B2-JK00A) always
# advertise trim-independent 0x0B (REAR DEFOGGER) and 0x45 (FR WIPER), and never 0x01;
# conflicting Renault/Cabrio BCMs (ev=461, 654..1370) always advertise 0x01.
# Optional items like 0x3D (FR FOG LAMP) are gated individually by ``action.lid in supported``.
_BCM_REQUIRED_SIGNATURE_LIDS: frozenset[int] = frozenset({0x0B, 0x45})
_BCM_CONFLICT_SIGNATURE_LIDS: frozenset[int] = frozenset({0x01})

# FM Nissan IPDM E/R (all 5 C3P FM variants ev=34/104/142/481/677 + live V36 JA000) always
# advertise 0x09 (MOTOR FAN) and 0x0A (AC COMPRESSOR), keep all IOLIDs in bank 0x00 (< 0x20),
# and never advertise conflicting Renault/post-FM IOLIDs {0x06, 0x0B, 0x10..0x13}.
_IPDM_REQUIRED_SIGNATURE_LIDS: frozenset[int] = frozenset({0x09, 0x0A})
_IPDM_CONFLICT_SIGNATURE_LIDS: frozenset[int] = frozenset({0x06, 0x0B, 0x10, 0x11, 0x12, 0x13})

# Stop sequence covers all verified Nissan BCM/IPDM firmware dialects:
# 1) SpecB/SpecA ReturnControlToECU with trailing 0x00 (ev=307/675/308/42)
# 2) SpecA ReturnControlToECU without trailing byte (ev=333/361/467/688)
# 3) Short-term OFF fallback when 0x11 is unsupported (ev=130/322, IPDM ev=34/142/677)
_BCM_IPDM_STOP_CANDIDATES: tuple[tuple[int, bytes], ...] = (
    (NISSAN_IO_CONTROL_RETURN_TO_ECU, b"\x00"),
    (NISSAN_IO_CONTROL_RETURN_TO_ECU, b""),
    (NISSAN_IO_CONTROL_SHORT_TERM, b"\x00"),
)


def _require_bcm_ipdm_session(session: object, action: VqActionDef) -> NissanNcsSession:
    if not isinstance(session, NissanNcsSession):
        raise ProtocolError(
            f"{action.action_id!r} requires an active NissanNcsSession "
            f"(got {type(session).__name__})"
        )
    expected = _TARGET_CAN_IDS.get(action.target_id)
    if expected is None:
        raise ProtocolError(f"unsupported BCM/IPDM target_id: {action.target_id!r}")
    actual = (session.tx_id, session.rx_id)
    if actual != expected:
        raise ProtocolError(
            f"session CAN ID mismatch: {action.action_id!r} targets {action.target_id!r} "
            f"(0x{expected[0]:03X}/0x{expected[1]:03X}), but session is bound to "
            f"0x{actual[0]:03X}/0x{actual[1]:03X}"
        )
    return session


def _verify_live_variant_and_lid(
    ncs: NissanNcsSession,
    action: VqActionDef,
    timeout_s: float,
) -> None:
    """Query live SID ``0x30`` bitmap banks fail-closed and enforce FM variant + LID gating."""
    banks = (0x00,) if action.target_id == VQ_IPDM_TARGET_ID else (0x00, 0x20, 0x40, 0x60)
    supported = ncs.nissan_query_io_bitmap(banks=banks, timeout_s=min(timeout_s, 1.5))
    if action.target_id == VQ_BCM_TARGET_ID:
        if (_BCM_CONFLICT_SIGNATURE_LIDS & supported) or not _BCM_REQUIRED_SIGNATURE_LIDS.issubset(
            supported
        ):
            raise ProtocolError(
                f"{action.name} requires Nissan FM BCM SID 0x30 signature "
                "(0x0B/0x45 without 0x01); refusing incompatible BCM variant (fail-closed)"
            )
    elif action.target_id == VQ_IPDM_TARGET_ID:
        has_conflict = bool(_IPDM_CONFLICT_SIGNATURE_LIDS & supported) or any(
            lid >= 0x20 for lid in supported
        )
        if has_conflict or not _IPDM_REQUIRED_SIGNATURE_LIDS.issubset(supported):
            raise ProtocolError(
                f"{action.name} requires Nissan FM IPDM E/R SID 0x30 signature "
                "(0x09/0x0A in bank 0x00 without non-FM IOLIDs); refusing incompatible "
                "IPDM variant (fail-closed)"
            )
    if action.lid not in supported:
        raise ProtocolError(
            f"{action.name} (IOLID 0x{action.lid:02X}) is not advertised by live "
            f"{action.target_id} SID 0x30 support bitmaps"
        )


def _exec_bcm_ipdm_io(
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
                "message": f"{action.name} not active (no stop sent)",
                "completed": True,
            }
        ncs.nissan_set_io_stop_candidates(action.lid, _BCM_IPDM_STOP_CANDIDATES)
        resp = ncs.nissan_release_io_control(action.lid, timeout_s=timeout_s)
        return {
            "action_id": action.action_id,
            "status": "stopped",
            "message": "Control returned to ECU",
            "raw_hex": resp.hex(" ").upper(),
            "completed": True,
        }
    if op not in ("start", "update"):
        raise ProtocolError(f"active test {action.action_id!r} does not support {op!r}")

    if op == "start":
        other_active = ncs.nissan_active_io_lids() - {action.lid}
        if other_active:
            joined = ", ".join(f"0x{x:02X}" for x in sorted(other_active))
            raise ProtocolError(
                f"{action.name} (IOLID 0x{action.lid:02X}) conflicts with active "
                f"{action.target_id} IOLIDs [{joined}]; stop active test first"
            )
        _verify_live_variant_and_lid(ncs, action, timeout_s)
    elif not ncs.nissan_action_needs_wire_stop(action.action_id, "io_control", action.lid):
        raise ProtocolError(
            f"cannot update {action.action_id!r} before start "
            f"(SID 0x30 IOLID 0x{action.lid:02X} is not active)"
        )

    enabled = bool(params.get("enabled", True))
    state = bytes((1 if enabled else 0,))
    was_active = action.lid in ncs.nissan_active_io_lids()
    ncs.nissan_set_io_stop_candidates(action.lid, _BCM_IPDM_STOP_CANDIDATES)
    ncs.nissan_mark_action_tx_attempted(action.action_id, "io_control", action.lid)
    try:
        resp = ncs.nissan_io_control(
            action.lid,
            NISSAN_IO_CONTROL_SHORT_TERM,
            state,
            check_conflict=False,
            timeout_s=timeout_s,
        )
    except NegativeResponseError:
        if op == "start" and not was_active:
            ncs.nissan_clear_action_tx_attempted(action.action_id)
            ncs.nissan_set_io_stop_candidates(action.lid, ())
        raise
    return {
        "action_id": action.action_id,
        "status": "running",
        "message": f"{action.name} active (0x30 0x{action.lid:02X})",
        "values": {"enabled": enabled},
        "raw_hex": resp.hex(" ").upper(),
        "completed": False,
    }


def execute_bcm_ipdm_service_action(
    session: object,
    action: VqActionDef,
    op: Literal["start", "update", "poll", "stop"],
    params: Mapping[str, Any] | None = None,
    *,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Execute one BCM or IPDM E/R Active Test operation against an isolated NCS session."""
    ncs = _require_bcm_ipdm_session(session, action)
    with ncs.nissan_service_transaction():
        return _exec_bcm_ipdm_io(ncs, action, op, params or {}, timeout_s)


__all__ = [
    "BCM_IPDM_ACTIONS_BY_ID",
    "BCM_IPDM_SERVICE_ACTION_DEFS",
    "BCM_IPDM_WIRE_KINDS",
    "VQ_BCM_TARGET_ID",
    "VQ_IPDM_TARGET_ID",
    "execute_bcm_ipdm_service_action",
]
