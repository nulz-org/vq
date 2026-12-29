"""Toolkit-free state machine and CAN wire commands for VQ HR telemetry stream controls."""

from __future__ import annotations

import importlib
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType


def _import_live_tuning_protocol() -> ModuleType:
    """Resolve the bundled ``live_tuning_protocol`` module in zip, dir, or repo mode."""
    pkg = __package__ if (__package__ is not None and __package__) else ""
    candidates = (
        *((f"{pkg}.vq_protocols.live_tuning_protocol",) if pkg else ()),
        "vq_protocols.live_tuning_protocol",
        "tools.protocols.live_tuning_protocol",
    )
    for mod_name in candidates:
        try:
            return importlib.import_module(mod_name)
        except ImportError:
            continue
    raise RuntimeError(
        "live_tuning_protocol module is not bundled or installed; "
        "rebuild the nulz.vq plugin archive"
    )


_LTP = _import_live_tuning_protocol()

# Exact static 8-byte control payloads from defs/telemetry/can-telemetry-schema.json
# (CRC-16/CCITT-FALSE big-endian in bytes 6..7).
VQ_STREAM_START_PAYLOAD: bytes = bytes.fromhex("0100000000004BB0")
VQ_STREAM_STOP_PAYLOAD: bytes = bytes.fromhex("0200000000008550")
VQ_AUTOSTART_ON_PAYLOAD: bytes = bytes.fromhex("0301000000006AA1")
VQ_AUTOSTART_OFF_PAYLOAD: bytes = bytes.fromhex("030000000000C0F0")

VQ_DEFAULT_CAN_ID = 0x6F0
VQ_MIN_BASE_CAN_ID: int = int(_LTP.MIN_BASE_CAN_ID)
VQ_MAX_BASE_CAN_ID: int = int(_LTP.MAX_BASE_CAN_ID)
VQ_CONTROL_CAN_OFFSET: int = int(_LTP.LIVE_TUNING_CONTROL_OFFSET)
VQ_STATUS_FRAME_OFFSET = 0x08
VQ_CONTROL_SPACING_S = 0.025
VQ_STREAM_FRESHNESS_TIMEOUT_S = 2.0


def validate_base_can_id(value: object, *, label: str = "VQ base CAN ID") -> int:
    """Validate that a VQ telemetry/control base CAN ID is an int in ``0x001..0x6F0``."""
    if type(value) is not int:
        raise TypeError(f"{label} must be an integer, got {value!r}")
    if not (VQ_MIN_BASE_CAN_ID <= value <= VQ_MAX_BASE_CAN_ID):
        raise ValueError(
            f"{label} must be within 0x{VQ_MIN_BASE_CAN_ID:03X}..0x{VQ_MAX_BASE_CAN_ID:03X}, "
            f"got 0x{value:X}"
        )
    return value


VQ_TELEMETRY_STATUS_AUTOSTART_BIT = 0x10
VQ_TELEMETRY_STATUS_SAVED_BIT = 0x20

_CMD_ERROR_MESSAGES: dict[int, str] = {
    1: "ECU rejected last command (checksum mismatch).",
    2: "ECU rejected last command (unsupported command).",
    3: "ECU rejected last command (invalid arguments).",
    4: "ECU rejected last watch slot.",
    5: "ECU rejected last watch commit.",
}


@dataclass(frozen=True)
class VqStreamSnapshot:
    """Immutable view of VQ CAN telemetry stream and autostart state."""

    stream_active: bool
    autostart_enabled: bool | None
    autostart_saved: bool | None
    last_cmd_error_code: int | None
    connected_live_can: bool
    can_tx_ready: bool
    listen_only: bool
    bus_exclusive: bool
    block_reason: str
    last_error: str

    @property
    def pill_text(self) -> str:
        if self.stream_active and self.listen_only:
            return "VQ Stream: Read-Only"
        return "VQ Stream: ON" if self.stream_active else "VQ Stream: OFF"

    @property
    def header_text(self) -> str:
        if self.stream_active and self.listen_only:
            return "VQ Telemetry Stream: Read-Only"
        return "VQ Telemetry Stream: Active" if self.stream_active else "VQ Telemetry Stream: Off"

    @property
    def autostart_badge(self) -> str:
        if self.autostart_enabled is None:
            return "Unknown"
        saved = self.autostart_saved is True
        if self.autostart_enabled:
            return "Saved" if saved else "Pending"
        return "Off" if saved else "Pending"

    @property
    def autostart_detail(self) -> str:
        if self.autostart_enabled is None:
            return "Unknown (stream OFF)"
        saved = self.autostart_saved is True
        if self.autostart_enabled:
            return "Enabled (saved to ECU memory)" if saved else "Enabled (waiting for ECU save)"
        return "Disabled (saved to ECU memory)" if saved else "Disabled (waiting for ECU save)"

    @property
    def last_cmd_error_text(self) -> str:
        if self.last_cmd_error_code is None or self.last_cmd_error_code == 0:
            return ""
        return _CMD_ERROR_MESSAGES.get(
            self.last_cmd_error_code,
            "ECU rejected the last telemetry command.",
        )


def _non_live_block_reason(controller: object) -> str | None:
    if bool(getattr(controller, "demo_source", False)):
        return "Stream controls are disabled during Demo playback."
    if getattr(controller, "player", None) is not None:
        return "Stream controls are disabled during Replay."
    mode_fn = getattr(controller, "connection_mode", None)
    conn_mode = str(mode_fn()).strip().lower() if callable(mode_fn) else ""
    if conn_mode == "protocol":
        return "Switch connection to Raw CAN to control the telemetry stream."
    return None


def _controller_live_state(controller: object | None) -> tuple[bool, bool, bool, bool, str]:
    """Return ``(connected_live_can, can_tx_ready, listen_only, bus_exclusive, block_reason)``."""
    if controller is None:
        return False, False, False, False, "Connect to live CAN to control the telemetry stream."
    bus_excl = bool(getattr(controller, "bus_exclusive_active", False))
    non_live = _non_live_block_reason(controller)
    if non_live is not None:
        return False, False, False, bus_excl, non_live

    mode_fn = getattr(controller, "connection_mode", None)
    conn_mode = str(mode_fn()).strip().lower() if callable(mode_fn) else ""
    source_state = str(getattr(controller, "source_state", "") or "").strip().lower()
    listen_only = bool(getattr(controller, "pcan_listen_only", False))
    control_active = bool(getattr(controller, "control_active", not listen_only))

    connected_live_can = (
        conn_mode == "live" and source_state in ("", "connected", "live", "stale")
    ) or (conn_mode == "" and source_state in ("connected", "live", "stale"))
    if not connected_live_can:
        return False, False, listen_only, bus_excl, "Connect to live CAN to control the stream."
    if bus_excl:
        return (
            True,
            False,
            listen_only,
            True,
            "Unavailable while flashing or a service function is active.",
        )
    if listen_only or not control_active:
        return (
            True,
            False,
            True,
            False,
            "Switch connection from Listen-Only to Active TX to send stream commands.",
        )
    return True, True, False, False, ""


class VqStreamController:
    """Tracks live VQ CAN telemetry stream state and sends paced control commands."""

    def __init__(
        self,
        *,
        base_can_id: int = VQ_DEFAULT_CAN_ID,
        timeout_s: float = VQ_STREAM_FRESHNESS_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._base_can_id = validate_base_can_id(base_can_id)
        self._timeout_s = max(0.1, float(timeout_s))
        self._clock = clock
        self._last_stream_frame_at: float | None = None
        self._last_status_frame_at: float | None = None
        self._last_telemetry_status: int | None = None
        self._last_cmd_error_code: int | None = None
        self._prev_stream_active: bool = False
        self._last_error: str = ""

    @property
    def base_can_id(self) -> int:
        return self._base_can_id

    @property
    def status_can_id(self) -> int:
        return self._base_can_id + VQ_STATUS_FRAME_OFFSET

    @property
    def control_can_id(self) -> int:
        return self._base_can_id + VQ_CONTROL_CAN_OFFSET

    @property
    def stream_can_ids(self) -> tuple[int, ...]:
        return tuple(self._base_can_id + off for off in range(VQ_STATUS_FRAME_OFFSET + 1))

    def on_can_frame(self, arb_id: int, payload: bytes) -> None:
        """Record one live CAN RX frame from ``base..base+8``."""
        if not (self._base_can_id <= arb_id <= self.status_can_id):
            return
        now = self._clock()
        self._last_stream_frame_at = now
        if arb_id == self.status_can_id and len(payload) >= 8:
            self._last_status_frame_at = now
            self._last_telemetry_status = int(payload[3]) & 0xFF
            cmd_err = int(payload[7]) & 0x0F
            self._last_cmd_error_code = cmd_err
            if cmd_err != 0:
                self._last_error = ""

    def on_bus_lifecycle(self, event: str) -> None:
        """Reset transient stream/status freshness on bus disconnect or ECU reset."""
        norm = str(event or "").strip().lower()
        if norm in ("disconnected", "ecu_reset"):
            self.reset()

    def reset(self) -> None:
        """Clear cached stream activity and autostart status."""
        self._last_stream_frame_at = None
        self._last_status_frame_at = None
        self._last_telemetry_status = None
        self._last_cmd_error_code = None
        self._prev_stream_active = False
        self._last_error = ""

    def snapshot(self, controller: object | None) -> VqStreamSnapshot:
        """Compute current stream and autostart state from fresh RX frames and bus state."""
        connected_live_can, can_tx_ready, listen_only, bus_excl, block_reason = (
            _controller_live_state(controller)
        )
        if not connected_live_can:
            self._last_stream_frame_at = None
            self._last_status_frame_at = None
            self._last_telemetry_status = None
            self._last_cmd_error_code = None
            self._prev_stream_active = False
            self._last_error = ""
            return VqStreamSnapshot(
                stream_active=False,
                autostart_enabled=None,
                autostart_saved=None,
                last_cmd_error_code=None,
                connected_live_can=False,
                can_tx_ready=False,
                listen_only=listen_only,
                bus_exclusive=bus_excl,
                block_reason=block_reason,
                last_error="",
            )

        now = self._clock()
        stream_active = (
            self._last_stream_frame_at is not None
            and (now - self._last_stream_frame_at) <= self._timeout_s
        )
        last_status = self._last_telemetry_status
        if (
            self._last_status_frame_at is not None
            and last_status is not None
            and (now - self._last_status_frame_at) <= self._timeout_s
        ):
            autostart_enabled: bool | None = bool(last_status & VQ_TELEMETRY_STATUS_AUTOSTART_BIT)
            autostart_saved: bool | None = bool(last_status & VQ_TELEMETRY_STATUS_SAVED_BIT)
            cmd_err = self._last_cmd_error_code
        else:
            autostart_enabled = None
            autostart_saved = None
            cmd_err = None

        return VqStreamSnapshot(
            stream_active=stream_active,
            autostart_enabled=autostart_enabled,
            autostart_saved=autostart_saved,
            last_cmd_error_code=cmd_err,
            connected_live_can=True,
            can_tx_ready=can_tx_ready,
            listen_only=listen_only,
            bus_exclusive=bus_excl,
            block_reason=block_reason,
            last_error=self._last_error,
        )

    def consume_audio_cue(self, snap: VqStreamSnapshot) -> str | None:
        """Return ``'stream_start'`` or ``'stream_stop'`` on live stream transitions."""
        if not snap.connected_live_can:
            self._prev_stream_active = False
            return None
        prev = self._prev_stream_active
        self._prev_stream_active = snap.stream_active
        if snap.stream_active and not prev:
            return "stream_start"
        if not snap.stream_active and prev:
            return "stream_stop"
        return None

    def _send_control(self, controller: object | None, payload: bytes) -> bool:
        snap = self.snapshot(controller)
        if not snap.can_tx_ready:
            return False
        send_fn = getattr(controller, "send_can_frame", None)
        if not callable(send_fn):
            self._last_error = "Active host controller does not support CAN transmit."
            return False
        ok = bool(
            send_fn(
                self.control_can_id,
                payload,
                spacing_s=VQ_CONTROL_SPACING_S,
                command="plugin_can",
            )
        )
        if not ok:
            self._last_error = "Could not queue the telemetry command on the CAN bus."
            return False
        self._last_error = ""
        return True

    def send_start(self, controller: object | None) -> bool:
        """Transmit the paced Start Telemetry Stream command."""
        return self._send_control(controller, VQ_STREAM_START_PAYLOAD)

    def send_stop(self, controller: object | None) -> bool:
        """Transmit the paced Stop Telemetry Stream command."""
        return self._send_control(controller, VQ_STREAM_STOP_PAYLOAD)

    def send_autostart(
        self,
        controller: object | None,
        *,
        enabled: bool,
        confirmed: bool = False,
    ) -> bool:
        """Transmit the paced Autostart on Key-On NVM command after explicit confirmation."""
        if confirmed is not True:
            raise ValueError("Autostart on Key-On persists to ECU memory and requires confirmation")
        payload = VQ_AUTOSTART_ON_PAYLOAD if enabled else VQ_AUTOSTART_OFF_PAYLOAD
        return self._send_control(controller, payload)


__all__ = [
    "VQ_AUTOSTART_OFF_PAYLOAD",
    "VQ_AUTOSTART_ON_PAYLOAD",
    "VQ_CONTROL_CAN_OFFSET",
    "VQ_CONTROL_SPACING_S",
    "VQ_DEFAULT_CAN_ID",
    "VQ_MAX_BASE_CAN_ID",
    "VQ_MIN_BASE_CAN_ID",
    "VQ_STATUS_FRAME_OFFSET",
    "VQ_STREAM_FRESHNESS_TIMEOUT_S",
    "VQ_STREAM_START_PAYLOAD",
    "VQ_STREAM_STOP_PAYLOAD",
    "VQ_TELEMETRY_STATUS_AUTOSTART_BIT",
    "VQ_TELEMETRY_STATUS_SAVED_BIT",
    "VqStreamController",
    "VqStreamSnapshot",
    "validate_base_can_id",
]
