"""Dynamic Watch providers for VQ HR CAN Telemetry v3 (0x6FF/0x6F9) and Nissan NCS 0x2C."""

from __future__ import annotations

import contextlib
import threading
import time
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import DynamicWatchProfileOption, DynamicWatchTransportMode
from nulz_telemetry import (
    DynamicSignalCatalog,
    DynamicSignalDef,
    DynamicWatchCapabilities,
    DynamicWatchPlan,
    DynamicWatchStatus,
    decode_watch_group_payload,
    pack_dynamic_groups,
)

from .data_pack import VqDataPack, discover_default_data_pack
from .stream_state import VQ_DEFAULT_CAN_ID, validate_base_can_id
from .watch_catalog import (
    SH7058_RAM_WINDOW as _SH7058_RAM_WINDOW,
)
from .watch_catalog import (
    catalog_matches_ecu as _catalog_matches_ecu,
)
from .watch_catalog import (
    load_vq_watch_catalog,
)
from .watch_catalog import (
    parse_ram_window as _parse_ram_window,
)
from .watch_ncs import (
    NISSAN_NCS_0X2C_PROVIDER_ID,
    NissanNcsDynamicWatchProvider,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

VQ_WATCH_V3_PROVIDER_ID = "vq.watch_v3"

_OPCODE_WATCH_CLEAR = 0x10
_OPCODE_WATCH_SLOT = 0x11
_OPCODE_WATCH_COMMIT = 0x12
_WATCH_DIVIDER_TO_POW2: dict[int, int] = {1: 0, 2: 1, 4: 2, 8: 3}
_BASE_TICK_HZ = 20_000_000.0 / 204800.0
_CONTROL_OFFSET = 0x0F
_DEFAULT_INTER_FRAME_DELAY_S = 0.025


def _crc16_ccitt_false(data: bytes) -> int:
    value = 0xFFFF
    for byte in data:
        value ^= byte << 8
        for _ in range(8):
            value = ((value << 1) ^ 0x1021) & 0xFFFF if value & 0x8000 else (value << 1) & 0xFFFF
    return value


def _build_control_frame(opcode: int, args: tuple[int, ...] = ()) -> bytes:
    padded = (*args, 0, 0, 0, 0, 0)[:5]
    body = bytes((opcode & 0xFF, *(arg & 0xFF for arg in padded)))
    return body + _crc16_ccitt_false(body).to_bytes(2, "big")


class VqDynamicWatchProvider:
    """``DynamicWatchProvider`` for CAN Telemetry v3 Dynamic Watch (``0x6FF`` / ``0x6F9``)."""

    provider_id: str = VQ_WATCH_V3_PROVIDER_ID
    display_name: str = "VQ HR CAN Telemetry v3 Dynamic Watch"
    transport_mode: DynamicWatchTransportMode = "can"
    protocol_ids: tuple[str, ...] = ()

    def __init__(
        self,
        *,
        data_pack: VqDataPack | None = None,
        base_can_id_getter: Callable[[], int] | None = None,
        base_can_id: int = VQ_DEFAULT_CAN_ID,
        inter_frame_delay_s: float = _DEFAULT_INTER_FRAME_DELAY_S,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._lock = threading.RLock()
        self._data_pack = data_pack or discover_default_data_pack()
        self._base_can_id_getter = base_can_id_getter
        self._base_can_id = validate_base_can_id(base_can_id)
        self._inter_frame_delay_s = max(0.0, float(inter_frame_delay_s))
        self._sleep = sleep
        self._catalog_cache: DynamicSignalCatalog | None = None
        self._ram_window: tuple[int, int] | None = None
        self._next_gen: int = 1
        self._revision: int = 0
        self._active_plan: DynamicWatchPlan | None = None
        self._confirmed: bool = False
        self._unknown_frames: int = 0
        self._last_error: str = ""

    @property
    def revision(self) -> int:
        """Monotonic counter incremented on apply, clear, confirmation change, or disconnect."""
        with self._lock:
            return self._revision

    @property
    def base_can_id(self) -> int:
        if self._base_can_id_getter is not None:
            return validate_base_can_id(self._base_can_id_getter())
        return self._base_can_id

    def list_ecu_profiles(self) -> tuple[DynamicWatchProfileOption, ...]:
        """Return selectable ECU profiles for CAN Telemetry v3 Dynamic Watch."""
        return (
            DynamicWatchProfileOption(
                profile_id="7mfk",
                display_name="JK08A (VQ25HR SH7058 CAN Telemetry v3)",
                ecu_identity={"layout": "7mfk", "rom_id": "JK08A", "mcu": "SH7058"},
            ),
        )

    def on_bus_disconnected(self) -> None:
        """Clear transient watch confirmation and active plan on bus disconnect."""
        with self._lock:
            self._active_plan = None
            self._confirmed = False
            self._last_error = ""
            self._revision += 1

    def set_data_pack(self, data_pack: VqDataPack) -> None:
        with self._lock:
            self._data_pack = data_pack
            self._catalog_cache = None
            self._ram_window = None

    def _current_ram_window(self) -> tuple[int, int]:
        with self._lock:
            if self._ram_window is None:
                raw = self._data_pack.load_watch_catalog()
                self._ram_window = _parse_ram_window(raw, default=_SH7058_RAM_WINDOW)
            return self._ram_window

    def capabilities(self) -> DynamicWatchCapabilities:
        return DynamicWatchCapabilities(
            supported_binding_kinds=frozenset({"ram"}),
            max_groups=4,
            max_bytes_per_group=7,
            max_slots_per_group=7,
            allowed_widths=(1, 2, 4),
            allowed_dividers=(1, 2, 4, 8),
            base_rate_hz=_BASE_TICK_HZ,
            supports_live_reconfigure=True,
            requires_active_tx=True,
            address_alignment_required=True,
            address_range=self._current_ram_window(),
        )

    def catalog_for(
        self, ecu_identity: Mapping[str, Any] | None = None
    ) -> DynamicSignalCatalog | None:
        with self._lock:
            if self._catalog_cache is None:
                raw = self._data_pack.load_watch_catalog()
                if raw is None:
                    return None
                self._ram_window = _parse_ram_window(raw, default=_SH7058_RAM_WINDOW)
                self._catalog_cache = load_vq_watch_catalog(raw)
            cat = self._catalog_cache
        if not _catalog_matches_ecu(cat, ecu_identity):
            return None
        return cat

    def plan(self, signals: Sequence[DynamicSignalDef], *, divider: int = 1) -> DynamicWatchPlan:
        with self._lock:
            gen = self._next_gen
            self._next_gen = 1 if gen >= 63 else gen + 1
        return pack_dynamic_groups(
            signals,
            self.capabilities(),
            divider=divider,
            generation=gen,
        )

    @staticmethod
    def _encode_watch_group(
        grp_idx: int,
        group: Sequence[DynamicSignalDef],
        *,
        generation: int,
        caps: DynamicWatchCapabilities,
        addr_bounds: tuple[int, int],
    ) -> list[bytes]:
        max_slots = caps.max_slots_per_group
        if not group or (max_slots is not None and len(group) > max_slots):
            raise ValueError(
                f"watch group {grp_idx} slot count must be in 1..{max_slots}, got {len(group)}"
            )
        addr_lo, addr_hi = addr_bounds
        grp_frames: list[bytes] = []
        grp_bytes = 0
        for slot_idx, sig in enumerate(group):
            if sig.binding.kind != "ram":
                raise ValueError(
                    f"watch signal {sig.channel.key!r} requires RAM binding, "
                    f"got {sig.binding.kind!r}"
                )
            width = sig.binding.width
            if width not in caps.allowed_widths:
                raise ValueError(
                    f"watch signal {sig.channel.key!r} width {width} not in {caps.allowed_widths}"
                )
            addr = sig.binding.address
            if addr < addr_lo or (addr + width - 1) > addr_hi:
                raise ValueError(
                    f"watch signal {sig.channel.key!r} address 0x{addr:08X} ({width} B) "
                    f"outside RAM window 0x{addr_lo:08X}..0x{addr_hi:08X}"
                )
            if caps.address_alignment_required and (addr % width) != 0:
                raise ValueError(
                    f"watch signal {sig.channel.key!r} address 0x{addr:08X} is not "
                    f"{width}-byte aligned"
                )
            grp_bytes += width
            desc = (grp_idx << 6) | (slot_idx << 3) | width
            addr24 = addr & 0xFFFFFF
            grp_frames.append(
                _build_control_frame(
                    _OPCODE_WATCH_SLOT,
                    (
                        generation,
                        desc,
                        (addr24 >> 16) & 0xFF,
                        (addr24 >> 8) & 0xFF,
                        addr24 & 0xFF,
                    ),
                )
            )
        if grp_bytes > caps.max_bytes_per_group:
            raise ValueError(
                f"watch group {grp_idx} uses {grp_bytes} B > max {caps.max_bytes_per_group} B"
            )
        return grp_frames

    def encode_apply_frames(self, plan: DynamicWatchPlan) -> tuple[int, tuple[bytes, ...]]:
        """Encode ``WATCH_SLOT`` + ``WATCH_COMMIT`` CAN payloads for ``plan``."""
        caps = self.capabilities()
        if plan.divider not in _WATCH_DIVIDER_TO_POW2:
            raise ValueError(f"unsupported watch divider {plan.divider}")
        if not (1 <= plan.generation <= 63):
            raise ValueError(f"watch generation must be in 1..63, got {plan.generation}")
        if not (1 <= len(plan.groups) <= caps.max_groups):
            raise ValueError(
                f"watch group count must be in 1..{caps.max_groups}, got {len(plan.groups)}"
            )
        addr_bounds = caps.address_range or (0xFFFF0000, 0xFFFFBFFF)
        frames: list[bytes] = []
        counts = [0, 0, 0, 0]
        for grp_idx, group in enumerate(plan.groups):
            frames.extend(
                self._encode_watch_group(
                    grp_idx,
                    group,
                    generation=plan.generation,
                    caps=caps,
                    addr_bounds=addr_bounds,
                )
            )
            counts[grp_idx] = len(group)
        rate_grp = (_WATCH_DIVIDER_TO_POW2[plan.divider] << 4) | len(plan.groups)
        n0_n1 = (counts[0] << 4) | counts[1]
        n2_n3 = (counts[2] << 4) | counts[3]
        frames.append(
            _build_control_frame(
                _OPCODE_WATCH_COMMIT,
                (plan.generation, rate_grp, n0_n1, n2_n3, 0),
            )
        )
        return self.base_can_id + _CONTROL_OFFSET, tuple(frames)

    def _send_control_or_raise(
        self,
        send_frame: Callable[[int, bytes], object],
        ctrl_id: int,
        payload: bytes,
        error_msg: str,
    ) -> None:
        if send_frame(ctrl_id, payload) is False:
            raise RuntimeError(error_msg)

    def _send_batch_or_raise(
        self,
        send_batch: Callable[..., object],
        ctrl_id: int,
        frames: tuple[bytes, ...],
        error_msg: str,
    ) -> None:
        if send_batch(ctrl_id, frames, spacing_s=self._inter_frame_delay_s) is False:
            raise RuntimeError(error_msg)

    def apply(self, connection: object, plan: DynamicWatchPlan) -> DynamicWatchStatus:
        send_batch = getattr(connection, "send_batch", None)
        send_frame = getattr(connection, "send_frame", None)
        if connection is None or (not callable(send_batch) and not callable(send_frame)):
            with self._lock:
                self._last_error = "Dynamic Watch apply requires a CAN connection with send_frame()"
                raise TypeError(self._last_error)
        if getattr(getattr(connection, "config", None), "listen_only", False):
            with self._lock:
                self._last_error = "Cannot apply Dynamic Watch in listen-only mode"
                raise RuntimeError(self._last_error)
        ctrl_id = self.base_can_id + _CONTROL_OFFSET
        sent_count = 0
        try:
            ctrl_id, frames = self.encode_apply_frames(plan)
            if callable(send_batch):
                self._send_batch_or_raise(
                    send_batch,
                    ctrl_id,
                    frames,
                    "CAN connection rejected Dynamic Watch control batch",
                )
            else:
                assert callable(send_frame)  # noqa: S101
                for idx, payload in enumerate(frames):
                    if idx > 0 and self._inter_frame_delay_s > 0.0:
                        self._sleep(self._inter_frame_delay_s)
                    self._send_control_or_raise(
                        send_frame,
                        ctrl_id,
                        payload,
                        "CAN connection rejected Dynamic Watch control frame",
                    )
                    sent_count += 1
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)
            if sent_count > 0 and callable(send_frame):
                with contextlib.suppress(Exception):
                    if self._inter_frame_delay_s > 0.0:
                        self._sleep(self._inter_frame_delay_s)
                    send_frame(ctrl_id, _build_control_frame(_OPCODE_WATCH_CLEAR))
            raise
        with self._lock:
            self._active_plan = plan
            self._confirmed = False
            self._unknown_frames = 0
            self._last_error = ""
            self._revision += 1
            return self.status()

    def clear(self, connection: object) -> DynamicWatchStatus:
        if connection is not None:
            send_batch = getattr(connection, "send_batch", None)
            send_frame = getattr(connection, "send_frame", None)
            if not callable(send_batch) and not callable(send_frame):
                with self._lock:
                    self._last_error = (
                        "Dynamic Watch clear requires a CAN connection with send_frame()"
                    )
                    raise TypeError(self._last_error)
            if getattr(getattr(connection, "config", None), "listen_only", False):
                with self._lock:
                    self._last_error = "Cannot clear Dynamic Watch in listen-only mode"
                    raise RuntimeError(self._last_error)
            ctrl_id = self.base_can_id + _CONTROL_OFFSET
            clear_payload = _build_control_frame(_OPCODE_WATCH_CLEAR)
            try:
                if callable(send_batch):
                    self._send_batch_or_raise(
                        send_batch,
                        ctrl_id,
                        (clear_payload,),
                        "CAN connection rejected Dynamic Watch clear frame",
                    )
                else:
                    assert callable(send_frame)  # noqa: S101
                    self._send_control_or_raise(
                        send_frame,
                        ctrl_id,
                        clear_payload,
                        "CAN connection rejected Dynamic Watch clear frame",
                    )
            except Exception as exc:
                with self._lock:
                    self._last_error = str(exc)
                raise
        with self._lock:
            self._active_plan = None
            self._confirmed = False
            self._last_error = ""
            self._revision += 1
            return self.status()

    def update_watch_state_echo(self, watch_state_byte: int) -> None:
        """Update confirmation state from frame ``0x6F8`` ``watch_state`` echo."""
        with self._lock:
            plan = self._active_plan
            if plan is None:
                self._confirmed = False
                return
            gen = int(watch_state_byte) & 0x3F
            groups = ((int(watch_state_byte) >> 6) & 0x03) + 1 if gen else 0
            was_confirmed = self._confirmed
            self._confirmed = gen == plan.generation and groups == len(plan.groups)
            if self._confirmed != was_confirmed:
                self._revision += 1

    def decode_watch_frame(self, payload: bytes | bytearray | memoryview) -> dict[str, Any]:
        """Decode one ``0x6F9`` watch frame using full ``ValueCodec`` conversions."""
        with self._lock:
            plan = self._active_plan
            if plan is None or len(payload) != 8:
                return {}
            header = payload[0]
            gen = header & 0x3F
            sub_group = (header >> 6) & 0x03
            if gen != plan.generation or sub_group >= len(plan.groups):
                self._unknown_frames += 1
                return {}
            group = plan.groups[sub_group]
            used_bytes = sum(sig.binding.width for sig in group)
            if any(payload[1 + used_bytes :]):
                self._unknown_frames += 1
                return {}
            if not self._confirmed:
                self._confirmed = True
                self._revision += 1
        return decode_watch_group_payload(
            group,
            payload,
            start_offset=1,
            key_prefix="watch:",
        )

    def status(self) -> DynamicWatchStatus:
        with self._lock:
            plan = self._active_plan
            if plan is None:
                return DynamicWatchStatus(
                    active=False,
                    confirmed=False,
                    unknown_frames=self._unknown_frames,
                    last_error=self._last_error,
                )
            return DynamicWatchStatus(
                active=True,
                confirmed=self._confirmed,
                generation=plan.generation,
                group_count=len(plan.groups),
                signal_keys=plan.signal_keys,
                effective_hz=plan.estimated_rate_hz,
                unknown_frames=self._unknown_frames,
                last_error=self._last_error,
            )


__all__ = [
    "NISSAN_NCS_0X2C_PROVIDER_ID",
    "VQ_WATCH_V3_PROVIDER_ID",
    "NissanNcsDynamicWatchProvider",
    "VqDynamicWatchProvider",
    "load_vq_watch_catalog",
]
