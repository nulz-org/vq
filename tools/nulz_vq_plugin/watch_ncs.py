"""Nissan NCS CAN 0x2C / bench 0x23_fb Dynamic Watch provider."""

from __future__ import annotations

import contextlib
import threading
from typing import TYPE_CHECKING, Any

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
from .watch_catalog import (
    SH7058_RAM_WINDOW as _SH7058_RAM_WINDOW,
)
from .watch_catalog import (
    SH7059_RAM_WINDOW as _SH7059_RAM_WINDOW,
)
from .watch_catalog import (
    build_ncs_layout_watch_catalog,
    list_ncs_watch_profiles,
    load_vq_watch_catalog,
    resolve_ncs_watch_layout,
)
from .watch_catalog import parse_ram_window as _parse_ram_window

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from nulz_studio_sdk import DynamicWatchProfileOption, DynamicWatchTransportMode

NISSAN_NCS_0X2C_PROVIDER_ID = "nissan.ncs_0x2c"


class NissanNcsDynamicWatchProvider:
    """``DynamicWatchProvider`` using Nissan CAN ``0x2C`` Dynamic LID (62 B, ``0xE0..0xEF``)."""

    provider_id: str = NISSAN_NCS_0X2C_PROVIDER_ID
    display_name: str = "Nissan NCS Dynamic Watch"
    transport_mode: DynamicWatchTransportMode = "protocol"
    protocol_ids: tuple[str, ...] = ("nissan_ncs",)

    def __init__(
        self,
        *,
        data_pack: VqDataPack | None = None,
        lid: int = 0xE0,
        ram_window: tuple[int, int] | None = None,
    ) -> None:
        lid_i = int(lid)
        if lid_i != 0xE0:
            raise ValueError(
                f"Nissan CAN 0x2C Dynamic LID must start at 0xE0 (0xE0..0xEF), got 0x{lid_i:02X}"
            )
        self._lock = threading.RLock()
        self._data_pack = data_pack or discover_default_data_pack()
        self.lid = lid_i
        self._active_lid: int = self.lid
        self._mode: str = "0x2c"
        self._revision: int = 0
        self._catalog_cache: DynamicSignalCatalog | None = None
        self._layout_catalogs: dict[str, DynamicSignalCatalog] = {}
        self._explicit_ram_window: tuple[int, int] | None = (
            (int(ram_window[0]), int(ram_window[1])) if ram_window is not None else None
        )
        self._ram_window: tuple[int, int] | None = self._explicit_ram_window
        self._plan_windows: dict[DynamicWatchPlan, tuple[int, int]] = {}
        self._active_plan: DynamicWatchPlan | None = None
        self._confirmed: bool = False
        self._last_error: str = ""

    @property
    def revision(self) -> int:
        with self._lock:
            return self._revision

    def list_ecu_profiles(self) -> tuple[DynamicWatchProfileOption, ...]:
        """Return manually selectable Nissan VQ HR / VHR ECU watch layout profiles."""
        return list_ncs_watch_profiles()

    def on_bus_disconnected(self) -> None:
        """Reset transient protocol watch state on bus disconnect or ECU reset."""
        with self._lock:
            self._reset_active_state("")
            self._revision += 1

    def set_data_pack(self, data_pack: VqDataPack) -> None:
        with self._lock:
            self._data_pack = data_pack
            self._catalog_cache = None
            self._layout_catalogs.clear()
            self._plan_windows.clear()
            self._ram_window = self._explicit_ram_window

    def _load_7mfk_catalog(self) -> DynamicSignalCatalog | None:
        if self._catalog_cache is None:
            raw = self._data_pack.load_watch_catalog()
            if raw is not None:
                self._catalog_cache = load_vq_watch_catalog(raw)
            else:
                self._catalog_cache = build_ncs_layout_watch_catalog("7mfk")
        return self._catalog_cache

    def _current_ram_window(self) -> tuple[int, int]:
        with self._lock:
            if self._ram_window is None:
                raw = self._data_pack.load_watch_catalog()
                self._ram_window = _parse_ram_window(raw, default=_SH7058_RAM_WINDOW)
            return self._ram_window

    def ram_window_for(self, ecu_identity: Mapping[str, Any] | None = None) -> tuple[int, int]:
        """Return the on-chip RAM window for ``ecu_identity`` without mutating provider state."""
        prof = resolve_ncs_watch_layout(ecu_identity)
        if prof is not None:
            return prof.ram_window
        return self._current_ram_window()

    def capabilities(
        self,
        ecu_identity: Mapping[str, Any] | None = None,
        *,
        ram_window: tuple[int, int] | None = None,
    ) -> DynamicWatchCapabilities:
        eff_window = (
            (int(ram_window[0]), int(ram_window[1]))
            if ram_window is not None
            else (
                self.ram_window_for(ecu_identity)
                if ecu_identity is not None
                else self._current_ram_window()
            )
        )
        return DynamicWatchCapabilities(
            supported_binding_kinds=frozenset({"ram"}),
            max_groups=1,
            max_bytes_per_group=62,
            allowed_widths=(1, 2, 4),
            allowed_dividers=(1,),
            base_rate_hz=None,
            supports_live_reconfigure=True,
            requires_active_tx=True,
            address_alignment_required=False,
            address_range=eff_window,
        )

    def catalog_for(
        self, ecu_identity: Mapping[str, Any] | None = None
    ) -> DynamicSignalCatalog | None:
        with self._lock:
            has_hint = bool(
                ecu_identity
                and any(
                    ecu_identity.get(k)
                    for k in ("layout", "ecu_family", "rom_id", "cal_id", "ecu_id", "part_number")
                )
            )
            if not has_hint:
                return self._load_7mfk_catalog()
            prof = resolve_ncs_watch_layout(ecu_identity)
            if prof is None:
                return None
            if prof.layout == "7mfk":
                return self._load_7mfk_catalog()
            cat = self._layout_catalogs.get(prof.layout)
            if cat is None:
                cat = build_ncs_layout_watch_catalog(prof.layout)
                if cat is None:
                    return None
                self._layout_catalogs[prof.layout] = cat
            return cat

    def _infer_plan_window(
        self,
        signals: Sequence[DynamicSignalDef],
        *,
        ecu_identity: Mapping[str, Any] | None,
        ram_window: tuple[int, int] | None,
    ) -> tuple[int, int]:
        if ram_window is not None:
            return (int(ram_window[0]), int(ram_window[1]))
        if ecu_identity is not None:
            return self.ram_window_for(ecu_identity)
        if self._explicit_ram_window is not None:
            return self._explicit_ram_window
        if any(
            sig.origin == "ecu_ram_sid22"
            and _SH7059_RAM_WINDOW[0] <= sig.binding.address < _SH7058_RAM_WINDOW[0]
            for sig in signals
        ):
            return _SH7059_RAM_WINDOW
        return self._current_ram_window()

    def plan(
        self,
        signals: Sequence[DynamicSignalDef],
        *,
        divider: int = 1,
        ecu_identity: Mapping[str, Any] | None = None,
        ram_window: tuple[int, int] | None = None,
    ) -> DynamicWatchPlan:
        eff_window = self._infer_plan_window(
            signals, ecu_identity=ecu_identity, ram_window=ram_window
        )
        built = pack_dynamic_groups(
            signals,
            self.capabilities(ram_window=eff_window),
            divider=divider,
            generation=1,
        )
        with self._lock:
            if len(self._plan_windows) >= 64:
                self._plan_windows.pop(next(iter(self._plan_windows)))
            self._plan_windows[built] = eff_window
        return built

    @staticmethod
    def expand_byte_addresses(
        plan: DynamicWatchPlan,
        *,
        address_range: tuple[int, int] = _SH7058_RAM_WINDOW,
    ) -> tuple[int, ...]:
        if len(plan.groups) != 1:
            raise ValueError(
                f"Nissan 0x2C Dynamic LID requires exactly 1 group, got {len(plan.groups)}"
            )
        addr_lo, addr_hi = address_range
        addrs: list[int] = []
        for sig in plan.groups[0]:
            if sig.binding.kind != "ram":
                raise ValueError(
                    f"Nissan 0x2C signal {sig.channel.key!r} requires RAM binding, "
                    f"got {sig.binding.kind!r}"
                )
            if sig.binding.width not in (1, 2, 4):
                raise ValueError(
                    f"Nissan 0x2C signal {sig.channel.key!r} width {sig.binding.width} "
                    "not in (1, 2, 4)"
                )
            addr = sig.binding.address
            if addr < addr_lo or (addr + sig.binding.width - 1) > addr_hi:
                raise ValueError(
                    f"Nissan 0x2C signal {sig.channel.key!r} address "
                    f"0x{addr:08X} ({sig.binding.width} B) "
                    f"outside RAM window 0x{addr_lo:08X}..0x{addr_hi:08X}"
                )
            addrs.extend(addr + off for off in range(sig.binding.width))
        if not (1 <= len(addrs) <= 62):
            raise ValueError(
                f"Nissan 0x2C Dynamic LID byte count must be in 1..62, got {len(addrs)}"
            )
        return tuple(addrs)

    @property
    def active_lid(self) -> int:
        with self._lock:
            return self._active_lid

    @property
    def mode(self) -> str:
        with self._lock:
            return self._mode

    def _reset_active_state(self, error: str = "") -> None:
        self._active_plan = None
        self._active_lid = self.lid
        self._mode = "0x2c"
        self._confirmed = False
        self._last_error = error

    def _resolve_apply_window(
        self,
        connection: object,
        plan: DynamicWatchPlan,
        explicit: tuple[int, int] | None,
    ) -> tuple[int, int]:
        if explicit is not None:
            return (int(explicit[0]), int(explicit[1]))
        conn_win = getattr(connection, "ram_window", None)
        conn_explicit = getattr(connection, "_ram_window_explicit", True)
        if (
            conn_explicit
            and isinstance(conn_win, (tuple, list))
            and len(conn_win) == 2
            and isinstance(conn_win[0], int)
            and isinstance(conn_win[1], int)
            and _SH7059_RAM_WINDOW[0] <= conn_win[0] <= conn_win[1] <= _SH7059_RAM_WINDOW[1]
        ):
            return (conn_win[0], conn_win[1])
        with self._lock:
            plan_win = self._plan_windows.get(plan)
        if plan_win is not None:
            return plan_win
        if plan.groups and any(
            sig.origin == "ecu_ram_sid22"
            and _SH7059_RAM_WINDOW[0] <= sig.binding.address < _SH7058_RAM_WINDOW[0]
            for sig in plan.groups[0]
        ):
            return _SH7059_RAM_WINDOW
        return self._current_ram_window()

    def apply(
        self,
        connection: object,
        plan: DynamicWatchPlan,
        *,
        ram_window: tuple[int, int] | None = None,
        allow_bench_fallback: bool = True,
    ) -> DynamicWatchStatus:
        define_fn = getattr(connection, "nissan_define_dynamic_lid", None)
        if not callable(define_fn):
            with self._lock:
                self._reset_active_state(
                    "NissanNcsDynamicWatchProvider.apply expects a NissanNcsSession"
                )
                self._revision += 1
                raise TypeError(self._last_error)
        ram_win = self._resolve_apply_window(connection, plan, ram_window)
        try:
            byte_addrs = self.expand_byte_addresses(plan, address_range=ram_win)
        except Exception as exc:
            with self._lock:
                self._reset_active_state(str(exc))
                self._revision += 1
            raise
        try:
            returned_lid = define_fn(byte_addrs, lid=self.lid, ram_window=ram_win)
        except Exception as exc:
            if allow_bench_fallback and getattr(exc, "nrc", None) == 0x22:
                with self._lock:
                    self._active_lid = self.lid
                    self._active_plan = plan
                    self._mode = "0x23_fb"
                    self._confirmed = True
                    self._last_error = ""
                    self._revision += 1
                    return self.status()
            with self._lock:
                self._reset_active_state(str(exc))
                self._revision += 1
            raise
        with self._lock:
            self._active_lid = (
                int(returned_lid) & 0xFF if isinstance(returned_lid, int) else self.lid
            )
            self._active_plan = plan
            self._mode = "0x2c"
            self._confirmed = True
            self._last_error = ""
            self._revision += 1
            return self.status()

    def decode_lid_response(self, payload: bytes | bytearray | memoryview) -> dict[str, Any]:
        with self._lock:
            plan = self._active_plan
            if plan is None or not plan.groups:
                return {}
            group = plan.groups[0]
        return decode_watch_group_payload(
            group,
            payload,
            start_offset=0,
            key_prefix="watch:",
        )

    def _mark_0x2c_lost(self, reason: str) -> None:
        with self._lock:
            if self._mode != "0x2c":
                return
            changed = self._confirmed or self._last_error != reason
            self._confirmed = False
            self._last_error = reason
            if changed:
                self._revision += 1

    def _read_0x2c_sample(
        self, connection: object, *, active_lid: int, confirmed: bool
    ) -> dict[str, Any]:
        if not confirmed:
            return {}
        if (
            hasattr(connection, "_nissan_active_lid")
            and getattr(connection, "_nissan_active_lid", None) is None
        ):
            self._mark_0x2c_lost("Dynamic watch was cleared by an ECU session change")
            return {}
        read_lid_fn = getattr(connection, "nissan_read_dynamic_lid", None)
        if not callable(read_lid_fn):
            raise TypeError("NissanNcsDynamicWatchProvider.read_sample expects a NissanNcsSession")
        try:
            raw = read_lid_fn(lid=active_lid)
        except Exception as exc:
            if getattr(exc, "nrc", None) in (0x12, 0x22, 0x31, 0x80):
                self._mark_0x2c_lost("Dynamic watch unconfirmed after ECU read rejection")
                return {}
            raise
        return self.decode_lid_response(raw)

    def _read_0x23_fb_sample(self, connection: object, plan: DynamicWatchPlan) -> dict[str, Any]:
        spans = [(sig.binding.address, sig.binding.width) for sig in plan.groups[0]]
        read_spans_fn = getattr(connection, "read_memory_spans", None)
        if callable(read_spans_fn):
            chunks = read_spans_fn(spans, allow_engineering_fallback=True)
            return self.decode_lid_response(b"".join(chunks))
        read_mem_fn = getattr(connection, "read_memory_by_address", None)
        if not callable(read_mem_fn):
            raise TypeError("NissanNcsDynamicWatchProvider.read_sample expects a NissanNcsSession")
        buf = bytearray()
        for addr, width in spans:
            buf.extend(read_mem_fn(addr, width, allow_engineering_fallback=True))
        return self.decode_lid_response(buf)

    def read_sample(self, connection: object) -> dict[str, Any]:
        """Read one sample via active ``0x2C`` dynamic LID or explicit ``0x23_fb`` bench mode."""
        with self._lock:
            plan = self._active_plan
            mode = self._mode
            active_lid = self._active_lid
            confirmed = self._confirmed
        if plan is None or not plan.groups:
            return {}
        if mode == "0x2c":
            return self._read_0x2c_sample(connection, active_lid=active_lid, confirmed=confirmed)
        return self._read_0x23_fb_sample(connection, plan)

    def clear(self, connection: object) -> DynamicWatchStatus:
        with self._lock:
            was_0x2c = self._active_plan is not None and self._mode == "0x2c" and self._confirmed
            active_lid = self._active_lid
        clear_fn = getattr(connection, "nissan_clear_dynamic_lid", None)
        if callable(clear_fn) and was_0x2c:
            with contextlib.suppress(Exception):
                clear_fn(lid=active_lid)
        with self._lock:
            self._reset_active_state("")
            self._revision += 1
            return self.status()

    def status(self) -> DynamicWatchStatus:
        with self._lock:
            plan = self._active_plan
            if plan is None:
                return DynamicWatchStatus(
                    active=False, confirmed=False, last_error=self._last_error
                )
            return DynamicWatchStatus(
                active=True,
                confirmed=self._confirmed,
                generation=plan.generation,
                group_count=len(plan.groups),
                signal_keys=plan.signal_keys,
                effective_hz=plan.estimated_rate_hz,
                last_error=self._last_error,
            )


__all__ = [
    "NISSAN_NCS_0X2C_PROVIDER_ID",
    "NissanNcsDynamicWatchProvider",
]
