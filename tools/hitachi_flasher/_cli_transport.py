"""Transport selection, simulator adapter, and periodic progress reporting for the flasher CLI."""

from __future__ import annotations

import importlib
import logging
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from nulz_studio_sdk import (
    TransportConfig,
    TransportConnection,
    TransportRegistry,
)

from .isotp import DEFAULT_RX_ID, DEFAULT_TX_ID, IsoTpTransport
from .protocol import HitachiFlasherConfig
from .simulator import HitachiEcuSimulator, build_synthetic_rom

if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable, Sequence

    from tools.nulz_vq_plugin.flashers import HitachiCanFlashProvider

log = logging.getLogger("hitachi_flasher.cli")

DEFAULT_BITRATE = 500_000
DEFAULT_PROGRESS_INTERVAL_S = 5.0
_AUTO_TRANSPORT_PRIORITY: tuple[str, ...] = ("sm2", "gs_usb", "j2534", "python-can")
_INTERFACE_IS_PROTOCOL_PROVIDERS: frozenset[str] = frozenset({"sm2", "j2534"})


class _SimulatorTransportConnection(TransportConnection):
    """In-memory ``TransportConnection`` wrapping ``HitachiEcuSimulator`` for ``--simulate``."""

    def __init__(
        self,
        simulator: HitachiEcuSimulator,
        *,
        tx_id: int = DEFAULT_TX_ID,
        rx_id: int = DEFAULT_RX_ID,
    ) -> None:
        super().__init__(
            TransportConfig(
                provider_id="simulator",
                interface="iso15765",
                protocol="iso15765",
                channel="sim",
                bitrate=DEFAULT_BITRATE,
                listen_only=False,
                options={"isotp_tx_id": tx_id, "isotp_rx_id": rx_id},
            )
        )
        self.simulator = simulator
        self._tick = 0.0
        self._isotp = IsoTpTransport(
            simulator,
            tx_id=tx_id,
            rx_id=rx_id,
            clock=self._sim_clock,
            sleep=lambda _s: None,
        )
        self._pending_resp: bytes | None = None

    def _sim_clock(self) -> float:
        self._tick += 0.001
        return self._tick

    @property
    def hardware_isotp_max_pdu_size(self) -> int | None:
        return 4095

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._pending_resp = None
        self._open = False

    def flush(self) -> None:
        self._pending_resp = None
        self._isotp.flush()

    def send_isotp(
        self,
        tx_id: int,
        payload: bytes,
        *,
        is_extended_id: bool = False,
        timeout_s: float = 1.0,
    ) -> None:
        del tx_id, is_extended_id
        self._pending_resp = self._isotp.request(bytes(payload), timeout_s=timeout_s)

    def recv_isotp(self, rx_id: int, *, timeout_s: float = 1.0) -> bytes | None:
        del rx_id, timeout_s
        resp = self._pending_resp
        self._pending_resp = None
        return resp

    def read_battery_voltage(self) -> float | None:
        return float(self.simulator.battery_voltage_v)


def format_eta(seconds: float) -> str:
    """Format a non-negative ETA duration in seconds as compact human-readable text."""
    secs = max(0, round(seconds))
    if secs < 60:
        return f"{secs}s"
    mins, rem_s = divmod(secs, 60)
    if mins < 60:
        return f"{mins}m{rem_s:02d}s"
    hours, rem_m = divmod(mins, 60)
    return f"{hours}h{rem_m:02d}m{rem_s:02d}s"


class _PeriodicProgressReporter:
    """Periodic progress, transfer rate, and ETA reporter for flasher CLI transfers."""

    def __init__(
        self,
        label: str,
        *,
        interval_s: float = DEFAULT_PROGRESS_INTERVAL_S,
        clock: Callable[[], float] = time.monotonic,
        stream: TextIO = sys.stderr,
        get_voltage: Callable[[], float | None] | None = None,
    ) -> None:
        self._label = label
        self._period = max(0.0, float(interval_s))
        self._clock = clock
        self._stream = stream
        self._get_voltage = get_voltage
        self._t_start = float(clock())
        self._last_status_emit: float | None = None
        self._last_status_msg = ""
        self._saw_pre_transfer = False
        self._pre_transfer_end = self._t_start
        self._transfer_start: float | None = None
        self._last_transfer_emit: float | None = None
        self._done_emitted = False

    def _vbat_suffix(self) -> str:
        if self._get_voltage is None:
            return ""
        v = self._get_voltage()
        return f" | VBAT {v:.2f}V" if v is not None else ""

    def _emit_line(self, text: str) -> None:
        self._stream.write(text + "\n")
        self._stream.flush()

    @staticmethod
    def _status_stage_key(msg: str) -> str:
        head = msg.split("(", 1)[0]
        head = head.split("0x", 1)[0]
        return head.strip()

    def _handle_status(self, now: float, total: int, msg: str) -> None:
        self._saw_pre_transfer = True
        self._pre_transfer_end = now
        stage_key = self._status_stage_key(msg)
        stage_changed = total > 1 and stage_key != self._last_status_msg
        due = self._last_status_emit is None or (now - self._last_status_emit) >= self._period
        if due or stage_changed:
            self._last_status_emit = now
            self._last_status_msg = stage_key
            elapsed = max(0.0, now - self._t_start)
            self._emit_line(
                f"[{self._label}]   0.0% | {msg} | elapsed {elapsed:.1f}s{self._vbat_suffix()}"
            )

    def _handle_transfer(self, now: float, done: int, total: int) -> None:
        if self._transfer_start is None:
            base_t = self._pre_transfer_end if self._saw_pre_transfer else self._t_start
            self._transfer_start = base_t
            self._last_transfer_emit = base_t

        is_complete = done >= total
        if is_complete and self._done_emitted:
            return
        last_tx_emit = float(self._last_transfer_emit or self._transfer_start)
        if not is_complete and self._period > 0.0 and (now - last_tx_emit) < self._period:
            return

        self._last_transfer_emit = now
        if is_complete:
            self._done_emitted = True

        tx_elapsed = max(1e-6, now - self._transfer_start)
        total_elapsed = max(0.0, now - self._t_start)
        pct = min(100.0, (done * 100.0) / total)
        bytes_per_s = done / tx_elapsed
        rate_kib = bytes_per_s / 1024.0
        eta_s = 0.0 if is_complete else max(0.0, (total - done) / bytes_per_s)
        self._emit_line(
            f"[{self._label}] {pct:5.1f}% ({done}/{total} B) | {rate_kib:.2f} KiB/s | "
            f"ETA {format_eta(eta_s)} | elapsed {total_elapsed:.1f}s{self._vbat_suffix()}"
        )

    def __call__(self, done: int, total: int, msg: str) -> None:
        if total <= 0:
            return
        now = float(self._clock())
        if done <= 0:
            self._handle_status(now, total, msg)
        else:
            self._handle_transfer(now, done, total)


def make_progress_reporter(
    label: str,
    *,
    interval_s: float = DEFAULT_PROGRESS_INTERVAL_S,
    clock: Callable[[], float] = time.monotonic,
    stream: TextIO = sys.stderr,
    get_voltage: Callable[[], float | None] | None = None,
) -> Callable[[int, int, str], None]:
    """Build a callback printing progress, transfer rate, and ETA every ~``interval_s``."""
    return _PeriodicProgressReporter(
        label,
        interval_s=interval_s,
        clock=clock,
        stream=stream,
        get_voltage=get_voltage,
    )


def load_default_transport_registry() -> TransportRegistry:
    """Import ``nulz.transport.default_transport_registry()`` lazily at runtime."""
    try:
        mod = importlib.import_module("nulz.transport")
    except ImportError as exc:
        raise RuntimeError(
            "Live hardware transports require 'nulz.transport' (nulz studio) in the active "
            "Python environment. Install nulz studio or pass --simulate for offline mode."
        ) from exc
    factory = getattr(mod, "default_transport_registry", None)
    if not callable(factory):
        raise TypeError("nulz.transport does not expose default_transport_registry()")
    registry = factory()
    if not isinstance(registry, TransportRegistry):
        raise TypeError(f"default_transport_registry() returned {type(registry).__name__}")
    return registry


def _select_discovered_channel(
    provider_id: str,
    devices: Sequence[Any],
) -> tuple[str, str | None]:
    if not devices:
        raise RuntimeError(
            f"No {provider_id!r} adapter discovered. Connect the adapter or specify --channel."
        )
    if len(devices) > 1:
        channels = ", ".join(str(getattr(d, "channel", "?")) for d in devices)
        raise RuntimeError(
            f"Multiple {provider_id!r} adapters found ({channels}); specify --channel explicitly."
        )
    dev = devices[0]
    raw_iface = getattr(dev, "interface", None)
    return str(getattr(dev, "channel", "")), raw_iface if isinstance(raw_iface, str) else None


def _resolve_transport_target(
    flash_provider: HitachiCanFlashProvider,
    registry: TransportRegistry,
    *,
    transport: str,
    channel: str | None,
) -> tuple[str, str, str | None]:
    supported = tuple(t.strip().lower() for t in flash_provider.capabilities().supported_transports)
    req_transport = transport.strip().lower()
    if req_transport != "auto":
        if req_transport not in supported:
            raise ValueError(
                f"Unsupported Hitachi CAN transport {transport!r} "
                f"(supported: {', '.join(supported)})"
            )
        prov = registry.get(req_transport)
        if channel is not None and channel.strip():
            return req_transport, channel.strip(), None
        ch, disc_iface = _select_discovered_channel(req_transport, prov.discover())
        return req_transport, ch, disc_iface

    ordered = tuple(
        dict.fromkeys((*(p for p in _AUTO_TRANSPORT_PRIORITY if p in supported), *supported))
    )
    checked: list[str] = []
    for pid in ordered:
        try:
            prov = registry.get(pid)
        except KeyError:
            continue
        checked.append(pid)
        try:
            raw_devices = prov.discover()
        except Exception as exc:  # noqa: BLE001
            log.debug("Transport %r discovery failed: %s", pid, exc)
            continue
        devices = [
            dev
            for dev in raw_devices
            if str(getattr(dev, "interface", "") or "").strip().lower() != "virtual"
        ]
        if devices:
            if channel is not None and channel.strip():
                return pid, channel.strip(), None
            ch, disc_iface = _select_discovered_channel(pid, devices)
            return pid, ch, disc_iface
    raise RuntimeError(
        f"No supported CAN adapter discovered (checked: {', '.join(checked) or 'none'}). "
        "Specify --transport and --channel, or pass --simulate."
    )


def build_transport_config(  # noqa: PLR0913
    flash_provider: HitachiCanFlashProvider,
    registry: TransportRegistry,
    *,
    transport: str = "auto",
    channel: str | None = None,
    interface: str | None = None,
    bitrate: int = DEFAULT_BITRATE,
    can_pins: str | None = None,
    termination_120_ohm: bool = False,
) -> TransportConfig:
    """Resolve adapter and build ``TransportConfig`` via ``preferred_transport_config()``."""
    pid, resolved_channel, discovered_iface = _resolve_transport_target(
        flash_provider,
        registry,
        transport=transport,
        channel=channel,
    )
    preferred = flash_provider.preferred_transport_config(pid, resolved_channel)
    if preferred is not None:
        if interface is not None and interface.strip():
            req_iface = interface.strip().lower()
            if req_iface != preferred.interface.strip().lower():
                raise ValueError(
                    f"Transport {pid!r} requires interface={preferred.interface!r} "
                    f"(hardware ISO-TP); refusing --interface {interface!r}."
                )
        options = dict(preferred.options)
        if can_pins is not None and can_pins.strip():
            options["can_pins"] = can_pins.strip()
        if termination_120_ohm:
            options["termination_120_ohm"] = True
        eff_bitrate = int(bitrate) if bitrate > 0 else preferred.bitrate
        return TransportConfig(
            provider_id=preferred.provider_id,
            interface=preferred.interface,
            channel=preferred.channel,
            bitrate=eff_bitrate,
            listen_only=False,
            protocol=preferred.protocol,
            options=options,
        )

    prov = registry.get(pid)
    base = prov.default_config()
    eff_iface = (
        interface.strip()
        if (interface is not None and interface.strip())
        else (discovered_iface or base.interface)
    )
    eff_proto = (
        eff_iface
        if (pid in _INTERFACE_IS_PROTOCOL_PROVIDERS and interface is not None and interface.strip())
        else base.protocol
    )
    options = dict(base.options)
    if can_pins is not None and can_pins.strip():
        options["can_pins"] = can_pins.strip()
    if termination_120_ohm:
        options["termination_120_ohm"] = True
    return TransportConfig(
        provider_id=pid,
        interface=eff_iface,
        channel=resolved_channel,
        bitrate=int(bitrate) if bitrate > 0 else base.bitrate,
        listen_only=False,
        protocol=eff_proto,
        options=options,
    )


def make_flasher_config(args: argparse.Namespace) -> HitachiFlasherConfig:
    """Build ``HitachiFlasherConfig`` from parsed CLI voltage/simulation arguments."""
    raw_min_v = args.min_voltage
    raw_max_v = args.max_voltage
    min_v = (
        None
        if (raw_min_v is not None and raw_min_v <= 0.0)
        else (
            float(raw_min_v)
            if raw_min_v is not None
            else HitachiFlasherConfig.min_battery_voltage_v
        )
    )
    max_v = (
        None
        if (raw_max_v is not None and raw_max_v <= 0.0)
        else (
            float(raw_max_v)
            if raw_max_v is not None
            else HitachiFlasherConfig.max_battery_voltage_v
        )
    )
    if args.simulate:
        return HitachiFlasherConfig(
            erase_poll_interval_s=0.0,
            verify_poll_interval_s=0.0,
            post_reset_delay_s=0.0,
            min_battery_voltage_v=min_v,
            max_battery_voltage_v=max_v,
        )
    return HitachiFlasherConfig(
        min_battery_voltage_v=min_v,
        max_battery_voltage_v=max_v,
    )


def _infer_sim_part_number(rom: bytes) -> bytes:
    for off in (0x8204, 0x8300):
        if off + 11 <= len(rom):
            cand = rom[off : off + 11]
            if cand[:1] == b"1" and all(
                (48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122) for b in cand
            ):
                return cand
    return b"11ME3B00000" if len(rom) >= 0x180000 else b"1JK08A00000"


def open_cli_connection(
    args: argparse.Namespace,
    provider: HitachiCanFlashProvider,
    registry_factory: Callable[[], TransportRegistry],
) -> TransportConnection:
    """Open either the offline simulator transport or a live CAN transport connection."""
    if args.simulate:
        rom = (
            Path(args.sim_rom).read_bytes()
            if args.sim_rom
            else build_synthetic_rom(rom_size=0x180000 if args.sim_mcu == "sh7059" else 0x100000)
        )
        sim = HitachiEcuSimulator(rom, part_number=_infer_sim_part_number(rom))
        if args.sim_stuck_bootloader:
            sim.flash[0x8200:] = b"\xff" * (len(sim.flash) - 0x8200)
            sim.power_on_reset()
        conn: TransportConnection = _SimulatorTransportConnection(
            sim,
            tx_id=int(args.tx_id),
            rx_id=int(args.rx_id),
        )
        conn.open()
        return conn

    registry = registry_factory()
    cfg = build_transport_config(
        provider,
        registry,
        transport=str(args.transport),
        channel=args.channel,
        interface=args.interface,
        bitrate=int(args.bitrate),
        can_pins=args.can_pins,
        termination_120_ohm=bool(args.termination_120_ohm),
    )
    log.info(
        "Opening transport provider=%s interface=%s protocol=%s channel=%s bitrate=%d",
        cfg.provider_id,
        cfg.interface,
        cfg.protocol,
        cfg.channel,
        cfg.bitrate,
    )
    return registry.open(cfg)
