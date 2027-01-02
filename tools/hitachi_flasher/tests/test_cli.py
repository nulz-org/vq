"""Unit tests for ``python -m tools.hitachi_flasher`` CLI, transport selection, and progress."""

from __future__ import annotations

import io
import json
from typing import TYPE_CHECKING

import pytest
from nulz_studio_sdk import (
    DiscoveredDevice,
    TransportCapabilities,
    TransportConfig,
    TransportConnection,
    TransportProvider,
    TransportRegistry,
)

from tools.hitachi_flasher import (
    CAL_END,
    CAL_START,
    HitachiEcuSimulator,
    build_synthetic_rom,
    recalc_dual_sum16,
)
from tools.hitachi_flasher._cli_transport import _SimulatorTransportConnection
from tools.hitachi_flasher.cli import (
    build_transport_config,
    format_eta,
    main,
    make_progress_reporter,
)
from tools.nulz_vq_plugin.flashers import HitachiCanFlashProvider, HitachiCanPluginConfig
from tools.rom_builder import AddressInterval, VqBuildHeader, encode_vqbh, vqbh

if TYPE_CHECKING:
    from pathlib import Path


class _FakeSm2Connection(_SimulatorTransportConnection):
    """Fake ``Sm2Connection`` backed by ``HitachiEcuSimulator`` for end-to-end CLI tests."""

    def __init__(
        self,
        config: TransportConfig,
        simulator: HitachiEcuSimulator,
        *,
        force_raw_can: bool = False,
    ) -> None:
        super().__init__(
            simulator,
            tx_id=int(config.option("isotp_tx_id", 0x7E0)),
            rx_id=int(config.option("isotp_rx_id", 0x7E8)),
        )
        self.config = config
        self._force_raw_can = force_raw_can
        self.closed = False

    @property
    def hardware_isotp_max_pdu_size(self) -> int | None:
        if self._force_raw_can:
            return None
        return 4095 if self.config.interface == "iso15765" else None

    def close(self) -> None:
        self.closed = True
        super().close()


class _FakeTransportProvider(TransportProvider):
    """Configurable stub ``TransportProvider`` recording opened configs."""

    kind = "can"
    capabilities = TransportCapabilities(can_frames=True, raw_tx=True, isotp_native=True)

    def __init__(
        self,
        provider_id: str,
        *,
        discovered: list[DiscoveredDevice],
        default_iface: str = "can",
        simulator: HitachiEcuSimulator | None = None,
        force_raw_can_sm2: bool = False,
    ) -> None:
        self.provider_id = provider_id
        self.display_name = f"Fake {provider_id}"
        self._discovered = discovered
        self._default_iface = default_iface
        self._simulator = simulator
        self._force_raw_can_sm2 = force_raw_can_sm2
        self.opened_configs: list[TransportConfig] = []
        self.opened_connections: list[_FakeSm2Connection] = []

    def is_available(self) -> tuple[bool, str]:
        return True, "stub"

    def default_config(self) -> TransportConfig:
        return TransportConfig(
            provider_id=self.provider_id,
            interface=self._default_iface,
            protocol="can",
            channel="0",
            bitrate=500_000,
        )

    def discover(self) -> list[DiscoveredDevice]:
        return list(self._discovered)

    def open(self, config: TransportConfig) -> TransportConnection:
        self.opened_configs.append(config)
        sim = self._simulator or HitachiEcuSimulator(build_synthetic_rom(rom_size=0x100000))
        conn = _FakeSm2Connection(config, sim, force_raw_can=self._force_raw_can_sm2)
        conn.open()
        self.opened_connections.append(conn)
        return conn


def _make_rom_with_vqbh(rom_size: int = 0x100000, anchor: int = 0x0FFE00) -> bytes:
    rom = bytearray(build_synthetic_rom(rom_size=rom_size, part_tag=b"1JK08A00000"))
    blob = encode_vqbh(
        VqBuildHeader(
            code_layout_id="7mfk",
            checksum_layout_id="sh7058_std",
            features_mask=vqbh.mask_from_features(["map_switching", "can_telemetry"]),
            base_xmlid="JK08A",
            patch_pack_version="1.25.0",
            flash_windows=(AddressInterval(0x000E2000, 0x000E4000, "code"),),
            anchor_addr=anchor,
        )
    )
    rom[anchor : anchor + len(blob)] = blob
    recalc_dual_sum16(rom)
    return bytes(rom)


def test_build_transport_config_uses_preferred_iso15765_for_sm2() -> None:
    """Sm2Transport.discover() defaults to interface='can'; CLI overrides via preferred config."""
    sm2_prov = _FakeTransportProvider(
        "sm2",
        discovered=[
            DiscoveredDevice(
                provider_id="sm2",
                interface="can",
                channel="128:1",
                label="sm2: USB 128:1",
                protocol_hint="can",
            )
        ],
    )
    pcan_prov = _FakeTransportProvider(
        "python-can",
        discovered=[
            DiscoveredDevice(
                provider_id="python-can",
                interface="pcan",
                channel="PCAN_USBBUS1",
                label="PCAN",
                protocol_hint="can",
            )
        ],
        default_iface="pcan",
    )
    registry = TransportRegistry((pcan_prov, sm2_prov))
    flash_prov = HitachiCanFlashProvider(HitachiCanPluginConfig(tx_id=0x7E0, rx_id=0x7E8))

    # 1. Auto-discovery prefers SM2 and forces interface/protocol="iso15765" (not discovered "can").
    cfg = build_transport_config(
        flash_prov,
        registry,
        transport="auto",
        can_pins="3/11",
        termination_120_ohm=True,
    )
    assert cfg.provider_id == "sm2"
    assert cfg.channel == "128:1"
    assert cfg.interface == "iso15765"
    assert cfg.protocol == "iso15765"
    assert cfg.bitrate == 500_000
    assert cfg.listen_only is False
    assert cfg.options == {
        "isotp_tx_id": 0x7E0,
        "isotp_rx_id": 0x7E8,
        "can_pins": "3/11",
        "termination_120_ohm": True,
    }

    # 2. Explicit --interface can on SM2 fails closed.
    with pytest.raises(ValueError, match="iso15765"):
        build_transport_config(
            flash_prov,
            registry,
            transport="sm2",
            channel="128:1",
            interface="can",
        )

    # 3. Multiple SM2 adapters without --channel fails closed with actionable list.
    multi_sm2 = _FakeTransportProvider(
        "sm2",
        discovered=[
            DiscoveredDevice(provider_id="sm2", interface="can", channel="128:1", label="sm2-1"),
            DiscoveredDevice(provider_id="sm2", interface="can", channel="128:2", label="sm2-2"),
        ],
    )
    with pytest.raises(RuntimeError, match="128:1, 128:2"):
        build_transport_config(flash_prov, TransportRegistry((multi_sm2,)), transport="sm2")

    # 4. Non-SM2 transport falls back to provider defaults + discovered/explicit interface.
    cfg_pcan = build_transport_config(flash_prov, registry, transport="python-can")
    assert cfg_pcan.provider_id == "python-can"
    assert cfg_pcan.interface == "pcan"
    assert cfg_pcan.channel == "PCAN_USBBUS1"


def test_progress_reporter_emits_rate_and_eta_every_interval_and_after_erase() -> None:
    assert format_eta(0.4) == "0s"
    assert format_eta(42.2) == "42s"
    assert format_eta(265.0) == "4m25s"
    assert format_eta(3661.0) == "1h01m01s"

    now = [0.0]
    buf = io.StringIO()
    vbat = [12.50]
    cb = make_progress_reporter(
        "WRITE",
        interval_s=5.0,
        clock=lambda: now[0],
        stream=buf,
        get_voltage=lambda: vbat[0],
    )

    # Erase phase: emits at t=0, suppresses t=2, emits at t=5, t=10.
    cb(0, 1, "Erasing flash (poll 1, status=0x01)")
    now[0] = 2.0
    cb(0, 1, "Erasing flash (poll 2, status=0x01)")
    now[0] = 5.0
    cb(0, 1, "Erasing flash (poll 3, status=0x01)")
    now[0] = 10.0
    cb(0, 1, "Erasing flash (poll 4, status=0x02)")

    # Transfer starts after erase (t=10). Rate & ETA must measure transfer duration (not erase).
    total = 1_024_000
    now[0] = 12.0
    cb(102_400, total, "Writing 0x019000")  # < 5s since transfer start -> suppressed
    now[0] = 15.0
    cb(256_000, total, "Writing 0x03E800")  # 5s into transfer -> 50.00 KiB/s, ETA 15s
    now[0] = 18.0
    cb(409_600, total, "Writing 0x064000")  # suppressed
    now[0] = 20.0
    cb(512_000, total, "Writing 0x07D000")  # 10s into transfer -> 50.00 KiB/s, ETA 10s
    now[0] = 30.0
    cb(total, total, "Writing 0x0FA000")  # completion -> always emitted once
    cb(total, total, "Writing 0x0FA000")  # duplicate 100% -> ignored

    lines = buf.getvalue().strip().splitlines()
    assert len(lines) == 6
    assert "Erasing flash (poll 1" in lines[0]
    assert "Erasing flash (poll 3" in lines[1]
    assert "Erasing flash (poll 4" in lines[2]
    assert "25.0% (256000/1024000 B)" in lines[3]
    assert "50.00 KiB/s" in lines[3]
    assert "ETA 15s" in lines[3]
    assert "VBAT 12.50V" in lines[3]
    assert "50.0% (512000/1024000 B)" in lines[4]
    assert "ETA 10s" in lines[4]
    assert "100.0% (1024000/1024000 B)" in lines[5]
    assert "ETA 0s" in lines[5]


def test_cli_identify_read_write_and_recover_end_to_end_simulator(tmp_path: Path) -> None:
    stock = build_synthetic_rom(rom_size=0x100000, part_tag=b"1JK08A00000")
    stock_path = tmp_path / "stock.bin"
    stock_path.write_bytes(stock)

    cal_tune = bytearray(stock)
    cal_tune[0x8500] ^= 0x5A
    recalc_dual_sum16(cal_tune)
    cal_tune_path = tmp_path / "cal_tune.bin"
    cal_tune_path.write_bytes(bytes(cal_tune))

    # 1. identify (--simulate --json)
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        ["identify", "--simulate", "--sim-rom", str(stock_path), "--json"],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    ident_doc = json.loads(out.getvalue())
    assert ident_doc["rom_id"] == "JK08A"
    assert ident_doc["mcu"] == "SH7058"
    assert ident_doc["rom_size"] == 0x100000
    assert ident_doc["in_bootloader"] is False

    # 2. read (--simulate, fast 10 FA RAM-kernel) + overwrite guard + --legacy-read
    read_out = tmp_path / "ecu_read.bin"
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "read",
            str(read_out),
            "--simulate",
            "--sim-rom",
            str(stock_path),
            "--progress-interval",
            "0",
        ],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    assert read_out.read_bytes() == stock
    assert "[READ]" in err.getvalue()
    assert "KiB/s" in err.getvalue()

    # Refuses overwriting existing file without --overwrite.
    out, err = io.StringIO(), io.StringIO()
    rc = main(["read", str(read_out), "--simulate"], stdout=out, stderr=err)
    assert rc == 3
    assert "Refusing to overwrite" in err.getvalue()

    # 3. write fail-closed checks (--allow-write, --backup), --dry-run, full write, and --cal-only.
    out, err = io.StringIO(), io.StringIO()
    assert main(["write", str(cal_tune_path), "--simulate"], stdout=out, stderr=err) == 3
    assert "--allow-write" in err.getvalue()

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["write", str(cal_tune_path), "--allow-write", "--simulate"], stdout=out, stderr=err)
        == 3
    )
    assert "--backup" in err.getvalue()

    out, err = io.StringIO(), io.StringIO()
    rc = main(
        ["write", str(cal_tune_path), "--dry-run", "--simulate", "--sim-rom", str(stock_path)],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    assert "DRY-RUN OK" in out.getvalue()

    bkp_path = tmp_path / "pre_flash_backup.bin"
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "write",
            str(cal_tune_path),
            "--allow-write",
            "--backup",
            str(bkp_path),
            "--simulate",
            "--sim-rom",
            str(stock_path),
            "--json",
        ],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    write_doc = json.loads(out.getvalue())
    assert write_doc["ok"] is True
    assert write_doc["mode"] == "full"
    assert bkp_path.read_bytes() == stock
    assert "[BACKUP]" in err.getvalue()
    assert "[WRITE]" in err.getvalue()

    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "write",
            str(cal_tune_path),
            "--cal-only",
            "--allow-write",
            "--skip-backup",
            "--reference",
            str(stock_path),
            "--simulate",
            "--sim-rom",
            str(stock_path),
            "--json",
        ],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    cal_doc = json.loads(out.getvalue())
    assert cal_doc["ok"] is True
    assert cal_doc["mode"] == "cal_only"
    assert cal_doc["bytes_written"] == CAL_END - CAL_START
    assert "[WRITE-CAL]" in err.getvalue()

    # 4. recover: fail-closed without --allow-write, dry-run, and live bootloader recovery.
    out, err = io.StringIO(), io.StringIO()
    assert main(["recover", str(stock_path), "--simulate"], stdout=out, stderr=err) == 3

    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "recover",
            str(stock_path),
            "--dry-run",
            "--simulate",
            "--sim-rom",
            str(stock_path),
            "--sim-stuck-bootloader",
            "--json",
        ],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    assert json.loads(out.getvalue())["identity"]["in_bootloader"] is True

    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "recover",
            str(stock_path),
            "--allow-write",
            "--simulate",
            "--sim-rom",
            str(stock_path),
            "--sim-stuck-bootloader",
            "--json",
        ],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    rec_doc = json.loads(out.getvalue())
    assert rec_doc["ok"] is True
    assert rec_doc["mode"] == "recovery"
    assert "[RECOVER]" in err.getvalue()


def test_cli_dtcs_vqbh_and_sm2_registry_end_to_end(tmp_path: Path) -> None:
    rom_vqbh = _make_rom_with_vqbh(rom_size=0x100000, anchor=0x0FFE00)
    rom_path = tmp_path / "vqbh.bin"
    rom_path.write_bytes(rom_vqbh)

    sim = HitachiEcuSimulator(rom_vqbh, part_number=b"1JK08A00000", nats_locked=True)
    # Seed P1089 (0x1089, active 0xE0) and U1000 (0xD000, confirmed 0x40) on NATS-locked ECU.
    sim.diag_dtcs = [(0x1089, 0xE0), (0xD000, 0x40)]

    sm2_prov = _FakeTransportProvider(
        "sm2",
        discovered=[
            DiscoveredDevice(provider_id="sm2", interface="can", channel="128:1", label="sm2")
        ],
        simulator=sim,
    )
    registry = TransportRegistry((sm2_prov,))

    # 1. dtcs read via SM2 registry -> forces interface="iso15765", returns catalog descriptions.
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        ["dtcs", "--transport", "sm2", "--json"],
        registry_factory=lambda: registry,
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    dtc_doc = json.loads(out.getvalue())
    assert [d["code"] for d in dtc_doc["dtcs"]] == ["P1089", "U1000"]
    assert dtc_doc["dtcs"][0]["status"] == "active"
    assert sm2_prov.opened_configs[-1].interface == "iso15765"
    assert sm2_prov.opened_connections[-1].closed is True

    # 2. dtcs --clear on NATS-locked ECU falls back to 10 FB -> 14 FF 00 and clears cleanly.
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        ["dtcs", "--clear", "--transport", "sm2", "--json"],
        registry_factory=lambda: registry,
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    clear_doc = json.loads(out.getvalue())
    assert clear_doc["cleared"] is True
    assert clear_doc["dtcs"] == []

    # 3. vqbh live over SM2 (O(1) SID 0x23) and vqbh on local file.
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        ["vqbh", "--transport", "sm2", "--json"],
        registry_factory=lambda: registry,
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    vqbh_live = json.loads(out.getvalue())
    assert vqbh_live["found"] is True
    assert vqbh_live["anchor"] == "0x0FFE00"
    assert vqbh_live["vqbh"]["code_layout_id"] == "7mfk"
    assert set(vqbh_live["vqbh"]["features"]) == {"map_switching", "can_telemetry"}

    out, err = io.StringIO(), io.StringIO()
    rc = main(["vqbh", str(rom_path), "--json"], stdout=out, stderr=err)
    assert rc == 0, err.getvalue()
    vqbh_local = json.loads(out.getvalue())
    assert vqbh_local["found"] is True
    assert vqbh_local["vqbh"]["base_xmlid"] == "JK08A"

    # 4. Defense-in-depth: if a faulty SM2 transport still yields hardware_isotp_max_pdu_size=None,
    #    HitachiCanFlashProvider._build_flasher() blocks read fail-closed.
    bad_sm2 = _FakeTransportProvider(
        "sm2",
        discovered=[
            DiscoveredDevice(provider_id="sm2", interface="can", channel="128:1", label="sm2")
        ],
        simulator=sim,
        force_raw_can_sm2=True,
    )
    bad_reg = TransportRegistry((bad_sm2,))
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        ["read", str(tmp_path / "blocked.bin"), "--transport", "sm2"],
        registry_factory=lambda: bad_reg,
        stdout=out,
        stderr=err,
    )
    assert rc == 1
    assert "iso15765" in err.getvalue()
    assert not (tmp_path / "blocked.bin").exists()
    assert bad_sm2.opened_connections[-1].closed is True


def test_auto_discovery_conflict_virtual_filter_and_python_can_protocol() -> None:
    flash_prov = HitachiCanFlashProvider()
    multi_sm2 = _FakeTransportProvider(
        "sm2",
        discovered=[
            DiscoveredDevice(provider_id="sm2", interface="can", channel="128:1", label="sm2-1"),
            DiscoveredDevice(provider_id="sm2", interface="can", channel="128:2", label="sm2-2"),
        ],
    )
    virt_pcan = _FakeTransportProvider(
        "python-can",
        discovered=[
            DiscoveredDevice(
                provider_id="python-can", interface="virtual", channel="vcan0", label="virtual"
            )
        ],
        default_iface="pcan",
    )

    # 1. Ambiguous SM2 adapters must fail closed instead of falling through to virtual:vcan0.
    with pytest.raises(RuntimeError, match="128:1, 128:2"):
        build_transport_config(
            flash_prov, TransportRegistry((multi_sm2, virt_pcan)), transport="auto"
        )

    # 2. Only virtual:vcan0 present -> auto discovery reports no hardware adapter.
    empty_sm2 = _FakeTransportProvider("sm2", discovered=[])
    with pytest.raises(RuntimeError, match="No supported CAN adapter discovered"):
        build_transport_config(
            flash_prov, TransportRegistry((empty_sm2, virt_pcan)), transport="auto"
        )

    # 3. [socketcan:can0, virtual:vcan0] selects socketcan:can0 and keeps protocol="can".
    mixed_pcan = _FakeTransportProvider(
        "python-can",
        discovered=[
            DiscoveredDevice(
                provider_id="python-can", interface="socketcan", channel="can0", label="can0"
            ),
            DiscoveredDevice(
                provider_id="python-can", interface="virtual", channel="vcan0", label="virtual"
            ),
        ],
        default_iface="pcan",
    )
    cfg_auto = build_transport_config(
        flash_prov, TransportRegistry((mixed_pcan,)), transport="auto"
    )
    assert cfg_auto.provider_id == "python-can"
    assert cfg_auto.interface == "socketcan"
    assert cfg_auto.channel == "can0"
    assert cfg_auto.protocol == "can"

    cfg_explicit = build_transport_config(
        flash_prov,
        TransportRegistry((mixed_pcan,)),
        transport="python-can",
        interface="socketcan",
        channel="can0",
    )
    assert cfg_explicit.interface == "socketcan"
    assert cfg_explicit.protocol == "can"


def test_review_loop_regressions_dry_run_preflight_auto_cal_status_throttle_and_dirs(
    tmp_path: Path,
) -> None:
    # 1. Status throttling: 47 RAM-kernel upload chunks within 0.6s emit 1 status line, not 47.
    now = [0.0]
    buf = io.StringIO()
    cb = make_progress_reporter("READ", interval_s=5.0, clock=lambda: now[0], stream=buf)
    for idx in range(47):
        now[0] = idx * 0.01
        cb(
            0,
            0x100000,
            f"Uploading RAM kernel 0xFFFF{0x8500 + idx * 0x80:04X} ({(idx + 1) * 128}/5692 B)",
        )
    assert len(buf.getvalue().strip().splitlines()) == 1

    stock = build_synthetic_rom(rom_size=0x100000, part_tag=b"1JK08A00000")
    stock_path = tmp_path / "stock.bin"
    stock_path.write_bytes(stock)
    cal_tune = bytearray(stock)
    cal_tune[0x8500] ^= 0x33
    recalc_dual_sum16(cal_tune)
    cal_tune_path = tmp_path / "cal_tune.bin"
    cal_tune_path.write_bytes(bytes(cal_tune))

    # 2. Existing directory fails preflight (rc=2) even with --overwrite / --overwrite-backup.
    existing_dir = tmp_path / "existing_dir"
    existing_dir.mkdir()
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["read", str(existing_dir), "--overwrite", "--simulate"], stdout=out, stderr=err) == 2
    )
    assert "is a directory" in err.getvalue()

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(cal_tune_path),
                "--allow-write",
                "--backup",
                str(existing_dir),
                "--overwrite-backup",
                "--simulate",
            ],
            stdout=out,
            stderr=err,
        )
        == 2
    )
    assert "is a directory" in err.getvalue()

    # 3. write --dry-run rejects stuck bootloader; accepts --cal-only without --reference on match;
    #    rejects mismatch on live ECU code; recover --dry-run checks ROM size.
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(cal_tune_path),
                "--dry-run",
                "--simulate",
                "--sim-rom",
                str(stock_path),
                "--sim-stuck-bootloader",
            ],
            stdout=out,
            stderr=err,
        )
        == 1
    )
    assert "bootloader" in err.getvalue().lower()

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(cal_tune_path),
                "--cal-only",
                "--dry-run",
                "--simulate",
                "--sim-rom",
                str(stock_path),
            ],
            stdout=out,
            stderr=err,
        )
        == 0
    ), err.getvalue()

    diff_code_rom = bytearray(stock)
    diff_code_rom[0x20004] ^= 0xFF
    recalc_dual_sum16(diff_code_rom)
    diff_code_path = tmp_path / "diff_code.bin"
    diff_code_path.write_bytes(bytes(diff_code_rom))

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(cal_tune_path),
                "--cal-only",
                "--dry-run",
                "--simulate",
                "--sim-rom",
                str(diff_code_path),
            ],
            stdout=out,
            stderr=err,
        )
        == 1
    )

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            ["recover", str(stock_path), "--dry-run", "--simulate", "--sim-mcu", "sh7059"],
            stdout=out,
            stderr=err,
        )
        == 1
    )
    assert "does not match" in err.getvalue()

    # 4. --auto-cal-only --skip-backup --reference base.bin falls back cleanly to full 34 82
    #    when the live ECU code region (>= 0x20000) differs from base.bin.
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "write",
            str(cal_tune_path),
            "--auto-cal-only",
            "--allow-write",
            "--skip-backup",
            "--reference",
            str(stock_path),
            "--simulate",
            "--sim-rom",
            str(diff_code_path),
            "--json",
        ],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    auto_doc = json.loads(out.getvalue())
    assert auto_doc["ok"] is True
    assert auto_doc["mode"] == "full"

    # 5. Live write aborts on low VBAT BEFORE taking a 10 FA backup.
    low_v_sim = HitachiEcuSimulator(stock, part_number=b"1JK08A00000", battery_voltage_v=9.5)
    low_v_prov = _FakeTransportProvider(
        "sm2",
        discovered=[
            DiscoveredDevice(provider_id="sm2", interface="can", channel="128:1", label="sm2")
        ],
        simulator=low_v_sim,
    )
    bkp_not_written = tmp_path / "should_not_exist.bin"
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "write",
            str(cal_tune_path),
            "--allow-write",
            "--backup",
            str(bkp_not_written),
            "--transport",
            "sm2",
        ],
        registry_factory=lambda: TransportRegistry((low_v_prov,)),
        stdout=out,
        stderr=err,
    )
    assert rc == 1
    assert "9.50V" in err.getvalue()
    assert not bkp_not_written.exists()
    assert "[BACKUP]" not in err.getvalue()


def test_donor_prefix_deferred_with_backup_and_6gg_always_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    from tools.hitachi_flasher import protocol_types

    ecu_stock = build_synthetic_rom(rom_size=0x100000, key32=0x11223344, part_tag=b"1JK08A00000")
    ecu_stock_path = tmp_path / "ecu_stock.bin"
    ecu_stock_path.write_bytes(ecu_stock)

    donor_target = bytearray(
        build_synthetic_rom(rom_size=0x100000, key32=0xAABBCCDD, part_tag=b"11ME3B00000")
    )
    donor_target[0x8204:0x820E] = b"11ME3B0000"
    recalc_dual_sum16(donor_target)
    donor_sha = hashlib.sha256(bytes(donor_target[:0x8200])).hexdigest()
    monkeypatch.setattr(protocol_types, "DONOR_1UX0A_PREFIX_SHA256", donor_sha)

    donor_path = tmp_path / "donor_target.bin"
    donor_path.write_bytes(bytes(donor_target))

    # 1. With --backup (no --reference), donor-prefix defers check until live ECU backup is read.
    bkp_path = tmp_path / "ecu_backup.bin"
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "write",
            str(donor_path),
            "--allow-write",
            "--backup",
            str(bkp_path),
            "--simulate",
            "--sim-rom",
            str(ecu_stock_path),
            "--json",
        ],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    assert json.loads(out.getvalue())["ok"] is True
    assert bkp_path.read_bytes() == ecu_stock

    # 2. Unqualified 6GG* (1UX0E) image is STILL rejected locally before opening any transport.
    img_6gg = bytearray(donor_target)
    img_6gg[0x8204:0x8208] = b"16GG"
    recalc_dual_sum16(img_6gg)
    img_6gg_path = tmp_path / "unqualified_6gg.bin"
    img_6gg_path.write_bytes(bytes(img_6gg))

    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "write",
            str(img_6gg_path),
            "--allow-write",
            "--backup",
            str(tmp_path / "bkp_6gg.bin"),
            "--simulate",
            "--sim-rom",
            str(ecu_stock_path),
        ],
        stdout=out,
        stderr=err,
    )
    assert rc == 1
    assert "6GG*" in err.getvalue()
    assert not (tmp_path / "bkp_6gg.bin").exists()


def test_cli_verify_rom_image_preflight_on_write_and_recover(tmp_path: Path) -> None:
    """CLI write, recover, and preflight_target_image enforce verify_rom_image fail-closed."""
    from pathlib import Path as _Path

    from tools.hitachi_flasher.cli import preflight_target_image
    from tools.hitachi_flasher.protocol import FlashSafetyViolationError
    from tools.rom_builder import (
        BuildRequest,
        build_layout_spec_from_patch_pack,
        build_rom,
        checksums,
        extract_template_bundle,
        load_patch_pack_index,
        load_patch_pack_shard,
    )

    repo_root = _Path(__file__).resolve().parents[3]
    pack_dir = repo_root / "defs" / "patch-pack"
    idx = load_patch_pack_index(pack_dir)
    shard_7 = load_patch_pack_shard(
        pack_dir / str(idx["layouts"]["7mfk"]["file"]),
        expected_layout_id="7mfk",
        index_doc=idx,
    )
    jk_stock = next((repo_root / "rom-images").rglob("*JK08A*stock*.bin")).read_bytes()
    jk78_stock = next((repo_root / "rom-images").rglob("*JK78C*stock*.bin")).read_bytes()
    cs_id = str(idx["layouts"]["7mfk"]["checksum_layout_by_rom"]["JK08A"])
    schemas = idx["checksum_schemas"]
    spec = build_layout_spec_from_patch_pack("7mfk", idx, shard_7)
    bundle = extract_template_bundle(idx)
    jk_patched = build_rom(
        jk_stock,
        spec,
        bundle,
        BuildRequest(features=("map_switching", "launch_control", "can_telemetry")),
        checksum_recalculator=lambda data, cid: checksums.recalculate_checksum_layout(
            data, cid, schemas
        ),
    ).data

    stock_path = tmp_path / "jk08a_stock.bin"
    stock_path.write_bytes(jk_stock)
    patched_path = tmp_path / "jk08a_patched.bin"
    patched_path.write_bytes(jk_patched)
    jk78_path = tmp_path / "jk78c_stock.bin"
    jk78_path.write_bytes(jk78_stock)

    # 1. Valid VQBH v2 image passes write --dry-run, live write, recover, and --patch-pack.
    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "write",
            str(patched_path),
            "--dry-run",
            "--patch-pack",
            str(pack_dir),
            "--simulate",
            "--sim-rom",
            str(stock_path),
        ],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    assert "DRY-RUN OK" in out.getvalue()

    out, err = io.StringIO(), io.StringIO()
    rc = main(
        [
            "recover",
            str(patched_path),
            "--allow-write",
            "--simulate",
            "--sim-rom",
            str(stock_path),
            "--sim-stuck-bootloader",
            "--json",
        ],
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    assert json.loads(out.getvalue())["ok"] is True

    # 2. Valid dual-SUM16 with corrupt runtime32 is rejected by preflight, write, and recover.
    bad_rt32 = bytearray(jk_stock)
    rt32_field = int(schemas[cs_id]["runtime32"][0]["sum_field"])
    bad_rt32[rt32_field] ^= 0xFF
    recalc_dual_sum16(bad_rt32)
    bad_rt32_bytes = bytes(bad_rt32)
    bad_rt32_path = tmp_path / "bad_rt32.bin"
    bad_rt32_path.write_bytes(bad_rt32_bytes)

    with pytest.raises(FlashSafetyViolationError, match="checksum_domain_invalid"):
        preflight_target_image(bad_rt32_bytes, mode="full", patch_pack=pack_dir)

    for argv in (
        ["write", str(bad_rt32_path), "--dry-run", "--simulate", "--sim-rom", str(stock_path)],
        [
            "recover",
            str(bad_rt32_path),
            "--dry-run",
            "--simulate",
            "--sim-rom",
            str(stock_path),
            "--sim-stuck-bootloader",
        ],
    ):
        out, err = io.StringIO(), io.StringIO()
        assert main(argv, stdout=out, stderr=err) == 1
        assert "checksum_domain_invalid" in err.getvalue()

    # 3. Valid checksums + LCCF misfire marker collision fails closed before opening transport.
    bad_lccf = bytearray(jk_patched)
    bad_lccf[0x00008C2E] = 1
    bad_lccf_path = tmp_path / "bad_lccf.bin"
    bad_lccf_path.write_bytes(
        checksums.recalculate_checksum_layout(bytes(bad_lccf), cs_id, schemas)
    )
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(bad_lccf_path),
                "--allow-write",
                "--backup",
                str(tmp_path / "bkp_lccf.bin"),
                "--simulate",
                "--sim-rom",
                str(stock_path),
            ],
            stdout=out,
            stderr=err,
        )
        == 1
    )
    assert "lc_misfire_marker_collision" in err.getvalue()
    assert not (tmp_path / "bkp_lccf.bin").exists()

    # 4. Valid checksums + broken VQBH stockless rollback fails closed before opening transport.
    bad_rb = bytearray(jk_patched)
    bad_rb[0x00030000] ^= 0x5A
    bad_rb_path = tmp_path / "bad_rb.bin"
    bad_rb_path.write_bytes(checksums.recalculate_checksum_layout(bytes(bad_rb), cs_id, schemas))
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            ["write", str(bad_rb_path), "--dry-run", "--simulate", "--sim-rom", str(stock_path)],
            stdout=out,
            stderr=err,
        )
        == 1
    )
    assert "vqbh_rollback_failed" in err.getvalue()

    # 5. Post-backup TOCTOU: --cal-only without --reference aborts when live ECU runs other layout.
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(stock_path),
                "--cal-only",
                "--allow-write",
                "--backup",
                str(tmp_path / "bkp_toctou.bin"),
                "--simulate",
                "--sim-rom",
                str(jk78_path),
            ],
            stdout=out,
            stderr=err,
        )
        == 1
    )
    assert "reference_layout_mismatch" in err.getvalue() or "differs" in err.getvalue().lower()

    # 6. Non-existent, empty-dir, and blank --patch-pack paths fail closed with exit code 1.
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(patched_path),
                "--dry-run",
                "--patch-pack",
                str(tmp_path / "missing-pack"),
                "--simulate",
            ],
            stdout=out,
            stderr=err,
        )
        == 1
    )
    assert "does not exist" in err.getvalue()

    empty_pack_dir = tmp_path / "empty-pack"
    empty_pack_dir.mkdir()
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(stock_path),
                "--dry-run",
                "--patch-pack",
                str(empty_pack_dir),
                "--simulate",
                "--sim-rom",
                str(stock_path),
            ],
            stdout=out,
            stderr=err,
        )
        == 1
    )
    assert "no valid patch-pack" in err.getvalue().lower()

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(stock_path),
                "--dry-run",
                "--patch-pack",
                "",
                "--simulate",
                "--sim-rom",
                str(stock_path),
            ],
            stdout=out,
            stderr=err,
        )
        == 1
    )
    assert "must not be empty" in err.getvalue().lower()

    # 7. Synthetic donor-prefix image with real same-layout --reference passes --dry-run (full),
    #    while --dry-run without --reference or with --cal-only fails closed.
    rom_1me3b = next((repo_root / "rom-images").rglob("*1ME3B*stock*.bin")).read_bytes()
    rom_1a44h = next((repo_root / "rom-images").rglob("*1A44H*stock*.bin")).read_bytes()
    donor_1me3b = rom_1a44h[:0x8200] + rom_1me3b[0x8200:]
    real_1me3b_path = tmp_path / "1me3b_real.bin"
    real_1me3b_path.write_bytes(rom_1me3b)
    donor_1me3b_path = tmp_path / "1me3b_donor.bin"
    donor_1me3b_path.write_bytes(donor_1me3b)

    out, err = io.StringIO(), io.StringIO()
    rc_donor_dry = main(
        [
            "write",
            str(donor_1me3b_path),
            "--reference",
            str(real_1me3b_path),
            "--dry-run",
            "--simulate",
            "--sim-rom",
            str(real_1me3b_path),
        ],
        stdout=out,
        stderr=err,
    )
    assert rc_donor_dry == 0, err.getvalue()
    assert "DRY-RUN OK" in out.getvalue()

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(donor_1me3b_path),
                "--reference",
                str(real_1me3b_path),
                "--cal-only",
                "--dry-run",
                "--simulate",
                "--sim-rom",
                str(real_1me3b_path),
            ],
            stdout=out,
            stderr=err,
        )
        == 1
    )

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            [
                "write",
                str(donor_1me3b_path),
                "--dry-run",
                "--simulate",
                "--sim-rom",
                str(real_1me3b_path),
            ],
            stdout=out,
            stderr=err,
        )
        == 1
    )
