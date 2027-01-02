"""Official fail-closed CLI for ``python -m tools.hitachi_flasher``.

Configures live hardware transports strictly through
``HitachiCanFlashProvider().preferred_transport_config()`` (forcing
``interface="iso15765"`` for Scanmatik 2 / 2 Pro so software ISO-TP over raw
CAN is never selected), reports periodic progress / transfer rate / ETA during
``read`` / ``write`` / ``recover``, and supports offline ``--simulate`` runs.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import logging
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from nulz_studio_sdk import (
    ProtocolError,
    TransportConnection,
    TransportRegistry,
)
from nulz_studio_sdk import (
    TransportError as SdkTransportError,
)

from tools.nulz_vq_plugin.data_pack import VqDataPack
from tools.nulz_vq_plugin.flashers import HitachiCanFlashProvider, HitachiCanPluginConfig

from ._cli_commands import (
    _CliIO,
    _CliLocalInputs,
    cmd_vqbh_local,
    discover_data_pack_best_effort,
    dispatch_live_command,
    preflight_target_image,
)
from ._cli_transport import (
    DEFAULT_BITRATE,
    DEFAULT_PROGRESS_INTERVAL_S,
    build_transport_config,
    format_eta,
    load_default_transport_registry,
    make_flasher_config,
    make_progress_reporter,
    open_cli_connection,
)
from .isotp import DEFAULT_RX_ID, DEFAULT_TX_ID, TransportError
from .protocol import (
    FlashProtocolError,
    FlashWriteInterruptedError,
    HitachiFlasherConfig,
    WriteMode,
    validate_cal_only_patch_windows,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


def _resolve_cli_data_pack(patch_pack_arg: str | None) -> VqDataPack | None:
    base = discover_data_pack_best_effort()
    if patch_pack_arg is None:
        return base
    raw_arg = str(patch_pack_arg).strip()
    if not raw_arg:
        raise ValueError("--patch-pack path must not be empty")
    pp_path = Path(raw_arg).expanduser()
    if pp_path.is_symlink():
        raise ValueError(f"patch-pack path must not be a symlink: {pp_path}")
    resolved = pp_path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"patch-pack path does not exist: {pp_path}")
    pack = (
        dataclasses.replace(
            base,
            patch_pack_path=resolved,
            zip_patch_pack_index_member="",
            zip_patch_pack_member="",
        )
        if base is not None
        else VqDataPack(pack_id="custom", version="local", patch_pack_path=resolved)
    )
    if pack.load_patch_pack_index() is None:
        raise ValueError(f"no valid patch-pack index found at: {pp_path}")
    return pack


def _preflight_read_cli(args: argparse.Namespace, stderr: TextIO) -> tuple[int, _CliLocalInputs]:
    out_raw = args.output_opt or args.output_pos
    if not out_raw:
        stderr.write("ERROR: read requires an output file path (<output> or -o/--output).\n")
        return 2, _CliLocalInputs()
    if args.output_opt and args.output_pos:
        stderr.write("ERROR: pass output path either positionally or via -o/--output, not both.\n")
        return 2, _CliLocalInputs()
    out_path = Path(out_raw)
    if out_path.is_dir():
        stderr.write(f"ERROR: output path {out_path} is a directory.\n")
        return 2, _CliLocalInputs()
    if not args.overwrite and (out_path.exists() or out_path.is_symlink()):
        stderr.write(
            f"Refusing to overwrite existing output file {out_path} "
            "(pass --overwrite to replace).\n"
        )
        return 3, _CliLocalInputs()
    return 0, _CliLocalInputs(output_path=out_path)


def _preflight_write_cli(
    args: argparse.Namespace,
    stderr: TextIO,
    data_pack: VqDataPack | None,
) -> tuple[int, _CliLocalInputs]:
    backup_path: Path | None = None
    if not args.dry_run:
        if not args.allow_write:
            stderr.write(
                "Refusing live write without --allow-write (use --dry-run to validate only).\n"
            )
            return 3, _CliLocalInputs()
        if not args.skip_backup and not args.backup:
            stderr.write(
                "Refusing live write without --backup <path> "
                "(pass --skip-backup to explicitly bypass).\n"
            )
            return 3, _CliLocalInputs()
        if args.backup and not args.skip_backup:
            backup_path = Path(args.backup)
            if backup_path.is_dir():
                stderr.write(f"ERROR: backup path {backup_path} is a directory.\n")
                return 2, _CliLocalInputs()
            if not args.overwrite_backup and (backup_path.exists() or backup_path.is_symlink()):
                stderr.write(
                    f"Refusing to overwrite existing backup file {backup_path} "
                    "(choose a new path or pass --overwrite-backup).\n"
                )
                return 3, _CliLocalInputs()
    target_bytes = Path(args.image).read_bytes()
    ref_bytes = Path(args.reference).read_bytes() if args.reference else None
    pre_mode: WriteMode = "cal_only" if (args.cal_only and ref_bytes is not None) else "full"
    verify_mode = (
        "cal_only"
        if (args.cal_only and ref_bytes is not None)
        else ("auto" if args.auto_cal_only else "full")
    )
    allow_deferred_donor = (not args.dry_run) and (not args.skip_backup) and (ref_bytes is None)
    plan = HitachiCanFlashProvider(data_pack=data_pack).prepare_write_plan(
        target_bytes,
        reference_image=ref_bytes,
        mode=verify_mode,
        allow_deferred_donor_reference=allow_deferred_donor,
    )
    preflight_target_image(
        target_bytes,
        mode=pre_mode,
        reference_bytes=ref_bytes,
        patch_windows=plan.patch_windows or None,
        vqbh_anchors=plan.vqbh_anchors,
        allow_deferred_donor_reference=allow_deferred_donor,
        extra_validator=plan.extra_validator,
    )
    if args.cal_only and ref_bytes is None:
        validate_cal_only_patch_windows(
            target_bytes,
            patch_windows=plan.patch_windows or None,
            vqbh_anchors=plan.vqbh_anchors,
        )
    return 0, _CliLocalInputs(
        target_bytes=target_bytes,
        ref_bytes=ref_bytes,
        backup_path=backup_path,
    )


def _preflight_local_inputs(
    args: argparse.Namespace,
    stderr: TextIO,
    data_pack: VqDataPack | None,
) -> tuple[int, _CliLocalInputs]:
    try:
        if args.command == "read":
            return _preflight_read_cli(args, stderr)
        if args.command == "write":
            return _preflight_write_cli(args, stderr, data_pack)
        if args.command == "recover":
            if not args.dry_run and not args.allow_write:
                stderr.write(
                    "Refusing live recovery write without --allow-write "
                    "(use --dry-run to validate only).\n"
                )
                return 3, _CliLocalInputs()
            target_bytes = Path(args.backup_image).read_bytes()
            plan = HitachiCanFlashProvider(data_pack=data_pack).prepare_write_plan(
                target_bytes, mode="recovery"
            )
            preflight_target_image(
                target_bytes,
                mode="recovery",
                extra_validator=plan.extra_validator,
            )
            return 0, _CliLocalInputs(target_bytes=target_bytes)
    except (FlashProtocolError, OSError, ValueError) as exc:
        stderr.write(f"ERROR: {exc}\n")
        return 1, _CliLocalInputs()
    return 0, _CliLocalInputs()


def _add_common_options(parser: argparse.ArgumentParser, *, suppress_defaults: bool) -> None:
    def _d(val: object) -> Any:  # noqa: ANN401
        return argparse.SUPPRESS if suppress_defaults else val

    flag_default: Any = argparse.SUPPRESS if suppress_defaults else False

    parser.add_argument(
        "-t",
        "--transport",
        default=_d("auto"),
        help="Transport provider (auto, sm2, gs_usb, j2534, python-can; default: auto)",
    )
    parser.add_argument(
        "-c",
        "--channel",
        default=_d(None),
        help="Adapter channel (e.g. '128:1' for SM2, '0' for gs_usb; auto-discovered if omitted)",
    )
    parser.add_argument(
        "--interface",
        default=_d(None),
        help="Explicit interface for non-preferred transports (SM2 enforces 'iso15765')",
    )
    parser.add_argument(
        "--bitrate", type=int, default=_d(DEFAULT_BITRATE), help="CAN bitrate (default: 500000)"
    )
    parser.add_argument(
        "--tx-id", type=lambda v: int(v, 0), default=_d(DEFAULT_TX_ID), help="TX CAN ID (0x7E0)"
    )
    parser.add_argument(
        "--rx-id", type=lambda v: int(v, 0), default=_d(DEFAULT_RX_ID), help="RX CAN ID (0x7E8)"
    )
    parser.add_argument("--can-pins", default=_d(None), help="Optional SM2 OBD CAN pin pair")
    parser.add_argument(
        "--termination-120-ohm",
        action="store_true",
        default=flag_default,
        help="Enable internal SM2 120-ohm CAN termination on pins 6/14",
    )
    parser.add_argument(
        "--progress-interval",
        type=float,
        default=_d(DEFAULT_PROGRESS_INTERVAL_S),
        help="Progress/rate/ETA print interval in seconds (default: 5.0)",
    )
    parser.add_argument(
        "--min-voltage",
        type=float,
        default=_d(HitachiFlasherConfig.min_battery_voltage_v),
        help="Minimum battery voltage (V) before write/recover (0 disables; default: 11.0)",
    )
    parser.add_argument(
        "--max-voltage",
        type=float,
        default=_d(HitachiFlasherConfig.max_battery_voltage_v),
        help="Maximum battery voltage (V) before write/recover (0 disables; default: 15.5)",
    )
    parser.add_argument(
        "--patch-pack",
        default=_d(None),
        help="Override sharded patch-pack directory or JSON file for ROM verification and VQBH",
    )
    parser.add_argument(
        "--json", action="store_true", default=flag_default, help="Emit JSON output"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", default=flag_default, help="Verbose debug logging"
    )
    parser.add_argument(
        "--simulate",
        action="store_true",
        default=flag_default,
        help="Run against in-memory HitachiEcuSimulator instead of live CAN hardware",
    )
    parser.add_argument(
        "--sim-mcu",
        choices=("sh7058", "sh7059"),
        default=_d("sh7059"),
        help="Simulated MCU ROM size when --sim-rom is omitted (default: sh7059)",
    )
    parser.add_argument("--sim-rom", default=_d(None), help="ROM .bin to preload into simulator")
    parser.add_argument(
        "--sim-stuck-bootloader",
        action="store_true",
        default=flag_default,
        help="Start simulator stuck in low-ROM bootloader",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the ``python -m tools.hitachi_flasher`` CLI argument parser."""
    common = argparse.ArgumentParser(add_help=False)
    _add_common_options(common, suppress_defaults=True)

    parser = argparse.ArgumentParser(
        prog="python -m tools.hitachi_flasher",
        description=(
            "Official Hitachi SH7058/SH7059 CAN flasher CLI "
            "(configures hardware ISO-TP via preferred_transport_config())."
        ),
    )
    _add_common_options(parser, suppress_defaults=False)

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "identify",
        parents=[common],
        help="Identify ECU, ROM size, low-ROM key32, VBAT, RPM, and bootloader state",
    )

    p_read = sub.add_parser(
        "read",
        parents=[common],
        help="Read full ROM via fast 10 FA RAM-kernel (or --legacy-read 10 FB -> 0x23)",
    )
    p_read.add_argument("output_pos", nargs="?", default=None, help="Output ROM .bin path")
    p_read.add_argument("-o", "--output", dest="output_opt", default=None, help="Output ROM path")
    p_read.add_argument(
        "--rom-size", type=lambda v: int(v, 0), default=None, help="Explicit ROM size in bytes"
    )
    p_read.add_argument("--legacy-read", action="store_true", help="Force 10 FB -> 0x23 ROM read")
    p_read.add_argument("--overwrite", action="store_true", help="Overwrite existing output file")

    p_write = sub.add_parser(
        "write",
        parents=[common],
        help="Flash ROM via native low-ROM 10 85 -> 34 82 (or --cal-only 34 81)",
    )
    p_write.add_argument("image", help="Target ROM .bin image path")
    p_write.add_argument("--allow-write", action="store_true", help="Enable live erase/write")
    p_write.add_argument("--dry-run", action="store_true", help="Validate without erasing/writing")
    p_write.add_argument("--cal-only", action="store_true", help="Write calibrations only (34 81)")
    p_write.add_argument(
        "--auto-cal-only",
        action="store_true",
        help="Auto-select fast 34 81 Cal-Only when reference/code region matches",
    )
    p_write.add_argument("--backup", help="Pre-flash atomic readback backup path")
    p_write.add_argument("--overwrite-backup", action="store_true", help="Overwrite --backup file")
    p_write.add_argument("--skip-backup", action="store_true", help="Skip pre-flash backup read")
    p_write.add_argument("--reference", help="Local ECU dump used as reference for cal-only/checks")

    p_rec = sub.add_parser(
        "recover",
        parents=[common],
        help="Recover an ECU stuck in low-ROM bootloader using a known-good backup image",
    )
    p_rec.add_argument("backup_image", help="Known-good ROM image matching ECU low-ROM")
    p_rec.add_argument("--allow-write", action="store_true", help="Enable recovery erase/write")
    p_rec.add_argument("--dry-run", action="store_true", help="Validate without erasing/writing")

    p_dtcs = sub.add_parser(
        "dtcs",
        parents=[common],
        help="Read (or --clear) ECM DTCs over Nissan NCS CAN",
    )
    p_dtcs.add_argument(
        "--clear",
        action="store_true",
        help="Clear ECM DTCs via 0x14 FF 00 (with 10 FB engineering fallback on NATS NRC 0x22)",
    )

    p_vqbh = sub.add_parser(
        "vqbh",
        parents=[common],
        help="Read and verify VQBH build header from live ECU (or optional local ROM file)",
    )
    p_vqbh.add_argument("image", nargs="?", default=None, help="Optional local ROM .bin file")
    p_vqbh.add_argument(
        "--anchor",
        action="append",
        type=lambda v: int(v, 0),
        default=[],
        help="Explicit VQBH anchor address (hex/int, repeatable)",
    )
    return parser


def _run_live(
    args: argparse.Namespace,
    inputs: _CliLocalInputs,
    io: _CliIO,
    registry_factory: Callable[[], TransportRegistry],
) -> int:
    provider = HitachiCanFlashProvider(
        HitachiCanPluginConfig(
            tx_id=int(args.tx_id),
            rx_id=int(args.rx_id),
            flasher=make_flasher_config(args),
        ),
        data_pack=io.data_pack,
        clock=io.clock,
        sleep=io.sleep,
    )
    connection: TransportConnection | None = None
    try:
        connection = open_cli_connection(args, provider, registry_factory)
        return dispatch_live_command(args, provider, connection, inputs, io)
    except FlashWriteInterruptedError as exc:
        io.stderr.write(
            f"WRITE INTERRUPTED during {exc.phase} (bytes_written={exc.bytes_written}, "
            f"last_addr=0x{exc.last_address:06X}, "
            f"ecu_in_bootloader={exc.ecu_in_bootloader}): {exc}\n"
        )
        return 4
    except KeyboardInterrupt:
        io.stderr.write("\nABORTED: interrupted by user\n")
        return 130
    except (
        FlashProtocolError,
        ProtocolError,
        SdkTransportError,
        TransportError,
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
    ) as exc:
        io.stderr.write(f"ERROR: {exc}\n")
        return 1
    finally:
        if connection is not None:
            with contextlib.suppress(Exception):
                connection.close()


def main(
    argv: Sequence[str] | None = None,
    *,
    registry_factory: Callable[[], TransportRegistry] = load_default_transport_registry,
    clock: Callable[[], float] = time.monotonic,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Execute the ``tools.hitachi_flasher`` CLI and return a POSIX exit code."""
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr

    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.verbose:
        logging.basicConfig(
            level=logging.DEBUG,
            stream=err_stream,
            format="%(levelname)s %(name)s: %(message)s",
        )

    try:
        data_pack = _resolve_cli_data_pack(args.patch_pack)
    except (OSError, ValueError) as exc:
        err_stream.write(f"ERROR: {exc}\n")
        return 1
    rc, inputs = _preflight_local_inputs(args, err_stream, data_pack)
    if rc != 0:
        return rc

    sleep_fn: Callable[[float], None] = (lambda _s: None) if args.simulate else time.sleep
    io = _CliIO(
        stdout=out_stream,
        stderr=err_stream,
        clock=clock,
        sleep=sleep_fn,
        json_output=bool(args.json),
        progress_interval_s=float(args.progress_interval),
        data_pack=data_pack,
    )

    if args.command == "vqbh" and args.image is not None:
        try:
            return cmd_vqbh_local(Path(args.image), args.anchor, io)
        except (FlashProtocolError, OSError, ValueError) as exc:
            err_stream.write(f"ERROR: {exc}\n")
            return 1

    return _run_live(args, inputs, io, registry_factory)


__all__ = [
    "DEFAULT_BITRATE",
    "DEFAULT_PROGRESS_INTERVAL_S",
    "build_parser",
    "build_transport_config",
    "format_eta",
    "load_default_transport_registry",
    "main",
    "make_progress_reporter",
    "preflight_target_image",
]
