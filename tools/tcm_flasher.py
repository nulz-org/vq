"""CLI for Bosch GS19 MPC555 TCM (31000-JK04C / 31000-JK04D) validation, crypto, and flashing."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable

from tools.nulz_vq_plugin.checksums_bosch import (
    Mpc555ImageKind,
    recalculate_mpc555_image,
    validate_mpc555_image,
)
from tools.nulz_vq_plugin.tcm_flasher import BoschGs19TcmFlasher
from tools.nulz_vq_plugin.tcm_flasher_crypto import (
    derive_key_27_app_diag,
    derive_key_27_level1,
    derive_key_27_level2,
    feistel_decrypt_bytes,
    feistel_encrypt_bytes,
    sec27_level2_params,
    validate_mpc555_baudrate,
)
from tools.nulz_vq_plugin.tcm_flasher_sim import BoschGs19TcmSimulator
from tools.nulz_vq_plugin.tcm_flasher_types import (
    TcmFlasherConfig,
    TcmSecurityLevel,
    save_tcm_atomic_backup,
)

_KIND_CHOICES: tuple[str, ...] = ("auto", "full_448k", "non_bl_384k", "dac_64k")


def _parse_kind(raw: str) -> Mpc555ImageKind | None:
    if raw == "auto":
        return None
    return cast("Mpc555ImageKind", raw)


def _cmd_validate(args: argparse.Namespace) -> int:
    data = Path(args.image).read_bytes()
    val = validate_mpc555_image(data, expected_kind=_parse_kind(args.kind))
    if args.json:
        payload = {
            "ok": val.ok,
            "image_kind": val.image_kind,
            "base_address": f"0x{val.base_address:06X}",
            "size": val.size,
            "sha256": val.sha256,
            "tags": dict(val.tags),
            "sum16": {k: f"0x{v:04X}" for k, v in val.sum16.items()},
            "domains": [
                {
                    "key": d.key,
                    "kind": d.kind,
                    "field": f"0x{d.field:06X}",
                    "stored": f"0x{d.stored:04X}",
                    "calculated": f"0x{d.calculated:04X}",
                    "valid": d.valid,
                }
                for d in val.report.domains
            ],
            "errors": list(val.errors),
        }
        print(json.dumps(payload, indent=2))
        return 0 if val.ok else 1

    print(
        f"Status: {'OK' if val.ok else 'INVALID'}  "
        f"kind={val.image_kind or 'unknown'}  size={val.size} B  "
        f"base=0x{val.base_address:06X}  sha256={val.sha256[:16]}"
    )
    if val.tags:
        print("Tags:   " + ", ".join(f"{k}={v}" for k, v in val.tags.items()))
    if val.sum16:
        print("sum16:  " + ", ".join(f"{k}=0x{v:04X}" for k, v in val.sum16.items()))
    if val.errors:
        print("Errors:")
        for err in val.errors:
            print(f"  - {err}")
    return 0 if val.ok else 1


def _cmd_recalculate(args: argparse.Namespace) -> int:
    data = Path(args.input).read_bytes()
    updated = recalculate_mpc555_image(data, expected_kind=_parse_kind(args.kind))
    out_path, sha = save_tcm_atomic_backup(updated, args.output, overwrite=bool(args.force))
    val = validate_mpc555_image(updated, expected_kind=_parse_kind(args.kind))
    print(f"Wrote {out_path} ({len(updated)} B, sha256={sha[:16]})")
    print("sum16:  " + ", ".join(f"{k}=0x{v:04X}" for k, v in val.sum16.items()))
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    seed_int = int(args.seed, 16)
    level = str(args.level)
    if level == "level1":
        key = derive_key_27_level1(seed_int, extra=int(args.extra))
        print(
            f"seed=0x{seed_int:08X} level=27_09/0A "
            f"extra={int(args.extra)} key=0x{key.hex().upper()}"
        )
    elif level == "level2":
        idx, shifts = sec27_level2_params(seed_int)
        key = derive_key_27_level2(seed_int)
        print(
            f"seed=0x{seed_int:08X} level=27_01/02 poly_idx={idx} shifts={shifts} "
            f"key=0x{key.hex().upper()}"
        )
    else:
        key = derive_key_27_app_diag(seed_int)
        print(f"seed=0x{seed_int:08X} level=27_81/82 key=0x{key.hex().upper()}")
    return 0


def _cmd_feistel(args: argparse.Namespace) -> int:
    data = Path(args.input).read_bytes()
    out = feistel_encrypt_bytes(data) if args.mode == "encrypt" else feistel_decrypt_bytes(data)
    out_path, sha = save_tcm_atomic_backup(out, args.output, overwrite=bool(args.force))
    print(f"{args.mode}: wrote {out_path} ({len(out)} B, sha256={sha[:16]})")
    return 0


def _cmd_simulate(args: argparse.Namespace) -> int:
    baud = int(args.baud)
    validate_mpc555_baudrate(baud)
    stock = Path(args.stock_rom).read_bytes()
    sim = BoschGs19TcmSimulator(
        stock,
        in_bootloader=(args.action == "recover"),
        pcb_temp_c=float(args.pcb_temp_c),
        battery_voltage_v=float(args.vbat),
    )
    sim.erase_pending_polls = 1
    sim.sum16_pending_polls = 1
    fmt = 0x02 if args.format == "feistel" else 0x00
    sec_level = cast("TcmSecurityLevel", args.security)
    cfg = TcmFlasherConfig(
        read_baudrate=baud,
        write_baudrate=baud,
        data_format=fmt,
        security_level=sec_level,
        erase_poll_interval_s=0.0,
        sum16_poll_interval_s=0.0,
        handoff_delay_s=0.0,
        post_reset_delay_s=0.0,
        idle_before_init_s=0.0,
        post_baud_delay_s=0.0,
    )
    flasher = BoschGs19TcmFlasher(sim, config=cfg, sleep=lambda _s: None)
    if args.action == "read":
        dumped = flasher.read_flash(baudrate=baud)
        if args.output:
            out_path, sha = save_tcm_atomic_backup(dumped, args.output, overwrite=bool(args.force))
            print(f"Simulated read OK: {out_path} ({len(dumped)} B, sha256={sha[:16]})")
        else:
            print(f"Simulated read OK: {len(dumped)} B at {baud} bps")
        return 0

    if not args.target:
        print("--target is required for write-dac, write-full, and recover", file=sys.stderr)
        return 2
    target = Path(args.target).read_bytes()
    if args.action == "write-dac":
        rep = flasher.write_dac_calibration(
            target, backup_path=args.backup, overwrite_backup=bool(args.force)
        )
    elif args.action == "write-full":
        rep = flasher.write_full_non_bl(
            target, backup_path=args.backup, overwrite_backup=bool(args.force)
        )
    else:
        rep = flasher.recover_tcm(target)
    print(rep.detail)
    return 0 if rep.ok else 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Bosch GS19 MPC555 TCM (31000-JK04C / JK04D) offline validator and K-Line tool."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate 448 KiB / 384 KiB / 64 KiB MPC555 image.")
    p_val.add_argument("image", help="Path to TCM image binary.")
    p_val.add_argument("--kind", choices=_KIND_CHOICES, default="auto")
    p_val.add_argument("--json", action="store_true", help="Emit structured JSON report.")
    p_val.set_defaults(func=_cmd_validate)

    p_rec = sub.add_parser("recalculate", help="Recalculate descriptor and full-block CRC-16s.")
    p_rec.add_argument("input", help="Input TCM image binary.")
    p_rec.add_argument("--output", "-o", required=True, help="Output image path.")
    p_rec.add_argument("--kind", choices=_KIND_CHOICES, default="auto")
    p_rec.add_argument("--force", action="store_true", help="Overwrite existing output file.")
    p_rec.set_defaults(func=_cmd_recalculate)

    p_key = sub.add_parser("keygen", help="Compute SID 0x27 key from 32-bit hex seed.")
    p_key.add_argument("--seed", required=True, help="32-bit seed in hex (e.g. 0x12345678).")
    p_key.add_argument("--level", choices=("level1", "level2", "app"), default="level1")
    p_key.add_argument("--extra", type=int, default=0, help="Extra shift count for 27 09/0A.")
    p_key.set_defaults(func=_cmd_keygen)

    p_fei = sub.add_parser("feistel", help="Encrypt or decrypt 4-byte-aligned Feistel 0xB443F44C.")
    p_fei.add_argument("input", help="Input binary file (length multiple of 4).")
    p_fei.add_argument("--mode", choices=("encrypt", "decrypt"), required=True)
    p_fei.add_argument("--output", "-o", required=True, help="Output binary path.")
    p_fei.add_argument("--force", action="store_true", help="Overwrite existing output file.")
    p_fei.set_defaults(func=_cmd_feistel)

    p_sim = sub.add_parser(
        "simulate", help="Run simulated E2E K-Line operation against JK04C model."
    )
    p_sim.add_argument("action", choices=("read", "write-dac", "write-full", "recover"))
    p_sim.add_argument("--stock-rom", required=True, help="448 KiB stock ROM seeding simulator.")
    p_sim.add_argument("--target", help="Target image (64 KiB / 384 KiB / 448 KiB) for writes.")
    p_sim.add_argument("--output", "-o", help="Optional output path for simulated read.")
    p_sim.add_argument("--backup", help="Optional pre-write backup file path.")
    p_sim.add_argument("--baud", type=int, default=38_400, help="K-Line baud rate.")
    p_sim.add_argument("--format", choices=("plaintext", "feistel"), default="plaintext")
    p_sim.add_argument("--security", choices=("level1", "level2"), default="level1")
    p_sim.add_argument("--pcb-temp-c", type=float, default=35.0)
    p_sim.add_argument("--vbat", type=float, default=12.6)
    p_sim.add_argument("--force", action="store_true", help="Overwrite existing output/backup.")
    p_sim.set_defaults(func=_cmd_simulate)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    func = cast("Callable[[argparse.Namespace], int]", args.func)
    return int(func(args))


if __name__ == "__main__":
    raise SystemExit(main())
