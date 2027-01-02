"""Unified developer CLI for stockless ROM inspection, building, verification, and devkits.

Entry point: ``python -m tools.rom_builder <command> ...``
Unbundled from ``nulz-plugin-vq.zip`` (pure Layer-0 stdlib).
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import TYPE_CHECKING, cast

from ._cli_common import (
    DEFAULT_PATCH_PACK_DIR,
    CliError,
    emit_err,
    emit_json,
    load_pack_context,
    parse_int_arg,
)
from ._cli_devkit import cmd_devkit_init, cmd_devkit_seal
from ._cli_ops import cmd_build, cmd_check, cmd_inspect, cmd_plan, cmd_rollback

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ._cli_common import PackContext
    from .verify import VerifyMode


def _add_shared_args(parser: argparse.ArgumentParser, *, is_subparser: bool) -> None:
    default_pp = argparse.SUPPRESS if is_subparser else DEFAULT_PATCH_PACK_DIR
    default_rd = argparse.SUPPRESS if is_subparser else None
    default_json = argparse.SUPPRESS if is_subparser else False
    parser.add_argument(
        "--patch-pack",
        type=Path,
        default=default_pp,
        help="Path to sharded patch-pack directory (default: defs/patch-pack).",
    )
    parser.add_argument(
        "--rom-defs",
        type=Path,
        default=default_rd,
        help="Optional defs/rom-defs directory or supersessions.romdef.json path.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=default_json,
        help="Emit structured JSON output.",
    )


def _add_build_option_args(
    parser: argparse.ArgumentParser,
    *,
    features_required: bool,
) -> None:
    parser.add_argument(
        "--features",
        action="append",
        required=features_required,
        default=None,
        help="Features to include (comma-separated or repeatable: map_switching, "
        "launch_control, can_telemetry, rotational_idle, live_tuning).",
    )
    parser.add_argument(
        "--target-base",
        type=Path,
        default=None,
        help="Target stock ROM for superseded ROM upgrade splicing.",
    )
    parser.add_argument(
        "--base-can-id",
        default=None,
        help="Override custom CAN telemetry / Live Tuning base CAN ID (e.g. 0x6F0).",
    )
    parser.add_argument(
        "--lt-pool-size",
        default=None,
        help="Override Live Tuning RAM pool size in bytes (4-byte aligned).",
    )
    parser.add_argument(
        "--no-mspe",
        action="store_true",
        help="Disable Map Switching EEPROM persistence (MSPE) when supported.",
    )
    parser.add_argument(
        "--no-preserve",
        action="store_true",
        help="Do not preserve existing VQBH data sections/maps when rebuilding.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.rom_builder",
        description=(
            "Stockless Hitachi SH7058/SH7059 ROM inspector, builder, verifier, and devkit CLI."
        ),
    )
    _add_shared_args(parser, is_subparser=False)
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect ROM identity, VQBH v2, and write mode.")
    p_inspect.add_argument("image", type=Path, help="Input ROM image (.bin).")
    _add_shared_args(p_inspect, is_subparser=True)

    p_plan = sub.add_parser("plan", help="Plan Flash/RAM budget, windows, and HCAN1 mailboxes.")
    p_plan.add_argument("image", type=Path, help="Input ROM image (.bin).")
    _add_build_option_args(p_plan, features_required=True)
    _add_shared_args(p_plan, is_subparser=True)

    p_build = sub.add_parser("build", help="Build a modular VQBH v2 ROM stocklessly.")
    p_build.add_argument("image", type=Path, help="Input ROM image (.bin).")
    p_build.add_argument("-o", "--output", type=Path, required=True, help="Output ROM path.")
    _add_build_option_args(p_build, features_required=True)
    p_build.add_argument("--no-manifest", action="store_true", help="Skip JSON manifest output.")
    p_build.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Custom output path for the JSON manifest.",
    )
    _add_shared_args(p_build, is_subparser=True)

    p_rollback = sub.add_parser("rollback", help="Roll back a VQBH v2 ROM to calibrated stock.")
    p_rollback.add_argument("image", type=Path, help="Input VQBH v2 ROM image (.bin).")
    p_rollback.add_argument("-o", "--output", type=Path, required=True, help="Output ROM path.")
    _add_shared_args(p_rollback, is_subparser=True)

    p_check = sub.add_parser("check", help="Fast offline ROM verification (~20-50 ms).")
    p_check.add_argument("image", type=Path, help="ROM image (.bin) to verify.")
    p_check.add_argument(
        "--reference",
        type=Path,
        default=None,
        help="Optional ECU reference backup ROM for mode/compatibility checks.",
    )
    p_check.add_argument(
        "--mode",
        choices=("auto", "cal_only", "full"),
        default="auto",
        help="Flash write mode compatibility check (default: auto).",
    )
    p_check.add_argument(
        "--strict-stock-prefix",
        action="store_true",
        help="Enforce strict build_stock_prefix SHA-256 check on SH7059 schemas.",
    )
    _add_shared_args(p_check, is_subparser=True)

    p_devkit = sub.add_parser("devkit", help="Assemble and seal bench/vehicle test devkits.")
    devkit_sub = p_devkit.add_subparsers(dest="devkit_command", required=True)

    p_dinit = devkit_sub.add_parser("init", help="Initialize a verified devkit directory.")
    p_dinit.add_argument("dir", type=Path, help="Target devkit directory.")
    src_grp = p_dinit.add_mutually_exclusive_group(required=True)
    src_grp.add_argument("--image", type=Path, default=None, help="Prebuilt target ROM (.bin).")
    src_grp.add_argument("--base", type=Path, default=None, help="Base ROM to build on the fly.")
    _add_build_option_args(p_dinit, features_required=False)
    p_dinit.add_argument("--name", default=None, help="Target firmware filename stem (no .bin).")
    p_dinit.add_argument(
        "--rollback",
        type=Path,
        action="append",
        default=[],
        help="Rollback ROM image to verify and copy into firmware/ (repeatable).",
    )
    p_dinit.add_argument(
        "--session",
        type=Path,
        action="append",
        default=[],
        help="Dashboard session JSON to validate and copy into dashboard/ (repeatable).",
    )
    p_dinit.add_argument(
        "--slot",
        action="append",
        default=[],
        help="Extra output subdirectory name to create under outputs/ (repeatable).",
    )
    p_dinit.add_argument(
        "--doc",
        type=Path,
        action="append",
        default=[],
        help="Optional document/guide file to copy into devkit root (repeatable).",
    )
    p_dinit.add_argument(
        "--extra-firmware",
        type=Path,
        action="append",
        default=[],
        help="Optional extra firmware file to copy into firmware/ (repeatable).",
    )
    p_dinit.add_argument(
        "--reference",
        type=Path,
        default=None,
        help="Optional ECU reference backup ROM for target verification.",
    )
    p_dinit.add_argument(
        "--mode",
        choices=("auto", "cal_only", "full"),
        default="auto",
        help="Flash write mode compatibility check for target image (default: auto).",
    )
    _add_shared_args(p_dinit, is_subparser=True)

    p_dseal = devkit_sub.add_parser("seal", help="Recompute SHA256SUMS.txt excluding outputs/.")
    p_dseal.add_argument("dir", type=Path, help="Existing devkit directory to seal.")
    _add_shared_args(p_dseal, is_subparser=True)
    return parser


def _parse_optional_build_ints(args: argparse.Namespace) -> tuple[int | None, int | None]:
    base_can_id = (
        parse_int_arg(args.base_can_id, name="--base-can-id")
        if args.base_can_id is not None
        else None
    )
    lt_pool_size = (
        parse_int_arg(args.lt_pool_size, name="--lt-pool-size")
        if args.lt_pool_size is not None
        else None
    )
    return base_can_id, lt_pool_size


def _dispatch_command(args: argparse.Namespace, *, as_json: bool) -> int:
    if args.command == "devkit" and args.devkit_command == "seal":
        return cmd_devkit_seal(args.dir, as_json=as_json)

    ctx = load_pack_context(args.patch_pack, rom_defs=args.rom_defs)
    if args.command == "inspect":
        return cmd_inspect(args.image, ctx, as_json=as_json)
    if args.command == "rollback":
        return cmd_rollback(args.image, args.output, ctx, as_json=as_json)
    if args.command == "check":
        return cmd_check(
            args.image,
            ctx,
            reference_path=args.reference,
            mode=cast("VerifyMode", args.mode),
            strict_stock_prefix=bool(args.strict_stock_prefix),
            as_json=as_json,
        )
    return _dispatch_build_command(args, ctx, as_json=as_json)


def _dispatch_build_command(
    args: argparse.Namespace,
    ctx: PackContext,
    *,
    as_json: bool,
) -> int:
    base_can_id, lt_pool_size = _parse_optional_build_ints(args)
    if args.command == "plan":
        return cmd_plan(
            args.image,
            ctx,
            raw_features=args.features,
            target_base=args.target_base,
            base_can_id=base_can_id,
            lt_pool_size=lt_pool_size,
            enable_mspe=not args.no_mspe,
            preserve_existing=not args.no_preserve,
            as_json=as_json,
        )
    if args.command == "build":
        return cmd_build(
            args.image,
            args.output,
            ctx,
            raw_features=args.features,
            target_base=args.target_base,
            base_can_id=base_can_id,
            lt_pool_size=lt_pool_size,
            enable_mspe=not args.no_mspe,
            preserve_existing=not args.no_preserve,
            write_manifest=not args.no_manifest,
            manifest_path=args.manifest,
            as_json=as_json,
        )
    if args.command == "devkit" and args.devkit_command == "init":
        return cmd_devkit_init(
            args.dir,
            ctx,
            image_path=args.image,
            base_path=args.base,
            raw_features=args.features,
            target_base=args.target_base,
            base_can_id=base_can_id,
            lt_pool_size=lt_pool_size,
            enable_mspe=not args.no_mspe,
            preserve_existing=not args.no_preserve,
            name=args.name,
            rollbacks=args.rollback,
            sessions=args.session,
            slots=args.slot,
            docs=args.doc,
            extra_firmware=args.extra_firmware,
            reference_path=args.reference,
            mode=cast("VerifyMode", args.mode),
            as_json=as_json,
        )
    raise CliError(f"unknown command: {args.command!r}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    as_json = bool(args.json)
    try:
        return _dispatch_command(args, as_json=as_json)
    except CliError as err:
        if as_json:
            emit_json({"ok": False, "error": str(err)})
        else:
            emit_err(f"ERROR: {err}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
