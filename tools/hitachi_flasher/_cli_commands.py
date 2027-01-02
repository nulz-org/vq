"""Command handlers, image preflight hook, and output formatters for ``tools.hitachi_flasher``."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TextIO

from tools.nulz_vq_plugin.data_pack import VqDataPack, discover_default_data_pack
from tools.nulz_vq_plugin.dtc_catalog import dtc_descriptions_by_target
from tools.nulz_vq_plugin.flashers_hitachi_verify import (
    HitachiVerifyContext,
    make_hitachi_target_validator,
)
from tools.nulz_vq_plugin.protocols_ncs import NissanNcsSession

from ._cli_transport import make_progress_reporter
from .crypto import (
    KNOWN_ROM_SIZES,
    TAIL_MAGIC_FROM_END,
    extract_rom_security_params,
    has_valid_boot_header_flags,
    has_valid_tail_magic,
    verify_dual_sum16,
)
from .protocol import (
    EcuIdentity,
    FlashProtocolError,
    FlashSafetyViolationError,
    HitachiCanFlasher,
    WriteMode,
    save_atomic_backup,
    validate_cal_only_patch_windows,
    validate_write_image,
)
from .protocol_types import is_synthetic_donor_prefix, is_unqualified_1ux0e_image
from .vqbh_probe import default_vqbh_anchors_for_size, find_vqbh_in_image

if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable, Mapping, Sequence
    from pathlib import Path

    from nulz_studio_sdk import TransportConnection

    from tools.nulz_vq_plugin.flashers import HitachiCanFlashProvider

    from .protocol_types import ChecksumValidator

log = logging.getLogger("hitachi_flasher.cli")


@dataclass(frozen=True)
class _CliLocalInputs:
    target_bytes: bytes | None = None
    ref_bytes: bytes | None = None
    backup_path: Path | None = None
    output_path: Path | None = None


@dataclass(frozen=True)
class _CliIO:
    stdout: TextIO
    stderr: TextIO
    clock: Callable[[], float]
    sleep: Callable[[float], None]
    json_output: bool
    progress_interval_s: float
    data_pack: VqDataPack | None = None


def _validate_deferred_donor_image(
    raw: bytes,
    *,
    mode: WriteMode,
    extra_validator: ChecksumValidator | None,
    patch_windows: Sequence[tuple[int, int]] | None,
    vqbh_anchors: Sequence[int],
) -> tuple[str, int, int, int]:
    import hashlib  # noqa: PLC0415

    if len(raw) not in KNOWN_ROM_SIZES:
        allowed = ", ".join(f"0x{s:X}" for s in KNOWN_ROM_SIZES)
        raise FlashSafetyViolationError(
            f"unsupported ROM image size 0x{len(raw):X} (expected one of {allowed})"
        )
    if not has_valid_boot_header_flags(raw):
        raise FlashSafetyViolationError("ROM low-ROM boot header flags invalid")
    if not has_valid_tail_magic(raw):
        off = len(raw) - TAIL_MAGIC_FROM_END
        raise FlashSafetyViolationError(f"ROM tail magic NHU\\xF9 missing at 0x{off:06X}")
    if not verify_dual_sum16(raw).ok:
        raise FlashSafetyViolationError("ROM dual-SUM16 invalid")
    if is_unqualified_1ux0e_image(raw):
        raise FlashSafetyViolationError(
            "target 6GG* image carries synthetic/1UX0A low-ROM prefix for blank 23710-1UX0E "
            "hardware; flashing is blocked until a physical 23710-1UX0E full dump is verified"
        )
    if extra_validator is not None:
        extra_validator(raw)
    if mode == "cal_only":
        validate_cal_only_patch_windows(raw, patch_windows=patch_windows, vqbh_anchors=vqbh_anchors)
    key32, a_val, _c_fa, c_ners = extract_rom_security_params(raw)
    return hashlib.sha256(raw).hexdigest(), key32, a_val, c_ners


def _build_preflight_validator(  # noqa: PLR0913
    *,
    mode: WriteMode,
    reference_bytes: bytes | None,
    allow_deferred_donor_reference: bool,
    extra_validator: ChecksumValidator | None,
    data_pack: VqDataPack | None,
    patch_pack: Path | str | Mapping[str, Any] | None,
) -> ChecksumValidator | None:
    verify_validator: ChecksumValidator | None = None
    if patch_pack is not None:
        verify_validator = make_hitachi_target_validator(
            patch_pack=patch_pack,
            supersessions_doc=(data_pack.load_supersessions() if data_pack is not None else None),
            rom_defs_index=(data_pack.load_rom_defs_index() if data_pack is not None else None),
            reference_image=reference_bytes,
            mode=mode,
            allow_deferred_donor_reference=allow_deferred_donor_reference,
        )
    elif data_pack is not None:
        verify_validator = make_hitachi_target_validator(
            verify_ctx=HitachiVerifyContext(data_pack),
            reference_image=reference_bytes,
            mode=mode,
            allow_deferred_donor_reference=allow_deferred_donor_reference,
        )
    elif extra_validator is None:
        discovered = discover_data_pack_best_effort()
        if discovered is not None:
            verify_validator = make_hitachi_target_validator(
                verify_ctx=HitachiVerifyContext(discovered),
                reference_image=reference_bytes,
                mode=mode,
                allow_deferred_donor_reference=allow_deferred_donor_reference,
            )

    if verify_validator is None:
        return extra_validator
    if extra_validator is None:
        return verify_validator

    def _combined(raw: bytes) -> None:
        verify_validator(raw)
        extra_validator(raw)

    return _combined


def preflight_target_image(  # noqa: PLR0913
    target_bytes: bytes,
    *,
    mode: WriteMode,
    reference_bytes: bytes | None = None,
    patch_windows: Sequence[tuple[int, int]] | None = None,
    vqbh_anchors: Sequence[int] = (),
    allow_deferred_donor_reference: bool = False,
    extra_validator: ChecksumValidator | None = None,
    data_pack: VqDataPack | None = None,
    patch_pack: Path | str | Mapping[str, Any] | None = None,
) -> tuple[str, int, int, int]:
    """Run fail-closed local image preflight before opening a live write or recovery."""
    combined_validator = _build_preflight_validator(
        mode=mode,
        reference_bytes=reference_bytes,
        allow_deferred_donor_reference=allow_deferred_donor_reference,
        extra_validator=extra_validator,
        data_pack=data_pack,
        patch_pack=patch_pack,
    )
    if (
        allow_deferred_donor_reference
        and mode != "recovery"
        and reference_bytes is None
        and is_synthetic_donor_prefix(target_bytes)
        and not is_unqualified_1ux0e_image(target_bytes)
    ):
        return _validate_deferred_donor_image(
            target_bytes,
            mode=mode,
            extra_validator=combined_validator,
            patch_windows=patch_windows,
            vqbh_anchors=vqbh_anchors,
        )
    return validate_write_image(
        target_bytes,
        expected_size=None,
        mode=mode,
        reference_image=reference_bytes,
        extra_checksum_validator=combined_validator,
        patch_windows=patch_windows,
        vqbh_anchors=vqbh_anchors,
    )


def _collect_vqbh_anchors(
    rom_size: int,
    explicit_anchors: Sequence[int],
    data_pack: VqDataPack | None,
) -> tuple[int, ...]:
    pack_anchors = (
        (data_pack.vqbh_anchors_for_size(rom_size) or ())
        if data_pack is not None and rom_size > 0
        else ()
    )
    default_anchors = default_vqbh_anchors_for_size(rom_size) if rom_size > 0 else ()
    return tuple(dict.fromkeys((*explicit_anchors, *pack_anchors, *default_anchors)))


def discover_data_pack_best_effort() -> VqDataPack | None:
    """Discover the repository/bundled ``VqDataPack`` without failing if absent."""
    try:
        return discover_default_data_pack()
    except Exception as exc:  # noqa: BLE001
        log.debug("Default VqDataPack unavailable: %s", exc)
        return None


def _emit_output(io: _CliIO, payload: dict[str, Any], lines: Sequence[str]) -> None:
    if io.json_output:
        io.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        for line in lines:
            io.stdout.write(line + "\n")
    io.stdout.flush()


def _identity_to_dict(ident: EcuIdentity) -> dict[str, Any]:
    return {
        "part_number": ident.part_number,
        "rom_id": ident.rom_id,
        "cal_id": ident.cal_id,
        "hw_id": ident.hw_id,
        "mcu": ident.mcu,
        "rom_size": ident.rom_size,
        "in_bootloader": ident.in_bootloader,
        "battery_voltage_v": ident.battery_voltage_v,
        "engine_rpm": ident.engine_rpm,
        "key32_5fe0": f"0x{ident.key32_5fe0:08X}" if ident.key32_5fe0 is not None else None,
        "sec27_a_6f2e": f"0x{ident.sec27_a_6f2e:04X}" if ident.sec27_a_6f2e is not None else None,
        "sec27_c_fa": f"0x{ident.sec27_c_fa:04X}" if ident.sec27_c_fa is not None else None,
        "sec27_c_ners": (f"0x{ident.sec27_c_ners:04X}" if ident.sec27_c_ners is not None else None),
    }


def _cmd_identify(
    provider: HitachiCanFlashProvider,
    connection: TransportConnection,
    io: _CliIO,
) -> int:
    with provider.open_flasher(connection, operation="identify") as (flasher, _hf):
        ident = flasher.identify()
    payload = _identity_to_dict(ident)
    v_str = f"{ident.battery_voltage_v:.2f} V" if ident.battery_voltage_v is not None else "n/a"
    rpm_str = f"{ident.engine_rpm:.0f} RPM" if ident.engine_rpm is not None else "n/a"
    lines = [
        f"Part Number : {ident.part_number or '(unavailable)'}",
        f"ROM ID      : {ident.rom_id or '(unknown)'}",
        f"Cal ID      : {ident.cal_id or '(unavailable)'}",
        f"HW ID       : {ident.hw_id or '(unavailable)'}",
        f"MCU / Size  : {ident.mcu or '?'} (0x{ident.rom_size:X})",
        f"Bootloader  : {'YES (recovery required)' if ident.in_bootloader else 'no (application)'}",
        f"Battery     : {v_str}",
        f"Engine RPM  : {rpm_str}",
        f"key32@5FE0  : {payload['key32_5fe0'] or 'n/a'}",
        (
            f"sec27 a/c   : a={payload['sec27_a_6f2e'] or 'n/a'} "
            f"c_fa={payload['sec27_c_fa'] or 'n/a'} c_ners={payload['sec27_c_ners'] or 'n/a'}"
        ),
    ]
    _emit_output(io, payload, lines)
    return 0


def _cmd_read(
    provider: HitachiCanFlashProvider,
    connection: TransportConnection,
    args: argparse.Namespace,
    inputs: _CliLocalInputs,
    io: _CliIO,
) -> int:
    if inputs.output_path is None:
        raise ValueError("output path is required for read")
    with provider.open_flasher(connection, operation="read") as (flasher, _hf):
        progress = make_progress_reporter(
            "READ",
            interval_s=io.progress_interval_s,
            clock=io.clock,
            stream=io.stderr,
            get_voltage=lambda: flasher.last_battery_voltage_v,
        )
        data = flasher.read_rom(
            rom_size=args.rom_size,
            on_progress=progress,
            use_ram_kernel=not bool(args.legacy_read),
        )
        ident = flasher.last_identity
    out_path, sha = save_atomic_backup(data, inputs.output_path, overwrite=bool(args.overwrite))
    payload = {
        "ok": True,
        "output": str(out_path),
        "bytes": len(data),
        "sha256": sha,
        "rom_id": ident.rom_id if ident is not None else "",
    }
    _emit_output(io, payload, [f"Saved {len(data)} bytes to {out_path} (sha256={sha})"])
    return 0


def _preflight_live_ecu(
    flasher: HitachiCanFlasher,
    target_bytes: bytes,
    *,
    allow_bootloader: bool,
) -> EcuIdentity:
    """Enforce live KOEO, bootloader state, ROM size, and battery voltage before backup/write."""
    enforce_koeo = bool(flasher.config.check_engine_off)
    if enforce_koeo:
        flasher.check_engine_off(check_passive=True, query_sid22=False)
    ident = flasher.identify(abort_if_engine_running=enforce_koeo)
    if not allow_bootloader and ident.in_bootloader:
        raise FlashSafetyViolationError(
            "ECU is already in low-ROM bootloader mode (previous flash likely interrupted); "
            "use recover with a known-good backup image"
        )
    if ident.rom_size > 0 and len(target_bytes) != ident.rom_size:
        raise FlashSafetyViolationError(
            f"image size 0x{len(target_bytes):X} does not match expected ECU ROM size "
            f"0x{ident.rom_size:X}"
        )
    flasher.check_battery_voltage_for_write(ident.battery_voltage_v)
    return ident


def _write_dry_run(
    provider: HitachiCanFlashProvider,
    flasher: HitachiCanFlasher,
    args: argparse.Namespace,
    inputs: _CliLocalInputs,
    io: _CliIO,
) -> int:
    if inputs.target_bytes is None:
        raise FlashProtocolError("target image missing for write command")
    target_bytes = inputs.target_bytes
    ident = _preflight_live_ecu(flasher, target_bytes, allow_bootloader=False)
    plan = provider.prepare_write_plan(target_bytes, reference_image=inputs.ref_bytes)
    constraints = provider.evaluate_write_constraints(
        target_bytes, reference_image=inputs.ref_bytes
    )
    if args.cal_only:
        if constraints.requires_full_write:
            raise FlashSafetyViolationError(
                constraints.full_write_reason
                or "calibration-only mode (34 81) is forbidden for this image; "
                "full write (34 82) is required"
            )
        if inputs.ref_bytes is None:
            rep = provider.verify_target_image(target_bytes, mode="full")
            if rep is not None and (rep.status == "superseded" or rep.cal_only_blocked_windows):
                raise FlashSafetyViolationError(
                    "calibration-only mode (34 81) is forbidden for this image "
                    f"(status={rep.status}); full write (34 82) is required"
                )
        flasher.verify_live_cal_only_match(
            target_bytes,
            vqbh_anchors=plan.vqbh_anchors,
            legacy_probe_addrs=plan.legacy_probe_addrs,
        )
    mode = "cal_only" if args.cal_only else ("auto_cal_only" if args.auto_cal_only else "full")
    payload = {
        "ok": True,
        "dry_run": True,
        "mode": mode,
        "requires_full_write": constraints.requires_full_write,
        "image_bytes": len(target_bytes),
        "identity": _identity_to_dict(ident),
    }
    v_str = f" vbat={ident.battery_voltage_v:.2f}V" if ident.battery_voltage_v is not None else ""
    _emit_output(
        io,
        payload,
        [
            (
                f"DRY-RUN OK: rom_id={ident.rom_id or '?'} mcu={ident.mcu or '?'} "
                f"size=0x{len(target_bytes):X} mode={mode}{v_str}"
            )
        ],
    )
    return 0


def _report_to_payload(report: Any) -> dict[str, Any]:  # noqa: ANN401
    return {
        "ok": report.ok,
        "mode": report.mode,
        "bytes_written": report.bytes_written,
        "blocks_written": report.blocks_written,
        "block_retries": report.block_retries,
        "sha256": report.sha256,
        "verified_sum16": report.verified_sum16,
        "rebooted": report.rebooted,
        "detail": report.detail,
    }


def _cmd_write(
    provider: HitachiCanFlashProvider,
    connection: TransportConnection,
    args: argparse.Namespace,
    inputs: _CliLocalInputs,
    io: _CliIO,
) -> int:
    if inputs.target_bytes is None:
        raise FlashProtocolError("target image missing for write command")
    target_bytes = inputs.target_bytes
    with provider.open_flasher(connection, operation="write") as (flasher, _hf):
        if args.dry_run:
            return _write_dry_run(provider, flasher, args, inputs, io)

        ident = _preflight_live_ecu(flasher, target_bytes, allow_bootloader=False)

        def _get_v() -> float | None:
            val = flasher.last_battery_voltage_v
            return float(val) if isinstance(val, (int, float)) else None

        ecu_readback: bytes | None = None
        if not args.skip_backup or (args.cal_only and inputs.ref_bytes is None):
            ecu_readback = bytes(
                flasher.read_rom(
                    rom_size=ident.rom_size or len(target_bytes),
                    on_progress=make_progress_reporter(
                        "BACKUP",
                        interval_s=io.progress_interval_s,
                        clock=io.clock,
                        stream=io.stderr,
                        get_voltage=_get_v,
                    ),
                )
            )
            if inputs.backup_path is not None:
                bpath, bsha = save_atomic_backup(
                    ecu_readback,
                    inputs.backup_path,
                    overwrite=bool(args.overwrite_backup),
                )
                io.stderr.write(f"Backup saved to {bpath} (sha256={bsha})\n")
                io.stderr.flush()

        trusted_ref = ecu_readback
        local_ref = inputs.ref_bytes
        eff_ref = trusted_ref if trusted_ref is not None else local_ref
        verify_mode = "cal_only" if args.cal_only else ("auto" if args.auto_cal_only else "full")
        plan = provider.prepare_write_plan(
            target_bytes,
            reference_image=eff_ref,
            mode=verify_mode,
        )
        if args.cal_only:
            if eff_ref is None:
                raise FlashSafetyViolationError("calibration-only write requires a reference image")
            report = flasher.write_calibrations(
                target_bytes,
                reference_image=eff_ref,
                extra_checksum_validator=plan.extra_validator,
                patch_windows=plan.patch_windows or None,
                vqbh_anchors=plan.vqbh_anchors,
                legacy_probe_addrs=plan.legacy_probe_addrs,
                on_progress=make_progress_reporter(
                    "WRITE-CAL",
                    interval_s=io.progress_interval_s,
                    clock=io.clock,
                    stream=io.stderr,
                    get_voltage=_get_v,
                ),
            )
        elif args.auto_cal_only:
            report = flasher.write_rom(
                target_bytes,
                reference_image=trusted_ref,
                extra_checksum_validator=plan.extra_validator,
                auto_cal_only=True,
                baseline_image=None if trusted_ref is not None else local_ref,
                patch_windows=plan.patch_windows or None,
                vqbh_anchors=plan.vqbh_anchors,
                legacy_probe_addrs=plan.legacy_probe_addrs,
                on_progress=make_progress_reporter(
                    "WRITE",
                    interval_s=io.progress_interval_s,
                    clock=io.clock,
                    stream=io.stderr,
                    get_voltage=_get_v,
                ),
            )
        else:
            report = flasher.write_rom(
                target_bytes,
                reference_image=eff_ref,
                extra_checksum_validator=plan.extra_validator,
                auto_cal_only=False,
                patch_windows=plan.patch_windows or None,
                vqbh_anchors=plan.vqbh_anchors,
                legacy_probe_addrs=plan.legacy_probe_addrs,
                on_progress=make_progress_reporter(
                    "WRITE",
                    interval_s=io.progress_interval_s,
                    clock=io.clock,
                    stream=io.stderr,
                    get_voltage=_get_v,
                ),
            )
    _emit_output(io, _report_to_payload(report), [report.detail])
    return 0 if report.ok else 1


def _cmd_recover(
    provider: HitachiCanFlashProvider,
    connection: TransportConnection,
    args: argparse.Namespace,
    inputs: _CliLocalInputs,
    io: _CliIO,
) -> int:
    if inputs.target_bytes is None:
        raise FlashProtocolError("backup image missing for recover command")
    with provider.open_flasher(connection, operation="recover") as (flasher, _hf):
        if args.dry_run:
            ident = _preflight_live_ecu(flasher, inputs.target_bytes, allow_bootloader=True)
            payload = {
                "ok": True,
                "dry_run": True,
                "mode": "recovery",
                "image_bytes": len(inputs.target_bytes),
                "identity": _identity_to_dict(ident),
            }
            _emit_output(
                io,
                payload,
                [
                    (
                        f"DRY-RUN OK: recovery image {len(inputs.target_bytes)} B "
                        f"(in_bootloader={ident.in_bootloader})"
                    )
                ],
            )
            return 0
        plan = provider.prepare_write_plan(inputs.target_bytes, mode="recovery")
        report = flasher.recover_ecu(
            inputs.target_bytes,
            extra_checksum_validator=plan.extra_validator,
            on_progress=make_progress_reporter(
                "RECOVER",
                interval_s=io.progress_interval_s,
                clock=io.clock,
                stream=io.stderr,
                get_voltage=lambda: flasher.last_battery_voltage_v,
            ),
        )
    _emit_output(io, _report_to_payload(report), [report.detail])
    return 0 if report.ok else 1


def _load_ecm_dtc_descriptions(data_pack: VqDataPack | None) -> dict[str, str]:
    try:
        by_target = dtc_descriptions_by_target(data_pack)
    except Exception as exc:  # noqa: BLE001
        log.debug("DTC catalog unavailable: %s", exc)
        return {}
    return dict(by_target.get("nissan.vq.ecm", {}))


def _format_dtc_rows(entries: Sequence[Any], descriptions: dict[str, str]) -> list[dict[str, str]]:
    return [
        {
            "code": str(entry.code),
            "status": str(entry.status),
            "status_byte": f"0x{int(entry.status_byte):02X}",
            "description": descriptions.get(str(entry.code), ""),
        }
        for entry in entries
    ]


def _format_dtc_lines(rows: Sequence[dict[str, str]], *, cleared: bool) -> list[str]:
    if not rows:
        return ["DTCs cleared; no DTCs remaining." if cleared else "No DTCs stored."]
    header = (
        f"DTCs cleared; {len(rows)} DTC(s) still present:"
        if cleared
        else f"Found {len(rows)} DTC(s):"
    )
    items = [
        f"  {r['code']} [{r['status']}, {r['status_byte']}]"
        f"{(' - ' + r['description']) if r['description'] else ''}"
        for r in rows
    ]
    return [header, *items]


def _cmd_dtcs(
    connection: TransportConnection,
    args: argparse.Namespace,
    io: _CliIO,
) -> int:
    descriptions = _load_ecm_dtc_descriptions(io.data_pack)
    with NissanNcsSession(
        connection,
        tx_id=int(args.tx_id),
        rx_id=int(args.rx_id),
        clock=io.clock,
        sleep=io.sleep,
    ) as sess:
        if args.clear:
            sess.clear_dtcs()
        entries = sess.read_dtcs()
    rows = _format_dtc_rows(entries, descriptions)
    payload = {"ok": True, "cleared": bool(args.clear), "dtcs": rows}
    _emit_output(io, payload, _format_dtc_lines(rows, cleared=bool(args.clear)))
    return 0


def _format_vqbh_lines(anchor: int, hdr: dict[str, Any], *, source_label: str) -> list[str]:
    feats = ", ".join(hdr.get("features") or ()) or "(none)"
    fwins = ", ".join(
        f"[0x{int(w[0]):06X}..0x{int(w[1]):06X})" for w in (hdr.get("flash_windows") or ())
    )
    sections = hdr.get("sections") or {}
    sec_str = ", ".join(
        f"{name}@0x{int(meta['base']):06X}({int(meta['size'])}B)"
        for name, meta in sorted(sections.items())
    )
    return [
        f"Source      : {source_label}",
        (
            f"VQBH        : v{hdr.get('header_version')} @ 0x{anchor:06X} "
            f"({hdr.get('header_size')} B, crc32=0x{int(hdr.get('header_crc32', 0)):08X})"
        ),
        f"Layout      : code={hdr.get('code_layout_id')} checksum={hdr.get('checksum_layout_id')}",
        (
            f"Base / Pack : base={hdr.get('base_xmlid') or '(none)'} "
            f"pack={hdr.get('patch_pack_version') or '(none)'}"
        ),
        f"Features    : {feats}",
        f"Sections    : {sec_str or '(none)'}",
        f"Flash Wins  : {fwins or '(none)'}",
    ]


def cmd_vqbh_local(
    image_path: Path,
    explicit_anchors: Sequence[int],
    io: _CliIO,
) -> int:
    """Inspect a local ROM file for a ``VQBH`` build header."""
    raw = image_path.read_bytes()
    anchors = _collect_vqbh_anchors(len(raw), explicit_anchors, io.data_pack)
    found = find_vqbh_in_image(raw, anchors=anchors)
    checked = [f"0x{a:06X}" for a in anchors]
    if found is None:
        payload = {"found": False, "source": str(image_path), "checked_anchors": checked}
        _emit_output(
            io,
            payload,
            [f"No VQBH header found in {image_path} (checked {', '.join(checked) or 'none'})."],
        )
        return 0
    anchor, hdr = found
    payload = {"found": True, "source": str(image_path), "anchor": f"0x{anchor:06X}", "vqbh": hdr}
    _emit_output(io, payload, _format_vqbh_lines(anchor, hdr, source_label=str(image_path)))
    return 0


def _cmd_vqbh_live(
    provider: HitachiCanFlashProvider,
    connection: TransportConnection,
    explicit_anchors: Sequence[int],
    io: _CliIO,
) -> int:
    with provider.open_flasher(connection, operation="identify") as (flasher, _hf):
        ident = flasher.identify()
        if ident.in_bootloader:
            raise FlashSafetyViolationError(
                "ECU is in low-ROM bootloader mode; SID 0x23 VQBH read is unavailable."
            )
        anchors = _collect_vqbh_anchors(ident.rom_size, explicit_anchors, io.data_pack)
        found: tuple[int, dict[str, Any]] | None = None
        for anchor in anchors:
            parsed = flasher.read_vq_build_header(
                anchor,
                rom_size=ident.rom_size if ident.rom_size > 0 else None,
            )
            if parsed is not None:
                found = (anchor, parsed)
                break
    checked = [f"0x{a:06X}" for a in anchors]
    if found is None:
        payload = {
            "found": False,
            "rom_id": ident.rom_id,
            "rom_size": ident.rom_size,
            "checked_anchors": checked,
        }
        _emit_output(
            io,
            payload,
            [
                (
                    f"No VQBH header found on ECU {ident.rom_id or '?'} "
                    f"(checked {', '.join(checked) or 'none'})."
                )
            ],
        )
        return 0
    anchor, hdr = found
    payload = {
        "found": True,
        "rom_id": ident.rom_id,
        "rom_size": ident.rom_size,
        "anchor": f"0x{anchor:06X}",
        "vqbh": hdr,
    }
    _emit_output(
        io,
        payload,
        _format_vqbh_lines(anchor, hdr, source_label=f"live ECU ({ident.rom_id or '?'})"),
    )
    return 0


def dispatch_live_command(
    args: argparse.Namespace,
    provider: HitachiCanFlashProvider,
    connection: TransportConnection,
    inputs: _CliLocalInputs,
    io: _CliIO,
) -> int:
    """Dispatch an active live-transport CLI subcommand."""
    cmd = str(args.command)
    if cmd == "identify":
        return _cmd_identify(provider, connection, io)
    if cmd == "read":
        return _cmd_read(provider, connection, args, inputs, io)
    if cmd == "write":
        return _cmd_write(provider, connection, args, inputs, io)
    if cmd == "recover":
        return _cmd_recover(provider, connection, args, inputs, io)
    if cmd == "dtcs":
        return _cmd_dtcs(connection, args, io)
    if cmd == "vqbh":
        return _cmd_vqbh_live(provider, connection, args.anchor, io)
    raise ValueError(f"Unknown command: {cmd!r}")
