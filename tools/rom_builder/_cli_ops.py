"""Core subcommand handlers for ``python -m tools.rom_builder`` (unbundled)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from ._cli_common import (
    CliError,
    PackContext,
    build_image_manifest,
    emit_err,
    emit_json,
    emit_out,
    parse_features_arg,
    read_image_file,
    resolve_build_base,
)
from .allocator import (
    SH705X_RAM_MAX,
    SH705X_RAM_MIN,
    MemorySpace,
    MemoryWindow,
    carve_intervals,
)
from .builder import BuildPlan, BuildRequest, build_rom, plan_build
from .checksums import recalculate_checksum_layout
from .errors import RomBuilderError
from .patch_pack import extract_template_bundle
from .spec_loader import (
    build_layout_spec_from_patch_pack,
    make_checksum_recalculator,
    rollback_vqbh_with_spec,
)
from .verify import VerificationReport, VerifyMode, verify_rom_image
from .vqbh import vqbh_to_dict

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path


def _format_window_list(windows: Sequence[Any]) -> str:
    if not windows:
        return "none"
    return ", ".join(f"[0x{w.start:06X}..0x{w.end:06X})" for w in windows)


def _window_capacity(
    windows: Sequence[MemoryWindow],
    *,
    space: MemorySpace,
    flash_size: int | None = None,
    ram_bounds: tuple[int, int] = (SH705X_RAM_MIN, SH705X_RAM_MAX),
    reserved: Sequence[Any] = (),
) -> int:
    carved = carve_intervals(
        windows,
        space=space,
        flash_size=flash_size,
        ram_bounds=ram_bounds,
        reserved=reserved,
        allow_tail_windows=True,
    )
    return sum(iv.size for _name, iv in carved)


def _format_plan_dict(
    plan: BuildPlan,
    *,
    flash_capacity: int,
    ram_capacity: int,
    superseded_from: str | None,
) -> dict[str, Any]:
    flash_used = sum(w.size for w in plan.flash_plan.occupied_windows)
    ram_used = sum(w.size for w in plan.ram_plan.occupied_windows)
    mb = plan.mailbox_allocation
    return {
        "ok": True,
        "rom_id": plan.base_xmlid,
        "code_layout_id": plan.code_layout_id,
        "checksum_layout_id": plan.checksum_layout_id,
        "superseded_from": superseded_from,
        "features": list(plan.features),
        "has_mspe": plan.has_mspe,
        "rolled_back_from_vqbh": plan.rolled_back_from is not None,
        "requires_full_write": plan.requires_full_write,
        "cal_region_windows": [[w.start, w.end] for w in plan.cal_region_windows],
        "flash_budget": {
            "available_bytes": flash_capacity,
            "used_bytes": flash_used,
            "remaining_bytes": max(0, flash_capacity - flash_used),
            "windows": [[w.start, w.end] for w in plan.flash_plan.occupied_windows],
        },
        "ram_budget": {
            "available_bytes": ram_capacity,
            "used_bytes": ram_used,
            "remaining_bytes": max(0, ram_capacity - ram_used),
            "windows": [[w.start, w.end] for w in plan.ram_plan.occupied_windows],
            "lt_pool_ram_base": plan.header.lt_pool_ram_base,
            "lt_pool_size": plan.header.lt_pool_size,
        },
        "hcan1_mailboxes": {
            "tx_mailbox": mb.tx_mailbox if mb is not None else None,
            "rx_mailbox": mb.rx_mailbox if mb is not None else None,
            "base_can_id": plan.base_can_id,
            "uses_off_table_mb31_tx": mb.uses_off_table_mb31_tx if mb is not None else False,
            "journal_entries": len(plan.journal_entries),
        },
        "hook_count": len(plan.hooks_to_write),
        "sections": {s.section_id: {"base": s.flash_addr, "size": s.size} for s in plan.sections},
        "header_anchor_addr": plan.header_anchor_addr,
        "header_size": len(plan.header_bytes),
    }


def cmd_inspect(
    image_path: Path,
    ctx: PackContext,
    *,
    as_json: bool,
) -> int:
    """Identify ROM, status, VQBH v2 metadata, active features, windows, and write mode."""
    raw = read_image_file(image_path)
    report = verify_rom_image(
        raw,
        patch_pack=ctx.index_doc,
        shard_loader=ctx.load_shard,
        supersessions_doc=ctx.supersessions_doc,
        catalog=ctx.catalog,
        verify_rollback=False,
    )
    if as_json:
        payload = report.to_dict()
        payload["image_path"] = str(image_path)
        if report.classification is not None and report.classification.reject_reason is not None:
            payload["reject_reason"] = report.classification.reject_reason
        if report.classification is not None and report.classification.supersession is not None:
            payload["supersession"] = dict(report.classification.supersession)
        emit_json(payload)
        return 0

    cs_label = "VALID" if report.checksums and report.checksums.valid else "INVALID"
    feat_label = ", ".join(report.active_features) if report.active_features else "none"
    lines = [
        f"image:            {image_path}",
        f"status:           {report.status}",
        f"rom_id:           {report.rom_id or 'unknown'}"
        + (
            f" (embedded={report.embedded_rom_id})"
            if report.embedded_rom_id is not None and report.embedded_rom_id != report.rom_id
            else ""
        ),
        f"code_layout_id:   {report.code_layout_id or 'unknown'}",
        f"checksum_layout:  {report.checksum_layout_id or 'unknown'}",
        f"mcu:              {report.mcu or 'unknown'}",
        f"flash_size:       0x{report.flash_size:X} ({report.flash_size} B)",
        f"sha256:           {report.sha256}",
        f"checksums:        {cs_label}",
        f"write_mode:       {report.write_mode}"
        + (" (full write required)" if report.requires_full_write else ""),
        f"active_features:  {feat_label}",
    ]
    if report.vqbh is not None:
        hdr = report.vqbh
        lines.extend(
            [
                (
                    f"vqbh:             v{hdr.header_version} @ 0x{hdr.anchor_addr or 0:06X} "
                    f"({hdr.header_size} B, crc32=0x{hdr.header_crc32:08X}, "
                    f"pack={hdr.patch_pack_version or 'unspecified'})"
                ),
                f"vqbh_flash_wins:  {_format_window_list(hdr.flash_windows)}",
                f"vqbh_ram_wins:    {_format_window_list(hdr.ram_windows)}",
                (
                    f"vqbh_mailboxes:   tx={hdr.tx_mailbox} rx={hdr.rx_mailbox} "
                    f"base_can_id=0x{hdr.base_can_id:03X}"
                ),
                f"vqbh_sections:    {', '.join(s.section_id for s in hdr.sections) or 'none'}",
            ]
        )
    if report.cal_only_blocked_windows:
        lines.append(f"cal_blocked_wins: {_format_window_list(report.cal_only_blocked_windows)}")
    if report.classification is not None and report.classification.supersession is not None:
        sup = report.classification.supersession
        lines.append(
            f"supersession:     {sup.get('source_rom_id')} -> {sup.get('target_rom_id')} "
            f"({sup.get('kind')})"
        )
    if report.errors:
        lines.append("errors:")
        lines.extend(f"  - [{f.code}] {f.message}" for f in report.errors)
    if report.warnings:
        lines.append("warnings:")
        lines.extend(f"  - [{f.code}] {f.message}" for f in report.warnings)
    emit_out("\n".join(lines))
    return 0


def cmd_plan(  # noqa: PLR0913
    image_path: Path,
    ctx: PackContext,
    *,
    raw_features: Sequence[str],
    target_base: Path | None,
    base_can_id: int | None,
    lt_pool_size: int | None,
    enable_mspe: bool,
    preserve_existing: bool,
    as_json: bool,
) -> int:
    """Compute Flash/RAM budget, window placement, HCAN1 mailboxes, and conflicts."""
    raw = read_image_file(image_path)
    features = parse_features_arg(raw_features)
    base_bytes, _lid, spec, base_xmlid, superseded_from = resolve_build_base(
        raw, ctx, target_base_path=target_base
    )
    bundle = extract_template_bundle(ctx.index_doc)
    req = BuildRequest(
        features=features,
        base_xmlid=base_xmlid,
        patch_pack_version=ctx.pack_version,
        base_can_id=base_can_id,
        lt_pool_size=lt_pool_size,
        enable_mspe=enable_mspe,
        preserve_existing=preserve_existing,
    )
    try:
        plan = plan_build(base_bytes, spec, bundle, req)
    except RomBuilderError as err:
        if as_json:
            emit_json({"ok": False, "error": str(err), "code_layout_id": spec.code_layout_id})
        else:
            emit_err(f"PLAN status=CONFLICT layout={spec.code_layout_id} reason={err}")
        return 1

    flash_cap = _window_capacity(
        spec.flash_windows,
        space="flash",
        flash_size=spec.flash_size,
        reserved=spec.reserved_flash_ranges,
    )
    ram_cap = _window_capacity(spec.ram_windows, space="ram", ram_bounds=spec.ram_bounds)
    payload = _format_plan_dict(
        plan,
        flash_capacity=flash_cap,
        ram_capacity=ram_cap,
        superseded_from=superseded_from,
    )
    if as_json:
        emit_json(payload)
        return 0

    fb = payload["flash_budget"]
    rb = payload["ram_budget"]
    mb = payload["hcan1_mailboxes"]
    lines = [
        (
            f"PLAN status=OK rom={plan.base_xmlid} layout={plan.code_layout_id} "
            f"checksum_layout={plan.checksum_layout_id}"
        ),
        f"features:         {', '.join(plan.features)}" + (" (+mspe)" if plan.has_mspe else ""),
        (
            f"flash_budget:     {fb['used_bytes']} / {fb['available_bytes']} B used "
            f"({fb['remaining_bytes']} B free)"
        ),
        f"flash_windows:    {_format_window_list(plan.flash_plan.occupied_windows)}",
        (
            f"ram_budget:       {rb['used_bytes']} / {rb['available_bytes']} B used "
            f"({rb['remaining_bytes']} B free)"
        ),
        f"ram_windows:      {_format_window_list(plan.ram_plan.occupied_windows)}",
        (
            f"hcan1_mailboxes:  tx={mb['tx_mailbox']} rx={mb['rx_mailbox']} "
            f"base_can_id=0x{mb['base_can_id']:03X} off_table_mb31={mb['uses_off_table_mb31_tx']}"
        ),
        (
            f"hooks:            {payload['hook_count']} writes, "
            f"{mb['journal_entries']} journal entries"
        ),
        f"vqbh_anchor:      0x{plan.header_anchor_addr:06X} ({len(plan.header_bytes)} B)",
        "write_mode:       full (34 82 required)",
    ]
    if plan.cal_region_windows:
        lines.append(f"cal_blocked_wins: {_format_window_list(plan.cal_region_windows)}")
    if superseded_from is not None:
        lines.append(f"supersession:     {superseded_from} -> {plan.base_xmlid}")
    emit_out("\n".join(lines))
    return 0


def execute_modular_build(  # noqa: PLR0913
    raw: bytes,
    ctx: PackContext,
    *,
    features: tuple[str, ...],
    target_base: Path | None,
    base_can_id: int | None,
    lt_pool_size: int | None,
    enable_mspe: bool,
    preserve_existing: bool,
    reference_image: bytes | None = None,
    mode: VerifyMode = "auto",
) -> tuple[bytes, VerificationReport, bool, tuple[str, ...], str | None]:
    """Build a modular ROM in memory and verify it fail-closed with ``verify_rom_image``."""
    base_bytes, lid, spec, base_xmlid, superseded_from = resolve_build_base(
        raw, ctx, target_base_path=target_base
    )
    bundle = extract_template_bundle(ctx.index_doc)
    recalc = make_checksum_recalculator(ctx.index_doc["checksum_schemas"])
    req = BuildRequest(
        features=features,
        base_xmlid=base_xmlid,
        patch_pack_version=ctx.pack_version,
        base_can_id=base_can_id,
        lt_pool_size=lt_pool_size,
        enable_mspe=enable_mspe,
        preserve_existing=preserve_existing,
    )
    try:
        built = build_rom(base_bytes, spec, bundle, req, checksum_recalculator=recalc)
    except RomBuilderError as err:
        raise CliError(f"ROM build failed for {lid}: {err}") from err

    report = verify_rom_image(
        built.data,
        patch_pack=ctx.index_doc,
        shard_loader=ctx.load_shard,
        supersessions_doc=ctx.supersessions_doc,
        catalog=ctx.catalog,
        reference_image=reference_image,
        mode=mode,
        verify_rollback=True,
    )
    if not report.ok:
        reasons = "; ".join(f"[{f.code}] {f.message}" for f in report.errors)
        raise CliError(f"built ROM failed offline verification: {reasons}")
    return built.data, report, built.rolled_back, built.preserved_sections, superseded_from


def cmd_build(  # noqa: PLR0913
    image_path: Path,
    output_path: Path,
    ctx: PackContext,
    *,
    raw_features: Sequence[str],
    target_base: Path | None,
    base_can_id: int | None,
    lt_pool_size: int | None,
    enable_mspe: bool,
    preserve_existing: bool,
    write_manifest: bool,
    manifest_path: Path | None,
    as_json: bool,
) -> int:
    """Build modular VQBH v2 ROM stocklessly, verify it, and write image + manifest."""
    if output_path.resolve() == image_path.resolve():
        raise CliError("output path must not overwrite the input image")
    if target_base is not None and output_path.resolve() == target_base.resolve():
        raise CliError("output path must not overwrite --target-base")

    raw = read_image_file(image_path)
    features = parse_features_arg(raw_features)
    data, report, rolled_back, preserved, superseded_from = execute_modular_build(
        raw,
        ctx,
        features=features,
        target_base=target_base,
        base_can_id=base_can_id,
        lt_pool_size=lt_pool_size,
        enable_mspe=enable_mspe,
        preserve_existing=preserve_existing,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(data)

    manifest = build_image_manifest(
        image_name=output_path.name,
        report=report,
        patch_pack_version=ctx.pack_version,
        tool="tools.rom_builder build",
        rolled_back=rolled_back,
        preserved_sections=preserved,
        superseded_from=superseded_from,
    )
    actual_manifest_path: Path | None = None
    if write_manifest:
        actual_manifest_path = (
            manifest_path
            if manifest_path is not None
            else output_path.with_name(f"{output_path.name}.manifest.json")
        )
        actual_manifest_path.parent.mkdir(parents=True, exist_ok=True)
        actual_manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )

    if as_json:
        out_doc = dict(manifest)
        out_doc["output_path"] = str(output_path)
        if actual_manifest_path is not None:
            out_doc["manifest_path"] = str(actual_manifest_path)
        emit_json(out_doc)
        return 0

    emit_out(
        f"BUILD status=PASS rom={report.rom_id} layout={report.code_layout_id} "
        f"features={','.join(report.active_features)} write_mode={report.write_mode} "
        f"sha256={report.sha256} output={output_path}"
        + (f" manifest={actual_manifest_path}" if actual_manifest_path is not None else "")
    )
    return 0


def cmd_rollback(
    image_path: Path,
    output_path: Path,
    ctx: PackContext,
    *,
    as_json: bool,
) -> int:
    """Stocklessly roll back a VQBH v2 image to its calibrated stock base and recalc checksums."""
    if output_path.resolve() == image_path.resolve():
        raise CliError("output path must not overwrite the input image")
    raw = read_image_file(image_path)
    pre_report = verify_rom_image(
        raw,
        patch_pack=ctx.index_doc,
        shard_loader=ctx.load_shard,
        supersessions_doc=ctx.supersessions_doc,
        catalog=ctx.catalog,
        verify_rollback=False,
    )
    if pre_report.status != "vq_patched" or pre_report.vqbh is None:
        raise CliError(
            f"rollback requires a VQBH v2 patched image (detected status={pre_report.status})"
        )
    lid = pre_report.code_layout_id
    shard = ctx.load_shard(lid)
    spec = build_layout_spec_from_patch_pack(lid, ctx.index_doc, shard)
    try:
        rb = rollback_vqbh_with_spec(raw, spec, require_fingerprint=True)
        recalculated = recalculate_checksum_layout(
            rb.data, pre_report.checksum_layout_id, ctx.index_doc["checksum_schemas"]
        )
    except RomBuilderError as err:
        raise CliError(f"rollback failed: {err}") from err

    post_report = verify_rom_image(
        recalculated,
        patch_pack=ctx.index_doc,
        shard_loader=ctx.load_shard,
        supersessions_doc=ctx.supersessions_doc,
        catalog=ctx.catalog,
        verify_rollback=False,
    )
    if not post_report.ok or post_report.status not in ("stock", "calibrated"):
        reasons = "; ".join(f"[{f.code}] {f.message}" for f in post_report.errors)
        raise CliError(
            f"rolled-back image failed verification (status={post_report.status}): {reasons}"
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(recalculated)

    payload: dict[str, Any] = {
        "ok": True,
        "output_path": str(output_path),
        "rom_id": post_report.rom_id,
        "code_layout_id": post_report.code_layout_id,
        "checksum_layout_id": post_report.checksum_layout_id,
        "status": post_report.status,
        "sha256": post_report.sha256,
        "md5": post_report.md5,
        "restored_hooks": len(rb.restored_hook_addresses),
        "reverted_journal_entries": len(rb.reverted_journal_addresses),
        "erased_windows": [[w.start, w.end] for w in rb.erased_windows],
        "rolled_back_from": vqbh_to_dict(rb.header),
    }
    if as_json:
        emit_json(payload)
        return 0

    emit_out(
        f"ROLLBACK status=PASS rom={post_report.rom_id} layout={post_report.code_layout_id} "
        f"result={post_report.status} hooks={len(rb.restored_hook_addresses)} "
        f"journal={len(rb.reverted_journal_addresses)} sha256={post_report.sha256} "
        f"output={output_path}"
    )
    return 0


def cmd_check(  # noqa: PLR0913
    image_path: Path,
    ctx: PackContext,
    *,
    reference_path: Path | None,
    mode: VerifyMode,
    strict_stock_prefix: bool,
    as_json: bool,
) -> int:
    """Fast offline ROM image verification (~20-50 ms)."""
    raw = read_image_file(image_path)
    ref_raw = (
        read_image_file(reference_path, label="reference") if reference_path is not None else None
    )
    report = verify_rom_image(
        raw,
        patch_pack=ctx.index_doc,
        shard_loader=ctx.load_shard,
        supersessions_doc=ctx.supersessions_doc,
        catalog=ctx.catalog,
        reference_image=ref_raw,
        mode=mode,
        strict_stock_prefix=strict_stock_prefix,
        verify_rollback=True,
    )
    if as_json:
        payload = report.to_dict()
        payload["image_path"] = str(image_path)
        if reference_path is not None:
            payload["reference_path"] = str(reference_path)
        emit_json(payload)
        return 0 if report.ok else 1

    verdict = "PASS" if report.ok else "FAIL"
    emit_out(f"CHECK {report.summary()} sha256={report.sha256}")
    for finding in report.errors:
        emit_err(f"  ERROR [{finding.code}] {finding.message}")
    for finding in report.warnings:
        emit_out(f"  WARN  [{finding.code}] {finding.message}")
    return 0 if verdict == "PASS" else 1
