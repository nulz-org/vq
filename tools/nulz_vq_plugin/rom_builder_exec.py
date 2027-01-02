"""Build execution, error mapping, and target-base splicing for ``VqRomBuilderProvider``.

Toolkit-free, thread-safe helpers over Layer-0 ``vq_rom_builder`` and
``nulz_studio_sdk`` 1.6 models.
"""

from __future__ import annotations

import importlib
import re
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import (
    ChecksumDomainStatus,
    ChecksumReport,
    FlashWriteConstraints,
    ProtectedWriteWindow,
    RomBuilderBudgetError,
    RomBuilderCancelledError,
    RomBuilderChecksumError,
    RomBuilderDiagnostic,
    RomBuilderError,
    RomBuilderFeatureSelectionError,
    RomBuilderMailboxError,
    RomBuilderPlan,
    RomBuilderProgress,
    RomBuilderResult,
    RomBuilderRollbackError,
    RomBuilderSourceMismatchError,
    RomBuilderSupersededConfirmationError,
    RomBuilderTargetBaseImageError,
    RomBuilderUnsupportedImageError,
    RomImageResolution,
    RomSupersession,
)

from .rom_builder_budget import HITACHI_CAL_START, HITACHI_CODE_START, filter_dataclass_kwargs

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from types import ModuleType

    from nulz_studio_sdk import (
        ResourceBudgetSummary,
        RomBuilderCancelCheck,
        RomBuilderProgressCallback,
    )

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_FEATURE_SLUGS: Mapping[str, str] = {
    "map_switching": "ms",
    "launch_control": "lc",
    "can_telemetry": "ct",
    "rotational_idle": "ri",
    "live_tuning": "lt",
}

_ERROR_CODE_TO_EXC: Mapping[str, type[RomBuilderError]] = {
    "source_mismatch": RomBuilderSourceMismatchError,
    "unsupported_image": RomBuilderUnsupportedImageError,
    "unsupported_code": RomBuilderUnsupportedImageError,
    "unsupported_flash_size": RomBuilderUnsupportedImageError,
    "unknown_code_fingerprint": RomBuilderUnsupportedImageError,
    "unqualified_1ux0e_image": RomBuilderUnsupportedImageError,
    "unqualified_code_layout": RomBuilderUnsupportedImageError,
    "synthetic_donor_prefix": RomBuilderUnsupportedImageError,
    "legacy_non_vqbh_patched": RomBuilderUnsupportedImageError,
    "corrupt_vqbh": RomBuilderUnsupportedImageError,
    "corrupt_vq_build_header": RomBuilderUnsupportedImageError,
    "ambiguous_vq_build_header": RomBuilderUnsupportedImageError,
    "vqbh_anchor_mismatch": RomBuilderUnsupportedImageError,
    "vqbh_supersession_conflict": RomBuilderUnsupportedImageError,
    "vqbh_embedded_rom_id_layout_mismatch": RomBuilderUnsupportedImageError,
    "vqbh_checksum_layout_mismatch": RomBuilderUnsupportedImageError,
    "embedded_rom_id_layout_conflict": RomBuilderUnsupportedImageError,
    "ambiguous_patch_layout": RomBuilderUnsupportedImageError,
    "supersession_flash_size_mismatch": RomBuilderUnsupportedImageError,
    "supersession_missing_full_write_flag": RomBuilderUnsupportedImageError,
    "supersession_missing_bootloader": RomBuilderUnsupportedImageError,
    "supersession_key32_mismatch": RomBuilderUnsupportedImageError,
    "supersession_bootloader_sha256_mismatch": RomBuilderUnsupportedImageError,
    "supersession_unknown_target": RomBuilderUnsupportedImageError,
    "supersession_boot_sum16_mismatch": RomBuilderUnsupportedImageError,
    "supersession_invalid_boot_header_flags": RomBuilderUnsupportedImageError,
    "unsupported_supersession": RomBuilderUnsupportedImageError,
    "target_layout_not_ready": RomBuilderUnsupportedImageError,
    "deferred_layout": RomBuilderUnsupportedImageError,
    "layout_not_ready": RomBuilderUnsupportedImageError,
    "invalid_feature_selection": RomBuilderFeatureSelectionError,
    "budget_exceeded": RomBuilderBudgetError,
    "mailbox_unavailable": RomBuilderMailboxError,
    "rollback_failed": RomBuilderRollbackError,
    "invalid_target_base_image": RomBuilderTargetBaseImageError,
    "superseded_confirmation_required": RomBuilderSupersededConfirmationError,
    "checksum_failed": RomBuilderChecksumError,
}


_CACHED_VQ_ROM_BUILDER: ModuleType | None = None


def effective_lt_pool_plan_kwargs(
    plan_cls: type[Any],
    effective_features: Sequence[str],
    lt_pool_size: int,
) -> dict[str, Any]:
    """Build SDK 1.7 ``effective_feature_options`` kwargs when supported by ``plan_cls``."""
    if "live_tuning" not in effective_features or lt_pool_size <= 0:
        return {}
    return filter_dataclass_kwargs(
        plan_cls,
        {"effective_feature_options": {"live_tuning": {"lt_pool_size": int(lt_pool_size)}}},
    )


def lt_pool_bytes_from_budget(ram_budget: ResourceBudgetSummary | None) -> int:
    """Return total allocated ``live_tuning`` RAM pool bytes from a fitting RAM budget."""
    if ram_budget is None or not ram_budget.fits:
        return 0
    return sum(
        span.size
        for span in ram_budget.allocations
        if span.feature_id == "live_tuning" and span.kind == "pool"
    )


def build_write_constraints(
    *,
    action_kind: str,
    cal_region_windows: Sequence[Any] = (),
    source_cal_region_windows: Sequence[Any] = (),
    superseded_pair: tuple[str, str] | None = None,
) -> FlashWriteConstraints:
    """Build declarative SDK ``FlashWriteConstraints`` for a planned or built ROM."""
    blocked_intervals: list[tuple[int, int, str, str]] = [
        (
            win.start,
            win.end,
            win.label or "Patch calibration-region window",
            "Patch allocation occupies [0x008200..0x01FFFF); cal_only (34 81) is blocked.",
        )
        for win in cal_region_windows
    ]
    blocked_intervals.extend(
        (
            win.start,
            win.end,
            win.label or "Source patch calibration-region window",
            "Source image occupies [0x008200..0x01FFFF); cal_only (34 81) is blocked.",
        )
        for win in source_cal_region_windows
    )

    dedup: dict[tuple[int, int], ProtectedWriteWindow] = {}
    for start, end, label, reason in sorted(blocked_intervals):
        if start < HITACHI_CODE_START and end > HITACHI_CAL_START:
            dedup.setdefault(
                (start, end),
                ProtectedWriteWindow(start=start, end=end, label=label, reason=reason),
            )
    blocked = tuple(dedup.values())

    if superseded_pair is not None:
        src, dst = superseded_pair
        reason = (
            f"Superseded ROM upgrade ({src} -> {dst}) replaces code >= 0x020000; "
            "Full Write (34 82) is required."
        )
        return FlashWriteConstraints(
            requires_full_write=True,
            full_write_reason=reason,
            cal_only_blocked_windows=blocked,
            flash_command_hint="Full Write (34 82)",
        )
    if action_kind == "noop":
        return FlashWriteConstraints(
            requires_full_write=False,
            full_write_reason="",
            cal_only_blocked_windows=(),
            flash_command_hint="",
        )
    if blocked:
        reason = (
            "Patch allocation occupies calibration region [0x008200..0x01FFFF); "
            "Full Write (34 82) is required (cal_only 34 81 blocked)."
        )
    elif action_kind == "rollback_to_stock":
        reason = (
            "Rolling back patches modifies code region >= 0x020000; Full Write (34 82) required."
        )
    else:
        reason = (
            "Modular patch build modifies code region >= 0x020000; Full Write (34 82) required."
        )
    return FlashWriteConstraints(
        requires_full_write=True,
        full_write_reason=reason,
        cal_only_blocked_windows=blocked,
        flash_command_hint="Full Write (34 82)",
    )


def build_checksum_report_from_schema(
    image: bytes,
    checksum_layout_id: str,
    schema: Mapping[str, Any],
    vqrb: Any,  # noqa: ANN401
) -> ChecksumReport:
    """Build an SDK ``ChecksumReport`` using Layer-0 Hitachi checksum verification."""
    ver = vqrb.verify_hitachi_checksums(image, schema, strict_stock_prefix=False)
    sum16_by_key = {str(d["key"]): d for d in schema["sum16"]}
    rt32_by_key = {str(d["key"]): d for d in schema["runtime32"]}
    statuses: list[ChecksumDomainStatus] = []
    for dom in ver.domains:
        if dom.kind == "sum16":
            raw_d = sum16_by_key[dom.key]
            statuses.append(
                ChecksumDomainStatus(
                    key=dom.key,
                    kind="sum16",
                    field=int(raw_d["field"]),
                    stored=int(dom.stored),
                    calculated=int(dom.expected),
                    retained=dom.retained,
                )
            )
        else:
            raw_d = rt32_by_key[dom.key]
            sxor, ssum = dom.stored
            exor, esum = dom.expected
            statuses.append(
                ChecksumDomainStatus(
                    key=f"{dom.key}_sum",
                    kind="runtime32_sum",
                    field=int(raw_d["sum_field"]),
                    stored=int(ssum),
                    calculated=int(esum),
                )
            )
            statuses.append(
                ChecksumDomainStatus(
                    key=f"{dom.key}_xor",
                    kind="runtime32_xor",
                    field=int(raw_d["xor_field"]),
                    stored=int(sxor),
                    calculated=int(exor),
                )
            )
    return ChecksumReport(
        layout_key=checksum_layout_id,
        domains=tuple(statuses),
        provider_id="hitachi-sh705x",
    )


def import_vq_rom_builder() -> ModuleType:
    """Import ``vq_rom_builder`` from bundle or repo without forbidden static imports."""
    global _CACHED_VQ_ROM_BUILDER  # noqa: PLW0603
    if _CACHED_VQ_ROM_BUILDER is not None:
        return _CACHED_VQ_ROM_BUILDER
    candidates: list[str] = []
    if __package__ is not None and __package__:
        candidates.append(f"{__package__}.vq_rom_builder")
    candidates.extend(("vq_rom_builder", "tools.rom_builder"))
    last_err: Exception | None = None
    for name in candidates:
        try:
            mod = importlib.import_module(name)
        except ImportError as exc:
            last_err = exc
        else:
            _CACHED_VQ_ROM_BUILDER = mod
            return mod
    raise ImportError("vq_rom_builder module not found") from last_err


def sdk_supersession_from_rule(rule: Any) -> RomSupersession:  # noqa: ANN401
    """Convert a Layer-0 ``SupersessionRule`` into an SDK ``RomSupersession``."""
    return RomSupersession(
        source=rule.source,
        target=rule.target,
        kind=rule.kind,
        mcu=rule.mcu,
        flash_size=rule.flash_size,
        splice_offset=rule.splice_offset,
        bootloader_hash_start=rule.bootloader_hash_start,
        bootloader_hash_end=rule.bootloader_hash_end,
        required_key32=rule.required_key32,
        allowed_bootloader_sha256=rule.allowed_bootloader_sha256,
        requires_full_write=rule.requires_full_write,
        trim_scope=rule.trim_scope,
        tcm_pairing_note=rule.tcm_pairing_note,
        evidence=rule.evidence,
    )


def format_suggested_filename(
    *,
    rom_id: str,
    action_kind: str,
    effective_features: tuple[str, ...],
    target_rom_id: str = "",
) -> str:
    """Build a sanitized bare filename for ``RomBuilderResult.suggested_filename``."""
    safe_rom = _SAFE_FILENAME_RE.sub("_", rom_id or "vq_rom").strip("._") or "vq_rom"
    if action_kind == "rollback_to_stock":
        return f"{safe_rom}_stock.bin"
    if action_kind == "noop":
        return f"{safe_rom}.bin"
    slug = "_".join(_FEATURE_SLUGS.get(fid, fid) for fid in effective_features)
    if action_kind == "superseded_upgrade":
        safe_tgt = _SAFE_FILENAME_RE.sub("_", target_rom_id or "target").strip("._") or "target"
        suffix = f"_{slug}" if slug else "_factory"
        return f"{safe_rom}_to_{safe_tgt}{suffix}.bin"
    return f"{safe_rom}_{slug or 'custom'}.bin"


def _check_target_base_checksum(
    target_raw: bytes,
    sup: RomSupersession,
    target_spec: Any,  # noqa: ANN401
    checksum_schemas: Mapping[str, Any],
    vqrb: ModuleType,
) -> str:
    if target_spec.fingerprint_spec is None or target_spec.code_fingerprint_sha256 is None:
        return f"Target layout '{target_spec.code_layout_id}' lacks code fingerprint."
    cs_id = target_spec.checksum_layout_by_rom.get(
        sup.target.upper(), target_spec.checksum_layout_id
    )
    schema = checksum_schemas.get(cs_id)
    if schema is None:
        return f"Target base checksum schema '{cs_id}' is unavailable."
    cs_res = vqrb.verify_hitachi_checksums(target_raw, schema, strict_stock_prefix=False)
    if not cs_res.valid:
        bad = ", ".join(d.key for d in cs_res.domains if not d.valid) or "unknown"
        return f"Target base image failed Hitachi checksum verification ({bad})."
    return ""


def _check_target_base_header(
    target_raw: bytes,
    sup: RomSupersession,
    target_spec: Any,  # noqa: ANN401
    checksum_schemas: Mapping[str, Any],
    vqrb: ModuleType,
) -> str:
    if len(target_raw) != sup.flash_size:
        return f"Target base size {len(target_raw):#x} != expected {sup.flash_size:#x}."
    if vqrb.is_unqualified_1ux0e_image(target_raw):
        return "Target base image is an unqualified 1UX0E (6gg0c) image."
    try:
        existing_vqbh = vqrb.parse_vqbh(target_raw, target_spec.header_anchor_addr)
    except vqrb.RomBuilderError as err:
        return f"Target base image carries corrupt VQBH header: {err}"
    if existing_vqbh is not None:
        return "Target base image must be an unpatched stock ROM (VQBH header found)."
    emb = vqrb.extract_embedded_rom_id(target_raw)
    if (emb or "").upper() != sup.target.upper():
        return f"Target base ROM ID {emb!r} does not match expected {sup.target!r}."
    return _check_target_base_checksum(target_raw, sup, target_spec, checksum_schemas, vqrb)


def validate_and_splice_target_base(  # noqa: PLR0913
    source_raw: bytes,
    target_raw: bytes,
    *,
    sup: RomSupersession,
    target_spec: Any,  # noqa: ANN401
    checksum_schemas: Mapping[str, Any],
    vqrb: ModuleType,
) -> tuple[bytes | None, str]:
    """Cryptographically validate ``target_base_image`` and splice vehicle low-ROM."""
    err = _check_target_base_header(target_raw, sup, target_spec, checksum_schemas, vqrb)
    if err:
        return None, err
    spliced = source_raw[: sup.splice_offset] + target_raw[sup.splice_offset :]
    if vqrb.is_synthetic_donor_prefix(spliced):
        return None, "Spliced vehicle low-ROM carries a synthetic donor prefix (.dat)."
    actual_fp = vqrb.compute_code_fingerprint(spliced, target_spec.fingerprint_spec)
    if actual_fp != target_spec.code_fingerprint_sha256:
        return (
            None,
            (
                f"Target base code_fingerprint_sha256 mismatch ({actual_fp[:12]} != "
                f"{target_spec.code_fingerprint_sha256[:12]})."
            ),
        )
    if not vqrb.has_valid_boot_header_flags(spliced):
        return None, "Spliced vehicle low-ROM bootloader failed boot header flags validation."
    return spliced, ""


def verify_source_checksums(  # noqa: PLR0913
    image: bytes,
    checksum_layout_id: str,
    index_doc: Mapping[str, Any],
    vqrb: ModuleType,
    diags: list[RomBuilderDiagnostic],
    *,
    full: bool,
) -> None:
    """Append a ``checksum_failed`` error if full (noop) or protected ``< 0x8200`` domains fail."""
    schema = index_doc["checksum_schemas"].get(checksum_layout_id)
    if schema is None:
        diags.append(
            RomBuilderDiagnostic(
                code="checksum_failed",
                severity="error",
                message=f"Unknown checksum schema '{checksum_layout_id}'.",
            )
        )
        return
    if full:
        cs_ver = vqrb.verify_hitachi_checksums(image, schema, strict_stock_prefix=False)
        if not cs_ver.valid:
            bad = ", ".join(d.key for d in cs_ver.domains if not d.valid) or "unknown"
            diags.append(
                RomBuilderDiagnostic(
                    code="checksum_failed",
                    severity="error",
                    message=f"Source image failed Hitachi checksum verification ({bad}).",
                )
            )
        return
    failed = [d.key for d in vqrb.verify_protected_checksum_domains(image, schema) if not d.valid]
    if failed:
        bad = ", ".join(failed)
        diags.append(
            RomBuilderDiagnostic(
                code="checksum_failed",
                severity="error",
                message=(
                    f"Source image has corrupted protected low-ROM checksum domain(s) ({bad}) "
                    "below 0x8200 that cannot be recalculated."
                ),
            )
        )


def raise_for_invalid_plan(sdk_plan: RomBuilderPlan) -> None:
    """Raise the exact typed ``RomBuilderError`` subclass for an invalid plan."""
    if sdk_plan.requires_target_base_image:
        err_msg = next(
            (d.message for d in sdk_plan.diagnostics if d.code == "invalid_target_base_image"),
            "A cryptographically verified target_base_image is required for superseded upgrade.",
        )
        raise RomBuilderTargetBaseImageError(err_msg)
    if sdk_plan.requires_superseded_confirmation:
        raise RomBuilderSupersededConfirmationError(
            "Superseded ROM upgrade requires explicit confirm_superseded=True."
        )
    first_err = sdk_plan.errors[0] if sdk_plan.errors else None
    code = first_err.code if first_err is not None else "internal_error"
    msg = first_err.message if first_err is not None else "ROM build plan is invalid."
    exc_cls = _ERROR_CODE_TO_EXC.get(code)
    if exc_cls is None and sdk_plan.details.get("inspection_supported") is False:
        exc_cls = RomBuilderUnsupportedImageError
    raise (exc_cls or RomBuilderError)(msg)


def _run_l0_build_and_update_manifest(  # noqa: PLR0913
    *,
    stock_base: bytes,
    spec: Any,  # noqa: ANN401
    bundle: Any,  # noqa: ANN401
    build_req: Any,  # noqa: ANN401
    recalc: Any,  # noqa: ANN401
    vqrb: ModuleType,
    manifest: dict[str, Any],
) -> bytes:
    try:
        built = vqrb.build_rom(stock_base, spec, bundle, build_req, checksum_recalculator=recalc)
    except vqrb.RollbackError as err:
        raise RomBuilderRollbackError(str(err)) from err
    except vqrb.AllocationError as err:
        raise RomBuilderBudgetError(str(err)) from err
    except vqrb.MailboxAllocationError as err:
        raise RomBuilderMailboxError(str(err)) from err
    except vqrb.BuildPlanError as err:
        if "checksum" in str(err).lower():
            raise RomBuilderChecksumError(str(err)) from err
        raise RomBuilderError(str(err)) from err
    manifest.update(
        {
            "base_xmlid": built.plan.base_xmlid,
            "base_can_id": built.plan.base_can_id,
            "has_mspe": built.plan.has_mspe,
            "tx_mailbox": built.header.tx_mailbox,
            "rx_mailbox": built.header.rx_mailbox,
            "lt_pool_ram_base": built.header.lt_pool_ram_base,
            "lt_pool_size": built.header.lt_pool_size,
            "header_anchor_addr": built.plan.header_anchor_addr,
            "sections": {
                s.section_id: {"base": s.flash_addr, "size": s.size} for s in built.header.sections
            },
            "cal_region_windows": [[w.start, w.end] for w in built.plan.cal_region_windows],
        }
    )
    return bytes(built.data)


def execute_layout_build(  # noqa: PLR0913
    *,
    provider_id: str,
    raw: bytes,
    sdk_plan: RomBuilderPlan,
    ctx: Mapping[str, Any],
    vqrb: ModuleType,
    resolve_output: Callable[[bytes], RomImageResolution | None],
    on_progress: RomBuilderProgressCallback | None,
    is_cancelled: RomBuilderCancelCheck | None,
) -> RomBuilderResult:
    """Execute a validated build plan, recalculate checksums, and return ``RomBuilderResult``."""

    def _check_cancel() -> None:
        if is_cancelled is not None and is_cancelled():
            raise RomBuilderCancelledError

    def _emit(stage: str, fraction: float, message: str, step: int, total: int = 5) -> None:
        if on_progress is not None:
            on_progress(
                RomBuilderProgress(
                    stage=stage,
                    fraction=fraction,
                    message=message,
                    step_index=step,
                    step_total=total,
                )
            )

    _check_cancel()
    insp = ctx["inspection"]
    spec, bundle, index_doc = ctx["spec"], ctx["bundle"], ctx["index_doc"]
    stock_base = bytes(ctx["stock_base"])
    build_req, l0_plan = ctx["build_request"], ctx["layer0_plan"]
    cs_schemas = index_doc["checksum_schemas"]
    recalc = vqrb.make_checksum_recalculator(cs_schemas)
    cs_layout_id = l0_plan.checksum_layout_id if l0_plan is not None else insp.checksum_layout_id
    manifest: dict[str, Any] = {
        "code_layout_id": insp.code_layout_id,
        "checksum_layout_id": cs_layout_id,
        "patch_pack_version": str(index_doc["pack_version"]),
        "action_kind": sdk_plan.action_kind,
        "features": list(sdk_plan.effective_features),
    }

    _emit("compose", 0.45, "Composing ROM image...", 1)
    if sdk_plan.action_kind == "noop":
        final_bytes = raw
    elif build_req is None:
        _check_cancel()
        _emit("checksums", 0.75, "Recalculating Hitachi checksums...", 2)
        try:
            final_bytes = recalc(stock_base, cs_layout_id)
        except Exception as err:
            raise RomBuilderChecksumError(f"Checksum recalculation failed: {err}") from err
    else:
        _check_cancel()
        final_bytes = _run_l0_build_and_update_manifest(
            stock_base=stock_base,
            spec=spec,
            bundle=bundle,
            build_req=build_req,
            recalc=recalc,
            vqrb=vqrb,
            manifest=manifest,
        )

    _check_cancel()
    _emit("verify", 0.85, "Verifying Hitachi checksums and resolving output...", 3)
    schema = cs_schemas.get(cs_layout_id)
    if schema is None:
        raise RomBuilderChecksumError(f"Unknown checksum schema '{cs_layout_id}'.")
    cs_report = build_checksum_report_from_schema(final_bytes, cs_layout_id, schema, vqrb)
    if not cs_report.valid:
        raise RomBuilderChecksumError(
            f"Output ROM failed Hitachi checksum verification for '{cs_layout_id}'."
        )

    out_resolution = resolve_output(final_bytes)
    suggested = format_suggested_filename(
        rom_id=insp.rom_id,
        action_kind=sdk_plan.action_kind,
        effective_features=sdk_plan.effective_features,
        target_rom_id=insp.supersession.target if insp.supersession is not None else "",
    )
    _check_cancel()
    _emit("complete", 1.0, "ROM build complete.", 4)
    non_err_diags = tuple(d for d in sdk_plan.diagnostics if d.severity != "error")
    return RomBuilderResult(
        provider_id=provider_id,
        rom_bytes=final_bytes,
        action_kind=sdk_plan.action_kind,
        effective_features=sdk_plan.effective_features,
        checksum_report=cs_report,
        resolution=out_resolution,
        write_constraints=sdk_plan.write_constraints,
        flash_budget=sdk_plan.flash_budget,
        ram_budget=sdk_plan.ram_budget,
        suggested_filename=suggested,
        manifest=manifest,
        diagnostics=non_err_diags,
    )
