"""Planning and option validation helpers for ``VqRomBuilderProvider``.

Toolkit-free, thread-safe helpers over Layer-0 ``vq_rom_builder`` and
``nulz_studio_sdk`` 1.6+ models (with optional SDK 1.7 fields when available).
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import (
    RomBuilderDiagnostic,
    RomBuilderInspection,
    RomBuilderPlan,
    RomBuilderRequest,
)

from .rom_builder_budget import (
    HITACHI_CODE_START,
    VQBH_SLOT_SIZE,
    build_budget_summary_from_plan,
    build_empty_budget_summary,
    collect_effective_groups,
    compute_feature_fit_hints,
    diagnose_failed_budget,
    fallback_ram_groups_for_budget,
)
from .rom_builder_exec import (
    build_write_constraints,
    effective_lt_pool_plan_kwargs,
    lt_pool_bytes_from_budget,
    validate_and_splice_target_base,
    verify_source_checksums,
)

if TYPE_CHECKING:
    from collections.abc import Mapping
    from types import ModuleType

    from nulz_studio_sdk import MemoryWindowSpec


def _err_diag(code: str, message: str, feature_id: str | None = None) -> RomBuilderDiagnostic:
    return RomBuilderDiagnostic(code=code, severity="error", message=message, feature_id=feature_id)


def _extract_can_id_option(
    request: RomBuilderRequest,
    effective_features: tuple[str, ...],
    diags: list[RomBuilderDiagnostic],
) -> int | None:
    if "can_telemetry" in effective_features:
        owner = "can_telemetry"
    elif "live_tuning" in effective_features:
        owner = "live_tuning"
    else:
        return None
    raw_cid = (request.feature_options.get(owner) or {}).get("base_can_id")
    if raw_cid is None:
        return None
    if type(raw_cid) is not int or not (0x001 <= raw_cid <= 0x6F0):
        diags.append(
            _err_diag(
                "invalid_feature_selection",
                "Option 'base_can_id' must be an integer in 0x001..0x6F0.",
                owner,
            )
        )
        return None
    return raw_cid


def _extract_lt_pool_option(
    request: RomBuilderRequest,
    effective_features: tuple[str, ...],
    diags: list[RomBuilderDiagnostic],
) -> int | None:
    if "live_tuning" not in effective_features:
        return None
    raw_pool = (request.feature_options.get("live_tuning") or {}).get("lt_pool_size")
    if raw_pool is None:
        return None
    if (
        type(raw_pool) is not int
        or raw_pool < 0
        or (raw_pool > 0 and (not (256 <= raw_pool <= 32768) or raw_pool % 64 != 0))
    ):
        diags.append(
            _err_diag(
                "invalid_feature_selection",
                "Option 'lt_pool_size' must be None, 0 (Auto), or a 64-byte aligned integer "
                "in 256..32768.",
                "live_tuning",
            )
        )
        return None
    return raw_pool if raw_pool > 0 else None


def extract_request_options(
    request: RomBuilderRequest,
    effective_features: tuple[str, ...],
    spec: Any,  # noqa: ANN401
) -> tuple[bool, int | None, int | None, list[RomBuilderDiagnostic]]:
    """Extract and validate per-feature options from ``RomBuilderRequest``."""
    diags: list[RomBuilderDiagnostic] = []
    enable_mspe = bool(spec.supports_mspe)
    ms_opts = request.feature_options.get("map_switching") or {}
    if "map_switching" in effective_features and "enable_mspe" in ms_opts:
        raw_mspe = ms_opts["enable_mspe"]
        if type(raw_mspe) is not bool:
            diags.append(
                _err_diag(
                    "invalid_feature_selection",
                    "Option 'enable_mspe' must be a bool.",
                    "map_switching",
                )
            )
        else:
            enable_mspe = raw_mspe
    base_can_id = _extract_can_id_option(request, effective_features, diags)
    lt_pool_size = _extract_lt_pool_option(request, effective_features, diags)
    return enable_mspe, base_can_id, lt_pool_size, diags


def _invalid_plan(  # noqa: PLR0913
    provider_id: str,
    request: RomBuilderRequest,
    *,
    diagnostics: tuple[RomBuilderDiagnostic, ...],
    action_kind: Any = "build",  # noqa: ANN401
    effective: tuple[str, ...] = (),
    added: tuple[str, ...] = (),
    removed: tuple[str, ...] = (),
    kept: tuple[str, ...] = (),
    flash_budget: Any = None,  # noqa: ANN401
    ram_budget: Any = None,  # noqa: ANN401
    write_constraints: Any = None,  # noqa: ANN401
    req_sup_confirm: bool = False,
    req_target_base: bool = False,
    details: Mapping[str, Any] | None = None,
) -> tuple[RomBuilderPlan, dict[str, Any]]:
    kwargs: dict[str, Any] = {
        "provider_id": provider_id,
        "valid": False,
        "action_kind": action_kind,
        "effective_features": effective,
        "added_features": added,
        "removed_features": removed,
        "kept_features": kept,
        "flash_budget": flash_budget,
        "ram_budget": ram_budget,
        "diagnostics": diagnostics,
        "calibration_mode": request.calibration_mode,
        "requires_superseded_confirmation": req_sup_confirm,
        "requires_target_base_image": req_target_base,
    }
    if write_constraints is not None:
        kwargs["write_constraints"] = write_constraints
    if details is not None:
        kwargs["details"] = dict(details)
    return RomBuilderPlan(**kwargs), {}


def _invalid_from_meta(  # noqa: PLR0913
    provider_id: str,
    request: RomBuilderRequest,
    meta: Mapping[str, Any],
    *,
    flash_budget: Any = None,  # noqa: ANN401
    ram_budget: Any = None,  # noqa: ANN401
    write_constraints: Any = None,  # noqa: ANN401
) -> tuple[RomBuilderPlan, dict[str, Any]]:
    return _invalid_plan(
        provider_id,
        request,
        diagnostics=tuple(meta["diags"]),
        action_kind=meta["action_kind"],
        effective=meta["effective"],
        added=meta["added"],
        removed=meta["removed"],
        kept=meta["kept"],
        flash_budget=flash_budget,
        ram_budget=ram_budget,
        write_constraints=write_constraints,
        req_sup_confirm=meta["req_sup_confirm"],
    )


def _check_source_and_selection(
    insp: RomBuilderInspection,
    request: RomBuilderRequest,
    vqrb: ModuleType,
) -> tuple[
    Any,
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    list[RomBuilderDiagnostic],
]:
    if insp.supersession is not None:
        action_kind: Any = "superseded_upgrade"
    elif insp.match_kind == "patched":
        action_kind = "rollback_to_stock" if not request.selected_features else "rebuild"
    else:
        action_kind = "noop" if not request.selected_features else "build"

    diags: list[RomBuilderDiagnostic] = []
    if request.calibration_mode == "preserve":
        diags.append(
            _err_diag(
                "invalid_feature_selection",
                "Calibration mode 'preserve' is not supported in v1 "
                "(supports_patch_settings_transfer=False); use 'clean_defaults' or "
                "'discard_source'.",
            )
        )

    feat_map = {f.feature_id: f for f in insp.features}
    selected_set: set[str] = set()
    for fid in request.selected_features:
        fspec = feat_map.get(fid)
        if fspec is None:
            diags.append(_err_diag("invalid_feature_selection", f"Unknown feature '{fid}'.", fid))
        elif not fspec.available:
            diags.append(
                _err_diag(
                    "invalid_feature_selection",
                    fspec.unavailable_reason or f"Feature '{fid}' is unavailable.",
                    fid,
                )
            )
        else:
            selected_set.add(fid)

    effective = tuple(f for f in vqrb.FEATURE_ORDER if f in selected_set)
    installed_set = set(insp.installed_features)
    added = tuple(f for f in effective if f not in installed_set)
    kept = tuple(f for f in effective if f in installed_set)
    removed = tuple(f for f in vqrb.FEATURE_ORDER if f in installed_set and f not in selected_set)
    return action_kind, effective, added, removed, kept, diags


def _resolve_superseded_base(  # noqa: PLR0913
    *,
    insp: RomBuilderInspection,
    raw: bytes,
    request: RomBuilderRequest,
    spec: Any,  # noqa: ANN401
    checksum_schemas: Mapping[str, Any],
    vqrb: ModuleType,
    diags: list[RomBuilderDiagnostic],
) -> tuple[bytes, tuple[str, str] | None, bool, bool]:
    if insp.supersession is None:
        return raw, None, False, False
    sup = insp.supersession
    sup_pair = (sup.source, sup.target)
    req_sup_confirm = not request.confirm_superseded
    if req_sup_confirm:
        diags.append(
            RomBuilderDiagnostic(
                code="superseded_confirmation_required",
                severity="warning",
                message=(
                    f"Confirm superseded upgrade ({sup.source} -> {sup.target}) "
                    "to proceed with Full Write (34 82)."
                ),
            )
        )
    if request.target_base_image is None:
        diags.append(
            RomBuilderDiagnostic(
                code="target_base_image_required",
                severity="warning",
                message=f"Select a clean {sup.target} stock .bin as target base image.",
            )
        )
        return raw, sup_pair, req_sup_confirm, True
    spliced, err_msg = validate_and_splice_target_base(
        raw,
        request.target_base_image,
        sup=sup,
        target_spec=spec,
        checksum_schemas=checksum_schemas,
        vqrb=vqrb,
    )
    if spliced is None:
        diags.append(_err_diag("invalid_target_base_image", err_msg))
        return raw, sup_pair, req_sup_confirm, True
    return spliced, sup_pair, req_sup_confirm, False


def _preview_superseded_budgets_and_hints(  # noqa: PLR0913
    *,
    spec: Any,  # noqa: ANN401
    f_wins: tuple[MemoryWindowSpec, ...],
    r_wins: tuple[MemoryWindowSpec, ...],
    empty_f: Any,  # noqa: ANN401
    empty_r: Any,  # noqa: ANN401
    insp: RomBuilderInspection,
    effective: tuple[str, ...],
    enable_mspe: bool,
    lt_pool_size: int | None,
    is_can_only_rom: bool,
    vqrb: ModuleType,
) -> tuple[Any, Any, dict[str, Any]]:
    """Compute side-effect-free Flash/RAM preview budgets and fit hints before target base load."""
    fit_hints = compute_feature_fit_hints(
        base_image=None,
        spec=spec,
        vqrb=vqrb,
        feature_specs=insp.features,
        effective_features=effective,
        enable_mspe=enable_mspe,
        lt_pool_size=lt_pool_size,
        can_telemetry_only_rom=is_can_only_rom,
    )
    if not effective:
        return empty_f, empty_r, fit_hints
    has_mspe = "map_switching" in effective and enable_mspe and spec.supports_mspe
    uses_mb31 = is_can_only_rom and "can_telemetry" in effective and "live_tuning" not in effective
    try:
        f_groups, r_groups = collect_effective_groups(
            spec,
            effective,
            has_mspe=has_mspe,
            lt_pool_size=lt_pool_size,
            uses_off_table_mb31=uses_mb31,
            vqrb=vqrb,
        )
    except (vqrb.AllocationError, vqrb.BuildPlanError) as err:
        r_fb = fallback_ram_groups_for_budget(
            spec, effective, has_mspe=has_mspe, lt_pool_size=lt_pool_size, vqrb=vqrb
        )
        return (
            empty_f,
            diagnose_failed_budget(
                r_fb, r_wins, spec, vqrb, space="ram", base_image=None, error_message=str(err)
            ),
            fit_hints,
        )
    vqbh_reserve = vqrb.AddressInterval(
        spec.header_anchor_addr, spec.header_anchor_addr + VQBH_SLOT_SIZE, "vqbh_slot"
    )
    reserved = (vqbh_reserve, *spec.reserved_flash_ranges)
    try:
        f_plan = vqrb.pack_groups(
            f_groups,
            spec.flash_windows,
            space="flash",
            flash_size=spec.flash_size,
            reserved=reserved,
            allow_tail_windows=True,
            image=None,
        )
        f_budget = build_budget_summary_from_plan(f_plan, f_wins, spec, space="flash")
    except vqrb.AllocationError as err:
        f_budget = diagnose_failed_budget(
            f_groups,
            f_wins,
            spec,
            vqrb,
            space="flash",
            base_image=None,
            error_message=str(err),
            non_erased_flash=isinstance(err, vqrb.NonErasedFlashError),
        )
    try:
        r_plan = vqrb.pack_groups(
            r_groups, spec.ram_windows, space="ram", ram_bounds=spec.ram_bounds
        )
        r_budget = build_budget_summary_from_plan(r_plan, r_wins, spec, space="ram")
    except vqrb.AllocationError as err:
        r_budget = diagnose_failed_budget(
            r_groups, r_wins, spec, vqrb, space="ram", base_image=None, error_message=str(err)
        )
    return f_budget, r_budget, fit_hints


def _run_l0_plan_or_fail(  # noqa: PLR0913
    *,
    provider_id: str,
    stock_base: bytes,
    spec: Any,  # noqa: ANN401
    bundle: Any,  # noqa: ANN401
    build_req: Any,  # noqa: ANN401
    request: RomBuilderRequest,
    vqrb: ModuleType,
    plan_meta: dict[str, Any],
) -> tuple[Any | None, tuple[RomBuilderPlan, dict[str, Any]] | None]:
    diags = plan_meta["diags"]
    constraints = build_write_constraints(
        action_kind=plan_meta["action_kind"],
        source_cal_region_windows=plan_meta["source_cal_windows"],
        superseded_pair=plan_meta["sup_pair"],
    )
    try:
        return vqrb.plan_build(stock_base, spec, bundle, build_req), None
    except vqrb.MailboxAllocationError as err:
        diags.append(_err_diag("mailbox_unavailable", str(err)))
        return None, _invalid_from_meta(
            provider_id,
            request,
            plan_meta,
            flash_budget=plan_meta["empty_f"],
            ram_budget=plan_meta["empty_r"],
            write_constraints=constraints,
        )
    except vqrb.AllocationError as err:
        effective = plan_meta["effective"]
        has_mspe = "map_switching" in effective and build_req.enable_mspe and spec.supports_mspe
        uses_mb31 = (
            bool(plan_meta.get("is_can_only_rom"))
            and "can_telemetry" in effective
            and "live_tuning" not in effective
        )
        is_non_erased = isinstance(err, vqrb.NonErasedFlashError)
        is_ram_err = (not is_non_erased) and ("ram" in str(err).lower())
        try:
            f_groups, r_groups = collect_effective_groups(
                spec,
                effective,
                has_mspe=has_mspe,
                lt_pool_size=build_req.lt_pool_size,
                uses_off_table_mb31=uses_mb31,
                vqrb=vqrb,
            )
        except (vqrb.AllocationError, vqrb.BuildPlanError):
            f_groups = tuple(
                g for fid in effective for g in spec.flash_groups_by_feature.get(fid, ())
            ) + (spec.mspe_flash_groups if has_mspe else ())
            r_groups = fallback_ram_groups_for_budget(
                spec,
                effective,
                has_mspe=has_mspe,
                lt_pool_size=build_req.lt_pool_size,
                vqrb=vqrb,
            )
        f_budget = (
            plan_meta["empty_f"]
            if is_ram_err
            else diagnose_failed_budget(
                f_groups,
                plan_meta["f_wins"],
                spec,
                vqrb,
                space="flash",
                base_image=stock_base,
                error_message=str(err),
                non_erased_flash=is_non_erased,
            )
        )
        r_budget = (
            diagnose_failed_budget(
                r_groups,
                plan_meta["r_wins"],
                spec,
                vqrb,
                space="ram",
                base_image=None,
                error_message=str(err),
            )
            if is_ram_err
            else plan_meta["empty_r"]
        )
        diags.append(_err_diag("budget_exceeded", str(err)))
        return None, _invalid_from_meta(
            provider_id,
            request,
            plan_meta,
            flash_budget=f_budget,
            ram_budget=r_budget,
            write_constraints=constraints,
        )
    except vqrb.RollbackError as err:
        diags.append(_err_diag("rollback_failed", str(err)))
        return None, _invalid_from_meta(provider_id, request, plan_meta)
    except vqrb.RomBuilderError as err:
        diags.append(_err_diag("invalid_feature_selection", str(err)))
        return None, _invalid_from_meta(provider_id, request, plan_meta)


def plan_layout_build(  # noqa: PLR0911, PLR0913
    *,
    provider_id: str,
    raw: bytes,
    request: RomBuilderRequest,
    insp: RomBuilderInspection | None,
    vqrb: ModuleType,
    index_doc: Mapping[str, Any] | None,
    bundle: Any,  # noqa: ANN401
    layout_bundle: tuple[
        dict[str, Any], Any, tuple[MemoryWindowSpec, ...], tuple[MemoryWindowSpec, ...]
    ]
    | None,
) -> tuple[RomBuilderPlan, dict[str, Any]]:
    """Run full planning, fit hints, and constraint derivation for one request."""
    actual_sha = hashlib.sha256(raw).hexdigest()
    if request.expected_source_sha256 and request.expected_source_sha256 != actual_sha:
        return _invalid_plan(
            provider_id,
            request,
            diagnostics=(
                _err_diag(
                    "source_mismatch",
                    "Source image SHA-256 does not match expected_source_sha256.",
                ),
            ),
        )
    if insp is None:
        return _invalid_plan(
            provider_id,
            request,
            diagnostics=(
                _err_diag(
                    "unsupported_image",
                    "Image is not a supported Hitachi SH7058/SH7059 ROM.",
                ),
            ),
        )
    if not insp.supported or index_doc is None or layout_bundle is None:
        err_diags = insp.errors or (
            _err_diag("unsupported_image", insp.unsupported_reason or "Image is not supported."),
        )
        return _invalid_plan(
            provider_id,
            request,
            diagnostics=err_diags,
            details={"inspection_supported": False, **dict(insp.details)},
        )

    shard, spec, f_wins, r_wins = layout_bundle
    can_only_roms = {str(r).upper() for r in shard.get("can_telemetry_only_roms") or ()}
    target_rom = insp.supersession.target if insp.supersession is not None else insp.rom_id
    is_can_only_rom = target_rom.upper() in can_only_roms

    action_kind, effective, added, removed, kept, diags = _check_source_and_selection(
        insp, request, vqrb
    )
    enable_mspe, base_can_id, lt_pool_size, opt_diags = extract_request_options(
        request, effective, spec
    )
    diags.extend(opt_diags)
    base_for_build, sup_pair, req_sup_confirm, req_target_base = _resolve_superseded_base(
        insp=insp,
        raw=raw,
        request=request,
        spec=spec,
        checksum_schemas=index_doc["checksum_schemas"],
        vqrb=vqrb,
        diags=diags,
    )

    empty_f = build_empty_budget_summary(f_wins, space="flash")
    empty_r = build_empty_budget_summary(r_wins, space="ram")
    non_tb_errors = any(
        d.severity == "error" and d.code != "invalid_target_base_image" for d in diags
    )
    if non_tb_errors or req_target_base:
        preview_f, preview_r, preview_hints = (
            _preview_superseded_budgets_and_hints(
                spec=spec,
                f_wins=f_wins,
                r_wins=r_wins,
                empty_f=empty_f,
                empty_r=empty_r,
                insp=insp,
                effective=effective,
                enable_mspe=enable_mspe,
                lt_pool_size=lt_pool_size,
                is_can_only_rom=is_can_only_rom,
                vqrb=vqrb,
            )
            if (req_target_base and not non_tb_errors)
            else (empty_f, empty_r, {})
        )
        return (
            RomBuilderPlan(
                provider_id=provider_id,
                valid=False,
                action_kind=action_kind,
                effective_features=effective,
                added_features=added,
                removed_features=removed,
                kept_features=kept,
                flash_budget=preview_f,
                ram_budget=preview_r,
                write_constraints=build_write_constraints(
                    action_kind=action_kind, superseded_pair=sup_pair
                ),
                feature_fit_hints=preview_hints,
                diagnostics=tuple(diags),
                calibration_mode=request.calibration_mode,
                requires_superseded_confirmation=req_sup_confirm,
                requires_target_base_image=req_target_base,
                **effective_lt_pool_plan_kwargs(
                    RomBuilderPlan,
                    effective,
                    lt_pool_bytes_from_budget(preview_r)
                    if (req_target_base and not non_tb_errors)
                    else 0,
                ),
            ),
            {},
        )

    source_cal_windows: tuple[Any, ...] = ()
    stock_base = base_for_build
    if insp.match_kind == "patched" and insp.supersession is None:
        try:
            rb = vqrb.rollback_vqbh_with_spec(raw, spec, require_fingerprint=True)
        except vqrb.RollbackError as err:
            return _invalid_plan(
                provider_id,
                request,
                diagnostics=(_err_diag("rollback_failed", str(err)),),
                action_kind=action_kind,
                effective=effective,
                added=added,
                removed=removed,
                kept=kept,
            )
        stock_base = rb.data
        source_cal_windows = tuple(
            w for w in rb.header.flash_windows if w.start < HITACHI_CODE_START
        )

    if not effective:
        verify_source_checksums(
            raw if action_kind == "noop" else stock_base,
            insp.checksum_layout_id,
            index_doc,
            vqrb,
            diags,
            full=(action_kind == "noop"),
        )
        fit_hints = compute_feature_fit_hints(
            base_image=stock_base,
            spec=spec,
            vqrb=vqrb,
            feature_specs=insp.features,
            effective_features=(),
            enable_mspe=enable_mspe,
            lt_pool_size=lt_pool_size,
            can_telemetry_only_rom=is_can_only_rom,
        )
        constraints = build_write_constraints(
            action_kind=action_kind,
            source_cal_region_windows=source_cal_windows,
            superseded_pair=sup_pair,
        )
        has_err = any(d.severity == "error" for d in diags)
        return (
            RomBuilderPlan(
                provider_id=provider_id,
                valid=(not req_sup_confirm) and (not has_err),
                action_kind=action_kind,
                effective_features=(),
                added_features=(),
                removed_features=removed,
                kept_features=(),
                flash_budget=empty_f,
                ram_budget=empty_r,
                write_constraints=constraints,
                feature_fit_hints=fit_hints,
                diagnostics=tuple(diags),
                calibration_mode=request.calibration_mode,
                requires_superseded_confirmation=req_sup_confirm,
                requires_target_base_image=False,
            ),
            {}
            if has_err
            else {
                "inspection": insp,
                "spec": spec,
                "bundle": bundle,
                "index_doc": index_doc,
                "stock_base": stock_base,
                "build_request": None,
                "layer0_plan": None,
            },
        )

    build_req = vqrb.BuildRequest(
        features=effective,
        enable_mspe=enable_mspe,
        auto_include_requires=False,
        base_can_id=base_can_id,
        patch_pack_version=str(index_doc["pack_version"]),
        base_xmlid=target_rom.upper(),
        preserve_existing=False,
        allow_tail_windows=True,
        pin_fixed_bases=False,
        lt_pool_size=lt_pool_size,
    )
    l0_plan, fail_out = _run_l0_plan_or_fail(
        provider_id=provider_id,
        stock_base=stock_base,
        spec=spec,
        bundle=bundle,
        build_req=build_req,
        request=request,
        vqrb=vqrb,
        plan_meta={
            "diags": diags,
            "action_kind": action_kind,
            "effective": effective,
            "added": added,
            "removed": removed,
            "kept": kept,
            "empty_f": empty_f,
            "empty_r": empty_r,
            "f_wins": f_wins,
            "r_wins": r_wins,
            "source_cal_windows": source_cal_windows,
            "sup_pair": sup_pair,
            "req_sup_confirm": req_sup_confirm,
            "is_can_only_rom": is_can_only_rom,
        },
    )
    if fail_out is not None or l0_plan is None:
        return (
            fail_out
            if fail_out is not None
            else _invalid_plan(
                provider_id,
                request,
                diagnostics=(_err_diag("internal_error", "Layer-0 planner returned no plan."),),
            )
        )

    flash_budget = build_budget_summary_from_plan(l0_plan.flash_plan, f_wins, spec, space="flash")
    ram_budget = build_budget_summary_from_plan(l0_plan.ram_plan, r_wins, spec, space="ram")
    constraints = build_write_constraints(
        action_kind=action_kind,
        cal_region_windows=l0_plan.cal_region_windows,
        source_cal_region_windows=source_cal_windows,
        superseded_pair=sup_pair,
    )
    fit_hints = compute_feature_fit_hints(
        base_image=stock_base,
        spec=spec,
        vqrb=vqrb,
        feature_specs=insp.features,
        effective_features=effective,
        enable_mspe=enable_mspe,
        lt_pool_size=lt_pool_size,
        can_telemetry_only_rom=is_can_only_rom,
    )
    verify_source_checksums(
        stock_base, l0_plan.checksum_layout_id, index_doc, vqrb, diags, full=False
    )
    has_err = any(d.severity == "error" for d in diags)
    sdk_plan = RomBuilderPlan(
        provider_id=provider_id,
        valid=(not req_sup_confirm) and (not has_err),
        action_kind=action_kind,
        effective_features=effective,
        added_features=added,
        removed_features=removed,
        kept_features=kept,
        auto_enabled_dependencies=(),
        flash_budget=flash_budget,
        ram_budget=ram_budget,
        write_constraints=constraints,
        feature_fit_hints=fit_hints,
        diagnostics=tuple(diags),
        calibration_mode=request.calibration_mode,
        requires_superseded_confirmation=req_sup_confirm,
        requires_target_base_image=False,
        details={
            "code_layout_id": l0_plan.code_layout_id,
            "checksum_layout_id": l0_plan.checksum_layout_id,
            "base_xmlid": l0_plan.base_xmlid,
            "base_can_id": l0_plan.base_can_id,
            "has_mspe": l0_plan.has_mspe,
            "tx_mailbox": l0_plan.header.tx_mailbox,
            "rx_mailbox": l0_plan.header.rx_mailbox,
            "lt_pool_ram_base": l0_plan.header.lt_pool_ram_base,
            "lt_pool_size": l0_plan.header.lt_pool_size,
        },
        **effective_lt_pool_plan_kwargs(RomBuilderPlan, effective, l0_plan.header.lt_pool_size),
    )
    return sdk_plan, (
        {}
        if has_err
        else {
            "inspection": insp,
            "spec": spec,
            "bundle": bundle,
            "index_doc": index_doc,
            "stock_base": stock_base,
            "build_request": build_req,
            "layer0_plan": l0_plan,
        }
    )
