"""Budget, feature catalog, fit-hint, and constraint helpers for ``VqRomBuilderProvider``.

Toolkit-free, thread-safe pure helpers over Layer-0 ``vq_rom_builder`` and
``nulz_studio_sdk`` 1.6+ models (with optional SDK 1.7 fields when available).
"""

from __future__ import annotations

import dataclasses
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import (
    ExcludedAddressRange,
    MemoryAllocationSpan,
    MemoryWindowSpec,
    ResourceBudgetSummary,
    RomBuilderFeatureFitHint,
    RomBuilderFeatureOptionSpec,
    RomBuilderFeatureSpec,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

HITACHI_CAL_START = 0x00008200
HITACHI_CODE_START = 0x00020000
VQBH_SLOT_SIZE = 0x180

FEATURE_CATALOG_META: Mapping[str, tuple[str, str, str]] = {
    "map_switching": (
        "Map Switching (MSCF v2)",
        "Tuning",
        (
            "5 selectable calibration slots (Maps 1..5) with cruise-free selector, "
            "tachometer/MIL feedback, and optional EEPROM persistence (MSPE)."
        ),
    ),
    "launch_control": (
        "Launch Control (LCCF v1)",
        "Motorsport",
        (
            "Stationary and rolling launch control with spark-cut actuation and "
            "per-map RPM/trim slots."
        ),
    ),
    "can_telemetry": (
        "CAN Telemetry v3",
        "Telemetry",
        (
            "High-rate 9-frame native CAN telemetry stream (0x6F0..0x6F8) plus "
            "Dynamic Watch (0x6F9) and control channel (base+0x0F)."
        ),
    ),
    "rotational_idle": (
        "Rotational Idle (RICF v2)",
        "Motorsport",
        (
            "Configurable rotational-idle injector cut with closed-loop ISC freeze "
            "and per-map target RPM."
        ),
    ),
    "live_tuning": (
        "Live Tuning (LTCF v1 / RamTune)",
        "Tuning",
        "Dynamic on-ECU RAM overlay for real-time table and scalar editing over CAN.",
    ),
}

_WINDOW_LABEL_OVERRIDES: Mapping[str, str] = {
    "primary": "Primary Flash",
    "verified_tail": "Tail Flash",
    "cal_envelope": "Calibration Envelope",
    "extension": "Extension Flash",
    "secondary": "Secondary",
    "upper": "Upper RAM",
    "live_tuning": "Live Tuning RAM",
}


def _window_display_label(name: str, space: str) -> str:
    if name in _WINDOW_LABEL_OVERRIDES:
        label = _WINDOW_LABEL_OVERRIDES[name]
        if space == "ram" and label == "Primary Flash":
            return "Primary RAM"
        return label
    return name.replace("_", " ").title()


def _clip_and_merge_exclusions(
    win_start: int,
    win_end: int,
    raw_ranges: Sequence[tuple[int, int, str]],
) -> tuple[ExcludedAddressRange, ...]:
    clipped: list[tuple[int, int, str]] = []
    for start, end, reason in raw_ranges:
        lo = max(win_start, start)
        hi = min(win_end, end)
        if lo < hi:
            clipped.append((lo, hi, reason))
    if not clipped:
        return ()
    clipped.sort(key=lambda item: (item[0], item[1]))
    merged: list[tuple[int, int, str]] = [clipped[0]]
    for lo, hi, reason in clipped[1:]:
        p_lo, p_hi, p_reason = merged[-1]
        if lo <= p_hi:
            combined_reason = (
                p_reason
                if not reason or reason == p_reason
                else (reason if not p_reason else f"{p_reason}; {reason}")
            )
            merged[-1] = (p_lo, max(p_hi, hi), combined_reason)
        else:
            merged.append((lo, hi, reason))
    return tuple(ExcludedAddressRange(start=lo, end=hi, reason=r) for lo, hi, r in merged)


def build_window_specs(
    spec: Any,  # noqa: ANN401
    *,
    space: str,
    mandatory_ram_exclusions: Sequence[Mapping[str, Any]] = (),
) -> tuple[MemoryWindowSpec, ...]:
    """Convert Layer-0 ``MemoryWindow`` entries into SDK ``MemoryWindowSpec`` tuples."""
    raw_windows = spec.flash_windows if space == "flash" else spec.ram_windows
    extra_ranges: list[tuple[int, int, str]] = []
    if space == "flash":
        extra_ranges.append(
            (
                spec.header_anchor_addr,
                spec.header_anchor_addr + VQBH_SLOT_SIZE,
                "VQBH build-header slot",
            )
        )
        extra_ranges.extend(
            (iv.start, iv.end, iv.label or "Reserved flash") for iv in spec.reserved_flash_ranges
        )
    else:
        extra_ranges.extend(
            (int(item["start"]), int(item["end"]), str(item.get("reason") or "Reserved RAM"))
            for item in mandatory_ram_exclusions
        )

    specs: list[MemoryWindowSpec] = []
    for win in raw_windows:
        raw_ex: list[tuple[int, int, str]] = [
            (ex.start, ex.end, ex.label or "Protected stock bytes") for ex in win.exclusions
        ]
        raw_ex.extend(extra_ranges)
        exclusions = _clip_and_merge_exclusions(win.start, win.end, raw_ex)
        in_cal = space == "flash" and win.start < HITACHI_CODE_START
        notes = ""
        if in_cal:
            notes = "Occupies calibration region [0x008200..0x01FFFF); requires Full Write (34 82)."
        elif space == "ram" and not win.verified:
            notes = "Unaudited RAM window; excluded from allocation."
        specs.append(
            MemoryWindowSpec(
                window_id=win.name,
                start=win.start,
                end=win.end,
                label=_window_display_label(win.name, space),
                space="flash" if space == "flash" else "ram",
                in_cal_region=in_cal,
                audited=bool(win.verified),
                excluded_ranges=exclusions,
                notes=notes,
            )
        )
    return tuple(specs)


def _group_bytes(groups: Sequence[Any]) -> int:
    total = 0
    for grp in groups:
        span_size, _ = grp.resolve_internal_offsets()
        total += int(span_size)
    return total


def filter_dataclass_kwargs(cls: type[Any], kwargs: Mapping[str, Any]) -> dict[str, Any]:
    """Return only ``kwargs`` keys present as fields on dataclass ``cls``."""
    if not kwargs or not dataclasses.is_dataclass(cls):
        return {}
    names = {f.name for f in dataclasses.fields(cls)}
    return {key: val for key, val in kwargs.items() if key in names}


def _base_can_id_option(
    spec: Any,  # noqa: ANN401
    *,
    label: str,
    description: str,
) -> RomBuilderFeatureOptionSpec:
    return RomBuilderFeatureOptionSpec(
        option_id="base_can_id",
        label=label,
        kind="int",
        default=spec.default_base_can_id,
        description=description,
        min_value=0x001,
        max_value=0x6F0,
        step=1,
        **filter_dataclass_kwargs(
            RomBuilderFeatureOptionSpec,
            {"display_format": "hex", "advanced": True},
        ),
    )


def _lt_pool_max_for_spec(
    spec: Any,  # noqa: ANN401
    vqrb: Any,  # noqa: ANN401
) -> int:
    min_pool = int(getattr(vqrb, "LIVE_TUNING_MIN_POOL_SIZE", 256))
    max_limit = int(getattr(vqrb, "LIVE_TUNING_MAX_POOL_SIZE", 32768))
    align = int(getattr(vqrb, "LIVE_TUNING_DEFAULT_POOL_ALIGN", 64))
    max_pool = int(spec.lt_pool_size) if spec.lt_pool_size > 0 else 0
    lt_groups = tuple(
        replace(g, fixed_base=None) for g in spec.ram_groups_by_feature.get("live_tuning", ())
    )
    if lt_groups and spec.lt_pool_ram_unit_key:
        try:
            sized = vqrb.auto_size_lt_ram_groups(spec, lt_groups)
            for grp in sized:
                for unit in grp.units:
                    if unit.key == spec.lt_pool_ram_unit_key:
                        max_pool = max(max_pool, int(unit.size))
        except (vqrb.AllocationError, vqrb.BuildPlanError):
            pass
    aligned = (min(max_pool, max_limit) // align) * align
    return max(min_pool, aligned)


def _options_for_feature(
    feature_id: str,
    spec: Any,  # noqa: ANN401
    vqrb: Any,  # noqa: ANN401
) -> tuple[RomBuilderFeatureOptionSpec, ...]:
    if feature_id == "map_switching" and spec.supports_mspe:
        return (
            RomBuilderFeatureOptionSpec(
                option_id="enable_mspe",
                label="EEPROM Map Persistence (MSPE)",
                kind="bool",
                default=True,
                description="Persist selected map slot across ignition cycles in M95320 EEPROM.",
            ),
        )
    if feature_id == "can_telemetry":
        return (
            _base_can_id_option(
                spec,
                label="Base CAN ID",
                description=(
                    "11-bit base CAN ID for telemetry frames (occupies 16 IDs base..base+0x0F)."
                ),
            ),
        )
    if feature_id == "live_tuning":
        max_pool = _lt_pool_max_for_spec(spec, vqrb)
        if spec.lt_pool_size > 0:
            auto_label = f"Auto (Layout Default: {spec.lt_pool_size} B)"
            auto_hint = f"layout default of {spec.lt_pool_size} B"
        else:
            auto_label = "Auto (Maximum Fit)"
            auto_hint = "maximum 64-byte aligned fit for the selected features"
        auto_kw = filter_dataclass_kwargs(RomBuilderFeatureOptionSpec, {"auto_label": auto_label})
        pool_default: int | None = None if auto_kw else 0
        pool_min = 256 if auto_kw else 0
        pool_desc = (
            f"Dynamic RamTune RAM pool size (Auto picks the {auto_hint}; "
            "uncheck Auto to choose a 64-byte aligned size)."
            if auto_kw
            else f"Dynamic RamTune RAM pool size (0 = Auto {auto_hint}; "
            f"otherwise choose a 64-byte aligned size from 256 B to {max_pool} B)."
        )
        opts: list[RomBuilderFeatureOptionSpec] = [
            RomBuilderFeatureOptionSpec(
                option_id="lt_pool_size",
                label="RAM Pool Size",
                kind="int",
                default=pool_default,
                description=pool_desc,
                unit="B",
                min_value=pool_min,
                max_value=max_pool,
                step=64,
                **auto_kw,
            ),
        ]
        if spec.live_tuning_standalone_can:
            opts.append(
                _base_can_id_option(
                    spec,
                    label="Base CAN ID (Standalone)",
                    description=(
                        "11-bit base CAN ID used when Live Tuning runs without CAN Telemetry "
                        "(ignored when CAN Telemetry is selected)."
                    ),
                )
            )
        return tuple(opts)
    return ()


def build_feature_specs(  # noqa: PLR0913
    spec: Any,  # noqa: ANN401
    *,
    vqrb: Any,  # noqa: ANN401
    feature_order: Sequence[str],
    hardware_verified: frozenset[str],
    installed: frozenset[str],
    can_telemetry_only_rom: bool,
    default_select_installed: bool,
) -> tuple[RomBuilderFeatureSpec, ...]:
    """Build layout-aware ``RomBuilderFeatureSpec`` entries for ``RomBuilderInspection``."""
    out: list[RomBuilderFeatureSpec] = []
    for fid in feature_order:
        label, category, desc = FEATURE_CATALOG_META.get(fid, (fid, "Features", ""))
        cap = spec.capabilities.get(fid)
        supported = bool(cap is not None and cap.supported)
        available = supported
        unavail_reason = ""
        if not supported:
            unavail_reason = f"Not ported for layout '{spec.code_layout_id}'."
        elif fid == "live_tuning" and can_telemetry_only_rom:
            available = False
            unavail_reason = (
                "ROM has zero free HCAN1 mailbox table slots; Live Tuning is unavailable "
                "(CAN Telemetry uses off-table MB31/MB0)."
            )

        flash_est = _group_bytes(spec.flash_groups_by_feature.get(fid, ()))
        ram_est = _group_bytes(spec.ram_groups_by_feature.get(fid, ()))
        if fid == "map_switching" and spec.supports_mspe:
            flash_est += _group_bytes(spec.mspe_flash_groups)
            ram_est += _group_bytes(spec.mspe_ram_groups)

        is_installed = fid in installed
        out.append(
            RomBuilderFeatureSpec(
                feature_id=fid,
                label=label,
                category=category,
                description=desc,
                requires=tuple(cap.requires) if cap is not None else (),
                available=available,
                unavailable_reason=unavail_reason,
                installed=is_installed,
                default_selected=bool(default_select_installed and is_installed and available),
                estimated_flash_bytes=flash_est if available else 0,
                estimated_ram_bytes=ram_est if available else 0,
                hardware_verified=fid in hardware_verified,
                options=_options_for_feature(fid, spec, vqrb) if available else (),
            )
        )
    return tuple(out)


def _data_unit_keys(spec: Any, space: str) -> frozenset[str]:  # noqa: ANN401
    if space != "flash":
        return frozenset()
    keys: set[str] = set()
    for glist in (*spec.flash_groups_by_feature.values(), spec.mspe_flash_groups):
        for grp in glist:
            for u in grp.units:
                if u.is_data:
                    keys.add(u.key)
    return frozenset(keys)


def build_budget_summary_from_plan(
    alloc_plan: Any,  # noqa: ANN401
    windows: tuple[MemoryWindowSpec, ...],
    spec: Any,  # noqa: ANN401
    *,
    space: str,
) -> ResourceBudgetSummary:
    """Convert a successful Layer-0 ``AllocationPlan`` into ``ResourceBudgetSummary``."""
    data_keys = _data_unit_keys(spec, space)
    lt_pool_key = spec.lt_pool_ram_unit_key
    spans: list[MemoryAllocationSpan] = []
    by_feature: dict[str, int] = {}

    for placed in sorted(alloc_plan.placements.values(), key=lambda p: (p.start, p.end)):
        feat = placed.feature or "core"
        if space == "ram" and placed.key == lt_pool_key:
            kind = "pool"
        elif placed.key in data_keys or placed.section_id is not None:
            kind = "data"
        else:
            kind = "code"
        label = placed.section_id or placed.key
        spans.append(
            MemoryAllocationSpan(
                window_id=placed.window_name,
                start=placed.start,
                end=placed.end,
                feature_id=feat,
                label=label,
                kind=kind,
                atomic_group=placed.group_key,
            )
        )
        by_feature[feat] = by_feature.get(feat, 0) + placed.size

    largest_gap = max((iv.size for iv in alloc_plan.free_intervals), default=0)
    return ResourceBudgetSummary(
        space="flash" if space == "flash" else "ram",
        windows=windows,
        allocations=tuple(spans),
        fits=True,
        overflow_bytes=0,
        fragmentation_blocked=False,
        largest_free_gap_bytes=largest_gap,
        by_feature_bytes=by_feature,
    )


def _window_largest_free_gap(window: MemoryWindowSpec) -> int:
    """Return the largest contiguous non-excluded run inside ``[window.start, window.end)``."""
    if window.end <= window.start:
        return 0
    clipped = sorted(
        (max(window.start, int(ex.start)), min(window.end, int(ex.end)))
        for ex in window.excluded_ranges
        if max(window.start, int(ex.start)) < min(window.end, int(ex.end))
    )
    if not clipped:
        return window.end - window.start
    cursor = window.start
    best = 0
    for lo, hi in clipped:
        if lo > cursor:
            best = max(best, lo - cursor)
        cursor = max(cursor, hi)
    return max(best, window.end - cursor)


def build_empty_budget_summary(
    windows: tuple[MemoryWindowSpec, ...],
    *,
    space: str,
) -> ResourceBudgetSummary:
    """Return an empty fitting ``ResourceBudgetSummary`` (for noop / rollback-to-stock)."""
    largest_gap = max((_window_largest_free_gap(w) for w in windows if w.audited), default=0)
    total = sum(w.usable_bytes for w in windows if w.audited)
    return ResourceBudgetSummary(
        space="flash" if space == "flash" else "ram",
        windows=windows,
        allocations=(),
        total_bytes=total,
        used_bytes=0,
        fits=True,
        largest_free_gap_bytes=largest_gap,
    )


def _erased_flash_subintervals(
    carved: Sequence[tuple[str, Any]],
    base_image: bytes,
    vqrb: Any,  # noqa: ANN401
) -> list[tuple[str, Any]]:
    """Split carved Flash intervals into contiguous ``0xFF``-erased runs."""
    out: list[tuple[str, Any]] = []
    img_len = len(base_image)
    for wname, iv in carved:
        start = iv.start
        end = min(iv.end, img_len)
        if start >= end:
            continue
        region = base_image[start:end]
        if region == b"\xff" * (end - start):
            out.append((wname, iv))
            continue
        pos = 0
        n = len(region)
        while pos < n:
            run_start = region.find(b"\xff", pos)
            if run_start < 0:
                break
            run_end = run_start + 1
            while run_end < n and region[run_end] == 0xFF:
                run_end += 1
            out.append((wname, vqrb.AddressInterval(start + run_start, start + run_end, wname)))
            pos = run_end
    return out


def _effective_carved_intervals(  # noqa: PLR0913
    raw_windows: Sequence[Any],
    *,
    space: str,
    spec: Any,  # noqa: ANN401
    vqrb: Any,  # noqa: ANN401
    reserved: Sequence[Any],
    base_image: bytes | None,
) -> list[tuple[str, Any]]:
    carved = list(
        vqrb.carve_intervals(
            raw_windows,
            space=space,
            flash_size=spec.flash_size if space == "flash" else None,
            ram_bounds=spec.ram_bounds,
            reserved=reserved,
            allow_tail_windows=True,
        )
    )
    if space == "flash" and base_image is not None:
        return _erased_flash_subintervals(carved, base_image, vqrb)
    return carved


def diagnose_failed_budget(  # noqa: PLR0913
    groups: Sequence[Any],
    windows: tuple[MemoryWindowSpec, ...],
    spec: Any,  # noqa: ANN401
    vqrb: Any,  # noqa: ANN401
    *,
    space: str,
    base_image: bytes | None,
    error_message: str,
    non_erased_flash: bool = False,
) -> ResourceBudgetSummary:
    """Produce a failed ``ResourceBudgetSummary`` distinguishing overflow vs fragmentation."""
    raw_windows = spec.flash_windows if space == "flash" else spec.ram_windows
    reserved = (
        (
            vqrb.AddressInterval(
                spec.header_anchor_addr,
                spec.header_anchor_addr + VQBH_SLOT_SIZE,
                "vqbh_slot",
            ),
            *spec.reserved_flash_ranges,
        )
        if space == "flash"
        else ()
    )
    carved = _effective_carved_intervals(
        raw_windows,
        space=space,
        spec=spec,
        vqrb=vqrb,
        reserved=reserved,
        base_image=base_image,
    )
    total_avail = sum(iv.size for _name, iv in carved)
    largest_gap = max((iv.size for _name, iv in carved), default=0)

    by_feature: dict[str, int] = {}
    needed = 0
    largest_group_label = ""
    largest_group_bytes = 0
    for grp in groups:
        sz, _ = grp.resolve_internal_offsets()
        needed += sz
        feat = grp.feature or "core"
        by_feature[feat] = by_feature.get(feat, 0) + sz
        if sz > largest_group_bytes:
            largest_group_bytes = sz
            largest_group_label = grp.key

    is_non_erased = non_erased_flash or (space == "flash" and "non-0xff" in error_message.lower())
    overflow = max(0, needed - total_avail)
    frag_blocked = overflow == 0 and (not is_non_erased or largest_gap < largest_group_bytes)
    return ResourceBudgetSummary(
        space="flash" if space == "flash" else "ram",
        windows=windows,
        allocations=(),
        total_bytes=total_avail,
        used_bytes=needed,
        fits=False,
        overflow_bytes=overflow,
        fragmentation_blocked=frag_blocked,
        largest_free_gap_bytes=largest_gap,
        unplaced_unit_label=largest_group_label,
        unplaced_unit_bytes=largest_group_bytes,
        by_feature_bytes=by_feature,
        notes=error_message,
    )


def fallback_ram_groups_for_budget(
    spec: Any,  # noqa: ANN401
    features: tuple[str, ...],
    *,
    has_mspe: bool,
    lt_pool_size: int | None,
    vqrb: Any,  # noqa: ANN401
) -> tuple[Any, ...]:
    """Collect RAM groups with requested or minimum LT pool size for failed-budget diagnostics."""
    raw = tuple(
        replace(g, fixed_base=None)
        for fid in features
        for g in spec.ram_groups_by_feature.get(fid, ())
    ) + (tuple(replace(g, fixed_base=None) for g in spec.mspe_ram_groups) if has_mspe else ())
    if "live_tuning" in features and spec.lt_pool_ram_unit_key:
        target = (
            lt_pool_size
            if (lt_pool_size is not None and lt_pool_size > 0)
            else (spec.lt_pool_size if spec.lt_pool_size > 0 else vqrb.LIVE_TUNING_MIN_POOL_SIZE)
        )
        raw = vqrb.resize_lt_pool_ram_groups(
            raw, pool_unit_key=spec.lt_pool_ram_unit_key, pool_size=target
        )
    return raw


def collect_effective_groups(  # noqa: PLR0913
    spec: Any,  # noqa: ANN401
    features: tuple[str, ...],
    *,
    has_mspe: bool,
    lt_pool_size: int | None,
    uses_off_table_mb31: bool = False,
    vqrb: Any,  # noqa: ANN401
) -> tuple[tuple[Any, ...], tuple[Any, ...]]:
    """Collect effective Flash/RAM atomic groups matching ``plan_build`` sizing rules."""
    flash_list: list[Any] = []
    ram_list: list[Any] = []
    for fid in features:
        flash_list.extend(
            replace(g, fixed_base=None) for g in spec.flash_groups_by_feature.get(fid, ())
        )
        ram_list.extend(
            replace(g, fixed_base=None) for g in spec.ram_groups_by_feature.get(fid, ())
        )
    if has_mspe:
        flash_list.extend(replace(g, fixed_base=None) for g in spec.mspe_flash_groups)
        ram_list.extend(replace(g, fixed_base=None) for g in spec.mspe_ram_groups)

    flash_groups = tuple(flash_list)
    if uses_off_table_mb31 and "can_telemetry" in features:
        flash_groups = vqrb.ensure_min_unit_size(
            flash_groups, "can_control", vqrb.OFF_TABLE_CAN_CONTROL_MIN_SIZE
        )
    for rule in spec.conditional_unit_min_sizes:
        if rule.feature in features and rule.absent_feature not in features:
            flash_groups = vqrb.ensure_min_unit_size(flash_groups, rule.unit_key, rule.min_size)
    ram_groups = tuple(ram_list)
    if "live_tuning" in features and spec.lt_pool_ram_unit_key:
        if lt_pool_size is not None and lt_pool_size > 0:
            ram_groups = vqrb.resize_lt_pool_ram_groups(
                ram_groups, pool_unit_key=spec.lt_pool_ram_unit_key, pool_size=lt_pool_size
            )
        elif spec.lt_pool_size == 0:
            ram_groups = vqrb.auto_size_lt_ram_groups(spec, ram_groups)
    return flash_groups, ram_groups


def compute_feature_fit_hints(  # noqa: PLR0913
    *,
    base_image: bytes | None,
    spec: Any,  # noqa: ANN401
    vqrb: Any,  # noqa: ANN401
    feature_specs: Sequence[RomBuilderFeatureSpec],
    effective_features: tuple[str, ...],
    enable_mspe: bool,
    lt_pool_size: int | None,
    can_telemetry_only_rom: bool,
) -> dict[str, RomBuilderFeatureFitHint]:
    """Compute fast per-feature fit hints for every unselected available feature."""
    hints: dict[str, RomBuilderFeatureFitHint] = {}
    selected_set = set(effective_features)
    vqbh_reserve = vqrb.AddressInterval(
        spec.header_anchor_addr, spec.header_anchor_addr + VQBH_SLOT_SIZE, "vqbh_slot"
    )
    reserved = (vqbh_reserve, *spec.reserved_flash_ranges)

    for fspec in feature_specs:
        fid = fspec.feature_id
        if not fspec.available or fid in selected_set:
            continue
        if fid == "live_tuning" and can_telemetry_only_rom:
            hints[fid] = RomBuilderFeatureFitHint(
                feature_id=fid,
                fits=False,
                reason=fspec.unavailable_reason,
                required_flash_bytes=fspec.estimated_flash_bytes,
                required_ram_bytes=fspec.estimated_ram_bytes,
            )
            continue

        trial_feats = tuple(f for f in vqrb.FEATURE_ORDER if f in selected_set or f == fid)
        has_mspe = "map_switching" in trial_feats and enable_mspe and spec.supports_mspe
        uses_mb31 = (
            can_telemetry_only_rom
            and "can_telemetry" in trial_feats
            and "live_tuning" not in trial_feats
        )
        try:
            f_groups, r_groups = collect_effective_groups(
                spec,
                trial_feats,
                has_mspe=has_mspe,
                lt_pool_size=lt_pool_size,
                uses_off_table_mb31=uses_mb31,
                vqrb=vqrb,
            )
        except (vqrb.AllocationError, vqrb.BuildPlanError) as err:
            r_fb = fallback_ram_groups_for_budget(
                spec, trial_feats, has_mspe=has_mspe, lt_pool_size=lt_pool_size, vqrb=vqrb
            )
            ovf_r = max(
                0,
                _group_bytes(r_fb)
                - sum(
                    iv.size
                    for _n, iv in _effective_carved_intervals(
                        spec.ram_windows,
                        space="ram",
                        spec=spec,
                        vqrb=vqrb,
                        reserved=(),
                        base_image=None,
                    )
                ),
            )
            hints[fid] = RomBuilderFeatureFitHint(
                feature_id=fid,
                fits=False,
                reason=str(err),
                required_flash_bytes=fspec.estimated_flash_bytes,
                required_ram_bytes=fspec.estimated_ram_bytes,
                overflow_ram_bytes=ovf_r,
                fragmentation_blocked=ovf_r == 0,
            )
            continue

        flash_ok = True
        ram_ok = True
        overflow_flash = 0
        overflow_ram = 0
        frag = False
        reasons: list[str] = []

        try:
            vqrb.pack_groups(
                f_groups,
                spec.flash_windows,
                space="flash",
                flash_size=spec.flash_size,
                reserved=reserved,
                allow_tail_windows=True,
                image=base_image,
            )
        except vqrb.AllocationError as err:
            flash_ok = False
            carved_f = _effective_carved_intervals(
                spec.flash_windows,
                space="flash",
                spec=spec,
                vqrb=vqrb,
                reserved=reserved,
                base_image=base_image,
            )
            overflow_flash = max(0, _group_bytes(f_groups) - sum(iv.size for _n, iv in carved_f))
            is_non_erased = isinstance(err, vqrb.NonErasedFlashError) or (
                "non-0xff" in str(err).lower()
            )
            if overflow_flash == 0 and (
                not is_non_erased
                or max((iv.size for _n, iv in carved_f), default=0)
                < max((g.resolve_internal_offsets()[0] for g in f_groups), default=0)
            ):
                frag = True
            reasons.append(str(err))

        try:
            vqrb.pack_groups(r_groups, spec.ram_windows, space="ram", ram_bounds=spec.ram_bounds)
        except vqrb.AllocationError as err:
            ram_ok = False
            carved_r = _effective_carved_intervals(
                spec.ram_windows, space="ram", spec=spec, vqrb=vqrb, reserved=(), base_image=None
            )
            overflow_ram = max(0, _group_bytes(r_groups) - sum(iv.size for _n, iv in carved_r))
            if overflow_ram == 0:
                frag = True
            reasons.append(str(err))

        fits = flash_ok and ram_ok
        hints[fid] = RomBuilderFeatureFitHint(
            feature_id=fid,
            fits=fits,
            reason="" if fits else "; ".join(reasons),
            required_flash_bytes=fspec.estimated_flash_bytes,
            required_ram_bytes=fspec.estimated_ram_bytes,
            overflow_flash_bytes=0 if fits else overflow_flash,
            overflow_ram_bytes=0 if fits else overflow_ram,
            fragmentation_blocked=False if fits else frag,
        )
    return hints
