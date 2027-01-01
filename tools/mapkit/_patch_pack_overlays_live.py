"""Offline two-level Live Tuning overlay compiler for ``defs/patch-pack/``.

Reuses ``tools/mapkit/build_rom_defs_live.py`` classification against strictly
stock ``defs/rom-defs/`` tables, offline L0 accessor censuses / definition
projections / native registries, and Map 2..5 overlay copies so ``live_tuning``
metadata compiles into ``defs/patch-pack/<layout>.json`` without Memgraph and
is materialized only when ``LTCF`` is detected in the target ROM binary.
"""

from __future__ import annotations

import csv
import tomllib
from collections.abc import Mapping, Sequence
from copy import deepcopy
from pathlib import Path
from typing import Any

from patches import runtime_targets
from tools.mapkit import (
    definition_targets,
    editor_ranges,
    stock_calibrations,
    vq37_native_fuel_cut,
    vq37_native_tables,
)
from tools.mapkit.build_rom_defs_live import (
    LiveTableCandidate,
    _annotate_live_tuning,
    _classify_live_tuning_table,
    _live_table_meta,
    _load_live_tuning_context,
)
from tools.mapkit.build_rom_defs_sharding import load_rom_layout_map

ROOT = Path(__file__).resolve().parents[2]
_ROM_LO = 0x1000
_ROM_HI = 0x180000


def _merge_census_row(
    models: dict[int, dict[str, Any]],
    entry: Mapping[str, str],
    row: Mapping[str, str],
) -> None:
    r4 = row.get("df_r4", "")
    if not r4:
        return
    addr = int(r4, 16)
    if not (_ROM_LO <= addr < _ROM_HI):
        return
    fam = entry["family"]
    width = int(entry["width"])
    height = int(entry["height"]) if entry["height"] else None
    dims = 2 if height is not None else 1
    step = int(entry["step"]) if entry["step"] else None
    r5 = row.get("df_r5", "")
    has_ax = fam == "explicit" and bool(r5) and (_ROM_LO <= int(r5, 16) < _ROM_HI)
    model_entry = models.setdefault(
        addr,
        {
            "addr": f"{addr:08x}",
            "family": fam,
            "dims": dims,
            "width": width,
            "height": height,
            "axis_x": [],
            "steps": [],
        },
    )
    if step is not None and step > 0 and step not in model_entry["steps"]:
        model_entry["steps"].append(step)
    if has_ax and r5 not in model_entry["axis_x"]:
        model_entry["axis_x"].append(r5)


def _read_source_census_models(
    source_rom: str,
    source_layout: str,
    root: Path,
    census_cache: dict[tuple[str, str], dict[int, dict[str, Any]]],
) -> dict[int, dict[str, Any]]:
    """Load census map classification geometry from ``*.interp.csv`` + ``l0/<layout>/``."""
    cache_key = (source_rom, source_layout)
    cached = census_cache.get(cache_key)
    if cached is not None:
        return cached

    interp_path = root / "defs" / "registries" / f"{source_rom}.interp.csv"
    if not interp_path.is_file():
        raise FileNotFoundError(
            f"{source_rom}: missing interpolation registry {interp_path} for live_tuning overlay"
        )
    with interp_path.open(newline="", encoding="utf-8") as fh:
        entries = list(csv.DictReader(fh))
    declared = {(e["kernel"], e["wrapper"]): e for e in entries}
    l0_dir = root / "l0" / source_layout

    models: dict[int, dict[str, Any]] = {}
    for kernel in dict.fromkeys(e["kernel"] for e in entries):
        cpath = l0_dir / f"accessors.{int(kernel, 16):x}.csv"
        if not cpath.is_file():
            raise FileNotFoundError(
                f"{source_layout}: missing L0 accessor census {cpath} for live_tuning overlay"
            )
        with cpath.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                entry = declared.get((kernel, row["wrapper"]))
                if entry is not None:
                    _merge_census_row(models, entry, row)

    census_cache[cache_key] = models
    return models


def _remap_axis_x(
    axis_x: Sequence[Any],
    variant: str,
    axis_by_source: Mapping[str, list[tuple[str, str]]],
) -> list[str]:
    remapped: list[str] = []
    for src_ax in axis_x:
        candidates = axis_by_source.get(str(src_ax), ())
        if len(candidates) == 1:
            remapped.append(candidates[0][1])
        else:
            matched = [tgt for var, tgt in candidates if var == variant]
            if matched:
                remapped.append(matched[0])
    return remapped


def _project_offline_models(
    canonical_rom: str,
    target: definition_targets.DefinitionTarget,
    census_models: Mapping[int, dict[str, Any]],
    ovr: Mapping[str, Any],
    stock_cal_addrs: frozenset[int],
) -> tuple[dict[int, dict[str, Any]], set[int]]:
    proj = target.definition_projection
    if proj is None:
        raise ValueError(f"{canonical_rom}: expected definition_projection for offline projection")
    axis_by_source: dict[str, list[tuple[str, str]]] = {}
    for binding in proj.bindings:
        if binding.entity == "Axis" and binding.mapped:
            axis_by_source.setdefault(binding.source, []).append((binding.variant, binding.target))

    source_models: dict[int, dict[str, Any]] = {}
    for binding in proj.bindings:
        if binding.entity != "Map" or not binding.mapped:
            continue
        src_addr = int(binding.source, 16)
        tgt_addr = int(binding.target, 16)
        if src_addr not in census_models or tgt_addr in stock_cal_addrs:
            continue
        copied = deepcopy(census_models[src_addr])
        copied["addr"] = binding.target
        copied["axis_x"] = _remap_axis_x(
            copied.get("axis_x") or (), binding.variant, axis_by_source
        )
        source_models[tgt_addr] = copied

    src_axisviews = set(ovr.get("axisview", {}))
    axisview_addrs = {
        int(binding.target, 16)
        for binding in proj.bindings
        if binding.entity == "Axis" and binding.mapped and binding.source in src_axisviews
    }

    native_fc_maps, _ = vq37_native_fuel_cut.apply_target(
        canonical_rom, {}, {"table": {}}, target.image
    )
    for addr_hex, native_model in native_fc_maps.items():
        source_models[int(addr_hex, 16)] = native_model

    projected_axis_targets = {
        binding.target: None
        for binding in proj.bindings
        if binding.entity == "Axis" and binding.mapped
    }
    native_tbl_maps, _, _ = vq37_native_tables.apply_target(
        canonical_rom, {}, projected_axis_targets, {"table": {}}, target.image
    )
    for addr_hex, native_model in native_tbl_maps.items():
        source_models[int(addr_hex, 16)] = native_model

    return source_models, axisview_addrs


def _load_offline_stock_models(
    canonical_rom: str,
    layout_id: str,
    stock_entry: Mapping[str, Any],
    *,
    root: Path,
    census_cache: dict[tuple[str, str], dict[int, dict[str, Any]]],
) -> tuple[dict[int, dict[str, Any]], set[int]]:
    """Reconstruct table classification models and ``axisview`` addresses offline."""
    target = definition_targets.load_target(canonical_rom)
    rom_to_layout = load_rom_layout_map(module="ecm")
    source_layout = rom_to_layout.get(target.source)
    if source_layout is None or not source_layout:
        raise ValueError(f"{canonical_rom}: source ROM {target.source!r} has no ECM layout")

    census_models = _read_source_census_models(target.source, source_layout, root, census_cache)
    stock_cal_addrs = frozenset(
        addr
        for spec in stock_calibrations.tables_for_layout(layout_id)
        for addr in (spec.addr.get(layout_id), spec.mirror_addr.get(layout_id))
        if addr is not None
    )
    ovr_path = root / "defs" / f"{target.source}.overrides.toml"
    ovr = tomllib.loads(ovr_path.read_text(encoding="utf-8"))

    if target.definition_projection is None:
        models: dict[int, dict[str, Any]] = {
            addr: m for addr, m in census_models.items() if addr not in stock_cal_addrs
        }
        axisview_addrs = {int(a, 16) for a in ovr.get("axisview", {})}
    else:
        models, axisview_addrs = _project_offline_models(
            canonical_rom, target, census_models, ovr, stock_cal_addrs
        )

    # Non-switch, non-axisview, non-stock_calibration emitted tables absent from census/native
    # registries are manual tables (e.g. direct-scalar/direct-indexed/direct-row-major/compare).
    for tbl in stock_entry["tables"]:
        addr = tbl.get("address")
        if tbl["type"] in ("Switch", "BitwiseSwitch") or addr is None:
            continue
        addr_i = int(addr)
        if addr_i in models or addr_i in axisview_addrs or addr_i in stock_cal_addrs:
            continue
        size_y = int(tbl.get("size_y", 1))
        dims = 2 if size_y > 1 else 1
        x_ax = tbl.get("x_axis") or {}
        ax_addr = x_ax.get("address")
        ax_list = (
            [f"{int(ax_addr):08x}"] if x_ax.get("kind") == "rom" and ax_addr is not None else []
        )
        models[addr_i] = {
            "addr": f"{addr_i:08x}",
            "family": "manual",
            "dims": dims,
            "width": int(tbl.get("size_x", 1)),
            "height": size_y if dims == 2 else None,
            "axis_x": ax_list,
            "steps": [],
        }

    return models, axisview_addrs


def _split_allowed_windows(
    allowed_windows: Sequence[tuple[int, int]],
    sections: Mapping[str, Mapping[str, int]],
) -> tuple[list[list[int]], dict[str, list[dict[str, Any]]]]:
    """Partition ``LTCF`` allowed windows into stock base vs section-relative feature windows."""
    ms_slot_sections: list[tuple[str, int, int]] = [
        (sec_id, int(sec["base"]), int(sec["base"]) + int(sec["size"]))
        for sec_id, sec in sections.items()
        if sec_id.startswith("MS_SLOTS")
    ]

    base_windows: list[list[int]] = []
    ms_windows: list[dict[str, Any]] = []
    for start, end in allowed_windows:
        matched_sec = next(
            (
                (sec_id, sec_base)
                for sec_id, sec_base, sec_end in ms_slot_sections
                if sec_base <= start < end <= sec_end
            ),
            None,
        )
        if matched_sec is not None:
            sec_id, sec_base = matched_sec
            ms_windows.append(
                {
                    "section_id": sec_id,
                    "offset": start - sec_base,
                    "size": end - start,
                }
            )
        elif 0x8200 <= start < end <= 0x20000:
            base_windows.append([start, end])
        else:
            raise ValueError(
                f"live_tuning allowed window [{start:#x}, {end:#x}) fits neither "
                "stock calibration space nor any MS_SLOTS* section"
            )
    feature_windows: dict[str, list[dict[str, Any]]] = {}
    if ms_windows:
        feature_windows["map_switching"] = ms_windows
    return base_windows, feature_windows


def _classify_stock_tables(
    stock_entry: Mapping[str, Any],
    emit_by_addr: Mapping[int, dict[str, Any]],
    axisview_addrs: set[int],
    lt_ctx: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Deep-copy stock tables and attach live_tuning classification for overlay extraction."""
    stock_models_by_id: dict[str, dict[str, Any]] = {}
    working: list[dict[str, Any]] = []

    for raw_tbl in stock_entry["tables"]:
        tbl = deepcopy(raw_tbl)
        addr = tbl.get("address")
        if tbl["type"] in ("Switch", "BitwiseSwitch") or addr is None:
            tbl["live_tuning"] = _live_table_meta("flash_only")
            working.append(tbl)
            continue
        storage_type = str(tbl["storage_type"])
        length = int(tbl.get("size_x", 1)) * int(tbl.get("size_y", 1))
        byte_len = editor_ranges.STORAGE_BYTES[storage_type] * length
        model_dict = emit_by_addr.get(int(addr))
        if model_dict is not None:
            stock_models_by_id[str(tbl["id"])] = model_dict
            tbl["live_tuning"] = _classify_live_tuning_table(
                LiveTableCandidate(
                    address=int(addr),
                    byte_len=byte_len,
                    model=model_dict,
                    x_axis=tbl.get("x_axis"),
                    is_axisview=False,
                    storage_type=storage_type,
                    length=length,
                ),
                lt_ctx,
            )
        elif int(addr) in axisview_addrs:
            tbl["live_tuning"] = _classify_live_tuning_table(
                LiveTableCandidate(
                    address=int(addr),
                    byte_len=byte_len,
                    model=None,
                    x_axis=None,
                    is_axisview=True,
                    storage_type=storage_type,
                    length=length,
                ),
                lt_ctx,
            )
        else:
            tbl["live_tuning"] = _live_table_meta("flash_only")
        working.append(tbl)
    return working, stock_models_by_id


def _classify_map_slot_tables(
    overlay_tables: Sequence[Mapping[str, Any]],
    stock_models_by_id: Mapping[str, dict[str, Any]],
    sections: Mapping[str, Mapping[str, int]],
    lt_ctx: dict[str, Any],
) -> list[dict[str, Any]]:
    """Classify Map 2..5 slot overlay tables using their canonical stock models."""
    working: list[dict[str, Any]] = []
    for raw_tbl in overlay_tables:
        sec_id = str(raw_tbl.get("section_id") or "")
        if raw_tbl.get("feature_id") != "map_switching" or not sec_id.startswith("MS_SLOTS"):
            continue
        base_id = raw_tbl.get("compare_base_table_id")
        if not isinstance(base_id, str) or base_id not in stock_models_by_id:
            raise ValueError(
                f"map_switching slot table {raw_tbl.get('id')!r} missing canonical stock model "
                f"for compare_base_table_id={base_id!r}"
            )
        tbl = deepcopy(dict(raw_tbl))
        resolved_addr = int(sections[sec_id]["base"]) + int(tbl["offset"])
        tbl["address"] = resolved_addr
        storage_type = str(tbl["storage_type"])
        length = int(tbl.get("size_x", 1)) * int(tbl.get("size_y", 1))
        byte_len = editor_ranges.STORAGE_BYTES[storage_type] * length
        tbl["live_tuning"] = _classify_live_tuning_table(
            LiveTableCandidate(
                address=resolved_addr,
                byte_len=byte_len,
                model=stock_models_by_id[base_id],
                x_axis=tbl.get("x_axis"),
                is_axisview=False,
                storage_type=storage_type,
                length=length,
            ),
            lt_ctx,
        )
        working.append(tbl)
    return working


def _ms_adapter_only_stock_addrs(canonical_rom: str) -> frozenset[int]:
    """Return stock table addresses intercepted by Live Tuning solely through MSCF adapters."""
    target = runtime_targets.load_runtime_target(canonical_rom)
    lt_layout = target.live_tuning_layout
    if lt_layout is None:
        return frozenset()
    ml = target.map_layout
    lt_hook_addrs = {hook.address for hook in lt_layout.hooks}
    ms_only: set[int] = set()
    for family in ml.families:
        if family.adapter is None:
            continue
        region = ml.code_region_by_key.get(family.adapter)
        if region is None:
            continue
        has_lt_in_adapter = any(
            region.span.start <= hook.address < region.span.end for hook in lt_layout.hooks
        )
        caller_hooks = [hook for hook in ml.hooks if hook.replacement == region.entry]
        all_callers_in_lt = bool(caller_hooks) and all(
            hook.address in lt_hook_addrs for hook in caller_hooks
        )
        if has_lt_in_adapter and not all_callers_in_lt:
            ms_only.add(family.canonical_address)
    return frozenset(ms_only)


def _required_feature_for_table(
    table_id: str,
    address: int | None,
    lt_meta: Mapping[str, Any],
    ms_adapter_only_addrs: frozenset[int],
) -> str | None:
    cap = (lt_meta.get("protocol_meta") or {}).get("capability")
    if (
        table_id.startswith("patch:map_switching:")
        or cap == "ms_limiter_shadow"
        or (address is not None and address in ms_adapter_only_addrs)
    ):
        return "map_switching"
    return None


def _extract_table_and_axis_live_tuning(
    working_tables: Sequence[Mapping[str, Any]],
    ms_adapter_only_addrs: frozenset[int],
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    table_lt: dict[str, dict[str, Any]] = {}
    axis_lt: list[dict[str, Any]] = []
    for tbl in working_tables:
        tid = str(tbl["id"])
        raw_addr = tbl.get("address")
        addr = (
            int(raw_addr) if isinstance(raw_addr, int) and not isinstance(raw_addr, bool) else None
        )
        lt_meta = tbl.get("live_tuning")
        parent_req: str | None = None
        if isinstance(lt_meta, Mapping) and lt_meta.get("live_tunable") is True:
            parent_req = _required_feature_for_table(tid, addr, lt_meta, ms_adapter_only_addrs)
            entry = dict(lt_meta)
            if parent_req is not None:
                entry["requires_feature"] = parent_req
            table_lt[tid] = entry
        for axis_key, axis_short in (("x_axis", "x"), ("y_axis", "y")):
            ax = tbl.get(axis_key)
            if not isinstance(ax, Mapping):
                continue
            ax_meta = ax.get("live_tuning")
            if isinstance(ax_meta, Mapping) and ax_meta.get("live_tunable") is True:
                ax_entry: dict[str, Any] = {
                    "table_id": tid,
                    "axis": axis_short,
                    **dict(ax_meta),
                }
                req = parent_req or (
                    "map_switching" if tid.startswith("patch:map_switching:") else None
                )
                if req is not None:
                    ax_entry["requires_feature"] = req
                axis_lt.append(ax_entry)
    return table_lt, axis_lt


def build_live_tuning_overlay(  # noqa: PLR0913
    canonical_rom: str,
    layout_id: str,
    stock_entry: Mapping[str, Any],
    overlay_tables: Sequence[Mapping[str, Any]],
    sections: Mapping[str, Mapping[str, int]],
    *,
    root: Path = ROOT,
    census_cache: dict[tuple[str, str], dict[int, dict[str, Any]]] | None = None,
) -> dict[str, Any] | None:
    """Build the section-relative two-level ``live_tuning`` overlay payload offline, or ``None``."""
    lt_ctx = _load_live_tuning_context(canonical_rom)
    if lt_ctx is None:
        return None
    lt_sec = sections.get("LT_CFG")
    if lt_sec is None:
        raise ValueError(f"{canonical_rom}: live_tuning context present without LT_CFG section")

    emit_by_addr, axisview_addrs = _load_offline_stock_models(
        canonical_rom,
        layout_id,
        stock_entry,
        root=root,
        census_cache={} if census_cache is None else census_cache,
    )
    stock_working, stock_models_by_id = _classify_stock_tables(
        stock_entry, emit_by_addr, axisview_addrs, lt_ctx
    )
    slot_working = _classify_map_slot_tables(overlay_tables, stock_models_by_id, sections, lt_ctx)
    combined = [*stock_working, *slot_working]
    _annotate_live_tuning(combined, lt_ctx)

    ms_adapter_only_addrs = _ms_adapter_only_stock_addrs(canonical_rom)
    table_lt, axis_lt = _extract_table_and_axis_live_tuning(combined, ms_adapter_only_addrs)
    base_windows, feature_windows = _split_allowed_windows(lt_ctx["allowed_windows"], sections)

    rom_meta = lt_ctx["rom_meta"]
    raw_pm = dict(rom_meta["protocol_meta"])
    config_addr = int(raw_pm.pop("config_addr"))
    lt_base = int(lt_sec["base"])
    lt_size = int(lt_sec["size"])
    config_offset = config_addr - lt_base
    if not (0 <= config_offset < lt_size):
        raise ValueError(
            f"{canonical_rom}: LT_CFG config_addr {config_addr:#x} outside "
            f"[{lt_base:#x}, {lt_base + lt_size:#x})"
        )
    protocol_meta = {
        "config_section_id": "LT_CFG",
        "config_offset": config_offset,
        **raw_pm,
    }

    return {
        "protocol": rom_meta["protocol"],
        "bus_coexistence": rom_meta["bus_coexistence"],
        "safety_semantics": list(rom_meta["safety_semantics"]),
        "base_allowed_windows": base_windows,
        "feature_allowed_windows": feature_windows,
        "base_capabilities": ["ram_overlay", "direct_scalar"],
        "feature_capabilities": {"map_switching": ["ms_limiter_shadow"]},
        "protocol_meta": protocol_meta,
        "table_live_tuning": table_lt,
        "axis_live_tuning": axis_lt,
    }


__all__ = ["build_live_tuning_overlay"]
