"""Two-level Live Tuning overlay compiler for ``defs/patch-overlays/``.

Reuses ``tools/mapkit/build_rom_defs_live.py`` classification against strictly
stock ``defs/rom-defs/`` tables and Map 2..5 overlay copies so ``live_tuning``
metadata lives exclusively in ``defs/patch-overlays/<layout>.overlay.json`` and
is materialized only when ``LTCF`` is detected in the target ROM binary.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from copy import deepcopy
from typing import TYPE_CHECKING, Any

from patches import runtime_targets
from tools.mapkit import editor_ranges
from tools.mapkit.build_rom_defs_live import (
    LiveTableCandidate,
    _annotate_live_tuning,
    _classify_live_tuning_table,
    _live_table_meta,
    _load_live_tuning_context,
)

if TYPE_CHECKING:
    from tools.mapkit import definition_model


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
    stock_model: definition_model.TargetDefinitionModel,
    lt_ctx: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Deep-copy stock tables and attach live_tuning classification for overlay extraction."""
    emit_by_addr = {int(m["addr"], 16): m for m in stock_model.emit}
    axisview_addrs = {int(a, 16) for a in stock_model.ovr.get("axisview", {})}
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


def build_live_tuning_overlay(
    canonical_rom: str,
    stock_model: definition_model.TargetDefinitionModel,
    stock_entry: Mapping[str, Any],
    overlay_tables: Sequence[Mapping[str, Any]],
    sections: Mapping[str, Mapping[str, int]],
) -> dict[str, Any] | None:
    """Build the section-relative two-level ``live_tuning`` overlay payload, or ``None``."""
    lt_ctx = _load_live_tuning_context(canonical_rom)
    if lt_ctx is None:
        return None
    lt_sec = sections.get("LT_CFG")
    if lt_sec is None:
        raise ValueError(f"{canonical_rom}: live_tuning context present without LT_CFG section")

    stock_working, stock_models_by_id = _classify_stock_tables(stock_entry, stock_model, lt_ctx)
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
