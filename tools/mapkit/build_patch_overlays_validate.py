"""Overlay table, overlap, coverage, and hygiene validators for ``build_patch_overlays``."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from tools.mapkit import calibrator_descriptions, editor_ranges, stock_calibrations


def _check_overlay_overlap(
    canonical_rom: str,
    tid: str,
    span: tuple[int, int, int | None],
    occupied_by_coord: list[tuple[int, int, int | None, str]],
) -> None:
    abs_addr, abs_end, mask = span
    byte_len = abs_end - abs_addr
    for o_start, o_end, o_mask, o_id in occupied_by_coord:
        if max(abs_addr, o_start) >= min(abs_end, o_end):
            continue
        disjoint_masks = (
            abs_addr == o_start
            and byte_len == (o_end - o_start)
            and mask is not None
            and o_mask is not None
            and (int(mask) & int(o_mask)) == 0
        )
        if not disjoint_masks:
            raise ValueError(
                f"{canonical_rom}: overlay table {tid!r} overlaps {o_id!r} at {abs_addr:#x}"
            )


@dataclass
class _ValidationCtx:
    canonical_rom: str
    stock_ids: set[str]
    stock_spans: list[tuple[int, int, str]]
    sections: Mapping[str, Mapping[str, int]]
    seen_ids: set[str]
    occupied_by_coord: list[tuple[int, int, int | None, str]]


def _validate_single_overlay_table(
    ctx: _ValidationCtx,
    tbl: Mapping[str, Any],
) -> dict[str, Any]:
    canonical_rom = ctx.canonical_rom
    tid = str(tbl["id"])
    if not tid.startswith("patch:"):
        raise ValueError(f"{canonical_rom}: overlay table id {tid!r} must start with 'patch:'")
    if tid in ctx.seen_ids or tid in ctx.stock_ids:
        raise ValueError(f"{canonical_rom}: duplicate or colliding overlay table id {tid!r}")
    ctx.seen_ids.add(tid)

    compare_base = tbl.get("compare_base_table_id")
    if compare_base is not None and (compare_base not in ctx.stock_ids or compare_base == tid):
        raise ValueError(
            f"{canonical_rom}: {tid!r} has invalid compare_base_table_id {compare_base!r}"
        )
    if "address" in tbl:
        raise ValueError(
            f"{canonical_rom}: overlay table {tid!r} must use (section_id, offset), not address"
        )
    sec_id = str(tbl["section_id"])
    sec = ctx.sections.get(sec_id)
    if sec is None:
        raise ValueError(f"{canonical_rom}: {tid!r} references unknown section {sec_id!r}")
    off = int(tbl["offset"])
    width = editor_ranges.STORAGE_BYTES[str(tbl["storage_type"])]
    byte_len = width * int(tbl.get("size_x", 1)) * int(tbl.get("size_y", 1))
    if not (off >= 0 and off + byte_len <= int(sec["size"])):
        raise ValueError(
            f"{canonical_rom}: {tid!r} ({sec_id}+{off:#x}, {byte_len}B) exceeds section size"
        )
    abs_addr = int(sec["base"]) + off
    hit = stock_calibrations.span_overlaps(ctx.stock_spans, abs_addr, abs_addr + byte_len)
    if hit is not None:
        raise ValueError(
            f"{canonical_rom}: overlay table {tid!r} at {abs_addr:#x} overlaps stock {hit}"
        )
    mask = tbl.get("bit_mask")
    _check_overlay_overlap(
        canonical_rom, tid, (abs_addr, abs_addr + byte_len, mask), ctx.occupied_by_coord
    )
    ctx.occupied_by_coord.append((abs_addr, abs_addr + byte_len, mask, tid))

    desc = str(tbl.get("description") or "")
    if not desc.strip():
        raise ValueError(f"{canonical_rom}: overlay table {tid!r} has empty description")
    hygiene = calibrator_descriptions.find_hygiene_violations(desc)
    if hygiene:
        raise ValueError(f"{canonical_rom}: overlay table {tid!r} hygiene failed: {hygiene}")

    resolved = dict(tbl)
    resolved["address"] = abs_addr
    return resolved


def validate_overlay_tables(
    canonical_rom: str,
    stock_entry: Mapping[str, Any],
    shard: Mapping[str, Any],
    sections: Mapping[str, Mapping[str, int]],
) -> None:
    """Validate section-relative bounds, disjointness, coverage, renames, and live_tuning IDs."""
    ctx = _ValidationCtx(
        canonical_rom=canonical_rom,
        stock_ids={str(t["id"]) for t in stock_entry["tables"]},
        stock_spans=stock_calibrations.collect_table_spans(stock_entry["tables"]),
        sections=sections,
        seen_ids=set(),
        occupied_by_coord=[],
    )
    resolved_tables = [_validate_single_overlay_table(ctx, tbl) for tbl in shard["tables"]]
    editor_ranges.require_json_coverage(canonical_rom, {"tables": resolved_tables})

    for feat_renames in (shard.get("table_renames") or {}).values():
        for stock_id in feat_renames:
            if stock_id not in ctx.stock_ids:
                raise ValueError(
                    f"{canonical_rom}: table_renames references unknown stock table {stock_id!r}"
                )

    lt = shard.get("live_tuning")
    if isinstance(lt, Mapping):
        valid_ids = ctx.stock_ids | ctx.seen_ids
        for tid in lt.get("table_live_tuning") or {}:
            if tid not in valid_ids:
                raise ValueError(
                    f"{canonical_rom}: table_live_tuning references unknown table {tid!r}"
                )
        for ax_entry in lt.get("axis_live_tuning") or ():
            if ax_entry["table_id"] not in valid_ids:
                raise ValueError(
                    f"{canonical_rom}: axis_live_tuning references unknown table "
                    f"{ax_entry['table_id']!r}"
                )


__all__ = ["validate_overlay_tables"]
