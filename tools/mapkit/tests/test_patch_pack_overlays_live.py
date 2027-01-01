"""Tests for offline Live Tuning overlay model reconstruction parity."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from romcore import rom_defs_pack

from tools.mapkit import build_rom_defs_live, definition_model, stock_calibrations
from tools.mapkit._patch_pack_overlays_live import (
    _load_offline_stock_models,
    _read_source_census_models,
)

ROOT = Path(__file__).resolve().parents[3]
_INTERP_FAMILIES: frozenset[str] = frozenset({"explicit", "implicit", "implicit-2d"})


def test_read_source_census_models_collects_steps_across_duplicate_rows(tmp_path: Path) -> None:
    reg_dir = tmp_path / "defs" / "registries"
    l0_dir = tmp_path / "l0" / "demo"
    reg_dir.mkdir(parents=True)
    l0_dir.mkdir(parents=True)
    (reg_dir / "DEMO.interp.csv").write_text(
        "kernel,wrapper,family,width,height,step\n"
        "00040000,00040100,implicit,16,,16\n"
        "00040000,00040110,implicit,16,,32\n",
        encoding="utf-8",
    )
    (l0_dir / "accessors.40000.csv").write_text(
        "site,func,wrapper,df_r4,df_r5\n"
        "00050000,00050000,00040100,00012000,\n"
        "00050010,00050010,00040110,00012000,\n",
        encoding="utf-8",
    )
    cache: dict[tuple[str, str], dict[int, dict[str, Any]]] = {}
    models = _read_source_census_models("DEMO", "demo", tmp_path, cache)
    assert models[0x12000]["steps"] == [16, 32]


@pytest.mark.graph
@pytest.mark.parametrize(("canonical_rom", "layout_id"), (("JK08A", "7mfk"), ("1ME3B", "1me3b")))
def test_offline_stock_models_match_graph_target_definition_model(
    canonical_rom: str,
    layout_id: str,
) -> None:
    stock_entry = rom_defs_pack.unfreeze(
        rom_defs_pack.load_resolved_pack(ROOT / "defs" / "rom-defs")[canonical_rom]
    )
    offline_models, offline_axisviews = _load_offline_stock_models(
        canonical_rom,
        layout_id,
        stock_entry,
        root=ROOT,
        census_cache={},
    )
    graph_model = definition_model.build_target_model(
        canonical_rom, include_patch_projections=False
    )

    graph_axisviews = {int(a, 16) for a in graph_model.ovr.get("axisview", {})}
    assert offline_axisviews == graph_axisviews

    stock_cal_addrs = frozenset(
        addr
        for spec in stock_calibrations.tables_for_layout(layout_id)
        for addr in (spec.addr.get(layout_id), spec.mirror_addr.get(layout_id))
        if addr is not None
    )
    graph_emit_by_addr = {
        int(m["addr"], 16): m for m in graph_model.emit if int(m["addr"], 16) not in stock_cal_addrs
    }
    assert set(graph_emit_by_addr) <= set(offline_models)

    for addr, g_model in sorted(graph_emit_by_addr.items()):
        o_model = offline_models[addr]
        if g_model["family"] in _INTERP_FAMILIES:
            assert o_model["family"] == g_model["family"], (canonical_rom, hex(addr))
            assert sorted(o_model.get("steps") or ()) == sorted(g_model.get("steps") or ()), (
                canonical_rom,
                hex(addr),
            )
            assert set(o_model.get("axis_x") or ()) == set(g_model.get("axis_x") or ()), (
                canonical_rom,
                hex(addr),
            )
        else:
            assert o_model["family"] not in _INTERP_FAMILIES, (canonical_rom, hex(addr))
        assert o_model["dims"] == g_model["dims"], (canonical_rom, hex(addr))
        assert o_model["width"] == g_model["width"], (canonical_rom, hex(addr))
        assert o_model.get("height") == g_model.get("height"), (canonical_rom, hex(addr))
        assert definition_model.is_scalar_1d(o_model) == definition_model.is_scalar_1d(g_model), (
            canonical_rom,
            hex(addr),
        )

    # End-to-end classification parity across every stock ROM table.
    lt_ctx = build_rom_defs_live._load_live_tuning_context(canonical_rom)
    assert lt_ctx is not None
    for tbl in stock_entry["tables"]:
        addr = tbl.get("address")
        if tbl["type"] in ("Switch", "BitwiseSwitch") or addr is None:
            continue
        addr_i = int(addr)
        byte_len = build_rom_defs_live._table_byte_len(tbl)
        storage = str(tbl.get("storage_type") or "")
        length = int(tbl.get("size_x", 1))
        cand_off = build_rom_defs_live.LiveTableCandidate(
            address=addr_i,
            byte_len=byte_len,
            model=offline_models.get(addr_i),
            x_axis=tbl.get("x_axis"),
            is_axisview=addr_i in offline_axisviews,
            storage_type=storage,
            length=length,
        )
        cand_grp = build_rom_defs_live.LiveTableCandidate(
            address=addr_i,
            byte_len=byte_len,
            model=graph_emit_by_addr.get(addr_i),
            x_axis=tbl.get("x_axis"),
            is_axisview=addr_i in graph_axisviews,
            storage_type=storage,
            length=length,
        )
        assert build_rom_defs_live._classify_live_tuning_table(
            cand_off, lt_ctx
        ) == build_rom_defs_live._classify_live_tuning_table(cand_grp, lt_ctx), (
            canonical_rom,
            tbl["id"],
        )
