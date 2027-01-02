"""Tests for ``VqRomDefinitionOverlayProvider`` and sharded ``defs/patch-pack/``."""

from __future__ import annotations

import json
import types
import zipfile
from pathlib import Path
from typing import Any

import nulz_studio_sdk as sdk
import pytest
from romcore import rom_defs_pack

from patches import build_rom, layout_build_spec, rom_address_profiles, runtime_targets
from patches.live_tuning import live_tuning as lt_patch
from tools.ci import package_defs
from tools.nulz_vq_plugin import (
    build_plugin_zip,
    data_pack,
    data_pack_patch,
    rom_overlays,
    rom_resolver,
)
from tools.rom_builder import builder as rb_builder
from tools.rom_builder import errors as rb_errors
from tools.rom_builder import patch_pack, relocator, vqbh

ROOT = Path(__file__).resolve().parents[2]
ROM_DEFS_PATH = ROOT / "defs" / "rom-defs"
PATCH_PACK_PATH = ROOT / "defs" / "patch-pack"

_ALL_PATCHED_ROMS = (
    "JK08A",
    "JK00A",
    "JK03A",
    "JK03B",
    "JK00C",
    "JK00D",
    "JK78C",
    "1ND0A",
    "1ND3B",
    "JU66B",
    "1ME3B",
    "1EK7A",
)

_CANONICAL_LAYOUT_FEATURES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "JK08A",
        "7mfk",
        ("map_switching", "launch_control", "can_telemetry", "rotational_idle", "live_tuning"),
    ),
    ("1ME3B", "1me3b", ("map_switching", "live_tuning")),
    ("JK00C", "jk00c", ("map_switching", "can_telemetry")),
    ("JK00D", "jk00d", ("map_switching", "can_telemetry")),
    ("JK78C", "jk78c", ("map_switching", "can_telemetry")),
    ("1ND0A", "1nd", ("map_switching", "can_telemetry")),
    ("1EK7A", "1ek7a", ("map_switching", "can_telemetry")),
)


def _fake_base_def(xmlid: str) -> Any:
    return types.SimpleNamespace(rom_id=types.SimpleNamespace(xmlid=xmlid))


def _added_by_id(overlay: sdk.RomDefinitionOverlay) -> dict[str, sdk.OverlayTableSpec]:
    out: dict[str, sdk.OverlayTableSpec] = {}
    for spec in overlay.added_tables:
        assert isinstance(spec, sdk.OverlayTableSpec)
        out[spec.id] = spec
    return out


def _added_ids(overlay: sdk.RomDefinitionOverlay) -> set[str]:
    return set(_added_by_id(overlay))


def _restore_section(buf: bytearray, stock: bytes, sec: dict[str, int]) -> None:
    base = int(sec["base"])
    size = int(sec["size"])
    buf[base : base + size] = stock[base : base + size]


def _erase_vqbh_slot(image: bytes, layout_id: str) -> bytes:
    buf = bytearray(image)
    anchor = vqbh.default_header_anchor_addr(layout_id, len(buf))
    buf[anchor : anchor + vqbh.VQBH_SLOT_SIZE] = b"\xff" * vqbh.VQBH_SLOT_SIZE
    return bytes(buf)


def test_overlay_provider_implements_sdk_protocol_and_metadata() -> None:
    provider = rom_overlays.VqRomDefinitionOverlayProvider()
    assert isinstance(provider, sdk.RomDefinitionOverlayProvider)
    assert provider.provider_id == "nulz.vq.patch_overlays"
    assert provider.display_name == "Nissan VQ HR Patch Overlays"
    assert provider.priority == 100


def test_patch_overlay_shards_use_section_relative_addressing_only() -> None:
    index_doc = patch_pack.load_patch_pack_index(PATCH_PACK_PATH)
    assert index_doc["schema_version"] == 1
    assert index_doc["pack_format"] == "patch-pack-sharded-v1"
    assert index_doc["pack_format"] != "sharded-v1"
    expected_layouts = sorted(rom_address_profiles.load_layout_registry())
    actual_layouts = sorted(index_doc["layouts"])
    assert actual_layouts == expected_layouts
    assert len(actual_layouts) >= 33

    ov_common = index_doc["overlay_descriptors"]
    features = ov_common["features"]
    assert ov_common["shared_tables"]
    for tbl in ov_common["shared_tables"]:
        assert "address" not in tbl
        assert isinstance(tbl["section_id"], str) and tbl["section_id"]
        assert isinstance(tbl["offset"], int)
        assert tbl["id"].startswith("patch:")
        assert tbl["feature_id"] in features

    for lid, layout_entry in sorted(index_doc["layouts"].items()):
        shard = patch_pack.load_patch_pack_shard(
            PATCH_PACK_PATH / layout_entry["file"],
            expected_layout_id=lid,
            index_doc=index_doc,
            verify_hash=True,
        )
        ov_desc = shard["overlay_descriptor"]
        sections = ov_desc["sections"]
        assert ov_desc["map_slots"]
        for raw_slot in ov_desc["map_slots"]:
            slot = patch_pack.decode_overlay_map_slot(raw_slot)
            assert slot["section_id"] in sections
            assert isinstance(slot["offset"], int)
            assert slot["id"].startswith("patch:")
            assert slot["feature_id"] in features
        lt = ov_desc.get("live_tuning")
        if lt is not None:
            pm = lt["protocol_meta"]
            assert "config_addr" not in pm
            assert pm["config_section_id"] == "LT_CFG"


def test_stock_roms_return_known_stock_with_zero_shard_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pack = data_pack.discover_default_data_pack()
    patch_pack_shard_reads: list[str] = []
    rom_def_reads: list[str] = []
    orig_pp_shard = data_pack.VqDataPack.load_patch_pack_shard
    orig_rom_entry = data_pack.VqDataPack.load_rom_def_entry

    def _spy_pp_shard(
        self: data_pack.VqDataPack, layout_id: str, *, index_doc: Any = None
    ) -> dict[str, Any] | None:
        patch_pack_shard_reads.append(layout_id)
        return orig_pp_shard(self, layout_id, index_doc=index_doc)

    def _spy_rom_entry(self: data_pack.VqDataPack, xmlid: str) -> dict[str, Any] | None:
        rom_def_reads.append(xmlid)
        return orig_rom_entry(self, xmlid)

    monkeypatch.setattr(data_pack.VqDataPack, "load_patch_pack_shard", _spy_pp_shard)
    monkeypatch.setattr(data_pack.VqDataPack, "load_rom_def_entry", _spy_rom_entry)
    provider = rom_overlays.VqRomDefinitionOverlayProvider(data_pack=pack)
    resolver = rom_resolver.VqRomImageResolver(data_pack=pack, overlay_provider=provider)

    for rom in _ALL_PATCHED_ROMS:
        target = runtime_targets.load_runtime_target(rom)
        res = provider.resolve_overlay(target.stock_image.data, _fake_base_def(rom))
        assert res is not None, f"expected known_stock resolution for {rom}"
        assert res.match_kind == "known_stock"
        assert res.overlay is None
        assert res.base_xmlid == rom
        assert res.code_layout_id != ""
        assert res.checksum_layout_id == target.checksum_layout.key
        assert res.warnings == ()

    # Resolver catalog + stock classification also performs zero patch-pack shard reads.
    jk_stock = runtime_targets.load_runtime_target("JK08A").stock_image.data
    img_res = resolver.resolve_image(jk_stock)
    assert img_res is not None
    assert img_res.match_kind == "known_stock"
    assert img_res.overlay is None

    # Non-donor qualified layouts (all 33 in patch-pack) also return known_stock with 0 shard reads.
    res_1nh0c = provider.resolve_overlay(bytes(0x100000), _fake_base_def("1NH0C"))
    assert res_1nh0c is not None
    assert res_1nh0c.match_kind == "known_stock"
    assert res_1nh0c.code_layout_id == "1nh0c"
    assert res_1nh0c.overlay is None

    assert patch_pack_shard_reads == [], (
        f"stock ROMs must never load patch-pack shards: {patch_pack_shard_reads}"
    )
    assert rom_def_reads == [], f"stock ROMs must never load rom-def shards: {rom_def_reads}"


def test_non_vq_and_deferred_roms_return_none() -> None:
    provider = rom_overlays.VqRomDefinitionOverlayProvider()
    for xmlid in ("SUBARU_A2WC522N", "JK04C", "6GG0A", "6GG0C", ""):
        assert provider.resolve_overlay(bytes(0x180000), _fake_base_def(xmlid)) is None


def test_wrong_image_length_fails_closed_with_warning_and_zero_shard_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pack = data_pack.discover_default_data_pack()
    shard_reads: list[str] = []
    monkeypatch.setattr(
        data_pack.VqDataPack,
        "load_patch_pack_shard",
        lambda _self, lid, **_kw: shard_reads.append(lid) or None,
    )
    provider = rom_overlays.VqRomDefinitionOverlayProvider(data_pack=pack)

    res = provider.resolve_overlay(b"\x00" * 1024, _fake_base_def("JK08A"))
    assert res is not None
    assert res.match_kind == "known_stock"
    assert res.overlay is None
    assert len(res.warnings) == 1
    assert "flash size" in res.warnings[0]
    assert shard_reads == []


@pytest.mark.parametrize(("rom", "layout_id", "expected_features"), _CANONICAL_LAYOUT_FEATURES)
def test_built_patched_images_materialize_expected_overlays_across_all_layouts(
    rom: str,
    layout_id: str,
    expected_features: tuple[str, ...],
) -> None:
    by_rom = rom_defs_pack.load_resolved_pack(ROM_DEFS_PATH)
    stock_tables_by_id = {tbl["id"]: tbl for tbl in by_rom[rom]["tables"]}
    target = runtime_targets.load_runtime_target(rom)
    built = build_rom.build_image(target.stock_image.data, rom=rom)

    provider = rom_overlays.VqRomDefinitionOverlayProvider()
    res = provider.resolve_overlay(built.data, _fake_base_def(rom))
    assert res is not None
    assert res.match_kind == "patched"
    assert res.code_layout_id == layout_id
    assert res.checksum_layout_id == target.checksum_layout.key
    assert res.base_xmlid == rom
    assert res.overlay is not None
    assert res.details["patch_format"] == "vq_build_header"
    assert res.details["vq_build_header"] is not None
    assert res.details["vq_build_header"]["header_version"] == 2
    assert res.details["vq_build_header"]["code_layout_id"] == layout_id

    overlay = res.overlay
    assert tuple(f.id for f in overlay.detected_features) == expected_features
    ms_feat = overlay.feature_by_id("map_switching")
    assert ms_feat is not None
    assert ms_feat.source == "nulz.vq.patch_overlays"
    assert ms_feat.details["mspe"] is True

    # Every rename targets a real stock table ID and preserves table.id.
    assert overlay.table_renames
    for stock_id, display_name in overlay.table_renames.items():
        assert stock_id in stock_tables_by_id
        assert display_name == f"Map 1 - {stock_tables_by_id[stock_id]['name']}"

    # Every added table has an address-independent logical ID and valid resolved address.
    assert overlay.added_tables
    seen_added: set[str] = set()
    for spec in overlay.added_tables:
        assert isinstance(spec, sdk.OverlayTableSpec)
        assert spec.id.startswith("patch:")
        assert spec.id not in stock_tables_by_id
        assert spec.id not in seen_added
        seen_added.add(spec.id)
        assert spec.address is not None
        assert 0 <= spec.address < len(built.data)
        assert spec.feature_id in expected_features
        if spec.id.startswith("patch:map_switching:slot"):
            assert spec.compare_base_table_id in stock_tables_by_id
        else:
            assert spec.compare_base_table_id is None

    if "live_tuning" in expected_features:
        assert overlay.live_tuning is not None
        assert overlay.live_tuning.protocol == "vq_ramtune_v1"
        assert "ram_overlay" in overlay.live_tuning.capabilities
        assert "ms_limiter_shadow" in overlay.live_tuning.capabilities
        expected_windows = (
            lt_patch.ME3B_ALLOWED_WINDOWS
            if layout_id == "1me3b"
            else lt_patch.JK08A_ALLOWED_WINDOWS
        )
        assert overlay.live_tuning.allowed_windows == expected_windows
        assert overlay.table_live_tuning
        assert overlay.axis_live_tuning
    else:
        assert overlay.live_tuning is None
        assert overlay.table_live_tuning == {}
        assert overlay.axis_live_tuning == {}


@pytest.mark.parametrize(("sibling_rom", "layout_id"), (("JK00A", "7mfk"), ("1ND3B", "1nd")))
def test_exact_code_siblings_resolve_layout_overlays(sibling_rom: str, layout_id: str) -> None:
    target = runtime_targets.load_runtime_target(sibling_rom)
    built = build_rom.build_image(target.stock_image.data, rom=sibling_rom)
    provider = rom_overlays.VqRomDefinitionOverlayProvider()
    res = provider.resolve_overlay(built.data, _fake_base_def(sibling_rom))
    assert res is not None
    assert res.match_kind == "patched"
    assert res.code_layout_id == layout_id
    assert res.base_xmlid == sibling_rom
    assert res.overlay is not None
    assert res.overlay.feature_by_id("map_switching") is not None


def test_partial_feature_subsets_and_fail_closed_probe_corruptions_on_jk08a() -> None:
    target = runtime_targets.load_runtime_target("JK08A")
    stock = target.stock_image.data
    full = _erase_vqbh_slot(build_rom.build_image(stock, rom="JK08A").data, "7mfk")

    provider = rom_overlays.VqRomDefinitionOverlayProvider()
    index_doc = provider._ensure_index()
    assert index_doc is not None
    layout_entry = next(e for e in index_doc["layouts"] if e["layout_id"] == "7mfk")
    sections = layout_entry["sections"]
    ms_call_addr = int(layout_entry["probes"]["map_switching"]["all_of"][0]["address"])

    # 1. MS only (without MSPE, LC, RI, LT).
    ms_only = bytearray(full)
    for sec_id in ("MS_PE", "LC_CFG", "RI_CFG", "LT_CFG"):
        _restore_section(ms_only, stock, sections[sec_id])
    res_ms = provider.resolve_overlay(bytes(ms_only), _fake_base_def("JK08A"))
    assert res_ms is not None and res_ms.overlay is not None
    assert tuple(f.id for f in res_ms.overlay.detected_features) == ("map_switching",)
    ms_info = res_ms.overlay.feature_by_id("map_switching")
    assert ms_info is not None and ms_info.details["mspe"] is False
    ms_ids = _added_ids(res_ms.overlay)
    assert any(tid.startswith("patch:map_switching:mscf:") for tid in ms_ids)
    assert not any(tid.startswith("patch:map_switching:mspe:") for tid in ms_ids)
    assert not any(tid.startswith("patch:launch_control:") for tid in ms_ids)
    assert not any(tid.startswith("patch:rotational_idle:") for tid in ms_ids)
    assert res_ms.overlay.live_tuning is None

    # 2. MS + LC (without RI, LT; MSPE intact).
    ms_lc = bytearray(full)
    for sec_id in ("RI_CFG", "LT_CFG"):
        _restore_section(ms_lc, stock, sections[sec_id])
    res_ms_lc = provider.resolve_overlay(bytes(ms_lc), _fake_base_def("JK08A"))
    assert res_ms_lc is not None and res_ms_lc.overlay is not None
    assert tuple(f.id for f in res_ms_lc.overlay.detected_features) == (
        "map_switching",
        "launch_control",
    )
    ms_lc_ids = _added_ids(res_ms_lc.overlay)
    assert any(tid.startswith("patch:map_switching:mspe:") for tid in ms_lc_ids)
    assert any(tid.startswith("patch:launch_control:") for tid in ms_lc_ids)
    assert not any(tid.startswith("patch:rotational_idle:") for tid in ms_lc_ids)

    # 3. LT only (without MS, LC, RI): two-level live_tuning excludes MS_SLOTS,
    #    ms_limiter_shadow capability, requires_mscf scalars, and Map 2..5 entries.
    lt_only = bytearray(full)
    lt_only[ms_call_addr : ms_call_addr + 4] = stock[ms_call_addr : ms_call_addr + 4]
    for sec_id in ("MS_CFG", "MS_PE", "LC_CFG", "RI_CFG"):
        _restore_section(lt_only, stock, sections[sec_id])
    res_lt = provider.resolve_overlay(bytes(lt_only), _fake_base_def("JK08A"))
    assert res_lt is not None and res_lt.overlay is not None
    assert tuple(f.id for f in res_lt.overlay.detected_features) == ("live_tuning",)
    assert res_lt.overlay.table_renames == {}
    assert res_lt.overlay.added_tables == ()
    lt_meta = res_lt.overlay.live_tuning
    assert lt_meta is not None
    assert lt_meta.allowed_windows == ((0x8200, 0x20000),)
    assert lt_meta.capabilities == frozenset({"ram_overlay", "direct_scalar"})
    assert "ms_limiter_shadow" not in lt_meta.capabilities
    assert all(
        not scalar.get("requires_mscf", False) for scalar in lt_meta.protocol_meta["direct_scalars"]
    )
    assert res_lt.overlay.table_live_tuning
    # 7MFK DFCO + Idle Ignition stock tables remain live-tunable in LT-only mode
    # (modular LT-only installs conditional hooks when map_switching is absent),
    # while Map 2..5 slots and ms_limiter_shadow remain gated on map_switching.
    jk08a_stock_ids = {
        "0x126E4:DFCO Hold RPM Threshold",
        "0x12718:DFCO Entry RPM Threshold",
        "0x12818:DFCO Full Restore RPM Threshold",
        "0x1298C:DFCO Low-Speed Intermediate Restore RPM Threshold",
        "0x12196:Timing-State Addend - Default/Post-Transition",
        "0x1219E:Timing-State Addend - Warm DFCO Transition",
        "0x09A1A:Ignition Timing Surface - High-Octane State",
        "0x09B1A:Ignition Timing Surface - High-Detonation State",
        "0x0A29A:Fuel Compensation - Main",
        "0x0B33A:Exhaust CVTC Target - Main",
    }
    res_full = provider.resolve_overlay(full, _fake_base_def("JK08A"))
    assert res_full is not None and res_full.overlay is not None
    assert res_full.details["patch_format"] == "legacy_vq_magic"
    assert res_full.details["vq_build_header"] is None
    assert jk08a_stock_ids <= set(res_full.overlay.table_live_tuning)
    assert jk08a_stock_ids <= set(res_lt.overlay.table_live_tuning)
    for tid, tmeta in res_lt.overlay.table_live_tuning.items():
        assert not tid.startswith("patch:map_switching:")
        assert tmeta.protocol_meta.get("capability") != "ms_limiter_shadow"
    for tid, _axis in res_lt.overlay.axis_live_tuning:
        assert not tid.startswith("patch:map_switching:")

    # 4. Corrupted MSCF sentinel fails closed for map_switching only.
    bad_mscf = bytearray(full)
    bad_mscf[int(sections["MS_CFG"]["base"]) + 0x1C] ^= 0xFF
    res_bad_mscf = provider.resolve_overlay(bytes(bad_mscf), _fake_base_def("JK08A"))
    assert res_bad_mscf is not None and res_bad_mscf.overlay is not None
    assert res_bad_mscf.overlay.feature_by_id("map_switching") is None
    assert res_bad_mscf.overlay.feature_by_id("launch_control") is not None
    assert res_bad_mscf.overlay.feature_by_id("rotational_idle") is not None
    assert res_bad_mscf.overlay.feature_by_id("live_tuning") is not None

    # 5. Unhooked selector_host_call fails closed for map_switching even when MSCF bytes are intact.
    unhooked_ms = bytearray(full)
    unhooked_ms[ms_call_addr : ms_call_addr + 4] = stock[ms_call_addr : ms_call_addr + 4]
    res_unhooked = provider.resolve_overlay(bytes(unhooked_ms), _fake_base_def("JK08A"))
    assert res_unhooked is not None and res_unhooked.overlay is not None
    assert res_unhooked.overlay.feature_by_id("map_switching") is None

    # 6. Corrupted MSPE sentinel drops only MSPE tables while preserving map_switching.
    bad_mspe = bytearray(full)
    bad_mspe[int(sections["MS_PE"]["base"]) + 0x0C] ^= 0xFF
    res_bad_mspe = provider.resolve_overlay(bytes(bad_mspe), _fake_base_def("JK08A"))
    assert res_bad_mspe is not None and res_bad_mspe.overlay is not None
    ms_info2 = res_bad_mspe.overlay.feature_by_id("map_switching")
    assert ms_info2 is not None and ms_info2.details["mspe"] is False
    assert not any(
        tid.startswith("patch:map_switching:mspe:") for tid in _added_ids(res_bad_mspe.overlay)
    )

    # 7. Corrupted LCCF / RICF / LTCF sentinels fail closed per feature.
    for sec_id, offset, dropped_feat in (
        ("LC_CFG", 46, "launch_control"),
        ("LC_CFG", 108, "launch_control"),
        ("RI_CFG", 12, "rotational_idle"),
        ("RI_CFG", 46, "rotational_idle"),
        ("LT_CFG", 20, "live_tuning"),
    ):
        corrupted = bytearray(full)
        corrupted[int(sections[sec_id]["base"]) + offset] ^= 0xFF
        res_c = provider.resolve_overlay(bytes(corrupted), _fake_base_def("JK08A"))
        assert res_c is not None and res_c.overlay is not None
        assert res_c.overlay.feature_by_id(dropped_feat) is None
        if dropped_feat == "live_tuning":
            assert res_c.overlay.live_tuning is None


def test_overlay_provider_zip_archive_matches_directory_pack(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    summary = build_plugin_zip.build_plugin_archive(output_dir=tmp_path / "dist", repo_root=ROOT)
    zip_pack = data_pack.load_data_pack_from_zip(summary.zip_path)
    dir_provider = rom_overlays.VqRomDefinitionOverlayProvider()
    zip_provider = rom_overlays.VqRomDefinitionOverlayProvider(data_pack=zip_pack)

    target = runtime_targets.load_runtime_target("JK08A")
    stock = target.stock_image.data
    patched = build_rom.build_image(stock, rom="JK08A").data

    # Zero shard reads from ZIP on stock ROM.
    zip_pp_shard_reads: list[str] = []
    zip_rom_def_reads: list[str] = []
    orig_pp_shard = data_pack.VqDataPack.load_patch_pack_shard
    orig_rom_entry = data_pack.VqDataPack.load_rom_def_entry

    def _spy_pp_shard(
        self: data_pack.VqDataPack, layout_id: str, *, index_doc: Any = None
    ) -> dict[str, Any] | None:
        if self is zip_pack:
            zip_pp_shard_reads.append(layout_id)
        return orig_pp_shard(self, layout_id, index_doc=index_doc)

    def _spy_rom_entry(self: data_pack.VqDataPack, xmlid: str) -> dict[str, Any] | None:
        if self is zip_pack:
            zip_rom_def_reads.append(xmlid)
        return orig_rom_entry(self, xmlid)

    monkeypatch.setattr(data_pack.VqDataPack, "load_patch_pack_shard", _spy_pp_shard)
    monkeypatch.setattr(data_pack.VqDataPack, "load_rom_def_entry", _spy_rom_entry)
    stock_res = zip_provider.resolve_overlay(stock, _fake_base_def("JK08A"))
    assert stock_res is not None
    assert stock_res.match_kind == "known_stock"
    assert stock_res.overlay is None
    assert zip_pp_shard_reads == []
    assert zip_rom_def_reads == []

    # Patched ROM resolution from ZIP matches repo directory pack identically via lazy shard load.
    dir_res = dir_provider.resolve_overlay(patched, _fake_base_def("JK08A"))
    zip_res = zip_provider.resolve_overlay(patched, _fake_base_def("JK08A"))
    assert dir_res == zip_res
    assert zip_pp_shard_reads == ["7mfk"]
    assert zip_rom_def_reads == ["JK08A"]
    # Second resolution hits the per-layout shard cache without re-reading the ZIP.
    assert zip_provider.resolve_overlay(patched, _fake_base_def("JK08A")) == zip_res
    assert zip_pp_shard_reads == ["7mfk"]


def test_live_tuning_only_gating_on_1me3b_keeps_stock_tables_and_gates_ms_only() -> None:
    target = runtime_targets.load_runtime_target("1ME3B")
    stock = target.stock_image.data
    spec = layout_build_spec.build_layout_spec("1ME3B")
    bundle = relocator.load_bundle(ROOT / "patches" / "archetype-templates.json")
    full = rb_builder.build_rom(
        stock,
        spec,
        bundle,
        rb_builder.BuildRequest(features=("map_switching", "live_tuning")),
    ).data
    lt_only = rb_builder.build_rom(
        stock,
        spec,
        bundle,
        rb_builder.BuildRequest(features=("live_tuning",)),
    ).data

    provider = rom_overlays.VqRomDefinitionOverlayProvider()
    res_full = provider.resolve_overlay(full, _fake_base_def("1ME3B"))
    res_lt = provider.resolve_overlay(lt_only, _fake_base_def("1ME3B"))
    assert res_full is not None and res_full.overlay is not None
    assert res_lt is not None and res_lt.overlay is not None

    assert tuple(f.id for f in res_lt.overlay.detected_features) == ("live_tuning",)
    assert res_lt.overlay.table_renames == {}
    assert res_lt.overlay.added_tables == ()
    assert res_lt.overlay.live_tuning is not None
    assert res_lt.overlay.live_tuning.allowed_windows == ((0x8200, 0x20000),)
    assert res_lt.overlay.live_tuning.capabilities == frozenset({"ram_overlay", "direct_scalar"})
    assert all(
        not scalar.get("requires_mscf", False)
        for scalar in res_lt.overlay.live_tuning.protocol_meta["direct_scalars"]
    )

    me3b_stock_ids = {
        "0x0A0F4:Fuel Compensation - Main - Default",
        "0x0A1F4:Fuel Compensation - Main - Alternate",
        "0x0A344:Ignition Timing Surface - VVEL State Codes 2 and 8",
        "0x0A444:Ignition Timing Surface - VVEL State Code 1",
        "0x0A544:Ignition Timing Surface - VVEL State Code 3",
        "0x0A5C4:Ignition Timing Surface - VVEL State Code 5",
        "0x0A604:Ignition Timing Surface - VVEL State Codes 6 and 7",
        "0x0A644:Ignition Timing Surface - VVEL State Code 4",
        "0x13A1E:Timing-State Addend - Default/Post-Transition",
        "0x13A26:Timing-State Addend - Warm DFCO Transition - Default",
        "0x13A2E:Timing-State Addend - Warm DFCO Transition - Alternate",
        "0x13ED8:DFCO Hold RPM Threshold",
        "0x13F38:DFCO Entry RPM Threshold",
        "0x14008:DFCO Full Restore RPM Threshold",
        "0x14174:DFCO Low-Speed Intermediate Restore RPM Threshold",
    }
    assert me3b_stock_ids <= set(res_full.overlay.table_live_tuning)
    assert me3b_stock_ids <= set(res_lt.overlay.table_live_tuning)
    for tid, tmeta in res_lt.overlay.table_live_tuning.items():
        assert not tid.startswith("patch:map_switching:")
        assert tmeta.protocol_meta.get("capability") != "ms_limiter_shadow"

    lt_stock_axes = {key for key in res_lt.overlay.axis_live_tuning if key[0] in me3b_stock_ids}
    assert len(lt_stock_axes) == 14
    for tid, _axis in res_lt.overlay.axis_live_tuning:
        assert not tid.startswith("patch:map_switching:")


def test_patch_pack_index_does_not_hijack_sharded_rom_defs_zip_scan(tmp_path: Path) -> None:
    """Sorted ZIP index.json scan for sharded-v1 selects rom-defs cleanly in both zips."""
    plugin_summary = build_plugin_zip.build_plugin_archive(
        output_dir=tmp_path / "plugin", repo_root=ROOT
    )
    defs_zip = package_defs.build_package(tmp_path / "defs.zip", root=ROOT)

    # Plugin zip bundles data/patch-pack/index.json (pack_format="patch-pack-sharded-v1")
    # alongside data/rom-defs/index.json (pack_format="sharded-v1").
    with zipfile.ZipFile(plugin_summary.zip_path, "r") as zf:
        plugin_indexes = [
            name
            for name in sorted(zf.namelist())
            if name == "index.json" or name.endswith("/index.json")
        ]
        assert plugin_indexes == ["data/patch-pack/index.json", "data/rom-defs/index.json"]
        pp_doc = json.loads(zf.read("data/patch-pack/index.json").decode("utf-8"))
        assert pp_doc["pack_format"] == "patch-pack-sharded-v1"
        assert pp_doc["pack_format"] != "sharded-v1"
        plugin_sharded_matches = [
            member
            for member in plugin_indexes
            if json.loads(zf.read(member).decode("utf-8")).get("pack_format") == "sharded-v1"
        ]
        assert plugin_sharded_matches == ["data/rom-defs/index.json"]

    # Defs archive carries patch-pack and rom-defs index.json files only.
    with zipfile.ZipFile(defs_zip, "r") as zf:
        index_members = [
            name
            for name in sorted(zf.namelist())
            if name == "index.json" or name.endswith("/index.json")
        ]
        assert index_members == ["defs/patch-pack/index.json", "defs/rom-defs/index.json"]
        assert "defs/patch-overlays/index.json" not in index_members
        pp_defs_doc = json.loads(zf.read("defs/patch-pack/index.json").decode("utf-8"))
        assert pp_defs_doc["pack_format"] == "patch-pack-sharded-v1"
        assert pp_defs_doc["pack_format"] != "sharded-v1"
        sharded_matches = [
            member
            for member in index_members
            if json.loads(zf.read(member).decode("utf-8")).get("pack_format") == "sharded-v1"
        ]
        assert sharded_matches == ["defs/rom-defs/index.json"]


@pytest.mark.parametrize(
    "raw_index",
    (
        "{broken json",
        json.dumps({"schema_version": 1, "pack_format": "sharded-v1", "layouts": {}}),
        json.dumps(
            {
                "schema_version": 1,
                "pack_format": "patch-pack-sharded-v1",
                "layouts": "bad",
            }
        ),
    ),
)
def test_corrupted_patch_pack_index_fails_closed_repeatedly_in_dir_and_zip(
    tmp_path: Path,
    raw_index: str,
) -> None:
    target = runtime_targets.load_runtime_target("JK08A")
    stock = target.stock_image.data
    valid_pack = data_pack.discover_default_data_pack()

    # 1. Directory pack (both auto-discovered and manifest-backed).
    bad_dir = tmp_path / "bad-dir"
    (bad_dir / "patch-pack").mkdir(parents=True)
    (bad_dir / "patch-pack" / "index.json").write_text(raw_index, encoding="utf-8")
    dir_pack = data_pack.load_data_pack(bad_dir)
    assert dir_pack.has_patch_pack is True
    with pytest.raises(rb_errors.RomBuilderError):
        dir_pack.load_patch_pack_index()

    dir_provider = rom_overlays.VqRomDefinitionOverlayProvider(data_pack=dir_pack)
    with pytest.raises(rb_errors.RomBuilderError):
        dir_provider.resolve_overlay(stock, _fake_base_def("JK08A"))
    # Second call must keep failing closed (no sticky _index_loaded=True).
    with pytest.raises(rb_errors.RomBuilderError):
        dir_provider.resolve_overlay(stock, _fake_base_def("JK08A"))
    # Replacing the pack via set_data_pack() restores normal resolution.
    dir_provider.set_data_pack(valid_pack)
    recovered = dir_provider.resolve_overlay(stock, _fake_base_def("JK08A"))
    assert recovered is not None and recovered.match_kind == "known_stock"

    # 2. ZIP archive pack.
    bad_zip = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\npatch_pack = "patch-pack"\n')
        zf.writestr("data/patch-pack/index.json", raw_index)
    zip_pack = data_pack.load_data_pack_from_zip(bad_zip)
    assert zip_pack.has_patch_pack is True
    with pytest.raises(rb_errors.RomBuilderError):
        zip_pack.load_patch_pack_index()

    zip_provider = rom_overlays.VqRomDefinitionOverlayProvider(data_pack=zip_pack)
    with pytest.raises(rb_errors.RomBuilderError):
        zip_provider.resolve_overlay(stock, _fake_base_def("JK08A"))
    with pytest.raises(rb_errors.RomBuilderError):
        zip_provider.resolve_overlay(stock, _fake_base_def("JK08A"))


def test_overlay_provider_uses_per_rom_checksum_layout_by_rom_override(tmp_path: Path) -> None:
    pp_dir = tmp_path / "patch-pack"
    rd_dir = tmp_path / "rom-defs"
    pp_dir.mkdir(parents=True)
    rd_dir.mkdir(parents=True)
    tracked_index = json.loads((PATCH_PACK_PATH / "index.json").read_text(encoding="utf-8"))
    override_cs = tracked_index["layouts"]["jk00c"]["checksum_layout_id"]
    assert override_cs != tracked_index["layouts"]["7mfk"]["checksum_layout_id"]
    tracked_index["layouts"]["7mfk"]["checksum_layout_by_rom"]["JK00A"] = override_cs
    (pp_dir / "index.json").write_text(json.dumps(tracked_index, indent=2), encoding="utf-8")
    (pp_dir / "7mfk.json").write_bytes((PATCH_PACK_PATH / "7mfk.json").read_bytes())
    (rd_dir / "index.json").write_bytes((ROM_DEFS_PATH / "index.json").read_bytes())
    (rd_dir / "7mfk.romdef.json").write_bytes((ROM_DEFS_PATH / "7mfk.romdef.json").read_bytes())

    dp = data_pack.load_data_pack(tmp_path)
    provider = rom_overlays.VqRomDefinitionOverlayProvider(data_pack=dp)

    target = runtime_targets.load_runtime_target("JK00A")
    stock_res = provider.resolve_overlay(target.stock_image.data, _fake_base_def("JK00A"))
    assert stock_res is not None
    assert stock_res.match_kind == "known_stock"
    assert stock_res.checksum_layout_id == override_cs

    built = build_rom.build_image(target.stock_image.data, rom="JK00A").data
    patched_res = provider.resolve_overlay(built, _fake_base_def("JK00A"))
    assert patched_res is not None
    assert patched_res.match_kind == "patched"
    assert patched_res.checksum_layout_id == override_cs
    assert patched_res.details["patch_format"] == "vq_build_header"
    assert patched_res.details["vq_build_header"] is not None

    legacy_res = provider.resolve_overlay(_erase_vqbh_slot(built, "7mfk"), _fake_base_def("JK00A"))
    assert legacy_res is not None
    assert legacy_res.match_kind == "patched"
    assert legacy_res.checksum_layout_id == override_cs
    assert legacy_res.details["patch_format"] == "legacy_vq_magic"
    assert legacy_res.details["vq_build_header"] is None


@pytest.mark.parametrize("mode", ("dir", "zip"))
def test_vqbh_modular_builds_relocate_sections_and_live_tuning_in_dir_and_zip(
    tmp_path: Path,
    mode: str,
) -> None:
    if mode == "dir":
        dp = data_pack.discover_default_data_pack()
    else:
        summary = build_plugin_zip.build_plugin_archive(
            output_dir=tmp_path / "dist", repo_root=ROOT
        )
        dp = data_pack.load_data_pack_from_zip(summary.zip_path)

    ov_provider = rom_overlays.VqRomDefinitionOverlayProvider(data_pack=dp)
    resolver = rom_resolver.VqRomImageResolver(data_pack=dp, overlay_provider=ov_provider)
    pp_index = patch_pack.load_patch_pack_index(PATCH_PACK_PATH)
    stock_pack = rom_defs_pack.load_resolved_pack(ROM_DEFS_PATH)

    # 1. Modular 7mfk (MS + CAN + LT, with and without MSPE).
    jk_stock = runtime_targets.load_runtime_target("JK08A").stock_image.data
    jk_pp_shard = patch_pack.load_patch_pack_shard(
        PATCH_PACK_PATH / "7mfk.json",
        expected_layout_id="7mfk",
        index_doc=pp_index,
        verify_hash=True,
    )
    jk_shard = data_pack_patch.materialize_overlay_shard_from_patch_pack(
        pp_index,
        "7mfk",
        active_features=("map_switching", "can_telemetry", "live_tuning"),
        stock_tables_by_id={t["id"]: t for t in stock_pack["JK08A"]["tables"]},
        shard=jk_pp_shard,
    )
    for enable_mspe in (True, False):
        built = build_rom.build_image(
            jk_stock,
            rom="JK08A",
            features=("map_switching", "can_telemetry", "live_tuning"),
            enable_mspe=enable_mspe,
        )
        assert built.header_anchor_addr is not None
        hdr = vqbh.parse_vqbh(built.data, built.header_anchor_addr)
        assert hdr is not None
        sec_map = hdr.section_by_id
        assert sec_map["MS_SLOTS"].flash_addr != jk_shard["sections"]["MS_SLOTS"]["base"]
        assert sec_map["MS_SLOTS_ALT"].flash_addr != jk_shard["sections"]["MS_SLOTS_ALT"]["base"]
        assert sec_map["LT_CFG"].flash_addr != jk_shard["sections"]["LT_CFG"]["base"]

        res_ov = ov_provider.resolve_overlay(built.data, _fake_base_def("JK08A"))
        res_img = resolver.resolve_image(built.data)
        for res in (res_ov, res_img):
            assert res is not None and res.match_kind == "patched" and res.overlay is not None
            assert res.details["patch_format"] == "vq_build_header"
            assert res.details["vq_build_header"]["sections"]["MS_SLOTS"]["base"] == (
                sec_map["MS_SLOTS"].flash_addr
            )
            ov = res.overlay
            assert tuple(f.id for f in ov.detected_features) == (
                "map_switching",
                "can_telemetry",
                "live_tuning",
            )
            ms_info = ov.feature_by_id("map_switching")
            assert ms_info is not None and ms_info.details["mspe"] is enable_mspe
            added_by_id = _added_by_id(ov)
            assert any(tid.startswith("patch:map_switching:mspe:") for tid in added_by_id) is (
                enable_mspe
            )
            assert added_by_id["patch:can_telemetry:enabled"].address == (
                sec_map["CAN_CFG"].flash_addr + 3
            )
            assert added_by_id["patch:can_telemetry:tick_divisor"].address == (
                sec_map["CAN_CFG"].flash_addr + 6
            )
            assert "patch:can_telemetry:base_can_id" not in added_by_id
            # Check relocated MS_SLOTS, MS_SLOTS_ALT, and MS_CFG addresses match VQBH exactly.
            for raw_tbl in jk_shard["tables"]:
                tid = str(raw_tbl["id"])
                sec_id = str(raw_tbl["section_id"])
                if tid in added_by_id:
                    assert added_by_id[tid].address == (
                        sec_map[sec_id].flash_addr + int(raw_tbl["offset"])
                    )
            assert ov.live_tuning is not None
            pm = ov.live_tuning.protocol_meta
            assert pm["config_addr"] == sec_map["LT_CFG"].flash_addr
            assert pm["pool_base"] == hdr.lt_pool_ram_base
            assert pm["pool_size"] == hdr.lt_pool_size
            assert pm["base_can_id"] == hdr.base_can_id
            assert (0x8200, 0x20000) in ov.live_tuning.allowed_windows
            assert any(
                lo >= sec_map["MS_SLOTS"].flash_addr and hi <= sec_map["MS_SLOTS"].end
                for lo, hi in ov.live_tuning.allowed_windows
            )
            assert any(
                lo >= sec_map["MS_SLOTS_ALT"].flash_addr and hi <= sec_map["MS_SLOTS_ALT"].end
                for lo, hi in ov.live_tuning.allowed_windows
            )

    # 1b. Modular 7mfk CAN-telemetry-only build resolves as patched with CAN_CFG overlay tables.
    jk_can_only = build_rom.build_image(jk_stock, rom="JK08A", features=("can_telemetry",))
    assert jk_can_only.header_anchor_addr is not None
    can_hdr = vqbh.parse_vqbh(jk_can_only.data, jk_can_only.header_anchor_addr)
    assert can_hdr is not None
    can_cfg_base = can_hdr.section_by_id["CAN_CFG"].flash_addr
    res_can_ov = ov_provider.resolve_overlay(jk_can_only.data, _fake_base_def("JK08A"))
    res_can_img = resolver.resolve_image(jk_can_only.data)
    for res in (res_can_ov, res_can_img):
        assert res is not None and res.match_kind == "patched" and res.overlay is not None
        assert res.details["patch_format"] == "vq_build_header"
        assert res.details["vq_build_header"]["features"] == ["can_telemetry"]
        assert tuple(f.id for f in res.overlay.detected_features) == ("can_telemetry",)
        can_added = _added_by_id(res.overlay)
        assert set(can_added) == {
            "patch:can_telemetry:enabled",
            "patch:can_telemetry:tick_divisor",
        }
        assert can_added["patch:can_telemetry:enabled"].address == can_cfg_base + 3
        assert can_added["patch:can_telemetry:tick_divisor"].address == can_cfg_base + 6
        en_def = can_added["patch:can_telemetry:enabled"].definition
        assert en_def["type"] == "Switch"
        assert en_def["storage_type"] == "uint8"
        assert tuple(dict(st) for st in en_def["states"]) == (
            {"name": "Disabled (Wait for START)", "data": "00"},
            {"name": "Enabled (Autostart)", "data": "01"},
        )
        div_def = can_added["patch:can_telemetry:tick_divisor"].definition
        assert div_def["type"] == "1D"
        assert dict(div_def["scaling"]) == {
            "units": "ticks",
            "expression": "x",
            "to_raw": "x",
            "format": "0",
            "fine": 1.0,
            "coarse": 5.0,
        }

    # 2. Modular 1me3b (MS + LT) verifies MS_SLOTS, MS_SLOTS_ALT, MS_SLOTS_IGN_STATE, LT_CFG.
    me3b_stock = runtime_targets.load_runtime_target("1ME3B").stock_image.data
    me3b_built = build_rom.build_image(
        me3b_stock, rom="1ME3B", features=("map_switching", "live_tuning")
    )
    assert me3b_built.header_anchor_addr is not None
    me3b_hdr = vqbh.parse_vqbh(me3b_built.data, me3b_built.header_anchor_addr)
    assert me3b_hdr is not None
    me3b_secs = me3b_hdr.section_by_id
    me3b_pp_shard = patch_pack.load_patch_pack_shard(
        PATCH_PACK_PATH / "1me3b.json",
        expected_layout_id="1me3b",
        index_doc=pp_index,
        verify_hash=True,
    )
    me3b_secs_canon = me3b_pp_shard["overlay_descriptor"]["sections"]
    assert me3b_secs["MS_SLOTS"].flash_addr != me3b_secs_canon["MS_SLOTS"]["base"]
    assert (
        me3b_secs["MS_SLOTS_IGN_STATE"].flash_addr != me3b_secs_canon["MS_SLOTS_IGN_STATE"]["base"]
    )
    res_1m = resolver.resolve_image(me3b_built.data)
    assert res_1m is not None and res_1m.match_kind == "patched" and res_1m.overlay is not None
    assert res_1m.overlay.live_tuning is not None
    assert res_1m.overlay.live_tuning.protocol_meta["config_addr"] == me3b_secs["LT_CFG"].flash_addr
    assert res_1m.overlay.live_tuning.protocol_meta["pool_base"] == me3b_hdr.lt_pool_ram_base
    assert res_1m.overlay.live_tuning.protocol_meta["pool_size"] == me3b_hdr.lt_pool_size
    assert (
        me3b_secs["MS_SLOTS_IGN_STATE"].flash_addr,
        me3b_secs["MS_SLOTS_IGN_STATE"].end,
    ) in res_1m.overlay.live_tuning.allowed_windows

    # 3. Modular 2-window jk78c (MS only) verifies relocated lower-window MS_SLOTS + upper MS_CFG.
    jk78_stock = runtime_targets.load_runtime_target("JK78C").stock_image.data
    jk78_built = build_rom.build_image(jk78_stock, rom="JK78C", features=("map_switching",))
    assert jk78_built.header_anchor_addr is not None
    jk78_hdr = vqbh.parse_vqbh(jk78_built.data, jk78_built.header_anchor_addr)
    assert jk78_hdr is not None
    jk78_secs = jk78_hdr.section_by_id
    jk78_pp_shard = patch_pack.load_patch_pack_shard(
        PATCH_PACK_PATH / "jk78c.json",
        expected_layout_id="jk78c",
        index_doc=pp_index,
        verify_hash=True,
    )
    jk78_shard = data_pack_patch.materialize_overlay_shard_from_patch_pack(
        pp_index,
        "jk78c",
        active_features=("map_switching",),
        stock_tables_by_id={t["id"]: t for t in stock_pack["JK78C"]["tables"]},
        shard=jk78_pp_shard,
    )
    res_78 = resolver.resolve_image(jk78_built.data)
    assert res_78 is not None and res_78.match_kind == "patched" and res_78.overlay is not None
    added_78 = _added_by_id(res_78.overlay)
    for raw_tbl in jk78_shard["tables"]:
        tid = str(raw_tbl["id"])
        sec_id = str(raw_tbl["section_id"])
        assert added_78[tid].address == jk78_secs[sec_id].flash_addr + int(raw_tbl["offset"])

    # 4. Non-donor qualified layout (3wj0c Gen D SH7059) resolves VQBH + CAN_CFG via patch-pack.
    anchor_3w = vqbh.default_header_anchor_addr("3wj0c", 0x180000)
    synth_3w = bytearray(b"\xff" * 0x180000)
    hdr_3w = vqbh.encode_vqbh(
        vqbh.VqBuildHeader(
            code_layout_id="3wj0c",
            checksum_layout_id="sh7059_3wj0c",
            features_mask=vqbh.mask_from_features(["can_telemetry"]),
            sections=(vqbh.SectionEntry("CAN_CFG", 0x170000, 16),),
            anchor_addr=anchor_3w,
        )
    )
    synth_3w[anchor_3w : anchor_3w + len(hdr_3w)] = hdr_3w
    res_3w = ov_provider.resolve_overlay(bytes(synth_3w), _fake_base_def("3WJ0C"))
    assert res_3w is not None and res_3w.match_kind == "patched" and res_3w.overlay is not None
    assert res_3w.code_layout_id == "3wj0c"
    assert tuple(f.id for f in res_3w.overlay.detected_features) == ("can_telemetry",)
    added_3w = _added_by_id(res_3w.overlay)
    assert added_3w["patch:can_telemetry:enabled"].address == 0x170003
    assert added_3w["patch:can_telemetry:tick_divisor"].address == 0x170006
    assert "patch:can_telemetry:base_can_id" not in added_3w


def test_patch_pack_map_slot_materialization_fails_closed_on_missing_stock_table() -> None:
    dp = data_pack.discover_default_data_pack()
    pack = dp.load_patch_pack()
    assert pack is not None
    with pytest.raises(ValueError, match="requires stock table"):
        data_pack_patch.materialize_overlay_shard_from_patch_pack(
            pack,
            "7mfk",
            active_features=("map_switching",),
            stock_tables_by_id={},
        )


def test_patch_pack_materialization_accepts_frozen_mapping_proxy() -> None:
    def _freeze(obj: Any) -> Any:
        if isinstance(obj, dict):
            return types.MappingProxyType({k: _freeze(v) for k, v in obj.items()})
        if isinstance(obj, list):
            return [_freeze(v) for v in obj]
        return obj

    dp = data_pack.discover_default_data_pack()
    pack = dp.load_patch_pack()
    idx = dp.load_patch_pack_index()
    shard = dp.load_patch_pack_shard("7mfk", index_doc=idx)
    assert pack is not None and idx is not None and shard is not None

    frozen_pack = _freeze(pack)
    frozen_shard = _freeze(shard)
    materialized = data_pack_patch.materialize_overlay_shard_from_patch_pack(
        frozen_pack,
        "7mfk",
        active_features=("can_telemetry", "live_tuning"),
        shard=frozen_shard,
    )
    assert "live_tuning" in materialized
    assert materialized["live_tuning"]["table_live_tuning"]
    assert {t["id"] for t in materialized["tables"]} == {
        "patch:can_telemetry:enabled",
        "patch:can_telemetry:tick_divisor",
    }


def test_corrupt_or_mismatched_vqbh_fails_closed_without_legacy_fallback() -> None:
    target = runtime_targets.load_runtime_target("JK08A")
    built = build_rom.build_image(target.stock_image.data, rom="JK08A")
    anchor = built.header_anchor_addr
    assert anchor is not None
    provider = rom_overlays.VqRomDefinitionOverlayProvider()

    # 1. Corrupt CRC32 at anchor must fail closed even though legacy MSCF/LTCF bytes are intact.
    bad_crc = bytearray(built.data)
    bad_crc[anchor + len(built.vqbh_bytes) - 1] ^= 0xFF
    res_crc = provider.resolve_overlay(bytes(bad_crc), _fake_base_def("JK08A"))
    assert res_crc is not None
    assert res_crc.match_kind == "patched"
    assert res_crc.overlay is None
    assert res_crc.details["patch_format"] == "corrupt_vq_build_header"
    assert res_crc.details["vq_build_header"] is None
    assert res_crc.warnings and "Corrupt or mismatched VQBH" in res_crc.warnings[0]

    # 2. Valid VQBH claiming a different layout_id fails closed without legacy fallback.
    wrong_hdr = vqbh.encode_vqbh(
        vqbh.VqBuildHeader(
            code_layout_id="jk00c",
            checksum_layout_id="sh7058_jk00c",
            features_mask=vqbh.mask_from_features(["map_switching"]),
            anchor_addr=anchor,
        )
    )
    wrong_img = bytearray(built.data)
    wrong_img[anchor : anchor + vqbh.VQBH_SLOT_SIZE] = b"\xff" * vqbh.VQBH_SLOT_SIZE
    wrong_img[anchor : anchor + len(wrong_hdr)] = wrong_hdr
    res_wrong = provider.resolve_overlay(bytes(wrong_img), _fake_base_def("JK08A"))
    assert res_wrong is not None
    assert res_wrong.match_kind == "patched"
    assert res_wrong.overlay is None
    assert res_wrong.details["patch_format"] == "corrupt_vq_build_header"
    assert res_wrong.details["vq_build_header"] is None
    assert res_wrong.warnings and "jk00c" in res_wrong.warnings[0]
