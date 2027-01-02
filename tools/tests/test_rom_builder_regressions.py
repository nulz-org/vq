"""Regression tests for Custom ROM Builder error handling, layout packing, and LTCF invariants.

Covers:
1. All ``identify.py`` ``reject_reason`` values map to ``RomBuilderUnsupportedImageError``.
2. Corrupted non-rewritable protected checksum domains (< 0x8200, e.g. SH7059 ``boot_sum16``)
   fail early in ``plan()`` before returning ``valid=True``.
3. Tight-RAM ``lt_pool_size=0`` auto-sizing raises ``AllocationError`` and is handled cleanly
   across all 4 plugin call sites without uncaught ``BuildPlanError``.
4. Standalone ``can_telemetry`` on tight ``cal_envelope`` layouts (``jk71b``/``jk75c``/``jk78c``)
   lands in ``verified_tail`` (>= 0x20000) and preserves ``cal_only (34 81)``.
5. ``LTCF.allowed_windows`` emits exact live-tunable sub-windows in parity with overlays and
   merges/deduplicates overlaps with ``[0x00008200, 0x00020000)``.
6. Leading non-0xFF Flash bytes are distinguished from fragmentation in allocator and budget
   diagnostics (no false ``fragmentation_blocked=True``).
7. Modular ``patches.build_rom`` stamps ``pack_version`` from ``defs/patch-pack/index.json``
   into ``VQBH.patch_pack_version`` for byte-identical CLI/Studio parity.
8. ``lt_pool_size=0`` option label matches actual auto-sizing vs layout-default behavior.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any

import nulz_studio_sdk as sdk
import pytest
from romcore import rom_homology

from patches import build_rom as patches_build_rom
from patches import layout_build_spec
from tools import rom_builder as vqrb
from tools.nulz_vq_plugin import rom_builder_budget, rom_builder_ops
from tools.nulz_vq_plugin.plugin import VqPlatformPlugin, create_plugin
from tools.nulz_vq_plugin.rom_builder_budget import (
    _lt_pool_max_for_spec,
    _options_for_feature,
    build_empty_budget_summary,
    build_window_specs,
    compute_feature_fit_hints,
)
from tools.nulz_vq_plugin.rom_builder_exec import raise_for_invalid_plan
from tools.nulz_vq_plugin.rom_builder_ops import (
    _preview_superseded_budgets_and_hints,
    plan_layout_build,
)
from tools.nulz_vq_plugin.rom_overlays import _resolve_lt_windows_and_caps

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def stock_images() -> dict[str, rom_homology.Image]:
    return rom_homology.load_images()


@pytest.fixture(scope="module")
def vq_plugin() -> VqPlatformPlugin:
    return create_plugin()


def test_all_identify_reject_reasons_map_to_unsupported_image_error(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    """Unknown, mismatched, and superseded-rejected binaries raise UnsupportedImageError."""
    prov = vq_plugin.rom_builder_provider

    # Unknown 1 MiB and 1.5 MiB binaries emit reject_reason='unknown_code_fingerprint'.
    for raw in (b"\xab" * 0x100000, b"\xcd" * 0x180000):
        insp = prov.inspect(raw)
        assert insp is not None and insp.supported is False
        assert any(d.code == "unknown_code_fingerprint" for d in insp.errors)
        with pytest.raises(sdk.RomBuilderUnsupportedImageError):
            prov.build(raw, sdk.RomBuilderRequest(selected_features=("map_switching",)))

    # VQBH placed at wrong anchor emits reject_reason='vqbh_anchor_mismatch'.
    built = prov.build(
        stock_images["JK08A"].data,
        sdk.RomBuilderRequest(selected_features=("can_telemetry",)),
    )
    anc = built.manifest["header_anchor_addr"]
    wrong_anc = bytearray(built.rom_bytes)
    hdr_blob = bytes(wrong_anc[anc : anc + 0x180])
    wrong_anc[anc : anc + 0x180] = b"\xff" * 0x180
    wrong_anc[0x0FFE00 : 0x0FFE00 + 0x180] = hdr_blob
    insp_anc = prov.inspect(bytes(wrong_anc))
    assert insp_anc is not None and insp_anc.supported is False
    assert any(d.code == "vqbh_anchor_mismatch" for d in insp_anc.errors)
    with pytest.raises(sdk.RomBuilderUnsupportedImageError):
        prov.build(bytes(wrong_anc), sdk.RomBuilderRequest(selected_features=("can_telemetry",)))

    # Every identify.py reject_reason and any future excluded_reason maps to
    # RomBuilderUnsupportedImageError while preserving specific error subclasses.
    reject_codes = (
        "unknown_code_fingerprint",
        "unsupported_flash_size",
        "vqbh_anchor_mismatch",
        "vqbh_checksum_layout_mismatch",
        "vqbh_supersession_conflict",
        "vqbh_embedded_rom_id_layout_mismatch",
        "ambiguous_vq_build_header",
        "ambiguous_patch_layout",
        "embedded_rom_id_layout_conflict",
        "unqualified_code_layout",
        "supersession_flash_size_mismatch",
        "supersession_missing_full_write_flag",
        "supersession_missing_bootloader",
        "supersession_key32_mismatch",
        "supersession_bootloader_sha256_mismatch",
        "supersession_unknown_target",
        "supersession_boot_sum16_mismatch",
        "supersession_invalid_boot_header_flags",
        "unsupported_supersession",
        "target_layout_not_ready",
        "future_custom_excluded_reason",
    )
    for code in reject_codes:
        plan = sdk.RomBuilderPlan(
            provider_id=prov.provider_id,
            valid=False,
            action_kind="build",
            diagnostics=(sdk.RomBuilderDiagnostic(code=code, severity="error", message=code),),
            details={"inspection_supported": False},
        )
        with pytest.raises(sdk.RomBuilderUnsupportedImageError):
            raise_for_invalid_plan(plan)

    # Specific non-unsupported inspection errors keep their dedicated exception types.
    for code, expected_exc in (
        ("rollback_failed", sdk.RomBuilderRollbackError),
        ("checksum_failed", sdk.RomBuilderChecksumError),
    ):
        plan = sdk.RomBuilderPlan(
            provider_id=prov.provider_id,
            valid=False,
            action_kind="build",
            diagnostics=(sdk.RomBuilderDiagnostic(code=code, severity="error", message=code),),
            details={"inspection_supported": False},
        )
        with pytest.raises(expected_exc):
            raise_for_invalid_plan(plan)


def test_plan_fails_early_on_corrupted_sh7059_protected_boot_sum16(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    """Corrupted protected boot_sum16 (< 0x8200) fails in plan() with checksum_failed."""
    prov = vq_plugin.rom_builder_provider
    m1 = stock_images["1ME3B"].data
    idx = vqrb.load_patch_pack_index(ROOT / "defs" / "patch-pack")
    m1_schema = idx["checksum_schemas"][idx["layouts"]["1me3b"]["checksum_layout_id"]]
    boot_field = next(d["field"] for d in m1_schema["sum16"] if d["key"] == "boot_sum16")
    vec_field = next(d["field"] for d in m1_schema["sum16"] if d["key"] == "vector_sum16")
    cal_field = next(d["field"] for d in m1_schema["sum16"] if 0x8200 <= d["field"] < 0x20000)

    bad_boot = bytearray(m1)
    bad_boot[boot_field] ^= 0xFF
    bad_boot_bytes = bytes(bad_boot)

    # Non-empty build plan fails early before returning valid=True.
    plan_ct = prov.plan(bad_boot_bytes, sdk.RomBuilderRequest(selected_features=("can_telemetry",)))
    assert plan_ct.valid is False
    assert any(d.code == "checksum_failed" and "boot_sum16" in d.message for d in plan_ct.errors)
    with pytest.raises(sdk.RomBuilderChecksumError, match="boot_sum16"):
        prov.build(bad_boot_bytes, sdk.RomBuilderRequest(selected_features=("can_telemetry",)))

    # Rollback-to-stock on a patched image whose boot_sum16 was corrupted also fails early.
    patched_m1 = prov.build(m1, sdk.RomBuilderRequest(selected_features=("can_telemetry",)))
    patched_bad_boot = bytearray(patched_m1.rom_bytes)
    patched_bad_boot[boot_field] ^= 0xFF
    rb_plan = prov.plan(bytes(patched_bad_boot), sdk.RomBuilderRequest(selected_features=()))
    assert rb_plan.action_kind == "rollback_to_stock"
    assert rb_plan.valid is False
    assert any(d.code == "checksum_failed" for d in rb_plan.errors)
    with pytest.raises(sdk.RomBuilderChecksumError):
        prov.build(bytes(patched_bad_boot), sdk.RomBuilderRequest(selected_features=()))

    # Rewritable calibration sum16 (>= 0x8200) and retained vector_sum16 still allow builds.
    for field_off in (cal_field, vec_field):
        buf = bytearray(m1)
        buf[field_off] ^= 0xFF
        p_ok = prov.plan(bytes(buf), sdk.RomBuilderRequest(selected_features=("can_telemetry",)))
        assert p_ok.valid is True, f"offset {field_off:#x} unexpectedly blocked: {p_ok.diagnostics}"
        built_ok = prov.build(
            bytes(buf), sdk.RomBuilderRequest(selected_features=("can_telemetry",))
        )
        assert built_ok.checksum_report is not None and built_ok.checksum_report.valid is True


def test_tight_ram_auto_size_lt_raises_allocation_error_and_plugin_handles_all_call_sites(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    """Tight-RAM lt_pool_size=0 raises AllocationError and degrades cleanly in plugin."""
    prov = vq_plugin.rom_builder_provider
    jk = stock_images["JK08A"].data
    idx = vqrb.load_patch_pack_index(ROOT / "defs" / "patch-pack")
    shard = vqrb.load_patch_pack_shard(
        ROOT / "defs" / "patch-pack" / "7mfk.json", expected_layout_id="7mfk", index_doc=idx
    )
    bundle = vqrb.extract_template_bundle(idx)
    base_spec = vqrb.build_layout_spec_from_patch_pack("7mfk", idx, shard)

    # 896 B RAM fits MS+LC+CT (~576 B) but cannot fit LT (384 B fixed + >= 256 B pool = 640 B).
    tight_win = (vqrb.MemoryWindow("primary", 0xFFFFB000, 0xFFFFB380, verified=True),)
    tight_spec = replace(base_spec, lt_pool_size=0, ram_windows=tight_win)

    # 0. Layer-0 auto_size_lt_ram_groups() raises AllocationError (not BuildPlanError).
    all_ram = tuple(
        g
        for fid in ("map_switching", "launch_control", "can_telemetry", "live_tuning")
        for g in tight_spec.ram_groups_by_feature.get(fid, ())
    )
    with pytest.raises(vqrb.AllocationError):
        vqrb.auto_size_lt_ram_groups(tight_spec, all_ram)

    # Tiny RAM (< 384 + 256 B) also raises AllocationError cleanly.
    tiny_spec = replace(
        base_spec,
        lt_pool_size=0,
        ram_windows=(vqrb.MemoryWindow("primary", 0xFFFFB000, 0xFFFFB200, verified=True),),
    )
    with pytest.raises(vqrb.AllocationError):
        vqrb.auto_size_lt_ram_groups(tiny_spec, tiny_spec.ram_groups_by_feature["live_tuning"])

    # 1. _lt_pool_max_for_spec and _options_for_feature handle tight/tiny specs without crashing.
    assert _lt_pool_max_for_spec(tiny_spec, vqrb) == 256
    tiny_opts = _options_for_feature("live_tuning", tiny_spec, vqrb)
    tiny_pool_opt = next(o for o in tiny_opts if o.option_id == "lt_pool_size")
    assert tiny_pool_opt.kind == "int"
    if "auto_label" in {f.name for f in fields(sdk.RomBuilderFeatureOptionSpec)}:
        assert tiny_pool_opt.default is None
        assert tiny_pool_opt.min_value == 256
    else:
        assert tiny_pool_opt.default == 0
        assert tiny_pool_opt.min_value == 0
    assert tiny_pool_opt.max_value == 256
    assert tiny_pool_opt.step == 64
    assert tiny_pool_opt.unit == "B"

    insp = prov.inspect(jk)
    assert insp is not None and insp.supported
    f_wins = build_window_specs(tight_spec, space="flash")
    r_wins = build_window_specs(tight_spec, space="ram")
    empty_f = build_empty_budget_summary(f_wins, space="flash")
    empty_r = build_empty_budget_summary(r_wins, space="ram")

    # 2. compute_feature_fit_hints reports structured RAM overflow for live_tuning.
    hints = compute_feature_fit_hints(
        base_image=jk,
        spec=tight_spec,
        vqrb=vqrb,
        feature_specs=insp.features,
        effective_features=("map_switching", "launch_control", "can_telemetry"),
        enable_mspe=True,
        lt_pool_size=None,
        can_telemetry_only_rom=False,
    )
    assert "live_tuning" in hints
    assert hints["live_tuning"].fits is False
    assert hints["live_tuning"].overflow_ram_bytes > 0

    # 3. _preview_superseded_budgets_and_hints produces failed RAM budget without crashing.
    _pf, pr, _ph = _preview_superseded_budgets_and_hints(
        spec=tight_spec,
        f_wins=f_wins,
        r_wins=r_wins,
        empty_f=empty_f,
        empty_r=empty_r,
        insp=insp,
        effective=("map_switching", "launch_control", "can_telemetry", "live_tuning"),
        enable_mspe=True,
        lt_pool_size=None,
        is_can_only_rom=False,
        vqrb=vqrb,
    )
    assert pr.fits is False
    assert pr.overflow_bytes > 0

    # 4. plan_layout_build classifies tight-RAM failure as budget_exceeded (RomBuilderBudgetError).
    sdk_plan, _ctx = plan_layout_build(
        provider_id=prov.provider_id,
        raw=jk,
        request=sdk.RomBuilderRequest(
            selected_features=("map_switching", "launch_control", "can_telemetry", "live_tuning")
        ),
        insp=insp,
        vqrb=vqrb,
        index_doc=idx,
        bundle=bundle,
        layout_bundle=(shard, tight_spec, f_wins, r_wins),
    )
    assert sdk_plan.valid is False
    assert any(d.code == "budget_exceeded" for d in sdk_plan.errors)
    assert sdk_plan.ram_budget is not None
    assert sdk_plan.ram_budget.fits is False
    assert sdk_plan.ram_budget.overflow_bytes > 0
    with pytest.raises(sdk.RomBuilderBudgetError):
        raise_for_invalid_plan(sdk_plan)


@pytest.mark.parametrize("rom_name", ("JK71B", "JK75C", "JK78C"))
def test_standalone_can_telemetry_preserves_cal_only_on_tight_sh7058_layouts(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
    rom_name: str,
) -> None:
    """Standalone can_telemetry places all Flash groups >= 0x20000 and keeps cal_only."""
    prov = vq_plugin.rom_builder_provider
    flasher = vq_plugin.hitachi_flasher
    stock = stock_images[rom_name].data

    req = sdk.RomBuilderRequest(selected_features=("can_telemetry",))
    plan = prov.plan(stock, req)
    assert plan.valid is True, f"{rom_name}: {plan.diagnostics}"
    assert plan.flash_budget is not None and plan.flash_budget.allocations
    assert all(span.start >= 0x020000 for span in plan.flash_budget.allocations)
    assert plan.write_constraints.cal_only_blocked_windows == ()

    built = prov.build(stock, req)
    assert built.manifest["cal_region_windows"] == ()
    assert built.write_constraints.cal_only_blocked_windows == ()

    # Subsequent calibration-only edit on top of standalone CT ROM stays cal_only (34 81) eligible.
    cal_edited = bytearray(built.rom_bytes)
    cal_edited[0x009000] ^= 0x01
    wc = flasher.evaluate_write_constraints(bytes(cal_edited), reference_image=built.rom_bytes)
    assert wc.requires_full_write is False
    assert wc.cal_only_blocked_windows == ()

    # Combined MS + CT still packs cleanly on all three tight layouts.
    ms_ct_plan = prov.plan(
        stock, sdk.RomBuilderRequest(selected_features=("map_switching", "can_telemetry"))
    )
    assert ms_ct_plan.valid is True, f"{rom_name} MS+CT: {ms_ct_plan.diagnostics}"


def test_ltcf_allowed_windows_exact_subwindows_parity_and_cal_envelope_merge(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    """LTCF.allowed_windows matches overlay sub-windows and merges < 0x20000 overlaps."""
    prov = vq_plugin.rom_builder_provider

    for rom_name, expected_win_count in (("JK08A", 5), ("1ME3B", 6)):
        stock = stock_images[rom_name].data
        built = prov.build(
            stock, sdk.RomBuilderRequest(selected_features=("map_switching", "live_tuning"))
        )
        assert built.resolution is not None and built.resolution.overlay is not None
        assert built.resolution.overlay.live_tuning is not None

        lt_addr = built.manifest["sections"]["LT_CFG"]["base"]
        ltcf = vqrb.decode_ltcf_config(built.rom_bytes[lt_addr : lt_addr + 128])
        ov_windows = built.resolution.overlay.live_tuning.allowed_windows
        assert len(ltcf.allowed_windows) == expected_win_count
        assert ltcf.allowed_windows == ov_windows

        # Verify 0xFF padding (+0x80..+0x100) and direct_scalar rev_limit tail are excluded.
        ms_base = built.manifest["sections"]["MS_SLOTS"]["base"]
        ms_size = built.manifest["sections"]["MS_SLOTS"]["size"]
        assert not any(lo <= ms_base + 0x80 < hi for lo, hi in ltcf.allowed_windows)
        assert not any(lo <= ms_base + ms_size - 2 < hi for lo, hi in ltcf.allowed_windows)

    # Synthetic cal_envelope (< 0x20000) placement: both Layer-0 LTCF and overlay merge cleanly.
    spec_7 = layout_build_spec.build_layout_spec("JK08A")
    cal_placements = {
        "ms_slots": vqrb.PlacedUnit("ms_slots", 0x01CCB0, 0x01DDD8, "cal", "map_switching", "g1"),
        "ms_slots_alt": vqrb.PlacedUnit(
            "ms_slots_alt", 0x0FD000, 0x0FD140, "tail", "map_switching", "g2"
        ),
    }
    fake_plan: Any = type(
        "FakePlan",
        (),
        {
            "features": ("map_switching", "live_tuning"),
            "flash_plan": type("FP", (), {"placements": cal_placements})(),
            "sections": (
                vqrb.SectionEntry("MS_SLOTS", 0x01CCB0, 0x1128),
                vqrb.SectionEntry("MS_SLOTS_ALT", 0x0FD000, 0x140),
            ),
        },
    )()
    resolved = vqrb.resolve_ltcf_allowed_windows(fake_plan, map_families=spec_7.map_families)
    assert resolved == (
        (0x00008200, 0x00020000),
        (0x000FD000, 0x000FD080),
        (0x000FD100, 0x000FD140),
    )
    # Round-trips through encode_ltcf_config without ValueError.
    cfg = vqrb.LtcfConfig(
        protocol_version=1,
        max_slots=16,
        scalar_count=7,
        pool_size=2048,
        cap_flags=7,
        build_fingerprint=0x374D464B,
        session_key=0x12345678,
        allowed_windows=resolved,
    )
    assert vqrb.decode_ltcf_config(vqrb.encode_ltcf_config(cfg)).allowed_windows == resolved

    # Overlay resolver produces the identical merged window tuple when MS_SLOTS is < 0x20000.
    lt_doc = {
        "base_allowed_windows": [[0x00008200, 0x00020000]],
        "feature_allowed_windows": {
            "map_switching": [
                {"section_id": "MS_SLOTS", "offset": 0, "size": 0x80},
                {"section_id": "MS_SLOTS", "offset": 0x100, "size": 0x1000},
                {"section_id": "MS_SLOTS_ALT", "offset": 0, "size": 0x80},
                {"section_id": "MS_SLOTS_ALT", "offset": 0x100, "size": 0x40},
            ]
        },
    }
    ov_merged, _ = _resolve_lt_windows_and_caps(
        lt_doc,
        {
            "MS_SLOTS": {"base": 0x01CCB0, "size": 0x1128},
            "MS_SLOTS_ALT": {"base": 0x0FD000, "size": 0x140},
        },
        frozenset({"map_switching", "live_tuning"}),
    )
    assert ov_merged == resolved


def test_non_erased_leading_flash_bytes_not_misreported_as_fragmentation(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    """Leading non-0xFF bytes raise NonErasedFlashError and avoid false fragmentation."""
    prov = vq_plugin.rom_builder_provider
    idx = vqrb.load_patch_pack_index(ROOT / "defs" / "patch-pack")
    recalc = vqrb.make_checksum_recalculator(idx["checksum_schemas"])

    # Direct allocator check raises NonErasedFlashError (subclass of AllocationError).
    img_raw = bytearray(b"\xff" * 0x100000)
    img_raw[0x0D2100:0x0D2104] = b"\x00\x00\x00\x00"
    with pytest.raises(vqrb.NonErasedFlashError, match="non-0xFF"):
        vqrb.pack_groups(
            (vqrb.AtomicGroup("g", (vqrb.AllocationUnit("u", 0x200),)),),
            (vqrb.MemoryWindow("main", 0x0D2100, 0x0D4000),),
            space="flash",
            flash_size=0x100000,
            image=bytes(img_raw),
        )

    # 4 leading non-0xFF bytes at start of jk71b cal_envelope leaving 13,132 B erased.
    jk71 = bytearray(stock_images["JK71B"].data)
    jk71[0x01CCB0:0x01CCB4] = b"\x00\x00\x00\x00"
    jk71_cs = idx["layouts"]["jk71b"]["checksum_layout_id"]
    poisoned = recalc(bytes(jk71), jk71_cs)

    plan = prov.plan(
        poisoned, sdk.RomBuilderRequest(selected_features=("map_switching", "can_telemetry"))
    )
    assert plan.valid is False
    assert any(d.code == "budget_exceeded" for d in plan.errors)
    fb = plan.flash_budget
    assert fb is not None
    assert fb.fits is False
    assert fb.overflow_bytes == 0
    assert fb.fragmentation_blocked is False
    assert "non-0xFF" in fb.notes

    # Fit hints also distinguish non-0xFF bytes from fragmentation.
    hint_plan = prov.plan(poisoned, sdk.RomBuilderRequest(selected_features=()))
    ms_hint = hint_plan.feature_fit_hints["map_switching"]
    assert ms_hint.fits is False
    assert ms_hint.overflow_flash_bytes == 0
    assert ms_hint.fragmentation_blocked is False
    assert "non-0xFF" in ms_hint.reason

    # True Flash fragmentation on jk78c (3 KiB barriers inside cal_envelope leave >17 KiB
    # erased total, but every contiguous gap across cal_envelope + verified_tail is <= 3072 B
    # < 4960 B for ms.ms_slots) reports fragmentation_blocked=True in both plan() and fit hints.
    jk78 = bytearray(stock_images["JK78C"].data)
    for off in (0x01D6AC, 0x01EF10):
        jk78[off : off + 4] = b"\x00\x00\x00\x00"
    jk78_cs = idx["layouts"]["jk78c"]["checksum_layout_id"]
    frag_jk78 = recalc(bytes(jk78), jk78_cs)
    p_flash_frag = prov.plan(frag_jk78, sdk.RomBuilderRequest(selected_features=("map_switching",)))
    assert p_flash_frag.valid is False
    assert p_flash_frag.flash_budget is not None
    assert p_flash_frag.flash_budget.overflow_bytes == 0
    assert p_flash_frag.flash_budget.largest_free_gap_bytes < 4960
    assert p_flash_frag.flash_budget.fragmentation_blocked is True
    p_flash_frag_hints = prov.plan(frag_jk78, sdk.RomBuilderRequest(selected_features=()))
    assert p_flash_frag_hints.feature_fit_hints["map_switching"].fits is False
    assert p_flash_frag_hints.feature_fit_hints["map_switching"].overflow_flash_bytes == 0
    assert p_flash_frag_hints.feature_fit_hints["map_switching"].fragmentation_blocked is True

    # True 2-window RAM fragmentation on 1ME3B still reports fragmentation_blocked=True.
    m1 = stock_images["1ME3B"].data
    sh_1m = vqrb.load_patch_pack_shard(
        ROOT / "defs" / "patch-pack" / "1me3b.json", expected_layout_id="1me3b", index_doc=idx
    )
    spec_1m = vqrb.build_layout_spec_from_patch_pack("1me3b", idx, sh_1m)
    max_w = max(w.size for w in spec_1m.ram_windows if w.verified)
    tot_w = sum(w.size for w in spec_1m.ram_windows if w.verified)
    if tot_w > max_w:
        frag_pool = ((max_w - 128) // 64) * 64
        while frag_pool + 384 <= max_w:
            frag_pool += 64
        if frag_pool + 384 <= tot_w and frag_pool <= 32768:
            p_ram_frag = prov.plan(
                m1,
                sdk.RomBuilderRequest(
                    selected_features=("live_tuning",),
                    feature_options={"live_tuning": {"lt_pool_size": frag_pool}},
                ),
            )
            assert p_ram_frag.valid is False
            assert p_ram_frag.ram_budget is not None
            assert p_ram_frag.ram_budget.overflow_bytes == 0
            assert p_ram_frag.ram_budget.fragmentation_blocked is True


@pytest.mark.parametrize(
    ("rom_name", "features"),
    (
        ("JK08A", ("map_switching", "can_telemetry")),
        ("1ME3B", ("map_switching", "live_tuning")),
    ),
)
def test_modular_cli_and_studio_builds_share_patch_pack_version_and_sha256(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
    rom_name: str,
    features: tuple[str, ...],
) -> None:
    """Modular patches.build_rom stamps index.json pack_version and matches Studio."""
    prov = vq_plugin.rom_builder_provider
    stock = stock_images[rom_name].data
    idx = vqrb.load_patch_pack_index(ROOT / "defs" / "patch-pack")

    cli_built = patches_build_rom.build_image(
        stock, rom=rom_name, features=features, preserve_existing=False
    )
    studio_built = prov.build(stock, sdk.RomBuilderRequest(selected_features=features))

    assert cli_built.header_anchor_addr is not None
    cli_hdr = vqrb.parse_vqbh(cli_built.data, cli_built.header_anchor_addr)
    assert cli_hdr is not None
    assert cli_hdr.patch_pack_version == idx["pack_version"]
    assert cli_built.data == studio_built.rom_bytes


def test_lt_pool_size_int_range_auto_and_sdk17_effective_options(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """lt_pool_size emits int Auto range, base_can_id hex/advanced, and effective plan options."""
    prov = vq_plugin.rom_builder_provider

    # 0. On SDK 1.6 (no auto_label field), lt_pool_size uses default=0 / min_value=0 so Studio 1.6
    #    QSpinBox defaults to 0 (Auto) instead of silently clamping None to 256 B.
    if "auto_label" not in {f.name for f in fields(sdk.RomBuilderFeatureOptionSpec)}:
        for rom_name, expected_auto in (("JK08A", 3008), ("1ME3B", 16384), ("1MY2A", 20864)):
            raw = stock_images[rom_name].data
            insp16 = prov.inspect(raw)
            assert insp16 is not None and insp16.supported
            lt16 = insp16.feature_by_id("live_tuning")
            assert lt16 is not None
            popt16 = next(o for o in lt16.options if o.option_id == "lt_pool_size")
            assert popt16.kind == "int"
            assert popt16.default == 0
            assert popt16.min_value == 0
            assert popt16.step == 64
            assert popt16.unit == "B"
            assert popt16.choices == ()
            assert "0 = Auto" in popt16.description
            assert "uncheck Auto" not in popt16.description
            plan16 = prov.plan(
                raw,
                sdk.RomBuilderRequest(
                    selected_features=("live_tuning",),
                    feature_options={"live_tuning": {"lt_pool_size": popt16.default}},
                ),
            )
            assert plan16.valid is True
            assert plan16.details["lt_pool_size"] == expected_auto

    @dataclass(frozen=True)
    class _Sdk17OptionSpec(sdk.RomBuilderFeatureOptionSpec):
        auto_label: str = ""
        display_format: str = "decimal"
        advanced: bool = False

    @dataclass(frozen=True)
    class _Sdk17Plan(sdk.RomBuilderPlan):
        effective_feature_options: dict[str, dict[str, Any]] = field(default_factory=dict)

    monkeypatch.setattr(rom_builder_budget, "RomBuilderFeatureOptionSpec", _Sdk17OptionSpec)
    monkeypatch.setattr(rom_builder_ops, "RomBuilderPlan", _Sdk17Plan)

    # 1. Layouts with explicit layout defaults (7mfk, 1me3b) expose Layout Default auto_label
    #    and resolve omitted / None / 0 to the layout default while allowing manual up to max_pool.
    for rom_name, expected_default, min_max_pool in (
        ("JK08A", 3008, 4480),
        ("1ME3B", 16384, 25216),
    ):
        raw = stock_images[rom_name].data
        insp = prov.inspect(raw)
        assert insp is not None and insp.supported
        ct_fspec = insp.feature_by_id("can_telemetry")
        assert ct_fspec is not None
        ct_can_opt = next(o for o in ct_fspec.options if o.option_id == "base_can_id")
        assert isinstance(ct_can_opt, _Sdk17OptionSpec)
        assert ct_can_opt.display_format == "hex"
        assert ct_can_opt.advanced is True
        assert (ct_can_opt.min_value, ct_can_opt.max_value, ct_can_opt.default) == (
            0x001,
            0x6F0,
            0x6F0,
        )

        lt_fspec = insp.feature_by_id("live_tuning")
        assert lt_fspec is not None
        pool_opt = next(o for o in lt_fspec.options if o.option_id == "lt_pool_size")
        assert isinstance(pool_opt, _Sdk17OptionSpec)
        assert pool_opt.kind == "int"
        assert pool_opt.default is None
        assert pool_opt.min_value == 256
        assert isinstance(pool_opt.max_value, int) and pool_opt.max_value >= min_max_pool
        assert pool_opt.max_value % 64 == 0
        assert pool_opt.step == 64
        assert pool_opt.unit == "B"
        assert pool_opt.choices == ()
        assert pool_opt.auto_label == f"Auto (Layout Default: {expected_default} B)"

        lt_can_opt = next(o for o in lt_fspec.options if o.option_id == "base_can_id")
        assert isinstance(lt_can_opt, _Sdk17OptionSpec)
        assert lt_can_opt.display_format == "hex"
        assert lt_can_opt.advanced is True

        for fopts in (
            {},
            {"live_tuning": {"lt_pool_size": None}},
            {"live_tuning": {"lt_pool_size": 0}},
        ):
            plan = prov.plan(
                raw,
                sdk.RomBuilderRequest(selected_features=("live_tuning",), feature_options=fopts),
            )
            assert plan.valid is True
            assert isinstance(plan, _Sdk17Plan)
            assert plan.details["lt_pool_size"] == expected_default
            assert plan.effective_feature_options == {
                "live_tuning": {"lt_pool_size": expected_default}
            }

    # 2. Auto-sized layouts (spec.lt_pool_size == 0) emit "Auto (Maximum Fit)" and dynamically
    #    update effective_feature_options["live_tuning"]["lt_pool_size"] as features are toggled.
    my2a = stock_images["1MY2A"].data
    insp_my2a = prov.inspect(my2a)
    assert insp_my2a is not None and insp_my2a.supported
    lt_my2a = insp_my2a.feature_by_id("live_tuning")
    assert lt_my2a is not None
    pool_my2a = next(o for o in lt_my2a.options if o.option_id == "lt_pool_size")
    assert isinstance(pool_my2a, _Sdk17OptionSpec)
    assert pool_my2a.auto_label == "Auto (Maximum Fit)"
    assert pool_my2a.max_value == 20864

    p_lt = prov.plan(my2a, sdk.RomBuilderRequest(selected_features=("live_tuning",)))
    p_lt_ct = prov.plan(
        my2a,
        sdk.RomBuilderRequest(
            selected_features=("can_telemetry", "live_tuning"),
            feature_options={"live_tuning": {"lt_pool_size": None}},
        ),
    )
    p_lt_ct_ms = prov.plan(
        my2a,
        sdk.RomBuilderRequest(
            selected_features=("map_switching", "can_telemetry", "live_tuning"),
            feature_options={"live_tuning": {"lt_pool_size": 0}},
        ),
    )
    p_no_lt = prov.plan(my2a, sdk.RomBuilderRequest(selected_features=("can_telemetry",)))
    assert isinstance(p_lt, _Sdk17Plan) and p_lt.valid
    assert isinstance(p_lt_ct, _Sdk17Plan) and p_lt_ct.valid
    assert isinstance(p_lt_ct_ms, _Sdk17Plan) and p_lt_ct_ms.valid
    assert isinstance(p_no_lt, _Sdk17Plan) and p_no_lt.valid

    sz_lt = p_lt.effective_feature_options["live_tuning"]["lt_pool_size"]
    sz_lt_ct = p_lt_ct.effective_feature_options["live_tuning"]["lt_pool_size"]
    sz_lt_ct_ms = p_lt_ct_ms.effective_feature_options["live_tuning"]["lt_pool_size"]
    assert sz_lt == p_lt.details["lt_pool_size"] == 20864
    assert sz_lt_ct == p_lt_ct.details["lt_pool_size"] == 20416
    assert sz_lt_ct_ms == p_lt_ct_ms.details["lt_pool_size"] == 20288
    assert sz_lt > sz_lt_ct > sz_lt_ct_ms >= 256
    assert p_no_lt.effective_feature_options == {}

    # Explicit manual pool size is also echoed verbatim in effective_feature_options.
    p_manual = prov.plan(
        my2a,
        sdk.RomBuilderRequest(
            selected_features=("live_tuning",),
            feature_options={"live_tuning": {"lt_pool_size": 8192}},
        ),
    )
    assert isinstance(p_manual, _Sdk17Plan) and p_manual.valid
    assert p_manual.effective_feature_options == {"live_tuning": {"lt_pool_size": 8192}}

    # 3. Superseded preview plan (before target_base_image is loaded) also populates
    #    effective_feature_options["live_tuning"]["lt_pool_size"].
    sup_buf = bytearray(stock_images["1A44H"].data)
    sup_buf[:0x008200] = stock_images["1PN5B"].data[:0x008200]
    sup_buf[0x008204:0x00820F] = b"11A33C00000"
    sup_buf[0x00820F:0x00821A] = b"11A33C00000"
    sup_buf[0x040000] ^= 0x5A
    p_sup_lt = prov.plan(
        bytes(sup_buf),
        sdk.RomBuilderRequest(
            selected_features=("live_tuning",),
            calibration_mode="discard_source",
        ),
    )
    assert isinstance(p_sup_lt, _Sdk17Plan) and p_sup_lt.requires_target_base_image
    assert p_sup_lt.effective_feature_options == {"live_tuning": {"lt_pool_size": 20864}}

    # 4. Every LT-capable layout in defs/patch-pack exposes valid kind='int' Auto option specs
    #    and hex/advanced base_can_id specs.
    idx = vqrb.load_patch_pack_index(ROOT / "defs" / "patch-pack")
    checked_lt_layouts: list[str] = []
    for lid in sorted(idx["layouts"]):
        shard = vqrb.load_patch_pack_shard(
            ROOT / "defs" / "patch-pack" / f"{lid}.json", expected_layout_id=lid, index_doc=idx
        )
        spec = vqrb.build_layout_spec_from_patch_pack(lid, idx, shard)
        cap = spec.capabilities.get("live_tuning")
        if cap is None or not cap.supported:
            continue
        checked_lt_layouts.append(lid)
        lt_opts = _options_for_feature("live_tuning", spec, vqrb)
        popt = next(o for o in lt_opts if o.option_id == "lt_pool_size")
        assert isinstance(popt, _Sdk17OptionSpec)
        assert popt.kind == "int" and popt.default is None
        assert popt.min_value == 256 and popt.step == 64 and popt.unit == "B"
        assert (
            isinstance(popt.max_value, int) and popt.max_value >= 256 and popt.max_value % 64 == 0
        )
        expected_auto = (
            f"Auto (Layout Default: {spec.lt_pool_size} B)"
            if spec.lt_pool_size > 0
            else "Auto (Maximum Fit)"
        )
        assert popt.auto_label == expected_auto
        if spec.live_tuning_standalone_can:
            cid_opt = next(o for o in lt_opts if o.option_id == "base_can_id")
            assert isinstance(cid_opt, _Sdk17OptionSpec)
            assert cid_opt.display_format == "hex" and cid_opt.advanced is True
    assert checked_lt_layouts
    assert {"7mfk", "1me3b", "1my2a", "jk78c"} <= set(checked_lt_layouts)
