"""Comprehensive contract, parity, rollback, constraint, and latency tests for vq#397.

Covers:
- ``VqRomBuilderProvider`` (SDK 1.6) across ``7mfk``, ``1me3b``, 2-window ``jk78c``,
  zero-table-free ICC ``1BF2A`` (``1bf0a``), and fail-closed ``6gg0c`` / synthetic / legacy.
- Clean-defaults rebuild (``supports_patch_settings_transfer = False``) and stockless
  rollback-to-stock byte-identical to stock ROM.
- All 4 fail-closed ``VQBH`` rollback invariants including typed hook verification
  (``flash_ptr`` / ``ram_ptr`` / ``branch12`` + multi-stock chain stubs).
- ``superseded`` upgrade flow with cryptographically verified ``target_base_image`` and
  low-ROM ``[0x0000..0x8200)`` splicing.
- ``HitachiCanFlashProvider.evaluate_write_constraints()`` and reverse-direction
  ``Service 0x23`` legacy non-VQBH probes.
- Thread-safe concurrent access under ``threading.RLock``.
- Latency budgets: ``inspect() <= 10 ms`` across all 34 ``code_layouts`` and
  ``plan() <= 30 ms`` across all 33 ready runtime layouts.
"""

from __future__ import annotations

import concurrent.futures
import subprocess
import sys
import time
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import nulz_studio_sdk as sdk
import pytest
from romcore import rom_checksums, rom_homology

from patches import layout_build_spec
from tools.hitachi_flasher import (
    HitachiCanFlasher,
    HitachiEcuSimulator,
    HitachiFlasherConfig,
    IsoTpTransport,
)
from tools.nulz_vq_plugin import build_plugin_zip
from tools.nulz_vq_plugin.data_pack import discover_default_data_pack
from tools.nulz_vq_plugin.live_tuning import VqLiveTuningManager
from tools.nulz_vq_plugin.plugin import VqPlatformPlugin, create_plugin
from tools.nulz_vq_plugin.rom_builder import VQ_ROM_BUILDER_PROVIDER_ID
from tools.protocols import live_tuning_protocol as ltp
from tools.rom_builder import (
    HOOK_KIND_BRANCH12,
    HOOK_KIND_FLASH_PTR,
    HOOK_KIND_RAM_PTR,
    AddressInterval,
    BuildRequest,
    JournalEntry,
    RollbackError,
    VqBuildHeader,
    build_rom,
    encode_vqbh,
    extract_template_bundle,
    load_patch_pack_index,
    mask_from_features,
    parse_vqbh,
    rollback_vqbh_image,
)

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def stock_images() -> dict[str, rom_homology.Image]:
    return rom_homology.load_images()


@pytest.fixture(scope="module")
def vq_plugin() -> VqPlatformPlugin:
    return create_plugin()


def _stamp_embedded_id(buf: bytearray, rom_id: str) -> None:
    stamp = f"1{rom_id.upper()}00000".encode("ascii")
    assert len(stamp) == 11
    buf[0x008204:0x00820F] = stamp
    buf[0x00820F:0x00821A] = stamp


def _make_superseded_source(
    real_bl_bytes: bytes,
    target_bytes: bytes,
    source_rom_id: str,
) -> bytes:
    """Create a realistic superseded ECU readback with genuine SH7059 bootloader."""
    buf = bytearray(target_bytes)
    buf[:0x008200] = real_bl_bytes[:0x008200]
    _stamp_embedded_id(buf, source_rom_id)
    # Alter executable code >= 0x020000 so code_fingerprint does not match target directly.
    buf[0x040000] ^= 0x5A
    return bytes(buf)


def _stamp_legacy_ms_probe(buf: bytearray, layout_entry: dict[str, Any]) -> None:
    sections = layout_entry["sections"]
    for clause in layout_entry["legacy_probes"]["map_switching"]["all_of"]:
        if "address" in clause:
            addr = int(clause["address"])
            payload = bytes.fromhex(clause["any_of"][0])
        else:
            addr = int(sections[clause["section_id"]]["base"]) + int(clause.get("offset", 0))
            payload = bytes.fromhex(clause["hex"])
        buf[addr : addr + len(payload)] = payload


def test_rom_builder_capabilities_and_protocol_conformance(vq_plugin: VqPlatformPlugin) -> None:
    prov = vq_plugin.rom_builder_provider
    assert isinstance(prov, sdk.RomBuilderProvider)
    assert prov.provider_id == VQ_ROM_BUILDER_PROVIDER_ID
    caps = prov.capabilities()
    assert caps.supports_plan is True
    assert caps.supports_build is True
    assert caps.supports_rebuild is True
    assert caps.supports_rollback_to_stock is True
    assert caps.supports_superseded_upgrade is True
    assert caps.supports_feature_options is True
    assert caps.supports_patch_settings_transfer is False
    assert set(caps.supported_match_kinds) == {
        "known_stock",
        "calibration_variant",
        "patched",
        "superseded",
    }
    # Foreign ROM size returns None.
    assert prov.inspect(b"\xff" * 0x80000) is None


@pytest.mark.parametrize(
    ("layout_id", "rom_name", "subsets"),
    [
        (
            "7mfk",
            "JK08A",
            (
                ("map_switching",),
                ("can_telemetry",),
                ("live_tuning",),
                ("map_switching", "can_telemetry"),
                (
                    "map_switching",
                    "launch_control",
                    "can_telemetry",
                    "rotational_idle",
                    "live_tuning",
                ),
            ),
        ),
        (
            "1me3b",
            "1ME3B",
            (
                ("map_switching",),
                ("can_telemetry",),
                ("live_tuning",),
                ("map_switching", "can_telemetry", "live_tuning"),
            ),
        ),
        (
            "jk78c",
            "JK78C",
            (
                ("map_switching",),
                ("can_telemetry",),
                ("live_tuning",),
                ("map_switching", "can_telemetry"),
                ("can_telemetry", "live_tuning"),
                ("map_switching", "live_tuning"),
            ),
        ),
        (
            "1nd",
            "1ND0A",
            (
                ("live_tuning",),
                ("map_switching", "can_telemetry", "live_tuning"),
            ),
        ),
        (
            "1my2a",
            "1MY2A",
            (
                ("live_tuning",),
                ("map_switching", "can_telemetry", "live_tuning"),
            ),
        ),
    ],
)
def test_provider_builds_byte_identical_subsets_and_rolls_back_to_stock(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
    layout_id: str,
    rom_name: str,
    subsets: tuple[tuple[str, ...], ...],
) -> None:
    prov = vq_plugin.rom_builder_provider
    stock = stock_images[rom_name].data
    idx = load_patch_pack_index(ROOT / "defs" / "patch-pack")
    bundle = extract_template_bundle(idx)
    ref_spec = layout_build_spec.build_layout_spec(rom_name)

    def _ref_recalc(data: bytes, cs_id: str) -> bytes:
        return rom_checksums.recalculate(data, rom_checksums.layout_by_key(cs_id, for_build=False))

    insp = prov.inspect(stock)
    assert insp is not None
    assert insp.supported is True
    assert insp.code_layout_id == layout_id
    assert insp.can_rebuild_in_place is False

    for features in subsets:
        req = sdk.RomBuilderRequest(selected_features=features)
        plan = prov.plan(stock, req)
        assert plan.valid is True, f"{layout_id} {features}: {plan.diagnostics}"
        assert plan.action_kind == "build"
        assert plan.flash_budget is not None and plan.flash_budget.fits is True
        assert plan.ram_budget is not None and plan.ram_budget.fits is True
        if "live_tuning" in features:
            assert any("pool" in span.kind for span in plan.ram_budget.allocations)

        progress_stages: list[str] = []
        res = prov.build(
            stock,
            req,
            on_progress=lambda p, stages=progress_stages: stages.append(p.stage),
        )
        assert progress_stages[0] == "plan"
        assert progress_stages[-1] == "complete"
        assert res.checksum_report is not None and res.checksum_report.valid is True
        assert res.resolution is not None and res.resolution.match_kind == "patched"
        assert res.suggested_filename.endswith(".bin")
        assert "/" not in res.suggested_filename and "\\" not in res.suggested_filename

        # Exact byte-for-byte parity with repo-layer patches.layout_build_spec!
        ref_built = build_rom(
            stock,
            ref_spec,
            bundle,
            BuildRequest(features=features, patch_pack_version=idx["pack_version"]),
            checksum_recalculator=_ref_recalc,
        )
        assert res.rom_bytes == ref_built.data, f"byte parity mismatch on {layout_id} {features}"

        # 2-window jk78c preserves protected 0x01FE00/0x01FFFE/0x01FFFF; map_switching
        # spills into cal_envelope (blocking cal_only), while standalone can_telemetry
        # stays in verified_tail (>= 0x20000) and preserves cal_only (34 81).
        if layout_id == "jk78c":
            assert res.rom_bytes[0x01E30C:0x01E310] == stock[0x01E30C:0x01E310]
            assert res.rom_bytes[0x01FE00:0x020000] == stock[0x01FE00:0x020000]
            assert plan.write_constraints.requires_full_write is True
            if "map_switching" in features:
                assert len(plan.write_constraints.cal_only_blocked_windows) >= 1
            elif features == ("can_telemetry",):
                assert plan.write_constraints.cal_only_blocked_windows == ()

        # Rollback-to-stock without stock .bin restores byte-identical stock ROM.
        rb_insp = prov.inspect(res.rom_bytes)
        assert rb_insp is not None and rb_insp.supported is True
        assert rb_insp.can_rebuild_in_place is True
        assert set(rb_insp.installed_features) == set(features)
        rb_res = prov.build(res.rom_bytes, sdk.RomBuilderRequest(selected_features=()))
        assert rb_res.action_kind == "rollback_to_stock"
        assert rb_res.rom_bytes == stock


def test_clean_defaults_rebuild_resets_patch_configs_and_rejects_preserve_mode(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    prov = vq_plugin.rom_builder_provider
    stock = stock_images["JK08A"].data
    built = prov.build(
        stock,
        sdk.RomBuilderRequest(selected_features=("map_switching", "can_telemetry")),
    )
    # Mutate CAN_CFG enabled flag and Map 2 slot byte inside the built VQBH image.
    mutated = bytearray(built.rom_bytes)
    can_cfg_base = built.manifest["sections"]["CAN_CFG"]["base"]
    ms_slots_base = built.manifest["sections"]["MS_SLOTS"]["base"]
    mutated[can_cfg_base + 3] = 0x01  # autostart enabled
    mutated[ms_slots_base] ^= 0xFF
    mutated_bytes = bytes(mutated)

    # calibration_mode="preserve" fails closed (v1 supports_patch_settings_transfer=False).
    preserve_plan = prov.plan(
        mutated_bytes,
        sdk.RomBuilderRequest(
            selected_features=("map_switching", "can_telemetry"),
            calibration_mode="preserve",
        ),
    )
    assert preserve_plan.valid is False
    with pytest.raises(sdk.RomBuilderFeatureSelectionError):
        prov.build(
            mutated_bytes,
            sdk.RomBuilderRequest(
                selected_features=("map_switching", "can_telemetry"),
                calibration_mode="preserve",
            ),
        )

    # Clean-defaults rebuild discards mutated CAN_CFG/MS_SLOTS and matches a fresh stock build.
    rebuilt = prov.build(
        mutated_bytes,
        sdk.RomBuilderRequest(
            selected_features=("map_switching", "can_telemetry"),
            calibration_mode="clean_defaults",
        ),
    )
    assert rebuilt.action_kind == "rebuild"
    assert rebuilt.rom_bytes == built.rom_bytes


def test_fail_closed_rejections_6gg0c_synthetic_legacy_and_corrupt_vqbh(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    prov = vq_plugin.rom_builder_provider

    # 1. 6gg0c unqualified_1ux0e_image fails closed.
    insp_6gg = prov.inspect(stock_images["6GG0C"].data)
    assert insp_6gg is not None and insp_6gg.supported is False
    assert any(d.code == "unqualified_1ux0e_image" for d in insp_6gg.errors)
    with pytest.raises(sdk.RomBuilderUnsupportedImageError):
        prov.build(
            stock_images["6GG0C"].data,
            sdk.RomBuilderRequest(selected_features=("map_switching",)),
        )

    # 2. Synthetic donor prefix (1PN5A prefix on non-1PN5A ROM) fails closed.
    synth = bytearray(stock_images["1ME3B"].data)
    synth[:0x8200] = stock_images["1PN5A"].data[:0x8200]
    insp_synth = prov.inspect(bytes(synth))
    assert insp_synth is not None and insp_synth.supported is False
    assert any(d.code == "synthetic_donor_prefix" for d in insp_synth.errors)

    # 3. Legacy non-VQBH patched image (VQBH erased, MSCF magic + hook present) fails closed.
    built_7 = prov.build(
        stock_images["JK08A"].data,
        sdk.RomBuilderRequest(selected_features=("map_switching", "can_telemetry")),
    )
    anchor = built_7.manifest["header_anchor_addr"]
    legacy_buf = bytearray(built_7.rom_bytes)
    legacy_buf[anchor : anchor + 0x180] = b"\xff" * 0x180
    idx = load_patch_pack_index(ROOT / "defs" / "patch-pack")
    _stamp_legacy_ms_probe(legacy_buf, idx["layouts"]["7mfk"])
    insp_legacy = prov.inspect(bytes(legacy_buf))
    assert insp_legacy is not None and insp_legacy.supported is False
    assert any(d.code == "legacy_non_vqbh_patched" for d in insp_legacy.errors)

    # 4. Corrupt VQBH CRC fails closed.
    corrupt_buf = bytearray(built_7.rom_bytes)
    corrupt_buf[anchor + 8] ^= 0xFF
    insp_corrupt = prov.inspect(bytes(corrupt_buf))
    assert insp_corrupt is not None and insp_corrupt.supported is False
    assert any(d.code == "corrupt_vqbh" for d in insp_corrupt.errors)


def test_four_fail_closed_rollback_invariants_including_typed_hooks(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    prov = vq_plugin.rom_builder_provider

    # Build a real 7mfk image and test invariant failures through VqRomBuilderProvider.
    jk = stock_images["JK08A"].data
    built = prov.build(jk, sdk.RomBuilderRequest(selected_features=("map_switching",)))
    anchor = built.manifest["header_anchor_addr"]
    hdr = parse_vqbh(built.rom_bytes, anchor)
    assert hdr is not None

    # Invariant 4: post-rollback code_fingerprint_sha256 mismatch fails closed.
    mut_code = bytearray(built.rom_bytes)
    mut_code[0x040000] ^= 0x01
    insp_fp = prov.inspect(bytes(mut_code))
    assert insp_fp is not None and insp_fp.supported is False
    assert any(d.code == "rollback_failed" for d in insp_fp.errors)

    # Invariant 2 (typed hooks: flash_ptr, ram_ptr, branch12, multi-stock chain stubs):
    test_anchor = 0x000E1A00
    flash_win = AddressInterval(0x000D2200, 0x000D3000)
    ram_win = AddressInterval(0xFFFF9000, 0xFFFF9400)
    stub_hdr = VqBuildHeader(
        code_layout_id="7mfk",
        checksum_layout_id="sh7058_7mfkavn86",
        features_mask=mask_from_features(("map_switching",)),
        flash_windows=(flash_win,),
        ram_windows=(ram_win,),
        write_journal=(JournalEntry(0x00009500, b"\x05\x00\x00\x00"),),
    )
    img = bytearray(b"\xff" * 0x100000)
    blob = encode_vqbh(stub_hdr)
    img[test_anchor : test_anchor + len(blob)] = blob
    # 1) flash_ptr hook at 0x030000 pointing into flash_win
    img[0x030000:0x030004] = (0x000D2240).to_bytes(4, "big")
    # 2) ram_ptr hook at 0x030010 pointing into ram_win (0xFFFFxxxx)
    img[0x030010:0x030014] = (0xFFFF9100).to_bytes(4, "big")
    # 3) branch12 hook at 0x0D21F0: BRA +0x010 -> target 0x0D2214 (in flash_win)
    img[0x0D21F0:0x0D21F2] = (0xA010).to_bytes(2, "big")
    # 4) multi-stock chain stub at 0x030020 (outside windows, explicitly allowed)
    chain_stub = (0x00024444).to_bytes(4, "big")
    img[0x030020:0x030024] = chain_stub

    hook_stocks = {
        0x030000: b"\x00\x02\x10\x00",
        0x030010: b"\x00\x01\x20\x00",
        0x0D21F0: b"\x00\x09",
        0x030020: b"\x00\x02\x33\x33",
    }
    hook_kinds = {
        0x030000: HOOK_KIND_FLASH_PTR,
        0x030010: HOOK_KIND_RAM_PTR,
        0x0D21F0: HOOK_KIND_BRANCH12,
        0x030020: HOOK_KIND_FLASH_PTR,
    }
    rb = rollback_vqbh_image(
        bytes(img),
        anchor_addr=test_anchor,
        hook_stock_by_address=hook_stocks,
        hook_kinds_by_address=hook_kinds,
        allowed_non_window_hook_values={0x030020: frozenset({chain_stub})},
        allowed_flash_intervals=(AddressInterval(0x000D2100, 0x000E1C00),),
        allowed_ram_bounds=(0xFFFF0000, 0xFFFFC000),
        allowed_journal_table=(0x00009500, 0x00009580, 4),
    )
    assert rb.restored_hook_addresses == (0x030000, 0x030010, 0x030020, 0x0D21F0)
    assert rb.data[0x0D21F0:0x0D21F2] == b"\x00\x09"

    # Cross-kind mismatch: placing a RAM pointer in a flash_ptr hook fails closed!
    bad_cross = bytearray(img)
    bad_cross[0x030000:0x030004] = (0xFFFF9100).to_bytes(4, "big")
    with pytest.raises(RollbackError, match="expected kinds"):
        rollback_vqbh_image(
            bytes(bad_cross),
            anchor_addr=test_anchor,
            hook_stock_by_address=hook_stocks,
            hook_kinds_by_address=hook_kinds,
            allowed_non_window_hook_values={0x030020: frozenset({chain_stub})},
            allowed_ram_bounds=(0xFFFF0000, 0xFFFFC000),
        )

    # Bad branch12 target outside flash_win fails closed!
    bad_b12 = bytearray(img)
    bad_b12[0x0D21F0:0x0D21F2] = (0xAF00).to_bytes(2, "big")  # negative disp outside flash_win
    with pytest.raises(RollbackError, match="expected kinds"):
        rollback_vqbh_image(
            bytes(bad_b12),
            anchor_addr=test_anchor,
            hook_stock_by_address=hook_stocks,
            hook_kinds_by_address=hook_kinds,
            allowed_non_window_hook_values={0x030020: frozenset({chain_stub})},
            allowed_ram_bounds=(0xFFFF0000, 0xFFFFC000),
        )

    # Duplicate journal address fails closed (Invariant 3)!
    dup_hdr = VqBuildHeader(
        code_layout_id="7mfk",
        checksum_layout_id="sh7058_7mfkavn86",
        features_mask=1,
        flash_windows=(flash_win,),
        write_journal=(
            JournalEntry(0x00009500, b"\x05\x00\x00\x00"),
            JournalEntry(0x00009500, b"\x05\x00\x00\x00"),
        ),
    )
    dup_img = bytearray(b"\xff" * 0x100000)
    dup_blob = encode_vqbh(dup_hdr)
    dup_img[test_anchor : test_anchor + len(dup_blob)] = dup_blob
    with pytest.raises(RollbackError, match="duplicate VQBH write_journal"):
        rollback_vqbh_image(
            bytes(dup_img),
            anchor_addr=test_anchor,
            hook_stock_by_address={},
            allowed_journal_table=(0x00009500, 0x00009580, 4),
        )


def test_superseded_upgrade_with_verified_target_base_splicing(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    prov = vq_plugin.rom_builder_provider
    target_rom = "1A44H"
    source_rom = "1A33C"
    target_bytes = stock_images[target_rom].data
    source_bytes = _make_superseded_source(stock_images["1PN5B"].data, target_bytes, source_rom)

    insp = prov.inspect(source_bytes)
    assert insp is not None and insp.supported is True
    assert insp.requires_target_base_image is True
    assert insp.supersession is not None
    assert insp.supersession.source == source_rom
    assert insp.supersession.target == target_rom
    assert insp.supersession.splice_offset == 0x008200

    # Missing target_base_image and confirm_superseded fails closed,
    # while still populating preview Flash/RAM budgets and feature_fit_hints (SDK 1.6).
    plan_missing = prov.plan(
        source_bytes,
        sdk.RomBuilderRequest(
            selected_features=("map_switching",),
            calibration_mode="discard_source",
        ),
    )
    assert plan_missing.valid is False
    assert plan_missing.requires_target_base_image is True
    assert plan_missing.requires_superseded_confirmation is True
    assert plan_missing.flash_budget is not None and plan_missing.flash_budget.used_bytes > 0
    assert plan_missing.ram_budget is not None and plan_missing.ram_budget.used_bytes > 0
    assert "can_telemetry" in plan_missing.feature_fit_hints
    assert plan_missing.feature_fit_hints["can_telemetry"].fits is True
    with pytest.raises(sdk.RomBuilderTargetBaseImageError):
        prov.build(
            source_bytes,
            sdk.RomBuilderRequest(
                selected_features=("map_switching",),
                calibration_mode="discard_source",
                confirm_superseded=True,
            ),
        )

    # Corrupt VQBH bytes in target_base_image fail closed without uncaught IdentifyError.
    corrupt_tb_vqbh = bytearray(target_bytes)
    idx_doc = load_patch_pack_index(ROOT / "defs" / "patch-pack")
    jl26b_anchor = int(idx_doc["layouts"]["jl26b"]["header_anchor_addr"])
    corrupt_tb_vqbh[jl26b_anchor : jl26b_anchor + 6] = b"VQBH\xff\xff"
    bad_vqbh_plan = prov.plan(
        source_bytes,
        sdk.RomBuilderRequest(
            selected_features=("map_switching",),
            calibration_mode="discard_source",
            confirm_superseded=True,
            target_base_image=bytes(corrupt_tb_vqbh),
        ),
    )
    assert bad_vqbh_plan.valid is False
    assert any(d.code == "invalid_target_base_image" for d in bad_vqbh_plan.errors)
    with pytest.raises(sdk.RomBuilderTargetBaseImageError):
        prov.build(
            source_bytes,
            sdk.RomBuilderRequest(
                selected_features=("map_switching",),
                calibration_mode="discard_source",
                confirm_superseded=True,
                target_base_image=bytes(corrupt_tb_vqbh),
            ),
        )

    # Corrupted calibration checksum in target_base_image fails closed.
    bad_cs_tb = bytearray(target_bytes)
    bad_cs_tb[0x009000:0x009002] = b"\xde\xad"
    bad_cs_plan = prov.plan(
        source_bytes,
        sdk.RomBuilderRequest(
            selected_features=("map_switching",),
            calibration_mode="discard_source",
            confirm_superseded=True,
            target_base_image=bytes(bad_cs_tb),
        ),
    )
    assert bad_cs_plan.valid is False
    assert any(d.code == "invalid_target_base_image" for d in bad_cs_plan.errors)
    with pytest.raises(sdk.RomBuilderTargetBaseImageError):
        prov.build(
            source_bytes,
            sdk.RomBuilderRequest(
                selected_features=("map_switching",),
                calibration_mode="discard_source",
                confirm_superseded=True,
                target_base_image=bytes(bad_cs_tb),
            ),
        )

    # Wrong target_base_image (different ROM) fails closed with invalid_target_base_image.
    bad_plan = prov.plan(
        source_bytes,
        sdk.RomBuilderRequest(
            selected_features=("map_switching",),
            calibration_mode="discard_source",
            confirm_superseded=True,
            target_base_image=stock_images["1ME3B"].data,
        ),
    )
    assert bad_plan.valid is False
    assert any(d.code == "invalid_target_base_image" for d in bad_plan.errors)

    # Valid target_base_image without confirmation raises SupersededConfirmationError.
    with pytest.raises(sdk.RomBuilderSupersededConfirmationError):
        prov.build(
            source_bytes,
            sdk.RomBuilderRequest(
                selected_features=("map_switching",),
                calibration_mode="discard_source",
                confirm_superseded=False,
                target_base_image=target_bytes,
            ),
        )

    # Valid confirmed superseded upgrade preserves source low-ROM [0x0000..0x8200) and builds!
    upgraded = prov.build(
        source_bytes,
        sdk.RomBuilderRequest(
            selected_features=("map_switching", "can_telemetry"),
            calibration_mode="discard_source",
            confirm_superseded=True,
            target_base_image=target_bytes,
        ),
    )
    assert upgraded.action_kind == "superseded_upgrade"
    assert upgraded.rom_bytes[:0x008200] == source_bytes[:0x008200]
    assert upgraded.write_constraints.requires_full_write is True
    assert upgraded.checksum_report is not None and upgraded.checksum_report.valid is True
    assert f"{source_rom}_to_{target_rom}" in upgraded.suggested_filename

    # Pure factory upgrade (0 features selected) produces stock target with source low-ROM.
    pure_upgrade = prov.build(
        source_bytes,
        sdk.RomBuilderRequest(
            selected_features=(),
            calibration_mode="discard_source",
            confirm_superseded=True,
            target_base_image=target_bytes,
        ),
    )
    assert pure_upgrade.action_kind == "superseded_upgrade"
    assert pure_upgrade.rom_bytes[:0x008200] == source_bytes[:0x008200]
    assert pure_upgrade.rom_bytes[0x008200:] == target_bytes[0x008200:]
    assert pure_upgrade.write_constraints.requires_full_write is True
    assert pure_upgrade.checksum_report is not None and pure_upgrade.checksum_report.valid is True

    # evaluate_write_constraints honors superseded resolution -> requires_full_write.
    c_sup = vq_plugin.hitachi_flasher.evaluate_write_constraints(
        pure_upgrade.rom_bytes, resolution=insp.resolution
    )
    assert c_sup.requires_full_write is True
    assert "34 82" in c_sup.flash_command_hint


def test_options_fit_hints_cancellation_source_mismatch_and_icc_rom(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    prov = vq_plugin.rom_builder_provider
    jk = stock_images["JK08A"].data

    # Source SHA mismatch fails closed.
    with pytest.raises(sdk.RomBuilderSourceMismatchError):
        prov.build(
            jk,
            sdk.RomBuilderRequest(
                selected_features=("map_switching",),
                expected_source_sha256="0" * 64,
            ),
        )

    # Cancellation raises RomBuilderCancelledError.
    with pytest.raises(sdk.RomBuilderCancelledError):
        prov.build(
            jk,
            sdk.RomBuilderRequest(selected_features=("map_switching",)),
            is_cancelled=lambda: True,
        )

    # Fit hints cover unselected available features.
    plan_partial = prov.plan(jk, sdk.RomBuilderRequest(selected_features=("map_switching",)))
    assert plan_partial.valid is True
    assert "can_telemetry" in plan_partial.feature_fit_hints
    assert plan_partial.feature_fit_hints["can_telemetry"].fits is True

    # Custom base_can_id option propagates into VQBH & manifest.
    built_custom_id = prov.build(
        jk,
        sdk.RomBuilderRequest(
            selected_features=("can_telemetry",),
            feature_options={"can_telemetry": {"base_can_id": 0x6A0}},
        ),
    )
    assert built_custom_id.manifest["base_can_id"] == 0x6A0

    # Studio FeatureOptionsPanel compatibility: can_telemetry.base_can_id wins over
    # live_tuning.base_can_id when both features are selected simultaneously.
    for rom_lbl in ("JK08A", "1ME3B"):
        rom_raw = stock_images[rom_lbl].data
        dual_plan = prov.plan(
            rom_raw,
            sdk.RomBuilderRequest(
                selected_features=("can_telemetry", "live_tuning"),
                feature_options={
                    "can_telemetry": {"base_can_id": 0x6A0},
                    "live_tuning": {"base_can_id": 0x6F0, "lt_pool_size": 0},
                },
            ),
        )
        assert dual_plan.valid is True, f"{rom_lbl}: {dual_plan.diagnostics}"
        dual_built = prov.build(
            rom_raw,
            sdk.RomBuilderRequest(
                selected_features=("can_telemetry", "live_tuning"),
                feature_options={
                    "can_telemetry": {"base_can_id": 0x6A0},
                    "live_tuning": {"base_can_id": 0x6F0, "lt_pool_size": 0},
                },
            ),
        )
        assert dual_built.manifest["base_can_id"] == 0x6A0

    # lt_pool_size option exposes bounded 64 B int range with Auto (None / omitted / 0).
    insp_jk = prov.inspect(jk)
    assert insp_jk is not None
    ct_fspec = insp_jk.feature_by_id("can_telemetry")
    assert ct_fspec is not None
    ct_can_opt = next(o for o in ct_fspec.options if o.option_id == "base_can_id")
    assert ct_can_opt.kind == "int"
    assert ct_can_opt.default == 0x6F0
    assert ct_can_opt.min_value == 0x001
    assert ct_can_opt.max_value == 0x6F0
    assert ct_can_opt.step == 1

    lt_fspec = insp_jk.feature_by_id("live_tuning")
    assert lt_fspec is not None
    pool_opt = next(o for o in lt_fspec.options if o.option_id == "lt_pool_size")
    assert pool_opt.kind == "int"
    if hasattr(pool_opt, "auto_label"):
        assert pool_opt.default is None
        assert pool_opt.min_value == 256
    else:
        assert pool_opt.default == 0
        assert pool_opt.min_value == 0
    assert isinstance(pool_opt.max_value, int) and pool_opt.max_value >= 4480
    assert pool_opt.max_value % 64 == 0
    assert pool_opt.step == 64
    assert pool_opt.unit == "B"
    assert pool_opt.choices == ()

    lt_can_opt = next(o for o in lt_fspec.options if o.option_id == "base_can_id")
    assert lt_can_opt.kind == "int"
    assert lt_can_opt.default == 0x6F0
    assert lt_can_opt.min_value == 0x001
    assert lt_can_opt.max_value == 0x6F0
    assert lt_can_opt.step == 1

    # Absent key, None, and 0 all resolve identically as Auto; manual 64 B multiples work.
    auto_omitted = prov.plan(jk, sdk.RomBuilderRequest(selected_features=("live_tuning",)))
    auto_none = prov.plan(
        jk,
        sdk.RomBuilderRequest(
            selected_features=("live_tuning",),
            feature_options={"live_tuning": {"lt_pool_size": None}},
        ),
    )
    auto_zero = prov.plan(
        jk,
        sdk.RomBuilderRequest(
            selected_features=("live_tuning",),
            feature_options={"live_tuning": {"lt_pool_size": 0}},
        ),
    )
    assert auto_omitted.valid and auto_none.valid and auto_zero.valid
    assert (
        auto_omitted.details["lt_pool_size"]
        == auto_none.details["lt_pool_size"]
        == auto_zero.details["lt_pool_size"]
    )
    for sample_pool in (256, 2048, pool_opt.max_value):
        p_ok = prov.plan(
            jk,
            sdk.RomBuilderRequest(
                selected_features=("live_tuning",),
                feature_options={"live_tuning": {"lt_pool_size": sample_pool}},
            ),
        )
        assert p_ok.valid is True, f"lt_pool_size={sample_pool} failed: {p_ok.diagnostics}"
        assert p_ok.details["lt_pool_size"] == sample_pool
    for bad_pool in (True, -64, 64, 192, 300, 32832):
        p_bad = prov.plan(
            jk,
            sdk.RomBuilderRequest(
                selected_features=("live_tuning",),
                feature_options={"live_tuning": {"lt_pool_size": bad_pool}},
            ),
        )
        assert p_bad.valid is False
        assert any(d.code == "invalid_feature_selection" for d in p_bad.errors)

    # RAM overflow diagnosis succeeds cleanly (no carve_intervals TypeError).
    ram_ovf = prov.plan(
        jk,
        sdk.RomBuilderRequest(
            selected_features=("live_tuning",),
            feature_options={"live_tuning": {"lt_pool_size": 32768}},
        ),
    )
    assert ram_ovf.valid is False
    assert any(d.code == "budget_exceeded" for d in ram_ovf.errors)
    assert ram_ovf.ram_budget is not None
    assert ram_ovf.ram_budget.fits is False
    assert ram_ovf.ram_budget.overflow_bytes > 0

    # Flash overflow due to non-0xFF bytes on jk78c reports real overflow (not fragmentation)
    # and produces negative feature_fit_hints without TypeError.
    dirty_jk78_frag = bytearray(stock_images["JK78C"].data)
    dirty_jk78_frag[0x01D000:0x01E000] = b"\xaa" * 0x1000
    flash_ovf = prov.plan(
        bytes(dirty_jk78_frag),
        sdk.RomBuilderRequest(selected_features=("map_switching", "can_telemetry")),
    )
    assert flash_ovf.valid is False
    assert any(d.code == "budget_exceeded" for d in flash_ovf.errors)
    assert flash_ovf.flash_budget is not None
    assert flash_ovf.flash_budget.fits is False
    assert flash_ovf.flash_budget.overflow_bytes > 0
    assert flash_ovf.flash_budget.fragmentation_blocked is False

    # Dirtying 4 KiB in the middle leaves > 11 KiB erased (> 4960 B largest gap), so
    # map_switching fails on non-0xFF bytes rather than fragmentation; dirtying 9 KiB drops
    # total erased below map_switching size -> overflow_flash_bytes > 0.
    frag_hints_plan = prov.plan(
        bytes(dirty_jk78_frag),
        sdk.RomBuilderRequest(selected_features=()),
    )
    assert "map_switching" in frag_hints_plan.feature_fit_hints
    ms_dirty_hint = frag_hints_plan.feature_fit_hints["map_switching"]
    assert ms_dirty_hint.fits is False
    assert ms_dirty_hint.overflow_flash_bytes == 0
    assert ms_dirty_hint.fragmentation_blocked is False
    assert "non-0xFF" in ms_dirty_hint.reason

    dirty_jk78_ovf = bytearray(stock_images["JK78C"].data)
    dirty_jk78_ovf[0x01C800:0x01EC00] = b"\xaa" * 0x2400
    neg_hints_plan = prov.plan(
        bytes(dirty_jk78_ovf),
        sdk.RomBuilderRequest(selected_features=()),
    )
    assert "map_switching" in neg_hints_plan.feature_fit_hints
    assert neg_hints_plan.feature_fit_hints["map_switching"].fits is False
    assert neg_hints_plan.feature_fit_hints["map_switching"].overflow_flash_bytes > 0

    # action_kind="noop" with corrupt checksum fails closed in BOTH plan() and build().
    bad_cs_jk = bytearray(jk)
    bad_cs_jk[0x009000] ^= 0x55
    noop_bad = prov.plan(bytes(bad_cs_jk), sdk.RomBuilderRequest(selected_features=()))
    assert noop_bad.action_kind == "noop"
    assert noop_bad.valid is False
    assert any(d.code == "checksum_failed" for d in noop_bad.errors)
    with pytest.raises(sdk.RomBuilderChecksumError):
        prov.build(bytes(bad_cs_jk), sdk.RomBuilderRequest(selected_features=()))

    # Zero-table-free ICC ROM 1BF2A supports can_telemetry via MB31/MB0 and disables live_tuning.
    bf2a = stock_images["1BF2A"].data
    insp_icc = prov.inspect(bf2a)
    assert insp_icc is not None and insp_icc.supported is True
    lt_spec = insp_icc.feature_by_id("live_tuning")
    assert lt_spec is not None and lt_spec.available is False
    ct_res = prov.build(bf2a, sdk.RomBuilderRequest(selected_features=("can_telemetry",)))
    assert ct_res.checksum_report is not None and ct_res.checksum_report.valid is True

    # Hardware-verified flags reflect hardware-results.toml (7mfk all 5, 1me3b ms+lt).
    insp_7mfk = prov.inspect(jk)
    assert insp_7mfk is not None
    assert all(f.hardware_verified is True for f in insp_7mfk.features)
    insp_1me3b = prov.inspect(stock_images["1ME3B"].data)
    assert insp_1me3b is not None
    ms_1me3b = insp_1me3b.feature_by_id("map_switching")
    lt_1me3b = insp_1me3b.feature_by_id("live_tuning")
    lc_1me3b = insp_1me3b.feature_by_id("launch_control")
    assert ms_1me3b is not None and ms_1me3b.hardware_verified is True
    assert lt_1me3b is not None and lt_1me3b.hardware_verified is True
    assert lc_1me3b is not None and lc_1me3b.hardware_verified is False

    # Corrupt VQBH target fails closed in evaluate_write_constraints.
    corrupt_jk = bytearray(jk)
    idx_doc = load_patch_pack_index(ROOT / "defs" / "patch-pack")
    anchor_7mfk = int(idx_doc["layouts"]["7mfk"]["header_anchor_addr"])
    corrupt_jk[anchor_7mfk : anchor_7mfk + 8] = b"VQBH\x00\x01\xff\xff"
    c_corrupt = vq_plugin.hitachi_flasher.evaluate_write_constraints(bytes(corrupt_jk))
    assert c_corrupt.requires_full_write is True
    assert "corrupt" in c_corrupt.full_write_reason.lower()


def test_hitachi_flash_provider_evaluate_write_constraints_and_legacy_probes(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    prov = vq_plugin.rom_builder_provider
    flasher_prov = vq_plugin.hitachi_flasher

    # 1. 2-window jk78c VQBH patched image -> requires_full_write + blocked cal windows.
    jk78_stock = stock_images["JK78C"].data
    jk78_patched = prov.build(
        jk78_stock, sdk.RomBuilderRequest(selected_features=("map_switching", "can_telemetry"))
    ).rom_bytes
    c_target = flasher_prov.evaluate_write_constraints(jk78_patched)
    assert c_target.requires_full_write is True
    assert len(c_target.cal_only_blocked_windows) >= 1
    assert c_target.blocks_cal_region((0x008200, 0x020000)) is True

    # 2. Post-readback TOCTOU: stock target against patched jk78c ECU readback -> blocked!
    c_toctou = flasher_prov.evaluate_write_constraints(jk78_stock, reference_image=jk78_patched)
    assert c_toctou.requires_full_write is True
    assert len(c_toctou.cal_only_blocked_windows) >= 1

    # 3. 7mfk patched strictly >= 0x020000 with matching patched reference -> cal_only allowed!
    jk_stock = stock_images["JK08A"].data
    jk_patched = prov.build(
        jk_stock, sdk.RomBuilderRequest(selected_features=("map_switching", "can_telemetry"))
    ).rom_bytes
    jk_cal_edit = bytearray(jk_patched)
    jk_cal_edit[0x009000] ^= 0x11
    c_cal_ok = flasher_prov.evaluate_write_constraints(
        bytes(jk_cal_edit), reference_image=jk_patched
    )
    assert c_cal_ok.requires_full_write is False
    assert c_cal_ok.cal_only_blocked_windows == ()

    # 3b. Diff in cal base header [0x008202..0x008204) requires Full Write (34 82).
    jk_hdr_edit = bytearray(jk_patched)
    jk_hdr_edit[0x008202] ^= 0x01
    c_cal_hdr = flasher_prov.evaluate_write_constraints(
        bytes(jk_hdr_edit), reference_image=jk_patched
    )
    assert c_cal_hdr.requires_full_write is True

    # 4. Unqualified 6gg0c / synthetic donor prefix fail closed with exception.
    with pytest.raises(ValueError, match="unqualified_1ux0e_image"):
        flasher_prov.evaluate_write_constraints(stock_images["6GG0C"].data)

    # 5. Legacy non-VQBH jk78c target fails closed in evaluate_write_constraints!
    idx = load_patch_pack_index(ROOT / "defs" / "patch-pack")
    legacy_jk78 = bytearray(jk78_stock)
    _stamp_legacy_ms_probe(legacy_jk78, idx["layouts"]["jk78c"])
    c_legacy_jk78 = flasher_prov.evaluate_write_constraints(bytes(legacy_jk78))
    assert c_legacy_jk78.requires_full_write is True
    assert len(c_legacy_jk78.cal_only_blocked_windows) >= 1

    # 6. Legacy non-VQBH ECU reverse probe via Service 0x23 catches legacy MSCF on live ECU.
    ecu_legacy = bytearray(jk_stock)
    _stamp_legacy_ms_probe(ecu_legacy, idx["layouts"]["7mfk"])
    sim = HitachiEcuSimulator(bytes(ecu_legacy))
    tp = IsoTpTransport(sim, clock=lambda: 0.0, sleep=lambda _s: None)
    hf = HitachiCanFlasher(
        tp, config=HitachiFlasherConfig(check_engine_off=False, min_battery_voltage_v=0.0)
    )
    assert (
        hf.probe_cal_only_eligible(
            jk_stock,
            baseline_image=jk_stock,
            vqbh_anchors=flasher_prov._vqbh_anchors_for_image(jk_stock),
            legacy_probe_addrs=flasher_prov._legacy_probe_addrs_for_image(jk_stock),
        )
        is False
    )


def test_thread_safety_under_concurrent_access_and_data_pack_refresh(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    prov = vq_plugin.rom_builder_provider
    resolver = vq_plugin.rom_resolver
    overlays = vq_plugin.overlay_provider
    dp_a = vq_plugin.data_pack
    dp_b = discover_default_data_pack()
    jk_patched = prov.build(
        stock_images["JK08A"].data,
        sdk.RomBuilderRequest(selected_features=("map_switching", "can_telemetry")),
    ).rom_bytes
    samples = [
        stock_images["JK08A"].data,
        jk_patched,
        stock_images["1ME3B"].data,
        stock_images["JK78C"].data,
        stock_images["6GG0C"].data,
    ]

    def _worker(idx: int) -> bool:
        img = samples[idx % len(samples)]
        if idx % 3 == 0:
            next_dp = dp_a if (idx % 2 == 0) else dp_b
            prov.set_data_pack(next_dp)
            resolver.set_data_pack(next_dp)
            overlays.set_data_pack(next_dp)
        insp = prov.inspect(img)
        if insp is not None and insp.supported:
            pl = prov.plan(img, sdk.RomBuilderRequest(selected_features=("map_switching",)))
            assert pl.valid is True
        res = resolver.resolve_image(img)
        if img is jk_patched:
            assert res is not None and res.overlay is not None
        return True

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_worker, range(48)))
    assert all(results)


def test_live_tuning_fail_closed_on_missing_ltcf_and_multi_anchor_vqbh(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    prov = vq_plugin.rom_builder_provider
    jk_built = prov.build(
        stock_images["JK08A"].data,
        sdk.RomBuilderRequest(selected_features=("map_switching", "can_telemetry", "live_tuning")),
    )
    # CAN_CFG overlay is materialized for built images via RomImageResolver.
    assert jk_built.resolution is not None and jk_built.resolution.overlay is not None
    added_ids = {
        t["id"] if isinstance(t, Mapping) else t.id
        for t in jk_built.resolution.overlay.added_tables
    }
    assert "patch:can_telemetry:enabled" in added_ids
    assert "patch:can_telemetry:tick_divisor" in added_ids

    # LiveTuningManager fails closed if LTCF bytes at config_addr are missing/corrupt.
    bad_ltcf_img = bytearray(jk_built.rom_bytes)
    lt_cfg_addr = jk_built.manifest["sections"]["LT_CFG"]["base"]
    bad_ltcf_img[lt_cfg_addr : lt_cfg_addr + 4] = b"\xff\xff\xff\xff"
    lt_meta = jk_built.resolution.overlay.live_tuning
    assert lt_meta is not None
    assert lt_meta.protocol_meta["config_addr"] == lt_cfg_addr
    assert lt_meta.protocol_meta["pool_base"] == jk_built.manifest["lt_pool_ram_base"]
    assert lt_meta.protocol_meta["pool_size"] == jk_built.manifest["lt_pool_size"]

    class _DummySession:
        def __init__(self, img: bytes) -> None:
            self.stock_bytes = img
            self.working_bytes = bytearray(img)
            self.definition = type(
                "Def",
                (),
                {
                    "rom_id": type("Id", (), {"xmlid": "JK08A"})(),
                    "live_tuning": lt_meta,
                    "tables": (),
                },
            )()

        def add_transaction_listener(self, listener: Any) -> None:
            _ = listener

        def remove_transaction_listener(self, listener: Any) -> None:
            _ = listener

    class _DummyTransport:
        def default_session_key_for_fingerprint(self, fingerprint: int) -> int:
            return fingerprint

        def hello(self, page: int) -> Any:
            if page == 0:
                return ltp.HelloPage0(
                    protocol_version=ltp.PROTOCOL_VERSION,
                    pool_size=int(lt_meta.protocol_meta["pool_size"]),
                    locked=False,
                    stream_active=False,
                    resp_overrun=False,
                    active_count=0,
                )
            if page == 1:
                return ltp.HelloPage1(build_fingerprint=0x374D464B)
            return ltp.HelloPage2(max_slots=16, scalar_count=7, cap_flags=0x0007)

    session_stub: Any = _DummySession(bytes(bad_ltcf_img))
    transport_stub: Any = _DummyTransport()
    mgr = VqLiveTuningManager(session_stub, transport_stub)
    with pytest.raises(sdk.LiveTuningError, match="Missing or corrupt LTCF"):
        mgr.arm()


def test_latency_budgets_across_all_34_code_layouts(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    prov = vq_plugin.rom_builder_provider
    rd_idx = vq_plugin.data_pack.load_rom_defs_index()
    assert rd_idx is not None
    code_layouts = rd_idx["code_layouts"]
    assert len(code_layouts) == 34

    # Warm catalog, template bundle, and shard caches once, then verify single-call latency.
    for cl in code_layouts:
        prov.inspect(stock_images[cl["canonical_rom"]].data)
    prov.plan(
        stock_images["JK08A"].data, sdk.RomBuilderRequest(selected_features=("map_switching",))
    )

    for cl in code_layouts:
        lid = cl["code_layout_id"]
        img = stock_images[cl["canonical_rom"]].data
        insp = None
        insp_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            insp = prov.inspect(img)
            insp_ms = min(insp_ms, (time.perf_counter() - t0) * 1000.0)
        assert insp is not None
        assert insp_ms <= 10.0, f"inspect({lid}) took {insp_ms:.2f} ms > 10 ms"
        if insp.supported:
            avail = tuple(f.feature_id for f in insp.features if f.available)
            # jk78c has 18.6 KiB free Flash: MS+CT+LT fails closed; MS+LT fits within budget.
            selected = ("map_switching", "live_tuning") if lid == "jk78c" else avail
            req = sdk.RomBuilderRequest(selected_features=selected)
            plan = None
            plan_ms = float("inf")
            for _ in range(3):
                t1 = time.perf_counter()
                plan = prov.plan(img, req)
                plan_ms = min(plan_ms, (time.perf_counter() - t1) * 1000.0)
            assert plan is not None and plan.valid is True, f"plan({lid}) invalid"
            assert plan_ms <= 30.0, f"plan({lid}) took {plan_ms:.2f} ms > 30 ms"
            if lid == "jk78c":
                tight_plan = prov.plan(img, sdk.RomBuilderRequest(selected_features=avail))
                assert tight_plan.valid is False


def test_packaged_plugin_zip_builds_stockless_without_repo_on_sys_path(
    tmp_path: Path,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    """Isolated subprocess importing nulz-plugin-vq.zip builds JK08A stocklessly."""
    summary = build_plugin_zip.build_plugin_archive(output_dir=tmp_path / "dist", repo_root=ROOT)
    assert summary.file_count <= build_plugin_zip.MAX_ZIP_MEMBERS
    assert summary.uncompressed_bytes <= build_plugin_zip.MAX_ZIP_UNCOMPRESSED_BYTES

    jk_path = tmp_path / "jk08a.bin"
    jk_path.write_bytes(stock_images["JK08A"].data)
    extract_dir = tmp_path / "extracted"
    with zipfile.ZipFile(summary.zip_path, "r") as zf:
        zf.extractall(extract_dir)

    script = (
        "import pathlib, sys; "
        "repo_root = pathlib.Path(sys.argv[3]).resolve(); "
        "sys.path[:] = ["
        "sys.argv[1], "
        "*[p for p in sys.path if p and pathlib.Path(p).resolve() != repo_root]"
        "]; "
        "import plugin; "
        "from nulz_studio_sdk import RomBuilderRequest; "
        "p = plugin.create_plugin(); "
        "stock = pathlib.Path(sys.argv[2]).read_bytes(); "
        "res = p.rom_builder_provider.build("
        "stock, RomBuilderRequest(selected_features=('map_switching', 'can_telemetry'))); "
        "assert res.checksum_report.valid; "
        "rb = p.rom_builder_provider.build("
        "res.rom_bytes, RomBuilderRequest(selected_features=())); "
        "assert rb.rom_bytes == stock; "
        "assert 'patches' not in sys.modules and 'romcore' not in sys.modules"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, str(extract_dir), str(jk_path), str(ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_build_empty_budget_summary_largest_free_gap_splits_internal_exclusions(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    """Empty budget largest_free_gap_bytes measures contiguous sub-runs, not summed usable bytes."""
    from tools.nulz_vq_plugin.rom_builder_budget import build_empty_budget_summary

    prov = vq_plugin.rom_builder_provider
    # 7mfk primary [0x0D2108..0x0FFF80) is split by VQBH [0x0E1A00..0x0E1B80),
    # 0x0F4240..0x0F4244, and 0x0FB61C..0x0FB620 -> largest gap is 0x0F4240 - 0x0E1B80 = 75456 B.
    insp_7mfk = prov.inspect(stock_images["JK08A"].data)
    assert insp_7mfk is not None and insp_7mfk.supported
    empty_7mfk = build_empty_budget_summary(insp_7mfk.flash_windows, space="flash")
    assert empty_7mfk.total_bytes == 187632
    assert empty_7mfk.largest_free_gap_bytes == 75456

    # jk78c cal_envelope [0x01CAAC..0x020000) split by 0x01E30C..0x01E310 and 0x01FE00..0x020000
    # -> largest gap is 0x01FE00 - 0x01E310 = 6896 B (not 13136 B).
    insp_jk78c = prov.inspect(stock_images["JK78C"].data)
    assert insp_jk78c is not None and insp_jk78c.supported
    empty_jk78c = build_empty_budget_summary(insp_jk78c.flash_windows, space="flash")
    assert empty_jk78c.largest_free_gap_bytes == 6896

    # Unsorted and overlapping exclusions inside a synthetic window still split cleanly.
    synth_win = sdk.MemoryWindowSpec(
        window_id="synth",
        start=0x0D0000,
        end=0x0E0000,
        label="Synthetic",
        space="flash",
        audited=True,
        excluded_ranges=(
            sdk.ExcludedAddressRange(start=0x0D9000, end=0x0DA000, reason="late"),
            sdk.ExcludedAddressRange(start=0x0D2000, end=0x0D4000, reason="early"),
            sdk.ExcludedAddressRange(start=0x0D3000, end=0x0D5000, reason="overlap"),
        ),
    )
    empty_synth = build_empty_budget_summary((synth_win,), space="flash")
    assert empty_synth.total_bytes == 0xC000
    assert empty_synth.largest_free_gap_bytes == 0x6000


@pytest.mark.parametrize("rom_id", ("1BF2A", "1CA5A", "1CJ1A", "1CJ1B"))
def test_provider_inspect_all_four_icc_roms_disables_live_tuning_keeps_can_telemetry(
    vq_plugin: VqPlatformPlugin,
    stock_images: dict[str, rom_homology.Image],
    rom_id: str,
) -> None:
    """Zero-table-free ICC ROMs expose can_telemetry=True and live_tuning=False."""
    prov = vq_plugin.rom_builder_provider
    insp = prov.inspect(stock_images[rom_id].data)
    assert insp is not None and insp.supported is True
    lt_spec = insp.feature_by_id("live_tuning")
    ct_spec = insp.feature_by_id("can_telemetry")
    assert lt_spec is not None and lt_spec.available is False
    assert ct_spec is not None and ct_spec.available is True
