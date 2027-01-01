"""Tests for Layer-0 ROM identification, code fingerprinting, VQBH, supersession, and resolver."""

from __future__ import annotations

import json
import types
import zipfile
from pathlib import Path
from typing import Any

import nulz_studio_sdk as sdk
import pytest
from romcore import layout_model, rom_checksums, rom_defs_pack, rom_homology

from patches import build_rom, runtime_targets
from tools.mapkit import build_rom_defs_sharding
from tools.nulz_vq_plugin import data_pack, rom_overlays, rom_resolver
from tools.rom_builder import identify, patch_pack, vqbh

ROOT = Path(__file__).resolve().parents[2]
DEFS = ROOT / "defs"
ROM_DEFS_DIR = DEFS / "rom-defs"
PATCH_PACK_DIR = DEFS / "patch-pack"


def _build_full_index_and_catalog(
    *,
    extra_layout_anchors: dict[str, int] | None = None,
    strip_anchors: tuple[str, ...] = (),
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], identify.IdentifyCatalog]:
    base_index = json.loads((ROM_DEFS_DIR / "index.json").read_text(encoding="utf-8"))
    code_layouts = build_rom_defs_sharding.build_code_layouts_index()
    pp_index = patch_pack.load_patch_pack_index(PATCH_PACK_DIR)
    ov_doc = patch_pack.extract_overlay_index_for_identify(pp_index)
    if extra_layout_anchors is not None:
        for entry in code_layouts:
            if entry["code_layout_id"] in extra_layout_anchors:
                entry["header_anchor_addr"] = extra_layout_anchors[entry["code_layout_id"]]
        for entry in ov_doc["layouts"]:
            if entry["layout_id"] in extra_layout_anchors:
                entry["header_anchor_addr"] = extra_layout_anchors[entry["layout_id"]]
    if strip_anchors:
        for entry in code_layouts:
            if entry["code_layout_id"] in strip_anchors:
                entry.pop("header_anchor_addr", None)
        for entry in ov_doc["layouts"]:
            if entry["layout_id"] in strip_anchors:
                entry.pop("header_anchor_addr", None)
    enriched_index = {**base_index, "code_layouts": code_layouts}
    sup_doc = json.loads((ROM_DEFS_DIR / "supersessions.romdef.json").read_text(encoding="utf-8"))
    catalog = identify.catalog_from_dicts(enriched_index, sup_doc, ov_doc)
    return enriched_index, sup_doc, ov_doc, catalog


def _erase_vqbh_slot(image: bytes, layout_id: str) -> bytes:
    buf = bytearray(image)
    anchor = vqbh.default_header_anchor_addr(layout_id, len(buf))
    buf[anchor : anchor + vqbh.VQBH_SLOT_SIZE] = b"\xff" * vqbh.VQBH_SLOT_SIZE
    return bytes(buf)


def _write_enriched_pack_dir(
    target_dir: Path,
    enriched_index: dict[str, Any],
    sup_doc: dict[str, Any],
    *,
    rom_shards: tuple[str, ...] = (),
) -> Path:
    (target_dir / "rom-defs").mkdir(parents=True, exist_ok=True)
    (target_dir / "patch-pack").mkdir(parents=True, exist_ok=True)
    (target_dir / "rom-defs" / "index.json").write_text(
        json.dumps(enriched_index, indent=2), encoding="utf-8"
    )
    (target_dir / "rom-defs" / "supersessions.romdef.json").write_text(
        json.dumps(sup_doc, indent=2), encoding="utf-8"
    )
    for shard_name in rom_shards:
        (target_dir / "rom-defs" / shard_name).write_bytes((ROM_DEFS_DIR / shard_name).read_bytes())
    for pp_file in sorted(PATCH_PACK_DIR.glob("*.json")):
        (target_dir / "patch-pack" / pp_file.name).write_bytes(pp_file.read_bytes())
    (target_dir / "pack.toml").write_text(
        '[pack]\nid = "nulz.vq"\nversion = "1.17.0"\n'
        'rom_defs = "rom-defs"\npatch_pack = "patch-pack"\n',
        encoding="utf-8",
    )
    return target_dir


def _write_enriched_pack_zip(
    zip_path: Path,
    enriched_index: dict[str, Any],
    sup_doc: dict[str, Any],
    *,
    rom_shards: tuple[str, ...] = (),
) -> Path:
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(
            "data/pack.toml",
            '[pack]\nid = "nulz.vq"\nversion = "1.17.0"\n'
            'rom_defs = "rom-defs"\npatch_pack = "patch-pack"\n',
        )
        zf.writestr("data/rom-defs/index.json", json.dumps(enriched_index))
        zf.writestr("data/rom-defs/supersessions.romdef.json", json.dumps(sup_doc))
        for shard_name in rom_shards:
            zf.writestr(
                f"data/rom-defs/{shard_name}",
                (ROM_DEFS_DIR / shard_name).read_bytes(),
            )
        for pp_file in sorted(PATCH_PACK_DIR.glob("*.json")):
            zf.writestr(f"data/patch-pack/{pp_file.name}", pp_file.read_bytes())
    return zip_path


def _stamp_embedded_id(buf: bytearray, rom_id: str) -> None:
    stamp = f"1{rom_id}00000".encode("ascii")
    assert len(stamp) == 11
    buf[0x8204:0x820F] = stamp
    buf[0x820F:0x821A] = stamp


def _make_superseded_1a33c(images: dict[str, rom_homology.Image]) -> bytearray:
    # Physical 1PN5B low-ROM [:0x8200] carries the real 2FZ35YN21 bootloader
    # (key32 0xF8F6B875, bl sha256 3acb6fac..., valid boot_sum16 and boot header flags),
    # without the synthetic 1PN5A donor [:0x8200] prefix hash.
    buf = bytearray(images["1PN5B"].data)
    _stamp_embedded_id(buf, "1A33C")
    # Alter code region so it does not match stock 1pn5a code fingerprint.
    buf[0x030000] ^= 0x5A
    return buf


@pytest.mark.slow
def test_all_34_ecm_code_layouts_have_unique_fingerprints_and_classify_physical_dumps() -> None:
    enriched_index, _sup_doc, _ov_doc, catalog = _build_full_index_and_catalog()
    code_layouts = enriched_index["code_layouts"]
    assert len(code_layouts) == 34

    fps = [entry["code_fingerprint_sha256"] for entry in code_layouts]
    assert len(set(fps)) == 34

    ca4a_entry = next(e for e in code_layouts if e["code_layout_id"] == "1ca4a")
    assert [0x0C00, 0x0D04] in ca4a_entry["masked_ranges"]
    assert ca4a_entry["qualified"] is True
    gg0c_entry = next(e for e in code_layouts if e["code_layout_id"] == "6gg0c")
    assert gg0c_entry["qualified"] is False
    assert gg0c_entry["excluded_reason"] == "unqualified_1ux0e_image"
    assert sum(1 for e in code_layouts if e["qualified"]) == 33

    model = layout_model.load_layout_model()
    images = rom_homology.load_images()

    physical_count = 0
    synthetic_count = 0
    unqualified_1ux0e_count = 0

    for rom_name, binding in sorted(model.by_rom.items()):
        raw = images[rom_name].data
        res = identify.classify_rom_image(raw, catalog)
        if identify.is_unqualified_1ux0e_image(raw):
            unqualified_1ux0e_count += 1
            assert res.match_kind == "unsupported_code"
            assert res.reject_reason == "unqualified_1ux0e_image"
            continue
        if identify.is_synthetic_donor_prefix(raw):
            synthetic_count += 1
            assert res.match_kind == "unsupported_code"
            assert res.reject_reason == "synthetic_donor_prefix"
            continue

        physical_count += 1
        assert res.match_kind == "known_stock", f"{rom_name}: {res}"
        assert res.code_layout_id == binding.code_layout_id
        assert res.checksum_layout_id == binding.checksum_layout_id
        assert res.base_xmlid == rom_name
        assert res.embedded_rom_id == rom_name
        assert res.code_fingerprint_sha256 == (
            catalog.code_layouts[binding.code_layout_id].code_fingerprint_sha256
        )

    assert physical_count == 47
    assert synthetic_count == 134
    assert unqualified_1ux0e_count == 6

    # 1ca4a / 1CJ1A differ in 0x0C00..0x0D03 yet produce identical masked code/low-ROM hashes.
    ca4a_spec = catalog.code_layouts["1ca4a"].fingerprint_spec
    assert identify.compute_code_fingerprint(
        images["1CA4A"].data, ca4a_spec
    ) == identify.compute_code_fingerprint(images["1CJ1A"].data, ca4a_spec)
    assert identify.compute_low_rom_fingerprint(
        images["1CA4A"].data, ca4a_spec
    ) == identify.compute_low_rom_fingerprint(images["1CJ1A"].data, ca4a_spec)

    # Physical 2FZ35YN21 low-ROM spliced onto EY00E passes guards and matches ey00e stock.
    physical_ey00e = bytearray(images["EY00E"].data)
    physical_ey00e[:0x8200] = images["1PN5B"].data[:0x8200]
    res_ey = identify.classify_rom_image(physical_ey00e, catalog)
    assert res_ey.match_kind == "known_stock"
    assert res_ey.code_layout_id == "ey00e"
    assert res_ey.checksum_layout_id == "sh7059_ey00e"
    assert res_ey.base_xmlid == "EY00E"


def test_known_stock_vs_calibration_variant_and_many_to_many_checksum_binding() -> None:
    _idx, _sup, _ov, catalog = _build_full_index_and_catalog()
    images = rom_homology.load_images()

    # Many-to-many exact checksum_layout_id preservation within 1pn5a.
    for rom_name, expected_cs in (
        ("1PN5A", "sh7059_1pn5a"),
        ("1PN5B", "sh7059_1pn5b"),
        ("1PP9A", "sh7059_1pp9a"),
    ):
        res = identify.classify_rom_image(images[rom_name].data, catalog)
        assert res.match_kind == "known_stock"
        assert res.code_layout_id == "1pn5a"
        assert res.checksum_layout_id == expected_cs
        assert res.base_xmlid == rom_name

    # Modified calibration + valid known ROM ID stays known_stock (even with altered checksums).
    tuned_1pn5b = bytearray(images["1PN5B"].data)
    tuned_1pn5b[0x009000] ^= 0x33
    tuned_1pn5b[0x020000:0x020002] = b"\x12\x34"
    tuned_1pn5b[0x020404:0x02040C] = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe"
    res_tuned = identify.classify_rom_image(tuned_1pn5b, catalog)
    assert res_tuned.match_kind == "known_stock"
    assert res_tuned.code_layout_id == "1pn5a"
    assert res_tuned.checksum_layout_id == "sh7059_1pn5b"
    assert res_tuned.base_xmlid == "1PN5B"

    # Unknown embedded ROM ID + modified calibration -> calibration_variant with canonical defaults.
    variant = bytearray(images["1PN5B"].data)
    variant[0x009000] ^= 0x77
    _stamp_embedded_id(variant, "9ZZZZ")
    res_var = identify.classify_rom_image(variant, catalog)
    assert res_var.match_kind == "calibration_variant"
    assert res_var.code_layout_id == "1pn5a"
    assert res_var.checksum_layout_id == "sh7059_1pn5a"
    assert res_var.base_xmlid == "1PN5A"
    assert res_var.embedded_rom_id == "9ZZZZ"

    # Mutating unmasked executable code fails closed as unsupported_code.
    mutated_code = bytearray(images["JK08A"].data)
    mutated_code[0x040000] ^= 0x01
    res_bad = identify.classify_rom_image(mutated_code, catalog)
    assert res_bad.match_kind == "unsupported_code"
    assert res_bad.reject_reason == "unknown_code_fingerprint"

    # Unsupported flash size fails closed immediately.
    res_size = identify.classify_rom_image(b"\x00" * 0x40000, catalog)
    assert res_size.match_kind == "unsupported_code"
    assert res_size.reject_reason == "unsupported_flash_size"


def test_patched_classification_via_legacy_vq_magic_and_vqbh_headers() -> None:
    _idx, _sup, _ov, catalog = _build_full_index_and_catalog()
    anchor = vqbh.default_header_anchor_addr("7mfk", 0x100000)

    # 1. Freshly built images stamp compact binary VQBH v2; erasing VQBH slot falls back
    #    cleanly to legacy VQ magic probes across patched layouts and exact-code siblings.
    for rom_name, exp_layout, exp_vqbh_feats, exp_legacy_feats in (
        (
            "JK08A",
            "7mfk",
            ("map_switching", "launch_control", "can_telemetry", "rotational_idle", "live_tuning"),
            ("map_switching", "launch_control", "rotational_idle", "live_tuning"),
        ),
        (
            "JK00A",
            "7mfk",
            ("map_switching", "launch_control", "can_telemetry", "rotational_idle", "live_tuning"),
            ("map_switching", "launch_control", "rotational_idle", "live_tuning"),
        ),
        ("1ND3B", "1nd", ("map_switching", "can_telemetry"), ("map_switching",)),
        ("1EK7A", "1ek7a", ("map_switching", "can_telemetry"), ("map_switching",)),
    ):
        target = runtime_targets.load_runtime_target(rom_name)
        built = build_rom.build_image(target.stock_image.data, rom=rom_name)
        res = identify.classify_rom_image(built.data, catalog)
        assert res.match_kind == "patched"
        assert res.code_layout_id == exp_layout
        assert res.checksum_layout_id == target.checksum_layout.key
        assert res.base_xmlid == rom_name
        assert res.patch_format == "vq_build_header"
        assert res.vq_build_header is not None
        assert res.vq_build_header["header_version"] == 2
        assert res.detected_features == exp_vqbh_feats
        assert res.details["patch_format"] == "vq_build_header"

        legacy_res = identify.classify_rom_image(_erase_vqbh_slot(built.data, exp_layout), catalog)
        assert legacy_res.match_kind == "patched"
        assert legacy_res.code_layout_id == exp_layout
        assert legacy_res.checksum_layout_id == target.checksum_layout.key
        assert legacy_res.base_xmlid == rom_name
        assert legacy_res.patch_format == "legacy_vq_magic"
        assert legacy_res.vq_build_header is None
        assert legacy_res.detected_features == exp_legacy_feats
        assert legacy_res.details["patch_format"] == "legacy_vq_magic"
        assert legacy_res.details["vq_build_header"] is None

    # 1b. Patched calibration variant (unknown embedded ROM ID) resolves to layout defaults.
    jk08a_built = build_rom.build_image(
        runtime_targets.load_runtime_target("JK08A").stock_image.data, rom="JK08A"
    ).data
    patched_variant = bytearray(_erase_vqbh_slot(jk08a_built, "7mfk"))
    _stamp_embedded_id(patched_variant, "9TST0")
    res_pvar = identify.classify_rom_image(patched_variant, catalog)
    assert res_pvar.match_kind == "patched"
    assert res_pvar.code_layout_id == "7mfk"
    assert res_pvar.checksum_layout_id == "sh7058_7mfkavn86"
    assert res_pvar.base_xmlid == "JK08A"
    assert res_pvar.patch_format == "legacy_vq_magic"

    # 2. Foreign code carrying spoofed MSCF magic fails closed due to low-ROM fingerprint guard.
    spoofed = bytearray(_erase_vqbh_slot(jk08a_built, "7mfk"))
    spoofed[0x001000] ^= 0xFF
    res_spoof = identify.classify_rom_image(spoofed, catalog)
    assert res_spoof.match_kind == "unsupported_code"
    assert res_spoof.reject_reason == "unknown_code_fingerprint"

    # 3. Legacy JSON VQBH v1 roundtrip & classification at canonical 7mfk anchor.
    hdr = identify.encode_vq_build_header(
        "7mfk",
        "sh7058_7mfkavn86",
        features_mask=0x0F,
        patch_pack_version="1.17.0",
        extra={"features": ["map_switching", "live_tuning"]},
    )
    vqbh_img = bytearray(runtime_targets.load_runtime_target("JK08A").stock_image.data)
    vqbh_img[anchor : anchor + len(hdr)] = hdr
    parsed_hdr = identify.parse_vq_build_header(vqbh_img, anchor)
    assert parsed_hdr is not None
    assert parsed_hdr["code_layout_id"] == "7mfk"
    assert parsed_hdr["checksum_layout_id"] == "sh7058_7mfkavn86"
    assert parsed_hdr["features_mask"] == 0x0F
    assert parsed_hdr["patch_pack_version"] == "1.17.0"

    res_vqbh = identify.classify_rom_image(vqbh_img, catalog)
    assert res_vqbh.match_kind == "patched"
    assert res_vqbh.code_layout_id == "7mfk"
    assert res_vqbh.checksum_layout_id == "sh7058_7mfkavn86"
    assert res_vqbh.base_xmlid == "JK08A"
    assert res_vqbh.patch_format == "vq_build_header"
    assert res_vqbh.vq_build_header is not None
    assert res_vqbh.vq_build_header["patch_pack_version"] == "1.17.0"
    assert res_vqbh.detected_features == ("map_switching", "live_tuning")
    assert res_vqbh.details["patch_format"] == "vq_build_header"
    assert res_vqbh.details["vq_build_header"]["header_version"] == 1

    # 4. Corrupt VQBH CRC-32 / header_size / foreign low-ROM all fail closed.
    bad_crc = bytearray(vqbh_img)
    bad_crc[anchor + len(hdr) - 1] ^= 0x01
    with pytest.raises(identify.IdentifyError, match="CRC32"):
        identify.parse_vq_build_header(bad_crc, anchor)
    res_bad_crc = identify.classify_rom_image(bad_crc, catalog)
    assert res_bad_crc.match_kind == "unsupported_code"
    assert res_bad_crc.reject_reason == "corrupt_vq_build_header"

    bad_size = bytearray(vqbh_img)
    bad_size[anchor + 6 : anchor + 8] = (0xFFFF).to_bytes(2, "big")
    res_bad_size = identify.classify_rom_image(bad_size, catalog)
    assert res_bad_size.match_kind == "unsupported_code"
    assert res_bad_size.reject_reason == "corrupt_vq_build_header"

    bad_low = bytearray(vqbh_img)
    bad_low[0x001000] ^= 0xFF
    res_bad_low = identify.classify_rom_image(bad_low, catalog)
    assert res_bad_low.match_kind == "unsupported_code"
    assert res_bad_low.reject_reason == "corrupt_vq_build_header"


def test_superseded_classification_and_fail_closed_security_checks() -> None:
    enriched_index, sup_doc, ov_doc, catalog = _build_full_index_and_catalog()
    images = rom_homology.load_images()

    sup_img = _make_superseded_1a33c(images)
    res = identify.classify_rom_image(sup_img, catalog)
    assert res.match_kind == "superseded"
    assert res.code_layout_id == "jl26b"
    assert res.checksum_layout_id == "sh7059_jl26b"
    assert res.base_xmlid == "1A44H"
    assert res.embedded_rom_id == "1A33C"
    assert res.requires_full_write is True
    assert res.details["source_rom_id"] == "1A33C"
    assert res.details["target_rom_id"] == "1A44H"
    assert res.details["requires_full_write"] is True
    assert res.details["required_write_mode"] == "full"
    assert res.details["flash_command"] == "34 82"
    assert res.warnings

    # Wrong key32 fails closed.
    bad_key = bytearray(sup_img)
    bad_key[0x5FE0:0x5FE4] = b"\x11\x22\x33\x44"
    res_key = identify.classify_rom_image(bad_key, catalog)
    assert res_key.match_kind == "unsupported_code"
    assert res_key.reject_reason == "supersession_key32_mismatch"

    # Wrong bootloader SHA-256 (with matching key32) fails closed.
    bad_bl = bytearray(sup_img)
    bad_bl[0x0100] ^= 0xFF
    res_bl = identify.classify_rom_image(bad_bl, catalog)
    assert res_bl.match_kind == "unsupported_code"
    assert res_bl.reject_reason == "supersession_bootloader_sha256_mismatch"

    # Bad boot_sum16 (even if bootloader SHA-256 were allowlisted) fails closed on SH7059.
    bad_bsum = bytearray(sup_img)
    bad_bsum[0x5FFE] ^= 0xFF
    bad_bsum_sha = identify.bootloader_sha256(bad_bsum)
    custom_sup = {
        "1A33C": {
            **sup_doc["supersessions"]["1A33C"],
            "allowed_bootloader_sha256": [bad_bsum_sha],
        }
    }
    custom_cat = identify.catalog_from_dicts(enriched_index, custom_sup, ov_doc)
    res_bsum = identify.classify_rom_image(bad_bsum, custom_cat)
    assert res_bsum.match_kind == "unsupported_code"
    assert res_bsum.reject_reason == "supersession_boot_sum16_mismatch"

    # Bad boot header flags at 0x8000/0x8080 fail closed.
    bad_flags = bytearray(sup_img)
    bad_flags[0x8000] = 0xFF
    bad_flags[0x8080] = 0xFF
    res_flags = identify.classify_rom_image(bad_flags, catalog)
    assert res_flags.match_kind == "unsupported_code"
    assert res_flags.reject_reason == "supersession_invalid_boot_header_flags"

    # Erased bootloader fails closed.
    erased_bl = bytearray(sup_img)
    erased_bl[:0x6EFE] = b"\xff" * 0x6EFE
    res_erased = identify.classify_rom_image(erased_bl, catalog)
    assert res_erased.match_kind == "unsupported_code"
    assert res_erased.reject_reason == "supersession_missing_bootloader"


def test_synthetic_donor_and_unqualified_1ux0e_guards_fail_closed_everywhere(
    tmp_path: Path,
) -> None:
    enriched_index, sup_doc, _ov_doc, catalog = _build_full_index_and_catalog()
    images = rom_homology.load_images()

    ey00e = images["EY00E"].data
    gg0c = images["6GG0C"].data
    pn5a = images["1PN5A"].data

    assert identify.is_synthetic_donor_prefix(ey00e) is True
    assert identify.is_synthetic_donor_prefix(pn5a) is False
    assert identify.is_unqualified_1ux0e_image(gg0c) is True

    # Even if [0x7000..0x8200) is altered so donor SHA differs, 6GG* + 1UX0A@0x6F00 still blocks!
    gg0c_non_donor = bytearray(gg0c)
    gg0c_non_donor[0x7010] ^= 0x55
    assert identify.is_synthetic_donor_prefix(gg0c_non_donor) is False
    assert identify.is_unqualified_1ux0e_image(gg0c_non_donor) is True

    # Even if 6GG0C carries physical 1PN5B[:0x8200] AND a non-6GG embedded ROM ID,
    # 6gg0c is marked qualified=False in code_layouts and fails closed unconditionally.
    gg0c_rebadged = bytearray(gg0c)
    gg0c_rebadged[:0x8200] = images["1PN5B"].data[:0x8200]
    _stamp_embedded_id(gg0c_rebadged, "9TST0")
    assert identify.is_synthetic_donor_prefix(gg0c_rebadged) is False
    assert identify.is_unqualified_1ux0e_image(gg0c_rebadged) is False
    res_gg_rebadged = identify.classify_rom_image(gg0c_rebadged, catalog)
    assert res_gg_rebadged.match_kind == "unsupported_code"
    assert res_gg_rebadged.reject_reason == "unqualified_1ux0e_image"

    assert identify.classify_rom_image(ey00e, catalog).reject_reason == "synthetic_donor_prefix"
    assert identify.classify_rom_image(gg0c, catalog).reject_reason == "unqualified_1ux0e_image"
    assert (
        identify.classify_rom_image(gg0c_non_donor, catalog).reject_reason
        == "unqualified_1ux0e_image"
    )

    pack_dir = _write_enriched_pack_dir(tmp_path / "pack", enriched_index, sup_doc)
    resolver = rom_resolver.VqRomImageResolver(data_pack=data_pack.load_data_pack(pack_dir))
    assert resolver.resolve_image(ey00e) is None
    assert resolver.resolve_image(gg0c) is None
    assert resolver.resolve_image(bytes(gg0c_non_donor)) is None
    assert resolver.resolve_image(bytes(gg0c_rebadged)) is None
    res_pn5a = resolver.resolve_image(pn5a)
    assert res_pn5a is not None
    assert res_pn5a.match_kind == "known_stock"
    assert res_pn5a.code_layout_id == "1pn5a"
    assert res_pn5a.checksum_layout_id == "sh7059_1pn5a"


@pytest.mark.parametrize("mode", ("dir", "zip"))
def test_vq_rom_image_resolver_end_to_end_sdk_1_5_without_rom_shards(
    tmp_path: Path,
    mode: str,
) -> None:
    enriched_index, sup_doc, _ov_doc, _catalog = _build_full_index_and_catalog()
    anchor = vqbh.default_header_anchor_addr("7mfk", 0x100000)
    # Include only 7mfk.romdef.json so patched JK08A map-slot materialization works via
    # lazy single-shard lookup while stock/variant/superseded classification needs zero shards.
    if mode == "dir":
        pack_path = _write_enriched_pack_dir(
            tmp_path / "pack", enriched_index, sup_doc, rom_shards=("7mfk.romdef.json",)
        )
        assert not (pack_path / "rom-defs" / "1pn5a.romdef.json").exists()
        assert not (pack_path / "rom-defs" / "jl26b.romdef.json").exists()
        dp = data_pack.load_data_pack(pack_path)
    else:
        zip_path = _write_enriched_pack_zip(
            tmp_path / "pack.zip", enriched_index, sup_doc, rom_shards=("7mfk.romdef.json",)
        )
        dp = data_pack.load_data_pack_from_zip(zip_path)

    # Confirm lazy index + supersessions loading works with ZERO .romdef.json layout shards present.
    loaded_idx = dp.load_rom_defs_index()
    assert loaded_idx is not None
    assert len(loaded_idx["code_layouts"]) == 34
    loaded_sup = dp.load_supersessions()
    assert loaded_sup is not None and "1A33C" in loaded_sup

    ov_provider = rom_overlays.VqRomDefinitionOverlayProvider(data_pack=dp)
    resolver = rom_resolver.VqRomImageResolver(data_pack=dp, overlay_provider=ov_provider)
    assert isinstance(resolver, sdk.RomImageResolver)
    assert resolver.resolver_id == "nulz.vq.rom_resolver"
    assert resolver.display_name == "Nissan VQ HR Identify & Match Resolver"

    images = rom_homology.load_images()

    # 1. known_stock
    stock_res = resolver.resolve_image(images["1PN5B"].data)
    assert isinstance(stock_res, sdk.RomImageResolution)
    assert stock_res.match_kind == "known_stock"
    assert stock_res.code_layout_id == "1pn5a"
    assert stock_res.checksum_layout_id == "sh7059_1pn5b"
    assert stock_res.base_xmlid == "1PN5B"
    assert stock_res.overlay is None

    # 2. calibration_variant (even if caller passed a mismatched base_definition stub)
    variant = bytearray(images["JK08A"].data)
    variant[0x9000] ^= 0x22
    _stamp_embedded_id(variant, "9VAR1")
    wrong_base = types.SimpleNamespace(rom_id=types.SimpleNamespace(xmlid="OTHER"))
    var_res = resolver.resolve_image(bytes(variant), base_definition=wrong_base)
    assert isinstance(var_res, sdk.RomImageResolution)
    assert var_res.match_kind == "calibration_variant"
    assert var_res.code_layout_id == "7mfk"
    assert var_res.checksum_layout_id == "sh7058_7mfkavn86"
    assert var_res.base_xmlid == "JK08A"
    assert var_res.base_definition is None
    assert var_res.overlay is None

    # 3. patched (compact binary VQBH v2 stamped by build_rom) -> attaches overlay
    jk08a_patched = build_rom.build_image(images["JK08A"].data, rom="JK08A").data
    patch_res = resolver.resolve_image(jk08a_patched)
    assert isinstance(patch_res, sdk.RomImageResolution)
    assert patch_res.match_kind == "patched"
    assert patch_res.code_layout_id == "7mfk"
    assert patch_res.checksum_layout_id == "sh7058_7mfkavn86"
    assert patch_res.base_xmlid == "JK08A"
    assert patch_res.overlay is not None
    assert patch_res.overlay.feature_by_id("map_switching") is not None
    assert patch_res.details["patch_format"] == "vq_build_header"
    assert patch_res.details["vq_build_header"] is not None
    assert patch_res.details["vq_build_header"]["header_version"] == 2

    # 3b. legacy pre-VQBH fallback (erased VQBH slot) -> legacy_vq_magic + overlay
    legacy_res = resolver.resolve_image(_erase_vqbh_slot(jk08a_patched, "7mfk"))
    assert isinstance(legacy_res, sdk.RomImageResolution)
    assert legacy_res.match_kind == "patched"
    assert legacy_res.overlay is not None
    assert legacy_res.overlay.feature_by_id("map_switching") is not None
    assert legacy_res.details["patch_format"] == "legacy_vq_magic"
    assert legacy_res.details["vq_build_header"] is None

    # 4. patched (legacy JSON VQBH v1 build-header)
    hdr = identify.encode_vq_build_header(
        "7mfk",
        "sh7058_7mfkavn86",
        features_mask=0x03,
        patch_pack_version="1.17.0",
        extra={"features": ["map_switching"]},
    )
    vqbh_img = bytearray(_erase_vqbh_slot(jk08a_patched, "7mfk"))
    vqbh_img[anchor : anchor + len(hdr)] = hdr
    vqbh_res = resolver.resolve_image(bytes(vqbh_img))
    assert isinstance(vqbh_res, sdk.RomImageResolution)
    assert vqbh_res.match_kind == "patched"
    assert vqbh_res.details["patch_format"] == "vq_build_header"
    assert vqbh_res.details["vq_build_header"]["patch_pack_version"] == "1.17.0"
    assert vqbh_res.overlay is not None

    # 5. superseded -> mandatory full-write 34 82 details
    sup_res = resolver.resolve_image(bytes(_make_superseded_1a33c(images)))
    assert isinstance(sup_res, sdk.RomImageResolution)
    assert sup_res.match_kind == "superseded"
    assert sup_res.code_layout_id == "jl26b"
    assert sup_res.checksum_layout_id == "sh7059_jl26b"
    assert sup_res.base_xmlid == "1A44H"
    assert sup_res.overlay is None
    assert sup_res.details["requires_full_write"] is True
    assert sup_res.details["required_write_mode"] == "full"
    assert sup_res.details["flash_command"] == "34 82"

    # 6. unsupported_code -> returns None (fail closed)
    assert resolver.resolve_image(b"\xff" * 0x100000) is None
    assert resolver.resolve_image(b"not-a-rom") is None

    # Ensure checksum layout referenced by resolution verifies cleanly.
    recalc_layout = rom_checksums.layout_by_key(stock_res.checksum_layout_id, for_build=False)
    assert rom_checksums.verify(images["1PN5B"].data, recalc_layout).valid is True
    assert rom_defs_pack.load_resolved_pack(ROM_DEFS_DIR)["1PN5B"] is not None


def _write_overlay_probe(buf: bytearray, ov: identify.OverlayLayoutEntry, feature: str) -> None:
    for clause in ov.probes[feature]["all_of"]:
        if "section_id" in clause:
            addr = int(ov.sections[str(clause["section_id"])]["base"]) + int(clause["offset"])
        else:
            addr = int(clause["address"])
        raw_hex = str(clause["any_of"][0] if "any_of" in clause else clause["hex"])
        payload = bytes.fromhex(raw_hex)
        buf[addr : addr + len(payload)] = payload


def test_fail_closed_cross_layout_legacy_probe_vqbh_identity_and_multi_anchor() -> None:
    anchor_jk00c = 0x0FA000
    anchor_7mfk = 0x0FE000
    anchor_sh7059 = 0x17E000
    _idx, _sup, _ov, catalog = _build_full_index_and_catalog(
        extra_layout_anchors={
            "jk00c": anchor_jk00c,
            "7mfk": anchor_7mfk,
            "1my2a": anchor_sh7059,
            "1pn5a": anchor_sh7059,
        }
    )
    images = rom_homology.load_images()

    # 1. Stock 1PN5A (same 2FZ35YN21 low-ROM as 1ek7a) with 1ek7a map_switching probe bytes
    #    must fail closed due to embedded_rom_id_layout_conflict, never patched/1ek7a.
    pn5a_with_1ek7a_probe = bytearray(images["1PN5A"].data)
    _write_overlay_probe(pn5a_with_1ek7a_probe, catalog.overlay_layouts["1ek7a"], "map_switching")
    res_cross = identify.classify_rom_image(pn5a_with_1ek7a_probe, catalog)
    assert res_cross.match_kind == "unsupported_code"
    assert res_cross.reject_reason == "embedded_rom_id_layout_conflict"

    # Superseded 1A33C with 1ek7a probe bytes also fails closed instead of misclassifying.
    sup_with_probe = _make_superseded_1a33c(images)
    _write_overlay_probe(sup_with_probe, catalog.overlay_layouts["1ek7a"], "map_switching")
    res_sup_probe = identify.classify_rom_image(sup_with_probe, catalog)
    assert res_sup_probe.match_kind == "unsupported_code"
    assert res_sup_probe.reject_reason == "embedded_rom_id_layout_conflict"

    # 2. VQBH cross-checks against embedded_rom_id, base_xmlid, checksum_layout_id, supersessions.
    # 2a. 1EK7A with VQBH claiming 1my2a (same low-ROM family) -> layout mismatch.
    ek7a_vqbh = bytearray(images["1EK7A"].data)
    hdr_1my2a = identify.encode_vq_build_header("1my2a", "sh7059_1my2a")
    ek7a_vqbh[anchor_sh7059 : anchor_sh7059 + len(hdr_1my2a)] = hdr_1my2a
    res_ek_mismatch = identify.classify_rom_image(ek7a_vqbh, catalog)
    assert res_ek_mismatch.match_kind == "unsupported_code"
    assert res_ek_mismatch.reject_reason == "vqbh_embedded_rom_id_layout_mismatch"

    # 2b. 1PN5B with VQBH claiming 1pn5a/sh7059_1pn5a (wrong sibling checksum layout).
    pn5b_vqbh = bytearray(images["1PN5B"].data)
    hdr_pn5a = identify.encode_vq_build_header("1pn5a", "sh7059_1pn5a")
    pn5b_vqbh[anchor_sh7059 : anchor_sh7059 + len(hdr_pn5a)] = hdr_pn5a
    res_cs_mismatch = identify.classify_rom_image(pn5b_vqbh, catalog)
    assert res_cs_mismatch.match_kind == "unsupported_code"
    assert res_cs_mismatch.reject_reason == "vqbh_checksum_layout_mismatch"

    # 2c. Unknown variant 9VAR1 with explicit base_xmlid="1PN5B" but sh7059_1pn5a checksum.
    var_vqbh = bytearray(images["1PN5B"].data)
    _stamp_embedded_id(var_vqbh, "9VAR1")
    hdr_bad_base = identify.encode_vq_build_header(
        "1pn5a", "sh7059_1pn5a", extra={"base_xmlid": "1PN5B"}
    )
    var_vqbh[anchor_sh7059 : anchor_sh7059 + len(hdr_bad_base)] = hdr_bad_base
    res_hb_mismatch = identify.classify_rom_image(var_vqbh, catalog)
    assert res_hb_mismatch.match_kind == "unsupported_code"
    assert res_hb_mismatch.reject_reason == "vqbh_checksum_layout_mismatch"

    # 2d. Superseded 1A33C with VQBH claiming 1pn5a -> blocked as vqbh_supersession_conflict.
    sup_vqbh = _make_superseded_1a33c(images)
    sup_vqbh[anchor_sh7059 : anchor_sh7059 + len(hdr_pn5a)] = hdr_pn5a
    res_sup_vqbh = identify.classify_rom_image(sup_vqbh, catalog)
    assert res_sup_vqbh.match_kind == "unsupported_code"
    assert res_sup_vqbh.reject_reason == "vqbh_supersession_conflict"

    # 3. Multi-anchor VQBH handling:
    # 3a. Garbage b'VQBH' at jk00c anchor (0x0FA000) must NOT block valid 7mfk VQBH at 0x0FE000.
    jk08a_multi = bytearray(images["JK08A"].data)
    jk08a_multi[anchor_jk00c : anchor_jk00c + 4] = b"VQBH"
    hdr_7mfk = identify.encode_vq_build_header("7mfk", "sh7058_7mfkavn86")
    jk08a_multi[anchor_7mfk : anchor_7mfk + len(hdr_7mfk)] = hdr_7mfk
    res_multi = identify.classify_rom_image(jk08a_multi, catalog)
    assert res_multi.match_kind == "patched"
    assert res_multi.code_layout_id == "7mfk"
    assert res_multi.details["anchor_addr"] == anchor_7mfk

    # 3b. Valid 7mfk VQBH written at foreign anchor 0x0FA000 must be rejected (anchor mismatch).
    jk08a_wrong_anc = bytearray(images["JK08A"].data)
    jk08a_wrong_anc[anchor_jk00c : anchor_jk00c + len(hdr_7mfk)] = hdr_7mfk
    res_wrong_anc = identify.classify_rom_image(jk08a_wrong_anc, catalog)
    assert res_wrong_anc.match_kind == "unsupported_code"
    assert res_wrong_anc.reject_reason == "vqbh_anchor_mismatch"

    # 3c. Two valid VQBH headers on explicit unpinned anchors fail closed as ambiguous.
    _idx2, _sup2, _ov2, unpinned_cat = _build_full_index_and_catalog(strip_anchors=("7mfk",))
    jk08a_dup = bytearray(images["JK08A"].data)
    jk08a_dup[anchor_jk00c : anchor_jk00c + len(hdr_7mfk)] = hdr_7mfk
    jk08a_dup[anchor_7mfk : anchor_7mfk + len(hdr_7mfk)] = hdr_7mfk
    res_ambig = identify.classify_rom_image(
        jk08a_dup, unpinned_cat, vqbh_anchors=(anchor_jk00c, anchor_7mfk)
    )
    assert res_ambig.match_kind == "unsupported_code"
    assert res_ambig.reject_reason == "ambiguous_vq_build_header"
