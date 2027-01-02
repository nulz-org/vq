"""Pure-Python fleet coverage over all 187 ECM stock ROMs and exact-code siblings.

Complements the per-``code_layout_id`` GNU ``sh-elf-run`` Firmware gate by
verifying every member ROM across all 34 ECM code layouts (187 stock images)
for code-fingerprint matching, HCAN1 mailbox allocation, prefix-free checksums,
calibration-variant builds, and stockless VQBH reversible rebuilds.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from romcore import layout_model, rom_checksums, rom_homology

from patches import build_rom, layout_build_spec, live_tuning, rom_address_profiles, runtime_targets
from tools.rom_builder import (
    BuildPlanError,
    BuildRequest,
    FeatureGraphError,
    MailboxAllocationError,
    extract_overlay_index_for_identify,
    identify,
    load_patch_pack,
    mailbox,
    parse_vqbh,
    plan_build,
    rollback_vqbh_image,
    rollback_vqbh_with_spec,
)
from tools.rom_builder import build_rom as layer0_build_rom

ROOT = Path(__file__).resolve().parents[3]
DEFS = ROOT / "defs"
PATCH_PACK_PATH = DEFS / "patch-pack"
ZERO_TABLE_FREE_ICC_ROMS = frozenset({"1BF2A", "1CA5A", "1CJ1A", "1CJ1B"})
ALL_CODE_LAYOUT_IDS = tuple(sorted(layout_model.load_layout_model().code_layout_ids))


def _stamp_embedded_id(buf: bytearray, rom_id: str) -> None:
    stamp = f"1{rom_id}00000".encode("ascii")
    assert len(stamp) == 11
    buf[0x8204:0x820F] = stamp
    buf[0x820F:0x821A] = stamp


def _recalc_for(checksum_layout: rom_checksums.ChecksumLayout):
    def _recalc(data: bytes, _cs_id: str) -> bytes:
        return bytes(rom_checksums.recalculate(data, checksum_layout))

    return _recalc


@dataclass(frozen=True)
class FleetCatalog:
    model: layout_model.LayoutIdentityModel
    pack: dict[str, Any]
    catalog: identify.IdentifyCatalog
    physical_2fz_prefix: bytes


@pytest.fixture(scope="module")
def fleet_catalog() -> FleetCatalog:
    model = layout_model.load_layout_model()
    pack = load_patch_pack(PATCH_PACK_PATH)
    rom_defs_index = json.loads((DEFS / "rom-defs" / "index.json").read_text(encoding="utf-8"))
    supersessions = json.loads(
        (DEFS / "rom-defs" / "supersessions.romdef.json").read_text(encoding="utf-8")
    )
    overlay_index = extract_overlay_index_for_identify(pack)
    catalog = identify.catalog_from_dicts(rom_defs_index, supersessions, overlay_index)
    physical_2fz_prefix = bytes(rom_homology.load_image("1PN5B").data[:0x8200])
    return FleetCatalog(
        model=model,
        pack=pack,
        catalog=catalog,
        physical_2fz_prefix=physical_2fz_prefix,
    )


@pytest.fixture(scope="module")
def fleet_images() -> dict[str, rom_homology.Image]:
    return rom_homology.load_images()


@pytest.mark.xdist_group("fleet-images")
def test_all_fleet_roms_code_fingerprints_and_matching(
    fleet_catalog: FleetCatalog,
    fleet_images: dict[str, rom_homology.Image],
) -> None:
    model = fleet_catalog.model
    images = fleet_images
    catalog = fleet_catalog.catalog
    physical_prefix = fleet_catalog.physical_2fz_prefix

    assert model.by_code_layout
    assert model.by_rom

    layout_fps: set[str] = set()
    physical_count = 0
    synthetic_count = 0
    unqualified_count = 0

    for layout_id in sorted(model.code_layout_ids):
        info = model.code_layout(layout_id)
        entry = catalog.code_layouts[layout_id]
        spec = entry.fingerprint_spec
        layout_fps.add(entry.code_fingerprint_sha256)

        for rom_name in info.roms:
            raw = images[rom_name].data
            binding = model.binding_for_rom(rom_name)
            # Every exact-code sibling shares identical masked code & low-ROM fingerprints.
            assert identify.compute_code_fingerprint(raw, spec) == entry.code_fingerprint_sha256, (
                f"{layout_id}/{rom_name}: code fingerprint drift"
            )
            assert (
                identify.compute_low_rom_fingerprint(raw, spec) == entry.low_rom_fingerprint_sha256
            ), f"{layout_id}/{rom_name}: low-ROM fingerprint drift"

            res = identify.classify_rom_image(raw, catalog)
            if identify.is_unqualified_1ux0e_image(raw):
                unqualified_count += 1
                assert res.match_kind == "unsupported_code"
                assert res.reject_reason == "unqualified_1ux0e_image"
            elif identify.is_synthetic_donor_prefix(raw):
                synthetic_count += 1
                assert res.match_kind == "unsupported_code"
                assert res.reject_reason == "synthetic_donor_prefix"
                # With a physical 2FZ35YN21 low-ROM prefix, the sibling matches known_stock.
                spliced = physical_prefix + raw[0x8200:]
                res_phys = identify.classify_rom_image(spliced, catalog)
                assert res_phys.match_kind == "known_stock", f"{rom_name}: {res_phys}"
                assert res_phys.code_layout_id == layout_id
                assert res_phys.checksum_layout_id == binding.checksum_layout_id
                assert res_phys.base_xmlid == rom_name
            else:
                physical_count += 1
                assert res.match_kind == "known_stock", f"{rom_name}: {res}"
                assert res.code_layout_id == layout_id
                assert res.checksum_layout_id == binding.checksum_layout_id
                assert res.base_xmlid == rom_name

    assert len(layout_fps) == len(model.by_code_layout)
    assert physical_count + synthetic_count + unqualified_count == len(model.by_rom)
    assert physical_count > 0
    assert synthetic_count > 0
    assert unqualified_count > 0


@pytest.mark.xdist_group("fleet-images")
def test_all_fleet_roms_hcan1_mailbox_allocation_from_patch_pack(
    fleet_catalog: FleetCatalog,
    fleet_images: dict[str, rom_homology.Image],
) -> None:
    model = fleet_catalog.model
    images = fleet_images
    pack = fleet_catalog.pack

    normal_count = 0
    icc_fallback_roms: set[str] = set()

    for layout_id in sorted(model.code_layout_ids):
        info = model.code_layout(layout_id)
        if layout_id in pack["layouts"]:
            raw_mb = pack["layouts"][layout_id]["hcan1_mailbox_table"]
            spec = mailbox.Hcan1MailboxTableSpec(
                mailbox_table_start=int(raw_mb["mailbox_table_start"]),
                mailbox_record_count=int(raw_mb["mailbox_record_count"]),
                valid_tx_types=tuple(int(t) for t in raw_mb["valid_tx_types"]),
                off_table_mb31_available=bool(raw_mb["off_table_mb31_available"]),
            )
        else:
            # Only the deferred 6gg0c layout (Gen D 37-record table) may fall outside patch-pack.
            assert layout_id == "6gg0c", f"unexpected non-patch-pack layout {layout_id!r}"
            spec = mailbox.Hcan1MailboxTableSpec(
                mailbox_table_start=0x9BB0,
                mailbox_record_count=37,
                valid_tx_types=mailbox.SH7059_VALID_TX_TYPES,
                off_table_mb31_available=False,
            )

        for rom_name in info.roms:
            raw = images[rom_name].data
            scan = mailbox.scan_mailbox_table(raw, spec)
            if not scan.table_free_mailboxes:
                icc_fallback_roms.add(rom_name)
                alloc = mailbox.allocate_mailboxes(
                    raw, spec, allow_off_table_mb31_mb0_fallback=True
                )
                assert (alloc.tx_mailbox, alloc.rx_mailbox) == (31, 0)
                assert alloc.txcr_write_prohibited is True
                assert alloc.live_tuning_allowed is False
                with pytest.raises(MailboxAllocationError):
                    mailbox.allocate_mailboxes(
                        raw,
                        spec,
                        allow_off_table_mb31_mb0_fallback=True,
                        for_live_tuning=True,
                    )
            else:
                normal_count += 1
                alloc = mailbox.allocate_mailboxes(raw, spec, require_table_tx=True)
                assert alloc.tx_mailbox != alloc.rx_mailbox
                assert alloc.tx_record_address is not None
                assert alloc.tx_mailbox not in mailbox.RESERVED_DIAG_MAILBOXES
                assert alloc.rx_mailbox not in mailbox.RESERVED_DIAG_MAILBOXES
                assert alloc.rx_mailbox != 0

    assert normal_count + len(icc_fallback_roms) == len(model.by_rom)
    assert normal_count > 0
    assert icc_fallback_roms == ZERO_TABLE_FREE_ICC_ROMS


@pytest.mark.parametrize("layout_id", ALL_CODE_LAYOUT_IDS)
def test_all_fleet_roms_prefix_free_checksums_verify_and_recalculate(
    fleet_catalog: FleetCatalog,
    layout_id: str,
) -> None:
    model = fleet_catalog.model

    info = model.code_layout(layout_id)
    default_cs = rom_checksums.layout_by_key(info.default_checksum_layout_id, for_build=True)
    for rom_name in info.roms:
        raw = rom_homology.load_image(rom_name).data
        exact_cs_id = model.binding_for_rom(rom_name).checksum_layout_id
        assert rom_checksums.verify(raw, default_cs).valid, rom_name
        if exact_cs_id != default_cs.key:
            exact_cs = rom_checksums.layout_by_key(exact_cs_id, for_build=True)
            assert rom_checksums.verify(raw, exact_cs).valid, rom_name

        edited = bytearray(raw)
        edited[0x9000] ^= 0x5A
        assert not rom_checksums.verify(edited, default_cs).valid, rom_name
        fixed = rom_checksums.recalculate(edited, default_cs)
        assert fixed[:0x8200] == raw[:0x8200], rom_name
        assert fixed[0x9000] == edited[0x9000], rom_name
        assert rom_checksums.verify(fixed, default_cs).valid, rom_name


@pytest.mark.xdist_group("fleet-images")
def test_all_qualified_layouts_classify_calibration_variants(
    fleet_catalog: FleetCatalog,
    fleet_images: dict[str, rom_homology.Image],
) -> None:
    model = fleet_catalog.model
    images = fleet_images
    pack = fleet_catalog.pack
    catalog = fleet_catalog.catalog
    physical_prefix = fleet_catalog.physical_2fz_prefix

    qualified_layouts = sorted(pack["layouts"])
    assert qualified_layouts
    assert set(model.code_layout_ids) - set(qualified_layouts) <= {"6gg0c"}

    for layout_id in qualified_layouts:
        info = model.code_layout(layout_id)
        default_cs = rom_checksums.layout_by_key(info.default_checksum_layout_id, for_build=True)
        raw = images[info.canonical_rom].data
        variant = bytearray(raw)
        variant[0x9000] ^= 0x3C
        _stamp_embedded_id(variant, "9VAR0")
        if identify.is_synthetic_donor_prefix(variant):
            variant[:0x8200] = physical_prefix
        closed = rom_checksums.recalculate(variant, default_cs)
        res = identify.classify_rom_image(closed, catalog)
        assert res.match_kind == "calibration_variant", f"{layout_id}: {res}"
        assert res.code_layout_id == layout_id
        assert res.checksum_layout_id == info.default_checksum_layout_id
        assert res.base_xmlid == info.canonical_rom
        assert res.embedded_rom_id == "9VAR0"


@pytest.mark.parametrize("rom", runtime_targets.SUPPORTED_ROMS)
def test_supported_sibling_roms_calibration_variant_build_and_reversible_rebuild(
    fleet_catalog: FleetCatalog,
    rom: str,
) -> None:
    catalog = fleet_catalog.catalog
    physical_prefix = fleet_catalog.physical_2fz_prefix
    target = runtime_targets.load_runtime_target(rom)
    profile = rom_address_profiles.profile_for_rom(rom)
    canonical_target = runtime_targets.load_layout_target(profile.layout_id)
    raw_stock = target.stock_image.data
    stock = (
        bytes(physical_prefix + raw_stock[0x8200:])
        if identify.is_synthetic_donor_prefix(raw_stock)
        else raw_stock
    )
    spec = layout_build_spec.build_layout_spec(rom)
    bundle = layout_build_spec.load_default_bundle()
    recalc = _recalc_for(target.checksum_layout)

    # Exact-code siblings share identical relocated machine code.
    assert target.map_payloads == canonical_target.map_payloads

    # 1. Calibration-variant build (mutated Map 1 calibration + unknown embedded ROM ID).
    first_family = spec.map_families[0]
    cal_addr = first_family.stock_address
    variant = bytearray(stock)
    variant[cal_addr] ^= 0x27
    _stamp_embedded_id(variant, "9VAR1")
    if identify.is_synthetic_donor_prefix(variant):
        variant[:0x8200] = physical_prefix
    variant_img = bytes(rom_checksums.recalculate(variant, target.checksum_layout))

    var_class = identify.classify_rom_image(variant_img, catalog)
    assert var_class.match_kind == "calibration_variant"
    assert var_class.code_layout_id == profile.layout_id

    built_var = layer0_build_rom(
        variant_img,
        spec,
        bundle,
        BuildRequest(features=("map_switching",)),
        checksum_recalculator=recalc,
    )
    assert built_var.data[:0x8200] == variant_img[:0x8200]
    assert rom_checksums.verify(built_var.data, target.checksum_layout).valid
    assert built_var.data[cal_addr] == variant_img[cal_addr]
    for copy_unit_key, copy_off in zip(
        first_family.copy_unit_keys, first_family.copy_offsets, strict=True
    ):
        copy_addr = built_var.plan.flash_plan.placements[copy_unit_key].start + copy_off
        assert built_var.data[copy_addr] == variant_img[cal_addr]

    var_patched_class = identify.classify_rom_image(built_var.data, catalog)
    assert var_patched_class.match_kind == "patched"
    assert var_patched_class.code_layout_id == profile.layout_id
    assert var_patched_class.patch_format == "vq_build_header"

    rb_var = rollback_vqbh_image(
        built_var.data,
        anchor_addr=spec.header_anchor_addr,
        hook_stock_by_address=spec.hook_stock_by_address,
        expected_code_layout_id=profile.layout_id,
    )
    assert bytes(rom_checksums.recalculate(rb_var.data, target.checksum_layout)) == variant_img

    # 2. Default stock build -> classify -> mutate Map 2..5 -> reversible rebuild -> exact rollback.
    built = build_rom.build_image(raw_stock, rom=rom)
    assert rom_checksums.verify(built.data, target.checksum_layout).valid
    hdr = parse_vqbh(built.data, profile.header_anchor_addr)
    assert hdr is not None
    assert hdr.code_layout_id == profile.layout_id
    assert hdr.checksum_layout_id == target.checksum_layout.key

    built_for_classify = (
        bytes(physical_prefix + built.data[0x8200:])
        if identify.is_synthetic_donor_prefix(built.data)
        else built.data
    )
    patched_class = identify.classify_rom_image(built_for_classify, catalog)
    assert patched_class.match_kind == "patched"
    assert patched_class.code_layout_id == profile.layout_id
    assert patched_class.checksum_layout_id == target.checksum_layout.key
    assert patched_class.base_xmlid == rom

    slots_sec = hdr.section_by_id["MS_SLOTS"]
    edited = bytearray(built.data)
    edited[slots_sec.flash_addr + 3] ^= 0x55
    expected_slot_byte = edited[slots_sec.flash_addr + 3]
    edited_img = bytes(rom_checksums.recalculate(edited, target.checksum_layout))

    rebuilt = build_rom.build_image(edited_img, rom=rom)
    assert rebuilt.rolled_back is True
    assert rom_checksums.verify(rebuilt.data, target.checksum_layout).valid
    rebuilt_hdr = parse_vqbh(rebuilt.data, profile.header_anchor_addr)
    assert rebuilt_hdr is not None
    assert rebuilt_hdr.checksum_layout_id == target.checksum_layout.key
    rebuilt_slots = rebuilt_hdr.section_by_id["MS_SLOTS"]
    assert rebuilt.data[rebuilt_slots.flash_addr + 3] == expected_slot_byte

    rb_stock = rollback_vqbh_image(
        rebuilt.data,
        anchor_addr=spec.header_anchor_addr,
        hook_stock_by_address=spec.hook_stock_by_address,
        expected_code_layout_id=profile.layout_id,
    )
    assert bytes(rom_checksums.recalculate(rb_stock.data, target.checksum_layout)) == raw_stock


def test_exact_code_sibling_cross_bank_can_telemetry_build() -> None:
    """Siblings across banks, MB22/MB19, and distinct checksum schemas build cleanly."""
    bundle = layout_build_spec.load_default_bundle()
    expected_mb = {
        "1ND0A": (26, 31, 0xFFFFD820),  # Bank 1 TX=MB26, Bank 1 RX=MB31
        "JU66B": (15, 31, 0xFFFFD822),  # Bank 0 TX=MB15, Bank 1 RX=MB31
        "1PN5A": (22, 19, 0xFFFFD820),  # Bank 1 TX=MB22, Bank 1 RX=MB19 (sh7059_1pn5a)
        "1PN5B": (22, 19, 0xFFFFD820),  # Bank 1 TX=MB22, Bank 1 RX=MB19 (sh7059_1pn5b)
        "1PP9A": (22, 19, 0xFFFFD820),  # Bank 1 TX=MB22, Bank 1 RX=MB19 (sh7059_1pp9a)
        "JL20A": (26, 31, 0xFFFFD820),  # SH7058 single_exhaust tail_chain
        "EY00E": (26, 31, 0xFFFFD820),  # SH7059 fused Bank 1
        "JL26B": (26, 31, 0xFFFFD820),  # SH7059 fused Bank 1
        "3WJ0C": (26, 31, 0xFFFFD820),  # Gen D 37-rec Bank 1
        "3WJ5C": (15, 31, 0xFFFFD822),  # Gen D 37-rec cross-bank TX=MB15 / RX=MB31
        "6WA0B": (26, 31, 0xFFFFD820),  # Gen D 37-rec Bank 1
        "6WA5B": (15, 31, 0xFFFFD822),  # Gen D 37-rec cross-bank TX=MB15 / RX=MB31
        "1BU4A": (22, 31, 0xFFFFD820),  # SH7059 1me3b branch TX=MB22 / RX=MB31
        "1WW2A": (22, 15, 0xFFFFD820),  # SH7059 1bu4a cross-bank TX=MB22 / RX=MB15
        "1WW3B": (22, 15, 0xFFFFD820),  # SH7059 1ww3b cross-bank TX=MB22 / RX=MB15
        "1MH2A": (22, 19, 0xFFFFD820),  # SH7059 1mh2a TX=MB22 / RX=MB19
        "1NK6A": (26, 31, 0xFFFFD820),  # SH7059 1nk6a TX=MB26 / RX=MB31
        "1MY2A": (22, 19, 0xFFFFD820),  # SH7059 jl26b cascade TX=MB22 / RX=MB19
        "6GA0B": (26, 31, 0xFFFFD820),  # Gen D 37-rec Bank 1
        "6GC0B": (26, 31, 0xFFFFD820),  # Gen D 37-rec Bank 1
        "6GE0C": (26, 31, 0xFFFFD820),  # Gen D 37-rec Deep Gate #2 Bank 1
    }
    for rom_name, (exp_tx, exp_rx, exp_txpr) in expected_mb.items():
        target = runtime_targets.load_runtime_target(rom_name)
        profile = rom_address_profiles.profile_for_rom(rom_name)
        assert profile.capabilities.can_telemetry is True
        spec = layout_build_spec.build_layout_spec(rom_name)
        built = layer0_build_rom(
            target.stock_image.data,
            spec,
            bundle,
            BuildRequest(features=("map_switching", "can_telemetry")),
            checksum_recalculator=_recalc_for(target.checksum_layout),
        )
        assert built.header.checksum_layout_id == target.checksum_layout.key
        assert built.header.tx_mailbox == exp_tx
        assert built.header.rx_mailbox == exp_rx
        assert built.plan.global_symbols["CAN_TXPR"] == exp_txpr
        assert rom_checksums.verify(built.data, target.checksum_layout).valid
        rb = rollback_vqbh_image(
            built.data,
            anchor_addr=spec.header_anchor_addr,
            hook_stock_by_address=spec.hook_stock_by_address,
            expected_code_layout_id=profile.layout_id,
        )
        assert (
            bytes(rom_checksums.recalculate(rb.data, target.checksum_layout))
            == target.stock_image.data
        )


def test_conflicting_base_xmlid_and_embedded_id_fails_closed() -> None:
    """Explicit base_xmlid with a different checksum schema than embedded ROM ID fails closed."""
    bundle = layout_build_spec.load_default_bundle()
    spec = layout_build_spec.build_layout_spec("1PN5A")
    for rom_name in ("1PN5B", "1PP9A"):
        target = runtime_targets.load_runtime_target(rom_name)
        with pytest.raises(BuildPlanError, match="conflicts with embedded ROM ID"):
            layer0_build_rom(
                target.stock_image.data,
                spec,
                bundle,
                BuildRequest(features=("map_switching",), base_xmlid="1PN5A"),
                checksum_recalculator=_recalc_for(target.checksum_layout),
            )


@pytest.mark.parametrize(
    "rom",
    (
        "1PN5A",
        "JL20A",
        "EY00E",
        "JL26B",
        "3WJ0C",
        "6WA0B",
        "1BU4A",
        "1WW3B",
        "1MH2A",
        "1NK6A",
        "1MY2A",
        "6GA0B",
        "6GC0B",
        "6GE0C",
    ),
)
def test_wave12_canonical_roms_build_without_tail_windows(rom: str) -> None:
    """Every Wave 1.2/1.3 layout builds with ``allow_tail_windows=False``.

    Gen D layouts (``3WJ0C``, ``6WA0B``, ``6GA0B``, ``6GC0B``, ``6GE0C``) keep a
    separate post-kernel ``verified_tail`` (``is_tail=True``) disabled here;
    single-window coalesced layouts carry only a non-tail ``primary`` window.
    """
    profile = rom_address_profiles.profile_for_rom(rom)
    assert any(not w.is_tail for w in profile.free_rom_windows)
    has_tail = any(w.is_tail for w in profile.free_rom_windows)
    assert has_tail is (rom in {"3WJ0C", "6WA0B", "6GA0B", "6GC0B", "6GE0C"})
    target = runtime_targets.load_runtime_target(rom)
    built = build_rom.build_image(
        target.stock_image.data,
        rom=rom,
        allow_tail_windows=False,
    )
    assert rom_checksums.verify(built.data, target.checksum_layout).valid


@pytest.mark.xdist_group("fleet-images")
def test_all_177_live_tunable_roms_build_and_4_icc_roms_fail_closed(
    fleet_catalog: FleetCatalog,
    fleet_images: dict[str, rom_homology.Image],
) -> None:
    model = fleet_catalog.model
    pack = fleet_catalog.pack
    bundle = layout_build_spec.load_default_bundle()

    qualified_layouts = sorted(pack["layouts"])
    assert len(qualified_layouts) == 33
    assert set(model.code_layout_ids) - set(qualified_layouts) == {"6gg0c"}

    lt_ok_roms: list[str] = []
    icc_roms: list[str] = []

    for layout_id in qualified_layouts:
        info = model.code_layout(layout_id)
        spec = layout_build_spec.build_layout_spec(layout_id)
        for rom_name in info.roms:
            raw = fleet_images[rom_name].data
            if rom_name in ZERO_TABLE_FREE_ICC_ROMS:
                icc_roms.append(rom_name)
                expected_err = FeatureGraphError if layout_id == "1cj1b" else MailboxAllocationError
                for features in (("live_tuning",), ("can_telemetry", "live_tuning")):
                    with pytest.raises(expected_err):
                        plan_build(raw, spec, bundle, BuildRequest(features=features))
            else:
                lt_ok_roms.append(rom_name)
                for features in (("live_tuning",), ("can_telemetry", "live_tuning")):
                    plan = plan_build(raw, spec, bundle, BuildRequest(features=features))
                    assert plan.header.lt_pool_size >= 2176, (layout_id, rom_name, features)
                    assert plan.header.tx_mailbox != plan.header.rx_mailbox
                    assert plan.header.rx_mailbox != 0
                    assert plan.header.tx_mailbox not in mailbox.RESERVED_DIAG_MAILBOXES
                    assert plan.header.rx_mailbox not in mailbox.RESERVED_DIAG_MAILBOXES

    assert set(lt_ok_roms) == set(live_tuning.SUPPORTED_LIVE_TUNING_ROMS) - ZERO_TABLE_FREE_ICC_ROMS
    assert len(lt_ok_roms) == 177
    assert set(icc_roms) == ZERO_TABLE_FREE_ICC_ROMS
    assert len(lt_ok_roms) + len(icc_roms) == 181

    # Full build, checksum verify, and stockless rollback across all 32 non-ICC canonical ROMs.
    built_canonicals: list[str] = []
    for layout_id in qualified_layouts:
        canon = model.code_layout(layout_id).canonical_rom
        if canon in ZERO_TABLE_FREE_ICC_ROMS:
            continue
        spec = layout_build_spec.build_layout_spec(layout_id)
        raw = fleet_images[canon].data
        cs_id = model.binding_for_rom(canon).checksum_layout_id
        cs_layout = rom_checksums.layout_by_key(cs_id, for_build=True)
        built = layer0_build_rom(
            raw,
            spec,
            bundle,
            BuildRequest(features=("live_tuning",)),
            checksum_recalculator=_recalc_for(cs_layout),
        )
        assert rom_checksums.verify(built.data, cs_layout).valid, canon
        rb = rollback_vqbh_with_spec(built.data, spec)
        assert bytes(rom_checksums.recalculate(rb.data, cs_layout)) == raw, canon
        built_canonicals.append(canon)
    assert len(built_canonicals) == 32

    # Cross-bank and same-bank HCAN1 register symbols for representative TX/RX pairs.
    expected_lt_regs = {
        "1BF0A": (2, 31, 0xFFFFD822, 0xFFFFD840, 0xFFFFD852),
        "1WW3B": (22, 15, 0xFFFFD820, 0xFFFFD842, 0xFFFFD850),
        "1MY2A": (22, 19, 0xFFFFD820, 0xFFFFD840, 0xFFFFD850),
        "1ME3B": (26, 22, 0xFFFFD820, 0xFFFFD840, 0xFFFFD850),
    }
    for rom_name, (exp_tx, exp_rx, exp_txpr, exp_rxpr, exp_tx_mbimr) in expected_lt_regs.items():
        spec = layout_build_spec.build_layout_spec(rom_name)
        plan = plan_build(
            fleet_images[rom_name].data,
            spec,
            bundle,
            BuildRequest(features=("live_tuning",)),
        )
        assert (plan.header.tx_mailbox, plan.header.rx_mailbox) == (exp_tx, exp_rx), rom_name
        assert plan.global_symbols["LT_TXPR"] == exp_txpr, rom_name
        assert plan.global_symbols["LT_RXPR"] == exp_rxpr, rom_name
        assert plan.global_symbols["LT_TX_MBIMR"] == exp_tx_mbimr, rom_name
