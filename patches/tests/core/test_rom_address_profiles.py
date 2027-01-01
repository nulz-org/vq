import copy
import tomllib
from dataclasses import replace

import pytest
from romcore import rom_homology

from patches import rom_address_profiles
from patches.can_telemetry import can_telemetry_profile
from tools.mapkit import vq37_native_fuel_cut
from tools.rom_builder import allocator, mailbox, vqbh

ALL_LAYOUT_IDS = tuple(sorted(rom_address_profiles.load_layout_registry()))


@pytest.fixture(scope="module")
def layouts():
    return rom_address_profiles.load_layout_registry()


@pytest.fixture(scope="module")
def profiles():
    return rom_address_profiles.validate_all_stock_profiles()


def test_registry_has_all_layouts_and_member_roms(layouts, profiles):
    assert {"7mfk", "jk00c", "jk00d", "jk78c", "1nd", "1me3b", "1ek7a"} <= set(layouts)
    expected_roms = {rom for profile in layouts.values() for rom in profile.roms}
    assert set(profiles) == expected_roms
    assert rom_address_profiles.profile_for_rom("jk00c") is profiles["JK00C"]
    assert rom_address_profiles.profile_for_rom("jk78c") is profiles["JK78C"]
    assert rom_address_profiles.profile_for_rom("jk08a") is profiles["JK08A"]
    assert rom_address_profiles.profile_for_layout("7MFK") is layouts["7mfk"]
    assert rom_address_profiles.layout_id_for_rom("ju66b") == "1nd"
    assert rom_address_profiles.layout_id_for_rom("JK08A") == "7mfk"
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="exact ROM label is required",
    ):
        rom_address_profiles.profile_for_rom("")
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="no runtime address profile",
    ):
        rom_address_profiles.profile_for_rom("ZZ99Z")
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="exact layout identifier is required",
    ):
        rom_address_profiles.profile_for_layout("")
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="registered for layout",
    ):
        rom_address_profiles.profile_for_layout("unknown")


EXPECTED_EXEMPLAR_ARCHETYPES = {
    "7mfk": ("SH7058", "single_exhaust", "dual_octane", "inline_mb28"),
    "jk00c": ("SH7058", "dual_cvtc", "dual_octane", "tail_chain"),
    "jk00d": ("SH7058", "dual_cvtc", "dual_octane", "tail_chain"),
    "jk78c": ("SH7058", "vvel_intake", "vq37_gated_no_state", "tail_chain"),
    "1nd": ("SH7059", "vvel_intake", "vq37_gated_state", "tail_chain"),
    "1me3b": ("SH7059", "vvel_intake", "vq37_fused_state", "tail_chain"),
    "1ek7a": ("SH7059", "vvel_intake", "vq37_fused_state", "tail_chain"),
}


@pytest.mark.parametrize("layout_id", ALL_LAYOUT_IDS)
def test_orthogonal_archetype_attributes_and_computed_properties(layouts, layout_id):
    profile = layouts[layout_id]
    if layout_id in EXPECTED_EXEMPLAR_ARCHETYPES:
        assert (
            profile.mcu,
            profile.cvtc_model,
            profile.ignition_coordinator,
            profile.telemetry_completion,
        ) == EXPECTED_EXEMPLAR_ARCHETYPES[layout_id]
    expected_map_variant = (
        "single-cvtc"
        if profile.cvtc_model == "single_exhaust"
        else "dual-cvtc"
        if profile.cvtc_model == "dual_cvtc"
        else "sh7059-fused"
        if profile.ignition_coordinator == "vq37_fused_state"
        else "sh7059-1nd"
        if profile.ignition_coordinator == "vq37_gated_state"
        else "sh7058-jk78"
    )
    expected_completion_variant = (
        "inline-mb28" if profile.telemetry_completion == "inline_mb28" else "mailbox26-tail-chain"
    )
    assert profile.mcu in ("SH7058", "SH7059")
    assert profile.map_variant == expected_map_variant
    assert profile.telemetry_completion_variant == expected_completion_variant
    assert profile.is_canonical_7mfk == (layout_id == "7mfk")
    assert profile.is_sh7059 == (profile.mcu == "SH7059")
    assert profile.is_vq37 == (profile.cvtc_model == "vvel_intake")
    assert profile.has_dual_cvtc == (profile.cvtc_model == "dual_cvtc")
    assert profile.has_gated_ignition == (
        profile.ignition_coordinator in ("vq37_gated_no_state", "vq37_gated_state")
    )
    assert profile.has_fused_ignition == (profile.ignition_coordinator == "vq37_fused_state")
    assert profile.has_ignition_state_surfaces == (
        profile.ignition_coordinator in ("vq37_gated_state", "vq37_fused_state")
    )
    assert profile.uses_tail_chain_completion == (profile.telemetry_completion == "tail_chain")


def test_canonical_7mfk_layout_is_folded_into_the_shared_registry(layouts, profiles):
    base = layouts["7mfk"]
    assert base.canonical_rom == "JK08A"
    assert base.roms == ("JK00A", "JK03A", "JK03B", "JK08A")
    assert base.header_anchor_addr == 0x000E1A00
    assert base.free_rom_windows == (
        allocator.MemoryWindow("primary", 0x000D2108, 0x000E1C2A, True, False),
    )
    assert base.free_ram_windows == (
        allocator.MemoryWindow("primary", 0xFFFF5D00, 0xFFFF7000, True, False),
    )
    assert base.enabled_capabilities == {"map_switching", "rolling_launch", "can_telemetry"}
    assert base.telemetry_unavailable == ()
    assert base.telemetry_zero_source is None
    assert base.cruise_free is not None
    assert base.cruise_free.startup_wrapper == rom_address_profiles.AddressRange(0xD22A0, 0xD2300)
    assert base.eeprom_persistence is not None
    assert base.eeprom_persistence.startup_cold_return_pc == 0
    for rom in base.roms:
        assert profiles[rom] == replace(base, rom=rom)


def test_common_rebase_preserves_full_runtime_alignment(profiles):
    for rom in ("JK00C", "JK00D"):
        profile = profiles[rom]
        assert profile.header_anchor_addr == 0x000FFE00
        assert [(w.name, w.start, w.end, w.is_tail) for w in profile.free_rom_windows] == [
            ("primary", 0x000DE800, 0x000E2700, False),
            ("extension", 0x000E2800, 0x000E3900, False),
            ("verified_tail", 0x000FFE00, 0x000FFF80, True),
        ]
        assert [(w.name, w.start, w.end) for w in profile.free_ram_windows] == [
            ("primary", 0xFFFF6000, 0xFFFF7000),
            ("secondary", 0xFFFF0C00, 0xFFFF1000),
        ]
        assert profile.free_rom == rom_address_profiles.AddressRange(0xDE800, 0xE2700)
        assert profile.injected_rom == rom_address_profiles.AddressRange(0xDE808, 0xE2700)
        assert profile.free_ram == rom_address_profiles.AddressRange(0xFFFF6000, 0xFFFF7000)
        assert profile.injected_ram == rom_address_profiles.AddressRange(0xFFFF6000, 0xFFFF6300)


def test_dual_cvtc_and_nonuniform_telemetry_bindings_are_explicit(profiles):
    jk00d = profiles["JK00D"]
    jk00c = profiles["JK00C"]

    assert jk00d.map_family_by_key["intake_cvtc_target"] == 0xB7CE
    assert jk00d.map_family_by_key["exhaust_cvtc_target"] == 0xB6CE
    assert jk00c.map_family_by_key["intake_cvtc_target"] == 0xB7BE
    assert jk00c.map_family_by_key["exhaust_cvtc_target"] == 0xB6BE
    assert jk00d.map_hook_by_key["exhaust_cvtc_target_lookup"].replacement == 0xE1B00
    assert jk00c.map_hook_by_key["exhaust_cvtc_target_lookup"].replacement == 0xE1B00

    assert jk00d.telemetry_source_by_name["iat_raw"] == 0xFFFF28EA
    assert jk00c.telemetry_source_by_name["iat_raw"] == 0xFFFF28D6
    assert jk00d.telemetry_source_by_name["throttle_target_channel_0_raw"] == 0xFFFF423E
    assert jk00c.telemetry_source_by_name["throttle_target_channel_0_raw"] == 0xFFFF422A


def test_mailbox_26_is_selected_and_occupied_mailbox_28_is_preserved(profiles):
    for rom in ("JK00C", "JK00D"):
        profile = profiles[rom]
        symbols = profile.can_symbol_by_key
        assert symbols["mailbox_index"] == 26
        assert symbols["mailbox_mask"] == 0x0400
        assert symbols["mailbox_data"] == 0xFFFFDC48
        assert symbols["mailbox_record_stock"] == 0x05000000
        assert symbols["occupied_mailbox_record_stock"] == 0x04000000
        # Record i of the stock table configures mailbox i + 1: records 25
        # and 27 are the four-byte records of mailboxes 26 and 28.
        assert (symbols["occupied_mailbox_record_address"] - symbols["mailbox_record_address"]) == 8
        assert profile.telemetry_completion_variant == "mailbox26-tail-chain"


def test_1nd_profiles_share_exact_code_and_relocated_runtime_capabilities(profiles):
    one = profiles["1ND0A"]
    three = profiles["1ND3B"]

    assert three == replace(one, rom="1ND3B")
    assert one.family == "sh7059_1nd"
    assert one.rom_size == 0x180000
    assert one.header_anchor_addr == 0x0017FE00
    assert one.free_rom_windows == (
        allocator.MemoryWindow("primary", 0x0012C990, 0x0017FF80, True, True),
    )
    assert one.free_ram_windows == (
        allocator.MemoryWindow("primary", 0xFFFF0C00, 0xFFFF7000, True, False),
    )
    assert one.injected_rom == rom_address_profiles.AddressRange(0x132108, 0x136000)
    assert one.injected_ram == rom_address_profiles.AddressRange(0xFFFF0C00, 0xFFFF0F00)
    assert one.enabled_capabilities == {"map_switching", "can_telemetry"}
    assert one.rolling_hooks == ()
    assert one.rolling_diagnostics == ()
    assert one.rolling_symbols == ()
    manifest = can_telemetry_profile.load_manifest()
    expected = {field.name for field in manifest.fields if field.kind == "ecu_ram"}
    mapped = set(one.telemetry_source_by_name)
    unavailable = set(one.telemetry_unavailable)
    assert mapped.isdisjoint(unavailable)
    assert mapped | unavailable == expected
    assert one.telemetry_source_by_name["knock_timing_state_raw"] == 0xFFFE8214
    assert "normalized_load_raw" in one.telemetry_source_by_name
    assert one.telemetry_zero_source == 0xFFFF0D1E


def test_1nd_uses_physical_mailbox_26_and_dynamic_allocation_for_ju66b(profiles):
    for rom in ("1ND0A", "1ND3B"):
        profile = profiles[rom]
        symbols = profile.can_symbol_by_key
        assert symbols["mailbox_index"] == 26
        assert symbols["mailbox_mask"] == 0x0400
        assert symbols["mailbox_data"] == 0xFFFFDC48
        assert symbols["feedback_config_record_value"] == 0xA308AA20
        assert symbols["feedback_payload_base_literal"] == 0x116EAC
        assert symbols["feedback_payload_offset"] == 0x142
        assert profile.telemetry_completion_variant == "mailbox26-tail-chain"
        alloc = mailbox.allocate_mailboxes(
            rom_homology.load_image(rom).data,
            profile.hcan1_mailbox_table,
            require_table_tx=True,
        )
        assert (alloc.tx_mailbox, alloc.rx_mailbox) == (26, 31)
        assert alloc.tx_record_address == 0x0000974C

    # JU66B shares the 1nd code layout; its stock MB26 record at 0x974C holds RX 0x1A5,
    # so dynamic HCAN1 mailbox allocation selects Bank 0 TX=MB15 (0x9720) + Bank 1 RX=MB31.
    ju66b = profiles["JU66B"]
    ju66b_data = rom_homology.load_image("JU66B").data
    assert ju66b == replace(profiles["1ND0A"], rom="JU66B")
    assert int.from_bytes(ju66b_data[0x974C:0x9750], "big") == 0x010534A0
    ju_alloc = mailbox.allocate_mailboxes(
        ju66b_data,
        ju66b.hcan1_mailbox_table,
        require_table_tx=True,
    )
    assert (ju_alloc.tx_mailbox, ju_alloc.rx_mailbox) == (15, 31)
    assert ju_alloc.tx_record_address == 0x00009720
    assert ju_alloc.tx_regs.bank == 0
    assert ju_alloc.tx_regs.txpr == 0xFFFFD822
    assert ju_alloc.rx_regs.bank == 1
    assert ju_alloc.rx_regs.rxpr == 0xFFFFD840


@pytest.mark.parametrize("layout_id", ALL_LAYOUT_IDS)
def test_telemetry_sources_cover_complete_schema_and_mcu_ram_bounds(layouts, layout_id):
    manifest = can_telemetry_profile.load_manifest()
    expected = {field.name for field in manifest.fields if field.kind == "ecu_ram"}
    profile = layouts[layout_id]
    expected_unavailable: set[str] = set()
    if profile.is_vq37:
        expected_unavailable.update(
            {
                "exhaust_cvtc_actual_b1_raw",
                "exhaust_cvtc_actual_b2_raw",
                "exhaust_cvtc_target_raw",
            }
        )
    if profile.has_fused_ignition:
        expected_unavailable.add("knock_timing_state_raw")
    mapped = profile.telemetry_source_by_name
    unavailable = set(profile.telemetry_unavailable)
    assert set(mapped).isdisjoint(unavailable)
    assert set(mapped) | unavailable == expected
    assert unavailable == expected_unavailable
    lower, upper = (0xFFFE8000, 0xFFFF0000) if profile.is_sh7059 else (0xFFFF0000, 0xFFFFC000)
    for addr in mapped.values():
        assert lower <= addr < upper


def test_vq37_profiles_match_native_fuel_cut_registry(profiles):
    native_registry = vq37_native_fuel_cut.load_registry()
    for rom, profile in profiles.items():
        if not profile.is_vq37:
            continue
        native = native_registry[rom]
        assert profile.map_family_by_key["rev_limit_fuel_cut_caps"] == native.caps_address
        assert profile.map_family_by_key["rev_limit_fuel_cut_curves"] == native.curves_address
        hook_keys = (
            (
                "rev_fuel_cut_caps_base",
                "rev_fuel_cut_activation_curve_base",
                "rev_fuel_cut_release_curve_base",
            )
            if profile.has_ignition_state_surfaces
            else (
                "rev_fuel_cut_caps_base",
                "rev_fuel_cut_release_cap_base",
                "rev_fuel_cut_curves_base",
            )
        )
        assert tuple(
            (profile.map_hook_by_key[key].address, profile.map_hook_by_key[key].stock)
            for key in hook_keys
        ) == tuple((binding.site, binding.target) for binding in native.pointer_bindings)


def test_stock_hook_mutation_is_rejected(profiles):
    profile = profiles["JK00D"]
    hook = profile.map_hook_by_key["selector_host_call"]
    changed = bytearray(rom_homology.load_image("JK00D").data)
    changed[hook.address] ^= 0x01
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="selector_host_call: stock is",
    ):
        rom_address_profiles.validate_stock_profile(profile, changed)


def test_free_rom_mutation_is_rejected(profiles):
    profile = profiles["JK00C"]
    changed = bytearray(rom_homology.load_image("JK00C").data)
    changed[profile.free_rom.start] = 0x00
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="audited free ROM is occupied",
    ):
        rom_address_profiles.validate_stock_profile(profile, changed)


def test_mailbox_contract_rejects_another_mailbox(tmp_path):
    source = rom_address_profiles.DEFAULT_REGISTRY.read_text(encoding="utf-8")
    changed = source.replace("mailbox_index = 26", "mailbox_index = 24", 1)
    assert changed != source
    registry = tmp_path / "profiles.toml"
    registry.write_text(changed, encoding="utf-8")
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="mailbox contract differs",
    ):
        rom_address_profiles.load_registry(registry)


def test_1nd_ignition_state_storage_has_one_adapter_and_four_families(profiles):
    one = profiles["1ND0A"]
    storage = one.ignition_state_storage

    assert profiles["JK78C"].ignition_state_storage is None
    assert "ignition_state_lookup" not in profiles["JK78C"].map_hook_by_key
    assert storage.adapter == rom_address_profiles.AddressRange(0x135400, 0x135480)
    assert tuple(item.key for item in storage.families) == (
        rom_address_profiles.IGNITION_STATE_FAMILY_KEYS
    )
    assert [item.pointer_table for item in storage.families] == [
        0x135480,
        0x135494,
        0x1354A8,
        0x1354BC,
    ]
    assert storage.family_by_key["ignition_surface_state_3"].copies == (
        0x135500,
        0x135540,
        0x135580,
        0x1355C0,
    )
    assert max(item.end for item in storage.ranges) == 0x135900
    hook = one.map_hook_by_key["ignition_state_lookup"]
    assert (hook.address, hook.stock, hook.replacement) == (
        0x00074FB0,
        0x000285B4,
        storage.adapter.start,
    )


@pytest.mark.parametrize(
    ("old", "new", "message"),
    (
        (
            "pointer_table = 0x00135494",
            "pointer_table = 0x00135484",
            "ignition state storage overlaps",
        ),
        (
            "copies = [0x00135800, 0x00135840, 0x00135880, 0x001358C0]",
            "copies = [0x00135800, 0x00135840, 0x00135880, 0x00136000]",
            "ignition state storage lies outside injected ROM",
        ),
        (
            "copies = [0x00135500, 0x00135540, 0x00135580, 0x001355C0]",
            "copies = [0x00135500, 0x00135540, 0x00135580, 0x001355C4]",
            "copies must be 64-byte aligned",
        ),
    ),
)
def test_1nd_ignition_state_storage_mutation_is_rejected(tmp_path, old, new, message):
    source = rom_address_profiles.DEFAULT_REGISTRY.read_text(encoding="utf-8")
    assert source.count(old) == 1
    registry = tmp_path / "profiles.toml"
    registry.write_text(source.replace(old, new), encoding="utf-8")
    with pytest.raises(rom_address_profiles.AddressProfileError, match=message):
        rom_address_profiles.load_registry(registry)


def test_1me3b_unreferenced_ignition_routine_is_bound_to_the_image(profiles):
    profile = profiles["1ME3B"]
    routine = profile.ignition_unreferenced_routine

    assert (routine.start, routine.end) == (0x000791A4, 0x000797CC)
    assert profiles["1ND0A"].ignition_unreferenced_routine is None

    image_1me3b = rom_homology.load_image("1ME3B").data
    pointed = bytearray(image_1me3b)
    pointed[0x00100000:0x00100004] = (routine.start + 0x40).to_bytes(4, "big")
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="points into the unreferenced ignition routine",
    ):
        rom_address_profiles.validate_stock_profile(profile, pointed)

    # bra with displacement 0x10 at 0x00079180 targets the routine entry.
    branched = bytearray(image_1me3b)
    branched[0x00079180:0x00079182] = bytes.fromhex("a010")
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="enters the unreferenced ignition routine",
    ):
        rom_address_profiles.validate_stock_profile(profile, branched)


def test_schema4_parser_rejects_invalid_top_level_and_duplicate_roms():
    with pytest.raises(
        rom_address_profiles.AddressProfileError, match="unsupported schema_version"
    ):
        rom_address_profiles.parse_registry(
            {"schema_version": 3, "layout": {}}, "controlled schema v3"
        )
    with pytest.raises(rom_address_profiles.AddressProfileError, match="fields differ"):
        rom_address_profiles.parse_registry(
            {"schema_version": 4, "profile": {}}, "controlled legacy profile root"
        )
    with rom_address_profiles.DEFAULT_REGISTRY.open("rb") as source:
        document = tomllib.load(source)
    dup = copy.deepcopy(document)
    dup["layout"]["jk00c"]["roms"].append("JK08A")
    with pytest.raises(rom_address_profiles.AddressProfileError, match="duplicate ROM"):
        rom_address_profiles.parse_registry(dup, "controlled duplicate ROM")
    bad_enum = copy.deepcopy(document)
    bad_enum["layout"]["jk00c"]["cvtc_model"] = "unknown_cvtc"
    with pytest.raises(rom_address_profiles.AddressProfileError, match="unsupported value"):
        rom_address_profiles.parse_registry(bad_enum, "controlled invalid cvtc_model")
    bad_floor = copy.deepcopy(document)
    bad_floor["layout"]["jk78c"]["free_rom_windows"][0]["start"] = 0x00008000
    with pytest.raises(rom_address_profiles.AddressProfileError, match="invalid memory windows"):
        rom_address_profiles.parse_registry(bad_floor, "controlled sub-0x8200 flash window")
    bad_anchor = copy.deepcopy(document)
    bad_anchor["layout"]["jk78c"]["header_anchor_addr"] = 0x0001E300
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="does not fit inside any carved verified free_rom_window",
    ):
        rom_address_profiles.parse_registry(bad_anchor, "controlled anchor overlapping exclusion")
    bad_zero = copy.deepcopy(document)
    bad_zero["layout"]["1nd"]["telemetry_zero_source"] = 0xFFFF0DE0
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="unused cleared tail of CAN telemetry state RAM",
    ):
        rom_address_profiles.parse_registry(bad_zero, "controlled zero source inside watch slot")


def test_stock_validation_rejects_occupied_tail_window_and_vqbh_anchor(profiles):
    jk78c = profiles["JK78C"]
    jk78c_data = rom_homology.load_image("JK78C").data
    dirty_tail = bytearray(jk78c_data)
    dirty_tail[0x000FEC00] = 0x00
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="verified free_rom_window 'verified_tail' is occupied",
    ):
        rom_address_profiles.validate_stock_profile(jk78c, dirty_tail)

    dirty_anchor = bytearray(jk78c_data)
    dirty_anchor[jk78c.header_anchor_addr + vqbh.VQBH_SLOT_SIZE - 1] = 0xAA
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="occupied",
    ):
        rom_address_profiles.validate_stock_profile(jk78c, dirty_anchor)


def test_optional_live_tuning_pool_size_and_hr_cruise_free_flags_parse_from_toml():
    with rom_address_profiles.DEFAULT_REGISTRY.open("rb") as source:
        document = tomllib.load(source)

    custom = copy.deepcopy(document)
    custom["layout"]["jk00c"]["live_tuning_pool_size"] = 2048
    custom["layout"]["jk00c"]["cruise_free"]["rpm_coarse_16bit"] = True
    custom["layout"]["jk00c"]["cruise_free"]["preserve_stock_mil"] = False
    parsed = rom_address_profiles.parse_registry(custom, "controlled optional flags")
    jk00c = parsed["JK00C"]
    assert jk00c.live_tuning_pool_size == 2048
    assert jk00c.cf_rpm_coarse_16bit is True
    assert jk00c.ms_feedback_preserve_stock_mil is False

    bad_align = copy.deepcopy(document)
    bad_align["layout"]["jk00c"]["live_tuning_pool_size"] = 2050
    with pytest.raises(rom_address_profiles.AddressProfileError, match="4-byte aligned"):
        rom_address_profiles.parse_registry(bad_align, "unaligned live_tuning_pool_size")

    bad_small = copy.deepcopy(document)
    bad_small["layout"]["jk00c"]["live_tuning_pool_size"] = 64
    with pytest.raises(rom_address_profiles.AddressProfileError, match="4-byte aligned"):
        rom_address_profiles.parse_registry(bad_small, "too-small live_tuning_pool_size")

    bad_flag = copy.deepcopy(document)
    bad_flag["layout"]["jk00c"]["cruise_free"]["rpm_coarse_16bit"] = 1
    with pytest.raises(rom_address_profiles.AddressProfileError, match="boolean"):
        rom_address_profiles.parse_registry(bad_flag, "non-bool rpm_coarse_16bit")


def test_split_injected_can_rom_validation_fails_closed():
    with rom_address_profiles.DEFAULT_REGISTRY.open("rb") as source:
        document = tomllib.load(source)

    half = copy.deepcopy(document)
    del half["layout"]["jk75c"]["injected_can_rom_end"]
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="must both be set or both omitted",
    ):
        rom_address_profiles.parse_registry(half, "half-specified injected_can_rom")

    unaligned = copy.deepcopy(document)
    unaligned["layout"]["jk75c"]["injected_can_rom_start"] = 0x000FDA90
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="256-byte alignment",
    ):
        rom_address_profiles.parse_registry(unaligned, "unaligned injected_can_rom")

    too_small = copy.deepcopy(document)
    too_small["layout"]["jk75c"]["injected_can_rom_end"] = 0x000FEC80
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="non-empty reserve",
    ):
        rom_address_profiles.parse_registry(too_small, "zero-reserve injected_can_rom")

    overlaps_cf = copy.deepcopy(document)
    overlaps_cf["layout"]["jk75c"]["injected_can_rom_end"] = 0x000FED40
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="overlaps injected_can_rom",
    ):
        rom_address_profiles.parse_registry(overlaps_cf, "injected_can_rom overlapping cruise_free")

    outside_win = copy.deepcopy(document)
    outside_win["layout"]["jk75c"]["injected_can_rom_start"] = 0x000FD880
    outside_win["layout"]["jk75c"]["injected_can_rom_end"] = 0x000FEB00
    with pytest.raises(
        rom_address_profiles.AddressProfileError,
        match="does not fit inside any carved verified free_rom_window",
    ):
        rom_address_profiles.parse_registry(outside_win, "injected_can_rom outside verified_tail")
