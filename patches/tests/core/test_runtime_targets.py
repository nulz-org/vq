import copy
import subprocess
import sys
from dataclasses import replace

import pytest
from romcore import rom_checksums

from patches import (
    build_rom,
    extract_calibration,
    map_switching,
    rom_address_profiles,
    runtime_bindings,
    runtime_targets,
)
from patches.can_telemetry import can_telemetry_compose
from patches.launch_control import launch_control
from patches.map_switching import map_switching_assembly, map_switching_compose
from tools import rom_builder
from tools.mapkit import vq37_native_fuel_cut

LAYOUTS = rom_address_profiles.load_layout_registry()
CANONICAL_ROMS = LAYOUTS[runtime_targets.CANONICAL_LAYOUT].roms
DUAL_CVTC_LAYOUTS = tuple(
    layout_id for layout_id, profile in sorted(LAYOUTS.items()) if profile.has_dual_cvtc
)
VQ37_LAYOUTS = tuple(layout_id for layout_id, profile in sorted(LAYOUTS.items()) if profile.is_vq37)
SH7059_LAYOUTS = tuple(
    layout_id for layout_id, profile in sorted(LAYOUTS.items()) if profile.is_sh7059
)


def test_the_module_reads_numeric_bindings_without_kb_or_site_packages():
    # The firmware gate imports the module with the python3 of its container,
    # which has no site packages.
    probe = (
        "import sys\n"
        "class NoKnowledgeImports:\n"
        "    def find_spec(self, fullname, path=None, target=None):\n"
        "        if fullname == 'kb' or fullname.startswith('kb.'):\n"
        "            raise AssertionError('patch reader imports ' + fullname)\n"
        "sys.meta_path.insert(0, NoKnowledgeImports())\n"
        "sys.path[:0] = sys.argv[1:]\n"
        "from patches import runtime_targets\n"
        "runtime_targets.canonical_symbols('can_telemetry')\n"
        "runtime_targets.map_hook_keys('JK00C')\n"
        "runtime_targets.ignition_state_template()\n"
        "runtime_targets.load_template_bundle()\n"
        "for layout_id in runtime_targets.SUPPORTED_LAYOUTS:\n"
        "    runtime_targets.load_layout_target(layout_id)\n"
        "assert not any(name == 'kb' or name.startswith('kb.') for name in sys.modules)\n"
    )
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            probe,
            str(runtime_targets.ROOT),
            str(runtime_targets.ROOT / "tools/romcore/src"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_the_canonical_numbers_are_those_of_the_7mfk_symbols():
    # The canonical sources and the reference contract of the JK08A runtime
    # test the named bits of 7mfk.
    assert (runtime_targets.ascd_main_mask("7mfk")) == runtime_targets.CANONICAL_ASCD_MAIN_MASK
    assert (runtime_targets.ascd_main_mask("7mfk")) == launch_control.MAIN_PRESSED_MASK
    assert runtime_targets.bit_moves("7mfk") == ()


@pytest.mark.parametrize(
    "damage",
    ("schema", "bit", "field_bit", "wire_bit", "image", "feature", "hook"),
)
def test_runtime_bindings_reject_malformed_machine_inputs(tmp_path, monkeypatch, damage):
    document = copy.deepcopy(runtime_bindings.load())
    if damage == "schema":
        document["schema_version"] = True
    elif damage == "bit":
        document["layouts"]["7mfk"]["ascd_main_bit"] = 8
    elif damage == "field_bit":
        document["layouts"]["1nd"]["field_bits"]["knock_surface_state"] = 8
    elif damage == "wire_bit":
        document["layouts"]["7mfk"]["field_bits"].pop("knock_surface_state")
    elif damage == "image":
        document["images"]["JK08A"] = "missing"
    elif damage == "feature":
        document["canonical_symbols"].pop("rolling_launch")
    else:
        document["map_hook_keys"]["7mfk"] = {"not-an-address": "lookup"}
    path = tmp_path / "bindings.toml"
    path.write_text("")
    monkeypatch.setattr(runtime_bindings.tomllib, "load", lambda source: document)
    with pytest.raises(runtime_bindings.RuntimeBindingsError):
        runtime_bindings.load(path)


def test_runtime_binding_reads_keep_the_cached_machine_input_unchanged():
    original = runtime_bindings.layout("7mfk")
    changed = runtime_bindings.layout("7mfk")
    changed["ascd_main_bit"] = 0
    changed["field_bits"].clear()
    assert runtime_bindings.layout("7mfk") == original
    symbols = runtime_bindings.canonical_symbols("can_telemetry")
    symbols.clear()
    assert runtime_bindings.canonical_symbols("can_telemetry")


def test_the_ignition_state_template_uses_symbolic_equ_bindings():
    from patches import target_symbols

    source = runtime_targets.resolve_patch_source(
        runtime_targets.IGNITION_STATE_ADAPTER_SOURCE
    ).read_text(encoding="utf-8")
    for token in (
        "MS_IGNITION_STATE_ADAPTER_ORG",
        "MS_IGNITION_STATE_TARGET_INTERP",
        "MS_IGNITION_STATE_3_BASE",
        "MS_IGNITION_STATE_3_PTRS",
        "MS_IGNITION_STATE_4_BASE",
        "MS_IGNITION_STATE_4_PTRS",
        "MS_IGNITION_STATE_5_BASE",
        "MS_IGNITION_STATE_5_PTRS",
        "MS_IGNITION_STATE_6_7_BASE",
        "MS_IGNITION_STATE_6_7_PTRS",
        "MS_SELECTOR_STATE",
    ):
        assert token in source
    syms = target_symbols.symbols_for_rom("1ND0A", feature="map_switching")
    profile = runtime_targets.rom_address_profiles.profile_for_rom("1ND0A")
    rom_offset = profile.injected_rom.start - map_switching.load_layout().free_rom.start
    template = runtime_targets.ignition_state_template()
    assert set(template) == set(runtime_targets.IGNITION_STATE_FAMILY_NAMES)
    assert syms["MS_IGNITION_STATE_STOCK_LOOKUP"] == runtime_targets.IGNITION_STATE_TEMPLATE_LOOKUP
    for idx, (_family_key, (table, pointers)) in enumerate(
        (
            ("ignition_surface_state_3", template["ignition_surface_state_3"]),
            ("ignition_surface_state_4", template["ignition_surface_state_4"]),
            ("ignition_surface_state_5", template["ignition_surface_state_5"]),
            ("ignition_surface_state_6_7", template["ignition_surface_state_6_7"]),
        ),
        start=3,
    ):
        suffix = "6_7" if idx == 6 else str(idx)
        assert syms[f"MS_IGNITION_STATE_{suffix}_BASE"] == table
        assert syms[f"MS_IGNITION_STATE_{suffix}_PTRS"] == pointers + rom_offset


def test_runtime_registry_covers_all_supported_families():
    assert set(runtime_targets.SUPPORTED_LAYOUTS) == set(LAYOUTS)
    assert {"7mfk", "jk00c", "jk00d", "jk78c", "1nd", "1me3b", "1ek7a"} <= set(
        runtime_targets.SUPPORTED_LAYOUTS
    )
    assert set(runtime_targets.NON_CANONICAL_LAYOUTS) == (
        set(LAYOUTS) - {runtime_targets.CANONICAL_LAYOUT}
    )
    assert set(runtime_targets.SUPPORTED_ROMS) == {
        rom for profile in LAYOUTS.values() for rom in profile.roms
    }
    bundle = runtime_targets.load_template_bundle()
    assert len(bundle.templates) == 70
    assert runtime_targets.DEFAULT_TEMPLATES.stat().st_size <= rom_builder.MAX_TEMPLATE_BUNDLE_BYTES
    assert runtime_targets.load_runtime_target("7mfk").rom == "JK08A"
    assert runtime_targets.load_runtime_target("1nd").rom == "1ND0A"
    for rom in CANONICAL_ROMS:
        target = runtime_targets.load_runtime_target(rom)
        assert target.rom == rom
        assert target.layout_id == "7mfk"
        assert target.family == LAYOUTS["7mfk"].family
        assert target.map_layout.variant == "single-cvtc"


@pytest.mark.parametrize("layout_id", runtime_targets.SUPPORTED_LAYOUTS)
def test_only_exact_targets_carry_the_schema6_executable_payloads(layout_id):
    target = runtime_targets.load_layout_target(layout_id)
    profile = rom_address_profiles.profile_for_layout(layout_id)
    assert target.rom == profile.canonical_rom
    assert target.layout_id == layout_id
    if profile.is_canonical_7mfk:
        layout = target.launch_control_layout
        assert layout is not None
        assert layout.payloads_ready
        assert set(target.launch_control_payloads) == set(layout.assembly_unit_by_key)
    else:
        assert target.launch_control_layout is None
        assert not target.launch_control_payloads


@pytest.mark.parametrize("layout_id", DUAL_CVTC_LAYOUTS)
def test_relocated_8mfk_target_has_complete_projected_runtime(layout_id):
    target = runtime_targets.load_layout_target(layout_id)
    profile = rom_address_profiles.profile_for_layout(layout_id)

    assert target.family == profile.family
    assert target.stock_image.rom == profile.canonical_rom
    assert target.map_layout.rom == profile.canonical_rom
    assert target.map_layout.variant == "dual-cvtc"
    assert target.launch_control_layout is None
    assert not target.launch_control_payloads
    assert target.telemetry_layout is not None
    assert set(target.telemetry_payloads) == {
        unit.key for unit in target.telemetry_layout.assembly_units
    }
    assert set(profile.map_family_by_key) <= set(target.map_layout.family_by_key)
    assert set(target.map_payloads) == {unit.key for unit in target.map_layout.assembly_units}

    exhaust = target.map_layout.family_by_key["exhaust_cvtc_target"]
    assert profile.extra_cvtc_storage is not None
    assert exhaust.canonical_address == profile.map_family_by_key["exhaust_cvtc_target"]
    assert exhaust.copies == profile.extra_cvtc_storage.copies
    assert exhaust.pointer_table == profile.extra_cvtc_storage.pointer_table


@pytest.mark.parametrize("layout_id", DUAL_CVTC_LAYOUTS)
def test_relocated_8mfk_sources_cover_alignment_variants(layout_id):
    target = runtime_targets.load_layout_target(layout_id)
    profile = rom_address_profiles.profile_for_layout(layout_id)
    limiter = target.map_layout.source_text_by_unit["limiter_commit"]
    fuel_tail = target.map_layout.family_by_key["rev_limit_fuel_cut"].canonical_address + 8
    throttle_container = profile.map_symbol_by_key["throttle_container"]
    expected_unaligned = (throttle_container % 4) != 0

    assert f".equ MS_LIMITER_THROTTLE_UNALIGNED, 0x{1 if expected_unaligned else 0}" in limiter
    expanded = map_switching_assembly.expand_includes(limiter)
    if expected_unaligned:
        assert "mov #0xE,r1\nthrottle_copy_loop:\nmov.w @r5+,r2" in expanded
        assert "throttle_copy_loop:\nmov.l @r5+,r2" not in expanded
    else:
        assert "mov #0x7,r1\nthrottle_copy_loop:\nmov.l @r5+,r2" in expanded
        assert "throttle_copy_loop:\nmov.w @r5+,r2" not in expanded
    assert f".long 0x{fuel_tail:08X}" in expanded

    map_parsed = map_switching_assembly.validate_assembly_sources(target.map_layout)
    assert (
        map_switching_assembly.validate_instruction_semantics(
            target.map_layout, map_parsed, target.map_payloads
        ).instructions
        == 2216
    )


def test_hr_flags_decoupled_from_has_dual_cvtc_and_single_exhaust():
    """Verify MS_LIMITER_THROTTLE_UNALIGNED, CF_RPM_COARSE_16BIT, and MIL preservation."""
    from dataclasses import replace

    from patches import target_symbols

    jk00c = runtime_targets.rom_address_profiles.profile_for_rom("JK00C")
    jk00d = runtime_targets.rom_address_profiles.profile_for_rom("JK00D")
    jk08a = runtime_targets.rom_address_profiles.profile_for_rom("JK08A")

    # Alignment strictly follows (throttle_container % 4) != 0 regardless of cvtc_model.
    assert jk00c.throttle_container_unaligned is True  # 0x94CE % 4 == 2
    assert jk00d.throttle_container_unaligned is False  # 0x94DC % 4 == 0
    assert jk08a.throttle_container_unaligned is False  # 0x9424 % 4 == 0

    # Synthetic facelift SH705828N single_exhaust layout with 2-byte aligned throttle_container.
    facelift_syms = tuple(
        (k, 0x94CE if k == "throttle_container" else v) for k, v in jk00c.map_symbols
    )
    facelift_single = replace(
        jk00c,
        layout_id="1nh0c",
        cvtc_model="single_exhaust",
        map_symbols=facelift_syms,
    )
    assert facelift_single.has_dual_cvtc is False
    assert facelift_single.throttle_container_unaligned is True
    assert facelift_single.cf_rpm_coarse_16bit is True
    assert facelift_single.ms_feedback_preserve_stock_mil is True

    syms_jk08a = target_symbols.symbols_for_profile(jk08a)
    assert syms_jk08a["MS_LIMITER_THROTTLE_UNALIGNED"] == 0
    assert syms_jk08a["CF_RPM_COARSE_16BIT"] == 0
    assert syms_jk08a["MS_FEEDBACK_PRESERVE_STOCK_MIL"] == 0
    assert syms_jk08a["LT_CLEAR_LONGS"] == 0x0350

    syms_jk00c = target_symbols.symbols_for_profile(jk00c, feature="map_switching")
    assert syms_jk00c["MS_LIMITER_THROTTLE_UNALIGNED"] == 1
    assert syms_jk00c["CF_RPM_COARSE_16BIT"] == 1
    assert syms_jk00c["MS_FEEDBACK_PRESERVE_STOCK_MIL"] == 1

    syms_jk00d = target_symbols.symbols_for_profile(jk00d, feature="map_switching")
    assert syms_jk00d["MS_LIMITER_THROTTLE_UNALIGNED"] == 0
    assert syms_jk00d["CF_RPM_COARSE_16BIT"] == 1
    assert syms_jk00d["MS_FEEDBACK_PRESERVE_STOCK_MIL"] == 1


@pytest.mark.parametrize("layout_id", VQ37_LAYOUTS)
def test_vq37_target_has_complete_target_specific_runtime(layout_id):
    target = runtime_targets.load_layout_target(layout_id)
    profile = rom_address_profiles.profile_for_layout(layout_id)
    native = vq37_native_fuel_cut.load_registry()[profile.canonical_rom]

    assert (target.family, target.map_layout.variant) == (profile.family, profile.map_variant)
    assert target.launch_control_layout is None
    assert not target.launch_control_payloads
    assert target.telemetry_layout is not None
    assert set(target.telemetry_payloads) == {
        unit.key for unit in target.telemetry_layout.assembly_units
    }
    assert set(profile.map_family_by_key) <= set(target.map_layout.family_by_key)
    assert set(target.map_payloads) == {unit.key for unit in target.map_layout.assembly_units}
    assert (
        target.map_layout.family_by_key["fuel_compensation_main_alternate"].canonical_address
        == profile.map_family_by_key["fuel_compensation_main_alternate"]
    )
    assert (
        target.map_layout.family_by_key["idle_ignition_timing_alternate"].adapter
        == "idle_ignition_pool_2_adapter"
    )
    assert target.map_layout.family_by_key["rev_limit_throttle_cut"].runtime_shadow_address is None
    assert (
        target.map_layout.family_by_key["rev_limit_fuel_cut_caps"].shadow_start
        == target.map_layout.ram.fuel_cut_shadow.start
    )
    assert (
        target.map_layout.family_by_key["rev_limit_fuel_cut_caps"].canonical_address
        == native.caps_address
    )
    assert target.map_layout.family_by_key["rev_limit_fuel_cut_curves"].shadow_start == (
        target.map_layout.ram.fuel_cut_shadow.start + 4
    )
    assert (
        target.map_layout.family_by_key["rev_limit_fuel_cut_curves"].canonical_address
        == native.curves_address
    )
    assert target.map_layout.ram.fuel_cut_shadow.size == 36
    assert target.map_layout.ram.throttle_shadow.start == profile.injected_ram.start + 0x38


@pytest.mark.parametrize("layout_id", VQ37_LAYOUTS)
def test_vq37_sources_encode_target_variants(layout_id):
    target = runtime_targets.load_layout_target(layout_id)
    profile = rom_address_profiles.profile_for_layout(layout_id)
    limiter = target.map_layout.source_text_by_unit["limiter_commit"]
    adapters = target.map_layout.source_text_by_unit["lookup_adapters"]

    expanded_limiter = map_switching_assembly.expand_includes(limiter)
    assert "fuel_cap_copy_loop" in expanded_limiter
    assert "fuel_curve_copy_loop" in expanded_limiter
    assert expanded_limiter.count("mov.w @r2+,r6") == 2
    assert expanded_limiter.count("mov.w @r2,r0") == 1
    for offset in (0x10, 0x14, 0x38):
        assert f".long 0x{profile.injected_ram.start + offset:08X}" in expanded_limiter
    assert "fuel_compensation_alternate_base" in adapters
    assert "idle_ignition_pool_2_adapter" in adapters

    map_parsed = map_switching_assembly.validate_assembly_sources(target.map_layout)
    has_state_adapter = profile.has_ignition_state_surfaces
    assert ("ignition_state_adapter" in target.map_layout.source_text_by_unit) == has_state_adapter
    assert map_switching_assembly.validate_instruction_semantics(
        target.map_layout, map_parsed, target.map_payloads
    ).instructions == (2230 if has_state_adapter else 2200)


def test_exact_code_1nd_targets_share_payloads_but_not_stage_hashes():
    zero = runtime_targets.load_runtime_target("1ND0A")
    three = runtime_targets.load_runtime_target("1ND3B")

    assert zero.map_payloads == three.map_payloads
    assert not zero.launch_control_payloads and not three.launch_control_payloads
    assert zero.telemetry_payloads and three.telemetry_payloads
    assert zero.telemetry_payloads == three.telemetry_payloads
    zero_stage = map_switching.compose(
        layout=zero.map_layout, image=zero.stock_image, blobs=zero.map_payloads
    )
    three_stage = map_switching.compose(
        layout=three.map_layout, image=three.stock_image, blobs=three.map_payloads
    )
    assert zero_stage.sha256 != three_stage.sha256


@pytest.mark.parametrize("layout_id", runtime_targets.SUPPORTED_LAYOUTS)
def test_data_driven_telemetry_bit_moves_encode_v3_descriptors(layout_id):
    profile = rom_address_profiles.profile_for_layout(layout_id)
    moves = runtime_targets.bit_moves(layout_id)
    if profile.has_fused_ignition:
        assert moves == (
            runtime_targets.BitMove(
                field="knock_surface_state",
                frame=2,
                offset=6,
                source_bit=7,
                wire_bit=6,
            ),
        )
    else:
        assert moves == ()
    blob = runtime_targets.encode_relocated_telemetry_tables(profile, 0x200)
    offset = runtime_targets.BIT_MOVE_TABLE_OFFSET
    expected_desc = (
        bytes([2, 6, 0x80, 0x40, 0xFF, 0xFF, 0xFF, 0xFF])
        if moves
        else bytes([0xFF, 0xFF, 0xFF, 0xFF])
    )
    assert blob[offset : offset + len(expected_desc)] == expected_desc


@pytest.mark.parametrize(
    "rom",
    tuple(
        dict.fromkeys(
            (
                *(
                    rom_address_profiles.profile_for_layout(lid).canonical_rom
                    for lid in runtime_targets.NON_CANONICAL_LAYOUTS
                ),
                "JU66B",
            )
        )
    ),
)
def test_write_can_bindings_header_uses_target_cruise_free_and_mailbox_bindings(rom, tmp_path):
    from tools.rom_builder import mailbox
    from tools.sh_elf_run._archetype_templates import _synthetic_can_profile
    from tools.sh_elf_run._harness_bindings import write_can_bindings_header

    profile = _synthetic_can_profile(rom)
    base_target = runtime_targets.load_runtime_target(rom)
    with pytest.raises(runtime_targets.RuntimeTargetError, match="mailbox_allocation"):
        runtime_targets.project_can_layout(profile, "0" * 64)
    scan = mailbox.scan_mailbox_table(base_target.stock_image.data, profile.hcan1_mailbox_table)
    use_icc_fallback = not scan.table_free_mailboxes
    alloc = mailbox.allocate_mailboxes(
        base_target.stock_image.data,
        profile.hcan1_mailbox_table,
        require_table_tx=not use_icc_fallback,
        allow_off_table_mb31_mb0_fallback=use_icc_fallback,
    )
    can_layout = runtime_targets.project_can_layout(profile, "0" * 64, mailbox_allocation=alloc)
    synth_target = replace(base_target, telemetry_layout=can_layout)
    header_name = write_can_bindings_header(synth_target, tmp_path, profile=profile)
    text = (tmp_path / header_name).read_text(encoding="utf-8")

    cf = base_target.map_layout.cruise_free
    assert cf is not None
    assert f"#define CF_RAM_BASE 0x{cf.ram.start:08x}U\n" in text
    assert f"#define MSCF_CONFIG_ADDR 0x{cf.config.start:08x}U\n" in text
    assert f"#define PORT_READY_BYTE 0x{cf.port_state_address:08x}U\n" in text
    assert f"#define HCAN1_INIT_BYTE 0x{cf.hcan1_state_address:08x}U\n" in text
    assert f"#define APP1_WORD 0x{cf.app1_address:08x}U\n" in text
    assert f"#define APP2_WORD 0x{cf.app2_address:08x}U\n" in text
    assert f"#define TXPR1 0x{can_layout.txpr_address:08x}U\n" in text
    assert f"#define MAILBOX_CTRL 0x{can_layout.mailbox_address:08x}U\n" in text
    assert f"#define CONTROL_MAILBOX 0x{can_layout.control_mailbox_address:08x}U\n" in text
    assert f"#define MAILBOX26_MASK 0x{can_layout.mailbox_mask:04x}U\n" in text
    assert "DYN_WINDOW_START" not in text
    assert "STOCK_ACTIVITY" not in text


@pytest.mark.slow
def test_all_relocated_stage_hashes_recompose_exactly():
    targets = runtime_targets.validate_all_layout_targets()

    assert set(targets) == set(runtime_targets.SUPPORTED_LAYOUTS)


def test_target_payload_tamper_is_rejected_by_unit_lock():
    target = runtime_targets.load_runtime_target("JK00C")
    unit = target.map_layout.assembly_units[0]
    payloads = dict(target.map_payloads)
    damaged = bytearray(payloads[unit.key])
    damaged[0] ^= 1
    payloads[unit.key] = bytes(damaged)
    parsed = map_switching_assembly.validate_assembly_sources(target.map_layout)

    with pytest.raises(ValueError, match="blob SHA-256"):
        map_switching_assembly.validate_instruction_semantics(target.map_layout, parsed, payloads)


def test_template_bundle_freshness_rejects_stale_source_digest():
    bundle = runtime_targets.load_template_bundle()
    first = bundle.templates[0]
    damaged = rom_builder.TemplateBundle(
        schema_version=bundle.schema_version,
        templates=(replace(first, source_sha256="0" * 64), *bundle.templates[1:]),
    )

    with pytest.raises(
        runtime_targets.RuntimeTargetError,
        match="is stale for",
    ):
        runtime_targets.validate_template_bundle_freshness(damaged)


def test_projected_hook_must_remain_bound_to_profile():
    target = runtime_targets.load_runtime_target("JK00C")
    first = target.map_layout.hooks[0]
    damaged_layout = replace(
        target.map_layout,
        hooks=(replace(first, address=first.address + 4), *target.map_layout.hooks[1:]),
    )
    damaged = replace(target, map_layout=damaged_layout)

    with pytest.raises(
        runtime_targets.RuntimeTargetError,
        match="projected map hooks differ",
    ):
        runtime_targets.validate_relocated_target(damaged)


@pytest.mark.parametrize("layout_id", VQ37_LAYOUTS)
def test_vq37_ignition_families_are_the_executed_coordinator_half(layout_id):
    target = runtime_targets.load_layout_target(layout_id)
    profile = rom_address_profiles.profile_for_layout(layout_id)
    symbols = profile.map_symbol_by_key
    families = target.map_layout.family_by_key
    expected = (
        profile.map_family_by_key["ignition_surface_hot"],
        profile.map_family_by_key["ignition_surface_cold"],
    )

    assert "high_octane_timing_state" not in families
    assert "high_detonation_timing_state" not in families
    hot = families["ignition_surface_hot"]
    cold = families["ignition_surface_cold"]
    assert (hot.canonical_address, cold.canonical_address) == expected
    assert (hot.name, cold.name) == (
        "Ignition Timing Surface - Hot",
        "Ignition Timing Surface - Cold",
    )
    assert (hot.adapter, cold.adapter) == ("ignition_adapter", "ignition_adapter")
    assert hot.byte_length == cold.byte_length == 256
    data = target.stock_image.data
    if profile.has_fused_ignition:
        # Bit 3 of the fused coordinator's configuration selects state dispatch.
        assert data[symbols["ignition_coordinator_config_byte"]] & 0x08
        assert not any(key.startswith("ignition_gated_") for key in symbols)
        return
    assert data[symbols["ignition_coordinator_config_byte"]] & 0x20
    gated = [symbols[f"ignition_gated_surface_{index}"] for index in (1, 2, 3)]
    assert not set(gated) & {family.canonical_address for family in target.map_layout.families}
    assert len({bytes(data[base : base + 256]) for base in gated}) == 1


def _with_stock_byte(target, address, value):
    data = bytearray(target.stock_image.data)
    data[address] = value
    stock = target.stock_image
    return replace(
        target,
        stock_image=type(stock)(stock.rom, stock.path, bytes(data)),
    )


@pytest.mark.parametrize("rom", ("JK78C", "1ND0A"))
def test_vq37_ignition_binding_requires_the_executed_half(rom):
    target = runtime_targets.load_runtime_target(rom)
    profile = runtime_targets.rom_address_profiles.profile_for_rom(rom)
    address = profile.map_symbol_by_key["ignition_coordinator_config_byte"]
    damaged = _with_stock_byte(target, address, target.stock_image.data[address] & ~0x20)

    runtime_targets._validate_vq37_ignition_halves(target, profile)
    with pytest.raises(
        runtime_targets.RuntimeTargetError,
        match="gates the mode-selected ignition half off",
    ):
        runtime_targets._validate_vq37_ignition_halves(damaged, profile)


@pytest.mark.parametrize("rom", ("JK78C", "1ND0A"))
def test_vq37_ignition_binding_requires_equal_gated_surfaces(rom):
    target = runtime_targets.load_runtime_target(rom)
    profile = runtime_targets.rom_address_profiles.profile_for_rom(rom)
    address = profile.map_symbol_by_key["ignition_gated_surface_2"] + 17
    damaged = _with_stock_byte(target, address, target.stock_image.data[address] ^ 0x01)

    with pytest.raises(
        runtime_targets.RuntimeTargetError,
        match="gated ignition surfaces differ in the stock image",
    ):
        runtime_targets._validate_vq37_ignition_halves(damaged, profile)


def test_vq37_gated_ignition_surface_must_stay_outside_the_families():
    target = runtime_targets.load_runtime_target("JK78C")
    profile = runtime_targets.rom_address_profiles.profile_for_rom("JK78C")
    gated = profile.map_symbol_by_key["ignition_gated_surface_3"]
    families = tuple(
        replace(family, canonical_address=gated)
        if family.key == "ignition_surface_cold"
        else family
        for family in target.map_layout.families
    )
    damaged = replace(target, map_layout=replace(target.map_layout, families=families))

    with pytest.raises(
        runtime_targets.RuntimeTargetError,
        match="a gated ignition surface is a map family",
    ):
        runtime_targets._validate_vq37_ignition_halves(damaged, profile)


@pytest.mark.parametrize("layout_id", SH7059_LAYOUTS)
def test_sh7059_state_code_ignition_families_use_their_own_adapter(layout_id):
    target = runtime_targets.load_layout_target(layout_id)
    profile = rom_address_profiles.profile_for_layout(layout_id)
    storage = profile.ignition_state_storage
    families = target.map_layout.family_by_key
    code = target.map_layout.code_region_by_key
    expected_keys = rom_address_profiles.IGNITION_STATE_FAMILY_KEYS

    assert storage is not None
    assert tuple(item.key for item in storage.families) == expected_keys
    for item in storage.families:
        family = families[item.key]
        assert family.canonical_address == profile.map_family_by_key[item.key]
        assert (family.width, family.height, family.byte_length) == (8, 8, 64)
        assert family.adapter == "ignition_state_adapter"
        assert family.copies == item.copies
        assert family.pointer_table == item.pointer_table
    hook = next(item for item in target.map_layout.hooks if item.key == "ignition_state_lookup")
    binding = profile.map_hook_by_key["ignition_state_lookup"]
    assert (hook.address, hook.stock) == (binding.address, binding.stock)
    rom_offset = profile.injected_rom.start - map_switching.load_layout().free_rom.start
    assert hook.replacement == code["ignition_state_adapter"].entry
    assert code["ignition_state_adapter"].span.start == (
        runtime_targets.rom_address_profiles.IGNITION_STATE_ADAPTER_CANONICAL + rom_offset
    )
    runtime_targets._validate_ignition_state_pool(target, profile)


def test_jk78c_has_no_state_code_ignition_families():
    target = runtime_targets.load_runtime_target("JK78C")
    profile = runtime_targets.rom_address_profiles.profile_for_rom("JK78C")

    assert profile.ignition_state_storage is None
    assert "ignition_state_lookup" not in {item.key for item in target.map_layout.hooks}
    assert "ignition_state_adapter" not in target.map_layout.code_region_by_key
    assert not any(
        family.key.startswith("ignition_surface_state_") for family in target.map_layout.families
    )


def test_1nd_state_code_ignition_base_must_stay_in_the_hooked_pool():
    target = runtime_targets.load_runtime_target("1ND0A")
    profile = runtime_targets.rom_address_profiles.profile_for_rom("1ND0A")
    # The second lookup literal pool names the reference surface 0x0000A650;
    # one byte turns it into a second literal of the state code 3 base.
    assert target.stock_image.data[0x0007556C:0x00075570] == bytes.fromhex("0000a650")
    damaged = _with_stock_byte(target, 0x0007556F, 0x10)

    with pytest.raises(
        runtime_targets.RuntimeTargetError,
        match="table base is not a single literal of the hooked lookup pool",
    ):
        runtime_targets._validate_ignition_state_pool(damaged, profile)


def test_1nd_state_code_ignition_hook_must_hold_the_stock_lookup():
    target = runtime_targets.load_runtime_target("1ND0A")
    profile = runtime_targets.rom_address_profiles.profile_for_rom("1ND0A")
    damaged = _with_stock_byte(target, 0x00074FB3, 0xB5)

    with pytest.raises(
        runtime_targets.RuntimeTargetError,
        match="ignition state lookup literal differs",
    ):
        runtime_targets._validate_ignition_state_pool(damaged, profile)


def test_1me3b_binds_only_the_live_coordinator_literals():
    target = runtime_targets.load_runtime_target("1ME3B")
    profile = runtime_targets.rom_address_profiles.profile_for_rom("1ME3B")
    data = bytes(target.stock_image.data)
    routine = profile.ignition_unreferenced_routine

    assert routine is not None
    assert (routine.start, routine.end) == (0x000791A4, 0x000797CC)
    assert {
        item.key for item in target.map_layout.hooks if item.key.startswith("ignition_lookup_")
    } == {f"ignition_lookup_{index}" for index in range(1, 6)}
    lookup = profile.map_symbol_by_key["ignition_lookup"]
    # The original selector remains stable for native TEST attachment identity.
    # Every aligned stock pointer requires a hook, including the earlier pools.
    assert runtime_targets._aligned_literal_sites(data, lookup) == [
        0x00079420,
        0x000796F4,
        0x000799A4,
        0x00079CAC,
        0x00079E24,
    ]
    assert {
        hook.address for hook in profile.map_hooks if hook.key.startswith("ignition_lookup_")
    } == {
        0x00079420,
        0x000796F4,
        0x000799A4,
        0x00079CAC,
        0x00079E24,
    }
    assert {
        profile.map_hook_by_key[key].address
        for key in ("ignition_state_lookup", "ignition_state_lookup_earlier")
    } == {0x00079404, 0x00079994}
    runtime_targets._validate_state_dispatch_coordinator(target, profile)
    runtime_targets._validate_ignition_state_pool(target, profile)


def test_1me3b_ignition_binding_requires_the_state_code_dispatch():
    target = runtime_targets.load_runtime_target("1ME3B")
    profile = runtime_targets.rom_address_profiles.profile_for_rom("1ME3B")
    address = profile.map_symbol_by_key["ignition_coordinator_config_byte"]
    damaged = _with_stock_byte(target, address, target.stock_image.data[address] & ~0x08)

    with pytest.raises(
        runtime_targets.RuntimeTargetError,
        match="gates the state-code ignition dispatch off",
    ):
        runtime_targets._validate_state_dispatch_coordinator(damaged, profile)


def test_1me3b_live_ignition_lookup_literal_must_be_hooked():
    target = runtime_targets.load_runtime_target("1ME3B")
    profile = runtime_targets.rom_address_profiles.profile_for_rom("1ME3B")
    # Literal 0x00079E40 names the 8x8 lookup 0x000293D8 of the
    # reference surface; one word turns it into an unhooked 16x16 literal.
    assert target.stock_image.data[0x00079E40:0x00079E44] == bytes.fromhex("000293d8")
    damaged = _with_stock_byte(target, 0x00079E42, 0x9B)
    damaged = _with_stock_byte(damaged, 0x00079E43, 0xA8)

    with pytest.raises(
        runtime_targets.RuntimeTargetError,
        match="16x16 ignition lookup literals differ",
    ):
        runtime_targets._validate_state_dispatch_coordinator(damaged, profile)


def test_1me3b_state_code_ignition_base_must_stay_in_the_hooked_pool():
    target = runtime_targets.load_runtime_target("1ME3B")
    profile = runtime_targets.rom_address_profiles.profile_for_rom("1ME3B")
    # The reference base precedes an unhooked 8x8 literal. A state-family
    # base at that site requires a positive consumer through a declared hook.
    assert target.stock_image.data[0x00079E3C:0x00079E40] == bytes.fromhex("0000a584")
    damaged = _with_stock_byte(target, 0x00079E3F, 0x44)

    with pytest.raises(
        runtime_targets.RuntimeTargetError,
        match="state-family consumer bypasses its declared lookup hook",
    ):
        runtime_targets._validate_ignition_state_pool(damaged, profile)


EXPECTED_ASCD_MAIN_MASKS = {
    "7mfk": 0x80,
    "jk00c": 0x80,
    "jk00d": 0x80,
    "jk78c": 0x10,
    "1nd": 0x20,
    "1me3b": 0x02,
    "1ek7a": 0x80,
}


@pytest.mark.parametrize("layout_id", runtime_targets.NON_CANONICAL_LAYOUTS)
def test_the_sources_test_the_ascd_main_bit_of_the_target(layout_id):
    target = runtime_targets.load_layout_target(layout_id)
    host = target.map_layout.source_text_by_unit["selector_host"]
    mask = runtime_targets.ascd_main_mask(layout_id)

    assert runtime_targets.ascd_main_mask("7mfk") == EXPECTED_ASCD_MAIN_MASKS["7mfk"]
    if layout_id in EXPECTED_ASCD_MAIN_MASKS:
        assert mask == EXPECTED_ASCD_MAIN_MASKS[layout_id]
    assert f".equ MS_ASCD_MAIN_MASK, 0x{mask:X}\n" in host
    assert "tst MS_ASCD_MAIN_MASK,r0\n" in host
    expanded = map_switching_assembly.expand_includes(host)
    assert expanded.count(f"mov.b @r1,r0\ntst 0x{mask:X},r0\nbt host_call_menu\n") == 1


def test_unsupported_runtime_target_rejects_without_loading_images(monkeypatch):
    def _forbid_load_images(*_args, **_kwargs):
        raise AssertionError("unsupported runtime target must not scan stock ROM images")

    monkeypatch.setattr(runtime_targets.rom_homology, "load_images", _forbid_load_images)
    monkeypatch.setattr(runtime_targets.rom_homology, "load_image", _forbid_load_images)
    with pytest.raises(runtime_targets.RuntimeTargetError, match="unsupported runtime target"):
        runtime_targets.load_runtime_target("ZZ99Z")


def test_rom_homology_image_cache_invalidates_on_file_mutation(tmp_path, monkeypatch):
    import hashlib

    from romcore import rom_homology

    isolated_cache: dict[object, str] = {}
    monkeypatch.setattr(rom_homology, "_SHA256_CACHE", isolated_cache)

    rom_dir = tmp_path / "rom"
    rom_dir.mkdir()
    rom_file = rom_dir / "1ZZ99Z-stock.bin"
    payload_a = b"A" * 64
    sha_a = hashlib.sha256(payload_a).hexdigest()
    rom_file.write_bytes(payload_a)
    registry = tmp_path / "roms.csv"
    registry.write_text(
        f"path,rom,sha256,stage\nrom/1ZZ99Z-stock.bin,ZZ99Z,{sha_a},active\n",
        encoding="utf-8",
    )

    loaded = rom_homology.load_images(registry)
    assert loaded["ZZ99Z"].data == payload_a
    assert list(isolated_cache.values()) == [sha_a]

    # Mutate file content/size on disk: cached hash must be invalidated and mismatch detected.
    payload_b = b"B" * 80
    sha_b = hashlib.sha256(payload_b).hexdigest()
    rom_file.write_bytes(payload_b)
    with pytest.raises(rom_homology.HomologyError, match="SHA-256"):
        rom_homology.load_images(registry)

    registry.write_text(
        f"path,rom,sha256,stage\nrom/1ZZ99Z-stock.bin,ZZ99Z,{sha_b},active\n",
        encoding="utf-8",
    )
    reloaded = rom_homology.load_images(registry)
    assert reloaded["ZZ99Z"].data == payload_b
    assert set(isolated_cache.values()) == {sha_a, sha_b}

    single = rom_homology.load_image("zz99z", registry)
    assert single == reloaded["ZZ99Z"]
    with pytest.raises(rom_homology.HomologyError, match="not found"):
        rom_homology.load_image("MISSING", registry)

    parked_file = rom_dir / "1PK01A-stock.bin"
    parked_payload = b"P" * 32
    parked_sha = hashlib.sha256(parked_payload).hexdigest()
    parked_file.write_bytes(parked_payload)
    registry.write_text(
        f"path,rom,sha256,stage\n"
        f"rom/1ZZ99Z-stock.bin,ZZ99Z,{sha_b},active\n"
        f"rom/1PK01A-stock.bin,PK01A,{parked_sha},parked\n",
        encoding="utf-8",
    )
    with pytest.raises(rom_homology.HomologyError, match="not found"):
        rom_homology.load_image("PK01A", registry)
    parked = rom_homology.load_image("PK01A", registry, include_parked=True)
    assert parked.data == parked_payload
    assert parked.stage == rom_homology.STAGE_PARKED

    parked_file.write_bytes(b"X" * 40)
    with pytest.raises(rom_homology.HomologyError, match="SHA-256"):
        rom_homology.load_image("PK01A", registry, include_parked=True)


def test_jk78c_erased_stock_references_remain_outside_runtime_writes():
    target = runtime_targets.load_layout_target("jk78c")
    writes = map_switching_compose.composition_write_ranges(target.map_layout)
    if target.telemetry_layout is not None:
        writes += can_telemetry_compose.composition_write_ranges(target.telemetry_layout)
    # 0x1E30C feeds CMP/HI at 0xDA35C and 0xDA468, not a ROM dereference.
    # Disjoint audit values remain candidates without assuming pointer semantics.
    protected_candidates = (0x0001FE00, 0x0001FFFE, 0x0001FFFF)
    assert all(
        not any(span.start <= address < span.end for span in writes)
        for address in protected_candidates
    )


@pytest.fixture(scope="module")
def jk78c_inputs():
    target = runtime_targets.load_layout_target("jk78c")
    stock = target.stock_image.data
    result = build_rom.build_image(stock, rom="JK78C")
    return target, {"base": stock, "runtime": result.data}, result.data


def test_jk78c_builder_accepts_only_the_stock_image(jk78c_inputs):
    target, images, expected = jk78c_inputs
    assert build_rom.build_image(images["base"], rom="JK78C").data == expected
    rebuilt = build_rom.build_image(images["runtime"], rom="JK78C")
    assert rebuilt.rolled_back is True
    assert rebuilt.features == ("map_switching", "can_telemetry")
    non_vqbh = bytearray(images["runtime"])
    anchor = rom_address_profiles.profile_for_rom("JK78C").header_anchor_addr
    non_vqbh[anchor : anchor + 256] = b"\xff" * 256
    non_vqbh = rom_checksums.recalculate(non_vqbh, target.checksum_layout)
    with pytest.raises(build_rom.BuildError, match="not the registered JK78C stock"):
        build_rom.build_image(bytes(non_vqbh), rom="JK78C")


@pytest.mark.parametrize("state", ("base", "runtime"))
def test_jk78c_erased_envelope_extracts_stock_and_complete_runtime(jk78c_inputs, state):
    _target, images, _expected = jk78c_inputs
    extraction = extract_calibration.extract(images[state], rom="JK78C")
    assert extraction.calibration.elements == ()


@pytest.mark.parametrize("state", ("base", "runtime"))
@pytest.mark.parametrize("address", (0x0001CAB0, 0x0001FFFF))
def test_jk78c_rejects_foreign_bytes_outside_runtime_writes(jk78c_inputs, state, address):
    target, images, _expected = jk78c_inputs
    writes = map_switching_compose.composition_write_ranges(target.map_layout)
    if target.telemetry_layout is not None:
        writes += can_telemetry_compose.composition_write_ranges(target.telemetry_layout)
    assert target.map_layout.free_rom.start <= address < target.map_layout.free_rom.end
    assert not any(span.start <= address < span.end for span in writes)
    source = bytearray(images[state])
    assert source[address] == 0xFF
    source[address] = 0x00
    source = rom_checksums.recalculate(source, target.checksum_layout)
    with pytest.raises(
        extract_calibration.ExtractionError,
        match=f"change at {address:#x} is outside the calibration ranges of JK78C",
    ):
        extract_calibration.extract(bytes(source), rom="JK78C")


def test_relocated_telemetry_slots_route_absent_lc_and_unavailable_fields_to_cleared_tail():
    from patches import _runtime_targets_render, can_telemetry, launch_control, map_switching

    base_map = map_switching.load_layout()
    base_can = can_telemetry.load_layout()
    base_lc = launch_control.load_layout()

    for layout_id in runtime_targets.SUPPORTED_LAYOUTS:
        profile = rom_address_profiles.profile_for_layout(layout_id)
        if not profile.capabilities.can_telemetry:
            continue
        manifest, slots = _runtime_targets_render._telemetry_table_slots(profile)
        ram_offset = profile.injected_ram.start - base_map.ram.reservation.start
        expected_zero = base_can.ram.state.start + ram_offset + 0x1E
        by_name = {f.name: f for f in manifest.fields}

        for lc_field, lc_off in (("rolling_launch_phase", 0), ("rolling_launch_abort_reason", 1)):
            f = by_name[lc_field]
            actual = slots[(f.frame, f.offset)]
            if profile.capabilities.rolling_launch:
                assert actual == base_lc.ram.base_state.start + ram_offset + lc_off
            else:
                assert actual == expected_zero, f"{layout_id}.{lc_field}: {actual:#x}"

        for unavail in profile.telemetry_unavailable:
            f = by_name[unavail]
            for byte_idx in range(f.width):
                assert slots[(f.frame, f.offset + byte_idx)] == expected_zero + byte_idx
