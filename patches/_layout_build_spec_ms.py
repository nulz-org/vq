"""Map Switching and MSPE fragments for ``patches.layout_build_spec``."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from patches import runtime_bindings
from patches.map_switching import map_switching_cruise_free, map_switching_eeprom
from tools.rom_builder import (
    SH2E_SHORT_BRANCH_MAX,
    AllocationUnit,
    AtomicGroup,
    ChainParticipantSpec,
    DataSectionSpec,
    MapFamilySlotSpec,
    StaticHookSpec,
    TemplateUnitSpec,
)

if TYPE_CHECKING:
    from patches import rom_address_profiles, runtime_targets
    from patches.map_switching import map_switching_layout

MS_ALT_FAMILY_KEYS: frozenset[str] = frozenset(
    {
        "over_run_fuel_hold",
        "over_run_fuel_intermediate_restore",
        "cold_idle_ignition_timing",
        "idle_ignition_timing",
        "idle_ignition_timing_default",
    }
)
MS_IGN_STATE_FAMILY_KEYS: frozenset[str] = frozenset(
    {
        "ignition_surface_state_3",
        "ignition_surface_state_4",
        "ignition_surface_state_5",
        "ignition_surface_state_6_7",
    }
)
MS_CHAIN_HOOK_KEYS: frozenset[str] = frozenset(
    {
        "startup_initializer",
        "selector_host_call",
        "cruise_feedback_serializer",
        "tach_180_serializer",
        "tach_1f9_serializer",
    }
)

_LT_7MFK_MSCF_TARGETS: dict[str, tuple[str, int]] = {
    "MS_FULL_DFCO_TARGET_INTERP": ("lt_hooks", 0x2A8),
    "MS_IDLE_IGNITION_TARGET_INTERP": ("lt_hooks", 0x2BC),
}
_LT_1ME3B_MSCF_TARGETS: dict[str, tuple[str, int]] = {
    "MS_IGNITION_TARGET_INTERP": ("lt_hooks", 0x090),
    "MS_FUEL_COMP_TARGET_INTERP": ("lt_hooks", 0x080),
    "MS_IGNITION_STATE_TARGET_INTERP": ("lt_hooks", 0x060),
    "MS_FULL_DFCO_TARGET_INTERP": ("lt_hooks", 0x370),
    "MS_IDLE_IGNITION_TARGET_INTERP": ("lt_hooks", 0x360),
    "MS_IDLE_POOL_2_TARGET_INTERP": ("lt_hooks", 0x360),
}


@dataclass(frozen=True)
class MapSlotSection:
    """One atomic Map 2..5 slot section preserving exact canonical relative offsets."""

    section_id: str
    unit_key: str
    canonical_base: int
    size: int
    families: tuple[map_switching_layout.Family, ...]


@dataclass(frozen=True)
class MsSpecParts:
    """Declarative Map Switching + MSPE pieces for one ``LayoutBuildSpec``."""

    flash_groups: tuple[AtomicGroup, ...]
    ram_groups: tuple[AtomicGroup, ...]
    mspe_flash_groups: tuple[AtomicGroup, ...]
    mspe_ram_groups: tuple[AtomicGroup, ...]
    templates: tuple[TemplateUnitSpec, ...]
    chain_participants: tuple[ChainParticipantSpec, ...]
    static_hooks: tuple[StaticHookSpec, ...]
    data_sections: tuple[DataSectionSpec, ...]
    map_families: tuple[MapFamilySlotSpec, ...]
    unit_symbol_aliases: dict[str, tuple[str, int, str]]
    base_symbols: dict[str, int]
    mscf_stock_targets: dict[str, int]
    mscf_lt_target_offsets: dict[str, tuple[str, int]]
    hook_addresses: tuple[int, ...]


def partition_map_families(
    map_layout: map_switching_layout.Layout,
    profile: rom_address_profiles.AddressProfile,
) -> tuple[MapSlotSection, ...]:
    """Partition ``map_layout.families`` into atomic ``MS_SLOTS*`` sections."""
    primary: list[map_switching_layout.Family] = []
    alt: list[map_switching_layout.Family] = []
    cvtc: list[map_switching_layout.Family] = []
    ign_state: list[map_switching_layout.Family] = []

    for fam in map_layout.families:
        if fam.key in MS_ALT_FAMILY_KEYS:
            alt.append(fam)
        elif profile.has_dual_cvtc and fam.key == "exhaust_cvtc_target":
            cvtc.append(fam)
        elif profile.ignition_state_storage is not None and fam.key in MS_IGN_STATE_FAMILY_KEYS:
            ign_state.append(fam)
        else:
            primary.append(fam)

    sections: list[MapSlotSection] = []
    for section_id, unit_key, bucket in (
        ("MS_SLOTS", "ms_slots", primary),
        ("MS_SLOTS_ALT", "ms_slots_alt", alt),
        ("MS_SLOTS_CVTC", "ms_slots_cvtc", cvtc),
        ("MS_SLOTS_IGN_STATE", "ms_slots_ign_state", ign_state),
    ):
        if not bucket:
            continue
        base = min(min(fam.copies) for fam in bucket)
        end = max(max(fam.copies) + fam.byte_length for fam in bucket)
        sections.append(
            MapSlotSection(
                section_id=section_id,
                unit_key=unit_key,
                canonical_base=base,
                size=end - base,
                families=tuple(bucket),
            )
        )
    return tuple(sections)


def _vbat_min_imm(raw: int) -> int:
    return raw - 0x100 if raw >= 0x80 else raw


def _pointer_symbols_for_family(
    family_key: str,
    profile: rom_address_profiles.AddressProfile,
) -> tuple[str, ...]:
    if family_key == "exhaust_cvtc_target":
        return ("MS_SECONDARY_CVTC_PTRS",) if profile.has_dual_cvtc else ("MS_CVTC_PTRS",)
    if family_key == "cold_idle_ignition_timing":
        return (
            ("MS_COLD_IDLE_IGNITION_PTRS", "MS_COLD_IDLE_POOL_2_PTRS")
            if profile.is_vq37
            else ("MS_COLD_IDLE_IGNITION_PTRS",)
        )
    mapping: dict[str, tuple[str, ...]] = {
        "over_run_fuel_hold": ("MS_OVERRUN_HOLD_PTRS",),
        "over_run_fuel_cut": ("MS_OVERRUN_CUT_PTRS",),
        "over_run_fuel_restore": ("MS_OVERRUN_RESTORE_PTRS",),
        "over_run_fuel_intermediate_restore": ("MS_OVERRUN_INTERMEDIATE_RESTORE_PTRS",),
        "high_octane_timing_state": ("MS_IGNITION_PRIMARY_PTRS",),
        "ignition_surface_hot": ("MS_IGNITION_PRIMARY_PTRS",),
        "high_detonation_timing_state": ("MS_IGNITION_SECONDARY_PTRS",),
        "ignition_surface_cold": ("MS_IGNITION_SECONDARY_PTRS",),
        "fuel_compensation_main": ("MS_FUEL_COMP_PTRS",),
        "fuel_compensation_main_default": ("MS_FUEL_COMP_PTRS",),
        "idle_ignition_timing": ("MS_IDLE_IGNITION_PTRS",),
        "idle_ignition_timing_default": ("MS_IDLE_IGNITION_PTRS",),
        "rev_limit_throttle_cut": ("MS_THROTTLE_PTRS",),
        "rev_limit_fuel_cut": ("MS_FUEL_CUT_PTRS",),
        "intake_cvtc_target": ("MS_CVTC_PTRS",),
        "fuel_compensation_main_alternate": ("MS_FUEL_COMP_ALT_PTRS",),
        "idle_ignition_timing_alternate": ("MS_WARM_IDLE_POOL_2_PTRS",),
        "rev_limit_fuel_cut_caps": ("MS_VQ37_FUEL_CAP_PTRS",),
        "rev_limit_fuel_cut_curves": ("MS_VQ37_FUEL_CURVE_PTRS",),
        "ignition_surface_state_3": ("MS_IGNITION_STATE_3_PTRS",),
        "ignition_surface_state_4": ("MS_IGNITION_STATE_4_PTRS",),
        "ignition_surface_state_5": ("MS_IGNITION_STATE_5_PTRS",),
        "ignition_surface_state_6_7": ("MS_IGNITION_STATE_6_7_PTRS",),
    }
    return mapping[family_key]


def _ms_unit_group(
    group_name: str,
    unit_key: str,
    size: int,
    *,
    section_id: str | None = None,
    is_data: bool = False,
) -> AtomicGroup:
    return AtomicGroup(
        group_name,
        units=(
            AllocationUnit(
                unit_key,
                size=size,
                align=4,
                feature="map_switching",
                section_id=section_id,
                is_data=is_data,
            ),
        ),
        align=4,
        feature="map_switching",
    )


def _build_flash_groups(
    profile: rom_address_profiles.AddressProfile,
    slot_sections: tuple[MapSlotSection, ...],
    family_count: int,
) -> tuple[tuple[AtomicGroup, ...], tuple[AtomicGroup, ...]]:
    groups: list[AtomicGroup] = [
        _ms_unit_group(
            f"ms.{sec.unit_key}", sec.unit_key, sec.size, section_id=sec.section_id, is_data=True
        )
        for sec in slot_sections
    ]
    groups.extend(
        (
            _ms_unit_group("ms.ptr_tables", "ms_ptr_tables", family_count * 20, is_data=True),
            AtomicGroup(
                "ms.adapters",
                units=(
                    AllocationUnit(
                        "adapter_select_helper", size=0x30, align=4, feature="map_switching"
                    ),
                    AllocationUnit("lookup_adapters", size=0x100, align=4, feature="map_switching"),
                    AllocationUnit(
                        "full_dfco_adapter", size=0x60, align=4, feature="map_switching"
                    ),
                ),
                align=4,
                max_span=SH2E_SHORT_BRANCH_MAX,
                feature="map_switching",
            ),
            AtomicGroup(
                "ms.cruise_free",
                units=(
                    AllocationUnit(
                        "ms_cfg",
                        size=0x20,
                        align=4,
                        offset_in_group=0x000,
                        feature="map_switching",
                        section_id="MS_CFG",
                        is_data=True,
                    ),
                    AllocationUnit(
                        "cruise_free_selector",
                        size=0x3C0,
                        align=4,
                        offset_in_group=0x020,
                        feature="map_switching",
                    ),
                    AllocationUnit(
                        "cruise_free_feedback",
                        size=0x240,
                        align=4,
                        offset_in_group=0x3E0,
                        feature="map_switching",
                    ),
                    AllocationUnit(
                        "cruise_free_menu",
                        size=0x1E0,
                        align=4,
                        offset_in_group=0x620,
                        feature="map_switching",
                    ),
                ),
                align=4,
                max_span=SH2E_SHORT_BRANCH_MAX,
                feature="map_switching",
                prefer_code_region=True,
            ),
            _ms_unit_group("ms.selector_host", "selector_host", 0x168),
            _ms_unit_group(
                "ms.limiter_commit", "limiter_commit", 0x80 if profile.is_vq37 else 0x100
            ),
            _ms_unit_group("ms.cruise_feedback_wrapper", "cruise_feedback_wrapper", 0x80),
            _ms_unit_group("ms.cruise_feedback_engine", "cruise_feedback_engine", 0x100),
            _ms_unit_group("ms.idle_ignition_adapter", "idle_ignition_adapter", 0x40),
            _ms_unit_group("ms.startup_wrapper", "startup_wrapper", 0x70),
        )
    )
    if profile.has_dual_cvtc:
        groups.append(_ms_unit_group("ms.secondary_cvtc_adapter", "secondary_cvtc_adapter", 0x40))
    if profile.ignition_state_storage is not None:
        groups.append(_ms_unit_group("ms.ignition_state_adapter", "ignition_state_adapter", 0x80))

    mspe_flash = (
        AtomicGroup(
            "ms.eeprom",
            units=(
                AllocationUnit(
                    "ms_pe",
                    size=0x10,
                    align=4,
                    offset_in_group=0x000,
                    feature="map_switching",
                    section_id="MS_PE",
                    is_data=True,
                ),
                AllocationUnit(
                    "eeprom_persistence",
                    size=0x7F0,
                    align=4,
                    offset_in_group=0x010,
                    feature="map_switching",
                ),
            ),
            align=4,
            feature="map_switching",
            prefer_code_region=True,
        ),
    )
    return tuple(groups), mspe_flash


def _build_ram_groups(
    profile: rom_address_profiles.AddressProfile,
) -> tuple[tuple[AtomicGroup, ...], tuple[AtomicGroup, ...]]:
    shadow_specs = (
        (("ms_fuel_cut_shadow", 0x24, 0x10), ("ms_throttle_shadow", 0x04, 0x38))
        if profile.is_vq37
        else (("ms_fuel_cut_shadow", 0x0C, 0x10), ("ms_throttle_shadow", 0x1C, 0x20))
    )
    core_units = (
        AllocationUnit("ms_selector", size=0x08, offset_in_group=0x00, feature="map_switching"),
        *(
            AllocationUnit(key, size=sz, offset_in_group=off, feature="map_switching")
            for key, sz, off in shadow_specs
        ),
    )
    ms_ram = (
        AtomicGroup("ms.core_ram", units=core_units, align=4, feature="map_switching"),
        _ms_unit_group("ms.cf_ram", "cf_ram", 0x20),
    )
    mspe_ram = (_ms_unit_group("ms.ee_ram", "ee_ram", 0x40),)
    return ms_ram, mspe_ram


def _build_templates(
    profile: rom_address_profiles.AddressProfile,
) -> tuple[TemplateUnitSpec, ...]:
    entries: list[tuple[str, str, bool]] = [
        ("adapter_select_helper", "map-switching-adapter-helper.s", False),
        (
            "lookup_adapters",
            "map-switching-vq37-adapters.s" if profile.is_vq37 else "map-switching-adapters.s",
            False,
        ),
        ("full_dfco_adapter", "map-switching-full-dfco-adapter.s", False),
        ("idle_ignition_adapter", "map-switching-idle-ignition-adapter.s", False),
        ("selector_host", "map-switching-selector-host.s", False),
        (
            "limiter_commit",
            "map-switching-vq37-limiter-commit.s"
            if profile.is_vq37
            else "map-switching-limiter-commit.s",
            False,
        ),
        ("cruise_feedback_wrapper", "map-switching-feedback-wrapper.s", False),
        ("cruise_feedback_engine", "map-switching-feedback-engine.s", False),
        ("startup_wrapper", "map-switching-startup-wrapper.s", False),
        ("cruise_free_selector", "map-switching-cruise-free.s", False),
        ("cruise_free_feedback", "map-switching-cruise-free-feedback.s", False),
        ("cruise_free_menu", "map-switching-cruise-free-menu.s", False),
        ("eeprom_persistence", "map-switching-eeprom.s", True),
    ]
    if profile.has_dual_cvtc:
        entries.append(("secondary_cvtc_adapter", "map-switching-secondary-cvtc-adapter.s", False))
    if profile.ignition_state_storage is not None:
        entries.append(("ignition_state_adapter", "map-switching-ignition-state-adapter.s", False))
    return tuple(
        TemplateUnitSpec(unit_key, "map_switching", src, only_when_mspe=only_mspe)
        for unit_key, src, only_mspe in entries
    )


def _static_hook_target(
    hook_key: str,
    profile: rom_address_profiles.AddressProfile,
) -> tuple[str, int, str, bool]:
    exact_targets: dict[str, tuple[str, int, str, bool]] = {
        "overrun_cut_lookup": ("full_dfco_adapter", 0x00, "flash", False),
        "overrun_restore_lookup": ("full_dfco_adapter", 0x00, "flash", False),
        "exhaust_cvtc_target_lookup": (
            ("secondary_cvtc_adapter", 0x00, "flash", False)
            if profile.has_dual_cvtc
            else ("lookup_adapters", 0xC0, "flash", False)
        ),
        "intake_cvtc_target_lookup": ("lookup_adapters", 0xC0, "flash", False),
        "idle_ignition_lookup": ("idle_ignition_adapter", 0x00, "flash", False),
        "idle_ignition_lookup_pool_1": ("idle_ignition_adapter", 0x00, "flash", False),
        "idle_ignition_lookup_pool_2": ("lookup_adapters", 0xC0, "flash", False),
        "ignition_state_lookup": ("ignition_state_adapter", 0x00, "flash", False),
        "ignition_state_lookup_earlier": ("ignition_state_adapter", 0x00, "flash", False),
        "stationary_rx_dispatch": ("cruise_free_selector", 0x20, "flash", False),
        "eeprom_periodic_task": ("eeprom_persistence", 0x190, "flash", True),
        "rev_fuel_cut_base": ("ms_fuel_cut_shadow", 0x00, "ram", False),
        "rev_throttle_cluster_base": ("ms_throttle_shadow", 0x00, "ram", False),
        "rev_throttle_scalar_base": (
            "ms_throttle_shadow",
            0x00 if profile.is_vq37 else 0x08,
            "ram",
            False,
        ),
        "rev_fuel_cut_caps_base": ("ms_fuel_cut_shadow", 0x00, "ram", False),
        "rev_fuel_cut_release_cap_base": ("ms_fuel_cut_shadow", 0x02, "ram", False),
        "rev_fuel_cut_curves_base": ("ms_fuel_cut_shadow", 0x04, "ram", False),
        "rev_fuel_cut_activation_curve_base": ("ms_fuel_cut_shadow", 0x04, "ram", False),
        "rev_fuel_cut_release_curve_base": ("ms_fuel_cut_shadow", 0x14, "ram", False),
    }
    if hook_key in exact_targets:
        return exact_targets[hook_key]
    if hook_key.startswith("ignition_lookup_"):
        return ("lookup_adapters", 0x40, "flash", False)
    if hook_key.startswith("fuel_compensation_lookup_"):
        return ("lookup_adapters", 0x80, "flash", False)
    raise ValueError(f"{profile.layout_id}: unhandled map_switching hook key {hook_key!r}")


def _build_base_symbols(
    profile: rom_address_profiles.AddressProfile,
) -> tuple[dict[str, int], dict[str, int]]:
    cf = profile.cruise_free
    ee = profile.eeprom_persistence
    if cf is None or ee is None:
        raise ValueError(f"{profile.rom}: missing cruise_free or eeprom_persistence profile")
    sym = profile.map_symbol_by_key
    hooks = profile.map_hook_by_key
    fam = profile.map_family_by_key
    vq37 = profile.is_vq37
    single_exhaust = profile.cvtc_model == "single_exhaust"
    ascd_mask = 1 << runtime_bindings.layout(profile.layout_id)["ascd_main_bit"]

    base_symbols: dict[str, int] = {
        "MS_BUTTON_STATE": sym["button_state"],
        "MS_ASCD_STATUS": sym["ascd_state"],
        "MS_ASCD_MAIN_MASK": ascd_mask,
        "MS_LIMITER_THROTTLE_UNALIGNED": 1 if profile.throttle_container_unaligned else 0,
        "MS_STARTUP_WARM_PR": ee.startup_warm_return_pc,
        "MS_STARTUP_COLD_PR": ee.startup_cold_return_pc,
        "MS_OVERRUN_HOLD_BASE": fam["over_run_fuel_hold"],
        "MS_OVERRUN_CUT_BASE": fam["over_run_fuel_cut"],
        "MS_OVERRUN_RESTORE_BASE": fam["over_run_fuel_restore"],
        "MS_OVERRUN_INTERMEDIATE_RESTORE_BASE": fam["over_run_fuel_intermediate_restore"],
        "MS_IGNITION_PRIMARY_BASE": fam[
            "ignition_surface_hot" if vq37 else "high_octane_timing_state"
        ],
        "MS_IGNITION_SECONDARY_BASE": fam[
            "ignition_surface_cold" if vq37 else "high_detonation_timing_state"
        ],
        "MS_FUEL_COMP_BASE": fam[
            "fuel_compensation_main_default" if vq37 else "fuel_compensation_main"
        ],
        "MS_COLD_IDLE_IGNITION_BASE": fam["cold_idle_ignition_timing"],
        "MS_IDLE_IGNITION_BASE": fam[
            "idle_ignition_timing_default" if vq37 else "idle_ignition_timing"
        ],
        "MS_FEEDBACK_MIL_BYTE": sym["mil_byte_address"],
        "MS_FEEDBACK_MIL_MASK": cf.mil_mask,
        "MS_FEEDBACK_PRESERVE_STOCK_MIL": 1 if profile.ms_feedback_preserve_stock_mil else 0,
        "CF_RPM_COARSE_16BIT": 1 if profile.cf_rpm_coarse_16bit else 0,
        "CF_STOCK_RX_DISPATCH": hooks["stationary_rx_dispatch"].stock,
        "CF_PORT_STATE": sym["port_state_address"],
        "CF_PORT_READY_MASK": cf.port_ready_mask,
        "CF_HCAN1_STATE": sym["hcan1_state_address"],
        "CF_HCAN1_INIT_MASK": cf.hcan1_init_mask,
        "CF_RX_STATE": sym["rx_state_address"],
        "CF_RX_NEW_FRAME_MASK": cf.rx_new_frame_mask,
        "CF_RX_RAW_SPEED": sym["rx_raw_speed_address"],
        "CF_DIAG_STATUS": sym["diagnostic_state"],
        "CF_RPM_FINE": sym["rpm_fine_address"],
        "CF_RPM_COARSE": sym["rpm_coarse_address"],
        "CF_BRAKE_BYTE": sym["brake_address"],
        "CF_BRAKE_MASK": cf.brake_mask,
        "CF_APP1_ADDR": sym["app1_address"],
        "CF_APP2_ADDR": sym["app2_address"],
        "CF_TACH_180_PAYLOAD": sym["tach_180_payload_address"],
        "CF_TACH_1F9_PAYLOAD": sym["tach_1f9_payload_address"],
        "EE_PAGE_A": ee.page_a_address,
        "EE_PAGE_B": ee.page_b_address,
        "EE_SCI2_ACQUIRE": sym["stock_sci2_acquire"],
        "EE_SCI2_RELEASE": sym["stock_sci2_release"],
        "EE_STOCK_SCHED": hooks["eeprom_periodic_task"].stock,
        "EE_STOCK_BUSY": sym["stock_busy_address"],
        "EE_PLDR_ADDR": sym["pldr_address"],
        "EE_PLDR_IG_MASK": ee.pldr_ig_mask,
        "EE_PORT_STATE_ADDR": sym["port_state_address"],
        "EE_IG_ON_MASK": ee.ig_on_mask,
        "EE_START_MASK": ee.start_mask,
        "EE_SHUTDOWN_REQ_ADDR": sym["eeprom_shutdown_req_address"],
        "EE_SHUTDOWN_REQ_MASK": ee.shutdown_req_mask,
        "EE_SHUTDOWN_STATE_ADDR": sym["eeprom_shutdown_state_address"],
        "EE_REINIT_MODE_ADDR": sym["eeprom_reinit_mode_address"],
        "EE_VBAT_ADDR": sym["vbat_address"],
        "EE_VBAT_MIN_IMM": _vbat_min_imm(ee.vbat_min_raw),
        "EE_PCDR_ADDR": sym["pcdr_address"],
        "EE_PCDR_CS_MASK": ee.pcdr_cs_mask,
        "EE_CS_CLEAR_MASK": (~ee.pcdr_cs_mask) & 0xFFFF,
        "EE_SCI2_BASE": sym["sci2_base_address"],
    }
    mscf_stock_targets: dict[str, int] = {
        "MS_OVERRUN_TARGET_INTERP": sym["dfco_lookup"],
        "MS_FULL_DFCO_TARGET_INTERP": sym["dfco_lookup"],
        "MS_IGNITION_TARGET_INTERP": sym["ignition_lookup"],
        "MS_FUEL_COMP_TARGET_INTERP": sym["fuel_compensation_lookup"],
        "MS_IDLE_IGNITION_TARGET_INTERP": sym["idle_ignition_lookup"],
    }

    if single_exhaust:
        base_symbols.update(
            {
                "MS_CVTC_BASE": fam["exhaust_cvtc_target"],
                "MS_FUEL_CUT_STOCK_TAIL": fam["rev_limit_fuel_cut"] + 8,
                "MS_THROTTLE_STOCK_CLUSTER": hooks["rev_throttle_cluster_base"].stock,
                "MS_THROTTLE_RUNTIME_SCALAR": sym["throttle_runtime"],
            }
        )
        mscf_stock_targets["MS_CVTC_TARGET_INTERP"] = sym["exhaust_lookup"]
    elif profile.has_dual_cvtc:
        base_symbols.update(
            {
                "MS_CVTC_BASE": fam["intake_cvtc_target"],
                "MS_SECONDARY_CVTC_BASE": fam["exhaust_cvtc_target"],
                "MS_FUEL_CUT_STOCK_TAIL": fam["rev_limit_fuel_cut"] + 8,
                "MS_THROTTLE_STOCK_CLUSTER": hooks["rev_throttle_cluster_base"].stock,
                "MS_THROTTLE_RUNTIME_SCALAR": sym["throttle_runtime"],
            }
        )
        mscf_stock_targets["MS_CVTC_TARGET_INTERP"] = hooks["intake_cvtc_target_lookup"].stock
        mscf_stock_targets["MS_SECONDARY_CVTC_TARGET_INTERP"] = sym["exhaust_lookup"]
    else:
        base_symbols.update(
            {
                "MS_FUEL_COMP_ALT_BASE": fam["fuel_compensation_main_alternate"],
                "MS_COLD_IDLE_POOL_2_BASE": fam["cold_idle_ignition_timing"],
                "MS_WARM_IDLE_POOL_2_BASE": fam["idle_ignition_timing_alternate"],
            }
        )
        mscf_stock_targets["MS_IDLE_POOL_2_TARGET_INTERP"] = hooks[
            "idle_ignition_lookup_pool_2"
        ].stock
        if profile.ignition_state_storage is not None:
            base_symbols.update(
                {
                    "MS_IGNITION_STATE_3_BASE": fam["ignition_surface_state_3"],
                    "MS_IGNITION_STATE_4_BASE": fam["ignition_surface_state_4"],
                    "MS_IGNITION_STATE_5_BASE": fam["ignition_surface_state_5"],
                    "MS_IGNITION_STATE_6_7_BASE": fam["ignition_surface_state_6_7"],
                }
            )
            mscf_stock_targets["MS_IGNITION_STATE_TARGET_INTERP"] = hooks[
                "ignition_state_lookup"
            ].stock
    return base_symbols, mscf_stock_targets


def _build_unit_symbol_aliases(
    profile: rom_address_profiles.AddressProfile,
) -> dict[str, tuple[str, int, str]]:
    aliases: dict[str, tuple[str, int, str]] = {
        "MS_ADAPTER_HELPER_ORG": ("adapter_select_helper", 0x00, "flash"),
        "MS_OVERRUN_ADAPTER_ORG": ("lookup_adapters", 0x00, "flash"),
        "MS_IGNITION_ADAPTER_ORG": ("lookup_adapters", 0x40, "flash"),
        "MS_FUEL_COMP_ADAPTER_ORG": ("lookup_adapters", 0x80, "flash"),
        "MS_FULL_DFCO_ADAPTER_ORG": ("full_dfco_adapter", 0x00, "flash"),
        "MS_IDLE_IGNITION_ADAPTER_ORG": ("idle_ignition_adapter", 0x00, "flash"),
        "MS_SELECTOR_HOST_ORG": ("selector_host", 0x00, "flash"),
        "MS_LIMITER_COMMIT_ORG": ("limiter_commit", 0x00, "flash"),
        "MS_FEEDBACK_WRAPPER_ORG": ("cruise_feedback_wrapper", 0x00, "flash"),
        "MS_FEEDBACK_ENGINE_ORG": ("cruise_feedback_engine", 0x00, "flash"),
        "MS_STARTUP_WRAPPER_ORG": ("startup_wrapper", 0x00, "flash"),
        "CF_ROM_BASE": ("ms_cfg", 0x00, "flash"),
        "CF_VALIDATE_CFG": ("ms_cfg", 0x2E8, "flash"),
        "CF_STATIONARY_LIVE": ("ms_cfg", 0x51C, "flash"),
        "CF_ACCEL_PRESSED": ("ms_cfg", 0x55C, "flash"),
        "CF_RAM_BASE": ("cf_ram", 0x00, "ram"),
        "EE_ROM_BASE": ("ms_pe", 0x00, "flash"),
        "EE_RAM_BASE": ("ee_ram", 0x00, "ram"),
        "MS_SELECTOR_STATE": ("ms_selector", 0x00, "ram"),
    }
    if profile.is_vq37:
        aliases.update(
            {
                "MS_IDLE_POOL_2_ADAPTER_ORG": ("lookup_adapters", 0xC0, "flash"),
                "MS_VQ37_FUEL_CAP_SHADOW": ("ms_fuel_cut_shadow", 0x00, "ram"),
                "MS_VQ37_FUEL_CURVE_SHADOW": ("ms_fuel_cut_shadow", 0x04, "ram"),
                "MS_VQ37_THROTTLE_SELECTED_SHADOW": ("ms_throttle_shadow", 0x00, "ram"),
            }
        )
    else:
        aliases.update(
            {
                "MS_CVTC_ADAPTER_ORG": ("lookup_adapters", 0xC0, "flash"),
                "MS_FUEL_CUT_SHADOW": ("ms_fuel_cut_shadow", 0x00, "ram"),
                "MS_THROTTLE_SHADOW": ("ms_throttle_shadow", 0x00, "ram"),
                "MS_THROTTLE_SELECTED_SHADOW": ("ms_throttle_shadow", 0x08, "ram"),
            }
        )
    if profile.has_dual_cvtc:
        aliases["MS_SECONDARY_CVTC_ADAPTER_ORG"] = ("secondary_cvtc_adapter", 0x00, "flash")
    if profile.ignition_state_storage is not None:
        aliases["MS_IGNITION_STATE_ADAPTER_ORG"] = ("ignition_state_adapter", 0x00, "flash")
    return aliases


def build_map_switching_spec_parts(
    profile: rom_address_profiles.AddressProfile,
    target: runtime_targets.RuntimeTarget,
) -> MsSpecParts:
    """Build all Map Switching + MSPE parts for one layout's ``LayoutBuildSpec``."""
    map_layout = target.map_layout
    stock_data = target.stock_image.data
    slot_sections = partition_map_families(map_layout, profile)
    flash_groups, mspe_flash = _build_flash_groups(profile, slot_sections, len(map_layout.families))
    ram_groups, mspe_ram = _build_ram_groups(profile)
    templates = _build_templates(profile)
    base_symbols, mscf_stock_targets = _build_base_symbols(profile)
    aliases = _build_unit_symbol_aliases(profile)

    section_by_family: dict[str, MapSlotSection] = {
        fam.key: sec for sec in slot_sections for fam in sec.families
    }
    map_families: list[MapFamilySlotSpec] = []
    for idx, fam in enumerate(map_layout.families):
        sec = section_by_family[fam.key]
        ptr_off = idx * 20
        for sym_name in _pointer_symbols_for_family(fam.key, profile):
            aliases[sym_name] = ("ms_ptr_tables", ptr_off, "flash")
        if len(fam.copies) != 4:
            raise ValueError(f"{profile.layout_id}.{fam.key}: expected 4 map copies")
        copy_offs = (
            fam.copies[0] - sec.canonical_base,
            fam.copies[1] - sec.canonical_base,
            fam.copies[2] - sec.canonical_base,
            fam.copies[3] - sec.canonical_base,
        )
        map_families.append(
            MapFamilySlotSpec(
                key=fam.key,
                stock_address=fam.canonical_address,
                byte_length=fam.byte_length,
                pointer_unit_key="ms_ptr_tables",
                pointer_offset=ptr_off,
                copy_unit_keys=(sec.unit_key, sec.unit_key, sec.unit_key, sec.unit_key),
                copy_offsets=copy_offs,
                section_id=sec.section_id,
            )
        )

    chain_participants = tuple(
        ChainParticipantSpec(point, "map_switching", u_key, entry_offset=off, next_symbol=nxt)
        for point, u_key, off, nxt in (
            ("startup_initializer", "startup_wrapper", 0x00, "MS_STARTUP_STOCK_INIT"),
            ("selector_host", "selector_host", 0x00, "MS_SELECTOR_HOST_STOCK"),
            (
                "feedback_serializer",
                "cruise_feedback_wrapper",
                0x00,
                "MS_FEEDBACK_STOCK_SERIALIZER",
            ),
            ("tach_180", "cruise_free_feedback", 0xC0, "CF_STOCK_TACH_180"),
            ("tach_1f9", "cruise_free_feedback", 0xE0, "CF_STOCK_TACH_1F9"),
        )
    )

    static_hooks: list[StaticHookSpec] = []
    for hook in profile.map_hooks:
        if hook.key in MS_CHAIN_HOOK_KEYS:
            continue
        u_key, u_off, u_space, only_mspe = _static_hook_target(hook.key, profile)
        static_hooks.append(
            StaticHookSpec(
                key=hook.key,
                feature="map_switching",
                address=hook.address,
                stock_bytes=bytes(stock_data[hook.address : hook.address + 4]),
                target_unit_key=u_key,
                target_offset=u_off,
                target_space=u_space,
                only_when_mspe=only_mspe,
            )
        )

    data_sections: list[DataSectionSpec] = [
        DataSectionSpec(sec.section_id, "map_switching", sec.unit_key, preservable=True)
        for sec in slot_sections
    ]
    data_sections.extend(
        (
            DataSectionSpec(
                "MS_CFG",
                "map_switching",
                "ms_cfg",
                default_bytes=map_switching_cruise_free.CruiseFreeConfig().to_bytes(),
                preservable=True,
            ),
            DataSectionSpec(
                "MS_PE",
                "map_switching",
                "ms_pe",
                default_bytes=map_switching_eeprom.EepromPersistenceConfig().to_bytes(),
                preservable=True,
                only_when_mspe=True,
            ),
        )
    )

    lt_targets = (
        dict(_LT_7MFK_MSCF_TARGETS)
        if profile.is_canonical_7mfk
        else dict(_LT_1ME3B_MSCF_TARGETS)
        if profile.layout_id == "1me3b"
        else {}
    )
    return MsSpecParts(
        flash_groups=flash_groups,
        ram_groups=ram_groups,
        mspe_flash_groups=mspe_flash,
        mspe_ram_groups=mspe_ram,
        templates=templates,
        chain_participants=chain_participants,
        static_hooks=tuple(static_hooks),
        data_sections=tuple(data_sections),
        map_families=tuple(map_families),
        unit_symbol_aliases=aliases,
        base_symbols=base_symbols,
        mscf_stock_targets=mscf_stock_targets,
        mscf_lt_target_offsets=lt_targets,
        hook_addresses=tuple(hook.address for hook in profile.map_hooks),
    )
