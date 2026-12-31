"""Launch Control and Rotational Idle parts for ``patches.layout_build_spec``."""

from __future__ import annotations

from typing import TYPE_CHECKING

from patches import _target_symbols_features
from patches._layout_build_spec_can_lt import FeatureSpecParts, _code_group, _data_group
from patches.launch_control import launch_control, launch_control_compose
from patches.rotational_idle import rotational_idle
from tools.rom_builder import (
    SH2E_SHORT_BRANCH_MAX,
    AllocationUnit,
    AtomicGroup,
    BuildPlan,
    ChainParticipantSpec,
    ConditionalUnitMinSize,
    DataSectionSpec,
    PreservedPatchState,
    StaticHookSpec,
    TemplateUnitSpec,
)

if TYPE_CHECKING:
    from patches import rom_address_profiles, runtime_targets

_LC_CHAIN_KEYS = frozenset(
    {
        "displaced_periodic_task",
        "selector_arbitration",
        "startup_state_clear",
        "primary_ignition_command",
        "feedback_arbitration",
        "tach_180_override",
        "tach_1f9_override",
    }
)
_RI_CHAIN_KEYS = frozenset(
    {
        "startup_state_clear",
        "displaced_periodic_task",
        "primary_ignition_command",
        "feedback_arbitration",
    }
)


def _write_lc_efficiency(
    buf: bytearray,
    base_image: bytes,
    plan: BuildPlan,
    _preserved: PreservedPatchState | None,
) -> None:
    eff_bytes = launch_control_compose.efficiency_table(base_image).to_bytes()
    placed = plan.flash_plan.placements["lc_eff"]
    buf[placed.start : placed.end] = eff_bytes


def build_launch_control_parts(
    profile: rom_address_profiles.AddressProfile,
    target: runtime_targets.RuntimeTarget,
) -> FeatureSpecParts:
    """Build Launch Control (LCCF v1) groups, hooks, DIDs, templates, and E-table writer."""
    lc_layout = target.launch_control_layout
    if lc_layout is None:
        raise ValueError(f"{target.rom}: launch_control_layout is None")
    stock_data = target.stock_image.data

    flash_groups = (
        _data_group(
            "lc.cfg",
            "lc_cfg",
            lc_layout.configuration.size,
            "launch_control",
            section_id="LC_CFG",
        ),
        _data_group("lc.eff", "lc_eff", lc_layout.efficiency.size, "launch_control"),
        AtomicGroup(
            "lc.spark",
            units=(
                AllocationUnit("lc_spark_cut", size=0x1A0, align=4, feature="launch_control"),
                AllocationUnit("lc_spark_events", size=0xC0, align=4, feature="launch_control"),
            ),
            align=4,
            max_span=SH2E_SHORT_BRANCH_MAX,
            feature="launch_control",
        ),
        _code_group("lc.wrappers", "lc_wrappers", 0x9C, "launch_control"),
        _code_group("lc.ignition_adapter", "lc_ignition_adapter", 0xC0, "launch_control"),
        _code_group("lc.speed_controller", "lc_speed_controller", 0x120, "launch_control"),
        _code_group("lc.feedback_arbiter", "lc_feedback_arbiter", 0xA0, "launch_control"),
        _code_group("lc.rpm", "lc_rpm", 0x100, "launch_control"),
        _code_group("lc.actuation", "lc_actuation", 0x180, "launch_control"),
        _code_group("lc.live_adjust", "lc_live_adjust", 0x200, "launch_control"),
        _code_group("lc.validator", "lc_validator", 0x200, "launch_control"),
        _code_group("lc.engine", "lc_engine", 0x700, "launch_control"),
        _code_group("lc.state_check", "lc_state_check", 0x2C0, "launch_control"),
        _code_group("lc.tach_wrappers", "lc_tach_wrappers", 0x100, "launch_control"),
    )
    ram_groups = (
        _code_group("lc.base_ram", "lc_base_ram", 0x2C, "launch_control"),
        AtomicGroup(
            "lc.ext_ram",
            units=(
                AllocationUnit(
                    "lc_ext_ram", size=0x20, offset_in_group=0x00, feature="launch_control"
                ),
                AllocationUnit(
                    "lc_live_adj_ram", size=0x20, offset_in_group=0x20, feature="launch_control"
                ),
            ),
            align=4,
            feature="launch_control",
        ),
    )
    templates = (
        TemplateUnitSpec("lc_wrappers", "launch_control", "launch-control-wrappers.s"),
        TemplateUnitSpec(
            "lc_ignition_adapter", "launch_control", "launch-control-ignition-adapter.s"
        ),
        TemplateUnitSpec(
            "lc_speed_controller", "launch_control", "launch-control-speed-controller.s"
        ),
        TemplateUnitSpec("lc_feedback_arbiter", "launch_control", "launch-control-feedback.s"),
        TemplateUnitSpec("lc_spark_cut", "launch_control", "launch-control-spark-cut.s"),
        TemplateUnitSpec("lc_spark_events", "launch_control", "launch-control-spark-events.s"),
        TemplateUnitSpec("lc_rpm", "launch_control", "launch-control-rpm.s"),
        TemplateUnitSpec("lc_actuation", "launch_control", "launch-control-actuation.s"),
        TemplateUnitSpec("lc_live_adjust", "launch_control", "launch-control-live-adjust.s"),
        TemplateUnitSpec("lc_validator", "launch_control", "launch-control-validator.s"),
        TemplateUnitSpec("lc_engine", "launch_control", "launch-control-engine.s"),
        TemplateUnitSpec("lc_state_check", "launch_control", "launch-control-state-check.s"),
        TemplateUnitSpec("lc_tach_wrappers", "launch_control", "launch-control-tach.s"),
    )
    chain_participants = (
        ChainParticipantSpec("periodic_10ms", "launch_control", "lc_wrappers", entry_offset=0x00),
        ChainParticipantSpec("selector_host", "launch_control", "lc_wrappers", entry_offset=0x20),
        ChainParticipantSpec(
            "startup_initializer", "launch_control", "lc_wrappers", entry_offset=0x40
        ),
        ChainParticipantSpec(
            "ignition_command", "launch_control", "lc_ignition_adapter", entry_offset=0x00
        ),
        ChainParticipantSpec(
            "feedback_serializer", "launch_control", "lc_feedback_arbiter", entry_offset=0x00
        ),
        ChainParticipantSpec("tach_180", "launch_control", "lc_tach_wrappers", entry_offset=0x00),
        ChainParticipantSpec("tach_1f9", "launch_control", "lc_tach_wrappers", entry_offset=0x20),
    )

    static_hooks: list[StaticHookSpec] = []
    for hook in lc_layout.hooks:
        if hook.key in _LC_CHAIN_KEYS:
            continue
        if hook.key != "dwell_arming_divider":
            raise ValueError(f"unhandled launch_control hook {hook.key!r}")
        static_hooks.append(
            StaticHookSpec(
                key=hook.key,
                feature="launch_control",
                address=hook.address,
                stock_bytes=bytes(stock_data[hook.address : hook.address + 4]),
                target_unit_key="lc_spark_cut",
                target_offset=0x40,
                target_space="flash",
            )
        )
    lc_ram_base = lc_layout.ram.base_state.start
    static_hooks.extend(
        StaticHookSpec(
            key=f"did_{diag.did:04x}_{diag.name}",
            feature="launch_control",
            address=diag.pointer_address,
            stock_bytes=bytes(stock_data[diag.pointer_address : diag.pointer_address + 4]),
            target_unit_key="lc_base_ram",
            target_offset=diag.target - lc_ram_base,
            target_space="ram",
        )
        for diag in lc_layout.diagnostics
    )

    aliases: dict[str, tuple[str, int, str]] = {
        "LC_WRAPPERS_ORG": ("lc_wrappers", 0x00, "flash"),
        "LC_SELECTOR_ARBITER_ORG": ("lc_wrappers", 0x20, "flash"),
        "LC_STARTUP_WRAPPER_ORG": ("lc_wrappers", 0x40, "flash"),
        "LC_IGNITION_ADAPTER_ORG": ("lc_ignition_adapter", 0x00, "flash"),
        "LC_SPEED_CONTROLLER_ORG": ("lc_speed_controller", 0x00, "flash"),
        "LC_FEEDBACK_ARBITER_ORG": ("lc_feedback_arbiter", 0x00, "flash"),
        "LC_SPARK_CUT_ORG": ("lc_spark_cut", 0x00, "flash"),
        "LC_SPARK_CUT_ENTRY_ORG": ("lc_spark_cut", 0x40, "flash"),
        "LC_SPARK_EVENTS_ORG": ("lc_spark_events", 0x00, "flash"),
        "LC_RPM_ORG": ("lc_rpm", 0x00, "flash"),
        "LC_ACTUATION_ORG": ("lc_actuation", 0x00, "flash"),
        "LC_IGN_PUBLISHER_ORG": ("lc_actuation", 0x40, "flash"),
        "LC_ACTUATION_ENTRY_ORG": ("lc_actuation", 0x80, "flash"),
        "LC_Q_ENTRY_ORG": ("lc_actuation", 0x130, "flash"),
        "LC_LIVE_ADJUST_ORG": ("lc_live_adjust", 0x00, "flash"),
        "LC_VALIDATOR_ORG": ("lc_validator", 0x00, "flash"),
        "LC_ENGINE_ORG": ("lc_engine", 0x00, "flash"),
        "LC_STATE_CHECK_ORG": ("lc_state_check", 0x00, "flash"),
        "LC_LOAD_VIEWS_ORG": ("lc_state_check", 0x200, "flash"),
        "LC_COMMIT_VIEWS_ORG": ("lc_state_check", 0x210, "flash"),
        "LC_BYTE_LIMITS_ORG": ("lc_state_check", 0x2A0, "flash"),
        "LC_TACH_180_ORG": ("lc_tach_wrappers", 0x00, "flash"),
        "LC_TACH_1F9_ORG": ("lc_tach_wrappers", 0x20, "flash"),
        "LC_TACH_APPLY_ORG": ("lc_tach_wrappers", 0x40, "flash"),
        "LC_CFG_ADDR": ("lc_cfg", 0x00, "flash"),
        "LC_EFF_ADDR": ("lc_eff", 0x00, "flash"),
        "LC_BASE_RAM": ("lc_base_ram", 0x00, "ram"),
        "LC_EXT_RAM": ("lc_ext_ram", 0x00, "ram"),
        "LC_ADJ_RAM": ("lc_live_adj_ram", 0x00, "ram"),
    }
    data_sections = (
        DataSectionSpec(
            "LC_CFG",
            "launch_control",
            "lc_cfg",
            default_bytes=launch_control.Calibration().to_bytes(),
            preservable=True,
        ),
    )
    hook_addrs = (
        *(h.address for h in lc_layout.hooks),
        *(d.pointer_address for d in lc_layout.diagnostics),
    )
    return FeatureSpecParts(
        feature="launch_control",
        flash_groups=flash_groups,
        ram_groups=ram_groups,
        templates=templates,
        chain_participants=chain_participants,
        static_hooks=tuple(static_hooks),
        data_sections=data_sections,
        unit_symbol_aliases=aliases,
        base_symbols=_target_symbols_features.launch_control_stock_symbols(profile),
        hook_addresses=hook_addrs,
        custom_writer=_write_lc_efficiency,
    )


def build_rotational_idle_parts(
    profile: rom_address_profiles.AddressProfile,
    target: runtime_targets.RuntimeTarget,
) -> FeatureSpecParts:
    """Build Rotational Idle (RICF v2) groups, hooks, DIDs, and templates."""
    ri_layout = target.rotational_idle_layout
    if ri_layout is None:
        raise ValueError(f"{target.rom}: rotational_idle_layout is None")
    stock_data = target.stock_image.data

    flash_groups = (
        _data_group(
            "ri.cfg",
            "ri_cfg",
            ri_layout.configuration.size,
            "rotational_idle",
            section_id="RI_CFG",
        ),
        _code_group("ri.isc_freeze", "ri_isc_freeze", 0xC0, "rotational_idle"),
        _code_group("ri.wrappers", "ri_wrappers", 0x140, "rotational_idle"),
        _code_group("ri.ignition_feedback", "ri_ignition_feedback", 0x100, "rotational_idle"),
        _code_group("ri.injector_cut", "ri_injector_cut", 0x1A0, "rotational_idle"),
        _code_group("ri.engine", "ri_engine", 0x820, "rotational_idle"),
    )
    ram_groups = (_code_group("ri.ram", "ri_state_ram", 0x40, "rotational_idle"),)
    templates = (
        TemplateUnitSpec("ri_isc_freeze", "rotational_idle", "rotational-idle-isc-freeze.s"),
        TemplateUnitSpec("ri_wrappers", "rotational_idle", "rotational-idle-wrappers.s"),
        TemplateUnitSpec(
            "ri_ignition_feedback", "rotational_idle", "rotational-idle-ignition-feedback.s"
        ),
        TemplateUnitSpec("ri_injector_cut", "rotational_idle", "rotational-idle-injector-cut.s"),
        TemplateUnitSpec("ri_engine", "rotational_idle", "rotational-idle-engine.s"),
    )
    chain_participants = (
        ChainParticipantSpec(
            "startup_initializer", "rotational_idle", "ri_wrappers", entry_offset=0x00
        ),
        ChainParticipantSpec("periodic_10ms", "rotational_idle", "ri_wrappers", entry_offset=0x30),
        ChainParticipantSpec(
            "ignition_command", "rotational_idle", "ri_ignition_feedback", entry_offset=0x00
        ),
        ChainParticipantSpec(
            "feedback_serializer", "rotational_idle", "ri_ignition_feedback", entry_offset=0x58
        ),
    )
    ri_hook_targets: dict[str, tuple[str, int]] = {
        "isc_feedback": ("ri_isc_freeze", 0x00),
        "isc_learning": ("ri_isc_freeze", 0x70),
        "idle_air_opening_area": ("ri_wrappers", 0x58),
        "stft_publisher": ("ri_wrappers", 0x98),
        "ltft_learning_permit": ("ri_wrappers", 0xE8),
        "iavl_task": ("ri_wrappers", 0x108),
        "injector_event_callee": ("ri_injector_cut", 0x00),
    }
    static_hooks: list[StaticHookSpec] = []
    for hook in ri_layout.hooks:
        if hook.key in _RI_CHAIN_KEYS:
            continue
        u_key, u_off = ri_hook_targets[hook.key]
        static_hooks.append(
            StaticHookSpec(
                key=hook.key,
                feature="rotational_idle",
                address=hook.address,
                stock_bytes=bytes(stock_data[hook.address : hook.address + 4]),
                target_unit_key=u_key,
                target_offset=u_off,
                target_space="flash",
            )
        )
    ri_ram_base = ri_layout.ram.active.start
    static_hooks.extend(
        StaticHookSpec(
            key=f"did_{diag.did:04x}_{diag.name}",
            feature="rotational_idle",
            address=diag.pointer_address,
            stock_bytes=bytes(stock_data[diag.pointer_address : diag.pointer_address + 4]),
            target_unit_key="ri_state_ram",
            target_offset=diag.target - ri_ram_base,
            target_space="ram",
        )
        for diag in ri_layout.diagnostics
    )
    stat_rx_hook = profile.map_hook_by_key["stationary_rx_dispatch"]
    static_hooks.append(
        StaticHookSpec(
            key="ri_standalone_rx_dispatch",
            feature="rotational_idle",
            address=stat_rx_hook.address,
            stock_bytes=bytes(stock_data[stat_rx_hook.address : stat_rx_hook.address + 4]),
            target_unit_key="ri_wrappers",
            target_offset=0x140,
            target_space="flash",
            only_when_feature_absent="map_switching",
        )
    )

    aliases: dict[str, tuple[str, int, str]] = {
        "RI_CFG_ADDR": ("ri_cfg", 0x00, "flash"),
        "RI_ISC_WRAPPER_ORG": ("ri_isc_freeze", 0x00, "flash"),
        "RI_ISC_LEARN_ORG": ("ri_isc_freeze", 0x70, "flash"),
        "RI_STARTUP_WRAPPER_ORG": ("ri_wrappers", 0x00, "flash"),
        "RI_PERIODIC_WRAPPER_ORG": ("ri_wrappers", 0x30, "flash"),
        "RI_IDLE_AIR_WRAPPER_ORG": ("ri_wrappers", 0x58, "flash"),
        "RI_STFT_WRAPPER_ORG": ("ri_wrappers", 0x98, "flash"),
        "RI_LTFT_WRAPPER_ORG": ("ri_wrappers", 0xE8, "flash"),
        "RI_IAVL_WRAPPER_ORG": ("ri_wrappers", 0x108, "flash"),
        "RI_RX_DISPATCH_WRAPPER_ORG": ("ri_wrappers", 0x140, "flash"),
        "RI_IGNITION_ADAPTER_ORG": ("ri_ignition_feedback", 0x00, "flash"),
        "RI_FEEDBACK_ARBITER_ORG": ("ri_ignition_feedback", 0x58, "flash"),
        "RI_INJECTOR_HOOK_ORG": ("ri_injector_cut", 0x00, "flash"),
        "RI_CYCLE_PATTERNS_ORG": ("ri_injector_cut", 0x180, "flash"),
        "RI_ENGINE_ORG": ("ri_engine", 0x00, "flash"),
        "RI_STATE_RAM": ("ri_state_ram", 0x00, "ram"),
        "RI_CAN_CMD_RAM": ("ri_state_ram", 0x2B, "ram"),
    }
    data_sections = (
        DataSectionSpec(
            "RI_CFG",
            "rotational_idle",
            "ri_cfg",
            default_bytes=rotational_idle.Calibration().to_bytes(),
            preservable=True,
        ),
    )
    hook_addrs = (
        *(h.address for h in ri_layout.hooks),
        *(d.pointer_address for d in ri_layout.diagnostics),
        stat_rx_hook.address,
    )
    return FeatureSpecParts(
        feature="rotational_idle",
        flash_groups=flash_groups,
        ram_groups=ram_groups,
        templates=templates,
        chain_participants=chain_participants,
        static_hooks=tuple(static_hooks),
        data_sections=data_sections,
        unit_symbol_aliases=aliases,
        base_symbols=_target_symbols_features.rotational_idle_stock_symbols(profile),
        hook_addresses=hook_addrs,
        conditional_unit_min_sizes=(
            ConditionalUnitMinSize(
                feature="rotational_idle",
                absent_feature="map_switching",
                unit_key="ri_wrappers",
                min_size=0x200,
            ),
        ),
    )
