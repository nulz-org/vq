"""Archetype SH-2E template matrix for shared patch assembly units.

Declares every shared symbolic ``.s`` unit under ``patches/``, its relative
``.org`` offsets, and the explicit flag matrix covering all ten conditional
assembly ``.if`` switches.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

__all__ = [
    "ARCHETYPE_SPECS",
    "ARCHETYPE_SPEC_BY_SOURCE",
    "CONDITIONAL_FLAGS",
    "ArchetypeSpec",
    "archetype_template_id",
]

CONDITIONAL_FLAGS: tuple[str, ...] = (
    "CAN_COMPLETION_TAIL_CHAIN",
    "CAN_TX_OFF_TABLE_INIT",
    "CF_RPM_COARSE_16BIT",
    "LT_HAS_EARLY_RAM_INIT",
    "LT_HAS_IMP2D_INLINE",
    "LT_STANDALONE_CAN",
    "LT_VQ37_LIMITERS",
    "MS_FEEDBACK_PRESERVE_STOCK_MIL",
    "MS_LIMITER_THROTTLE_UNALIGNED",
    "MS_STARTUP_HAS_CAN_RETURN_PC",
    "MS_STARTUP_HAS_MSPE",
    "MS_STARTUP_USE_COLD_PR",
    "SIBLING_HAS_LAUNCH_CONTROL",
    "SIBLING_HAS_MAP_SWITCHING",
)


@dataclass(frozen=True)
class ArchetypeSpec:
    """Build-time descriptor for one shared symbolic SH-2E assembly template."""

    feature: str
    unit_key: str
    source: str
    org_offsets: tuple[tuple[str, int], ...]
    flag_variants: tuple[tuple[tuple[str, int], ...], ...] = ((),)
    align: int = 4
    fill: int = 0xFF


def archetype_template_id(spec: ArchetypeSpec, flags: Mapping[str, int]) -> str:
    """Return the stable unique template identifier for ``spec`` and ``flags``."""
    base = f"{spec.feature}:{spec.source.removesuffix('.s')}"
    if not flags:
        return base
    suffix = ",".join(f"{name}={flags[name]}" for name in sorted(flags))
    return f"{base}[{suffix}]"


ARCHETYPE_SPECS: tuple[ArchetypeSpec, ...] = (
    ArchetypeSpec(
        feature="map_switching",
        unit_key="adapter_select_helper",
        source="map-switching-adapter-helper.s",
        org_offsets=(
            ("MS_ADAPTER_HELPER_ORG", 0x0),
            ("MS_ADAPTER_HELPER_POOL_ORG", 0x2C),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="lookup_adapters",
        source="map-switching-adapters.s",
        org_offsets=(
            ("MS_OVERRUN_ADAPTER_ORG", 0x0),
            ("MS_OVERRUN_ADAPTER_POOL_ORG", 0x20),
            ("MS_IGNITION_ADAPTER_ORG", 0x40),
            ("MS_IGNITION_ADAPTER_POOL_ORG", 0x60),
            ("MS_FUEL_COMP_ADAPTER_ORG", 0x80),
            ("MS_FUEL_COMP_ADAPTER_POOL_ORG", 0xA0),
            ("MS_CVTC_ADAPTER_ORG", 0xC0),
            ("MS_CVTC_ADAPTER_POOL_ORG", 0xE0),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="lookup_adapters",
        source="map-switching-vq37-adapters.s",
        org_offsets=(
            ("MS_OVERRUN_ADAPTER_ORG", 0x0),
            ("MS_OVERRUN_ADAPTER_POOL_ORG", 0x20),
            ("MS_IGNITION_ADAPTER_ORG", 0x40),
            ("MS_IGNITION_ADAPTER_POOL_ORG", 0x60),
            ("MS_FUEL_COMP_ADAPTER_ORG", 0x80),
            ("MS_IDLE_POOL_2_ADAPTER_ORG", 0xC0),
            ("MS_IDLE_POOL_2_ADAPTER_POOL_ORG", 0xE0),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="full_dfco_adapter",
        source="map-switching-full-dfco-adapter.s",
        org_offsets=(
            ("MS_FULL_DFCO_ADAPTER_ORG", 0x0),
            ("MS_FULL_DFCO_ADAPTER_POOL_ORG", 0x38),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="idle_ignition_adapter",
        source="map-switching-idle-ignition-adapter.s",
        org_offsets=(
            ("MS_IDLE_IGNITION_ADAPTER_ORG", 0x0),
            ("MS_IDLE_IGNITION_ADAPTER_POOL_ORG", 0x24),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="secondary_cvtc_adapter",
        source="map-switching-secondary-cvtc-adapter.s",
        org_offsets=(("MS_SECONDARY_CVTC_ADAPTER_ORG", 0x0),),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="ignition_state_adapter",
        source="map-switching-ignition-state-adapter.s",
        org_offsets=(("MS_IGNITION_STATE_ADAPTER_ORG", 0x0),),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="limiter_commit",
        source="map-switching-limiter-commit.s",
        org_offsets=(
            ("MS_LIMITER_COMMIT_ORG", 0x0),
            ("MS_LIMITER_COMMIT_POOL_ORG", 0xC0),
        ),
        flag_variants=(
            (("MS_LIMITER_THROTTLE_UNALIGNED", 0),),
            (("MS_LIMITER_THROTTLE_UNALIGNED", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="limiter_commit",
        source="map-switching-vq37-limiter-commit.s",
        org_offsets=(("MS_LIMITER_COMMIT_ORG", 0x0),),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="cruise_feedback_wrapper",
        source="map-switching-feedback-wrapper.s",
        org_offsets=(
            ("MS_FEEDBACK_WRAPPER_ORG", 0x0),
            ("MS_FEEDBACK_WRAPPER_POOL_ORG", 0x60),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="selector_host",
        source="map-switching-selector-host.s",
        org_offsets=(
            ("MS_SELECTOR_HOST_ORG", 0x0),
            ("MS_SELECTOR_HOST_POOL_ORG", 0x14C),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="cruise_feedback_engine",
        source="map-switching-feedback-engine.s",
        org_offsets=(
            ("MS_FEEDBACK_ENGINE_ORG", 0x0),
            ("MS_FEEDBACK_ENGINE_POOL_ORG", 0xE0),
        ),
        flag_variants=(
            (("MS_FEEDBACK_PRESERVE_STOCK_MIL", 0),),
            (("MS_FEEDBACK_PRESERVE_STOCK_MIL", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="startup_wrapper",
        source="map-switching-startup-wrapper.s",
        org_offsets=(("MS_STARTUP_WRAPPER_ORG", 0x0),),
        flag_variants=(
            (
                ("MS_STARTUP_HAS_CAN_RETURN_PC", 0),
                ("MS_STARTUP_HAS_MSPE", 0),
                ("MS_STARTUP_USE_COLD_PR", 0),
            ),
            (
                ("MS_STARTUP_HAS_CAN_RETURN_PC", 0),
                ("MS_STARTUP_HAS_MSPE", 1),
                ("MS_STARTUP_USE_COLD_PR", 0),
            ),
            (
                ("MS_STARTUP_HAS_CAN_RETURN_PC", 0),
                ("MS_STARTUP_HAS_MSPE", 0),
                ("MS_STARTUP_USE_COLD_PR", 1),
            ),
            (
                ("MS_STARTUP_HAS_CAN_RETURN_PC", 0),
                ("MS_STARTUP_HAS_MSPE", 1),
                ("MS_STARTUP_USE_COLD_PR", 1),
            ),
            (
                ("MS_STARTUP_HAS_CAN_RETURN_PC", 1),
                ("MS_STARTUP_HAS_MSPE", 0),
                ("MS_STARTUP_USE_COLD_PR", 1),
            ),
            (
                ("MS_STARTUP_HAS_CAN_RETURN_PC", 1),
                ("MS_STARTUP_HAS_MSPE", 1),
                ("MS_STARTUP_USE_COLD_PR", 1),
            ),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="cruise_free_selector",
        source="map-switching-cruise-free.s",
        org_offsets=(
            ("CF_ROM_BASE + 0x020", 0x0),
            ("CF_ROM_BASE + 0x040", 0x20),
            ("CF_ROM_BASE + 0x100", 0xE0),
            ("CF_ROM_BASE + 0x2E8", 0x2C8),
            ("CF_ROM_BASE + 0x3A0", 0x380),
        ),
        flag_variants=(
            (("CF_RPM_COARSE_16BIT", 0),),
            (("CF_RPM_COARSE_16BIT", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="cruise_free_feedback",
        source="map-switching-cruise-free-feedback.s",
        org_offsets=(
            ("CF_ROM_BASE + 0x3E0", 0x0),
            ("CF_ROM_BASE + 0x4A0", 0xC0),
            ("CF_ROM_BASE + 0x4C0", 0xE0),
            ("CF_ROM_BASE + 0x4E0", 0x100),
            ("CF_ROM_BASE + 0x51C", 0x13C),
            ("CF_ROM_BASE + 0x55C", 0x17C),
        ),
        flag_variants=(
            (("CF_RPM_COARSE_16BIT", 0),),
            (("CF_RPM_COARSE_16BIT", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="cruise_free_menu",
        source="map-switching-cruise-free-menu.s",
        org_offsets=(
            ("CF_ROM_BASE + 0x620", 0x0),
            ("CF_ROM_BASE + 0x7C8", 0x1A8),
        ),
    ),
    ArchetypeSpec(
        feature="map_switching",
        unit_key="eeprom_persistence",
        source="map-switching-eeprom.s",
        org_offsets=(
            ("EE_ROM_BASE + 0x010", 0x0),
            ("EE_ROM_BASE + 0x130", 0x120),
            ("EE_ROM_BASE + 0x1A0", 0x190),
        ),
    ),
    ArchetypeSpec(
        feature="can_telemetry",
        unit_key="wrappers",
        source="can-telemetry-wrappers.s",
        org_offsets=(
            ("CAN_MAIN_WRAPPER_ORG", 0x0),
            ("CAN_KNOCK_WRAPPER_ORG", 0x30),
            ("CAN_STARTUP_WRAPPER_ORG", 0x70),
        ),
    ),
    ArchetypeSpec(
        feature="can_telemetry",
        unit_key="capture",
        source="can-telemetry-capture.s",
        org_offsets=(
            ("CAN_CAPTURE_ORG", 0x0),
            ("CAN_CONFIG_VALID_ORG", 0xC0),
            ("CAN_WATCH_SLOT_ORG", 0x130),
            ("CAN_CRC16_ORG", 0x180),
            ("CAN_BUILD_BANK_ORG", 0x1D4),
            ("CAN_KNOCK_MARGIN_ORG", 0x2C0),
            ("CAN_REQUEST_FRAME_ORG", 0x390),
        ),
    ),
    ArchetypeSpec(
        feature="can_telemetry",
        unit_key="completion",
        source="can-telemetry-completion.s",
        org_offsets=(
            ("CAN_SLE1_ISR_ORG", 0x0),
            ("CAN_COMPLETION_ORG", 0x80),
            ("CAN_CONTROL_DISPATCH_ORG", 0x1F0),
        ),
        flag_variants=(
            (("CAN_COMPLETION_TAIL_CHAIN", 0),),
            (("CAN_COMPLETION_TAIL_CHAIN", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="can_telemetry",
        unit_key="control",
        source="can-telemetry-control.s",
        org_offsets=(
            ("CAN_HCAN1_INIT_ORG", 0x0),
            ("CAN_CONTROL_POLL_ORG", 0x70),
        ),
        flag_variants=(
            (("CAN_TX_OFF_TABLE_INIT", 0),),
            (("CAN_TX_OFF_TABLE_INIT", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="can_telemetry",
        unit_key="ecu_control",
        source="can-telemetry-ecu-control.s",
        org_offsets=(("CAN_ECU_CONTROL_ORG", 0x0),),
    ),
    # Launch Control (13 units, 17 templates)
    ArchetypeSpec(
        feature="launch_control",
        unit_key="wrappers",
        source="launch-control-wrappers.s",
        org_offsets=(
            ("LC_WRAPPERS_ORG", 0x0),
            ("LC_SELECTOR_ARBITER_ORG", 0x20),
            ("LC_STARTUP_WRAPPER_ORG", 0x40),
        ),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="ignition_adapter",
        source="launch-control-ignition-adapter.s",
        org_offsets=(
            ("LC_IGNITION_ADAPTER_ORG", 0x0),
            ("LC_IGNITION_ADAPTER_POOL_ORG", 0xA8),
        ),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="speed_controller",
        source="launch-control-speed-controller.s",
        org_offsets=(("LC_SPEED_CONTROLLER_ORG", 0x0),),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="feedback_arbiter",
        source="launch-control-feedback.s",
        org_offsets=(
            ("LC_FEEDBACK_ARBITER_ORG", 0x0),
            ("LC_FEEDBACK_ARBITER_POOL_ORG", 0x90),
        ),
        flag_variants=(
            (("SIBLING_HAS_MAP_SWITCHING", 0),),
            (("SIBLING_HAS_MAP_SWITCHING", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="spark_cut",
        source="launch-control-spark-cut.s",
        org_offsets=(
            ("LC_SPARK_CUT_ORG", 0x0),
            ("LC_SPARK_CUT_ENTRY_ORG", 0x40),
            ("LC_SPARK_CUT_POOL_ORG", 0x170),
        ),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="spark_events",
        source="launch-control-spark-events.s",
        org_offsets=(("LC_SPARK_EVENTS_ORG", 0x0),),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="rpm",
        source="launch-control-rpm.s",
        org_offsets=(
            ("LC_RPM_ORG", 0x0),
            ("LC_RPM_POOL_ORG", 0xA0),
        ),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="actuation",
        source="launch-control-actuation.s",
        org_offsets=(
            ("LC_ACTUATION_ORG", 0x0),
            ("LC_IGN_PUBLISHER_ORG", 0x40),
            ("LC_ACTUATION_ENTRY_ORG", 0x80),
            ("LC_Q_ENTRY_ORG", 0x130),
        ),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="live_adjust",
        source="launch-control-live-adjust.s",
        org_offsets=(("LC_LIVE_ADJUST_ORG", 0x0),),
        flag_variants=(
            (("SIBLING_HAS_MAP_SWITCHING", 0),),
            (("SIBLING_HAS_MAP_SWITCHING", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="validator",
        source="launch-control-validator.s",
        org_offsets=(("LC_VALIDATOR_ORG", 0x0),),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="engine",
        source="launch-control-engine.s",
        org_offsets=(("LC_ENGINE_ORG", 0x0),),
        flag_variants=(
            (("SIBLING_HAS_MAP_SWITCHING", 0),),
            (("SIBLING_HAS_MAP_SWITCHING", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="state_check",
        source="launch-control-state-check.s",
        org_offsets=(
            ("LC_STATE_CHECK_ORG", 0x0),
            ("LC_LOAD_VIEWS_ORG", 0x200),
            ("LC_COMMIT_VIEWS_ORG", 0x210),
            ("LC_BYTE_LIMITS_ORG", 0x2A0),
        ),
    ),
    ArchetypeSpec(
        feature="launch_control",
        unit_key="tach_wrappers",
        source="launch-control-tach.s",
        org_offsets=(
            ("LC_TACH_180_ORG", 0x0),
            ("LC_TACH_1F9_ORG", 0x20),
            ("LC_TACH_APPLY_ORG", 0x40),
        ),
        flag_variants=(
            (("SIBLING_HAS_MAP_SWITCHING", 0),),
            (("SIBLING_HAS_MAP_SWITCHING", 1),),
        ),
    ),
    # Rotational Idle (5 units, 9 templates)
    ArchetypeSpec(
        feature="rotational_idle",
        unit_key="isc_freeze",
        source="rotational-idle-isc-freeze.s",
        org_offsets=(
            ("RI_ISC_WRAPPER_ORG", 0x0),
            ("RI_ISC_LEARN_ORG", 0x70),
        ),
    ),
    ArchetypeSpec(
        feature="rotational_idle",
        unit_key="wrappers",
        source="rotational-idle-wrappers.s",
        org_offsets=(
            ("RI_STARTUP_WRAPPER_ORG", 0x0),
            ("RI_PERIODIC_WRAPPER_ORG", 0x30),
            ("RI_IDLE_AIR_WRAPPER_ORG", 0x58),
            ("RI_STFT_WRAPPER_ORG", 0x98),
            ("RI_LTFT_WRAPPER_ORG", 0xE8),
            ("RI_IAVL_WRAPPER_ORG", 0x108),
            ("RI_RX_DISPATCH_WRAPPER_ORG", 0x140),
        ),
        flag_variants=(
            (("SIBLING_HAS_MAP_SWITCHING", 0),),
            (("SIBLING_HAS_MAP_SWITCHING", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="rotational_idle",
        unit_key="ignition_feedback",
        source="rotational-idle-ignition-feedback.s",
        org_offsets=(
            ("RI_IGNITION_ADAPTER_ORG", 0x0),
            ("RI_FEEDBACK_ARBITER_ORG", 0x58),
        ),
        flag_variants=(
            (("SIBLING_HAS_LAUNCH_CONTROL", 0), ("SIBLING_HAS_MAP_SWITCHING", 0)),
            (("SIBLING_HAS_LAUNCH_CONTROL", 0), ("SIBLING_HAS_MAP_SWITCHING", 1)),
            (("SIBLING_HAS_LAUNCH_CONTROL", 1), ("SIBLING_HAS_MAP_SWITCHING", 0)),
            (("SIBLING_HAS_LAUNCH_CONTROL", 1), ("SIBLING_HAS_MAP_SWITCHING", 1)),
        ),
    ),
    ArchetypeSpec(
        feature="rotational_idle",
        unit_key="injector_cut",
        source="rotational-idle-injector-cut.s",
        org_offsets=(
            ("RI_INJECTOR_HOOK_ORG", 0x0),
            ("RI_CYCLE_PATTERNS_ORG", 0x180),
        ),
        flag_variants=(
            (("SIBLING_HAS_LAUNCH_CONTROL", 0),),
            (("SIBLING_HAS_LAUNCH_CONTROL", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="rotational_idle",
        unit_key="engine",
        source="rotational-idle-engine.s",
        org_offsets=(("RI_ENGINE_ORG", 0x0),),
        flag_variants=(
            (("SIBLING_HAS_MAP_SWITCHING", 0),),
            (("SIBLING_HAS_MAP_SWITCHING", 1),),
        ),
    ),
    # Live Tuning (4 archetype units: split hooks, fused hooks, unified wrappers, unified protocol)
    ArchetypeSpec(
        feature="live_tuning",
        unit_key="hooks",
        source="live-tuning-hooks.s",
        org_offsets=(
            ("LT_HOOKS_ORG", 0x0),
            ("LT_HOOKS_ORG + 0x30", 0x30),
            ("LT_HOOKS_ORG + 0x50", 0x50),
            ("LT_HOOKS_ORG + 0x70", 0x70),
            ("LT_HOOKS_ORG + 0x90", 0x90),
            ("LT_HOOKS_ORG + 0xB0", 0xB0),
            ("LT_HOOKS_ORG + 0x100", 0x100),
            ("LT_HOOKS_ORG + 0x118", 0x118),
            ("LT_HOOKS_ORG + 0x130", 0x130),
            ("LT_HOOKS_ORG + 0x148", 0x148),
            ("LT_HOOKS_ORG + 0x160", 0x160),
            ("LT_HOOKS_ORG + 0x178", 0x178),
            ("LT_HOOKS_ORG + 0x190", 0x190),
            ("LT_HOOKS_ORG + 0x1E0", 0x1E0),
            ("LT_HOOKS_ORG + 0x1F8", 0x1F8),
            ("LT_HOOKS_ORG + 0x210", 0x210),
            ("LT_HOOKS_ORG + 0x228", 0x228),
            ("LT_HOOKS_ORG + 0x270", 0x270),
            ("LT_HOOKS_ORG + 0x280", 0x280),
            ("LT_HOOKS_ORG + 0x294", 0x294),
            ("LT_HOOKS_ORG + 0x2A8", 0x2A8),
            ("LT_HOOKS_ORG + 0x2BC", 0x2BC),
            ("LT_HOOKS_ORG + 0x2D0", 0x2D0),
        ),
        flag_variants=(
            (("LT_HAS_IMP2D_INLINE", 0),),
            (("LT_HAS_IMP2D_INLINE", 1),),
        ),
    ),
    ArchetypeSpec(
        feature="live_tuning",
        unit_key="hooks",
        source="live-tuning-fused-hooks.s",
        org_offsets=(
            ("LT_HOOKS_ORG", 0x0),
            ("LT_HOOKS_ORG + 0x10", 0x10),
            ("LT_HOOKS_ORG + 0x20", 0x20),
            ("LT_HOOKS_ORG + 0x30", 0x30),
            ("LT_HOOKS_ORG + 0x40", 0x40),
            ("LT_HOOKS_ORG + 0x50", 0x50),
            ("LT_HOOKS_ORG + 0x60", 0x60),
            ("LT_HOOKS_ORG + 0x70", 0x70),
            ("LT_HOOKS_ORG + 0x80", 0x80),
            ("LT_HOOKS_ORG + 0x90", 0x90),
            ("LT_HOOKS_ORG + 0xA0", 0xA0),
            ("LT_HOOKS_ORG + 0xB0", 0xB0),
            ("LT_HOOKS_ORG + 0xC0", 0xC0),
            ("LT_HOOKS_ORG + 0xD0", 0xD0),
            ("LT_HOOKS_ORG + 0xE0", 0xE0),
            ("LT_HOOKS_ORG + 0xF0", 0xF0),
            ("LT_HOOKS_ORG + 0x100", 0x100),
            ("LT_HOOKS_ORG + 0x110", 0x110),
            ("LT_HOOKS_ORG + 0x1E0", 0x1E0),
            ("LT_HOOKS_ORG + 0x1F0", 0x1F0),
            ("LT_HOOKS_ORG + 0x200", 0x200),
            ("LT_HOOKS_ORG + 0x210", 0x210),
            ("LT_HOOKS_ORG + 0x220", 0x220),
            ("LT_HOOKS_ORG + 0x230", 0x230),
            ("LT_HOOKS_ORG + 0x240", 0x240),
            ("LT_HOOKS_ORG + 0x250", 0x250),
            ("LT_HOOKS_ORG + 0x260", 0x260),
            ("LT_HOOKS_ORG + 0x270", 0x270),
            ("LT_HOOKS_ORG + 0x320", 0x320),
            ("LT_HOOKS_ORG + 0x330", 0x330),
            ("LT_HOOKS_ORG + 0x340", 0x340),
            ("LT_HOOKS_ORG + 0x350", 0x350),
            ("LT_HOOKS_ORG + 0x360", 0x360),
            ("LT_HOOKS_ORG + 0x370", 0x370),
            ("LT_HOOKS_ORG + 0x380", 0x380),
            ("LT_HOOKS_ORG + 0x390", 0x390),
            ("LT_HOOKS_ORG + 0x3A0", 0x3A0),
            ("LT_HOOKS_ORG + 0x3B0", 0x3B0),
            ("LT_HOOKS_ORG + 0x3C0", 0x3C0),
            ("LT_HOOKS_ORG + 0x3D0", 0x3D0),
            ("LT_HOOKS_ORG + 0x3E0", 0x3E0),
            ("LT_HOOKS_ORG + 0x3F0", 0x3F0),
        ),
    ),
    ArchetypeSpec(
        feature="live_tuning",
        unit_key="wrappers",
        source="live-tuning-wrappers.s",
        org_offsets=(
            ("LT_WRAPPERS_ORG", 0x0),
            ("LT_WRAPPERS_ORG + 0x10", 0x10),
            ("LT_WRAPPERS_ORG + 0x20", 0x20),
            ("LT_WRAPPERS_ORG + 0x80", 0x80),
            ("LT_WRAPPERS_ORG + 0xA0", 0xA0),
            ("LT_WRAPPERS_ORG + 0x180", 0x180),
            ("LT_WRAPPERS_ORG + 0x1C0", 0x1C0),
            ("LT_WRAPPERS_ORG + 0x280", 0x280),
            ("LT_WRAPPERS_ORG + 0x300", 0x300),
            ("LT_WRAPPERS_ORG + 0x3C0", 0x3C0),
            ("LT_WRAPPERS_ORG + 0x460", 0x460),
        ),
        flag_variants=(
            (("LT_HAS_EARLY_RAM_INIT", 0), ("LT_STANDALONE_CAN", 0)),
            (("LT_HAS_EARLY_RAM_INIT", 0), ("LT_STANDALONE_CAN", 1)),
            (("LT_HAS_EARLY_RAM_INIT", 1), ("LT_STANDALONE_CAN", 0)),
            (("LT_HAS_EARLY_RAM_INIT", 1), ("LT_STANDALONE_CAN", 1)),
        ),
    ),
    ArchetypeSpec(
        feature="live_tuning",
        unit_key="protocol",
        source="live-tuning-protocol.s",
        org_offsets=(("LT_PROTOCOL_ORG", 0x0),),
        flag_variants=(
            (("LT_VQ37_LIMITERS", 0),),
            (("LT_VQ37_LIMITERS", 1),),
        ),
    ),
)

ARCHETYPE_SPEC_BY_SOURCE: Mapping[str, ArchetypeSpec] = {
    spec.source: spec for spec in ARCHETYPE_SPECS
}
