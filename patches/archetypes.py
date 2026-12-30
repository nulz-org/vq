"""Archetype SH-2E template matrix for shared patch assembly units.

Declares every shared symbolic ``.s`` unit under ``patches/``, its relative
``.org`` offsets, and the explicit flag matrix covering all six conditional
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
    "CF_RPM_COARSE_16BIT",
    "MS_FEEDBACK_PRESERVE_STOCK_MIL",
    "MS_LIMITER_THROTTLE_UNALIGNED",
    "MS_STARTUP_HAS_CAN_RETURN_PC",
    "MS_STARTUP_USE_COLD_PR",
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
            (("MS_STARTUP_HAS_CAN_RETURN_PC", 0), ("MS_STARTUP_USE_COLD_PR", 0)),
            (("MS_STARTUP_HAS_CAN_RETURN_PC", 0), ("MS_STARTUP_USE_COLD_PR", 1)),
            (("MS_STARTUP_HAS_CAN_RETURN_PC", 1), ("MS_STARTUP_USE_COLD_PR", 1)),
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
    ),
    ArchetypeSpec(
        feature="can_telemetry",
        unit_key="ecu_control",
        source="can-telemetry-ecu-control.s",
        org_offsets=(("CAN_ECU_CONTROL_ORG", 0x0),),
    ),
)

ARCHETYPE_SPEC_BY_SOURCE: Mapping[str, ArchetypeSpec] = {
    spec.source: spec for spec in ARCHETYPE_SPECS
}
