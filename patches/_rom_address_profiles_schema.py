"""Schema constants and dataclasses for layout-first ROM address profiles."""

from __future__ import annotations

from pathlib import Path

from patches._rom_address_profiles_types import (
    CAPABILITY_KEYS,
    IGNITION_STATE_FAMILY_BYTES,
    AddressProfile,
    AddressProfileError,
    AddressRange,
    Capabilities,
    CruiseFreeProfile,
    DiagnosticBinding,
    EepromPersistenceProfile,
    ExtraCvtcStorage,
    FamilyStorage,
    HookBinding,
    IgnitionStateStorage,
)
from patches.map_switching import map_switching_layout

__all__ = [
    "CAPABILITY_KEYS",
    "IGNITION_STATE_FAMILY_BYTES",
    "AddressProfile",
    "AddressProfileError",
    "AddressRange",
    "Capabilities",
    "CruiseFreeProfile",
    "DiagnosticBinding",
    "EepromPersistenceProfile",
    "ExtraCvtcStorage",
    "FamilyStorage",
    "HookBinding",
    "IgnitionStateStorage",
]

DEFAULT_REGISTRY = Path(__file__).with_name("rom-address-profiles.toml")

MCU_VALUES = frozenset({"SH7058", "SH7059"})
CVTC_MODELS = frozenset({"single_exhaust", "dual_cvtc", "vvel_intake"})
IGNITION_COORDINATORS = frozenset(
    {
        "dual_octane",
        "vq37_gated_no_state",
        "vq37_gated_state",
        "vq37_fused_state",
    }
)
INTERP_MODELS = frozenset({"split", "fused"})
TELEMETRY_COMPLETIONS = frozenset({"inline_mb28", "tail_chain"})

HCAN1_MAILBOX_TABLE_KEYS = frozenset(
    {
        "mailbox_table_start",
        "mailbox_record_count",
        "valid_tx_types",
        "off_table_mb31_available",
    }
)

PROFILE_BASE_FIELDS = frozenset(
    {
        "family",
        "canonical_rom",
        "roms",
        "layout_source",
        "mcu",
        "cvtc_model",
        "ignition_coordinator",
        "interp_model",
        "telemetry_completion",
        "sh7059_ram_test_audited",
        "rom_size",
        "header_anchor_addr",
        "free_rom_start",
        "free_rom_end",
        "injected_rom_start",
        "injected_rom_end",
        "free_ram_start",
        "free_ram_end",
        "injected_ram_start",
        "injected_ram_end",
        "free_rom_windows",
        "free_ram_windows",
        "hcan1_mailbox_table",
        "capabilities",
        "telemetry_unavailable",
        "evidence",
    }
)

PROFILE_OPTIONAL_FIELDS = frozenset(
    {
        "live_tuning_pool_size",
        "injected_can_rom_start",
        "injected_can_rom_end",
    }
)

PROFILE_SCALAR_INT_KEYS = (
    "rom_size",
    "header_anchor_addr",
    "free_rom_start",
    "free_rom_end",
    "injected_rom_start",
    "injected_rom_end",
    "free_ram_start",
    "free_ram_end",
    "injected_ram_start",
    "injected_ram_end",
)

DUAL_CVTC_MAP_FAMILY_KEYS = frozenset(
    {
        "over_run_fuel_hold",
        "over_run_fuel_cut",
        "over_run_fuel_restore",
        "over_run_fuel_intermediate_restore",
        "high_octane_timing_state",
        "high_detonation_timing_state",
        "cold_idle_ignition_timing",
        "idle_ignition_timing",
        "intake_cvtc_target",
        "exhaust_cvtc_target",
        "fuel_compensation_main",
        "rev_limit_fuel_cut",
        "rev_limit_throttle_cut",
    }
)

SINGLE_CVTC_MAP_FAMILY_KEYS = DUAL_CVTC_MAP_FAMILY_KEYS - {"intake_cvtc_target"}

VQ37_MAP_VARIANTS = map_switching_layout.VQ37_VARIANTS
# The SH7059 VQ37 images dispatch four 8x8 state-code ignition surfaces
# through a lookup of their own and place ECU RAM below 0xFFFF0000.
IGNITION_STATE_MAP_VARIANTS = map_switching_layout.IGNITION_STATE_VARIANTS
# These coordinators also reach a gated half of three equal-byte surfaces
# through the hooked 16x16 literals.
GATED_IGNITION_MAP_VARIANTS = frozenset({"sh7059-1nd", "sh7058-jk78"})

VQ37_MAP_FAMILY_KEYS = frozenset(
    {
        "over_run_fuel_hold",
        "over_run_fuel_cut",
        "over_run_fuel_restore",
        "over_run_fuel_intermediate_restore",
        "ignition_surface_hot",
        "ignition_surface_cold",
        "cold_idle_ignition_timing",
        "idle_ignition_timing_default",
        "idle_ignition_timing_alternate",
        "fuel_compensation_main_default",
        "fuel_compensation_main_alternate",
        "rev_limit_fuel_cut_caps",
        "rev_limit_fuel_cut_curves",
        "rev_limit_throttle_cut",
    }
)

IGNITION_STATE_FAMILY_KEYS = map_switching_layout.IGNITION_STATE_FAMILY_KEYS

VQ37_1ND_MAP_FAMILY_KEYS = VQ37_MAP_FAMILY_KEYS | frozenset(IGNITION_STATE_FAMILY_KEYS)

MAP_FAMILY_KEYS_BY_VARIANT = {
    "single-cvtc": SINGLE_CVTC_MAP_FAMILY_KEYS,
    "dual-cvtc": DUAL_CVTC_MAP_FAMILY_KEYS,
    "sh7059-1nd": VQ37_1ND_MAP_FAMILY_KEYS,
    "sh7059-fused": VQ37_1ND_MAP_FAMILY_KEYS,
    "sh7059-1me3b": VQ37_1ND_MAP_FAMILY_KEYS,
    "sh7059-1ek7a": VQ37_1ND_MAP_FAMILY_KEYS,
    "sh7058-jk78": VQ37_MAP_FAMILY_KEYS,
}

PACKAGE3_MAP_HOOK_KEYS = frozenset(
    {
        "stationary_rx_dispatch",
        "tach_180_serializer",
        "tach_1f9_serializer",
        "eeprom_periodic_task",
    }
)

SINGLE_CVTC_MAP_HOOK_KEYS = (
    frozenset(
        {
            "selector_host_call",
            "startup_initializer",
            "overrun_cut_lookup",
            "overrun_restore_lookup",
            "ignition_lookup_493e8",
            "ignition_lookup_4e1c0_a",
            "ignition_lookup_4e1c0_b",
            "fuel_compensation_lookup_2c648",
            "fuel_compensation_lookup_3be3c",
            "exhaust_cvtc_target_lookup",
            "rev_fuel_cut_base",
            "rev_throttle_cluster_base",
            "rev_throttle_scalar_base",
            "cruise_feedback_serializer",
            "idle_ignition_lookup",
        }
    )
    | PACKAGE3_MAP_HOOK_KEYS
)

DUAL_CVTC_MAP_HOOK_KEYS = (
    frozenset(
        {
            "selector_host_call",
            "startup_initializer",
            "overrun_cut_lookup",
            "overrun_restore_lookup",
            "ignition_lookup_knock",
            "ignition_lookup_primary_a",
            "ignition_lookup_primary_b",
            "fuel_compensation_lookup_startup",
            "fuel_compensation_lookup_runtime",
            "intake_cvtc_target_lookup",
            "exhaust_cvtc_target_lookup",
            "rev_fuel_cut_base",
            "rev_throttle_cluster_base",
            "rev_throttle_scalar_base",
            "cruise_feedback_serializer",
            "idle_ignition_lookup",
        }
    )
    | PACKAGE3_MAP_HOOK_KEYS
)

VQ37_COMMON_MAP_HOOK_KEYS = (
    frozenset(
        {
            "selector_host_call",
            "startup_initializer",
            "overrun_cut_lookup",
            "overrun_restore_lookup",
            "ignition_lookup_1",
            "ignition_lookup_2",
            "ignition_lookup_3",
            "ignition_lookup_4",
            "fuel_compensation_lookup_startup",
            "fuel_compensation_lookup_runtime",
            "idle_ignition_lookup_pool_1",
            "idle_ignition_lookup_pool_2",
            "rev_throttle_scalar_base",
            "cruise_feedback_serializer",
        }
    )
    | PACKAGE3_MAP_HOOK_KEYS
)

VQ37_1ND_MAP_HOOK_KEYS = VQ37_COMMON_MAP_HOOK_KEYS | {
    "ignition_state_lookup",
    "rev_fuel_cut_caps_base",
    "rev_fuel_cut_activation_curve_base",
    "rev_fuel_cut_release_curve_base",
}

# Every declared fused-coordinator lookup pool is redirected independently of reachability.
VQ37_FUSED_MAP_HOOK_KEYS = VQ37_1ND_MAP_HOOK_KEYS | {
    "ignition_lookup_5",
    "ignition_state_lookup_earlier",
}

VQ37_JK78_MAP_HOOK_KEYS = VQ37_COMMON_MAP_HOOK_KEYS | {
    "rev_fuel_cut_caps_base",
    "rev_fuel_cut_release_cap_base",
    "rev_fuel_cut_curves_base",
}

MAP_HOOK_KEYS_BY_VARIANT = {
    "single-cvtc": SINGLE_CVTC_MAP_HOOK_KEYS,
    "dual-cvtc": DUAL_CVTC_MAP_HOOK_KEYS,
    "sh7059-1nd": VQ37_1ND_MAP_HOOK_KEYS,
    "sh7059-fused": VQ37_FUSED_MAP_HOOK_KEYS,
    "sh7059-1me3b": VQ37_FUSED_MAP_HOOK_KEYS,
    "sh7059-1ek7a": VQ37_FUSED_MAP_HOOK_KEYS,
    "sh7058-jk78": VQ37_JK78_MAP_HOOK_KEYS,
}

PACKAGE3_MAP_SYMBOL_KEYS = frozenset(
    {
        "rpm_coarse_address",
        "rpm_fine_address",
        "brake_address",
        "app1_address",
        "app2_address",
        "port_state_address",
        "hcan1_state_address",
        "rx_state_address",
        "rx_raw_speed_address",
        "mil_byte_address",
        "tach_180_payload_address",
        "tach_1f9_payload_address",
        "stock_busy_address",
        "eeprom_shutdown_req_address",
        "eeprom_shutdown_state_address",
        "eeprom_reinit_mode_address",
        "vbat_address",
        "stock_sci2_acquire",
        "stock_sci2_release",
        "sci2_base_address",
        "pcdr_address",
        "pldr_address",
    }
)

DUAL_CVTC_MAP_SYMBOL_KEYS = (
    frozenset(
        {
            "selector_function",
            "button_state",
            "diagnostic_state",
            "ascd_state",
            "startup_initializer",
            "dfco_lookup",
            "ignition_lookup",
            "fuel_compensation_lookup",
            "exhaust_lookup",
            "idle_ignition_lookup",
            "feedback_serializer",
            "feedback_status_byte",
            "throttle_container",
            "throttle_runtime",
        }
    )
    | PACKAGE3_MAP_SYMBOL_KEYS
)

SINGLE_CVTC_MAP_SYMBOL_KEYS = DUAL_CVTC_MAP_SYMBOL_KEYS

VQ37_MAP_SYMBOL_KEYS = (
    frozenset(
        {
            "selector_function",
            "button_state",
            "diagnostic_state",
            "ascd_state",
            "startup_initializer",
            "dfco_lookup",
            "ignition_lookup",
            "fuel_compensation_lookup",
            "idle_ignition_lookup",
            "feedback_serializer",
            "feedback_status_byte",
            "ignition_coordinator_config_byte",
            "ignition_gated_surface_1",
            "ignition_gated_surface_2",
            "ignition_gated_surface_3",
        }
    )
    | PACKAGE3_MAP_SYMBOL_KEYS
)

VQ37_FUSED_MAP_SYMBOL_KEYS = VQ37_MAP_SYMBOL_KEYS - {
    "ignition_gated_surface_1",
    "ignition_gated_surface_2",
    "ignition_gated_surface_3",
}

MAP_SYMBOL_KEYS_BY_VARIANT = {
    "single-cvtc": SINGLE_CVTC_MAP_SYMBOL_KEYS,
    "dual-cvtc": DUAL_CVTC_MAP_SYMBOL_KEYS,
    "sh7059-1nd": VQ37_MAP_SYMBOL_KEYS,
    "sh7059-fused": VQ37_FUSED_MAP_SYMBOL_KEYS,
    "sh7059-1me3b": VQ37_FUSED_MAP_SYMBOL_KEYS,
    "sh7059-1ek7a": VQ37_FUSED_MAP_SYMBOL_KEYS,
    "sh7058-jk78": VQ37_MAP_SYMBOL_KEYS,
}

ROLLING_HOOK_KEYS = frozenset(
    {
        "displaced_periodic_task",
        "selector_arbitration",
        "startup_state_clear",
        "primary_ignition_command",
        "feedback_arbitration",
    }
)

SINGLE_CVTC_ROLLING_HOOK_KEYS = ROLLING_HOOK_KEYS | {
    "dwell_arming_divider",
    "tach_180_override",
    "tach_1f9_override",
}

VQ37_ROLLING_HOOK_KEYS = ROLLING_HOOK_KEYS | {
    "fuel_cut_coordinator",
}

ROLLING_HOOK_KEYS_BY_VARIANT = {
    "single-cvtc": SINGLE_CVTC_ROLLING_HOOK_KEYS,
    "dual-cvtc": ROLLING_HOOK_KEYS,
    "sh7059-1nd": VQ37_ROLLING_HOOK_KEYS,
    "sh7059-fused": VQ37_ROLLING_HOOK_KEYS,
    "sh7059-1me3b": VQ37_ROLLING_HOOK_KEYS,
    "sh7059-1ek7a": VQ37_ROLLING_HOOK_KEYS,
    "sh7058-jk78": VQ37_ROLLING_HOOK_KEYS,
}

ROLLING_DIAGNOSTIC_KEYS = frozenset(
    {
        "phase_abort_reason",
        "flags",
        "map_mode_snapshot",
        "run_ticks",
        "rearm_ticks",
        "captured_rpm_native",
        "target_speed",
        "torque_fraction",
        "speed_error",
    }
)

SINGLE_CVTC_ROLLING_DIAGNOSTIC_KEYS = frozenset(
    {
        "phase_abort_reason",
        "flags",
        "map_branch_snapshot",
        "run_ticks",
        "rearm_ticks",
        "integrator",
        "torque_command",
        "captured_rpm_native",
        "target_speed",
        "torque_fraction",
        "speed_error",
        "spark_cut_counters",
    }
)

ROLLING_SYMBOL_KEYS = frozenset(
    {
        "periodic_task_slot",
        "periodic_task_table",
        "scheduler_task",
        "rpm",
        "vehicle_speed",
        "pedal",
        "coolant_index",
        "button_state",
        "ascd_state",
        "fuel_inhibit",
        "apc_mode",
        "apc_output",
        "unsigned_divide",
        "stock_ignition_consumer",
    }
)

VQ37_ROLLING_SYMBOL_KEYS = ROLLING_SYMBOL_KEYS | {
    "fuel_cut_coordinator",
    "fuel_inhibit_mask",
}

ROLLING_SYMBOL_KEYS_BY_VARIANT = {
    "single-cvtc": ROLLING_SYMBOL_KEYS,
    "dual-cvtc": ROLLING_SYMBOL_KEYS,
    "sh7059-1nd": VQ37_ROLLING_SYMBOL_KEYS,
    "sh7059-fused": VQ37_ROLLING_SYMBOL_KEYS,
    "sh7059-1me3b": VQ37_ROLLING_SYMBOL_KEYS,
    "sh7059-1ek7a": VQ37_ROLLING_SYMBOL_KEYS,
    "sh7058-jk78": VQ37_ROLLING_SYMBOL_KEYS,
}

CAN_HOOK_KEYS = frozenset(
    {
        "coherent_snapshot_call",
        "knock_interval_latch",
        "knock_margin_latch",
        "startup_state_clear",
        "hcan1_sle1_vector",
        "hcan1_primary_init",
        "hcan1_recovery_init",
    }
)

CAN_SYMBOL_KEYS_COMMON = frozenset(
    {
        "coherent_snapshot",
        "knock_function",
        "knock_count",
        "knock_mask",
        "knock_selector_config",
        "knock_channel_primary",
        "knock_channel_alternate",
        "knock_metric_base",
        "knock_threshold_base",
        "hcan1_init",
        "stock_sle1_isr",
        "feedback_config_record_address",
        "feedback_config_record_value",
        "feedback_dispatch_literal",
        "feedback_payload_base_literal",
        "feedback_payload_base",
        "feedback_payload_offset",
        "feedback_status_byte",
        "mailbox_record_address",
        "mailbox_record_stock",
        "occupied_mailbox_record_address",
        "occupied_mailbox_record_stock",
        "mailbox_index",
        "mailbox_data",
        "mailbox_mask",
    }
)

CAN_SYMBOL_KEYS_DUAL_CVTC = CAN_SYMBOL_KEYS_COMMON | {"stock_isr_helper"}
CAN_SYMBOL_KEYS_INLINE_MB28 = CAN_SYMBOL_KEYS_COMMON | {
    "stock_isr_helper",
    "stock_activity_state",
}

CAN_COMPLETION_VARIANTS = frozenset({"inline-mb28", "mailbox26-tail-chain"})

CAN_SYMBOL_KEYS_BY_VARIANT = {
    "single-cvtc": CAN_SYMBOL_KEYS_INLINE_MB28,
    "dual-cvtc": CAN_SYMBOL_KEYS_DUAL_CVTC,
    "sh7059-1nd": CAN_SYMBOL_KEYS_COMMON,
    "sh7059-fused": CAN_SYMBOL_KEYS_COMMON,
    "sh7059-1me3b": CAN_SYMBOL_KEYS_COMMON,
    "sh7059-1ek7a": CAN_SYMBOL_KEYS_COMMON,
    "sh7058-jk78": CAN_SYMBOL_KEYS_COMMON,
}

EVIDENCE_KEYS = frozenset({"free_rom", "free_ram", "maps", "rolling", "can", "telemetry"})

EXTRA_STORAGE_KEYS = frozenset({"adapter_start", "adapter_end", "pointer_table", "copies"})

IGNITION_STATE_STORAGE_KEYS = frozenset(
    {"adapter_start", "adapter_end", *IGNITION_STATE_FAMILY_KEYS}
)
IGNITION_STATE_FAMILY_STORAGE_KEYS = frozenset({"pointer_table", "copies"})
IGNITION_STATE_ADAPTER_BYTES = 0x80
# The SH7059 state-code ignition adapter follows CAN Telemetry v3 ecu_control
# (0x000D5040..0x000D5400), starting at canonical reserved_rom 0x000D5400.
EXTRA_CVTC_ADAPTER_CANONICAL = 0x000D5000
IGNITION_STATE_ADAPTER_CANONICAL = 0x000D5400
UNREFERENCED_ROUTINE_KEYS = frozenset({"start", "end"})
CRUISE_FREE_PROFILE_KEYS = frozenset(
    {
        "rom_start",
        "rom_end",
        "ram_start",
        "ram_end",
        "startup_wrapper_start",
        "startup_wrapper_end",
        "brake_mask",
        "port_ready_mask",
        "hcan1_init_mask",
        "rx_new_frame_mask",
        "mil_mask",
    }
)
CRUISE_FREE_OPTIONAL_KEYS = frozenset({"rpm_coarse_16bit", "preserve_stock_mil"})
EEPROM_PERSISTENCE_PROFILE_KEYS = frozenset(
    {
        "rom_start",
        "rom_end",
        "ram_start",
        "ram_end",
        "page_a_address",
        "page_b_address",
        "pcdr_cs_mask",
        "pldr_ig_mask",
        "ig_on_mask",
        "start_mask",
        "shutdown_req_mask",
        "vbat_min_raw",
        "startup_cold_return_pc",
        "startup_warm_return_pc",
        "startup_shared_pointer",
        "acquire_entry_word",
        "release_entry_word",
    }
)


def expected_map_family_keys(cvtc_model: str, ignition_coordinator: str) -> frozenset[str]:
    if cvtc_model == "single_exhaust":
        return SINGLE_CVTC_MAP_FAMILY_KEYS
    if cvtc_model == "dual_cvtc":
        return DUAL_CVTC_MAP_FAMILY_KEYS
    if cvtc_model == "vvel_intake":
        if ignition_coordinator in ("vq37_gated_state", "vq37_fused_state"):
            return VQ37_1ND_MAP_FAMILY_KEYS
        return VQ37_MAP_FAMILY_KEYS
    raise AddressProfileError(f"unsupported cvtc_model {cvtc_model!r}")


def expected_map_hook_keys(
    cvtc_model: str,
    ignition_coordinator: str,
    *,
    has_second_4e1c0: bool = True,
) -> frozenset[str]:
    if cvtc_model == "single_exhaust":
        if has_second_4e1c0:
            return SINGLE_CVTC_MAP_HOOK_KEYS
        return SINGLE_CVTC_MAP_HOOK_KEYS - {"ignition_lookup_4e1c0_b"}
    if cvtc_model == "dual_cvtc":
        return DUAL_CVTC_MAP_HOOK_KEYS
    if cvtc_model == "vvel_intake":
        if ignition_coordinator == "vq37_fused_state":
            return VQ37_FUSED_MAP_HOOK_KEYS
        if ignition_coordinator == "vq37_gated_state":
            return VQ37_1ND_MAP_HOOK_KEYS
        if ignition_coordinator == "vq37_gated_no_state":
            return VQ37_JK78_MAP_HOOK_KEYS
    raise AddressProfileError(
        f"unsupported map hook archetype ({cvtc_model!r}, {ignition_coordinator!r})"
    )


def expected_map_symbol_keys(cvtc_model: str, ignition_coordinator: str) -> frozenset[str]:
    if cvtc_model in ("single_exhaust", "dual_cvtc"):
        return DUAL_CVTC_MAP_SYMBOL_KEYS
    if cvtc_model == "vvel_intake":
        if ignition_coordinator == "vq37_fused_state":
            return VQ37_FUSED_MAP_SYMBOL_KEYS
        return VQ37_MAP_SYMBOL_KEYS
    raise AddressProfileError(f"unsupported cvtc_model {cvtc_model!r}")


def expected_rolling_hook_keys(cvtc_model: str) -> frozenset[str]:
    if cvtc_model == "single_exhaust":
        return SINGLE_CVTC_ROLLING_HOOK_KEYS
    if cvtc_model == "dual_cvtc":
        return ROLLING_HOOK_KEYS
    if cvtc_model == "vvel_intake":
        return VQ37_ROLLING_HOOK_KEYS
    raise AddressProfileError(f"unsupported cvtc_model {cvtc_model!r}")


def expected_rolling_diagnostic_keys(cvtc_model: str) -> frozenset[str]:
    if cvtc_model == "single_exhaust":
        return SINGLE_CVTC_ROLLING_DIAGNOSTIC_KEYS
    return ROLLING_DIAGNOSTIC_KEYS


def expected_rolling_symbol_keys(cvtc_model: str) -> frozenset[str]:
    if cvtc_model == "vvel_intake":
        return VQ37_ROLLING_SYMBOL_KEYS
    return ROLLING_SYMBOL_KEYS


def expected_can_symbol_keys(
    cvtc_model: str,
    telemetry_completion: str,
    *,
    off_table_tx: bool = False,
) -> frozenset[str]:
    if telemetry_completion == "inline_mb28":
        keys = CAN_SYMBOL_KEYS_INLINE_MB28
    elif cvtc_model == "dual_cvtc":
        keys = CAN_SYMBOL_KEYS_DUAL_CVTC
    else:
        keys = CAN_SYMBOL_KEYS_COMMON
    if off_table_tx:
        return keys - {"mailbox_record_address", "mailbox_record_stock"}
    return keys
