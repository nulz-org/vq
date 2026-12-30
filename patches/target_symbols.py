"""Generate per-target GNU SH-2E ``.equ`` symbol headers for shared patches.

Computes target-specific hooks, stock symbols, injected ROM/RAM origins,
map-family bases, pointer tables, bitmasks, dual-bank HCAN1 registers, and
conditional assembly flags purely from tracked layout manifests,
``patches/rom-address-profiles.toml``, and ``patches/runtime-bindings.toml``
(stdlib-only, no ``kb`` imports).
"""

from __future__ import annotations

import argparse
import sys
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from patches import registry, rom_address_profiles, runtime_bindings
from patches.can_telemetry import can_telemetry_layout
from patches.launch_control import launch_control_layout
from patches.live_tuning import live_tuning_layout
from patches.map_switching import map_switching_layout
from patches.rotational_idle import rotational_idle_layout
from tools.rom_builder import mailbox

if TYPE_CHECKING:
    from collections.abc import Mapping

SUPPORTED_LAYOUTS: tuple[str, ...] = tuple(sorted(rom_address_profiles.load_layout_registry()))
SUPPORTED_ROMS: tuple[str, ...] = tuple(
    rom
    for layout_id in SUPPORTED_LAYOUTS
    for rom in rom_address_profiles.profile_for_layout(layout_id).roms
)
VQ37_MAP_VARIANTS = rom_address_profiles.VQ37_MAP_VARIANTS

# The dynamic telemetry page reads only on-chip RAM. The canonical source
# starts its window at the SH7058S RAM, and an SH7059 layout starts it at the
# larger RAM of its MCU; both windows end at 0x00FFC000.
CAN_DYNAMIC_WINDOW_START = 0x00FF0000
SH7059_CAN_DYNAMIC_WINDOW_START = 0x00FE8000

# Canonical 7MFK/JK08A origins shifted uniformly by rom_delta for every layout.
_MAP_COMMON_ORIGINS: dict[str, int] = {
    "MS_ADAPTER_HELPER_ORG": 0x000D2270,
    "MS_ADAPTER_HELPER_POOL_ORG": 0x000D229C,
    "MS_SELECTOR_HOST_ORG": 0x000D2108,
    "MS_SELECTOR_HOST_POOL_ORG": 0x000D2254,
    "MS_LIMITER_COMMIT_ORG": 0x000D3660,
    "MS_LIMITER_COMMIT_POOL_ORG": 0x000D3720,
    "MS_OVERRUN_ADAPTER_ORG": 0x000D2300,
    "MS_OVERRUN_ADAPTER_POOL_ORG": 0x000D2320,
    "MS_IGNITION_ADAPTER_ORG": 0x000D2340,
    "MS_IGNITION_ADAPTER_POOL_ORG": 0x000D2360,
    "MS_FUEL_COMP_ADAPTER_ORG": 0x000D2380,
    "MS_FUEL_COMP_ADAPTER_POOL_ORG": 0x000D23A0,
    "MS_FULL_DFCO_ADAPTER_ORG": 0x000D2480,
    "MS_FULL_DFCO_ADAPTER_POOL_ORG": 0x000D24B8,
    "MS_IDLE_IGNITION_ADAPTER_ORG": 0x000D4000,
    "MS_IDLE_IGNITION_ADAPTER_POOL_ORG": 0x000D4024,
    "MS_FEEDBACK_WRAPPER_ORG": 0x000D35E0,
    "MS_FEEDBACK_WRAPPER_POOL_ORG": 0x000D3640,
    "MS_FEEDBACK_ENGINE_ORG": 0x000D3760,
    "MS_FEEDBACK_ENGINE_POOL_ORG": 0x000D3840,
}

_CAN_COMMON_ORIGINS: dict[str, int] = {
    "CAN_MAIN_WRAPPER_ORG": 0x000D4280,
    "CAN_KNOCK_WRAPPER_ORG": 0x000D42B0,
    "CAN_STARTUP_WRAPPER_ORG": 0x000D42F0,
    "CAN_CAPTURE_ORG": 0x000D4340,
    "CAN_CONFIG_VALID_ORG": 0x000D4400,
    "CAN_WATCH_SLOT_ORG": 0x000D4470,
    "CAN_CRC16_ORG": 0x000D44C0,
    "CAN_BUILD_BANK_ORG": 0x000D4514,
    "CAN_KNOCK_MARGIN_ORG": 0x000D4600,
    "CAN_REQUEST_FRAME_ORG": 0x000D46D0,
    "CAN_SLE1_ISR_ORG": 0x000D4800,
    "CAN_COMPLETION_ORG": 0x000D4880,
    "CAN_CONTROL_DISPATCH_ORG": 0x000D49F0,
    "CAN_FRAME_TABLE_ORG": 0x000D4C00,
    "CAN_BIT_MOVE_TABLE_ORG": 0x000D4D20,
    "CAN_HCAN1_INIT_ORG": 0x000D4E10,
    "CAN_CONTROL_POLL_ORG": 0x000D4E80,
    "CAN_ECU_CONTROL_ORG": 0x000D5040,
}

_ROTATIONAL_IDLE_CAN_CMD_OFFSET = 0x2B


def _shifted(bases: Mapping[str, int], delta: int) -> dict[str, int]:
    return {key: addr + delta for key, addr in bases.items()}


def _vbat_min_imm(raw: int) -> int:
    """Return signed 8-bit immediate value for ``mov #imm,r3``."""
    return raw - 0x100 if raw >= 0x80 else raw


def _ascd_main_mask(layout_id: str) -> int:
    return 1 << runtime_bindings.layout(layout_id)["ascd_main_bit"]


def _cvtc_and_limiter_symbols(
    profile: rom_address_profiles.AddressProfile,
    base_map: map_switching_layout.Layout,
) -> dict[str, int]:
    delta = profile.rom_delta
    ram_delta = profile.ram_delta
    sym = profile.map_symbol_by_key
    hooks = profile.map_hook_by_key
    fam = profile.map_family_by_key

    if profile.cvtc_model == "single_exhaust":
        return {
            "MS_CVTC_ADAPTER_ORG": 0x000D23C0 + delta,
            "MS_CVTC_ADAPTER_POOL_ORG": 0x000D23E0 + delta,
            "MS_CVTC_STOCK_WRAPPER": sym["exhaust_lookup"],
            "MS_CVTC_BASE": fam["exhaust_cvtc_target"],
            "MS_CVTC_PTRS": 0x000D3590 + delta,
            "MS_FUEL_CUT_PTRS": 0x000D35B8 + delta,
            "MS_FUEL_CUT_SHADOW": base_map.ram.fuel_cut_shadow.start + ram_delta,
            "MS_FUEL_CUT_STOCK_TAIL": fam["rev_limit_fuel_cut"] + 8,
            "MS_THROTTLE_STOCK_CLUSTER": hooks["rev_throttle_cluster_base"].stock,
            "MS_THROTTLE_SHADOW": base_map.ram.throttle_shadow.start + ram_delta,
            "MS_THROTTLE_SELECTED_SHADOW": (
                base_map.ram.throttle_shadow.start
                + ram_delta
                + base_map.ram.throttle_selected_offset
            ),
            "MS_THROTTLE_RUNTIME_SCALAR": sym["throttle_runtime"],
        }

    if profile.has_dual_cvtc:
        extra = profile.extra_cvtc_storage
        if extra is None:
            raise ValueError(f"{profile.rom}: missing extra_cvtc_storage")
        return {
            "MS_CVTC_ADAPTER_ORG": 0x000D23C0 + delta,
            "MS_CVTC_ADAPTER_POOL_ORG": 0x000D23E0 + delta,
            "MS_CVTC_STOCK_WRAPPER": hooks["intake_cvtc_target_lookup"].stock,
            "MS_CVTC_BASE": fam["intake_cvtc_target"],
            "MS_CVTC_PTRS": 0x000D3590 + delta,
            "MS_SECONDARY_CVTC_ADAPTER_ORG": extra.adapter.start,
            "MS_SECONDARY_CVTC_BASE": fam["exhaust_cvtc_target"],
            "MS_SECONDARY_CVTC_STOCK_WRAPPER": sym["exhaust_lookup"],
            "MS_SECONDARY_CVTC_PTRS": extra.pointer_table,
            "MS_FUEL_CUT_PTRS": 0x000D35B8 + delta,
            "MS_FUEL_CUT_SHADOW": base_map.ram.fuel_cut_shadow.start + ram_delta,
            "MS_FUEL_CUT_STOCK_TAIL": fam["rev_limit_fuel_cut"] + 8,
            "MS_THROTTLE_STOCK_CLUSTER": hooks["rev_throttle_cluster_base"].stock,
            "MS_THROTTLE_SHADOW": base_map.ram.throttle_shadow.start + ram_delta,
            "MS_THROTTLE_SELECTED_SHADOW": (
                base_map.ram.throttle_shadow.start
                + ram_delta
                + base_map.ram.throttle_selected_offset
            ),
            "MS_THROTTLE_RUNTIME_SCALAR": sym["throttle_runtime"],
        }

    result: dict[str, int] = {
        "MS_FUEL_COMP_ALT_BASE": fam["fuel_compensation_main_alternate"],
        "MS_FUEL_COMP_ALT_PTRS": 0x000D3590 + delta,
        "MS_IDLE_POOL_2_ADAPTER_ORG": 0x000D23C0 + delta,
        "MS_IDLE_POOL_2_ADAPTER_POOL_ORG": 0x000D23E0 + delta,
        "MS_IDLE_POOL_2_STOCK_WRAPPER": hooks["idle_ignition_lookup_pool_2"].stock,
        "MS_COLD_IDLE_POOL_2_BASE": fam["cold_idle_ignition_timing"],
        "MS_WARM_IDLE_POOL_2_BASE": fam["idle_ignition_timing_alternate"],
        "MS_COLD_IDLE_POOL_2_PTRS": 0x000D4040 + delta,
        "MS_WARM_IDLE_POOL_2_PTRS": 0x000D35B8 + delta,
        "MS_VQ37_FUEL_CAP_PTRS": 0x000D22EC + delta,
        "MS_VQ37_FUEL_CURVE_PTRS": 0x000D4068 + delta,
        "MS_VQ37_FUEL_CAP_SHADOW": 0xFFFF5D10 + ram_delta,
        "MS_VQ37_FUEL_CURVE_SHADOW": 0xFFFF5D14 + ram_delta,
        "MS_VQ37_THROTTLE_SELECTED_SHADOW": 0xFFFF5D38 + ram_delta,
    }
    state_storage = profile.ignition_state_storage
    if state_storage is not None:
        st_fam = state_storage.family_by_key
        result.update(
            {
                "MS_IGNITION_STATE_ADAPTER_ORG": state_storage.adapter.start,
                "MS_IGNITION_STATE_STOCK_LOOKUP": hooks["ignition_state_lookup"].stock,
                "MS_IGNITION_STATE_3_BASE": fam["ignition_surface_state_3"],
                "MS_IGNITION_STATE_3_PTRS": st_fam["ignition_surface_state_3"].pointer_table,
                "MS_IGNITION_STATE_4_BASE": fam["ignition_surface_state_4"],
                "MS_IGNITION_STATE_4_PTRS": st_fam["ignition_surface_state_4"].pointer_table,
                "MS_IGNITION_STATE_5_BASE": fam["ignition_surface_state_5"],
                "MS_IGNITION_STATE_5_PTRS": st_fam["ignition_surface_state_5"].pointer_table,
                "MS_IGNITION_STATE_6_7_BASE": fam["ignition_surface_state_6_7"],
                "MS_IGNITION_STATE_6_7_PTRS": st_fam["ignition_surface_state_6_7"].pointer_table,
            }
        )
    return result


def _can_telemetry_symbols(
    profile: rom_address_profiles.AddressProfile,
    base_can: can_telemetry_layout.Layout,
    *,
    mailbox_allocation: mailbox.MailboxAllocation | None = None,
) -> dict[str, int]:
    delta = profile.rom_delta
    ram_delta = profile.ram_delta
    can_sym = profile.can_symbol_by_key
    can_hooks = profile.can_hook_by_key
    if mailbox_allocation is not None:
        tx_regs = mailbox_allocation.tx_regs
        rx_regs = mailbox_allocation.rx_regs
    else:
        if not profile.is_canonical_7mfk:
            raise ValueError(
                f"{profile.layout_id} ({profile.rom}): non-canonical CAN telemetry "
                "requires an explicit mailbox_allocation"
            )
        control_mailbox = dict(base_can.control_mailbox_overrides).get(
            profile.rom, base_can.control_mailbox
        )
        tx_regs = mailbox.bank_registers(can_sym["mailbox_index"])
        rx_regs = mailbox.bank_registers(control_mailbox)

    dyn_start = SH7059_CAN_DYNAMIC_WINDOW_START if profile.is_sh7059 else CAN_DYNAMIC_WINDOW_START
    tail_chain = profile.uses_tail_chain_completion
    if profile.capabilities.rolling_launch and registry.feature("rotational_idle").supports_rom(
        profile.rom, profile=profile
    ):
        lc_layout = launch_control_layout.load_layout()
        ri_layout = rotational_idle_layout.load_layout()
        ecu_ctrl = {
            "CAN_ECU_LC_CFG": lc_layout.configuration.start + delta,
            "CAN_ECU_LC_VALIDATOR": lc_layout.code_region_by_key["validator"].entry + delta,
            "CAN_ECU_LC_STATE": lc_layout.ram.base_state.start + ram_delta,
            "CAN_ECU_LC_LIVE_ADJ": lc_layout.ram.live_adjust_state.start + ram_delta,
            "CAN_ECU_RI_CFG": ri_layout.configuration.start + delta,
            "CAN_ECU_RI_CAN_CMD": (
                ri_layout.ram.active.start + _ROTATIONAL_IDLE_CAN_CMD_OFFSET + ram_delta
            ),
        }
    else:
        # Layouts without Launch Control or Rotational Idle bind LC/RI magic probes
        # to CAN_ECU_CONTROL_ORG (valid aligned ROM holding handler prologue !=
        # LCCF/RICF), keeping 0x41/0x42 fail-closed UNSUPPORTED.
        ecu_ctrl = {
            "CAN_ECU_LC_CFG": _CAN_COMMON_ORIGINS["CAN_ECU_CONTROL_ORG"] + delta,
            "CAN_ECU_LC_VALIDATOR": 0,
            "CAN_ECU_LC_STATE": 0,
            "CAN_ECU_LC_LIVE_ADJ": 0,
            "CAN_ECU_RI_CFG": _CAN_COMMON_ORIGINS["CAN_ECU_CONTROL_ORG"] + delta,
            "CAN_ECU_RI_CAN_CMD": 0,
        }

    result: dict[str, int] = {
        **_shifted(_CAN_COMMON_ORIGINS, delta),
        **mailbox.can_telemetry_symbols_for_registers(tx_regs, rx_regs),
        "CAN_COMPLETION_TAIL_CHAIN": 1 if tail_chain else 0,
        "CAN_CONFIG_ADDR": base_can.configuration.start + delta,
        "CAN_STATE_RAM": base_can.ram.state.start + ram_delta,
        "CAN_MARGIN_LATCH_RAM": base_can.ram.state.start + ram_delta + 0x10,
        "CAN_BANK_A_RAM": base_can.ram.bank_a.start + ram_delta,
        "CAN_BANK_B_RAM": base_can.ram.bank_b.start + ram_delta,
        "CAN_WATCH_RAM": base_can.ram.watch.start + ram_delta,
        "CAN_MAIN_STOCK": can_hooks["coherent_snapshot_call"].base,
        "CAN_KNOCK_STOCK": can_hooks["knock_interval_latch"].base,
        "CAN_STARTUP_STOCK": can_hooks["startup_state_clear"].base,
        "CAN_KNOCK_MARGIN_STOCK": can_hooks["knock_margin_latch"].base,
        "CAN_HCAN1_INIT_STOCK": can_hooks["hcan1_primary_init"].base,
        "CAN_STOCK_SLE1_ISR": can_hooks["hcan1_sle1_vector"].base,
        "CAN_KNOCK_COUNT": can_sym["knock_count"],
        "CAN_KNOCK_MASK": can_sym["knock_mask"],
        "CAN_MARGIN_SELECTOR": can_sym["knock_selector_config"],
        "CAN_MARGIN_CH_ALT": can_sym["knock_channel_alternate"],
        "CAN_MARGIN_CH_PRI": can_sym["knock_channel_primary"],
        "CAN_MARGIN_METRIC": can_sym["knock_metric_base"],
        "CAN_MARGIN_THRESHOLD": can_sym["knock_threshold_base"],
        "CAN_DYN_WINDOW_START": dyn_start,
        **ecu_ctrl,
    }
    if not tail_chain:
        result["CAN_STOCK_ACTIVITY_STATE"] = can_sym["stock_activity_state"]
        result["CAN_STOCK_MB28_COMPLETE"] = can_sym["stock_isr_helper"]
    return result


def _live_tuning_symbols(
    profile: rom_address_profiles.AddressProfile,
    *,
    mailbox_allocation: mailbox.MailboxAllocation | None = None,
) -> dict[str, int]:
    if not registry.feature("live_tuning").supports_rom(profile.rom, profile=profile):
        return {}
    if mailbox_allocation is not None:
        return mailbox_allocation.live_tuning_symbols()
    lt_layout = live_tuning_layout.load_layout(profile.canonical_rom)
    return lt_layout.hcan_symbols()


def symbols_for_profile(
    profile: rom_address_profiles.AddressProfile,
    *,
    mailbox_allocation: mailbox.MailboxAllocation | None = None,
) -> dict[str, int]:
    """Build the complete ``{SYMBOL_NAME: int}`` binding table for one layout profile."""
    base_map = map_switching_layout.load_layout()
    base_can = can_telemetry_layout.load_layout()
    delta = profile.rom_delta
    ram_delta = profile.ram_delta
    cf = profile.cruise_free
    ee = profile.eeprom_persistence
    if cf is None or ee is None:
        raise ValueError(f"{profile.rom}: missing cruise_free or eeprom_persistence profile")
    sym = profile.map_symbol_by_key
    hooks = profile.map_hook_by_key
    fam = profile.map_family_by_key
    sel_ram = base_map.ram.selector.start + ram_delta
    use_cold_pr = ee.startup_cold_return_pc != 0
    can_return_pc = (
        base_can.code_region_by_key["startup_wrapper"].entry + delta + 0x24
        if use_cold_pr and profile.capabilities.can_telemetry
        else 0
    )
    vq37 = profile.is_vq37
    single_exhaust = profile.cvtc_model == "single_exhaust"

    symbols: dict[str, int] = {
        **_shifted(_MAP_COMMON_ORIGINS, delta),
        # Map Switching core & control flags
        "MS_SELECTOR_STATE": sel_ram,
        "MS_SELECTOR_HOST_STOCK": hooks["selector_host_call"].stock,
        "MS_BUTTON_STATE": sym["button_state"],
        "MS_ASCD_STATUS": sym["ascd_state"],
        "MS_ASCD_MAIN_MASK": _ascd_main_mask(profile.layout_id),
        "MS_LIMITER_THROTTLE_UNALIGNED": 1 if profile.has_dual_cvtc else 0,
        # Startup wrapper
        "MS_STARTUP_USE_COLD_PR": 1 if use_cold_pr else 0,
        "MS_STARTUP_HAS_CAN_RETURN_PC": 1 if can_return_pc else 0,
        "MS_STARTUP_WRAPPER_ORG": cf.startup_wrapper.start,
        "MS_STARTUP_STOCK_INIT": hooks["startup_initializer"].stock,
        "MS_STARTUP_WARM_PR": ee.startup_warm_return_pc,
        "MS_STARTUP_COLD_PR": ee.startup_cold_return_pc,
        "MS_STARTUP_CAN_PR": can_return_pc,
        # Lookup adapters common
        "MS_OVERRUN_STOCK_WRAPPER": sym["dfco_lookup"],
        "MS_OVERRUN_HOLD_BASE": fam["over_run_fuel_hold"],
        "MS_OVERRUN_CUT_BASE": fam["over_run_fuel_cut"],
        "MS_OVERRUN_RESTORE_BASE": fam["over_run_fuel_restore"],
        "MS_OVERRUN_INTERMEDIATE_RESTORE_BASE": fam["over_run_fuel_intermediate_restore"],
        "MS_OVERRUN_HOLD_PTRS": 0x000D24E0 + delta,
        "MS_OVERRUN_CUT_PTRS": 0x000D3540 + delta,
        "MS_OVERRUN_RESTORE_PTRS": 0x000D3554 + delta,
        "MS_OVERRUN_INTERMEDIATE_RESTORE_PTRS": 0x000D3528 + delta,
        "MS_IGNITION_STOCK_WRAPPER": sym["ignition_lookup"],
        "MS_IGNITION_PRIMARY_BASE": fam[
            "ignition_surface_hot" if vq37 else "high_octane_timing_state"
        ],
        "MS_IGNITION_SECONDARY_BASE": fam[
            "ignition_surface_cold" if vq37 else "high_detonation_timing_state"
        ],
        "MS_IGNITION_PRIMARY_PTRS": 0x000D3568 + delta,
        "MS_IGNITION_SECONDARY_PTRS": 0x000D357C + delta,
        "MS_FUEL_COMP_STOCK_WRAPPER": sym["fuel_compensation_lookup"],
        "MS_FUEL_COMP_BASE": fam[
            "fuel_compensation_main_default" if vq37 else "fuel_compensation_main"
        ],
        "MS_FUEL_COMP_PTRS": 0x000D35A4 + delta,
        "MS_IDLE_IGNITION_STOCK_WRAPPER": sym["idle_ignition_lookup"],
        "MS_COLD_IDLE_IGNITION_BASE": fam["cold_idle_ignition_timing"],
        "MS_IDLE_IGNITION_BASE": fam[
            "idle_ignition_timing_default" if vq37 else "idle_ignition_timing"
        ],
        "MS_COLD_IDLE_IGNITION_PTRS": 0x000D4040 + delta,
        "MS_IDLE_IGNITION_PTRS": 0x000D4054 + delta,
        # Feedback wrapper & engine
        "MS_FEEDBACK_STOCK_SERIALIZER": sym["feedback_serializer"],
        "MS_FEEDBACK_MIL_BYTE": sym["mil_byte_address"],
        "MS_FEEDBACK_MIL_MASK": cf.mil_mask,
        "MS_FEEDBACK_PRESERVE_STOCK_MIL": 0 if single_exhaust else 1,
        # Cruise-free selector, feedback, and menu
        "CF_ROM_BASE": cf.rom.start,
        "CF_RAM_BASE": cf.ram.start,
        "CF_RPM_COARSE_16BIT": 0 if single_exhaust else 1,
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
        "CF_STOCK_TACH_180": hooks["tach_180_serializer"].stock,
        "CF_TACH_180_PAYLOAD": sym["tach_180_payload_address"],
        "CF_STOCK_TACH_1F9": hooks["tach_1f9_serializer"].stock,
        "CF_TACH_1F9_PAYLOAD": sym["tach_1f9_payload_address"],
        # EEPROM persistence
        "EE_ROM_BASE": ee.rom.start,
        "EE_RAM_BASE": ee.ram.start,
        "EE_TELEMETRY_STATUS": 0xFFFF5E07 + ram_delta,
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
        # Limiter shared pointer
        "MS_THROTTLE_PTRS": 0x000D35CC + delta,
    }
    symbols.update(_cvtc_and_limiter_symbols(profile, base_map))
    if profile.capabilities.can_telemetry:
        symbols.update(
            _can_telemetry_symbols(profile, base_can, mailbox_allocation=mailbox_allocation)
        )
    symbols.update(_live_tuning_symbols(profile, mailbox_allocation=mailbox_allocation))
    return symbols


@cache
def _symbols_for_layout_cached(layout_id: str) -> dict[str, int]:
    return symbols_for_profile(rom_address_profiles.profile_for_layout(layout_id))


def symbols_for_layout(
    layout_id: str,
    *,
    mailbox_allocation: mailbox.MailboxAllocation | None = None,
) -> dict[str, int]:
    """Return the complete ``{SYMBOL_NAME: int}`` binding table for ``layout_id``."""
    key = str(layout_id).lower()
    if key not in SUPPORTED_LAYOUTS:
        raise ValueError(
            f"unsupported target layout {layout_id!r}; supported: {', '.join(SUPPORTED_LAYOUTS)}"
        )
    if mailbox_allocation is None:
        return dict(_symbols_for_layout_cached(key))
    return symbols_for_profile(
        rom_address_profiles.profile_for_layout(key),
        mailbox_allocation=mailbox_allocation,
    )


@cache
def _symbols_for_rom_cached(rom: str) -> dict[str, int]:
    return symbols_for_profile(rom_address_profiles.profile_for_rom(rom))


def symbols_for_rom(
    rom: str,
    *,
    image: bytes | bytearray | None = None,
) -> dict[str, int]:
    """Return the complete ``{SYMBOL_NAME: int}`` binding table for ``rom``."""
    target = str(rom).upper()
    if target not in SUPPORTED_ROMS:
        raise ValueError(f"unsupported target ROM {rom!r}; supported: {', '.join(SUPPORTED_ROMS)}")
    if image is None:
        return dict(_symbols_for_rom_cached(target))
    profile = rom_address_profiles.profile_for_rom(target)
    alloc = mailbox.allocate_mailboxes(
        image,
        profile.hcan1_mailbox_table,
        require_table_tx=True,
    )
    return symbols_for_profile(profile, mailbox_allocation=alloc)


def _format_equ_value(value: int) -> str:
    if value < 0:
        return f"-0x{-value:X}"
    if value > 0xFFFF:
        return f"0x{value:08X}"
    return f"0x{value:X}"


def render_equ_header(
    rom_or_layout: str,
    *,
    symbols: Mapping[str, int] | None = None,
) -> str:
    """Render a GNU SH-2E ``.equ`` header defining every target binding for a ROM or layout."""
    raw = str(rom_or_layout)
    if raw in SUPPORTED_LAYOUTS:
        label = raw
        resolved = symbols_for_layout(label) if symbols is None else dict(symbols)
    elif raw.upper() in SUPPORTED_ROMS:
        label = raw.upper()
        resolved = symbols_for_rom(label) if symbols is None else dict(symbols)
    elif raw.lower() in SUPPORTED_LAYOUTS:
        label = raw.lower()
        resolved = symbols_for_layout(label) if symbols is None else dict(symbols)
    else:
        label = raw.upper()
        resolved = symbols_for_rom(label) if symbols is None else dict(symbols)
    lines = [
        f"// Auto-generated SH-2E .equ symbol header for target {label}.",
        (
            "// Sources: patches/rom-address-profiles.toml, "
            "patches/runtime-bindings.toml, layout manifests."
        ),
    ]
    lines.extend(f".equ {name}, {_format_equ_value(resolved[name])}" for name in sorted(resolved))
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rom",
        required=True,
        help=(
            f"Target ROM ({', '.join(SUPPORTED_ROMS)}) or layout ({', '.join(SUPPORTED_LAYOUTS)})."
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path for the .equ header (stdout when omitted).",
    )
    args = parser.parse_args(argv)
    rendered = render_equ_header(args.rom)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
