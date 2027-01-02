"""Per-feature stock ROM/RAM symbol resolvers for LC, RI, and LT templates.

Keeps ``patches/target_symbols.py`` compact while sharing exact stock-symbol
bindings between ``target_symbols.py`` and the Layer-0 ``LayoutBuildSpec``
builders in ``patches/_layout_build_spec_{lc_ri,can_lt}.py`` (stdlib-only,
zero ``kb`` imports).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from patches import runtime_bindings
from patches.live_tuning import live_tuning_extract

if TYPE_CHECKING:
    from patches import rom_address_profiles

__all__ = [
    "launch_control_stock_symbols",
    "live_tuning_stock_symbols",
    "rotational_idle_stock_symbols",
]

# 7MFK/JK08A actuator RAM & bitmask bindings not yet generalized in
# rom-address-profiles.toml (shared between target_symbols and LayoutBuildSpec).
_LC_7MFK_ACTUATOR_SYMBOLS: dict[str, int] = {
    "LC_CRANK_SYNC_STATE": 0xFFFF8501,
    "LC_IGN_OUTPUT_STATE": 0xFFFF84EA,
    "LC_DWELL_VETO_FLAG": 0xFFFF8511,
    "LC_DWELL_MASK_ADDR": 0xFFFF13D1,
    "LC_MISFIRE_LATCH": 0xFFFF436F,
    "LC_APC_FALLBACK_MASK": 0x40,
    "LC_SYNC_READY_MASK": 0x80,
    "LC_IGN_OUTPUT_MASK": 0x80,
    "LC_DWELL_VETO_MASK": 0x80,
}

# 7MFK/JK08A Rotational Idle stock ROM/RAM bindings outside map/rolling profiles.
_RI_7MFK_EXTRA_SYMBOLS: dict[str, int] = {
    "RI_ISC_STOCK_TASK": 0x00044910,
    "RI_ISCL_STOCK_TASK": 0x00044408,
    "RI_ISCL_COND_FN": 0x00043BF4,
    "RI_ISCL_UPDATE_FN": 0x00043E62,
    "RI_ISC_FB_WORD": 0xFFFF1230,
    "RI_ISC_ACC_WORD": 0xFFFF121E,
    "RI_ISC_RATCHET_BYTE": 0xFFFF13F7,
    "RI_ISC_LOOKUP_BYTE": 0xFFFF1722,
    "RI_ISCL_PERMIT_BYTE": 0xFFFF2491,
    "RI_ISCL_PERMIT_CLEAR_MASK": 0xBF,
    "RI_AIR_STOCK_TASK": 0x00047732,
    "RI_STFT_STOCK_TASK": 0x0005C910,
    "RI_LTFT_STOCK_FN": 0x00058740,
    "RI_IAVL_STOCK_TASK": 0x00054134,
    "RI_AIR_TARGET_WORD": 0xFFFF122A,
    "RI_STFT_S30_FLAGS": 0xFFFF99C4,
    "RI_STFT_S30_VAL": 0xFFFF9925,
    "RI_IAVL_WORDS": 0xFFFF5708,
    "RI_STFT_S30_MASK": 0x02,
    "RI_APC_FALLBACK_MASK": 0x40,
    "RI_INJ_STOCK_CALLEE": 0x00054D3E,
    "RI_INJ_PENDING_MASK": 0xFFFF2228,
    "RI_MISFIRE_LATCH": 0xFFFF436F,
    "RI_RPM_WORD": 0xFFFF11F4,
    "RI_P0507_RELOAD_ROM": 0x00008BD4,
    "RI_P0507_TIMER": 0xFFFF42CC,
    "RI_PN_BYTE": 0xFFFF4217,
    "RI_PN_MASK": 0x02,
    "RI_TCM_TARGET_GEAR": 0xFFFF266A,
    "RI_TCM_CURRENT_GEAR": 0xFFFF27DE,
}


def _ascd_main_mask(layout_id: str) -> int:
    return 1 << runtime_bindings.layout(layout_id)["ascd_main_bit"]


def launch_control_stock_symbols(profile: rom_address_profiles.AddressProfile) -> dict[str, int]:
    """Return all external stock ROM/RAM symbols and masks for Launch Control templates."""
    if not profile.is_canonical_7mfk:
        raise ValueError(f"{profile.layout_id}: launch_control stock symbols are unsupported")
    cf = profile.cruise_free
    if cf is None:
        raise ValueError(f"{profile.rom}: missing cruise_free profile")
    sym = profile.map_symbol_by_key
    roll = profile.rolling_symbol_by_key
    roll_hooks = profile.rolling_hook_by_key
    map_hooks = profile.map_hook_by_key
    return {
        "LC_STOCK_ASCD_HOST": map_hooks["selector_host_call"].stock,
        "LC_UNSIGNED_DIVIDE": roll["unsigned_divide"],
        "LC_STOCK_DWELL_DIVIDER": roll_hooks["dwell_arming_divider"].stock,
        "LC_APC_MODE": roll["apc_mode"],
        "LC_APC_OUTPUT": roll["apc_output"],
        "LC_FEEDBACK_STATUS_BYTE": sym["feedback_status_byte"],
        "LC_PORT_STATE": sym["port_state_address"],
        "LC_PORT_READY_MASK": cf.port_ready_mask,
        "LC_HCAN1_STATE": sym["hcan1_state_address"],
        "LC_HCAN1_INIT_MASK": cf.hcan1_init_mask,
        "LC_BRAKE_BYTE": sym["brake_address"],
        "LC_BRAKE_MASK": cf.brake_mask,
        "LC_ASCD_STATUS": sym["ascd_state"],
        "LC_ASCD_MAIN_MASK": _ascd_main_mask(profile.layout_id),
        "LC_BUTTON_STATE": sym["button_state"],
        "LC_VEHICLE_SPEED": roll["vehicle_speed"],
        "LC_RPM_ADDR": roll["rpm"],
        "LC_RX_RAW_SPEED": sym["rx_raw_speed_address"],
        "LC_RX_SPEED_AGE": sym["rx_state_address"] + 1,
        "LC_PEDAL_ADDR": roll["pedal"],
        "LC_COOLANT_INDEX": roll["coolant_index"],
        "LC_TACH_180_PAYLOAD": sym["tach_180_payload_address"],
        "LC_TACH_1F9_PAYLOAD": sym["tach_1f9_payload_address"],
        **_LC_7MFK_ACTUATOR_SYMBOLS,
    }


def rotational_idle_stock_symbols(profile: rom_address_profiles.AddressProfile) -> dict[str, int]:
    """Return all external stock ROM/RAM symbols and masks for Rotational Idle templates."""
    if not profile.is_canonical_7mfk:
        raise ValueError(f"{profile.layout_id}: rotational_idle stock symbols are unsupported")
    cf = profile.cruise_free
    if cf is None:
        raise ValueError(f"{profile.rom}: missing cruise_free profile")
    sym = profile.map_symbol_by_key
    roll = profile.rolling_symbol_by_key
    map_hooks = profile.map_hook_by_key
    return {
        "RI_APC_MODE": roll["apc_mode"],
        "RI_APC_OUTPUT": roll["apc_output"],
        "RI_STOCK_IGNITION_CONSUMER": roll["stock_ignition_consumer"],
        "RI_STOCK_RX_DISPATCH": map_hooks["stationary_rx_dispatch"].stock,
        "RI_FEEDBACK_MIL_BYTE": sym["mil_byte_address"],
        "RI_FEEDBACK_MIL_MASK": cf.mil_mask,
        "RI_FEEDBACK_STATUS_BYTE": sym["feedback_status_byte"],
        "RI_BRAKE_BYTE": sym["brake_address"],
        "RI_BRAKE_MASK": cf.brake_mask,
        "RI_BUTTON_STATE": sym["button_state"],
        "RI_ASCD_STATUS": sym["ascd_state"],
        "RI_ASCD_MAIN_MASK": _ascd_main_mask(profile.layout_id),
        "RI_PORT_STATE": sym["port_state_address"],
        "RI_PORT_READY_MASK": cf.port_ready_mask,
        "RI_HCAN1_STATE": sym["hcan1_state_address"],
        "RI_HCAN1_INIT_MASK": cf.hcan1_init_mask,
        "RI_RX_STATE_ADDR": sym["rx_state_address"],
        "RI_RX_NEW_FRAME_MASK": cf.rx_new_frame_mask,
        "RI_RX_RAW_SPEED": sym["rx_raw_speed_address"],
        "RI_APP1_ADDR": sym["app1_address"],
        "RI_APP2_ADDR": sym["app2_address"],
        **_RI_7MFK_EXTRA_SYMBOLS,
    }


def live_tuning_stock_symbols(
    profile: rom_address_profiles.AddressProfile,
    *,
    standalone_can: bool,
    base_can_id: int = 0x6F0,
) -> dict[str, int]:
    """Return all external stock hook/wrapper symbols and flags for Live Tuning templates."""
    can_hooks = profile.can_hook_by_key
    ext = live_tuning_extract.extract_live_tuning_layout(profile.layout_id)
    has_early = ext.startup.has_early_ram_init
    out: dict[str, int] = {
        "LT_VQ37_LIMITERS": 1 if profile.is_vq37 else 0,
        "LT_STANDALONE_CAN": 1 if standalone_can else 0,
        "LT_HAS_EARLY_RAM_INIT": 1 if has_early else 0,
        "LT_MAIN_STOCK": can_hooks["coherent_snapshot_call"].stock,
        "LT_STOCK_SLE1_ISR": can_hooks["hcan1_sle1_vector"].stock,
    }
    if not ext.is_fused:
        out["LT_HAS_IMP2D_INLINE"] = 1 if ext.has_imp2d_inline else 0
    if standalone_can:
        out["LT_HCAN1_INIT_STOCK"] = can_hooks["hcan1_primary_init"].stock
        out["LT_CTRL0_RX"] = (base_can_id + 0x0F) << 4
        out["LT_CTRL0_TX"] = (base_can_id + 0x0E) << 4
    if has_early:
        out["LT_EARLY_RAM_INIT_STOCK"] = ext.startup.early_cold_stock
        out["LT_WARM_RAM_INIT_STOCK"] = ext.startup.early_warm_stock
    out.update(ext.stock_hook_symbols)
    return out
