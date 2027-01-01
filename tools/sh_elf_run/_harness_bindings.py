"""Typed C header emitters for relocated SH-2E simulator harnesses.

Replaces legacy hex-regex substitution in C harness templates with explicit
typed ``#define`` headers generated directly from projected layouts and
authoritative ROM address profiles.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from patches import rom_address_profiles, runtime_targets, target_symbols
from tools.mapkit import vq37_native_fuel_cut
from tools.rom_builder import mailbox

if TYPE_CHECKING:
    from pathlib import Path

__all__ = [
    "write_can_bindings_header",
    "write_map_bindings_header",
]


def _fmt_u32(value: int) -> str:
    return f"0x{value:08x}U"


def _family_row(
    label: str,
    adapter: str,
    canonical: int,
    byte_length: int,
    copies: tuple[int, ...],
) -> str:
    slots = ", ".join(_fmt_u32(addr) for addr in (canonical, *copies))
    return f'    {{"{label}", {adapter}, {_fmt_u32(canonical)}, {byte_length}U, {{{slots}}}}},'


def _adapter_family_rows(
    target: runtime_targets.RuntimeTarget,
    profile: rom_address_profiles.AddressProfile,
) -> list[str]:
    fam = target.map_layout.family_by_key
    vq37 = profile.is_vq37
    dual_cvtc = profile.has_dual_cvtc

    def row(label: str, adapter: str, key: str) -> str:
        item = fam[key]
        return _family_row(label, adapter, item.canonical_address, item.byte_length, item.copies)

    rows = [
        row("legacy_over_run_fuel_cut", "OVER_RUN_ADAPTER", "over_run_fuel_cut"),
        row("legacy_over_run_fuel_restore", "OVER_RUN_ADAPTER", "over_run_fuel_restore"),
        row("over_run_fuel_hold", "FULL_DFCO_ADAPTER", "over_run_fuel_hold"),
        row("over_run_fuel_cut", "FULL_DFCO_ADAPTER", "over_run_fuel_cut"),
        row("over_run_fuel_restore", "FULL_DFCO_ADAPTER", "over_run_fuel_restore"),
        row(
            "over_run_fuel_intermediate_restore",
            "FULL_DFCO_ADAPTER",
            "over_run_fuel_intermediate_restore",
        ),
    ]
    if vq37:
        rows.extend(
            (
                row("ignition_surface_hot", "IGNITION_ADAPTER", "ignition_surface_hot"),
                row("ignition_surface_cold", "IGNITION_ADAPTER", "ignition_surface_cold"),
                row(
                    "fuel_compensation_main",
                    "FUEL_COMP_ADAPTER",
                    "fuel_compensation_main_default",
                ),
                row(
                    "fuel_compensation_main_alternate",
                    "FUEL_COMP_ADAPTER",
                    "fuel_compensation_main_alternate",
                ),
            )
        )
    else:
        rows.extend(
            (
                row("high_octane_timing_state", "IGNITION_ADAPTER", "high_octane_timing_state"),
                row(
                    "high_detonation_timing_state",
                    "IGNITION_ADAPTER",
                    "high_detonation_timing_state",
                ),
                row("fuel_compensation_main", "FUEL_COMP_ADAPTER", "fuel_compensation_main"),
            )
        )
        if dual_cvtc:
            rows.extend(
                (
                    row("intake_cvtc_target", "CVTC_TARGET_ADAPTER", "intake_cvtc_target"),
                    row(
                        "exhaust_cvtc_target",
                        "SECONDARY_CVTC_TARGET_ADAPTER",
                        "exhaust_cvtc_target",
                    ),
                )
            )
        else:
            rows.append(row("exhaust_cvtc_target", "CVTC_TARGET_ADAPTER", "exhaust_cvtc_target"))

    if profile.has_ignition_state_surfaces:
        rows.extend(
            row(state_key, "IGNITION_STATE_ADAPTER", state_key)
            for state_key in (
                "ignition_surface_state_3",
                "ignition_surface_state_4",
                "ignition_surface_state_5",
                "ignition_surface_state_6_7",
            )
        )

    idle_key = "idle_ignition_timing_default" if vq37 else "idle_ignition_timing"
    rows.extend(
        (
            row("cold_idle_ignition_timing", "IDLE_IGNITION_ADAPTER", "cold_idle_ignition_timing"),
            row("idle_ignition_timing", "IDLE_IGNITION_ADAPTER", idle_key),
        )
    )
    if vq37:
        rows.extend(
            (
                row(
                    "cold_idle_ignition_timing_pool_2",
                    "IDLE_IGNITION_POOL_2_ADAPTER",
                    "cold_idle_ignition_timing",
                ),
                row(
                    "idle_ignition_timing_alternate",
                    "IDLE_IGNITION_POOL_2_ADAPTER",
                    "idle_ignition_timing_alternate",
                ),
            )
        )
    return rows


def _pass_through_rows(
    target: runtime_targets.RuntimeTarget,
    profile: rom_address_profiles.AddressProfile,
) -> list[str]:
    fam = target.map_layout.family_by_key
    vq37 = profile.is_vq37
    dual_cvtc = profile.has_dual_cvtc
    symbols = profile.map_symbol_by_key

    def pt(label: str, adapter: str, addr: int) -> str:
        return f'    {{"{label}", {adapter}, {_fmt_u32(addr)}}},'

    gated = profile.has_gated_ignition
    ignition_cold = symbols["ignition_gated_surface_1"] if gated else 0x0000991A
    rows = [
        pt("overrun_bosch_cut", "OVER_RUN_ADAPTER", fam["over_run_fuel_hold"].canonical_address),
        pt(
            "overrun_bosch_restore",
            "OVER_RUN_ADAPTER",
            fam["over_run_fuel_intermediate_restore"].canonical_address,
        ),
        pt("full_dfco_unknown", "FULL_DFCO_ADAPTER", 0x0001298D),
        pt("ignition_cold", "IGNITION_ADAPTER", ignition_cold),
    ]
    if gated:
        rows.extend(
            (
                pt(
                    "ignition_gated_surface_2",
                    "IGNITION_ADAPTER",
                    symbols["ignition_gated_surface_2"],
                ),
                pt(
                    "ignition_gated_surface_3",
                    "IGNITION_ADAPTER",
                    symbols["ignition_gated_surface_3"],
                ),
            )
        )
    rows.append(pt("fuel_compensation_unknown", "FUEL_COMP_ADAPTER", 0x0000A29B))
    if vq37:
        rows.append(pt("idle_ignition_pool_2_hidden", "IDLE_IGNITION_POOL_2_ADAPTER", 0x000121A6))
    else:
        rows.append(pt("cvtc_target_unknown", "CVTC_TARGET_ADAPTER", 0x0000B33B))
    if dual_cvtc:
        rows.append(
            pt(
                "secondary_cvtc_target_unknown",
                "SECONDARY_CVTC_TARGET_ADAPTER",
                fam["exhaust_cvtc_target"].canonical_address + 1,
            )
        )
    if profile.has_ignition_state_surfaces:
        rows.append(
            pt(
                "ignition_state_unknown",
                "IGNITION_STATE_ADAPTER",
                fam["ignition_surface_state_3"].canonical_address + 1,
            )
        )
    rows.append(pt("idle_ignition_hidden", "IDLE_IGNITION_ADAPTER", 0x000121A6))
    return rows


def _macro_block(name: str, body_lines: list[str]) -> list[str]:
    joined = [f"{line} \\" for line in body_lines]
    return [f"#define {name} \\", *joined, ""]


def write_map_bindings_header(
    target: runtime_targets.RuntimeTarget,
    build_dir: Path,
) -> str:
    """Write ``<rom>-map-bindings.h`` with typed map-switching harness constants."""
    layout = target.map_layout
    profile = rom_address_profiles.profile_for_rom(target.rom)
    symbols = profile.map_symbol_by_key
    code = layout.code_region_by_key
    fam = layout.family_by_key
    vq37 = profile.is_vq37
    ascd_mask = runtime_targets.ascd_main_mask(profile.layout_id)
    throttle_fam = fam["rev_limit_throttle_cut"]
    fuel_stock = 0x0000934E if vq37 else fam["rev_limit_fuel_cut"].canonical_address
    throttle_runtime = symbols.get("throttle_runtime", 0xFFFF1796)

    lines = [
        f"#define RAM_SENTINEL_BASE {_fmt_u32(layout.ram.reservation.start - 0x10)}",
        "#define RAM_SENTINEL_SIZE 0x60U",
        f"#define RAM_RESERVATION_START {_fmt_u32(layout.ram.reservation.start)}",
        f"#define RAM_RESERVATION_END {_fmt_u32(layout.ram.reservation.end)}",
        f"#define SELECTOR_STATE {_fmt_u32(layout.ram.selector.start)}",
        f"#define FUEL_SHADOW {_fmt_u32(layout.ram.fuel_cut_shadow.start)}",
        f"#define FUEL_SHADOW_SIZE {layout.ram.fuel_cut_shadow.size}U",
        f"#define THROTTLE_SHADOW {_fmt_u32(layout.ram.throttle_shadow.start)}",
        f"#define THROTTLE_SHADOW_SIZE {layout.ram.throttle_shadow.size}U",
        f"#define THROTTLE_RUNTIME {_fmt_u32(throttle_runtime)}",
        f"#define CURRENT_CODE {_fmt_u32(symbols['button_state'])}",
        f"#define ASCD_STATUS {_fmt_u32(symbols['ascd_state'])}",
        f"#define ASCD_MAIN 0x{ascd_mask:02x}U",
        "#define ASCD_FOREIGN_FLAGS ((uint8_t)~ASCD_MAIN)",
        f"#define DIAGNOSTIC_STATUS {_fmt_u32(symbols['diagnostic_state'])}",
        f"#define PAYLOAD {_fmt_u32(layout.feedback.payload_start)}",
        f"#define SELECTOR_HOST {_fmt_u32(code['selector_host'].entry)}",
        f"#define OVER_RUN_ADAPTER {_fmt_u32(code['overrun_adapter'].entry)}",
        f"#define FULL_DFCO_ADAPTER {_fmt_u32(code['full_dfco_adapter'].entry)}",
        f"#define IGNITION_ADAPTER {_fmt_u32(code['ignition_adapter'].entry)}",
        f"#define FUEL_COMP_ADAPTER {_fmt_u32(code['fuel_compensation_adapter'].entry)}",
        f"#define FEEDBACK_WRAPPER {_fmt_u32(code['cruise_feedback_wrapper'].entry)}",
        f"#define LIMITER_COMMIT {_fmt_u32(code['limiter_commit'].entry)}",
        f"#define FEEDBACK_COUNTS {_fmt_u32(layout.feedback.phase_counts_address)}",
        f"#define IDLE_IGNITION_ADAPTER {_fmt_u32(code['idle_ignition_adapter'].entry)}",
        f"#define FUEL_STOCK {_fmt_u32(fuel_stock)}",
        f"#define THROTTLE_STOCK {_fmt_u32(throttle_fam.stock_container_start)}",
        f"#define THROTTLE_SELECTED_OFFSET {layout.ram.throttle_selected_offset}U",
    ]
    if profile.is_vq37:
        lines.extend(
            (
                "#ifndef ARCH_CVTC_VVEL_INTAKE",
                "#define ARCH_CVTC_VVEL_INTAKE 1",
                "#endif",
            )
        )
    if profile.has_dual_cvtc:
        lines.extend(
            (
                "#ifndef ARCH_CVTC_DUAL",
                "#define ARCH_CVTC_DUAL 1",
                "#endif",
            )
        )
    if "cvtc_target_adapter" in code:
        lines.append(f"#define CVTC_TARGET_ADAPTER {_fmt_u32(code['cvtc_target_adapter'].entry)}")
    if "secondary_cvtc_target_adapter" in code:
        lines.append(
            "#define SECONDARY_CVTC_TARGET_ADAPTER "
            f"{_fmt_u32(code['secondary_cvtc_target_adapter'].entry)}"
        )
    if "idle_ignition_pool_2_adapter" in code:
        lines.append(
            "#define IDLE_IGNITION_POOL_2_ADAPTER "
            f"{_fmt_u32(code['idle_ignition_pool_2_adapter'].entry)}"
        )
    if profile.has_ignition_state_surfaces:
        lines.extend(
            (
                "#ifndef ARCH_IGN_STATE",
                "#define ARCH_IGN_STATE 1",
                "#endif",
                f"#define IGNITION_STATE_ADAPTER {_fmt_u32(code['ignition_state_adapter'].entry)}",
            )
        )
    if profile.has_gated_ignition:
        lines.extend(
            (
                "#ifndef ARCH_IGN_GATED",
                "#define ARCH_IGN_GATED 1",
                "#endif",
            )
        )

    if vq37:
        native = vq37_native_fuel_cut.load_registry()[target.rom]
        caps = fam["rev_limit_fuel_cut_caps"]
        curves = fam["rev_limit_fuel_cut_curves"]
        lines.extend(
            (
                f"#define NATIVE_ACTIVE_MASK 0x{native.state_active_mask:02x}U",
                f"#define NATIVE_ARMED_MASK 0x{native.state_armed_mask:02x}U",
                f"#define NATIVE_FUEL_CUT {_fmt_u32(native.function_address)}",
                f"#define NATIVE_SELECTOR {_fmt_u32(native.selector_address)}",
                f"#define NATIVE_RPM {_fmt_u32(native.rpm_address)}",
                f"#define NATIVE_STATE {_fmt_u32(native.state_address)}",
                (
                    "#define NATIVE_ARMED_STATE "
                    f"{_fmt_u32(native.state_armed_address or native.state_address)}"
                ),
                f"#define NATIVE_DELAY {_fmt_u32(native.delay_address)}",
                "#define ARCH_FUEL_CAP_SLOTS_INIT "
                + ", ".join(_fmt_u32(a) for a in (caps.canonical_address, *caps.copies)),
                "#define ARCH_FUEL_CURVE_SLOTS_INIT "
                + ", ".join(_fmt_u32(a) for a in (curves.canonical_address, *curves.copies)),
            )
        )
    else:
        fuel = fam["rev_limit_fuel_cut"]
        lines.append(
            "#define ARCH_FUEL_SLOTS_INIT "
            + ", ".join(_fmt_u32(a) for a in (fuel.canonical_address, *fuel.copies))
        )

    lines.append(
        "#define ARCH_THROTTLE_SLOTS_INIT "
        + ", ".join(_fmt_u32(a) for a in (throttle_fam.canonical_address, *throttle_fam.copies))
    )
    lines.extend(_macro_block("ARCH_ADAPTER_FAMILIES_INIT", _adapter_family_rows(target, profile)))
    lines.extend(_macro_block("ARCH_PASS_THROUGHS_INIT", _pass_through_rows(target, profile)))

    header_name = f"{target.rom.lower()}-map-bindings.h"
    (build_dir / header_name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return header_name


def write_can_bindings_header(
    target: runtime_targets.RuntimeTarget,
    build_dir: Path,
    *,
    profile: rom_address_profiles.AddressProfile | None = None,
    mailbox_allocation: mailbox.MailboxAllocation | None = None,
) -> str:
    """Write ``<rom>-can-bindings.h`` with typed CAN telemetry harness constants."""
    layout = target.telemetry_layout
    if layout is None:
        raise ValueError(f"{target.rom}: missing telemetry layout")
    cf = target.map_layout.cruise_free
    if cf is None:
        raise ValueError(f"{target.rom}: missing cruise_free map layout")
    active_profile = (
        rom_address_profiles.profile_for_rom(target.rom) if profile is None else profile
    )
    code = layout.code_region_by_key
    can_sym = active_profile.can_symbol_by_key
    if mailbox_allocation is None:
        scan = mailbox.scan_mailbox_table(
            target.stock_image.data, active_profile.hcan1_mailbox_table
        )
        use_icc_fallback = not scan.table_free_mailboxes
        alloc = mailbox.allocate_mailboxes(
            target.stock_image.data,
            active_profile.hcan1_mailbox_table,
            preferred_tx=layout.mailbox_index,
            preferred_rx=layout.control_mailbox,
            require_table_tx=not use_icc_fallback,
            allow_off_table_mb31_mb0_fallback=use_icc_fallback,
        )
    else:
        alloc = mailbox_allocation
    syms = target_symbols.symbols_for_profile(active_profile, mailbox_allocation=alloc)
    has_lc = 1 if syms["SIBLING_LC_CFG"] != 0 else 0
    has_ri = 1 if syms["SIBLING_RI_CFG"] != 0 else 0
    off_table_tx = 1 if syms.get("CAN_TX_OFF_TABLE_INIT", 0) != 0 else 0
    tail_chain = 1 if active_profile.uses_tail_chain_completion else 0
    lines = [
        f"#define CAN_HAS_LC {has_lc}",
        f"#define CAN_HAS_RI {has_ri}",
        f"#define CAN_TX_OFF_TABLE_INIT {off_table_tx}",
        f"#define CAN_COMPLETION_TAIL_CHAIN {tail_chain}",
        f"#define CF_PORT_READY_MASK 0x{cf.port_ready_mask:02x}U",
        f"#define CF_HCAN1_INIT_MASK 0x{cf.hcan1_init_mask:02x}U",
        f"#define TELEMETRY_STATE {_fmt_u32(layout.ram.state.start)}",
        f"#define TELEMETRY_ACTIVE_SIZE 0x{layout.ram.active.size:x}U",
        f"#define BANK_A {_fmt_u32(layout.ram.bank_a.start)}",
        f"#define BANK_B {_fmt_u32(layout.ram.bank_b.start)}",
        "#define BANK_STRIDE 10U",
        f"#define WATCH_STATE {_fmt_u32(layout.ram.watch.start)}",
        f"#define CONFIG {_fmt_u32(layout.configuration.start)}",
        f"#define TABLE {_fmt_u32(layout.assembly_unit_by_key['tables'].span.start)}",
        f"#define MAIN_WRAPPER {_fmt_u32(code['main_wrapper'].entry)}",
        f"#define KNOCK_WRAPPER {_fmt_u32(code['knock_wrapper'].entry)}",
        f"#define STARTUP_WRAPPER {_fmt_u32(code['startup_wrapper'].entry)}",
        f"#define MAP_SELECTOR_STATE {_fmt_u32(target.map_layout.ram.selector.start)}",
        f"#define CAPTURE {_fmt_u32(code['capture'].entry)}",
        f"#define WATCH_SLOT {_fmt_u32(code['watch_slot'].entry)}",
        f"#define CRC16_ENTRY {_fmt_u32(code['watch_slot'].entry + 0x50)}",
        f"#define BUILD_BANK {_fmt_u32(code['build_bank'].entry)}",
        f"#define KNOCK_MARGIN_WRAPPER {_fmt_u32(code['knock_margin_wrapper'].entry)}",
        f"#define REQUEST_FRAME {_fmt_u32(code['request_frame'].entry)}",
        f"#define SLE1_ISR {_fmt_u32(code['sle1_isr'].entry)}",
        f"#define COMPLETION {_fmt_u32(code['completion'].entry)}",
        f"#define CONTROL_DISPATCH {_fmt_u32(code['control_dispatch'].entry)}",
        f"#define HCAN1_INIT_WRAPPER {_fmt_u32(code['hcan1_init_wrapper'].entry)}",
        f"#define CONTROL_POLL {_fmt_u32(code['control_poll'].entry)}",
        f"#define ECU_CONTROL_DISPATCH {_fmt_u32(code['ecu_control'].entry)}",
        f"#define CF_RAM_BASE {_fmt_u32(cf.ram.start)}",
        f"#define LC_STATE_BASE {_fmt_u32(syms['SIBLING_LC_STATE'])}",
        f"#define LC_LIVE_ADJ_BASE {_fmt_u32(syms['SIBLING_LC_LIVE_ADJ'])}",
        f"#define RI_CAN_CMD_ADDR {_fmt_u32(syms['SIBLING_RI_CAN_CMD'])}",
        f"#define LC_CONFIG_ADDR {_fmt_u32(syms['SIBLING_LC_CFG'])}",
        f"#define MSCF_CONFIG_ADDR {_fmt_u32(cf.config.start)}",
        f"#define RI_CONFIG_ADDR {_fmt_u32(syms['SIBLING_RI_CFG'])}",
        f"#define PORT_READY_BYTE {_fmt_u32(cf.port_state_address)}",
        f"#define HCAN1_INIT_BYTE {_fmt_u32(cf.hcan1_state_address)}",
        f"#define APP1_WORD {_fmt_u32(cf.app1_address)}",
        f"#define APP2_WORD {_fmt_u32(cf.app2_address)}",
        f"#define KNOCK_COUNT {_fmt_u32(can_sym['knock_count'])}",
        f"#define KNOCK_MASK {_fmt_u32(can_sym['knock_mask'])}",
        f"#define KNOCK_SELECTOR {_fmt_u32(can_sym['knock_selector_config'])}",
        f"#define KNOCK_CHANNEL_PRIMARY {_fmt_u32(can_sym['knock_channel_primary'])}",
        f"#define KNOCK_CHANNEL_ALTERNATE {_fmt_u32(can_sym['knock_channel_alternate'])}",
        f"#define KNOCK_METRIC {_fmt_u32(can_sym['knock_metric_base'])}",
        f"#define KNOCK_THRESHOLD {_fmt_u32(can_sym['knock_threshold_base'])}",
        f"#define TXPR1 {_fmt_u32(layout.txpr_address)}",
        f"#define TXACK1 {_fmt_u32(layout.txack_address)}",
        f"#define ABACK1 {_fmt_u32(layout.aback_address)}",
        f"#define TX_MBIMR1 {_fmt_u32(layout.tx_mbimr_address)}",
        f"#define IRR1 {_fmt_u32(syms['CAN_IRR1'])}",
        f"#define RXPR1 {_fmt_u32(layout.control_rxpr_address)}",
        f"#define RFPR1 {_fmt_u32(layout.control_rfpr_address)}",
        f"#define MBIMR1 {_fmt_u32(layout.control_mbimr_address)}",
        f"#define UMSR1 {_fmt_u32(layout.control_umsr_address)}",
        f"#define MAILBOX_CTRL {_fmt_u32(layout.mailbox_address)}",
        f"#define MAILBOX_DATA {_fmt_u32(layout.mailbox_address + 8)}",
        f"#define CONTROL_MAILBOX {_fmt_u32(layout.control_mailbox_address)}",
        f"#define CONTROL_MAILBOX_DATA {_fmt_u32(layout.control_mailbox_address + 8)}",
        f"#define CONTROL_MAILBOX_MASK 0x{layout.control_mailbox_mask:04x}U",
        f"#define MAILBOX26_MASK 0x{layout.mailbox_mask:04x}U",
        f"#define MAILBOX28_MASK 0x{0x0800 if layout.mailbox_mask == 0x1000 else 0x1000:04x}U",
        f"#define WATCH_BELOW_ADDR {_fmt_u32(syms['CAN_DYN_WINDOW_START'] - 1)}",
    ]
    if not active_profile.uses_tail_chain_completion and "stock_activity_state" in can_sym:
        lines.append(f"#define STOCK_ACTIVITY {_fmt_u32(can_sym['stock_activity_state'])}")
    header_name = f"{target.rom.lower()}-can-bindings.h"
    (build_dir / header_name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return header_name
