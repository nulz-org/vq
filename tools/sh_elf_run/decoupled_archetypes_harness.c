/* Executable SH-2E GDB simulator harness for decoupled archetype modes:
 *   CASE_RI_STANDALONE     - 7MFK Rotational Idle without Map Switching / LC
 *   CASE_LC_STANDALONE     - 7MFK Launch Control without Map Switching
 *   CASE_LT_7MFK_STANDALONE - 7MFK Live Tuning standalone CAN (custom 0x6A0)
 *   CASE_LT_1ME3B_LAYERED  - 1ME3B Live Tuning layered on CAN Telemetry (0x6B0)
 *
 * Runs unmodified Layer-0 build_rom() images with VQ_SH_HIGH_RAM_BASE=0x01000000.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "decoupled_case.h"

#define RAM_BASE      0x01000000U
#define RAM_ADDR(hi)  (RAM_BASE + ((hi) & 0xFFFFU))

extern uint32_t invoke_r0(uint32_t entry);

static volatile uint8_t *u8p(uint32_t addr) {
    return (volatile uint8_t *)(uintptr_t)addr;
}

static volatile uint16_t *u16p(uint32_t addr) {
    return (volatile uint16_t *)(uintptr_t)addr;
}

static volatile uint32_t *u32p(uint32_t addr) {
    return (volatile uint32_t *)(uintptr_t)addr;
}

static uint32_t checks_passed = 0U;

static void check_eq(const char *label, uint32_t actual, uint32_t expected) {
    if (actual != expected) {
        printf("FAIL %s: actual=0x%08lx expected=0x%08lx\n",
               label, (unsigned long)actual, (unsigned long)expected);
        exit(1);
    }
    checks_passed++;
}

static void fill_bytes(uint32_t addr, uint32_t count, uint8_t value) {
    uint32_t i;
    for (i = 0U; i < count; i++) {
        *u8p(addr + i) = value;
    }
}

#if defined(CASE_LT_7MFK_STANDALONE) || defined(CASE_LT_1ME3B_LAYERED)
static uint16_t crc16_ccitt_6(const uint8_t b[6]) {
    uint16_t crc = 0xFFFFU;
    uint32_t i;
    uint32_t bit;
    for (i = 0U; i < 6U; i++) {
        crc ^= (uint16_t)((uint16_t)b[i] << 8);
        for (bit = 0U; bit < 8U; bit++) {
            if ((crc & 0x8000U) != 0U) {
                crc = (uint16_t)((crc << 1) ^ 0x1021U);
            } else {
                crc = (uint16_t)(crc << 1);
            }
        }
    }
    return crc;
}

static void load_rx_cmd(uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4, uint8_t b5) {
    uint8_t payload[6] = {b0, b1, b2, b3, b4, b5};
    uint16_t crc = crc16_ccitt_6(payload);
    uint32_t mb = RAM_ADDR(LT_RX_MAILBOX_ADDR);
    *u16p(RAM_ADDR(LT_RXPR_ADDR) + 0x08U) = 0U; /* clear RFPR */
    *u16p(RAM_ADDR(LT_RXPR_ADDR) + 0x18U) = 0U; /* clear UMSR */
    *u16p(mb + 0x00U) = 0x0000U;                /* std data frame (RTR=0, IDE=0) */
    *u8p(mb + 0x05U) = 0x08U;                   /* DLC = 8 */
    *u16p(mb + 0x08U) = (uint16_t)(((uint16_t)b0 << 8) | b1);
    *u16p(mb + 0x0AU) = (uint16_t)(((uint16_t)b2 << 8) | b3);
    *u16p(mb + 0x0CU) = (uint16_t)(((uint16_t)b4 << 8) | b5);
    *u16p(mb + 0x0EU) = crc;
    *u16p(RAM_ADDR(LT_RXPR_ADDR)) = (uint16_t)LT_RX_MASK_VAL;
}

static void reset_tx_hw_idle(void) {
    *u16p(RAM_ADDR(LT_TXPR_ADDR)) = 0U;
    *u16p(RAM_ADDR(LT_TXPR_ADDR) + 0x08U) = 0U;
    *u16p(RAM_ADDR(LT_TXPR_ADDR) + 0x10U) = 0U;
    *u16p(RAM_ADDR(LT_TXPR_ADDR) + 0x18U) = 0U;
}
#endif

#if defined(CASE_RI_STANDALONE)
static void run_case(void) {
    uint32_t ri_ram = RAM_ADDR(RI_STATE_RAM_ADDR);
    uint32_t i;

    fill_bytes(STUB_LOG_ADDR, 64U, 0U);
    fill_bytes(ri_ram, 64U, 0xA5U);
    invoke_r0(RI_STARTUP_ENTRY);
    check_eq("ri_startup_chain", *u32p(STUB_STARTUP_ADDR), 1U);
    for (i = 0U; i < 64U; i++) {
        check_eq("ri_startup_zero", *u8p(ri_ram + i), 0U);
    }

    /* Seed valid stationary conditions EXCEPT no 0x284 frame observed yet. */
    *u8p(RAM_ADDR(RI_PORT_STATE_ADDR)) = (uint8_t)RI_PORT_READY_MASK_VAL;
    *u8p(RAM_ADDR(RI_HCAN1_STATE_ADDR)) = (uint8_t)RI_HCAN1_INIT_MASK_VAL;
    *u8p(RAM_ADDR(RI_PN_BYTE_ADDR)) = 0U;
    *u8p(RAM_ADDR(RI_TCM_TARGET_GEAR_ADDR)) = 0x0AU;
    *u8p(RAM_ADDR(RI_TCM_CURRENT_GEAR_ADDR)) = 0x0AU;
    *u16p(RAM_ADDR(RI_RPM_WORD_ADDR)) = 80U;
    *u16p(RAM_ADDR(RI_APP1_ADDR_VAL)) = 0U;
    *u16p(RAM_ADDR(RI_APP2_ADDR_VAL)) = 0U;
    *u8p(RAM_ADDR(RI_BRAKE_BYTE_ADDR)) = 0U;
    *u8p(RAM_ADDR(RI_ASCD_STATUS_ADDR)) = 0U;
    *u8p(RAM_ADDR(RI_BUTTON_STATE_ADDR)) = 0x20U;
    *u8p(RAM_ADDR(RI_APC_MODE_ADDR)) = 0U;
    *u8p(RAM_ADDR(RI_RX_STATE_ADDR_VAL)) = 0U;
    *u8p(RAM_ADDR(RI_RX_RAW_SPEED_ADDR)) = 0U;
    *u8p(RAM_ADDR(RI_RX_RAW_SPEED_ADDR) + 1U) = 0U;

    /* Must fail closed (abort_reason=7 NOT_STATIONARY) before any 0x284 frame. */
    *u8p(ri_ram + 0x2BU) = 2U; /* CAN ON */
    invoke_r0(RI_ENGINE_ENTRY);
    check_eq("ri_unobserved_stays_idle", *u8p(ri_ram + 0x00U), 0U);
    check_eq("ri_unobserved_reason_not_stat", *u8p(ri_ram + 0x01U), 7U);
    check_eq("ri_unobserved_flags_zero", *u8p(ri_ram + 0x2CU), 0U);

    /* RX dispatch without new-frame bit keeps observed_valid_frame_since_reset == 0. */
    invoke_r0(RI_RX_DISPATCH_ENTRY);
    check_eq("ri_rx_dispatch_called_1", *u32p(STUB_RX_DISPATCH_ADDR), 1U);
    check_eq("ri_no_frame_still_unobserved", *u8p(ri_ram + 0x2CU), 0U);

    /* Observe valid zero-speed 0x284 frame -> flags=3 (observed|valid), age=0, raw=0. */
    *u8p(RAM_ADDR(RI_RX_STATE_ADDR_VAL)) = (uint8_t)RI_RX_NEW_FRAME_MASK_VAL;
    invoke_r0(RI_RX_DISPATCH_ENTRY);
    *u8p(RAM_ADDR(RI_RX_STATE_ADDR_VAL)) = 0U;
    check_eq("ri_observed_flags", *u8p(ri_ram + 0x2CU), 3U);
    check_eq("ri_observed_age", *u8p(ri_ram + 0x2DU), 0U);
    check_eq("ri_observed_raw", *u16p(ri_ram + 0x2EU), 0U);

    /* Request ON via CAN command -> enters ACTIVE on fixed slot 0 (Map 1);
     * second tick runs ri_active_run_control and asserts cut_enable == 1. */
    *u8p(RAM_ADDR(RI_MISFIRE_LATCH_ADDR)) = 0U;
    *u8p(ri_ram + 0x2BU) = 2U;
    invoke_r0(RI_ENGINE_ENTRY);
    check_eq("ri_active_phase", *u8p(ri_ram + 0x00U), 1U);
    check_eq("ri_misfire_acquired", *u8p(RAM_ADDR(RI_MISFIRE_LATCH_ADDR)), 2U);
    invoke_r0(RI_ENGINE_ENTRY);
    check_eq("ri_active_cut_enable", *u8p(ri_ram + 0x04U), 1U);

    /* Injector hook executes cleanly without LC (SIBLING_HAS_LAUNCH_CONTROL=0). */
    *u8p(RAM_ADDR(RI_INJ_PENDING_MASK_ADDR)) = 0x01U;
    invoke_r0(RI_INJECTOR_ENTRY);
    check_eq("ri_inj_callee_called", *u32p(STUB_INJ_CALLEE_ADDR), 1U);
    check_eq("ri_inj_total_events", *u16p(ri_ram + 0x26U), 1U);

    /* Pedal above 260 aborts ACTIVE -> RAMP_OUT (reason=8 PEDAL_PRESSED). */
    *u16p(RAM_ADDR(RI_APP1_ADDR_VAL)) = 261U;
    invoke_r0(RI_ENGINE_ENTRY);
    check_eq("ri_pedal_abort_phase", *u8p(ri_ram + 0x00U), 2U);
    check_eq("ri_pedal_abort_reason", *u8p(ri_ram + 0x01U), 8U);
    *u16p(RAM_ADDR(RI_APP1_ADDR_VAL)) = 0U;

    /* Misfire latch release in injector hook without LC (no null dereference). */
    *u8p(ri_ram + 0x00U) = 0U;
    *u8p(ri_ram + 0x04U) = 0U;
    *u8p(ri_ram + 0x24U) = 14U;
    *u8p(ri_ram + 0x2AU) = 1U;
    *u8p(RAM_ADDR(RI_INJ_PENDING_MASK_ADDR)) = 0x01U;
    invoke_r0(RI_INJECTOR_ENTRY);
    check_eq("ri_misfire_released", *u8p(RAM_ADDR(RI_MISFIRE_LATCH_ADDR)), 0U);
    check_eq("ri_misfire_req_cleared", *u8p(ri_ram + 0x2AU), 0U);

    /* Nonzero 0x284 speed clears stationary_valid (flags=1); gate drop clears observed (0). */
    *u8p(RAM_ADDR(RI_RX_RAW_SPEED_ADDR)) = 0x00U;
    *u8p(RAM_ADDR(RI_RX_RAW_SPEED_ADDR) + 1U) = 0x01U;
    *u8p(RAM_ADDR(RI_RX_STATE_ADDR_VAL)) = (uint8_t)RI_RX_NEW_FRAME_MASK_VAL;
    invoke_r0(RI_RX_DISPATCH_ENTRY);
    check_eq("ri_nonzero_clears_valid", *u8p(ri_ram + 0x2CU), 1U);
    *u8p(RAM_ADDR(RI_PORT_STATE_ADDR)) = 0U;
    invoke_r0(RI_RX_DISPATCH_ENTRY);
    check_eq("ri_gate_drop_clears_observed", *u8p(ri_ram + 0x2CU), 0U);
    check_eq("ri_gate_drop_age_ff", *u8p(ri_ram + 0x2DU), 0xFFU);
    check_eq("ri_gate_drop_raw_ffff", *u16p(ri_ram + 0x2EU), 0xFFFFU);
}
#endif

#if defined(CASE_LC_STANDALONE)
static void run_case(void) {
    uint32_t lc_base = RAM_ADDR(LC_BASE_RAM_ADDR);
    uint32_t lc_ext = RAM_ADDR(LC_EXT_RAM_ADDR);
    uint32_t lc_adj = RAM_ADDR(LC_ADJ_RAM_ADDR);

    fill_bytes(STUB_LOG_ADDR, 64U, 0U);
    fill_bytes(lc_base, 44U, 0x5AU);
    fill_bytes(lc_ext, 64U, 0xA5U);
    invoke_r0(LC_STARTUP_ENTRY);
    check_eq("lc_startup_chain", *u32p(STUB_STARTUP_ADDR), 1U);
    check_eq("lc_startup_state_zero", *u8p(lc_base + 0x00U), 0U);

    /* Stationary launch entry on fixed slot 0 (Map 1) with SIBLING_HAS_MAP_SWITCHING=0. */
    *u8p(RAM_ADDR(LC_PORT_STATE_ADDR)) = (uint8_t)LC_PORT_READY_MASK_VAL;
    *u8p(RAM_ADDR(LC_HCAN1_STATE_ADDR)) = (uint8_t)LC_HCAN1_INIT_MASK_VAL;
    *u16p(RAM_ADDR(LC_VEHICLE_SPEED_ADDR)) = 0U;
    *u8p(RAM_ADDR(LC_RX_RAW_SPEED_ADDR)) = 0U;
    *u8p(RAM_ADDR(LC_RX_RAW_SPEED_ADDR) + 1U) = 0U;
    *u8p(RAM_ADDR(LC_RX_SPEED_AGE_ADDR)) = 0U;
    *u8p(RAM_ADDR(LC_BUTTON_STATE_ADDR)) = 0x20U;
    *u8p(RAM_ADDR(LC_ASCD_STATUS_ADDR)) = 0U;
    *u8p(RAM_ADDR(LC_BRAKE_BYTE_ADDR)) = (uint8_t)LC_BRAKE_MASK_VAL;
    *u16p(RAM_ADDR(LC_PEDAL_ADDR_VAL)) = 0x9000U;
    *u16p(RAM_ADDR(LC_RPM_ADDR_VAL)) = 320U; /* 4000 RPM */
    *u8p(RAM_ADDR(LC_COOLANT_INDEX_ADDR)) = 0x90U;
    *u8p(RAM_ADDR(LC_APC_MODE_ADDR)) = 0U;
    *u8p(RAM_ADDR(LC_CRANK_SYNC_ADDR)) = (uint8_t)LC_SYNC_READY_MASK_VAL;
    *u8p(RAM_ADDR(LC_IGN_OUTPUT_ADDR)) = (uint8_t)LC_IGN_OUTPUT_MASK_VAL;
    *u8p(RAM_ADDR(LC_DWELL_VETO_ADDR)) = 0U;

    invoke_r0(LC_ENGINE_ENTRY);
    check_eq("lc_stationary_active", *u8p(lc_base + 0x00U), 1U);
    check_eq("lc_stationary_branch", *u8p(lc_base + 0x05U), 1U);

    /* Feedback and tach wrappers execute cleanly without MS/CF sibling RAM. */
    invoke_r0(LC_FEEDBACK_ENTRY);
    check_eq("lc_feedback_chain", *u32p(STUB_FEEDBACK_ADDR), 1U);
    invoke_r0(LC_TACH_180_ENTRY);
    check_eq("lc_tach_180_chain", *u32p(STUB_TACH_180_ADDR), 1U);

    /* Without Map Switching (MSCF), live_adjust stays fail-closed (no CF dereference)
     * and rolling launch activates cleanly on fixed slot 0 (Map 1). */
    check_eq("lc_live_adj_fail_closed_off", *u16p(lc_adj + 0x00U), 0U);
    check_eq("lc_live_adj_fail_closed_timer", *u16p(lc_adj + 0x0AU), 0U);
    invoke_r0(LC_STARTUP_ENTRY);
    *u8p(RAM_ADDR(LC_BRAKE_BYTE_ADDR)) = 0U;
    *u16p(RAM_ADDR(LC_VEHICLE_SPEED_ADDR)) = 600U; /* 60.0 km/h */
    *u8p(RAM_ADDR(LC_BUTTON_STATE_ADDR)) = 0x02U;  /* SET/COAST */
    invoke_r0(LC_ENGINE_ENTRY);
    check_eq("lc_rolling_active", *u8p(lc_base + 0x00U), 1U);
    check_eq("lc_rolling_branch", *u8p(lc_base + 0x05U), 2U);
}
#endif

#if defined(CASE_LT_7MFK_STANDALONE)
static void run_case(void) {
    uint32_t lt_state = RAM_ADDR(LT_STATE_RAM_ADDR);
    uint32_t rx_mb = RAM_ADDR(LT_RX_MAILBOX_ADDR);
    uint32_t tx_mb = RAM_ADDR(LT_TX_MAILBOX_ADDR);
    uint32_t ctrl0_rx = (uint32_t)LT_CTRL0_RX_VAL;
    uint32_t ctrl0_tx = (uint32_t)LT_CTRL0_TX_VAL;

    fill_bytes(STUB_LOG_ADDR, 64U, 0U);
    fill_bytes(lt_state, 0x180U, 0x5AU);
    invoke_r0(LT_STARTUP_ENTRY);
    check_eq("lt7_startup_chain", *u32p(STUB_STARTUP_ADDR), 1U);
    check_eq("lt7_state_cleared", *u8p(lt_state + 0x00U), 0U);

    /* Standalone HCAN1 init writes custom 0x6A0 CTRL0 RX/TX & unmasks TX MBIMR. */
    *u16p(RAM_ADDR(LT_TX_MBIMR_ADDR)) = 0xFFFFU;
    *u16p(RAM_ADDR(LT_RXPR_ADDR) + 0x10U) = 0x0000U;
    invoke_r0(LT_HCAN_INIT_ENTRY);
    check_eq("lt7_hcan_init_stock", *u32p(STUB_HCAN_INIT_ADDR), 1U);
    check_eq("lt7_init_ctrl0_rx", *u16p(rx_mb + 0x00U), ctrl0_rx);
    check_eq("lt7_init_ctrl0_tx", *u16p(tx_mb + 0x00U), ctrl0_tx);
    check_eq("lt7_tx_mbimr_unmasked",
             (*u16p(RAM_ADDR(LT_TX_MBIMR_ADDR)) & (uint16_t)LT_TX_MASK_VAL), 0U);

    /* Main wrapper dispatches LT_HELLO (0x20) via standalone CRC-16 and submits reply. */
    reset_tx_hw_idle();
    load_rx_cmd(0x20U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U);
    invoke_r0(LT_MAIN_ENTRY);
    check_eq("lt7_main_stock", *u32p(STUB_MAIN_ADDR), 1U);
    check_eq("lt7_hello_tx_ctrl0", *u16p(tx_mb + 0x00U), ctrl0_tx);
    check_eq("lt7_hello_txpr_set",
             (*u16p(RAM_ADDR(LT_TXPR_ADDR)) & (uint16_t)LT_TX_MASK_VAL) != 0U ? 1U : 0U, 1U);
    check_eq("lt7_hello_reply_hdr", *u16p(tx_mb + 0x08U), 0xA000U);
    check_eq("lt7_tx_active_set", *u8p(lt_state + 0x16U), 1U);

    /* SLE1 ISR retires TXACK, clears lt_tx_active, and tail-chains to stock SLE1. */
    *u16p(RAM_ADDR(LT_TXPR_ADDR)) = 0U;
    *u16p(RAM_ADDR(LT_TXACK_ADDR)) = (uint16_t)LT_TX_MASK_VAL;
    invoke_r0(LT_SLE1_ENTRY);
    check_eq("lt7_sle1_stock_chain", *u32p(STUB_SLE1_ADDR), 1U);
    check_eq("lt7_tx_active_cleared", *u8p(lt_state + 0x16U), 0U);

    /* Unlock, then verify LT_SCALAR_SET(7) fails closed (STATUS_UNAVAILABLE=8) without MS. */
    reset_tx_hw_idle();
    *u8p(lt_state + 0x00U) = 1U; /* unlocked */
    load_rx_cmd(0x2AU, 0x07U, 0x00U, 0x12U, 0x34U, 0x81U);
    invoke_r0(LT_MAIN_ENTRY);
    check_eq("lt7_ms_scalar_unavailable", *u16p(tx_mb + 0x08U), 0xAA09U);
}
#endif

#if defined(CASE_LT_1ME3B_LAYERED)
static void run_case(void) {
    uint32_t lt_state = RAM_ADDR(LT_STATE_RAM_ADDR);
    uint32_t tx_mb = RAM_ADDR(LT_TX_MAILBOX_ADDR);
    uint32_t expected_tx_ctrl0 = (uint32_t)LT_LAYERED_TX_CTRL0_VAL;

    fill_bytes(STUB_LOG_ADDR, 64U, 0U);
    fill_bytes(lt_state, 0x180U, 0x5AU);
    invoke_r0(LT_STARTUP_ENTRY);
    check_eq("lt1m_startup_chain", *u32p(STUB_STARTUP_ADDR), 1U);
    check_eq("lt1m_state_cleared", *u8p(lt_state + 0x00U), 0U);
    invoke_r0(LT_EARLY_ENTRY);
    check_eq("lt1m_early_chain", *u32p(STUB_EARLY_ADDR), 1U);
    invoke_r0(LT_WARM_ENTRY);
    check_eq("lt1m_warm_chain", *u32p(STUB_WARM_ADDR), 1U);

    /* Layered main wrapper pre-dispatches LT_HELLO using CAN_CRC16_ORG & CAN_CFG base_id. */
    *u8p(RAM_ADDR(CAN_TX_ACTIVE_ADDR)) = 0U;
    reset_tx_hw_idle();
    load_rx_cmd(0x20U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U);
    invoke_r0(LT_MAIN_ENTRY);
    check_eq("lt1m_main_stock", *u32p(STUB_MAIN_ADDR), 1U);
    check_eq("lt1m_can_poll_skipped", *u32p(STUB_CAN_POLL_ADDR), 0U);
    check_eq("lt1m_can_capture_called", *u32p(STUB_CAN_CAPTURE_ADDR), 1U);
    check_eq("lt1m_hello_tx_ctrl0", *u16p(tx_mb + 0x00U), expected_tx_ctrl0);
    check_eq("lt1m_hello_reply_hdr", *u16p(tx_mb + 0x08U), 0xA000U);
    check_eq("lt1m_tx_active_set", *u8p(lt_state + 0x16U), 1U);

    /* SLE1 ISR with lt_tx_active==1 retires LT TX and skips CAN_COMPLETION_ORG. */
    *u16p(RAM_ADDR(LT_TXPR_ADDR)) = 0U;
    *u16p(RAM_ADDR(LT_TXACK_ADDR)) = (uint16_t)LT_TX_MASK_VAL;
    invoke_r0(LT_SLE1_ENTRY);
    check_eq("lt1m_sle1_lt_skips_can_comp", *u32p(STUB_CAN_COMPLETION_ADDR), 0U);
    check_eq("lt1m_sle1_stock_1", *u32p(STUB_SLE1_ADDR), 1U);
    check_eq("lt1m_tx_active_cleared", *u8p(lt_state + 0x16U), 0U);

    /* SLE1 ISR with lt_tx_active==0 delegates to CAN_COMPLETION_ORG. */
    invoke_r0(LT_SLE1_ENTRY);
    check_eq("lt1m_sle1_delegates_can_comp", *u32p(STUB_CAN_COMPLETION_ADDR), 1U);
    check_eq("lt1m_sle1_stock_2", *u32p(STUB_SLE1_ADDR), 2U);

    /* Non-LT opcode (0x40) delegates to CAN_CONTROL_POLL_ORG. */
    reset_tx_hw_idle();
    load_rx_cmd(0x40U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U);
    invoke_r0(LT_MAIN_ENTRY);
    check_eq("lt1m_non_lt_delegates_poll", *u32p(STUB_CAN_POLL_ADDR), 1U);

    /* Unlocked VQ37 scalar_id 9 fails closed (STATUS_UNAVAILABLE=8) without MS. */
    reset_tx_hw_idle();
    *u8p(lt_state + 0x00U) = 1U;
    load_rx_cmd(0x2AU, 0x09U, 0x00U, 0x12U, 0x34U, 0x81U);
    invoke_r0(LT_MAIN_ENTRY);
    check_eq("lt1m_vq37_scalar9_unavail", *u16p(tx_mb + 0x08U), 0xAA09U);
}
#endif

int main(void) {
    run_case();
    printf("VQ_SH_ELF_DECOUPLED status=PASS case=%s checks=%lu\n",
           DECOUPLED_CASE_NAME, (unsigned long)checks_passed);
    return 0;
}
