/* Executable SH-2E GDB 16.3 verification harness for the 33-layout Live Tuning
 * (LTCF v1) firmware gate.
 *
 * Drives both Deep Gate cases (LT_DEEP_MODE == 1) and Layout Smoke Gate cases
 * (LT_DEEP_MODE == 0) across standalone LT, layered CT+LT, MS+LT, and MS+CT+LT
 * builds produced by Layer-0 build_rom() with VQ_SH_HIGH_RAM_BASE=0x01000000.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "lt_fleet_case.h"

#define RAM_BASE     0x01000000U
#define RAM_ADDR(hi) (RAM_BASE + ((hi) & 0xFFFFU))

#define OP_HELLO         0x20U
#define OP_UNLOCK        0x21U
#define OP_REVERT_ALL    0x22U
#define OP_MAP_PREP      0x23U
#define OP_MAP_COMMIT    0x24U
#define OP_UNMAP         0x25U
#define OP_WRITE_SMALL   0x26U
#define OP_SCALAR_SET    0x2AU
#define OP_SCALAR_REVERT 0x2BU
#define OP_READ          0x2CU

#define ST_OK              0U
#define ST_ERR_LOCKED      3U
#define ST_ERR_ARG         4U
#define ST_ERR_BOUNDS      5U
#define ST_ERR_UNAVAILABLE 9U

#define MAP_FLAG_COPY_FLASH 0x01U

#define POST_POOL_SENTINEL 0xA55A3C3CU
#define MACL_SENTINEL      0xCAFEBABEU

struct lt_call_ctx {
    uint32_t entry;
    uint32_t r4;
    uint32_t r5;
    uint32_t r6;
    uint32_t r7;
    uint32_t macl_in;
    uint32_t macl_out;
    uint32_t result_r0;
    uint32_t regs_ok;
};

struct lt_resp {
    uint8_t status;
    uint32_t data32;
};

extern void lt_invoke_ctx(struct lt_call_ctx *ctx);
extern uint32_t lt_invoke_s1_window(uint32_t entry);

static volatile uint8_t *u8p(uint32_t addr) {
    return (volatile uint8_t *)(uintptr_t)addr;
}

static volatile uint16_t *u16p(uint32_t addr) {
    return (volatile uint16_t *)(uintptr_t)addr;
}

static volatile uint32_t *u32p(uint32_t addr) {
    return (volatile uint32_t *)(uintptr_t)addr;
}

static uint16_t read_be16(uint32_t addr) {
    return (uint16_t)(((uint16_t)*u8p(addr) << 8) | (uint16_t)*u8p(addr + 1U));
}

#if LT_DEEP_MODE && LT_HAS_MSCF
static uint32_t read_be32(uint32_t addr) {
    return ((uint32_t)*u8p(addr) << 24) | ((uint32_t)*u8p(addr + 1U) << 16) |
           ((uint32_t)*u8p(addr + 2U) << 8) | (uint32_t)*u8p(addr + 3U);
}
#endif

static uint32_t checks_passed = 0U;

static void check_eq(const char *label, uint32_t actual, uint32_t expected) {
    if (actual != expected) {
        printf("FAIL %s [%s]: actual=0x%08lx expected=0x%08lx\n",
               label, LT_CASE_NAME, (unsigned long)actual, (unsigned long)expected);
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

static uint32_t call_entry(const char *label, uint32_t entry,
                           uint32_t r4, uint32_t r5, uint32_t r6,
                           int check_macl) {
    struct lt_call_ctx ctx;
    ctx.entry = entry;
    ctx.r4 = r4;
    ctx.r5 = r5;
    ctx.r6 = r6;
    ctx.r7 = 0U;
    ctx.macl_in = MACL_SENTINEL;
    ctx.macl_out = 0U;
    ctx.result_r0 = 0U;
    ctx.regs_ok = 0U;
    lt_invoke_ctx(&ctx);
    check_eq(label, ctx.regs_ok, 1U);
    if (check_macl) {
        check_eq("macl_preserved", ctx.macl_out, MACL_SENTINEL);
    }
    return ctx.result_r0;
}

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

static void reset_tx_hw_idle(void) {
    uint32_t txpr = RAM_ADDR(LT_TXPR_ADDR);
    *u16p(txpr + 0x00U) = 0U;
    *u16p(txpr + 0x08U) = 0U;
    *u16p(txpr + 0x10U) = 0U;
    *u16p(txpr + 0x18U) = 0U;
}

static void load_rx_cmd(uint8_t b0, uint8_t b1, uint8_t b2,
                        uint8_t b3, uint8_t b4, uint8_t b5) {
    uint8_t payload[6] = {b0, b1, b2, b3, b4, b5};
    uint16_t crc = crc16_ccitt_6(payload);
    uint32_t rxpr = RAM_ADDR(LT_RXPR_ADDR);
    uint32_t mb = RAM_ADDR(LT_RX_MAILBOX_ADDR);
    *u16p(rxpr + 0x08U) = 0U; /* RFPR */
    *u16p(rxpr + 0x18U) = 0U; /* UMSR */
    *u16p(mb + 0x00U) = 0x0000U;
    *u8p(mb + 0x05U) = 0x08U;
    *u16p(mb + 0x08U) = (uint16_t)(((uint16_t)b0 << 8) | b1);
    *u16p(mb + 0x0AU) = (uint16_t)(((uint16_t)b2 << 8) | b3);
    *u16p(mb + 0x0CU) = (uint16_t)(((uint16_t)b4 << 8) | b5);
    *u16p(mb + 0x0EU) = crc;
    *u16p(rxpr) = (uint16_t)LT_RX_MASK_VAL;
}

static void retire_tx_sle1(const char *label) {
    uint32_t lt_state = RAM_ADDR(LT_STATE_RAM_ADDR);
    uint32_t sle_before = *u32p(STUB_SLE1_ADDR);
#if !LT_STANDALONE_CAN
    uint32_t comp_before = *u32p(STUB_CAN_COMPLETION_ADDR);
#endif
    *u16p(RAM_ADDR(LT_TXPR_ADDR)) = 0U;
    *u16p(RAM_ADDR(LT_TXACK_ADDR)) = (uint16_t)LT_TX_MASK_VAL;
    *u16p(RAM_ADDR(LT_IRR1_ADDR)) = 0U;
    call_entry(label, LT_SLE1_ENTRY, 0U, 0U, 0U, 0);
    check_eq("sle1_stock_chain", *u32p(STUB_SLE1_ADDR), sle_before + 1U);
    check_eq("sle1_irr1_cleared", *u16p(RAM_ADDR(LT_IRR1_ADDR)), 0x0100U);
    check_eq("sle1_tx_active_cleared", *u8p(lt_state + 0x16U), 0U);
#if !LT_STANDALONE_CAN
    check_eq("sle1_lt_skips_can_comp", *u32p(STUB_CAN_COMPLETION_ADDR), comp_before);
#endif
    reset_tx_hw_idle();
}

static struct lt_resp send_cmd(const char *label, uint8_t b0, uint8_t b1,
                               uint8_t b2, uint8_t b3, uint8_t b4, uint8_t b5) {
    uint32_t lt_state = RAM_ADDR(LT_STATE_RAM_ADDR);
    uint32_t tx_mb = RAM_ADDR(LT_TX_MAILBOX_ADDR);
    uint32_t main_before = *u32p(STUB_MAIN_ADDR);
#if !LT_STANDALONE_CAN
    uint32_t poll_before = *u32p(STUB_CAN_POLL_ADDR);
    uint32_t cap_before = *u32p(STUB_CAN_CAPTURE_ADDR);
    *u8p(RAM_ADDR(CAN_TX_ACTIVE_ADDR)) = 0U;
#endif
    reset_tx_hw_idle();
    load_rx_cmd(b0, b1, b2, b3, b4, b5);
    call_entry(label, LT_MAIN_ENTRY, 0U, 0U, 0U, 0);
    check_eq("main_stock_called", *u32p(STUB_MAIN_ADDR), main_before + 1U);
#if !LT_STANDALONE_CAN
    check_eq("layered_poll_skipped", *u32p(STUB_CAN_POLL_ADDR), poll_before);
    check_eq("layered_capture_called", *u32p(STUB_CAN_CAPTURE_ADDR), cap_before + 1U);
#endif
    check_eq("tx_ctrl0", *u16p(tx_mb + 0x00U), (uint32_t)LT_EXPECTED_TX_CTRL0_VAL);
    check_eq("txpr_set",
             (*u16p(RAM_ADDR(LT_TXPR_ADDR)) & (uint16_t)LT_TX_MASK_VAL) != 0U ? 1U : 0U, 1U);
    check_eq("tx_active_set", *u8p(lt_state + 0x16U), 1U);

    uint16_t w0 = *u16p(tx_mb + 0x08U);
    uint16_t w1 = *u16p(tx_mb + 0x0AU);
    uint16_t w2 = *u16p(tx_mb + 0x0CU);
    uint16_t w3 = *u16p(tx_mb + 0x0EU);
    uint8_t rx[6];
    rx[0] = (uint8_t)(w0 >> 8);
    rx[1] = (uint8_t)(w0 & 0xFFU);
    rx[2] = (uint8_t)(w1 >> 8);
    rx[3] = (uint8_t)(w1 & 0xFFU);
    rx[4] = (uint8_t)(w2 >> 8);
    rx[5] = (uint8_t)(w2 & 0xFFU);
    check_eq("resp_crc", w3, crc16_ccitt_6(rx));
    check_eq("resp_op", rx[0], (uint32_t)(b0 | 0x80U));

    retire_tx_sle1("retire_tx");

    struct lt_resp out;
    out.status = rx[1];
    out.data32 = ((uint32_t)rx[2] << 24) | ((uint32_t)rx[3] << 16) |
                 ((uint32_t)rx[4] << 8) | (uint32_t)rx[5];
    return out;
}

static struct lt_resp cmd_unlock(uint32_t key, uint8_t mode) {
    return send_cmd("unlock", OP_UNLOCK,
                    (uint8_t)(key >> 24), (uint8_t)(key >> 16),
                    (uint8_t)(key >> 8), (uint8_t)(key & 0xFFU), mode);
}

static struct lt_resp cmd_map_prep(uint8_t slot, uint32_t rom_addr, uint8_t flags) {
    return send_cmd("map_prep", OP_MAP_PREP, slot,
                    (uint8_t)((rom_addr >> 16) & 0xFFU),
                    (uint8_t)((rom_addr >> 8) & 0xFFU),
                    (uint8_t)(rom_addr & 0xFFU), flags);
}

static struct lt_resp cmd_map_commit(uint8_t slot, uint16_t pool_off, uint16_t length) {
    return send_cmd("map_commit", OP_MAP_COMMIT, slot,
                    (uint8_t)(pool_off >> 8), (uint8_t)(pool_off & 0xFFU),
                    (uint8_t)(length >> 8), (uint8_t)(length & 0xFFU));
}

#if LT_DEEP_MODE
static struct lt_resp cmd_unmap(uint8_t slot) {
    return send_cmd("unmap", OP_UNMAP, slot, 0U, 0U, 0U, 0U);
}

#if LT_HAS_IMP2D_INLINE
static struct lt_resp cmd_write_small_u8(uint16_t pool_off, uint8_t val, uint8_t seq) {
    uint16_t hdr = (uint16_t)(pool_off << 1);
    return send_cmd("write_small_u8", OP_WRITE_SMALL,
                    (uint8_t)(hdr >> 8), (uint8_t)(hdr & 0xFFU), seq, val, 0U);
}
#endif

static struct lt_resp cmd_write_small_u16(uint16_t pool_off, uint16_t val, uint8_t seq) {
    uint16_t hdr = (uint16_t)((pool_off << 1) | 1U);
    return send_cmd("write_small_u16", OP_WRITE_SMALL,
                    (uint8_t)(hdr >> 8), (uint8_t)(hdr & 0xFFU), seq,
                    (uint8_t)(val >> 8), (uint8_t)(val & 0xFFU));
}

static struct lt_resp cmd_read(uint8_t region, uint16_t off, uint8_t len, uint8_t seq) {
    return send_cmd("read", OP_READ, region,
                    (uint8_t)(off >> 8), (uint8_t)(off & 0xFFU), len, seq);
}
#endif

static struct lt_resp cmd_scalar_set_u8(uint8_t sid, uint8_t sub_off,
                                        uint8_t val, uint8_t seq) {
    return send_cmd("scalar_set_u8", OP_SCALAR_SET, sid, sub_off, val, 0U,
                    (uint8_t)(seq & 0x7FU));
}

#if LT_DEEP_MODE || (LT_S1_M1_COUNT > 0)
static struct lt_resp cmd_scalar_set_u16(uint8_t sid, uint8_t sub_off,
                                         uint16_t val, uint8_t seq) {
    return send_cmd("scalar_set_u16", OP_SCALAR_SET, sid, sub_off,
                    (uint8_t)(val >> 8), (uint8_t)(val & 0xFFU),
                    (uint8_t)(0x80U | (seq & 0x7FU)));
}

static struct lt_resp cmd_scalar_revert(uint8_t sid) {
    return send_cmd("scalar_revert", OP_SCALAR_REVERT, sid, 0U, 0U, 0U, 0U);
}
#endif

static void verify_clear_and_scalars(const char *label, uint32_t entry, uint32_t stub_addr) {
    uint32_t lt_state = RAM_ADDR(LT_STATE_RAM_ADDR);
    uint32_t lt_pool = RAM_ADDR(LT_POOL_RAM_ADDR);
    uint32_t lt_shadow = RAM_ADDR(LT_SCALAR_SHADOW_ADDR);
    uint32_t clear_bytes = LT_CLEAR_LONGS_VAL * 4U;
    uint32_t before = *u32p(stub_addr);

    fill_bytes(lt_state, clear_bytes, 0x5AU);
    *u32p(lt_pool + LT_POOL_SIZE_VAL) = POST_POOL_SENTINEL;
    call_entry(label, entry, 0U, 0U, 0U, 0);
    check_eq("init_chain_called", *u32p(stub_addr), before + 1U);
    check_eq("init_state_zero", *u32p(lt_state), 0U);
    check_eq("init_pool_first_zero", *u32p(lt_pool), 0U);
    check_eq("init_pool_mid_zero", *u32p(lt_pool + ((LT_POOL_SIZE_VAL / 2U) & ~3U)), 0U);
    check_eq("init_pool_last_zero", *u32p(lt_pool + LT_POOL_SIZE_VAL - 4U), 0U);
    check_eq("post_pool_sentinel_intact", *u32p(lt_pool + LT_POOL_SIZE_VAL), POST_POOL_SENTINEL);
    check_eq("scalar0_seeded", *u16p(lt_shadow + LT_SCALAR0_OFF), read_be16(LT_SCALAR0_ROM_ADDR));
    check_eq("scalar1_seeded", *u8p(lt_shadow + LT_SCALAR1_OFF), *u8p(LT_SCALAR1_ROM_ADDR));
    check_eq("scalar2_seeded", *u16p(lt_shadow + LT_SCALAR2_OFF), read_be16(LT_SCALAR2_ROM_ADDR));
}

static void verify_boot_and_can_init(void) {
    fill_bytes(STUB_LOG_ADDR, 128U, 0U);
#if LT_HAS_EARLY_RAM_INIT
    verify_clear_and_scalars("early_cold_init", LT_EARLY_ENTRY, STUB_EARLY_ADDR);
    verify_clear_and_scalars("early_warm_init", LT_WARM_ENTRY, STUB_WARM_ADDR);
#endif
    verify_clear_and_scalars("startup_wrapper", LT_STARTUP_ENTRY, STUB_STARTUP_ADDR);

#if LT_STANDALONE_CAN
    {
        uint32_t rx_mb = RAM_ADDR(LT_RX_MAILBOX_ADDR);
        uint32_t tx_mb = RAM_ADDR(LT_TX_MAILBOX_ADDR);
        uint32_t rx_mbimr = RAM_ADDR(LT_RXPR_ADDR) + 0x10U;
        uint32_t tx_mbimr = RAM_ADDR(LT_TX_MBIMR_ADDR);
        *u16p(rx_mbimr) = 0x0000U;
        *u16p(tx_mbimr) = (uint16_t)(*u16p(tx_mbimr) | (uint16_t)LT_TX_MASK_VAL);
        call_entry("hcan1_init", LT_HCAN_INIT_ENTRY, 0U, 0U, 0U, 0);
        check_eq("hcan1_init_stock", *u32p(STUB_HCAN_INIT_ADDR), 1U);
        check_eq("init_ctrl0_rx", *u16p(rx_mb + 0x00U), (uint32_t)LT_CTRL0_RX_VAL);
        check_eq("init_ctrl2_rx", *u16p(rx_mb + 0x04U), 0x0208U);
        check_eq("init_ctrl0_tx", *u16p(tx_mb + 0x00U), (uint32_t)LT_CTRL0_TX_VAL);
        check_eq("init_ctrl2_tx", *u16p(tx_mb + 0x04U), 0x0008U);
        check_eq("init_rx_mbimr_masked",
                 (*u16p(rx_mbimr) & (uint16_t)LT_RX_MASK_VAL), (uint32_t)LT_RX_MASK_VAL);
        check_eq("init_tx_mbimr_unmasked",
                 (*u16p(tx_mbimr) & (uint16_t)LT_TX_MASK_VAL), 0U);
    }
#endif
}

static void verify_hello_and_layered_delegation(void) {
    struct lt_resp r0 = send_cmd("hello0", OP_HELLO, 0U, 0U, 0U, 0U, 0U);
    check_eq("hello0_ok", r0.status, ST_OK);
    check_eq("hello0_data", r0.data32,
             (0x01U << 24) | ((uint32_t)LT_POOL_SIZE_VAL << 8) | 0x80U);

    struct lt_resp r1 = send_cmd("hello1", OP_HELLO, 1U, 0U, 0U, 0U, 0U);
    check_eq("hello1_ok", r1.status, ST_OK);
    check_eq("hello1_fp", r1.data32, (uint32_t)LT_BUILD_FP_VAL);

    struct lt_resp r2 = send_cmd("hello2", OP_HELLO, 2U, 0U, 0U, 0U, 0U);
    check_eq("hello2_ok", r2.status, ST_OK);
    check_eq("hello2_caps", r2.data32,
             (16U << 24) | (7U << 16) | (uint32_t)LT_CAP_FLAGS_VAL);

#if !LT_STANDALONE_CAN
    {
        /* Layered delegation: non-LT opcode 0x40 -> CAN_CONTROL_POLL_ORG;
         * SLE1 ISR with lt_tx_active == 0 -> CAN_COMPLETION_ORG. */
        uint32_t poll_before = *u32p(STUB_CAN_POLL_ADDR);
        uint32_t comp_before = *u32p(STUB_CAN_COMPLETION_ADDR);
        uint32_t sle_before = *u32p(STUB_SLE1_ADDR);
        *u8p(RAM_ADDR(CAN_TX_ACTIVE_ADDR)) = 0U;
        reset_tx_hw_idle();
        load_rx_cmd(0x40U, 0U, 0U, 0U, 0U, 0U);
        call_entry("layered_non_lt", LT_MAIN_ENTRY, 0U, 0U, 0U, 0);
        check_eq("non_lt_delegates_poll", *u32p(STUB_CAN_POLL_ADDR), poll_before + 1U);

        call_entry("layered_sle1_idle", LT_SLE1_ENTRY, 0U, 0U, 0U, 0);
        check_eq("sle1_delegates_can_comp", *u32p(STUB_CAN_COMPLETION_ADDR), comp_before + 1U);
        check_eq("sle1_idle_stock_chain", *u32p(STUB_SLE1_ADDR), sle_before + 1U);
    }
#endif
}

#if LT_S1_M1_COUNT > 0
static void verify_s1_minus1_windows(void) {
    uint8_t stock_s1 = *u8p(LT_SCALAR1_ROM_ADDR);
    uint16_t stock_s0 = read_be16(LT_SCALAR0_ROM_ADDR);
    uint8_t alt_s1 = (stock_s1 == 0x77U) ? 0x66U : 0x77U;
    struct lt_resp r;

    /* 1. Post-boot: both real stock s1-1 loaders return stock maf_scaling_factor. */
    check_eq("s1m1_boot_w0", lt_invoke_s1_window(LT_S1_M1_WIN0_ENTRY), stock_s1);
    check_eq("s1m1_boot_w1", lt_invoke_s1_window(LT_S1_M1_WIN1_ENTRY), stock_s1);

    /* 2. SCALAR_SET(0, sub_off=0, 0xA55A) writes 0x5A into shadow+0x01;
     *    s1-1 reads @(1, shadow+0x01) == shadow+0x02, strictly isolated. */
    r = cmd_scalar_set_u16(0U, 0U, 0xA55AU, 1U);
    check_eq("s1m1_set_s0_ok", r.status, ST_OK);
    check_eq("s1m1_s0_lo_byte", *u8p(RAM_ADDR(LT_SCALAR_SHADOW_ADDR) + 1U), 0x5AU);
    check_eq("s1m1_iso_w0", lt_invoke_s1_window(LT_S1_M1_WIN0_ENTRY), stock_s1);
    check_eq("s1m1_iso_w1", lt_invoke_s1_window(LT_S1_M1_WIN1_ENTRY), stock_s1);

    /* 3. SCALAR_SET(1, sub_off=0, alt_s1) updates both real stock s1-1 windows. */
    r = cmd_scalar_set_u8(1U, 0U, alt_s1, 2U);
    check_eq("s1m1_set_s1_ok", r.status, ST_OK);
    check_eq("s1m1_live_w0", lt_invoke_s1_window(LT_S1_M1_WIN0_ENTRY), alt_s1);
    check_eq("s1m1_live_w1", lt_invoke_s1_window(LT_S1_M1_WIN1_ENTRY), alt_s1);

    /* 4. SCALAR_REVERT(1) restores both windows to stock maf_scaling_factor. */
    r = cmd_scalar_revert(1U);
    check_eq("s1m1_rev_s1_ok", r.status, ST_OK);
    check_eq("s1m1_rev_w0", lt_invoke_s1_window(LT_S1_M1_WIN0_ENTRY), stock_s1);
    check_eq("s1m1_rev_w1", lt_invoke_s1_window(LT_S1_M1_WIN1_ENTRY), stock_s1);

    /* Restore scalar 0 as well. */
    r = cmd_scalar_revert(0U);
    check_eq("s1m1_rev_s0_ok", r.status, ST_OK);
    check_eq("s1m1_s0_restored", *u16p(RAM_ADDR(LT_SCALAR_SHADOW_ADDR)), stock_s0);
}
#endif

#if LT_DEEP_MODE && LT_HAS_IMP2D_INLINE
static void verify_imp2d_inline_real(void) {
    const uint32_t row = 3U;
    const uint32_t col = 5U;
    const uint32_t idx_a = row * 8U + col;
    const uint32_t idx_b = 2U * 8U + 4U;
    uint8_t stock_a = *u8p(LT_MAP_TEST_ROM_A + idx_a);
    uint8_t stock_b = *u8p(LT_MAP_TEST_ROM_B + idx_b);
    uint8_t tuned_a = (uint8_t)(stock_a ^ 0x55U);
    uint32_t ret;
    struct lt_resp r;

    /* Before MAP: un-stubbed 34-byte imp2d_inline reads stock Flash byte. */
    ret = call_entry("imp2d_pre", LT_IMP2D_HOOK_ENTRY,
                     LT_MAP_TEST_ROM_A, row << 5, col << 5, 1) & 0xFFU;
    check_eq("imp2d_pre_val", ret, stock_a);

    /* Map 64B table A to pool_off=0 with COPY_FLASH, then mutate cell via WRITE_SMALL. */
    r = cmd_map_prep(0U, LT_MAP_TEST_ROM_A, MAP_FLAG_COPY_FLASH);
    check_eq("imp2d_prep_ok", r.status, ST_OK);
    r = cmd_map_commit(0U, 0U, 64U);
    check_eq("imp2d_commit_ok", r.status, ST_OK);
    r = cmd_write_small_u8((uint16_t)idx_a, tuned_a, 0x11U);
    check_eq("imp2d_ws_ok", r.status, ST_OK);
    check_eq("imp2d_ws_seq", r.data32 >> 24, 0x11U);

    /* After MAP+WRITE_SMALL: imp2d_inline reads mutated RAM cell. */
    ret = call_entry("imp2d_live", LT_IMP2D_HOOK_ENTRY,
                     LT_MAP_TEST_ROM_A, row << 5, col << 5, 1) & 0xFFU;
    check_eq("imp2d_live_val", ret, tuned_a);

    /* Pass-through: unmapped table B still reads stock Flash byte. */
    ret = call_entry("imp2d_pass", LT_IMP2D_HOOK_ENTRY,
                     LT_MAP_TEST_ROM_B, 2U << 5, 4U << 5, 1) & 0xFFU;
    check_eq("imp2d_pass_val", ret, stock_b);

    /* After UNMAP: imp2d_inline returns to stock Flash byte. */
    r = cmd_unmap(0U);
    check_eq("imp2d_unmap_ok", r.status, ST_OK);
    ret = call_entry("imp2d_post", LT_IMP2D_HOOK_ENTRY,
                     LT_MAP_TEST_ROM_A, row << 5, col << 5, 1) & 0xFFU;
    check_eq("imp2d_post_val", ret, stock_a);
}
#endif

#if LT_DEEP_MODE && (LT_POOL_PROBE_COUNT > 0)
struct pool_probe {
    uint32_t pool_addr;
    uint32_t tbl_rom;
    uint32_t cap_addr;
    uint32_t ms_slot1_rom;
};

static const struct pool_probe pool_probes[LT_POOL_PROBE_COUNT] = LT_POOL_PROBES_INIT;

static void verify_pool_redirect_probes(void) {
    uint32_t i;
    struct lt_resp r;

#if LT_HAS_MSCF
    *u8p(RAM_ADDR(MS_SELECTOR_STATE_ADDR)) = 0U;
#endif
    /* 1. Unmapped: calling patched pool reaches stock interpolator with tbl_rom. */
    for (i = 0U; i < LT_POOL_PROBE_COUNT; i++) {
        uint32_t fn = *u32p(pool_probes[i].pool_addr);
        *u32p(pool_probes[i].cap_addr) = 0U;
        uint32_t got = call_entry("probe_pre", fn, pool_probes[i].tbl_rom, 0U, 0U, 0);
        check_eq("probe_pre_r0", got, pool_probes[i].tbl_rom);
        check_eq("probe_pre_cap", *u32p(pool_probes[i].cap_addr), pool_probes[i].tbl_rom);
    }

    /* 2. Map all probed tables into slots 0..N-1 and verify live RAM redirect. */
    for (i = 0U; i < LT_POOL_PROBE_COUNT; i++) {
        uint16_t off = (uint16_t)(i * 32U);
        r = cmd_map_prep((uint8_t)i, pool_probes[i].tbl_rom, MAP_FLAG_COPY_FLASH);
        check_eq("probe_prep_ok", r.status, ST_OK);
        r = cmd_map_commit((uint8_t)i, off, 16U);
        check_eq("probe_commit_ok", r.status, ST_OK);

        uint32_t fn = *u32p(pool_probes[i].pool_addr);
        uint32_t exp_ram = LT_POOL_RAM_ADDR + off;
        *u32p(pool_probes[i].cap_addr) = 0U;
        uint32_t got = call_entry("probe_live", fn, pool_probes[i].tbl_rom, 0U, 0U, 0);
        check_eq("probe_live_r0", got, exp_ram);
        check_eq("probe_live_cap", *u32p(pool_probes[i].cap_addr), exp_ram);
    }

#if LT_HAS_MSCF
    /* 3. With MSCF active on slot 1 (Map 2): MSCF selects slot1 ROM -> LT redirects it. */
    *u8p(RAM_ADDR(MS_SELECTOR_STATE_ADDR)) = 1U;
    for (i = 0U; i < LT_POOL_PROBE_COUNT; i++) {
        uint32_t fn = *u32p(pool_probes[i].pool_addr);
        *u32p(pool_probes[i].cap_addr) = 0U;
        uint32_t got = call_entry("probe_ms1_pre", fn, pool_probes[i].tbl_rom, 0U, 0U, 0);
        check_eq("probe_ms1_pre_r0", got, pool_probes[i].ms_slot1_rom);
        check_eq("probe_ms1_pre_cap", *u32p(pool_probes[i].cap_addr), pool_probes[i].ms_slot1_rom);

        uint8_t slot = (uint8_t)(LT_POOL_PROBE_COUNT + i);
        uint16_t off = (uint16_t)((LT_POOL_PROBE_COUNT + i) * 32U);
        r = cmd_map_prep(slot, pool_probes[i].ms_slot1_rom, MAP_FLAG_COPY_FLASH);
        check_eq("probe_ms1_prep", r.status, ST_OK);
        r = cmd_map_commit(slot, off, 16U);
        check_eq("probe_ms1_commit", r.status, ST_OK);

        uint32_t exp_ram = LT_POOL_RAM_ADDR + off;
        *u32p(pool_probes[i].cap_addr) = 0U;
        got = call_entry("probe_ms1_live", fn, pool_probes[i].tbl_rom, 0U, 0U, 0);
        check_eq("probe_ms1_live_r0", got, exp_ram);
        check_eq("probe_ms1_live_cap", *u32p(pool_probes[i].cap_addr), exp_ram);
        r = cmd_unmap(slot);
        check_eq("probe_ms1_unmap", r.status, ST_OK);
    }
    *u8p(RAM_ADDR(MS_SELECTOR_STATE_ADDR)) = 0U;
#endif

    /* 4. Unmap all probed slots and verify return to stock tbl_rom. */
    for (i = 0U; i < LT_POOL_PROBE_COUNT; i++) {
        r = cmd_unmap((uint8_t)i);
        check_eq("probe_unmap_ok", r.status, ST_OK);
        uint32_t fn = *u32p(pool_probes[i].pool_addr);
        uint32_t got = call_entry("probe_post", fn, pool_probes[i].tbl_rom, 0U, 0U, 0);
        check_eq("probe_post_r0", got, pool_probes[i].tbl_rom);
    }
}
#endif

#if LT_DEEP_MODE
static void verify_deep_limiters(void) {
    struct lt_resp r;
#if LT_HAS_MSCF
    *u8p(RAM_ADDR(MS_SELECTOR_STATE_ADDR)) = 0U;
#if LT_VQ37_LIMITERS
    {
        uint32_t caps_ram = RAM_ADDR(MS_VQ37_CAPS_SHADOW_ADDR);
        uint32_t curves_ram = RAM_ADDR(MS_VQ37_CURVES_SHADOW_ADDR);
        uint32_t thr_ram = RAM_ADDR(MS_VQ37_THR_SHADOW_ADDR);
        uint32_t caps_rom = *u32p(MS_VQ37_CAPS_PTRS_ADDR);
        uint32_t curves_rom = *u32p(MS_VQ37_CURVES_PTRS_ADDR);
        uint32_t thr_rom = *u32p(MS_VQ37_THR_PTRS_ADDR);

        r = cmd_scalar_set_u16(7U, 0U, 0x1234U, 1U);
        check_eq("vq37_s7_0_ok", r.status, ST_OK);
        r = cmd_scalar_set_u16(7U, 2U, 0x5678U, 2U);
        check_eq("vq37_s7_2_ok", r.status, ST_OK);
        check_eq("vq37_caps_ram", *u32p(caps_ram), 0x12345678U);

        r = cmd_scalar_set_u16(8U, 0U, 0x2345U, 3U);
        check_eq("vq37_s8_ok", r.status, ST_OK);
        check_eq("vq37_thr_ram", *u16p(thr_ram), 0x2345U);

        r = cmd_scalar_set_u16(9U, 0U, 0x3456U, 4U);
        check_eq("vq37_s9_0_ok", r.status, ST_OK);
        r = cmd_scalar_set_u16(9U, 30U, 0x4567U, 5U);
        check_eq("vq37_s9_30_ok", r.status, ST_OK);
        check_eq("vq37_curves_0", *u16p(curves_ram), 0x3456U);
        check_eq("vq37_curves_30", *u16p(curves_ram + 30U), 0x4567U);

        r = cmd_read(2U, 0U, 4U, 0x22U);
        check_eq("read_ms_limiters_ok", r.status, ST_OK);
        check_eq("read_ms_limiters_val", r.data32, 0x12345678U);

        check_eq("vq37_rev7", cmd_scalar_revert(7U).status, ST_OK);
        check_eq("vq37_caps_restored", *u32p(caps_ram), read_be32(caps_rom));
        check_eq("vq37_rev8", cmd_scalar_revert(8U).status, ST_OK);
        check_eq("vq37_thr_restored", *u16p(thr_ram), read_be16(thr_rom));
        check_eq("vq37_rev9", cmd_scalar_revert(9U).status, ST_OK);
        check_eq("vq37_curves_0_restored", *u16p(curves_ram), read_be16(curves_rom));
        check_eq("vq37_curves_30_restored", *u16p(curves_ram + 30U), read_be16(curves_rom + 30U));

        /* Re-dirty caps so REVERT_ALL proves real SIBLING_MS_LIMITER_COMMIT restores it. */
        check_eq("vq37_dirty7", cmd_scalar_set_u16(7U, 0U, 0xBEEFU, 6U).status, ST_OK);
    }
#else
    {
        uint32_t fc_ram = RAM_ADDR(MS_HR_FUEL_SHADOW_ADDR);
        uint32_t thr_ram = RAM_ADDR(MS_HR_THR_SHADOW_ADDR);
        uint32_t thr_mir = RAM_ADDR(MS_HR_THR_MIRROR_ADDR);
        uint32_t fc_rom = *u32p(MS_HR_FUEL_PTRS_ADDR);
        uint32_t thr_rom = *u32p(MS_HR_THR_PTRS_ADDR);

        check_eq("hr_s7_0", cmd_scalar_set_u16(7U, 0U, 0x1111U, 1U).status, ST_OK);
        check_eq("hr_s7_2", cmd_scalar_set_u16(7U, 2U, 0x2222U, 2U).status, ST_OK);
        check_eq("hr_s7_4", cmd_scalar_set_u16(7U, 4U, 0x3333U, 3U).status, ST_OK);
        check_eq("hr_s7_6", cmd_scalar_set_u16(7U, 6U, 0x4444U, 4U).status, ST_OK);
        check_eq("hr_s7_oob", cmd_scalar_set_u16(7U, 8U, 0x5555U, 5U).status, ST_ERR_ARG);
        check_eq("hr_fc_lo", *u32p(fc_ram), 0x11112222U);
        check_eq("hr_fc_hi", *u32p(fc_ram + 4U), 0x33334444U);

        check_eq("hr_s8_bad_off", cmd_scalar_set_u16(8U, 0U, 0x1388U, 6U).status, ST_ERR_ARG);
        check_eq("hr_s8_ok", cmd_scalar_set_u16(8U, 8U, 0x1388U, 7U).status, ST_OK);
        check_eq("hr_thr_shadow", *u16p(thr_ram), 0x1388U);
        check_eq("hr_thr_mirror", *u16p(thr_mir), 0x1388U);

        check_eq("hr_s9_arg", cmd_scalar_set_u16(9U, 0U, 0x1234U, 8U).status, ST_ERR_ARG);

        r = cmd_read(2U, 0U, 4U, 0x23U);
        check_eq("hr_read_ms_ok", r.status, ST_OK);
        check_eq("hr_read_ms_val", r.data32, 0x11112222U);

        check_eq("hr_rev7", cmd_scalar_revert(7U).status, ST_OK);
        check_eq("hr_fc_restored", *u32p(fc_ram), read_be32(fc_rom));
        check_eq("hr_rev8", cmd_scalar_revert(8U).status, ST_OK);
        check_eq("hr_thr_restored", *u16p(thr_ram), read_be16(thr_rom));
        check_eq("hr_mir_restored", *u16p(thr_mir), read_be16(thr_rom));

        /* Re-dirty fuel cut so REVERT_ALL proves real SIBLING_MS_LIMITER_COMMIT restores it. */
        check_eq("hr_dirty7", cmd_scalar_set_u16(7U, 0U, 0xBEEFU, 9U).status, ST_OK);
    }
#endif
#else
    /* No MSCF: limiters fail closed. */
    check_eq("noms_s7_unavail", cmd_scalar_set_u16(7U, 0U, 0x1234U, 1U).status, ST_ERR_UNAVAILABLE);
    check_eq("noms_s8_unavail",
             cmd_scalar_set_u16(8U, LT_VQ37_LIMITERS ? 0U : 8U, 0x1234U, 2U).status,
             ST_ERR_UNAVAILABLE);
#if LT_VQ37_LIMITERS
    check_eq("noms_s9_unavail", cmd_scalar_set_u16(9U, 0U, 0x1234U, 3U).status, ST_ERR_UNAVAILABLE);
#else
    check_eq("noms_s9_arg", cmd_scalar_set_u16(9U, 0U, 0x1234U, 3U).status, ST_ERR_ARG);
#endif
    r = cmd_read(2U, 0U, 4U, 0x24U);
    check_eq("noms_read_ms_unavail", r.status, ST_ERR_UNAVAILABLE);
#endif
}

static void run_deep_suite(void) {
    uint32_t lt_state = RAM_ADDR(LT_STATE_RAM_ADDR);
    uint32_t lt_pool = RAM_ADDR(LT_POOL_RAM_ADDR);
    uint32_t lt_shadow = RAM_ADDR(LT_SCALAR_SHADOW_ADDR);
    struct lt_resp r;
    uint16_t edge_off = (uint16_t)(LT_POOL_SIZE_VAL - 16U);

    /* UNLOCK validation: bad mode -> ARG, bad key -> LOCKED, good key -> OK. */
    r = cmd_unlock(LT_SESSION_KEY_VAL, 2U);
    check_eq("unlock_bad_mode", r.status, ST_ERR_ARG);
    r = cmd_unlock(LT_SESSION_KEY_VAL ^ 1U, 0U);
    check_eq("unlock_bad_key", r.status, ST_ERR_LOCKED);
    check_eq("still_locked", *u8p(lt_state + 0x00U), 0U);
    r = cmd_unlock(LT_SESSION_KEY_VAL, 0U);
    check_eq("unlock_good_key", r.status, ST_OK);
    check_eq("now_unlocked", *u8p(lt_state + 0x00U), 1U);

#if LT_S1_M1_COUNT > 0
    verify_s1_minus1_windows();
#endif

    /* Pool boundary & WRITE_SMALL + READ (POOL / SCALARS / REDIRECT_TABLE). */
    *u32p(lt_pool + LT_POOL_SIZE_VAL) = POST_POOL_SENTINEL;
    check_eq("edge_prep", cmd_map_prep(1U, LT_MAP_TEST_ROM_A, MAP_FLAG_COPY_FLASH).status, ST_OK);
    check_eq("edge_commit_ok", cmd_map_commit(1U, edge_off, 16U).status, ST_OK);
    check_eq("edge_last_byte", *u8p(lt_pool + LT_POOL_SIZE_VAL - 1U),
             *u8p(LT_MAP_TEST_ROM_A + 15U));
    check_eq("edge_sentinel_intact", *u32p(lt_pool + LT_POOL_SIZE_VAL), POST_POOL_SENTINEL);

    /* Pool overflow: pool_off=pool_size-16, len=17 -> BOUNDS; len=pool_size+1 -> BOUNDS. */
    check_eq("oob_prep", cmd_map_prep(2U, LT_MAP_TEST_ROM_B, MAP_FLAG_COPY_FLASH).status, ST_OK);
    check_eq("oob_commit_17", cmd_map_commit(2U, edge_off, 17U).status, ST_ERR_BOUNDS);
    check_eq("oob_prep2", cmd_map_prep(2U, LT_MAP_TEST_ROM_B, MAP_FLAG_COPY_FLASH).status, ST_OK);
    check_eq("oob_commit_ps1",
             cmd_map_commit(2U, 0U, (uint16_t)(LT_POOL_SIZE_VAL + 1U)).status, ST_ERR_BOUNDS);

    /* WRITE_SMALL u16 + READ region 0 (POOL) & region 3 (REDIRECT_TABLE). */
    r = cmd_write_small_u16(edge_off, 0xA1B2U, 0x33U);
    check_eq("ws_u16_ok", r.status, ST_OK);
    check_eq("ws_u16_seq", r.data32 >> 24, 0x33U);
    r = cmd_read(0U, edge_off, 2U, 0x01U);
    check_eq("read_pool_ok", r.status, ST_OK);
    check_eq("read_pool_val", r.data32 >> 16, 0xA1B2U);
    r = cmd_read(3U, 8U, 4U, 0x02U);
    check_eq("read_redir_ok", r.status, ST_OK);
    check_eq("read_redir_rom", r.data32, LT_MAP_TEST_ROM_A);
    check_eq("edge_unmap", cmd_unmap(1U).status, ST_OK);

    /* Direct scalar reject_zero on 0/1/2 + SCALAR_SET + READ region 1 + SCALAR_REVERT. */
    check_eq("rz_s0", cmd_scalar_set_u16(0U, 0U, 0U, 1U).status, ST_ERR_ARG);
    check_eq("rz_s1", cmd_scalar_set_u8(1U, 0U, 0U, 2U).status, ST_ERR_ARG);
    check_eq("rz_s2", cmd_scalar_set_u16(2U, 0U, 0U, 3U).status, ST_ERR_ARG);
    check_eq("set_s0", cmd_scalar_set_u16(0U, 0U, 0x4321U, 4U).status, ST_OK);
    check_eq("set_s1", cmd_scalar_set_u8(1U, 0U, 0x5AU, 5U).status, ST_OK);
    check_eq("set_s2", cmd_scalar_set_u16(2U, 0U, 0x8765U, 6U).status, ST_OK);
    r = cmd_read(1U, 0U, 4U, 0x03U);
    check_eq("read_scalars_ok", r.status, ST_OK);
    check_eq("read_scalars_s0", r.data32 >> 16, 0x4321U);
    check_eq("read_scalars_s1", (r.data32 >> 8) & 0xFFU, 0x5AU);
    check_eq("rev_s0", cmd_scalar_revert(0U).status, ST_OK);
    check_eq("s0_restored", *u16p(lt_shadow + LT_SCALAR0_OFF), read_be16(LT_SCALAR0_ROM_ADDR));

#if LT_HAS_IMP2D_INLINE
    verify_imp2d_inline_real();
#endif

#if LT_POOL_PROBE_COUNT > 0
    verify_pool_redirect_probes();
#endif

    verify_deep_limiters();

    /* REVERT_ALL: clears active slots, re-locks, restores direct & MSCF limiters. */
    check_eq("rev_all_prep", cmd_map_prep(0U, LT_MAP_TEST_ROM_A, MAP_FLAG_COPY_FLASH).status, ST_OK);
    check_eq("rev_all_commit", cmd_map_commit(0U, 0U, 32U).status, ST_OK);
    r = send_cmd("revert_all", OP_REVERT_ALL, 0U, 0U, 0U, 0U, 0U);
    check_eq("revert_all_ok", r.status, ST_OK);
    check_eq("revert_all_locked", *u8p(lt_state + 0x00U), 0U);
    check_eq("revert_all_scan0", *u8p(lt_state + 0x01U), 0U);
    check_eq("revert_all_active0", *u8p(lt_state + 0x02U), 0U);
    check_eq("revert_all_s1_stock", *u8p(lt_shadow + LT_SCALAR1_OFF), *u8p(LT_SCALAR1_ROM_ADDR));
    check_eq("revert_all_s2_stock", *u16p(lt_shadow + LT_SCALAR2_OFF), read_be16(LT_SCALAR2_ROM_ADDR));
#if LT_HAS_MSCF
#if LT_VQ37_LIMITERS
    check_eq("revert_all_ms_vq37",
             *u32p(RAM_ADDR(MS_VQ37_CAPS_SHADOW_ADDR)), read_be32(*u32p(MS_VQ37_CAPS_PTRS_ADDR)));
#else
    check_eq("revert_all_ms_hr",
             *u32p(RAM_ADDR(MS_HR_FUEL_SHADOW_ADDR)), read_be32(*u32p(MS_HR_FUEL_PTRS_ADDR)));
#endif
#endif
}
#else
static void run_smoke_suite(void) {
    uint32_t lt_state = RAM_ADDR(LT_STATE_RAM_ADDR);
    uint32_t lt_pool = RAM_ADDR(LT_POOL_RAM_ADDR);
    uint32_t lt_shadow = RAM_ADDR(LT_SCALAR_SHADOW_ADDR);
    uint32_t lt_redir = RAM_ADDR(LT_REDIR_TABLE_ADDR);
    uint32_t i;
    struct lt_resp r;

    r = cmd_unlock(LT_SESSION_KEY_VAL, 0U);
    check_eq("smoke_unlock_ok", r.status, ST_OK);
    check_eq("smoke_unlocked", *u8p(lt_state + 0x00U), 1U);

#if LT_S1_M1_COUNT > 0
    verify_s1_minus1_windows();
#endif

    r = cmd_map_prep(0U, LT_MAP_TEST_ROM_A, MAP_FLAG_COPY_FLASH);
    check_eq("smoke_prep_ok", r.status, ST_OK);
    r = cmd_map_commit(0U, 0U, 32U);
    check_eq("smoke_commit_ok", r.status, ST_OK);
    check_eq("smoke_redir_rom", *u32p(lt_redir + 0U), LT_MAP_TEST_ROM_A);
    check_eq("smoke_redir_ram", *u32p(lt_redir + 4U), LT_POOL_RAM_ADDR);
    check_eq("smoke_active_1", *u8p(lt_state + 0x02U), 1U);
    for (i = 0U; i < 32U; i++) {
        check_eq("smoke_pool_copy", *u8p(lt_pool + i), *u8p(LT_MAP_TEST_ROM_A + i));
    }

    r = cmd_scalar_set_u8(1U, 0U, 0x5AU, 1U);
    check_eq("smoke_scalar1_ok", r.status, ST_OK);
    check_eq("smoke_scalar1_val", *u8p(lt_shadow + LT_SCALAR1_OFF), 0x5AU);

    r = send_cmd("smoke_revert_all", OP_REVERT_ALL, 0U, 0U, 0U, 0U, 0U);
    check_eq("smoke_revert_all_ok", r.status, ST_OK);
    check_eq("smoke_locked", *u8p(lt_state + 0x00U), 0U);
    check_eq("smoke_active_0", *u8p(lt_state + 0x02U), 0U);
    check_eq("smoke_redir_cleared", *u32p(lt_redir + 0U), 0U);
    check_eq("smoke_scalar1_restored", *u8p(lt_shadow + LT_SCALAR1_OFF), *u8p(LT_SCALAR1_ROM_ADDR));
}
#endif

int main(void) {
    verify_boot_and_can_init();
    verify_hello_and_layered_delegation();
#if LT_DEEP_MODE
    run_deep_suite();
#else
    run_smoke_suite();
#endif
    printf("VQ_SH_ELF_LT_FLEET status=PASS case=%s checks=%lu\n",
           LT_CASE_NAME, (unsigned long)checks_passed);
    return 0;
}
