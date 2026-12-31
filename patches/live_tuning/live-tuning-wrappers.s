// Shared SH-2E startup, HCAN1 mailbox transport, SLE1 ISR, TX submit, and
// optional standalone HCAN1 init / CRC-16/CCITT-FALSE wrappers template for
// Live Tuning (LTCF v1 / Dynamic RamTune; target bindings supplied via
// per-target .equ header from patches/target_symbols.py).
//
// Conditional flags:
//   LT_HAS_EARLY_RAM_INIT = 0: single startup entry (lt_startup_wrapper)
//   LT_HAS_EARLY_RAM_INIT = 1: 3 startup entries (lt_startup_wrapper,
//                              lt_early_ram_init, lt_warm_ram_init)
//   LT_STANDALONE_CAN     = 0: layered on top of CAN Telemetry v3
//   LT_STANDALONE_CAN     = 1: standalone HCAN1 init, transport, and CRC-16
// Strictly uses 16-bit mov.w transfers on HCAN-II mailbox registers.

// ---------------------------------------------------------------------------
// 1. Startup and optional early/warm RAM init wrappers @ LT_WRAPPERS_ORG
// Fits within +0x80 bytes in both configurations (+0x52 when
// LT_HAS_EARLY_RAM_INIT == 0, +0x72 when LT_HAS_EARLY_RAM_INIT == 1).
// Zeroes active Live Tuning RAM, seeds direct scalar shadows from the Flash
// descriptor table, and tail-jumps to the chained initializer without pushing
// PR or touching r15.
// ---------------------------------------------------------------------------
.if LT_HAS_EARLY_RAM_INIT
.org LT_WRAPPERS_ORG
lt_startup_wrapper:
mov.l @(lt_startup_chain,pc),r7
bra lt_ram_init_tail
nop

.align 4
lt_startup_chain:
.long NEXT_STARTUP_INITIALIZER

.org LT_WRAPPERS_ORG + 0x10
lt_early_ram_init:
mov.l @(lt_early_chain,pc),r7
bra lt_ram_init_tail
nop

.align 4
lt_early_chain:
.long LT_EARLY_RAM_INIT_STOCK

.org LT_WRAPPERS_ORG + 0x20
lt_warm_ram_init:
mov.l @(lt_warm_chain,pc),r7

lt_ram_init_tail:
mov.l @(lt_startup_active_ram,pc),r0
mov.w @(lt_startup_clear_count,pc),r1
mov #0x0,r2
lt_startup_clear_loop:
mov.l r2,@r0
add 0x4,r0
dt r1
bf lt_startup_clear_loop

mov.l @(lt_startup_scalar_table,pc),r1
mov #0x10,r2
mov.l @(lt_startup_scalar_shadow,pc),r3
lt_startup_scalar_loop:
mov.l @r1,r4
tst r4,r4
bt lt_startup_chain_jump
mov.b @(0x4,r1),r0
extu.b r0,r5
add r3,r5
mov.b @(0x5,r1),r0
extu.b r0,r6
tst r6,r6
bt lt_startup_scalar_next
lt_startup_copy_loop:
mov.b @r4+,r0
mov.b r0,@r5
add 0x1,r5
dt r6
bf lt_startup_copy_loop
lt_startup_scalar_next:
add 0x8,r1
dt r2
bf lt_startup_scalar_loop

lt_startup_chain_jump:
jmp @r7
nop

.align 4
lt_warm_chain:
.long LT_WARM_RAM_INIT_STOCK
lt_startup_active_ram:
.long LT_STATE_RAM
lt_startup_scalar_table:
.long LT_SCALAR_TABLE_ADDR
lt_startup_scalar_shadow:
.long LT_SCALAR_SHADOW_RAM
lt_startup_clear_count:
.word LT_CLEAR_LONGS
.else
.org LT_WRAPPERS_ORG
lt_startup_wrapper:
mov.l @(lt_startup_active_ram,pc),r0
mov.w @(lt_startup_clear_count,pc),r1
mov #0x0,r2
lt_startup_clear_loop:
mov.l r2,@r0
add 0x4,r0
dt r1
bf lt_startup_clear_loop

mov.l @(lt_startup_scalar_table,pc),r1
mov #0x10,r2
mov.l @(lt_startup_scalar_shadow,pc),r3
lt_startup_scalar_loop:
mov.l @r1,r4
tst r4,r4
bt lt_startup_chain_jump
mov.b @(0x4,r1),r0
extu.b r0,r5
add r3,r5
mov.b @(0x5,r1),r0
extu.b r0,r6
tst r6,r6
bt lt_startup_scalar_next
lt_startup_copy_loop:
mov.b @r4+,r0
mov.b r0,@r5
add 0x1,r5
dt r6
bf lt_startup_copy_loop
lt_startup_scalar_next:
add 0x8,r1
dt r2
bf lt_startup_scalar_loop

lt_startup_chain_jump:
mov.l @(lt_startup_chain,pc),r0
jmp @r0
nop

.align 4
lt_startup_active_ram:
.long LT_STATE_RAM
lt_startup_scalar_table:
.long LT_SCALAR_TABLE_ADDR
lt_startup_scalar_shadow:
.long LT_SCALAR_SHADOW_RAM
lt_startup_chain:
.long NEXT_STARTUP_INITIALIZER
lt_startup_clear_count:
.word LT_CLEAR_LONGS
.endif

.if LT_STANDALONE_CAN
// ---------------------------------------------------------------------------
// 2. lt_hcan1_init_wrapper @ LT_WRAPPERS_ORG + 0xA0..0x180 (224 bytes)
// Runs stock hcan1_init, verifies LTCF v1 magic/integrity, masks SR.I = 15
// (saving/restoring SR and r8) around standalone RX/TX mailbox setup, W1C
// flag clears, and LT TX transport flag resets so bus-off recovery is atomic.
// ---------------------------------------------------------------------------
.org LT_WRAPPERS_ORG + 0xA0
lt_hcan1_init_wrapper:
sts.l pr,@-r15
mov.l @(lt_init_stock_hcan1,pc),r0
jsr @r0
nop
mov.l r0,@-r15

mov.l @(lt_init_cfg,pc),r1
mov.l @r1,r0
mov.l @(lt_init_magic,pc),r2
cmp/eq r2,r0
bf lt_init_ret
mov.l @(0x14,r1),r0
mov.l @(lt_init_integrity,pc),r2
cmp/eq r2,r0
bf lt_init_ret

// Enter SR.I = 15 critical section for atomic HCAN-II RX/TX + MBIMR RMW.
mov.l r8,@-r15
stc sr,r8
mov r8,r0
or 0xF0,r0
ldc r0,sr

// Configure RX mailbox: standard ID LT_CTRL0_RX, DLC=8, polled (MBIMR bit=1).
mov.l @(lt_init_mb22,pc),r1
mov.w @(lt_init_ctrl0_rx,pc),r0
mov.w r0,@r1
mov #0x0,r0
mov.w r0,@(0x2,r1)
mov.w r0,@(0x6,r1)
mov.w r0,@(0x10,r1)
mov.w r0,@(0x12,r1)

mov.l @(lt_init_rxpr1,pc),r2
mov.w @(lt_init_mb22_mask,pc),r3
mov.w @(0x10,r2),r0
or r3,r0
mov.w r0,@(0x10,r2)
mov r3,r0
mov.w r0,@r2
mov.w r0,@(0x8,r2)
mov.w r0,@(0x18,r2)
mov.w @(lt_init_ctrl2_rx,pc),r0
mov.w r0,@(0x4,r1)

// Configure TX mailbox: standard ID LT_CTRL0_TX, DLC=8, SLE1 IRQ enabled.
mov.l @(lt_init_txack1,pc),r4
mov.w @(lt_init_mb26_mask,pc),r3
mov r3,r0
mov.w r0,@r4
mov.w r0,@(0x8,r4)

mov.l @(lt_init_mb26,pc),r1
mov.w @(lt_init_ctrl0_tx,pc),r0
mov.w r0,@r1
mov #0x0,r0
mov.w r0,@(0x2,r1)
mov.w r0,@(0x6,r1)
mov.w r0,@(0x10,r1)
mov.w r0,@(0x12,r1)
mov.w @(lt_init_ctrl2_tx,pc),r0
mov.w r0,@(0x4,r1)

// Unmask TX mailbox in its own bank MBIMR (independent of RX bank) so SLE1
// fires on TX/abort completion even when TX and RX reside on different banks.
mov.l @(lt_init_tx_mbimr,pc),r2
mov.w @r2,r0
not r3,r4
and r4,r0
mov.w r0,@r2

// Reset LT TX/pending state bytes (resp_pending, lt_tx_active, lt_tx_age).
mov.l @(lt_init_state,pc),r1
add 0x14,r1
mov #0x0,r0
mov.b r0,@(0x1,r1)
mov.b r0,@(0x2,r1)
mov.b r0,@(0x3,r1)

ldc r8,sr
mov.l @r15+,r8

lt_init_ret:
mov.l @r15+,r0
lds.l @r15+,pr
rts
nop

.align 4
lt_init_stock_hcan1:
.long LT_HCAN1_INIT_STOCK
lt_init_cfg:
.long LT_CFG_ADDR
lt_init_magic:
.long 0x4C544346
lt_init_integrity:
.long 0x4C543031
lt_init_mb22:
.long LT_RX_MAILBOX
lt_init_mb26:
.long LT_TX_MAILBOX
lt_init_rxpr1:
.long LT_RXPR
lt_init_txack1:
.long LT_TXACK
lt_init_tx_mbimr:
.long LT_TX_MBIMR
lt_init_state:
.long LT_STATE_RAM
lt_init_ctrl0_rx:
.word LT_CTRL0_RX
lt_init_ctrl2_rx:
.word 0x0208
lt_init_ctrl0_tx:
.word LT_CTRL0_TX
lt_init_ctrl2_tx:
.word 0x0008
lt_init_mb22_mask:
.word LT_RX_MASK
lt_init_mb26_mask:
.word LT_TX_MASK

// ---------------------------------------------------------------------------
// 3. lt_main_wrapper @ LT_WRAPPERS_ORG + 0x180..0x300 (384 bytes)
// Calls stock 10.24 ms task LT_MAIN_STOCK, validates LTCF v1 config, masks
// SR.I = 15 (saving and restoring SR) around standalone RX polling/dispatch,
// 3-state TX busy/timeout guard, and immediate TX reply submission.
// ---------------------------------------------------------------------------
.org LT_WRAPPERS_ORG + 0x180
lt_main_wrapper:
sts.l pr,@-r15
mov.l r8,@-r15
mov.l @(lt_main_stock_task,pc),r0
jsr @r0
nop

mov.l @(lt_main_cfg,pc),r1
mov.l @r1,r0
mov.l @(lt_main_magic,pc),r2
cmp/eq r2,r0
bf lt_main_ret_early
mov.l @(0x14,r1),r0
mov.l @(lt_main_integrity,pc),r2
cmp/eq r2,r0
bt lt_main_cfg_ok
lt_main_ret_early:
mov.l @r15+,r8
lds.l @r15+,pr
rts
nop

lt_main_cfg_ok:
stc sr,r8
mov r8,r0
or 0xF0,r0
ldc r0,sr

// Poll RX mailbox via RXPR/RFPR. Read data via 4x 16-bit mov.w.
mov.l @(lt_main_rxpr1,pc),r1
mov.w @(lt_main_mb22_mask,pc),r2
extu.w r2,r2
mov.w @r1,r0
extu.w r0,r0
tst r2,r0
bt lt_main_chk_rfpr
mov.w @(0x8,r1),r0
extu.w r0,r0
tst r2,r0
bf lt_main_mb22_clear
mov.l @(lt_main_mb22,pc),r3
mov.w @r3,r0
tst 0xC,r0
bf lt_main_mb22_clear
mov.b @(0x5,r3),r0
and 0x0F,r0
cmp/eq 0x8,r0
bf lt_main_mb22_clear
mov.w @(0x8,r3),r0
shll16 r0
mov r0,r4
mov.w @(0xA,r3),r0
extu.w r0,r0
or r0,r4
mov.w @(0xC,r3),r0
shll16 r0
mov r0,r5
mov.w @(0xE,r3),r0
extu.w r0,r0
or r0,r5

// Clear RX mailbox W1C status registers before dispatch.
mov r2,r0
mov.w r0,@r1
mov.w r0,@(0x8,r1)
mov.w r0,@(0x18,r1)

// Dispatch only 0x20..0x2F opcodes; silently ignore all other opcodes.
mov r4,r0
shlr16 r0
shlr8 r0
add -0x20,r0
mov #0xF,r3
cmp/hi r3,r0
bt lt_main_mb26_guard
mov.l @(lt_main_control_dispatch,pc),r0
jsr @r0
nop
bra lt_main_mb26_guard
nop

lt_main_chk_rfpr:
mov.w @(0x8,r1),r0
extu.w r0,r0
tst r2,r0
bt lt_main_mb26_guard
lt_main_mb22_clear:
mov r2,r0
mov.w r0,@r1
mov.w r0,@(0x8,r1)
mov.w r0,@(0x18,r1)

// 3-state TX mailbox busy guard while lt_tx_active != 0.
lt_main_mb26_guard:
mov.l @(lt_main_state,pc),r1
add 0x14,r1
mov.b @(0x2,r1),r0
tst r0,r0
bt lt_main_try_submit
mov.l @(lt_main_txpr1,pc),r2
mov.w @(lt_main_mb26_mask,pc),r3
mov.w @r2,r0
and r3,r0
mov r0,r4
mov.w @(0x10,r2),r0
and r3,r0
mov r0,r5
mov.w @(0x18,r2),r0
and r3,r0
or r4,r0
or r5,r0
tst r0,r0
bf lt_main_busy

// State (a): TXPR==TXACK==ABACK==0 (bus-off self-heal).
mov #0x0,r0
mov.b r0,@(0x2,r1)
mov.b r0,@(0x3,r1)
bra lt_main_try_submit
nop

// State (b): TXPR != 0 -> saturate lt_tx_age at 3; request TXCR once >= 3.
// State (c): TXPR == 0 and (TXACK|ABACK) != 0 -> wait for lt_sle1_isr.
lt_main_busy:
tst r4,r4
bt lt_main_restore_sr
mov.b @(0x3,r1),r0
extu.b r0,r0
mov #0x3,r6
cmp/hs r6,r0
bt lt_main_abort_tx
add 0x1,r0
mov.b r0,@(0x3,r1)
cmp/hs r6,r0
bf lt_main_restore_sr
lt_main_abort_tx:
mov r3,r0
mov.w r0,@(0x8,r2)
bra lt_main_restore_sr
nop

lt_main_try_submit:
bsr lt_mb26_submit
nop

lt_main_restore_sr:
ldc r8,sr
mov.l @r15+,r8
lds.l @r15+,pr
rts
nop

.align 4
lt_main_stock_task:
.long LT_MAIN_STOCK
lt_main_cfg:
.long LT_CFG_ADDR
lt_main_magic:
.long 0x4C544346
lt_main_integrity:
.long 0x4C543031
lt_main_rxpr1:
.long LT_RXPR
lt_main_mb22:
.long LT_RX_MAILBOX
lt_main_control_dispatch:
.long LT_PROTOCOL_ORG
lt_main_state:
.long LT_STATE_RAM
lt_main_txpr1:
.long LT_TXPR
lt_main_mb22_mask:
.word LT_RX_MASK
lt_main_mb26_mask:
.word LT_TX_MASK

// ---------------------------------------------------------------------------
// 4. lt_sle1_isr @ LT_WRAPPERS_ORG + 0x300..0x3C0 (192 bytes)
// Retires standalone TX mailbox TXACK/ABACK completions, clears IRR1 (0x0100),
// resets lt_tx_active/lt_tx_age, immediately submits any queued reply, and
// tail-chains directly to LT_STOCK_SLE1_ISR with r0 restored in the delay slot.
// ---------------------------------------------------------------------------
.org LT_WRAPPERS_ORG + 0x300
lt_sle1_isr:
mov.l r0,@-r15
mov.l r1,@-r15
mov.l r2,@-r15
mov.l r3,@-r15
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l pr,@-r15

mov.l @(lt_isr_txack1,pc),r2
mov.w @(lt_isr_mb26_mask,pc),r3
mov.w @r2,r0
and r3,r0
mov r0,r4
mov.w @(0x8,r2),r0
and r3,r0
mov r0,r5
or r4,r0
tst r0,r0
bt lt_isr_restore

tst r4,r4
bt lt_isr_check_aback
mov.w r3,@r2
lt_isr_check_aback:
tst r5,r5
bt lt_isr_clear_irr1
mov r3,r0
mov.w r0,@(0x8,r2)
lt_isr_clear_irr1:
mov.l @(lt_isr_irr1,pc),r2
mov.w @(lt_isr_irr1_mask,pc),r0
mov.w r0,@r2
mov.l @(lt_isr_state,pc),r1
add 0x14,r1
mov #0x0,r0
mov.b r0,@(0x2,r1)
mov.b r0,@(0x3,r1)
bsr lt_mb26_submit
nop

lt_isr_restore:
lds.l @r15+,pr
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l @r15+,r3
mov.l @r15+,r2
mov.l @r15+,r1
mov.l @(lt_stock_sle1_isr,pc),r0
jmp @r0
mov.l @r15+,r0

.align 4
lt_isr_state:
.long LT_STATE_RAM
lt_isr_txack1:
.long LT_TXACK
lt_isr_irr1:
.long LT_IRR1
lt_stock_sle1_isr:
.long LT_STOCK_SLE1_ISR
lt_isr_mb26_mask:
.word LT_TX_MASK
lt_isr_irr1_mask:
.word 0x0100

// ---------------------------------------------------------------------------
// 5. lt_mb26_submit @ LT_WRAPPERS_ORG + 0x3C0..0x460 (160 bytes)
// Leaf helper (0 stack, clobbers r0..r3 only).
// Launches one queued response via standalone TX mailbox when
// resp_pending == 1, lt_tx_active == 0, and (TXPR|TXACK|ABACK) == 0.
// Uses strictly 16-bit mov.w on TX mailbox control and data fields.
// ---------------------------------------------------------------------------
.org LT_WRAPPERS_ORG + 0x3C0
lt_mb26_submit:
mov.l @(lt_submit_state,pc),r1
add 0x14,r1
mov.b @(0x1,r1),r0
extu.b r0,r0
cmp/eq 0x1,r0
bf lt_submit_ret
mov.b @(0x2,r1),r0
tst r0,r0
bf lt_submit_ret
mov.l @(lt_submit_txpr1,pc),r2
mov.w @(lt_submit_mb26_mask,pc),r3
mov.w @r2,r0
tst r3,r0
bf lt_submit_ret
mov.w @(0x10,r2),r0
tst r3,r0
bf lt_submit_ret
mov.w @(0x18,r2),r0
tst r3,r0
bf lt_submit_ret

mov.l @(lt_submit_mb26,pc),r3
mov.w @(lt_submit_ctrl0_tx,pc),r0
mov.w r0,@r3
mov #0x0,r0
mov.w r0,@(0x2,r3)
mov.w @(lt_submit_ctrl2_tx,pc),r0
mov.w r0,@(0x4,r3)
mov.w @(0x8,r1),r0
mov.w r0,@(0x8,r3)
mov.w @(0xA,r1),r0
mov.w r0,@(0xA,r3)
mov.w @(0xC,r1),r0
mov.w r0,@(0xC,r3)
mov.w @(0xE,r1),r0
mov.w r0,@(0xE,r3)

mov #0x1,r0
mov.b r0,@(0x2,r1)
mov #0x0,r0
mov.b r0,@(0x3,r1)
mov.b r0,@(0x1,r1)
mov.w @(lt_submit_mb26_mask,pc),r0
mov.w r0,@r2

lt_submit_ret:
rts
nop

.align 4
lt_submit_state:
.long LT_STATE_RAM
lt_submit_txpr1:
.long LT_TXPR
lt_submit_mb26:
.long LT_TX_MAILBOX
lt_submit_ctrl0_tx:
.word LT_CTRL0_TX
lt_submit_ctrl2_tx:
.word 0x0008
lt_submit_mb26_mask:
.word LT_TX_MASK

// ---------------------------------------------------------------------------
// 6. lt_crc16_ccitt @ LT_WRAPPERS_ORG + 0x460..0x500 (160 bytes)
// Standalone CRC-16/CCITT-FALSE over bytes 0..5 (poly 0x1021, init 0xFFFF).
// In:  r4 = bytes 0..3, r5 = bytes 4..7.
// Out: r0 = 16-bit CRC. Clobbers r1, r2, r3, r6, r7. Preserves r4, r5, r8..r15.
// ---------------------------------------------------------------------------
.org LT_WRAPPERS_ORG + 0x460
lt_crc16_ccitt:
mov #-0x1,r2
shll16 r2
mov.l @(lt_crc_poly,pc),r7
mov r4,r1
mov #0x6,r6
lt_crc_byte:
mov r6,r0
cmp/eq 0x2,r0
bf lt_crc_load
mov r5,r1
lt_crc_load:
mov r1,r0
shlr16 r0
shlr8 r0
shll16 r0
shll8 r0
xor r0,r2
shll8 r1
mov #0x8,r3
lt_crc_bit:
shll r2
bf lt_crc_next
xor r7,r2
lt_crc_next:
dt r3
bf lt_crc_bit
dt r6
bf lt_crc_byte
mov r2,r0
shlr16 r0
rts
nop

.align 4
lt_crc_poly:
.long 0x10210000
.else
// ---------------------------------------------------------------------------
// 2. lt_main_wrapper @ LT_WRAPPERS_ORG + 0x80..0x1C0 (320 bytes)
// Runs stock LT_MAIN_STOCK (returns with SR.I == 15), pre-dispatches valid
// 0x20..0x2F Live Tuning requests on RX mailbox (leaving non-LT frames
// untouched for CAN_CONTROL_POLL_ORG), applies the 3-state TX mailbox busy
// guard, runs CAN_CAPTURE_ORG, and immediately submits any queued response
// when the TX mailbox is idle.
// ---------------------------------------------------------------------------
.org LT_WRAPPERS_ORG + 0x80
lt_main_wrapper:
sts.l pr,@-r15
mov.l @(lt_main_stock_task,pc),r0
jsr @r0
nop
mov.l @(lt_main_config_valid,pc),r0
jsr @r0
nop
tst r0,r0
bt lt_main_call_telem_poll

// Check RX mailbox: RXPR == 1, RFPR == 0, RTR == 0, IDE == 0,
// (DLC & 0x0F) == 8, and opcode in 0x20..0x2F before clearing flags.
// Read RX DATA via 16-bit mov.w (HCAN-II prohibits 32-bit mov.l on 16-bit
// mailbox registers).
mov.l @(lt_main_rxpr1,pc),r1
mov.w @(lt_main_mb31_mask,pc),r2
extu.w r2,r2
mov.w @r1,r0
extu.w r0,r0
tst r2,r0
bt lt_main_call_telem_poll
mov.w @(0x8,r1),r0
extu.w r0,r0
tst r2,r0
bf lt_main_call_telem_poll
mov.l @(lt_main_mb31,pc),r3
mov.w @r3,r0
tst 0xC,r0
bf lt_main_call_telem_poll
mov.b @(0x5,r3),r0
and 0x0F,r0
cmp/eq 0x8,r0
bf lt_main_call_telem_poll
mov.w @(0x8,r3),r0
shll16 r0
mov r0,r4
mov.w @(0xA,r3),r0
extu.w r0,r0
or r0,r4
mov.w @(0xC,r3),r0
shll16 r0
mov r0,r5
mov.w @(0xE,r3),r0
extu.w r0,r0
or r0,r5
mov r4,r0
shlr16 r0
shlr8 r0
add -0x20,r0
mov #0xF,r3
cmp/hi r3,r0
bt lt_main_call_telem_poll

// Clear RX mailbox W1C status registers and dispatch LT command with r4/r5 intact.
mov r2,r0
mov.w r0,@r1
mov.w r0,@(0x8,r1)
mov.w r0,@(0x18,r1)
mov.l @(lt_main_control_dispatch,pc),r0
jsr @r0
nop
bra lt_main_mb26_guard
nop

lt_main_call_telem_poll:
mov.l @(lt_main_telemetry_poll,pc),r0
jsr @r0
nop

// 3-state TX mailbox busy guard while lt_tx_active != 0.
lt_main_mb26_guard:
mov.l @(lt_main_state,pc),r1
add 0x14,r1
mov.b @(0x2,r1),r0
tst r0,r0
bt lt_main_do_capture
mov.l @(lt_main_txpr1,pc),r2
mov.w @(lt_main_mb26_mask,pc),r3
mov.w @r2,r0
and r3,r0
mov r0,r4
mov.w @(0x10,r2),r0
and r3,r0
mov r0,r5
mov.w @(0x18,r2),r0
and r3,r0
or r4,r0
or r5,r0
tst r0,r0
bf lt_main_busy

// State (a): TXPR==TXACK==ABACK==0 (bus-off self-heal).
mov #0x0,r0
mov.b r0,@(0x2,r1)
mov.b r0,@(0x3,r1)
bra lt_main_do_capture
nop

// State (b): TXPR != 0 -> saturate lt_tx_age at 3; request TXCR once >= 3.
// State (c): TXPR == 0 and (TXACK|ABACK) != 0 -> wait for lt_sle1_isr.
lt_main_busy:
tst r4,r4
bt lt_main_ret
mov.b @(0x3,r1),r0
extu.b r0,r0
mov #0x3,r6
cmp/hs r6,r0
bt lt_main_abort_tx
add 0x1,r0
mov.b r0,@(0x3,r1)
cmp/hs r6,r0
bf lt_main_ret
lt_main_abort_tx:
mov r3,r0
mov.w r0,@(0x8,r2)
bra lt_main_ret
nop

lt_main_do_capture:
mov.l @(lt_main_telemetry_capture,pc),r0
jsr @r0
nop
bsr lt_mb26_submit
nop

lt_main_ret:
lds.l @r15+,pr
rts
nop

.align 4
lt_main_stock_task:
.long LT_MAIN_STOCK
lt_main_config_valid:
.long CAN_CONFIG_VALID_ORG
lt_main_rxpr1:
.long LT_RXPR
lt_main_mb31:
.long LT_RX_MAILBOX
lt_main_control_dispatch:
.long LT_PROTOCOL_ORG
lt_main_telemetry_poll:
.long CAN_CONTROL_POLL_ORG
lt_main_state:
.long LT_STATE_RAM
lt_main_txpr1:
.long LT_TXPR
lt_main_telemetry_capture:
.long CAN_CAPTURE_ORG
lt_main_mb31_mask:
.word LT_RX_MASK
lt_main_mb26_mask:
.word LT_TX_MASK

// ---------------------------------------------------------------------------
// 3. lt_sle1_isr @ LT_WRAPPERS_ORG + 0x1C0..0x280 (192 bytes)
// Retires TX mailbox TXACK/ABACK completions belonging to Live Tuning
// without disturbing CAN Telemetry v3 counters, skips CAN_COMPLETION_ORG
// whenever lt_tx_active == 1 (preventing a completion TOCTOU race), delegates
// completions when lt_tx_active == 0 to CAN_COMPLETION_ORG, immediately
// launches any queued reply when TX mailbox is idle, and tail-chains directly
// to LT_STOCK_SLE1_ISR with r0 restored in the delay slot.
// ---------------------------------------------------------------------------
.org LT_WRAPPERS_ORG + 0x1C0
lt_sle1_isr:
mov.l r0,@-r15
mov.l r1,@-r15
mov.l r2,@-r15
mov.l r3,@-r15
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l pr,@-r15

mov.l @(lt_isr_state,pc),r1
add 0x14,r1
mov.b @(0x2,r1),r0
tst r0,r0
bt lt_isr_delegate_telem
mov.l @(lt_isr_txack1,pc),r2
mov.w @(lt_isr_mb26_mask,pc),r3
mov.w @r2,r0
and r3,r0
mov r0,r4
mov.w @(0x8,r2),r0
and r3,r0
mov r0,r5
or r4,r0
tst r0,r0
bt lt_isr_restore

// TX mailbox LT completion/abort: clear active W1C bits, IRR1, and LT TX state.
tst r4,r4
bt lt_isr_check_aback
mov.w r3,@r2
lt_isr_check_aback:
tst r5,r5
bt lt_isr_clear_irr1
mov r3,r0
mov.w r0,@(0x8,r2)
lt_isr_clear_irr1:
mov.l @(lt_isr_irr1,pc),r2
mov.w @(lt_isr_irr1_mask,pc),r0
mov.w r0,@r2
mov #0x0,r0
mov.b r0,@(0x2,r1)
mov.b r0,@(0x3,r1)
bra lt_isr_try_submit
nop

lt_isr_delegate_telem:
mov.l @(lt_isr_telem_completion,pc),r0
jsr @r0
nop

lt_isr_try_submit:
bsr lt_mb26_submit
nop

lt_isr_restore:
lds.l @r15+,pr
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l @r15+,r3
mov.l @r15+,r2
mov.l @r15+,r1
mov.l @(lt_stock_sle1_isr,pc),r0
jmp @r0
mov.l @r15+,r0

.align 4
lt_isr_state:
.long LT_STATE_RAM
lt_isr_txack1:
.long LT_TXACK
lt_isr_irr1:
.long LT_IRR1
lt_isr_telem_completion:
.long CAN_COMPLETION_ORG
lt_stock_sle1_isr:
.long LT_STOCK_SLE1_ISR
lt_isr_mb26_mask:
.word LT_TX_MASK
lt_isr_irr1_mask:
.word 0x0100

// ---------------------------------------------------------------------------
// 4. lt_mb26_submit @ LT_WRAPPERS_ORG + 0x280..0x300 (128 bytes)
// Leaf helper (0 stack, clobbers r0..r3 only).
// Launches one queued response via TX mailbox when resp_pending == 1,
// lt_tx_active == 0, telemetry.tx_active == 0, and TXPR == 0.
// ---------------------------------------------------------------------------
.org LT_WRAPPERS_ORG + 0x280
lt_mb26_submit:
mov.l @(lt_submit_state,pc),r1
add 0x14,r1
mov.b @(0x1,r1),r0
extu.b r0,r0
cmp/eq 0x1,r0
bf lt_submit_ret
mov.b @(0x2,r1),r0
tst r0,r0
bf lt_submit_ret
mov.l @(lt_submit_telem_tx_active,pc),r2
mov.b @r2,r0
tst r0,r0
bf lt_submit_ret
mov.l @(lt_submit_txpr1,pc),r2
mov.w @(lt_submit_mb26_mask,pc),r3
mov.w @r2,r0
tst r3,r0
bf lt_submit_ret

mov.l @(lt_submit_telem_config,pc),r3
mov.w @(0x8,r3),r0
extu.w r0,r0
add 0xE,r0
shll2 r0
shll2 r0
mov.l @(lt_submit_mb26,pc),r3
mov.w r0,@r3
mov.w @(0x8,r1),r0
mov.w r0,@(0x8,r3)
mov.w @(0xA,r1),r0
mov.w r0,@(0xA,r3)
mov.w @(0xC,r1),r0
mov.w r0,@(0xC,r3)
mov.w @(0xE,r1),r0
mov.w r0,@(0xE,r3)

mov #0x1,r0
mov.b r0,@(0x2,r1)
mov #0x0,r0
mov.b r0,@(0x3,r1)
mov.b r0,@(0x1,r1)
mov.w @(lt_submit_mb26_mask,pc),r0
mov.w r0,@r2

lt_submit_ret:
rts
nop

.align 4
lt_submit_state:
.long LT_STATE_RAM
lt_submit_telem_tx_active:
.long CAN_STATE_RAM + 0x02
lt_submit_txpr1:
.long LT_TXPR
lt_submit_telem_config:
.long CAN_CONFIG_ADDR
lt_submit_mb26:
.long LT_TX_MAILBOX
lt_submit_mb26_mask:
.word LT_TX_MASK
.endif
