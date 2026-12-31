// Shared SH-2E live closed-loop ISC integrator and learned ISC offset freeze
// wrappers template for Rotational Idle (canonical 7MFK/JK08A coordinates;
// target bindings supplied via per-target .equ header from
// patches/target_symbols.py).
//
// Both entries live in the erased 0x000D8040..0x000D8100 span inside
// owned_rom so all existing Rotational Idle code entry addresses
// (0x000D8100..0x000D8D00) and the 0x000D8D00..0x000D9000 reserve stay
// unchanged.
//
// Both wrappers gate on u8[0xFFFF6207] (ri_suppress_trims), which is 1 across
// ACTIVE, RAMP_OUT, and COOLDOWN and 0 in IDLE.

// ---------------------------------------------------------------------------
// 1. ri_isc_wrapper @ 0x000D8040 (112 bytes; 0x000D8040..0x000D80B0)
// Hooked at 0x00041F00 (replaces 0x00044910 idle_air_periodic_map_lookup).
//
// While ri_suppress_trims != 0, executes stock 0x00044910 so unrelated flags,
// timers, and coolant-dependent bounds stay current, then restores the live
// closed-loop ISC feedback output (s16[0xFFFF1230]), fractional RPM-error
// accumulator (u16[0xFFFF121E]), fast underspeed peak-latch ratchet
// (u8[0xFFFF13F7]), and underspeed lookup latch (u8[0xFFFF1722]).
// ---------------------------------------------------------------------------
.org RI_ISC_WRAPPER_ORG
ri_isc_wrapper:
mov.l @(ri_isc_state,pc),r1
mov.b @(0x7,r1),r0
tst r0,r0
bf ri_isc_hold
mov.l @(ri_isc_stock_task,pc),r0
jmp @r0
nop

ri_isc_hold:
sts.l pr,@-r15
mov.l @(ri_isc_fb_word,pc),r1
mov.w @r1,r0
mov.l r0,@-r15
mov.l @(ri_isc_acc_word,pc),r1
mov.w @r1,r0
mov.l r0,@-r15
mov.l @(ri_isc_ratchet_byte,pc),r1
mov.b @r1,r0
mov.l r0,@-r15
mov.l @(ri_isc_lookup_byte,pc),r1
mov.b @r1,r0
mov.l r0,@-r15
mov.l @(ri_isc_stock_task,pc),r0
jsr @r0
nop
mov.l @(ri_isc_lookup_byte,pc),r1
mov.l @r15+,r0
mov.b r0,@r1
mov.l @(ri_isc_ratchet_byte,pc),r1
mov.l @r15+,r0
mov.b r0,@r1
mov.l @(ri_isc_acc_word,pc),r1
mov.l @r15+,r0
mov.w r0,@r1
mov.l @(ri_isc_fb_word,pc),r1
mov.l @r15+,r0
mov.w r0,@r1
lds.l @r15+,pr
rts
nop

.align 4
ri_isc_state:
.long RI_STATE_RAM
ri_isc_stock_task:
.long RI_ISC_STOCK_TASK
ri_isc_fb_word:
.long RI_ISC_FB_WORD
ri_isc_acc_word:
.long RI_ISC_ACC_WORD
ri_isc_ratchet_byte:
.long RI_ISC_RATCHET_BYTE
ri_isc_lookup_byte:
.long RI_ISC_LOOKUP_BYTE

// ---------------------------------------------------------------------------
// 2. ri_isc_learn_wrapper @ 0x000D80B0 (80 bytes; 0x000D80B0..0x000D8100)
// Hooked at 0x00041EEC (replaces 0x00044408 learned ISC task wrapper).
//
// Stock 0x00044408 calls 0x00043BF4 (condition evaluator) then tail-calls
// 0x00043E62 (learned ISC offset updater). While ri_suppress_trims != 0,
// runs 0x00043BF4 normally so shared idle flags and timers update, clears the
// learned-ISC permit bit u8[0xFFFF2491].bit6 (0x40), and tail-jumps to
// 0x00043E62 so s32[0xFFFF4958] / s16[0xFFFF4960] never integrates a frozen
// live ISC offset while preserving the ~0xFFFF494C mirror and diagnostic reset
// paths.
// ---------------------------------------------------------------------------
.org RI_ISC_LEARN_ORG
ri_isc_learn_wrapper:
mov.l @(ri_iscl_state,pc),r1
mov.b @(0x7,r1),r0
tst r0,r0
bf ri_iscl_suppress
mov.l @(ri_iscl_stock_task,pc),r0
jmp @r0
nop

ri_iscl_suppress:
sts.l pr,@-r15
mov.l @(ri_iscl_cond_fn,pc),r0
jsr @r0
nop
mov.l @(ri_iscl_permit_byte,pc),r1
mov.b @r1,r0
and RI_ISCL_PERMIT_CLEAR_MASK,r0
mov.b r0,@r1
mov.l @(ri_iscl_update_fn,pc),r0
lds.l @r15+,pr
jmp @r0
nop

.align 4
ri_iscl_state:
.long RI_STATE_RAM
ri_iscl_stock_task:
.long RI_ISCL_STOCK_TASK
ri_iscl_cond_fn:
.long RI_ISCL_COND_FN
ri_iscl_permit_byte:
.long RI_ISCL_PERMIT_BYTE
ri_iscl_update_fn:
.long RI_ISCL_UPDATE_FN
