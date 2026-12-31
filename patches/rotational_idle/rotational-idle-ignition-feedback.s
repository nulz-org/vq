// Shared SH-2E primary APC ignition command adapter and CAN 0x551 dashboard
// feedback arbiter template for Rotational Idle (canonical 7MFK/JK08A
// coordinates; target bindings supplied via per-target .equ header from
// patches/target_symbols.py).
//
// Both chain cleanly in front of (or behind) the Rolling Launch adapters
// without modifying any Rolling Launch or Map Switching bytes.

// ---------------------------------------------------------------------------
// 1. ri_ignition_adapter @ 0x000D8240 (88 bytes)
// Hooked at 0x0004E198 (replaces 0x000D3EA0 rolling_launch_ignition_adapter).
//
// While ri_ign_active != 0, Rolling Launch phase == 0, P0335 fallback
// (0xFFFF24C9.bit6) == 0, and 75 <= ri_ign_cmd <= 120:
//   writes ri_ign_cmd into apc_output (0xFFFF2022), sets r4 = ri_ign_cmd,
//   and tail-jumps directly to stock consumer 0x0002A892.
// Otherwise tail-jumps to 0x000D3EA0 with incoming r4 unchanged.
// ---------------------------------------------------------------------------
.org RI_IGNITION_ADAPTER_ORG
ri_ignition_adapter:
mov.l @(ri_ign_state,pc),r1
mov.b @(0x8,r1),r0
tst r0,r0
bt ri_ign_chain_rl
.if SIBLING_HAS_LAUNCH_CONTROL
mov.l @(ri_ign_rl_state,pc),r2
mov.b @r2,r0
tst r0,r0
bf ri_ign_chain_rl
.endif
mov.l @(ri_ign_apc_mode,pc),r2
mov.b @r2,r0
tst RI_APC_FALLBACK_MASK,r0
bf ri_ign_chain_rl
mov.b @(0x9,r1),r0
extu.b r0,r3
mov #0x4B,r2
cmp/hs r2,r3
bf ri_ign_chain_rl
mov #0x78,r2
cmp/hi r2,r3
bt ri_ign_chain_rl
mov.l @(ri_ign_apc_output,pc),r2
mov.b r3,@r2
mov r3,r4
mov.l @(ri_ign_stock_consumer,pc),r0
jmp @r0
nop

ri_ign_chain_rl:
mov.l @(ri_ign_rl_adapter,pc),r0
jmp @r0
nop

.align 4
ri_ign_state:
.long RI_STATE_RAM
.if SIBLING_HAS_LAUNCH_CONTROL
ri_ign_rl_state:
.long SIBLING_LC_STATE
.endif
ri_ign_apc_mode:
.long RI_APC_MODE
ri_ign_apc_output:
.long RI_APC_OUTPUT
ri_ign_stock_consumer:
.long RI_STOCK_IGNITION_CONSUMER
ri_ign_rl_adapter:
.long NEXT_IGNITION_COMMAND

// ---------------------------------------------------------------------------
// 2. ri_feedback_arbiter @ 0x000D8298 (168 bytes)
// Hooked at 0x000C3FA4 (replaces 0x000D41E0 rolling_launch_feedback_arbiter).
//
// Runs Map Switching and Rolling Launch feedback first. Only when Map
// Switching pulse state (0xFFFF5D04), MSCF v2 menu (0xFFFF600A), and Rolling
// Launch (phase == 0 and no failed-hold display) are all idle does Rotational
// Idle drive:
//   - MIL pulse (0xFFFF3AD8.bit5) while mil_counter > 0
//   - ASCD display state (0xFFFF3ADA bits 4..6):
//       ACTIVE                           -> state 6 (0x60: CRUISE + blink SET)
//       RAMP_OUT or COOLDOWN             -> state 0 (0x00)
//       IDLE with failed held button     -> state 5 (0x50: CRUISE alone)
//       normal IDLE                      -> stock preserved
// ---------------------------------------------------------------------------
.org RI_FEEDBACK_ARBITER_ORG
ri_feedback_arbiter:
sts.l pr,@-r15
.if SIBLING_HAS_MAP_SWITCHING
mov.l @(ri_fb_ms_state,pc),r1
add 0x4,r1
mov.l @r1,r0
mov.l r0,@-r15
.endif
mov.l @(ri_fb_rl_arbiter,pc),r0
jsr @r0
nop
.if SIBLING_HAS_MAP_SWITCHING
mov.l @r15+,r0
tst r0,r0
bf ri_fb_return

mov.l @(ri_fb_cf_ram,pc),r1
mov.b @(0xA,r1),r0
tst r0,r0
bf ri_fb_return
.endif

.if SIBLING_HAS_LAUNCH_CONTROL
mov.l @(ri_fb_rl_state,pc),r1
mov.b @r1,r0
tst r0,r0
bf ri_fb_return
mov.b @(0x1,r1),r0
tst r0,r0
bt ri_fb_rl_free
mov.w @(0x2,r1),r0
extu.w r0,r0
tst 0x20,r0
bf ri_fb_return
.endif

ri_fb_rl_free:
mov.l @(ri_fb_ri_state,pc),r1
mov #0x1A,r0
mov.w @(r0,r1),r0
extu.w r0,r0
tst r0,r0
bt ri_fb_ascd
mov.l @(ri_fb_mil_byte,pc),r2
mov.b @r2,r0
or RI_FEEDBACK_MIL_MASK,r0
mov.b r0,@r2

ri_fb_ascd:
mov.b @r1,r0
cmp/eq 0x1,r0
bt ri_fb_active
cmp/eq 0x2,r0
bt ri_fb_off
cmp/eq 0x3,r0
bt ri_fb_off
cmp/eq 0x0,r0
bf ri_fb_return
mov #0x1D,r0
mov.b @(r0,r1),r0
tst r0,r0
bt ri_fb_return
mov.b @(0x2,r1),r0
tst 0x10,r0
bt ri_fb_return
mov #0x50,r2
bra ri_fb_apply
nop

ri_fb_active:
mov #0x60,r2
bra ri_fb_apply
nop

ri_fb_off:
mov #0x0,r2

ri_fb_apply:
mov.l @(ri_fb_status_byte,pc),r1
mov.b @r1,r0
and 0x8F,r0
or r2,r0
mov.b r0,@r1

ri_fb_return:
lds.l @r15+,pr
rts
nop

.align 4
.if SIBLING_HAS_MAP_SWITCHING
ri_fb_ms_state:
.long SIBLING_MS_SELECTOR_STATE
.endif
ri_fb_rl_arbiter:
.long NEXT_FEEDBACK_SERIALIZER
.if SIBLING_HAS_MAP_SWITCHING
ri_fb_cf_ram:
.long SIBLING_CF_RAM_BASE
.endif
.if SIBLING_HAS_LAUNCH_CONTROL
ri_fb_rl_state:
.long SIBLING_LC_STATE
.endif
ri_fb_ri_state:
.long RI_STATE_RAM
ri_fb_mil_byte:
.long RI_FEEDBACK_MIL_BYTE
ri_fb_status_byte:
.long RI_FEEDBACK_STATUS_BYTE
