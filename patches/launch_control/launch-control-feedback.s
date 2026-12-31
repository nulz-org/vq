// Shared SH-2E dashboard feedback arbitration template for Launch Control
// (LCCF v1; canonical 7MFK/JK08A coordinates; target bindings supplied via
// per-target .equ header from patches/target_symbols.py).
//
// Preserves entry 0x000D41E0 and exact Flag.TRIGGER_HELD (0x0020) semantics
// expected by rotational_idle ri_feedback_arbiter (0x000D8298).

.org LC_FEEDBACK_ARBITER_ORG
lc_feedback_arbiter:
sts.l pr,@-r15
.if SIBLING_HAS_MAP_SWITCHING
mov.l @(lc_feedback_selector_state,pc),r1
add 0x4,r1
mov.l @r1,r0
mov.l r0,@-r15
mov.l @(lc_feedback_base_wrapper,pc),r0
jsr @r0
nop
mov.l @r15+,r0
tst r0,r0
bf lc_feedback_return
.else
mov.l @(lc_feedback_base_wrapper,pc),r0
jsr @r0
nop
.endif

mov.l @(lc_feedback_state,pc),r1
mov.b @r1,r0
cmp/eq 0x0,r0
bt lc_feedback_idle
cmp/eq 0x1,r0
bt lc_feedback_active
cmp/eq 0x2,r0
bf lc_feedback_return
mov #0x0,r2
bra lc_feedback_apply
nop

lc_feedback_active:
mov #0x40,r2
bra lc_feedback_apply
nop

lc_feedback_idle:
mov.b @(0x1,r1),r0
tst r0,r0
bt lc_feedback_return
mov.w @(0x2,r1),r0
extu.w r0,r0
tst 0x20,r0
bt lc_feedback_return
mov #0x50,r2

lc_feedback_apply:
mov.l @(lc_feedback_status_byte,pc),r1
mov.b @r1,r0
and 0x8F,r0
or r2,r0
mov.b r0,@r1

lc_feedback_return:
lds.l @r15+,pr
rts
nop

.org LC_FEEDBACK_ARBITER_POOL_ORG
lc_feedback_base_wrapper:
.long NEXT_FEEDBACK_SERIALIZER
.if SIBLING_HAS_MAP_SWITCHING
lc_feedback_selector_state:
.long SIBLING_MS_SELECTOR_STATE
.endif
lc_feedback_state:
.long LC_BASE_RAM
lc_feedback_status_byte:
.long LC_FEEDBACK_STATUS_BYTE
