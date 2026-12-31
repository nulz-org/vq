// Shared SH-2E Stationary Launch live-RPM tachometer wrappers template
// (LCCF v1; canonical 7MFK/JK08A coordinates; target bindings supplied via
// per-target .equ header from patches/target_symbols.py).
//
// Chains after MSCF v2 tach_180_wrapper (0x000D6CA0) and tach_1f9_wrapper
// (0x000D6CC0) on CAN hooks 0x000C3F98 and 0x000C3FA8.
//
// When MSCF v2 is not displaying a map slot (cf_ram+0x06 == 0), Launch Control
// is IDLE (phase == 0), live tach_display_timer > 0, MSCF v2 config is valid,
// cf_stationary_live holds, and cf_accel_pressed is false, replaces the 16-bit
// big-endian RPM wire word with tach_display_rpm_native * 100
// (12.5 RPM/count * 8 wire/RPM = 100 exact; target <= 655 -> wire <= 65500).
// Any accelerator press or motion clears tach_display_timer immediately.

.org LC_TACH_180_ORG
lc_tach_180_wrapper:
sts.l pr,@-r15
mov.l @(lc_tach_chain_180,pc),r0
jsr @r0
nop
mov.l @(lc_tach_payload_180,pc),r4
bsr lc_tach_override_apply
nop
lds.l @r15+,pr
rts
nop

.align 4
lc_tach_chain_180:
.long NEXT_TACH_180
lc_tach_payload_180:
.long LC_TACH_180_PAYLOAD

.org LC_TACH_1F9_ORG
lc_tach_1f9_wrapper:
sts.l pr,@-r15
mov.l @(lc_tach_chain_1f9,pc),r0
jsr @r0
nop
mov.l @(lc_tach_payload_1f9,pc),r4
bsr lc_tach_override_apply
nop
lds.l @r15+,pr
rts
nop

.align 4
lc_tach_chain_1f9:
.long NEXT_TACH_1F9
lc_tach_payload_1f9:
.long LC_TACH_1F9_PAYLOAD

.org LC_TACH_APPLY_ORG
lc_tach_override_apply:
.if SIBLING_HAS_MAP_SWITCHING
sts.l pr,@-r15
mov.l @(lc_tach_cf_ram,pc),r5
mov.b @(0x6,r5),r0
tst r0,r0
bf lc_tach_return
mov.l @(lc_tach_state,pc),r1
mov.b @r1,r0
tst r0,r0
bf lc_tach_return
mov.l @(lc_tach_adj,pc),r7
mov.w @(0xa,r7),r0
extu.w r0,r0
tst r0,r0
bt lc_tach_return
mov.l @(lc_tach_mscf_cfg,pc),r6
mov.l @(lc_tach_cf_validate,pc),r0
jsr @r0
nop
tst r0,r0
bt lc_tach_clear
mov.l @(lc_tach_cf_accel,pc),r0
jsr @r0
nop
bt lc_tach_clear
mov.l @(lc_tach_cf_stat,pc),r0
jsr @r0
nop
bf lc_tach_clear
mov.w @(0xc,r7),r0
extu.w r0,r0
tst r0,r0
bt lc_tach_clear
mov.w @(lc_tach_max_rpm,pc),r2
cmp/hi r2,r0
bt lc_tach_clear
mov #0x64,r3
mulu.w r0,r3
sts macl,r1
mov r1,r0
shlr8 r0
mov.b r0,@r4
mov r1,r0
mov.b r0,@(0x1,r4)
bra lc_tach_return
nop
lc_tach_clear:
mov #0x0,r0
mov.w r0,@(0xa,r7)
mov.w r0,@(0xc,r7)
lc_tach_return:
lds.l @r15+,pr
rts
nop

.align 4
lc_tach_cf_ram:
.long SIBLING_CF_RAM_BASE
lc_tach_state:
.long LC_BASE_RAM
lc_tach_adj:
.long LC_ADJ_RAM
lc_tach_mscf_cfg:
.long SIBLING_CF_ROM_BASE
lc_tach_cf_validate:
.long SIBLING_CF_VALIDATE
lc_tach_cf_accel:
.long SIBLING_CF_ACCEL
lc_tach_cf_stat:
.long SIBLING_CF_STAT
lc_tach_max_rpm:
.word 655
.else
rts
nop
.endif
