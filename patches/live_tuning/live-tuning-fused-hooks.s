// Shared SH-2E Live Tuning (LTCF v1 / Dynamic RamTune) lookup redirect hooks
// template for fused SH7059 interpolation libraries (canonical 1ME3B
// coordinates; target bindings supplied via per-target .equ header from
// patches/target_symbols.py).
//
// Intercepts all 39 fused interpolation routines via stock caller and MSCF
// adapter literal-pool redirects across three zero-stack ABI classes
// (r0..r3 free scratch on entry; r4..r15, pr, macl strictly preserved except
// redirected pointer arguments):
//   1. 17 explicit 2D routines (LT_HOOKS_ORG..+0x1E0):
//      r4 = table_base, r5 = y_axis_base, r6 = x_axis_base, r7 = y_val,
//      @(0,r15) = x_val. Redirects r4, r5, and r6 in one zero-stack pass.
//   2. 9 explicit 1D routines (+0x1E0..+0x320):
//      r4 = table_base, r5 = axis_base, r6 = input_val.
//      Redirects r4 and r5 in one zero-stack pass.
//   3. 13 implicit 2D/1D r4-only routines (+0x320..+0x500):
//      r4 = table_base. Redirects r4 with early exit on match.
//
// Shared RAM contract:
//   LT_STATE_RAM + 0x1: scan_limit (u8, 0..16; 0 takes zero-stack fast path)
//   LT_REDIR_TABLE_RAM: redirect_table (16 entries x 8 B: {u32 rom_addr, u32 ram_addr})

// ---------------------------------------------------------------------------
// 1. Explicit 2D hooks (17 routines + lt_exp2d_common, +0x000..+0x1E0)
// ---------------------------------------------------------------------------

.org LT_HOOKS_ORG
lt_exp2d_28ac0:
mov.l @(lt_exp2d_28ac0_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_28ac0_stock:
.long LT_FUSED_EXP2D_0

.org LT_HOOKS_ORG + 0x10
lt_exp2d_28c30:
mov.l @(lt_exp2d_28c30_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_28c30_stock:
.long LT_FUSED_EXP2D_1

.org LT_HOOKS_ORG + 0x20
lt_exp2d_28c8c:
mov.l @(lt_exp2d_28c8c_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_28c8c_stock:
.long LT_FUSED_EXP2D_2

.org LT_HOOKS_ORG + 0x30
lt_exp2d_28e10:
mov.l @(lt_exp2d_28e10_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_28e10_stock:
.long LT_FUSED_EXP2D_3

.org LT_HOOKS_ORG + 0x40
lt_exp2d_28ff0:
mov.l @(lt_exp2d_28ff0_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_28ff0_stock:
.long LT_FUSED_EXP2D_4

.org LT_HOOKS_ORG + 0x50
lt_exp2d_291dc:
mov.l @(lt_exp2d_291dc_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_291dc_stock:
.long LT_FUSED_EXP2D_5

.org LT_HOOKS_ORG + 0x60
lt_exp2d_293d8:
mov.l @(lt_exp2d_293d8_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_293d8_stock:
.long LT_FUSED_EXP2D_6

.org LT_HOOKS_ORG + 0x70
lt_exp2d_295f4:
mov.l @(lt_exp2d_295f4_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_295f4_stock:
.long LT_FUSED_EXP2D_7

.org LT_HOOKS_ORG + 0x80
lt_exp2d_298b4:
mov.l @(lt_exp2d_298b4_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_298b4_stock:
.long LT_FUSED_EXP2D_8

.org LT_HOOKS_ORG + 0x90
lt_exp2d_29ba8:
mov.l @(lt_exp2d_29ba8_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_29ba8_stock:
.long LT_FUSED_EXP2D_9

.org LT_HOOKS_ORG + 0xA0
lt_exp2d_29ec0:
mov.l @(lt_exp2d_29ec0_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_29ec0_stock:
.long LT_FUSED_EXP2D_10

.org LT_HOOKS_ORG + 0xB0
lt_exp2d_2a0b4:
mov.l @(lt_exp2d_2a0b4_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_2a0b4_stock:
.long LT_FUSED_EXP2D_11

.org LT_HOOKS_ORG + 0xC0
lt_exp2d_2a388:
mov.l @(lt_exp2d_2a388_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_2a388_stock:
.long LT_FUSED_EXP2D_12

.org LT_HOOKS_ORG + 0xD0
lt_exp2d_2a6b4:
mov.l @(lt_exp2d_2a6b4_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_2a6b4_stock:
.long LT_FUSED_EXP2D_13

.org LT_HOOKS_ORG + 0xE0
lt_exp2d_2b3b0:
mov.l @(lt_exp2d_2b3b0_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_2b3b0_stock:
.long LT_FUSED_EXP2D_14

.org LT_HOOKS_ORG + 0xF0
lt_exp2d_2b5a4:
mov.l @(lt_exp2d_2b5a4_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_2b5a4_stock:
.long LT_FUSED_EXP2D_15

.org LT_HOOKS_ORG + 0x100
lt_exp2d_2b878:
mov.l @(lt_exp2d_2b878_stock,pc),r3
bra lt_exp2d_common
nop

.align 4
lt_exp2d_2b878_stock:
.long LT_FUSED_EXP2D_16

.org LT_HOOKS_ORG + 0x110
lt_exp2d_common:
mov.l @(lt_exp2d_scan_limit,pc),r0
mov.b @r0,r0
extu.b r0,r0
tst r0,r0
bt lt_exp2d_done
mov.l @(lt_exp2d_redirect_table,pc),r1
lt_exp2d_loop:
mov.l @r1,r2
tst r2,r2
bt lt_exp2d_next
cmp/eq r4,r2
bf lt_exp2d_chk_r5
mov.l @(0x4,r1),r4
lt_exp2d_chk_r5:
cmp/eq r5,r2
bf lt_exp2d_chk_r6
mov.l @(0x4,r1),r5
lt_exp2d_chk_r6:
cmp/eq r6,r2
bf lt_exp2d_next
mov.l @(0x4,r1),r6
lt_exp2d_next:
add 0x8,r1
dt r0
bf lt_exp2d_loop
lt_exp2d_done:
jmp @r3
nop

.align 4
lt_exp2d_scan_limit:
.long LT_STATE_RAM + 0x1
lt_exp2d_redirect_table:
.long LT_REDIR_TABLE_RAM

// ---------------------------------------------------------------------------
// 2. Explicit 1D hooks (9 routines + lt_exp1d_common, +0x1E0..+0x320)
// ---------------------------------------------------------------------------

.org LT_HOOKS_ORG + 0x1E0
lt_exp1d_2ac9c:
mov.l @(lt_exp1d_2ac9c_stock,pc),r3
bra lt_exp1d_common
nop

.align 4
lt_exp1d_2ac9c_stock:
.long LT_FUSED_EXP1D_0

.org LT_HOOKS_ORG + 0x1F0
lt_exp1d_2ad6c:
mov.l @(lt_exp1d_2ad6c_stock,pc),r3
bra lt_exp1d_common
nop

.align 4
lt_exp1d_2ad6c_stock:
.long LT_FUSED_EXP1D_1

.org LT_HOOKS_ORG + 0x200
lt_exp1d_2aeac:
mov.l @(lt_exp1d_2aeac_stock,pc),r3
bra lt_exp1d_common
nop

.align 4
lt_exp1d_2aeac_stock:
.long LT_FUSED_EXP1D_2

.org LT_HOOKS_ORG + 0x210
lt_exp1d_2af88:
mov.l @(lt_exp1d_2af88_stock,pc),r3
bra lt_exp1d_common
nop

.align 4
lt_exp1d_2af88_stock:
.long LT_FUSED_EXP1D_3

.org LT_HOOKS_ORG + 0x220
lt_exp1d_2b0d4:
mov.l @(lt_exp1d_2b0d4_stock,pc),r3
bra lt_exp1d_common
nop

.align 4
lt_exp1d_2b0d4_stock:
.long LT_FUSED_EXP1D_4

.org LT_HOOKS_ORG + 0x230
lt_exp1d_2b1f0:
mov.l @(lt_exp1d_2b1f0_stock,pc),r3
bra lt_exp1d_common
nop

.align 4
lt_exp1d_2b1f0_stock:
.long LT_FUSED_EXP1D_5

.org LT_HOOKS_ORG + 0x240
lt_exp1d_2bbf8:
mov.l @(lt_exp1d_2bbf8_stock,pc),r3
bra lt_exp1d_common
nop

.align 4
lt_exp1d_2bbf8_stock:
.long LT_FUSED_EXP1D_6

.org LT_HOOKS_ORG + 0x250
lt_exp1d_2bcd4:
mov.l @(lt_exp1d_2bcd4_stock,pc),r3
bra lt_exp1d_common
nop

.align 4
lt_exp1d_2bcd4_stock:
.long LT_FUSED_EXP1D_7

.org LT_HOOKS_ORG + 0x260
lt_exp1d_2be20:
mov.l @(lt_exp1d_2be20_stock,pc),r3
bra lt_exp1d_common
nop

.align 4
lt_exp1d_2be20_stock:
.long LT_FUSED_EXP1D_8

.org LT_HOOKS_ORG + 0x270
lt_exp1d_common:
mov.l @(lt_exp1d_scan_limit,pc),r0
mov.b @r0,r0
extu.b r0,r0
tst r0,r0
bt lt_exp1d_done
mov.l @(lt_exp1d_redirect_table,pc),r1
lt_exp1d_loop:
mov.l @r1,r2
tst r2,r2
bt lt_exp1d_next
cmp/eq r4,r2
bf lt_exp1d_chk_r5
mov.l @(0x4,r1),r4
lt_exp1d_chk_r5:
cmp/eq r5,r2
bf lt_exp1d_next
mov.l @(0x4,r1),r5
lt_exp1d_next:
add 0x8,r1
dt r0
bf lt_exp1d_loop
lt_exp1d_done:
jmp @r3
nop

.align 4
lt_exp1d_scan_limit:
.long LT_STATE_RAM + 0x1
lt_exp1d_redirect_table:
.long LT_REDIR_TABLE_RAM

// ---------------------------------------------------------------------------
// 3. Implicit 2D/1D r4-only hooks (13 routines + lt_r4_common, +0x320..+0x500)
// ---------------------------------------------------------------------------

.org LT_HOOKS_ORG + 0x320
lt_r4_288b4:
mov.l @(lt_r4_288b4_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_288b4_stock:
.long LT_FUSED_R4_0

.org LT_HOOKS_ORG + 0x330
lt_r4_289a8:
mov.l @(lt_r4_289a8_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_289a8_stock:
.long LT_FUSED_R4_1

.org LT_HOOKS_ORG + 0x340
lt_r4_289cc:
mov.l @(lt_r4_289cc_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_289cc_stock:
.long LT_FUSED_R4_2

.org LT_HOOKS_ORG + 0x350
lt_r4_2a9a4:
mov.l @(lt_r4_2a9a4_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_2a9a4_stock:
.long LT_FUSED_R4_3

.org LT_HOOKS_ORG + 0x360
lt_r4_2a9f4:
mov.l @(lt_r4_2a9f4_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_2a9f4_stock:
.long LT_FUSED_R4_4

.org LT_HOOKS_ORG + 0x370
lt_r4_2aa48:
mov.l @(lt_r4_2aa48_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_2aa48_stock:
.long LT_FUSED_R4_5

.org LT_HOOKS_ORG + 0x380
lt_r4_2aa98:
mov.l @(lt_r4_2aa98_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_2aa98_stock:
.long LT_FUSED_R4_6

.org LT_HOOKS_ORG + 0x390
lt_r4_2aaec:
mov.l @(lt_r4_2aaec_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_2aaec_stock:
.long LT_FUSED_R4_7

.org LT_HOOKS_ORG + 0x3A0
lt_r4_2ab40:
mov.l @(lt_r4_2ab40_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_2ab40_stock:
.long LT_FUSED_R4_8

.org LT_HOOKS_ORG + 0x3B0
lt_r4_2ab98:
mov.l @(lt_r4_2ab98_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_2ab98_stock:
.long LT_FUSED_R4_9

.org LT_HOOKS_ORG + 0x3C0
lt_r4_2abec:
mov.l @(lt_r4_2abec_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_2abec_stock:
.long LT_FUSED_R4_10

.org LT_HOOKS_ORG + 0x3D0
lt_r4_2ac3c:
mov.l @(lt_r4_2ac3c_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_2ac3c_stock:
.long LT_FUSED_R4_11

.org LT_HOOKS_ORG + 0x3E0
lt_r4_2bba4:
mov.l @(lt_r4_2bba4_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_2bba4_stock:
.long LT_FUSED_R4_12

.org LT_HOOKS_ORG + 0x3F0
lt_r4_common:
mov.l @(lt_r4_scan_limit,pc),r0
mov.b @r0,r0
extu.b r0,r0
tst r0,r0
bt lt_r4_done
mov.l @(lt_r4_redirect_table,pc),r1
lt_r4_loop:
mov.l @r1,r2
tst r2,r2
bt lt_r4_next
cmp/eq r4,r2
bt lt_r4_match
lt_r4_next:
add 0x8,r1
dt r0
bf lt_r4_loop
lt_r4_done:
jmp @r3
nop
lt_r4_match:
mov.l @(0x4,r1),r4
jmp @r3
nop

.align 4
lt_r4_scan_limit:
.long LT_STATE_RAM + 0x1
lt_r4_redirect_table:
.long LT_REDIR_TABLE_RAM
