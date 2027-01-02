// Shared SH-2E Live Tuning (LTCF v1 / Dynamic RamTune) lookup redirect hooks
// template for split finisher/axis/1D/r4 interpolation libraries (canonical
// 7MFK/JK08A coordinates; target bindings supplied via per-target .equ header
// from patches/target_symbols.py).
//
// Intercepts four table/axis lookup families via literal-pool redirects:
//   1. 2D finisher hooks (0x000DA000..0x000DA100): redirect r4 (table_base).
//      Live-in: r0..r5, pr, macl, r8..r15. Free scratch: r6, r7.
//   2. Explicit 2D axis-search hooks (0x000DA100..0x000DA1E0): redirect r0
//      (axis_base). Live-in: r0, r4..r7, pr, r8..r15. Free scratch: r1..r3.
//   3. Explicit 1D wrapper hooks (0x000DA1E0..0x000DA280): redirect r0
//      (axis_base) and @(0,r15) (pushed table_base). Live-in: r0, @(0,r15),
//      r4..r7, pr, r8..r15. Free scratch: r1..r3.
//   4. r4-redirect hooks (0x000DA280..0x000DA300): redirect r4 (table_base).
//      Live-in: r4, r5, pr, r8..r15. Free scratch: r0..r3 (zero stack).
//
// Shared RAM contract:
//   0xFFFF6281: scan_limit (u8, 0..16; 0 takes zero-stack fast path)
//   0xFFFF6300: redirect_table (16 entries x 8 B: {u32 rom_addr, u32 ram_addr})

// ---------------------------------------------------------------------------
// 1. 2D finisher hooks (0x000DA000..0x000DA100)
// ---------------------------------------------------------------------------

.org LT_HOOKS_ORG
lt_fin_26770:
mov.l @(lt_fin_26770_stock,pc),r7
bra lt_fin_common
nop

.align 4
lt_fin_26770_stock:
.long LT_HOOK_FIN_0

.org LT_HOOKS_ORG + 0x30
lt_fin_267cc:
mov.l @(lt_fin_267cc_stock,pc),r7
bra lt_fin_common
nop

.align 4
lt_fin_267cc_stock:
.long LT_HOOK_FIN_1

.org LT_HOOKS_ORG + 0x50
lt_fin_26848:
mov.l @(lt_fin_26848_stock,pc),r7
bra lt_fin_common
nop

.align 4
lt_fin_26848_stock:
.long LT_HOOK_FIN_2

.org LT_HOOKS_ORG + 0x70
lt_fin_26b28:
mov.l @(lt_fin_26b28_stock,pc),r7
bra lt_fin_common
nop

.align 4
lt_fin_26b28_stock:
.long LT_HOOK_FIN_3

.org LT_HOOKS_ORG + 0x90
lt_fin_268a4:
mov.l @(lt_fin_268a4_stock,pc),r7
bra lt_fin_common
nop

.align 4
lt_fin_268a4_stock:
.long LT_HOOK_FIN_4

.org LT_HOOKS_ORG + 0xB0
lt_fin_common:
mov.l @(lt_fin_scan_limit,pc),r6
mov.b @r6,r6
extu.b r6,r6
tst r6,r6
bt lt_fin_done
mov.l r0,@-r15
mov.l r1,@-r15
mov.l @(lt_fin_redirect_table,pc),r0
lt_fin_loop:
mov.l @r0,r1
cmp/eq r4,r1
bt lt_fin_match
add 0x8,r0
dt r6
bf lt_fin_loop
bra lt_fin_restore
nop
lt_fin_match:
mov.l @(0x4,r0),r4
lt_fin_restore:
mov.l @r15+,r1
mov.l @r15+,r0
lt_fin_done:
jmp @r7
nop

.align 4
lt_fin_scan_limit:
.long LT_STATE_RAM + 0x1
lt_fin_redirect_table:
.long LT_REDIR_TABLE_RAM

// ---------------------------------------------------------------------------
// 2. Explicit 2D axis-search hooks (0x000DA100..0x000DA1E0)
// ---------------------------------------------------------------------------

.org LT_HOOKS_ORG + 0x100
lt_axis_26944:
mov.l @(lt_axis_26944_stock,pc),r3
bra lt_axis_common
nop

.align 4
lt_axis_26944_stock:
.long LT_HOOK_AXIS_0

.org LT_HOOKS_ORG + 0x118
lt_axis_26984:
mov.l @(lt_axis_26984_stock,pc),r3
bra lt_axis_common
nop

.align 4
lt_axis_26984_stock:
.long LT_HOOK_AXIS_1

.org LT_HOOKS_ORG + 0x130
lt_axis_269c4:
mov.l @(lt_axis_269c4_stock,pc),r3
bra lt_axis_common
nop

.align 4
lt_axis_269c4_stock:
.long LT_HOOK_AXIS_2

.org LT_HOOKS_ORG + 0x148
lt_axis_26a0c:
mov.l @(lt_axis_26a0c_stock,pc),r3
bra lt_axis_common
nop

.align 4
lt_axis_26a0c_stock:
.long LT_HOOK_AXIS_3

.org LT_HOOKS_ORG + 0x160
lt_axis_26b84:
mov.l @(lt_axis_26b84_stock,pc),r3
bra lt_axis_common
nop

.align 4
lt_axis_26b84_stock:
.long LT_HOOK_AXIS_4

.org LT_HOOKS_ORG + 0x178
lt_axis_26bc4:
mov.l @(lt_axis_26bc4_stock,pc),r3
bra lt_axis_common
nop

.align 4
lt_axis_26bc4_stock:
.long LT_HOOK_AXIS_5

.org LT_HOOKS_ORG + 0x190
lt_axis_common:
mov.l @(lt_axis_scan_limit,pc),r1
mov.b @r1,r1
extu.b r1,r1
tst r1,r1
bt lt_axis_done
mov.l r3,@-r15
mov.l @(lt_axis_redirect_table,pc),r2
lt_axis_loop:
mov.l @r2,r3
cmp/eq r0,r3
bt lt_axis_match
add 0x8,r2
dt r1
bf lt_axis_loop
bra lt_axis_restore
nop
lt_axis_match:
mov.l @(0x4,r2),r0
lt_axis_restore:
mov.l @r15+,r3
lt_axis_done:
jmp @r3
nop

.align 4
lt_axis_scan_limit:
.long LT_STATE_RAM + 0x1
lt_axis_redirect_table:
.long LT_REDIR_TABLE_RAM

// ---------------------------------------------------------------------------
// 3. Explicit 1D wrapper hooks (0x000DA1E0..0x000DA280)
// ---------------------------------------------------------------------------

.org LT_HOOKS_ORG + 0x1E0
lt_1d_26944:
mov.l @(lt_1d_26944_stock,pc),r3
bra lt_1d_common
nop

.align 4
lt_1d_26944_stock:
.long LT_HOOK_1D_0

.org LT_HOOKS_ORG + 0x1F8
lt_1d_26984:
mov.l @(lt_1d_26984_stock,pc),r3
bra lt_1d_common
nop

.align 4
lt_1d_26984_stock:
.long LT_HOOK_1D_1

.org LT_HOOKS_ORG + 0x210
lt_1d_26b84:
mov.l @(lt_1d_26b84_stock,pc),r3
bra lt_1d_common
nop

.align 4
lt_1d_26b84_stock:
.long LT_HOOK_1D_2

.org LT_HOOKS_ORG + 0x228
lt_1d_common:
mov.l @(lt_1d_scan_limit,pc),r1
mov.b @r1,r1
extu.b r1,r1
tst r1,r1
bt lt_1d_done
mov.l r3,@-r15
mov.l r4,@-r15
mov.l @(0x8,r15),r4
mov.l @(lt_1d_redirect_table,pc),r2
lt_1d_loop:
mov.l @r2,r3
cmp/eq r0,r3
bf lt_1d_check_table
mov.l @(0x4,r2),r0
lt_1d_check_table:
cmp/eq r4,r3
bf lt_1d_next
mov.l @(0x4,r2),r4
mov.l r4,@(0x8,r15)
lt_1d_next:
add 0x8,r2
dt r1
bf lt_1d_loop
mov.l @r15+,r4
mov.l @r15+,r3
lt_1d_done:
jmp @r3
nop

.align 4
lt_1d_scan_limit:
.long LT_STATE_RAM + 0x1
lt_1d_redirect_table:
.long LT_REDIR_TABLE_RAM

// ---------------------------------------------------------------------------
// 4. r4-redirect hooks (0x000DA270..0x000DA300)
// ---------------------------------------------------------------------------

.if LT_HAS_IMP2D_INLINE
.org LT_HOOKS_ORG + 0x270
lt_r4_imp2d:
mov.l @(lt_r4_imp2d_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_imp2d_stock:
.long LT_HOOK_R4_4
.endif

.org LT_HOOKS_ORG + 0x280
lt_r4_260bc:
mov.l @(lt_r4_260bc_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_260bc_stock:
.long LT_HOOK_R4_0

.org LT_HOOKS_ORG + 0x294
lt_r4_26410:
mov.l @(lt_r4_26410_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_26410_stock:
.long LT_HOOK_R4_1

.org LT_HOOKS_ORG + 0x2A8
lt_r4_26388:
mov.l @(lt_r4_26388_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_26388_stock:
.long LT_HOOK_R4_2

.org LT_HOOKS_ORG + 0x2BC
lt_r4_26370:
mov.l @(lt_r4_26370_stock,pc),r3
bra lt_r4_common
nop

.align 4
lt_r4_26370_stock:
.long LT_HOOK_R4_3

.org LT_HOOKS_ORG + 0x2D0
lt_r4_common:
mov.l @(lt_r4_scan_limit,pc),r0
mov.b @r0,r0
extu.b r0,r0
tst r0,r0
bt lt_r4_done
mov.l @(lt_r4_redirect_table,pc),r1
lt_r4_loop:
mov.l @r1,r2
cmp/eq r4,r2
bt lt_r4_match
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
