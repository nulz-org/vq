    .text
    .balign 4

/* void lt_invoke_ctx(struct lt_call_ctx *ctx)
 *   +0x00 entry      +0x04 r4         +0x08 r5         +0x0C r6
 *   +0x10 r7         +0x14 macl_in    +0x18 macl_out   +0x1C result_r0
 *   +0x20 regs_ok
 *
 * Calls ctx->entry with r4..r7 and macl initialized, records r0 and macl_out,
 * verifies callee-saved r9..r14 and stack pointer r15 preservation, and
 * restores caller SR on return.
 */
    .global _lt_invoke_ctx
    .type _lt_invoke_ctx,@function
_lt_invoke_ctx:
    sts.l pr,@-r15
    mov.l r8,@-r15
    mov.l r9,@-r15
    mov.l r10,@-r15
    mov.l r11,@-r15
    mov.l r12,@-r15
    mov.l r13,@-r15
    mov.l r14,@-r15
    stc sr,r0
    mov.l r0,@-r15
    mov r15,r0
    mov.l r0,@-r15

    mov r4,r8

    mov.l .L_s9,r9
    mov.l .L_s10,r10
    mov.l .L_s11,r11
    mov.l .L_s12,r12
    mov.l .L_s13,r13
    mov.l .L_s14,r14

    mov.l @(0x14,r8),r0
    lds r0,macl

    mov.l @(0x00,r8),r0
    mov.l @(0x04,r8),r4
    mov.l @(0x08,r8),r5
    mov.l @(0x0C,r8),r6
    mov.l @(0x10,r8),r7
    jsr @r0
    nop

    mov.l r0,@(0x1C,r8)
    sts macl,r1
    mov.l r1,@(0x18,r8)

    mov.l @r15+,r1
    cmp/eq r1,r15
    bf .L_regs_bad
    mov.l .L_s9,r1
    cmp/eq r1,r9
    bf .L_regs_bad
    mov.l .L_s10,r1
    cmp/eq r1,r10
    bf .L_regs_bad
    mov.l .L_s11,r1
    cmp/eq r1,r11
    bf .L_regs_bad
    mov.l .L_s12,r1
    cmp/eq r1,r12
    bf .L_regs_bad
    mov.l .L_s13,r1
    cmp/eq r1,r13
    bf .L_regs_bad
    mov.l .L_s14,r1
    cmp/eq r1,r14
    bf .L_regs_bad
    mov #1,r0
    bra .L_regs_done
    nop
.L_regs_bad:
    mov #0,r0
.L_regs_done:
    mov.l r0,@(0x20,r8)

    mov.l @r15+,r0
    ldc r0,sr
    mov.l @r15+,r14
    mov.l @r15+,r13
    mov.l @r15+,r12
    mov.l @r15+,r11
    mov.l @r15+,r10
    mov.l @r15+,r9
    mov.l @r15+,r8
    lds.l @r15+,pr
    rts
    nop

    .balign 4
.L_s9:  .long 0x09090909
.L_s10: .long 0x0A0A0A0A
.L_s11: .long 0x0B0B0B0B
.L_s12: .long 0x0C0C0C0C
.L_s13: .long 0x0D0D0D0D
.L_s14: .long 0x0E0E0E0E
    .size _lt_invoke_ctx,.-_lt_invoke_ctx

/* uint32_t lt_invoke_s1_window(uint32_t entry)
 *
 * Executes a real stock s1-1 loader window (mov.l @(pool,pc),rN ... mov.b @(1,rN),r0)
 * terminated by an rts; nop return boundary strictly after the byte read.
 * Saves r8..r14 so windows loading into r14 cannot corrupt C caller state,
 * seeds r1..r7 = 0 (safe ROM base address) for intervening stock reads, and
 * returns zero-extended r0 (0x00..0xFF).
 */
    .balign 4
    .global _lt_invoke_s1_window
    .type _lt_invoke_s1_window,@function
_lt_invoke_s1_window:
    sts.l pr,@-r15
    mov.l r8,@-r15
    mov.l r9,@-r15
    mov.l r10,@-r15
    mov.l r11,@-r15
    mov.l r12,@-r15
    mov.l r13,@-r15
    mov.l r14,@-r15

    mov r4,r0
    mov #0,r1
    mov #0,r2
    mov #0,r3
    mov #0,r4
    mov #0,r5
    mov #0,r6
    mov #0,r7
    jsr @r0
    nop
    extu.b r0,r0

    mov.l @r15+,r14
    mov.l @r15+,r13
    mov.l @r15+,r12
    mov.l @r15+,r11
    mov.l @r15+,r10
    mov.l @r15+,r9
    mov.l @r15+,r8
    lds.l @r15+,pr
    rts
    nop
    .size _lt_invoke_s1_window,.-_lt_invoke_s1_window
