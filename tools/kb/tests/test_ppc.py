"""Unit tests for PowerPC 32-bit (MPC555) decoding, pair derivation, and L0 storage."""

from __future__ import annotations

import struct

from kb import derive, l0_store, ppc, repo


def _asm(*words: int) -> bytes:
    return b"".join(struct.pack(">I", word) for word in words)


def test_ppc_mnemonics_widths_and_disasm():
    # lis r3, 0x0040 -> addis r3, r0, 0x0040
    lis_w = (15 << 26) | (3 << 21) | (0 << 16) | 0x0040
    assert ppc.mnemonic(lis_w) == "lis"
    assert ppc.disasm(lis_w, 0x00010000) == "lis r3,0x40"

    # addi r3, r3, -0x100
    addi_w = (14 << 26) | (3 << 21) | (3 << 16) | ((-0x100) & 0xFFFF)
    assert ppc.mnemonic(addi_w) == "addi"
    assert ppc.disasm(addi_w, 0x00010004) == "addi r3,r3,-0x100"

    # li r4, 0x2a
    li_w = (14 << 26) | (4 << 21) | (0 << 16) | 0x002A
    assert ppc.mnemonic(li_w) == "li"
    assert ppc.disasm(li_w, 0x00010008) == "li r4,0x2a"

    # lwz r5, 0x10(r3) / sth r5, -4(r13) / lbz r6, 0(r2)
    lwz_w = (32 << 26) | (5 << 21) | (3 << 16) | 0x0010
    sth_w = (44 << 26) | (5 << 21) | (13 << 16) | ((-4) & 0xFFFF)
    lbz_w = (34 << 26) | (6 << 21) | (2 << 16) | 0x0000
    assert ppc.reference_width(ppc.mnemonic(lwz_w)) == 4
    assert ppc.reference_width(ppc.mnemonic(sth_w)) == 2
    assert ppc.reference_width(ppc.mnemonic(lbz_w)) == 1
    assert ppc.disasm(lwz_w, 0x0001000C) == "lwz r5,0x10(r3)"
    assert ppc.disasm(sth_w, 0x00010010) == "sth r5,-0x4(r13)"

    # bl +0x20 / blr / bctr / mr r5, r3 / mflr r0
    bl_w = (18 << 26) | 0x00000020 | 1
    blr_w = (19 << 26) | (20 << 21) | (16 << 1)
    bctr_w = (19 << 26) | (20 << 21) | (528 << 1)
    mr_w = (31 << 26) | (3 << 21) | (5 << 16) | (3 << 11) | (444 << 1)
    mflr_w = (31 << 26) | (0 << 21) | (8 << 16) | (339 << 1)
    assert ppc.mnemonic(bl_w) == "bl"
    assert ppc.disasm(bl_w, 0x00010100) == "bl 0x00010120"
    assert ppc.mnemonic(blr_w) == "blr"
    assert ppc.mnemonic(bctr_w) == "bctr"
    assert ppc.disasm(mr_w, 0x00010104) == "mr r5,r3"
    assert ppc.disasm(mflr_w, 0x00010108) == "mfspr r0,LR"


def test_ppc_function_pairs_sda_and_lis_disp():
    # App function at 0x00010800 (APP_R13 = 0x004017F0, APP_R2 = 0x000187DC)
    func = 0x00010800
    words = [
        # 0x00010800: lis r9, 0x0030
        (15 << 26) | (9 << 21) | (0 << 16) | 0x0030,
        # 0x00010804: lhz r3, 0x7080(r9) -> read 0x00307080 (2 bytes)
        (40 << 26) | (3 << 21) | (9 << 16) | 0x7080,
        # 0x00010808: stb r3, -0x100(r13) -> write APP_R13 - 0x100 (1 byte)
        (38 << 26) | (3 << 21) | (13 << 16) | ((-0x100) & 0xFFFF),
        # 0x0001080c: addi r4, r2, 0x20 -> literal APP_R2 + 0x20
        (14 << 26) | (4 << 21) | (2 << 16) | 0x0020,
        # 0x00010810: bl 0x00010900 -> clobbers volatile r9
        (18 << 26) | 0x000000F0 | 1,
        # 0x00010814: lwz r5, 0x4(r9) -> r9 clobbered, no pair emitted
        (32 << 26) | (5 << 21) | (9 << 16) | 0x0004,
        # 0x00010818: blr
        (19 << 26) | (20 << 21) | (16 << 1),
    ]
    buf = bytearray(0x00010900)
    buf[func : func + len(words) * 4] = _asm(*words)
    addrs = [func + 4 * i for i in range(len(words))]

    pairs = ppc.function_pairs(func, addrs, bytes(buf))
    by_ins = {p.ins: p for p in pairs}
    assert by_ins[0x00010804].address == 0x00307080
    assert by_ins[0x00010804].mode == "read"
    assert by_ins[0x00010804].size == 2
    assert by_ins[0x00010808].address == ppc.APP_R13 - 0x100
    assert by_ins[0x00010808].mode == "write"
    assert by_ins[0x00010808].size == 1
    assert by_ins[0x0001080C].address == ppc.APP_R2 + 0x20
    assert by_ins[0x0001080C].mode == "literal"
    assert 0x00010814 not in by_ins


def test_jk04c_mpc555_l0_store_and_derive():
    layout = repo.layout("jk04c")
    assert layout.mcu == "MPC555"
    export_dir = repo.ROOT / repo.L0 / "jk04c"
    ranges = l0_store.read_ranges(export_dir)
    assert len(ranges) == 1853
    bodies = l0_store.bodies_from_dir(export_dir)
    assert len(bodies) == 1853
    # Verify 4-byte instruction stepping on a known bootloader entry point.
    entry_body = bodies[0x00000118]
    assert entry_body[0] == 0x00000118
    assert all((addr & 3) == 0 for addr in entry_body)
    pairs = derive.literal_pairs("jk04c")
    assert len(pairs) > 5000
