"""Unit tests for PowerPC 32-bit (MPC555) decoding, pair derivation, and L0 storage."""

from __future__ import annotations

import struct

import pytest
from kb.repo import KbError

from kb import _ghidra_preparation_io, derive, ghidra_preparation, l0_store, ppc, repo, sites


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

    # mftb r3, TBL (TBR 268 = 0b01000_01100 -> rb=8, ra=12) and TBU (269 -> rb=8, ra=13)
    mftbl_w = (31 << 26) | (3 << 21) | (12 << 16) | (8 << 11) | (371 << 1)
    mftbu_w = (31 << 26) | (4 << 21) | (13 << 16) | (8 << 11) | (371 << 1)
    assert ppc.mnemonic(mftbl_w) == "mftb"
    assert ppc.disasm(mftbl_w, 0x00001F74) == "mftb r3,TBL"
    assert ppc.disasm(mftbu_w, 0x00001F78) == "mftb r4,TBU"

    # lswi r5, r3, 12 / stswi r5, r4, 32 (nb=0 encodes 32)
    lswi_w = (31 << 26) | (5 << 21) | (3 << 16) | (12 << 11) | (597 << 1)
    stswi_w = (31 << 26) | (5 << 21) | (4 << 16) | (0 << 11) | (725 << 1)
    assert ppc.mnemonic(lswi_w) == "lswi"
    assert ppc.mnemonic(stswi_w) == "stswi"
    assert ppc.disasm(lswi_w, 0x00010200) == "lswi r5,r3,12"
    assert ppc.disasm(stswi_w, 0x00010204) == "stswi r5,r4,32"


def test_ppc_function_pairs_sda_and_lis_disp():
    cfg = ppc.layout_config("jk04c")
    func = 0x00010800
    words = [
        # 0x00010800: lis r9, 0x0030
        (15 << 26) | (9 << 21) | (0 << 16) | 0x0030,
        # 0x00010804: lhz r3, 0x7080(r9) -> read 0x00307080 (2 bytes)
        (40 << 26) | (3 << 21) | (9 << 16) | 0x7080,
        # 0x00010808: stb r3, -0x100(r13) -> write app_r13 - 0x100 (1 byte)
        (38 << 26) | (3 << 21) | (13 << 16) | ((-0x100) & 0xFFFF),
        # 0x0001080c: addi r4, r2, 0x20 -> literal app_r2 + 0x20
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

    pairs = ppc.function_pairs(func, addrs, bytes(buf), cfg)
    by_ins = {p.ins: p for p in pairs}
    assert by_ins[0x00010804].address == 0x00307080
    assert by_ins[0x00010804].mode == "read"
    assert by_ins[0x00010804].size == 2
    assert by_ins[0x00010808].address == cfg.app_r13 - 0x100
    assert by_ins[0x00010808].mode == "write"
    assert by_ins[0x00010808].size == 1
    assert by_ins[0x0001080C].address == cfg.app_r2 + 0x20
    assert by_ins[0x0001080C].mode == "literal"
    assert 0x00010814 not in by_ins


def test_ppc_function_pairs_ignores_zero_base_16bit_constants():
    cfg = ppc.layout_config("jk04c")
    func = 0x00010800
    words = [
        # 0x00010800: lis r12, 0
        (15 << 26) | (12 << 21) | (0 << 16) | 0x0000,
        # 0x00010804: ori r12, r12, 0xffff -> 16-bit constant, must NOT emit literal
        (24 << 26) | (12 << 21) | (12 << 16) | 0xFFFF,
        # 0x00010808: li r30, 0
        (14 << 26) | (30 << 21) | (0 << 16) | 0x0000,
        # 0x0001080c: addi r29, r30, 0 -> zero-base constant, must NOT emit literal
        (14 << 26) | (29 << 21) | (30 << 16) | 0x0000,
        # 0x00010810: lis r6, 0
        (15 << 26) | (6 << 21) | (0 << 16) | 0x0000,
        # 0x00010814: ori r6, r6, 0x9600 -> must NOT emit literal
        (24 << 26) | (6 << 21) | (6 << 16) | 0x9600,
        # 0x00010818: lwz r7, 0(r6) -> real memory load from 0x00009600, MUST emit read
        (32 << 26) | (7 << 21) | (6 << 16) | 0x0000,
        # 0x0001081c: lis r8, 0x0005
        (15 << 26) | (8 << 21) | (0 << 16) | 0x0005,
        # 0x00010820: ori r8, r8, 0x4f34 -> nonzero base, MUST emit literal 0x00054f34
        (24 << 26) | (8 << 21) | (8 << 16) | 0x4F34,
        # 0x00010824: blr
        (19 << 26) | (20 << 21) | (16 << 1),
    ]
    buf = bytearray(0x00010900)
    buf[func : func + len(words) * 4] = _asm(*words)
    addrs = [func + 4 * i for i in range(len(words))]

    pairs = ppc.function_pairs(func, addrs, bytes(buf), cfg)
    by_ins = {p.ins: p for p in pairs}
    assert 0x00010804 not in by_ins
    assert 0x0001080C not in by_ins
    assert 0x00010814 not in by_ins
    assert by_ins[0x00010818].address == 0x00009600
    assert by_ins[0x00010818].mode == "read"
    assert by_ins[0x00010820].address == 0x00054F34
    assert by_ins[0x00010820].mode == "literal"


def test_ppc_layout_config_requires_explicit_section():
    with pytest.raises(KbError, match=r"\[mpc555\.missing_tcm\]"):
        ppc.layout_config("missing_tcm")


def test_jk04c_mpc555_l0_store_derive_sites_and_prep():
    layout = repo.layout("jk04c")
    assert layout.mcu == "MPC555"
    assert layout.module == "tcm"
    export_dir = repo.ROOT / repo.L0 / "jk04c"
    ranges = l0_store.read_ranges(export_dir)
    assert len(ranges) == 1853
    bodies = l0_store.bodies_from_dir(export_dir)
    assert len(bodies) == 1853
    # Verify 4-byte instruction stepping on a known bootloader entry point.
    entry_body = bodies[0x00000118]
    assert entry_body[0] == 0x00000118
    assert all((addr & 3) == 0 for addr in entry_body)

    # Compact 4-col references on MPC555 pass validation and round-trip without SH-2 tombstones.
    image_data = l0_store.resolve_image_bytes(export_dir)
    assert l0_store.check_compact_references(export_dir, ranges, image_data) == []
    rebuilt = l0_store.read_references(export_dir, image_data=image_data)
    recompacted = l0_store.compact_references(rebuilt, ranges, image_data, mcu=layout.mcu)
    assert (
        l0_store.render_references_v2_csv(recompacted).encode("utf-8")
        == (export_dir / "function_references.csv").read_bytes()
    )

    pairs = derive.literal_pairs("jk04c")
    assert len(pairs) > 5000
    assert not any(p.mode == "literal" and p.literal == 0 for p in pairs)

    # No SH-2 16-bit sign-extended 0xFFFFxxxx bogus addresses from 2-byte reads in PPC references.
    refs = sites.references("jk04c")
    assert 0xFFFFC0AF not in refs.get(0x0000A430, ())
    assert 0xFFFFFC01 not in refs.get(0x00023C2C, ())
    target: dict[int, set[int]] = {0x0000A430: set()}
    pools: dict[int, int] = {}
    sample_ref = l0_store.Reference(
        "0000a400", "0000a430", None, "lhz", "0001008e", 2, "c0af", "read"
    )
    sites._add_l0_ref(target, pools, 0x0000A430, sample_ref, is_ppc=True)
    assert target[0x0000A430] == {0x0001008E}
    assert pools == {}

    # PPC call graph and fall-through detection are populated.
    call_graph = sites.calls("jk04c")
    assert len(call_graph) > 1000
    assert isinstance(sites.runs_into("jk04c"), dict)

    # Preparation inputs handle empty interp on MPC555 and isolate SH705x config_bytes.
    prep_inputs = ghidra_preparation.execution_inputs("jk04c")
    assert any(path.name == "PrepareMpc555.java" for path in prep_inputs)
    assert b"scripts_by_mcu" not in _ghidra_preparation_io.config_bytes("7mfk", repo.ROOT)
    assert b"MPC555" in _ghidra_preparation_io.config_bytes("jk04c", repo.ROOT)
