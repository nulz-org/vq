"""Narrow cache-invalidation boundary and extraction-parity unit tests."""

from __future__ import annotations

import collections
import hashlib
import shutil
import struct
from pathlib import Path
from typing import Any, cast

from kb import (
    _derive_pairs,
    _match_cache,
    _sites_extract,
    derive,
    fingerprint,
    graph,
    l0_store,
    l0graph,
    match,
    reconciliation,
    repo,
    sh2,
    sites,
)
from tools.kb.tests.test_sites import synthetic_root


def _copy_kb_package(tmp_path: Path) -> Path:
    package = tmp_path / "kb_pkg"
    package.mkdir()
    src_dir = Path(sites.PACKAGE)
    for path in src_dir.glob("*.py"):
        shutil.copy2(path, package / path.name)
    return package


def _mpc_root(tmp_path: Path) -> Path:
    root = tmp_path / "mpc_repo"
    rom_path = root / "rom-images" / "TCM" / "TCM.bin"
    rom_path.parent.mkdir(parents=True)
    # 0x0000: lis r3, 0x0040; ori r3, r3, 0x1000; blr
    data = bytearray(0x40)
    data[0:4] = (0x3C600040).to_bytes(4, "big")
    data[4:8] = (0x60631000).to_bytes(4, "big")
    data[8:12] = (0x4E800020).to_bytes(4, "big")
    rom_path.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    (root / repo.CATALOG).parent.mkdir(parents=True, exist_ok=True)
    (root / repo.CATALOG).write_text(
        f"path,rom,sha256,note\nTCM/TCM.bin,TCM,{sha},synthetic\n",
        encoding="utf-8",
    )
    (root / repo.HOMOLOGY).write_text(
        '[family.mpc]\nkind = "distinct-code"\nmodule = "tcm"\nmembers = ["TCM"]\n'
        'canonical = "TCM"\nmcu = "MPC555"\nsame_address_inheritance = false\n'
        'layouts = { tcm = "TCM" }\n',
        encoding="utf-8",
    )
    (root / repo.CONFIG).parent.mkdir(parents=True, exist_ok=True)
    (root / repo.CONFIG).write_text(
        '[l0.census.tcm]\ninterp = ""\n\n'
        '[mpc555.tcm]\nboot_end = "00010000"\nboot_r13 = "004016f0"\n'
        'boot_r2 = "00016000"\napp_r13 = "004017f0"\napp_r2 = "000187dc"\n',
        encoding="utf-8",
    )
    l0_dir = root / repo.L0 / "tcm"
    l0_dir.mkdir(parents=True)
    (l0_dir / "manifest.toml").write_text(
        f'layout = "tcm"\nimage = "TCM"\nimage_sha256 = "{sha}"\n[census]\nkernels = []\n'
        '[files]\n"funcs.csv" = ""\n"calls.csv" = ""\n'
        '"function_ranges.csv" = ""\n"function_references.csv" = ""\n'
        '"function_signatures.csv" = ""\n',
        encoding="utf-8",
    )
    (l0_dir / "funcs.csv").write_text(
        "addr,size,is_thunk,is_external\n00000000,12,false,false\n",
        encoding="utf-8",
    )
    (l0_dir / "calls.csv").write_text("src,dst\n", encoding="utf-8")
    (l0_dir / "function_ranges.csv").write_text(
        "func_addr,start,len\n00000000,00000000,12\n",
        encoding="utf-8",
    )
    (l0_dir / "function_references.csv").write_text(
        "func_addr,ins_addr,ref_addr,ref_type\n",
        encoding="utf-8",
    )
    (l0_dir / "function_signatures.csv").write_text(
        "addr,size,instructions,exact_sha256,mnemonic_sha256,shape_sha256\n"
        f"00000000,12,3,{'a' * 64},{'b' * 64},{'c' * 64}\n",
        encoding="utf-8",
    )
    return root


def test_non_semantic_repo_and_wrapper_edits_do_not_invalidate_sh2_caches(tmp_path, monkeypatch):
    root = synthetic_root(tmp_path)
    package = _copy_kb_package(tmp_path)
    monkeypatch.setattr(sites, "PACKAGE", package)
    monkeypatch.setattr(derive, "PACKAGE", package)
    monkeypatch.setattr(match, "PACKAGE", package)
    monkeypatch.setattr(l0graph, "PACKAGE", package)
    monkeypatch.setattr(reconciliation, "PACKAGE", package)

    layout = repo.layout("t1", root)
    bodies_before = sites._bodies_cache_key("t1", root)
    pairs_before = derive._pair_digest("t1", root)
    sites_before = sites._sites_cache_key(layout, root)
    code_before = _match_cache._cache_key(layout, root, match.DEFAULT_WORDS)
    reconcile_before = reconciliation._access_cache_key(
        "t1", (("rom", (0, 0x100000)),), "0123456789abcdef", mcu="SH7058"
    )

    # Non-semantic edits to repo.py, cache wrappers, ledger code, and unrelated MCU code.
    for untouched in (
        "repo.py",
        "sites.py",
        "_sites_ledger.py",
        "derive.py",
        "_match_cache.py",
        "_match_search.py",
        "_match_verify.py",
        "_match_verifiers.py",
        "l0.py",
        "_l0_core.py",
        "_l0_check.py",
        "l0_store.py",
    ):
        if (package / untouched).is_file():
            (package / untouched).write_text(
                "# non-semantic cache wrapper edit\n", encoding="utf-8"
            )

    # Unrelated config / catalog / homology metadata does not invalidate SH-2 pairs.
    (root / repo.CONFIG).write_text(
        (root / repo.CONFIG).read_text(encoding="utf-8") + "\n[budget]\nat = 999\n",
        encoding="utf-8",
    )

    assert sites._bodies_cache_key("t1", root) == bodies_before
    assert derive._pair_digest("t1", root) == pairs_before
    assert sites._sites_cache_key(layout, root) == sites_before
    assert _match_cache._cache_key(layout, root, match.DEFAULT_WORDS) == code_before
    assert (
        reconciliation._access_cache_key(
            "t1", (("rom", (0, 0x100000)),), "0123456789abcdef", mcu="SH7058"
        )
        == reconcile_before
    )

    # Editing MPC555 decoder does not invalidate SH-2 bodies, pairs, or sites bundles.
    (package / "ppc.py").write_text("# mpc555 edit\n", encoding="utf-8")
    assert sites._bodies_cache_key("t1", root) == bodies_before
    assert derive._pair_digest("t1", root) == pairs_before
    assert sites._sites_cache_key(layout, root) == sites_before


def test_semantic_extraction_edits_invalidate_only_dependent_caches(tmp_path, monkeypatch):
    root = synthetic_root(tmp_path)
    package = _copy_kb_package(tmp_path)
    monkeypatch.setattr(sites, "PACKAGE", package)
    monkeypatch.setattr(derive, "PACKAGE", package)
    monkeypatch.setattr(match, "PACKAGE", package)

    layout = repo.layout("t1", root)
    bodies_0 = sites._bodies_cache_key("t1", root)
    pairs_0 = derive._pair_digest("t1", root)
    sites_0 = sites._sites_cache_key(layout, root)
    code_0 = _match_cache._cache_key(layout, root, match.DEFAULT_WORDS)

    # Editing _sites_extract invalidates sites and match code, NOT bodies or pairs.
    (package / "_sites_extract.py").write_text("# sites extract edit\n", encoding="utf-8")
    assert sites._bodies_cache_key("t1", root) == bodies_0
    assert derive._pair_digest("t1", root) == pairs_0
    assert sites._sites_cache_key(layout, root) != sites_0
    assert _match_cache._cache_key(layout, root, match.DEFAULT_WORDS) != code_0

    # Editing _derive_pairs invalidates pairs, sites, and match code, NOT bodies.
    sites_1 = sites._sites_cache_key(layout, root)
    (package / "_derive_pairs.py").write_text("# derive pairs edit\n", encoding="utf-8")
    assert sites._bodies_cache_key("t1", root) == bodies_0
    assert derive._pair_digest("t1", root) != pairs_0
    assert sites._sites_cache_key(layout, root) != sites_1

    # Editing _l0_store_ranges invalidates bodies as well.
    (package / "_l0_store_ranges.py").write_text("# ranges edit\n", encoding="utf-8")
    assert sites._bodies_cache_key("t1", root) != bodies_0


def test_mpc555_caches_isolate_sh2_edits_and_track_mpc_config(tmp_path, monkeypatch):
    root = _mpc_root(tmp_path)
    package = _copy_kb_package(tmp_path)
    monkeypatch.setattr(sites, "PACKAGE", package)
    monkeypatch.setattr(derive, "PACKAGE", package)
    monkeypatch.setattr(l0graph, "PACKAGE", package)
    monkeypatch.setattr(reconciliation, "PACKAGE", package)
    reconciliation.accesses.cache_clear()

    layout = repo.layout("tcm", root)
    mpc_spaces = (
        ("io", (0x2FC000, 0x381000)),
        ("ram", (0x3F9800, 0x400000)),
        ("rom", (0, 0x70000)),
    )
    mpc_spaces_map = dict(mpc_spaces)
    fp = fingerprint.Fingerprint(
        value="stub",
        blobs={"l0/tcm/function_ranges.csv": "aaa", "rom-images/TCM/TCM.bin": "bbb"},
    )
    mpc_key_0 = derive.mpc_config_key("tcm", root)
    bodies_0 = sites._bodies_cache_key("tcm", root)
    pairs_0 = derive._pair_digest("tcm", root)
    sites_0 = sites._sites_cache_key(layout, root)
    access_sites_0 = l0graph._access_sites_key(layout, mpc_spaces_map, root)
    reconcile_0 = reconciliation._access_cache_key(
        "tcm", mpc_spaces, "0123456789abcdef", mcu="MPC555", mpc555=mpc_key_0
    )
    l0_part_0 = graph.l0_part(
        fp, "tcm", {"rom-images/TCM/TCM.bin"}, mpc_spaces_map, mpc555=mpc_key_0
    )

    # SH-2 extraction edits do not invalidate MPC555 bodies, pairs, or sites caches.
    for sh2_mod in ("_derive_pairs.py", "sh2.py", "_sh2_disasm.py", "repo.py"):
        (package / sh2_mod).write_text("# sh2 edit\n", encoding="utf-8")
    assert sites._bodies_cache_key("tcm", root) == bodies_0
    assert derive._pair_digest("tcm", root) == pairs_0
    assert sites._sites_cache_key(layout, root) == sites_0

    # Seed reconciliation.accesses LRU before mutating [mpc555.tcm].
    reconciliation.accesses(layout, mpc_spaces, root, "0123456789abcdef")
    misses_before = reconciliation.accesses.cache_info().misses

    # Updating [mpc555.tcm] invalidates pairs, sites, access_sites, reconcile, and l0_part.
    cfg_text = (root / repo.CONFIG).read_text(encoding="utf-8").replace("004017f0", "00401800")
    (root / repo.CONFIG).write_text(cfg_text, encoding="utf-8")
    mpc_key_1 = derive.mpc_config_key("tcm", root)
    assert mpc_key_1 != mpc_key_0
    assert sites._bodies_cache_key("tcm", root) == bodies_0
    assert derive._pair_digest("tcm", root) != pairs_0
    assert sites._sites_cache_key(layout, root) != sites_0
    assert l0graph._access_sites_key(layout, mpc_spaces_map, root) != access_sites_0
    assert (
        reconciliation._access_cache_key(
            "tcm", mpc_spaces, "0123456789abcdef", mcu="MPC555", mpc555=mpc_key_1
        )
        != reconcile_0
    )
    assert (
        graph.l0_part(fp, "tcm", {"rom-images/TCM/TCM.bin"}, mpc_spaces_map, mpc555=mpc_key_1)
        != l0_part_0
    )

    # LRU cache under reconciliation.accesses must miss on new [mpc555.tcm] without cache_clear.
    reconciliation.accesses(layout, mpc_spaces, root, "0123456789abcdef")
    assert reconciliation.accesses.cache_info().misses == misses_before + 1

    # Updating ppc.py invalidates MPC555 pairs and sites, NOT bodies.
    pairs_1 = derive._pair_digest("tcm", root)
    sites_1 = sites._sites_cache_key(layout, root)
    (package / "ppc.py").write_text("# ppc edit\n", encoding="utf-8")
    assert sites._bodies_cache_key("tcm", root) == bodies_0
    assert derive._pair_digest("tcm", root) != pairs_1
    assert sites._sites_cache_key(layout, root) != sites_1


def test_persisted_pickles_hit_after_repo_and_wrapper_edits(tmp_path, monkeypatch):
    root = synthetic_root(tmp_path)
    package = _copy_kb_package(tmp_path)
    monkeypatch.setattr(sites, "PACKAGE", package)
    monkeypatch.setattr(derive, "PACKAGE", package)
    sites.bodies.cache_clear()
    sites.references.cache_clear()
    derive.literal_pairs.cache_clear()

    b1 = sites.bodies("t1", root)
    p1 = derive.literal_pairs("t1", root)
    r1 = dict(sites.references("t1", root))

    cache_dir = root / sites.CACHE
    assert (cache_dir / "t1.bodies.pickle").is_file()
    assert (cache_dir / "t1.pairs.pickle").is_file()
    assert (cache_dir / "t1.sites.pickle").is_file()

    # Mutate repo.py and wrapper modules in the copied package dir and clear in-memory caches.
    for name in ("repo.py", "sites.py", "derive.py", "_sites_ledger.py"):
        (package / name).write_text("# changed wrapper\n", encoding="utf-8")
    sites.bodies.cache_clear()
    sites.references.cache_clear()
    derive.literal_pairs.cache_clear()

    # Fail loudly if any cold builder runs instead of hitting disk cache.
    monkeypatch.setattr(
        derive,
        "_compute_pairs",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("rebuilt pairs")),
    )
    monkeypatch.setattr(
        sites,
        "_build_bundle",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("rebuilt sites")),
    )
    monkeypatch.setattr(
        derive, "bodies", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("rebuilt bodies"))
    )

    assert sites.bodies("t1", root) == b1
    assert derive.literal_pairs("t1", root) == p1
    assert dict(sites.references("t1", root)) == r1


def test_indexed_delay_slot_filter_matches_earlier_site_semantics():
    # Slot at 0x108 forwards ref 0xFFFF1000 (shadowed by 0x102 in func 0x100)
    # and ref 0xFFFF2000 (only named at 0x10C > 0x108, so NOT shadowed).
    found_bodies = {
        0x100: (0x100, 0x102, 0x104, 0x106, 0x108, 0x10A, 0x10C),
        0x200: (0x106, 0x108, 0x200),
    }
    owned_raw: dict[int, int | tuple[int, ...]] = {
        0x106: (0x100, 0x200),
    }
    refs_eff = {
        0x102: {0xFFFF1000},
        0x10C: {0xFFFF2000},
        0x200: {0xFFFF2000},
    }
    slots = [
        (0x108, 0xFFFF1000, 0, None),
        (0x108, 0xFFFF2000, 0, None),
    ]
    produced = _sites_extract._filter_produced_slots(slots, owned_raw, found_bodies, refs_eff)
    assert produced == [(0x108, 0xFFFF2000, 0, None)]


def test_derive_op_info_caches_decoded_words_and_classifies_pc_relative_ops():
    # _compile_op populates _OP_CACHE with exact per-opcode displacement metadata.
    op_copy = _derive_pairs._compile_op(0x6123)
    assert _derive_pairs._OP_CACHE[0x6123] is op_copy
    assert op_copy.val_kind == _derive_pairs._VAL_COPY
    assert op_copy.arg0 == 2

    # PC-relative opcodes record their exact displacement kind and offset.
    op_pool4 = _derive_pairs._compile_op(0xD104)
    assert op_pool4.val_kind == _derive_pairs._VAL_POOL4
    assert op_pool4.arg0 == 4 + 4 * 4
    op_pool2 = _derive_pairs._compile_op(0x9104)
    assert op_pool2.val_kind == _derive_pairs._VAL_POOL2
    assert op_pool2.arg0 == 4 + 4 * 2
    op_mova = _derive_pairs._compile_op(0xC701)
    assert op_mova.val_kind == _derive_pairs._VAL_MOVA
    assert op_mova.arg0 == 4 + 1 * 4
    assert _derive_pairs._compile_op(0xA002).flow == _derive_pairs._FLOW_BRANCH
    assert _derive_pairs._compile_op(0xA002).branch_disp == 8
    assert _derive_pairs._compile_op(0x8D02).flow == _derive_pairs._FLOW_CBRANCH
    assert _derive_pairs._compile_op(0x8D02).branch_disp == 8


def test_expand_ranges_matches_iter_range_insns_with_sh2a_four_byte_ops():
    code = bytes.fromhex("000012343a813ae3307935480009000b0009")
    data = bytes(0x100) + code + bytes(0x20)
    ranges: dict[int, tuple[tuple[int, int], ...]] = {0x100: ((0x100, len(code)),)}
    expected = tuple(l0_store._iter_range_insns(0x100, len(code), data))
    assert l0_store.expand_ranges(ranges, data)[0x100] == expected
    assert cast("Any", expected) == (0x100, 0x104, 0x108, 0x10C, 0x10E, 0x110)


def test_sites_extract_fast_path_matches_fallback_on_compact_v2_stream(tmp_path):
    root = tmp_path / "sh2_parity"
    rom = bytearray(0x200)
    # Function 0x100 (0x24 bytes = 18 words):
    # 0x100: mov.w @(0x20,pc), r1 -> pool 0x124 (0x8002 -> 0xFFFF8002)
    # 0x102: mov.l @(0x24,pc), r2 -> pool 0x128 (0xFFFF1234, tombstone -read)
    # 0x104: mov.l @(0x24,pc), r3 -> pool 0x12C (0xFFFF5678)
    # 0x106: 4-byte SH-2A movi20 (kind 6) whose 2nd word 0xD208 looks like mov.l
    # 0x10A: 4-byte SH-2A kind 7 (0x3A81) whose 2nd word 0x9105 looks like mov.w
    # 0x10E: bsr 0x140 (0xB017) with forwarding delay slot 0x110: mov r2, r4 (0x6423)
    # 0x112: bsr 0x140 (0xB015, tombstone -unconditional_call); 0x114: nop
    # 0x116: bf 0x11E (0x8B02); 0x118: bra 0x120 (0xA002); 0x11A..0x11E: nop; 0x120: rts; 0x122: nop
    fn_words = (
        0x9110,
        0xD209,
        0xD309,
        0x0000,
        0xD208,
        0x3A81,
        0x9105,
        0xB017,
        0x6423,
        0xB015,
        0x0009,
        0x8B02,
        0xA002,
        0x0009,
        0x0009,
        0x0009,
        0x000B,
        0x0009,
    )
    rom[0x100 : 0x100 + 2 * len(fn_words)] = struct.pack(f">{len(fn_words)}H", *fn_words)
    rom[0x124:0x126] = (0x8002).to_bytes(2, "big")
    rom[0x128:0x12C] = (0xFFFF1234).to_bytes(4, "big")
    rom[0x12C:0x130] = (0xFFFF5678).to_bytes(4, "big")
    rom[0x140:0x144] = struct.pack(">2H", 0x000B, 0x0009)
    data = bytes(rom)
    sha = hashlib.sha256(data).hexdigest()

    rom_path = root / "rom-images" / "T1" / "T1.bin"
    rom_path.parent.mkdir(parents=True)
    rom_path.write_bytes(data)
    (root / repo.CATALOG).parent.mkdir(parents=True, exist_ok=True)
    (root / repo.CATALOG).write_text(
        f"path,rom,sha256,note\nT1/T1.bin,T1,{sha},synthetic\n",
        encoding="utf-8",
    )
    (root / repo.HOMOLOGY).write_text(
        '[family.test]\nkind = "exact-code"\nmembers = ["T1"]\ncanonical = "T1"\n'
        'mcu = "SH7058"\nsame_address_inheritance = false\nlayouts = { t1 = "T1" }\n',
        encoding="utf-8",
    )
    (root / repo.CONFIG).parent.mkdir(parents=True, exist_ok=True)
    (root / repo.CONFIG).write_text('[l0.census.t1]\ninterp = ""\n', encoding="utf-8")

    base = root / repo.L0 / "t1"
    base.mkdir(parents=True)
    (base / "manifest.toml").write_text(
        f'layout = "t1"\nimage = "T1"\nimage_sha256 = "{sha}"\n[census]\nkernels = []\n',
        encoding="utf-8",
    )
    (base / "function_ranges.csv").write_text(
        "func_addr,start,len\n00000100,00000100,36\n00000140,00000140,4\n",
        encoding="utf-8",
    )
    (base / "function_references.csv").write_text(
        "func_addr,ins_addr,ref_addr,ref_type\n"
        "00000100,00000102,00000128,-read\n"
        "00000100,00000110,ffff1234,data\n"
        "00000100,00000110,ffff9999,data\n"
        "00000100,00000112,00000140,-unconditional_call\n"
        "00000100,0000011c,ffff4444,write\n",
        encoding="utf-8",
    )

    found_bodies = l0_store.bodies("t1", root, image_data=data)
    owned_raw: dict[int, int | tuple[int, ...]] = {
        addr: func for func, addrs in found_bodies.items() for addr in addrs
    }
    pairs = tuple(
        sorted(
            pair
            for func, addrs in found_bodies.items()
            for pair in _derive_pairs.function_pairs(func, addrs, data)
        )
    )

    fast = _sites_extract.build_bundle(
        "t1",
        root,
        base=base,
        data=data,
        found_bodies=found_bodies,
        owned_raw=owned_raw,
        pairs=pairs,
        is_ppc=False,
        iter_refs_fn=l0_store.iter_references,
    )

    def _fallback_iter_refs(*args: Any, **kwargs: Any) -> Any:
        return l0_store.iter_references(*args, **kwargs)

    fallback = _sites_extract.build_bundle(
        "t1",
        root,
        base=base,
        data=data,
        found_bodies=found_bodies,
        owned_raw=owned_raw,
        pairs=pairs,
        is_ppc=False,
        iter_refs_fn=_fallback_iter_refs,
    )
    assert fast == fallback

    refs_all, refs_eff, _ = fast
    assert 0x108 not in refs_all
    assert 0x10C not in refs_all
    assert 0x112 not in refs_all
    assert refs_all[0x102] == 0xFFFF1234
    assert refs_all[0x110] == (0xFFFF1234, 0xFFFF9999)
    assert refs_eff[0x110] == 0xFFFF9999


def test_slot_tables_and_match_scan_instructions_match_sh2_decode_for_all_words():
    delayed, forwarded, call_delayed = _sites_extract._slot_tables()
    for word in range(0x10000):
        insn = sh2.decode(word, 0)
        assert bool(delayed[word]) is insn.delayed
        assert bool(forwarded[word]) is (
            insn.value is not None and insn.value[0] in _sites_extract.FORWARDED
        )
        assert bool(call_delayed[word]) is (
            insn.delayed and insn.flow in _sites_extract.CALL_TRANSFERS
        )

    packed_words = struct.pack(">65536H", *range(0x10000))
    tail = bytes((i * 37 + 13) & 0xFF for i in range(0x500))
    for base in (0x100, 0x102):
        data = bytes(base) + packed_words + tail
        sorted_owner = [(base + 2 * word, base) for word in range(0x10000)]
        targets: dict[int, set[int]] = collections.defaultdict(set)
        _, _, _, literals, call_sites = match.Code._scan_instructions(data, sorted_owner, targets)

        expected_literals: dict[int, tuple[int, int]] = {}
        expected_calls: set[int] = set()
        expected_targets: dict[int, set[int]] = {}
        for word in range(0x10000):
            addr = base + 2 * word
            insn = sh2.decode(word, addr)
            if insn.value is not None and insn.value[0] == "pool":
                _, pool_addr, width = insn.value
                pool_val = match.Code._pool(data, pool_addr, width)
                if pool_val is not None:
                    expected_literals[addr] = pool_val
            if insn.flow == "call":
                expected_calls.add(addr)
                if insn.target is not None:
                    expected_targets[addr] = {insn.target}

        assert literals == expected_literals
        assert call_sites == expected_calls
        assert dict(targets) == expected_targets
