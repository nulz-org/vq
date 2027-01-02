import hashlib
import json
from collections import Counter
from dataclasses import replace

import pytest

from tools.diagnostics import sid22_inventory


@pytest.fixture(scope="module")
def entries():
    return sid22_inventory.read_inventory()


def test_exact_rom_and_publisher_are_sha_locked():
    image = sid22_inventory.load_exact_rom()
    assert hashlib.sha256(image).hexdigest() == sid22_inventory.ROM_SHA256
    start = sid22_inventory.PUBLISHER_ADDRESS
    end = start + sid22_inventory.PUBLISHER_SIZE
    assert hashlib.sha256(image[start:end]).hexdigest() == (sid22_inventory.PUBLISHER_SHA256)
    assert end == 0x328C0
    assert sum(end - start for start, end in sid22_inventory.PUBLISHER_BODY_RANGES) == 1256
    assert image[0x328B4:0x328B8] == bytes.fromhex("000b6cf6")
    assert image[0x328B8:0x328C0] == bytes.fromhex("0002ec9a00034114")


def test_declared_inventory_counts(entries):
    counts = {high: sum(entry.did >> 8 == high for entry in entries) for high in range(0x11, 0x17)}
    assert counts == {
        0x11: 82,
        0x12: 60,
        0x13: 20,
        0x14: 31,
        0x15: 19,
        0x16: 64,
    }
    assert len(entries) == 276


def test_tuning_sources_match_exact_pointer_records(entries):
    by_did = {entry.did: entry for entry in entries}
    expected = {
        0x1101: (1, (0xFFFF1079,), "single"),
        0x1134: (1, (0xFFFF22E8,), "single"),
        0x1164: (1, (0xFFFF2324,), "single"),
        0x1165: (1, (0xFFFF2325,), "single"),
        0x1201: (2, (0xFFFF11F4,), "sequential"),
        0x1225: (2, (0xFFFF2780,), "sequential"),
        0x1226: (2, (0xFFFF2782,), "sequential"),
        0x122D: (2, (0xFFFF1AB0,), "sequential"),
        0x122E: (2, (0xFFFF1AB2,), "sequential"),
        0x122F: (2, (0xFFFF1AAC,), "sequential"),
        0x1230: (2, (0xFFFF1AAE,), "sequential"),
        0x1249: (2, (0xFFFF45A0,), "sequential"),
        0x124A: (2, (0xFFFF45A2,), "sequential"),
        0x1302: (2, (0xFFFF3342, 0x00011E41), "paired"),
    }
    for did, contract in expected.items():
        entry = by_did[did]
        assert (entry.width, entry.sources, entry.source_layout) == contract


def test_dynamic_did_120b_is_not_lost_as_an_empty_pointer(entries):
    entry = next(entry for entry in entries if entry.did == 0x120B)
    assert entry.width == 2
    assert entry.sources == ()
    assert entry.source_layout == "dynamic"


def test_only_three_families_have_explicit_index_bounds():
    assert {
        family.high_byte: family.bounded_in_publisher for family in sid22_inventory.FAMILIES
    } == {
        0x11: False,
        0x12: False,
        0x13: True,
        0x14: False,
        0x15: True,
        0x16: True,
    }


def test_1ek7a_publisher_literals_bind_the_six_tables():
    layout = sid22_inventory.VQ37_1EK7A
    image = sid22_inventory.load_exact_rom(layout=layout)
    assert (layout.publisher_start, layout.publisher_end) == (0x3BF98, 0x3C57C)
    assert image[0x3C542:0x3C546] == bytes.fromhex("000b69f6")
    literals = (0x3C574, 0x3C560, 0x3C548, 0x3C284, 0x3C264, 0x3C280)
    assert [int.from_bytes(image[address : address + 4], "big") for address in literals] == [
        family.table_start for family in layout.families
    ]
    assert image[0x3C288:0x3C290] == bytes.fromhex("fffed8aafffeded5")


def test_1ek7a_inventory_reports_exact_declared_sources():
    entries = sid22_inventory.read_inventory(layout=sid22_inventory.VQ37_1EK7A)
    assert Counter(entry.did >> 8 for entry in entries) == {
        0x11: 87,
        0x12: 68,
        0x13: 19,
        0x14: 31,
        0x15: 20,
        0x16: 64,
    }
    by_did = {entry.did: entry for entry in entries}
    expected = {
        0x1100: (4, (0x00013A79,), "sequential"),
        0x1101: (1, (0xFFFE809D,), "single"),
        0x1201: (2, (0xFFFE81FC,), "sequential"),
        0x120B: (2, (), "dynamic"),
        0x1302: (2, (0xFFFEAA9C, 0x00013B39), "paired"),
        0x1401: (1, (0xFFFED8AA,), "conditional"),
        0x1402: (1, (0xFFFED8AB,), "conditional"),
        0x1517: (2, (0xFFFEA141, 0x00013727), "paired"),
        0x1600: (4, (0x00013AA5,), "sequential"),
        0x1601: (1, (0x000230E2,), "single"),
    }
    for did, contract in expected.items():
        entry = by_did[did]
        assert (entry.width, entry.sources, entry.source_layout) == contract
    assert not {0x1315, 0x1316, 0x1317}.intersection(by_did)


def test_1ek7a_rejects_changed_images_and_table_contracts(tmp_path):
    layout = sid22_inventory.VQ37_1EK7A
    image = sid22_inventory.load_exact_rom(layout=layout)
    changed = tmp_path / "1EK7A.bin"
    changed.write_bytes(image[:-1] + bytes([image[-1] ^ 1]))
    with pytest.raises(sid22_inventory.InventoryError, match="expected 1EK7A SHA-256"):
        sid22_inventory.read_inventory(changed, layout=layout)
    with pytest.raises(sid22_inventory.InventoryError, match="publisher bytes"):
        sid22_inventory.read_inventory(layout=replace(layout, publisher_start=0x3BF9A))
    first, *rest = layout.families
    families = (replace(first, table_end=first.table_end - 4), *rest)
    with pytest.raises(sid22_inventory.InventoryError, match="family 0x11 table bytes"):
        sid22_inventory.read_inventory(layout=replace(layout, families=families))


def test_1me3b_rear_oxygen_dids_use_the_family_11_byte_publisher():
    layout = sid22_inventory.VQ37_1ME3B
    image = sid22_inventory.load_exact_rom(layout=layout)
    literals = (0x3B5E4, 0x3B5D0, 0x3B5B8, 0x3B2F4, 0x3B2D4, 0x3B2F0)
    assert [int.from_bytes(image[address : address + 4], "big") for address in literals] == [
        family.table_start for family in layout.families
    ]
    entries = sid22_inventory.build_inventory(image, layout=layout)
    assert Counter(entry.did >> 8 for entry in entries) == {
        0x11: 85,
        0x12: 68,
        0x13: 19,
        0x14: 31,
        0x15: 20,
        0x16: 64,
    }
    by_did = {entry.did: entry for entry in entries}
    for did, record, source in (
        (0x111A, 0x22B4C, 0xFFFE8168),
        (0x111B, 0x22B50, 0xFFFE8169),
    ):
        entry = by_did[did]
        assert (entry.record_address, entry.width, entry.sources, entry.source_layout) == (
            record,
            1,
            (source,),
            "single",
        )
    assert by_did[0x120B].source_layout == "dynamic"
    assert by_did[0x1401].source_layout == "conditional"


@pytest.mark.parametrize(
    ("rom", "table", "coolant", "intake_air"),
    [
        ("JK08A", 0x226AC, 0xFFFF1079, 0xFFFF2837),
        ("1ND0A", 0x22A70, 0xFFFE8079, 0xFFFE98AA),
        ("1ND3B", 0x22A70, 0xFFFE8079, 0xFFFE98AA),
        ("JK00C", 0x22738, 0xFFFF107F, 0xFFFF28D6),
        ("JK00D", 0x22738, 0xFFFF107F, 0xFFFF28EA),
        ("JK78C", 0x22718, 0xFFFF106F, 0xFFFF278A),
    ],
)
def test_temperature_records_and_conditional_status_bytes(rom, table, coolant, intake_air):
    layout = sid22_inventory.LAYOUTS[rom]
    entries = sid22_inventory.read_inventory(layout=layout)
    by_did = {entry.did: entry for entry in entries}
    for low, source in ((1, coolant), (6, intake_air)):
        entry = by_did[0x1100 | low]
        assert (entry.record_address, entry.width, entry.sources, entry.source_layout) == (
            table + low * 4,
            1,
            (source,),
            "single",
        )
    assert (by_did[0x120B].width, by_did[0x120B].source_layout) == (2, "dynamic")
    assert by_did[0x1401].source_layout == by_did[0x1402].source_layout == "conditional"


@pytest.mark.parametrize("rom", ["JK00A", "JK03A", "JK03B"])
def test_7mfk_images_share_the_exact_publisher_and_pointer_tables(rom, entries):
    assert sid22_inventory.read_inventory(layout=sid22_inventory.LAYOUTS[rom]) == entries


@pytest.mark.parametrize(
    ("rom", "table", "bank1", "bank2", "total"),
    [
        ("JK08A", 0x2289C, 0xFFFF101C, 0xFFFF101E, 0xFFFF3852),
        ("JK00C", 0x22938, 0xFFFF1024, 0xFFFF1026, 0xFFFF396E),
        ("JK00D", 0x22938, 0xFFFF1024, 0xFFFF1026, 0xFFFF3982),
        ("JK78C", 0x22918, 0xFFFF1024, 0xFFFF1026, 0xFFFF3A9A),
        ("1ND0A", 0x22C70, 0xFFFE8024, 0xFFFE8026, 0xFFFEAD0A),
        ("1ND3B", 0x22C70, 0xFFFE8024, 0xFFFE8026, 0xFFFEAD0A),
        ("1ME3B", 0x22CE4, 0xFFFE8024, 0xFFFE8026, 0xFFFEAE4E),
        ("1EK7A", 0x22D78, 0xFFFE8028, 0xFFFE802A, 0xFFFEB186),
    ],
)
def test_maf_records_return_two_sequential_bytes(rom, table, bank1, bank2, total):
    entries = sid22_inventory.read_inventory(layout=sid22_inventory.LAYOUTS[rom])
    by_did = {entry.did: entry for entry in entries}
    for low, source in ((4, bank1), (5, bank2), (9, total)):
        entry = by_did[0x1200 | low]
        assert (entry.record_address, entry.width, entry.sources, entry.source_layout) == (
            table + low * 4,
            2,
            (source,),
            "sequential",
        )


@pytest.mark.parametrize("rom", sorted(sid22_inventory.LAYOUTS))
def test_discovered_kline_matches_sha_locked_layouts(rom):
    locked = sid22_inventory.LAYOUTS[rom]
    locked_entries = sid22_inventory.read_inventory(layout=locked)
    dual = sid22_inventory.read_dual_inventory(rom)
    assert dual.kline.publisher_start == locked.publisher_start
    assert dual.kline.publisher_end == locked.publisher_end
    assert dual.kline.publisher_sha256 == locked.publisher_sha256
    assert [
        (f.high_byte, f.table_start, f.table_end, f.stride, f.table_sha256)
        for f in dual.kline.families
    ] == [
        (f.high_byte, f.table_start, f.table_end, f.stride, f.table_sha256) for f in locked.families
    ]
    assert [
        (e.did, e.record_address, e.width, e.sources, e.source_layout) for e in dual.kline.entries
    ] == [(e.did, e.record_address, e.width, e.sources, e.source_layout) for e in locked_entries]


@pytest.mark.parametrize(
    ("rom", "layout_id", "mcu", "can_pub", "can_tables", "can_count", "dynamic_dids"),
    [
        (
            "JK08A",
            "7mfk",
            "SH7058",
            (0x000C8828, 0x000C8A78),
            (
                (0x11, 0x00024C6C, 0x00024E5C),
                (0x12, 0x00024E5C, 0x00024FA0),
                (0x13, 0x00024FA0, 0x00025048),
                (0x15, 0x00025048, 0x000250E8),
            ),
            178,
            (0x120B,),
        ),
        (
            "JK00C",
            "jk00c",
            "SH7058",
            (0x000D0428, 0x000D0678),
            (
                (0x11, 0x00024DA8, 0x00024FA4),
                (0x12, 0x00024FA4, 0x00025120),
                (0x13, 0x00025120, 0x000251D0),
                (0x15, 0x000251D0, 0x00025290),
            ),
            184,
            (0x120B,),
        ),
        (
            "JK78C",
            "jk78c",
            "SH7058",
            (0x000F155C, 0x000F17AC),
            (
                (0x11, 0x00025BF4, 0x00025DF0),
                (0x12, 0x00025DF0, 0x00025F6C),
                (0x13, 0x00025F6C, 0x0002601C),
                (0x15, 0x0002601C, 0x000260DC),
            ),
            194,
            (0x120B,),
        ),
        (
            "1ND0A",
            "1nd",
            "SH7059",
            (0x0011C6F0, 0x0011C97C),
            (
                (0x11, 0x00026268, 0x000264E8),
                (0x12, 0x000264E8, 0x00026690),
                (0x13, 0x00026690, 0x00026750),
                (0x15, 0x00026750, 0x00026810),
            ),
            204,
            (0x120B,),
        ),
        (
            "1ME3B",
            "1me3b",
            "SH7059",
            (0x00128D94, 0x001291E8),
            (
                (0x11, 0x00026614, 0x00026894),
                (0x12, 0x00026894, 0x00026A60),
                (0x13, 0x00026A60, 0x00026B20),
                (0x15, 0x00026B20, 0x00026BE0),
            ),
            216,
            (0x120B, 0x1231, 0x1232, 0x1233),
        ),
        (
            "1EK7A",
            "1ek7a",
            "SH7059",
            (0x0014950C, 0x00149964),
            (
                (0x11, 0x00026C50, 0x00026ED0),
                (0x12, 0x00026ED0, 0x000270C4),
                (0x13, 0x000270C4, 0x00027184),
                (0x15, 0x00027184, 0x00027244),
            ),
            224,
            (0x120B, 0x1231, 0x1232, 0x1233),
        ),
    ],
)
def test_dual_inventory_can_tables_publishers_and_dynamic_dids(
    rom, layout_id, mcu, can_pub, can_tables, can_count, dynamic_dids
):
    dual = sid22_inventory.read_dual_inventory(rom)
    assert dual.layout_id == layout_id
    assert dual.mcu == mcu
    assert (dual.can.publisher_start, dual.can.publisher_end) == can_pub
    assert [(f.high_byte, f.table_start, f.table_end) for f in dual.can.families] == list(
        can_tables
    )
    assert all(f.bounded_in_publisher for f in dual.can.families)
    refs_by_high = dict(dual.can.table_refs)
    assert all(len(refs_by_high[f.high_byte]) >= 2 for f in dual.can.families)
    assert len(dual.can.entries) == can_count
    assert dual.can.dynamic_dids == dynamic_dids
    by_did = {entry.did: entry for entry in dual.can.entries}
    for did in dynamic_dids:
        assert by_did[did].source_layout == "dynamic"
        assert by_did[did].width == 2
        assert by_did[did].sources == ()


def test_jk08a_can_and_kline_divergences_and_bitmaps():
    dual = sid22_inventory.read_dual_inventory("JK08A")
    assert [(b.did, b.bitmap_address) for b in dual.can.bitmaps] == [
        (0x1100, 0x00011DDD),
        (0x1120, 0x00011DE1),
        (0x1140, 0x00011DE5),
        (0x1160, 0x00011DE9),
        (0x1200, 0x00011DED),
        (0x1220, 0x00011DF1),
        (0x1240, 0x00011DF5),
        (0x1300, 0x00011DF9),
        (0x1500, 0x00011DFD),
    ]
    assert dual.can.table_refs == (
        (0x11, (0x000C8A4C, 0x000C9550)),
        (0x12, (0x000C8A54, 0x000C9554)),
        (0x13, (0x000C8A68, 0x000C9558)),
        (0x15, (0x000C8A6C, 0x000C955C)),
    )
    assert len(dual.source_divergences) == 35
    assert dual.bitmap_divergences == ()

    by_did = {div.did: div for div in dual.source_divergences}
    expected_12xx = {
        0x1206: ((0xFFFF23C8,), (0xFFFF233C,)),
        0x1207: ((0xFFFF23CA,), (0xFFFF233E,)),
        0x120D: ((0xFFFF269E,), (0xFFFF27A2,)),
        0x120E: ((0xFFFF26A2,), (0xFFFF27A6,)),
        0x120F: ((0xFFFF2756,), (0xFFFF285A,)),
        0x1210: ((0xFFFF275E,), (0xFFFF2862,)),
        0x1218: ((0xFFFF23FA,), (0xFFFF236E,)),
    }
    for did, (kline_src, can_src) in expected_12xx.items():
        div = by_did[did]
        assert (div.kline_sources, div.can_sources) == (kline_src, can_src)

    presence = {div.did: div.kind for div in dual.presence_divergences}
    assert presence[0x1122] == "can_only"
    for did in (0x113E, 0x113F, 0x1141, 0x1142, 0x1401, 0x1601):
        assert presence[did] == "kline_only"


def test_sh7059_kline_bitmaps_are_zeroed_while_can_bitmaps_are_active():
    dual = sid22_inventory.read_dual_inventory("1ME3B")
    assert all(bitmap.mask == 0 for bitmap in dual.kline.bitmaps)
    assert any(bitmap.mask != 0 for bitmap in dual.can.bitmaps)
    assert len(dual.bitmap_divergences) > 0
    assert all(
        div.kline_bitmap_supported is False and div.can_bitmap_supported is True
        for div in dual.bitmap_divergences
    )


def test_dual_discovery_covers_all_34_sh7058_sh7059_layouts():
    ecm_layouts = sid22_inventory.list_ecm_layouts()
    assert len(ecm_layouts) == 34
    for layout_id, canonical_rom, mcu, _rel_path in ecm_layouts:
        dual = sid22_inventory.read_dual_inventory(canonical_rom)
        assert dual.layout_id == layout_id
        assert dual.mcu == mcu
        assert dual.mcu in {"SH7058", "SH7059"}
        assert tuple(f.high_byte for f in dual.kline.families) == (
            0x11,
            0x12,
            0x13,
            0x14,
            0x15,
            0x16,
        )
        assert tuple(f.high_byte for f in dual.can.families) == (0x11, 0x12, 0x13, 0x15)
        assert all(f.bounded_in_publisher for f in dual.can.families)
        assert 0x120B in dual.kline.dynamic_dids
        assert 0x120B in dual.can.dynamic_dids
        assert dual.kline.publisher_start < dual.kline.publisher_end
        assert dual.can.publisher_start < dual.can.publisher_end


def test_dual_discovery_rejects_non_sh_rom():
    with pytest.raises(sid22_inventory.InventoryError):
        sid22_inventory.read_dual_inventory("JK04C")
    with pytest.raises(sid22_inventory.InventoryError):
        sid22_inventory.discover_dual_inventory(b"\x00" * 0x100000, rom="SYNTHETIC")


def test_cli_dual_bus_divergences_all_layouts_and_rom_flag(capsys):
    assert sid22_inventory.main(["--layout", "JK08A", "--bus", "can", "--format", "json"]) == 0
    can_payload = json.loads(capsys.readouterr().out)
    assert len(can_payload) == 178
    assert {row["did"]: row["source_0"] for row in can_payload}["0x1206"] == "0xFFFF233C"

    assert sid22_inventory.main(["--layout", "JK08A", "--bus", "both", "--format", "json"]) == 0
    both_payload = json.loads(capsys.readouterr().out)
    assert both_payload["kline"]["entry_count"] == 276
    assert both_payload["can"]["entry_count"] == 178
    assert len(both_payload["source_divergences"]) == 35

    assert sid22_inventory.main(["--layout", "JK08A", "--divergences"]) == 0
    div_csv = capsys.readouterr().out
    assert "0x1206,source_mismatch" in div_csv
    assert "0x1122,can_only" in div_csv

    assert sid22_inventory.main(["--layout", "all", "--bus", "both", "--format", "json"]) == 0
    all_payload = json.loads(capsys.readouterr().out)
    assert len(all_payload) == 34

    jk08a_path = sid22_inventory.DEFAULT_ROM
    assert (
        sid22_inventory.main(["--rom", str(jk08a_path), "--bus", "both", "--format", "json"]) == 0
    )
    rom_payload = json.loads(capsys.readouterr().out)
    assert rom_payload["kline"]["publisher_start"] == "0x0003235C"
    assert rom_payload["can"]["publisher_start"] == "0x000C8828"

    # --divergences CSV includes bitmap_mismatch rows matching JSON.
    assert sid22_inventory.main(["--layout", "1ME3B", "--divergences"]) == 0
    me3b_csv = capsys.readouterr().out
    assert "bitmap_mismatch" in me3b_csv

    # --layout all respects --bus kline|can rather than repeating --bus both.
    assert sid22_inventory.main(["--layout", "all", "--bus", "can", "--format", "json"]) == 0
    all_can = json.loads(capsys.readouterr().out)
    assert len(all_can) > 34
    assert all(row["bus"] == "can" for row in all_can)
    assert {row["layout_id"] for row in all_can} == {
        lid for lid, *_ in sid22_inventory.list_ecm_layouts()
    }


def test_can_bounds_and_branch_bitmap_lows_regressions():
    # 1CA4A: CAN 0x11 bound 127 (vs 128 gap) and 0x12 bound 95 (vs 100 gap; 0x1260 unreachable).
    d_1ca4a = sid22_inventory.read_dual_inventory("1CA4A")
    assert d_1ca4a.can.family_by_high[0x11].record_count == 127
    assert d_1ca4a.can.family_by_high[0x12].record_count == 95
    assert 0x60 not in d_1ca4a.can.family_by_high[0x12].sequential_width_lows
    assert 0x1260 not in d_1ca4a.can.entry_by_did
    assert len(d_1ca4a.can.entries) == 184

    # 1MH2A: CAN 0x12 bound 115 (vs 119 gap) and unsigned 0x9F+1=160 for 0x11.
    d_1mh2a = sid22_inventory.read_dual_inventory("1MH2A")
    assert d_1mh2a.can.family_by_high[0x11].record_count == 160
    assert d_1mh2a.can.family_by_high[0x12].record_count == 115

    # 6GE0C: true CAN SID 0x22 publisher (with 0x16 branch) and 0x13 bound 24 (vs 30 gap).
    d_6ge0c = sid22_inventory.read_dual_inventory("6GE0C")
    assert (d_6ge0c.can.publisher_start, d_6ge0c.can.publisher_end) == (0x0015ABA8, 0x0015B100)
    assert d_6ge0c.can.family_by_high[0x13].record_count == 24
    assert d_6ge0c.can.family_by_high[0x12].record_count == 161
    assert d_6ge0c.can.family_by_high[0x12].sequential_width_lows == (0x00, 0x20, 0x40, 0x60, 0x80)

    # 1MB6A: K-Line 0x12 branch tests only 0x00/0x20/0x40; 0x1260 is not a 4-byte bitmap slot.
    d_1mb6a = sid22_inventory.read_dual_inventory("1MB6A")
    assert d_1mb6a.kline.family_by_high[0x12].sequential_width_lows == (0x00, 0x20, 0x40)
    assert 0x1260 not in d_1mb6a.kline.bitmap_by_did


def test_read_dual_inventory_enforces_sha_lock_and_preserves_layout_id(tmp_path):
    image = sid22_inventory.load_exact_rom()
    changed = tmp_path / "modified_jk08a.bin"
    changed.write_bytes(image[:-1] + bytes([image[-1] ^ 1]))
    with pytest.raises(sid22_inventory.InventoryError, match="expected JK08A SHA-256"):
        sid22_inventory.read_dual_inventory("7mfk", rom_path=changed)

    jk00a_path = sid22_inventory.LAYOUTS["JK00A"].path
    dual = sid22_inventory.read_dual_inventory("JK00A", rom_path=jk00a_path)
    assert dual.rom == "JK00A"
    assert dual.layout_id == "7mfk"

    with pytest.raises(sid22_inventory.InventoryError, match="ROM image not found"):
        sid22_inventory.read_dual_inventory("1CA4A", rom_path=tmp_path / "missing.bin")
