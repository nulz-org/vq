"""Tests for Layer-0 dual-bank HCAN1 mailbox scanner, allocator, and cross-bank assembly."""

from __future__ import annotations

import ast
import struct
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from romcore import rom_homology

from patches import rom_address_profiles, target_symbols
from patches.can_telemetry import can_telemetry_assembly, can_telemetry_layout
from patches.core import assembly as core_assembly
from patches.live_tuning import live_tuning_assembly, live_tuning_layout
from tools.rom_builder import errors, mailbox

ROOT = Path(__file__).resolve().parents[2]
MAILBOX_PATH = ROOT / "tools" / "rom_builder" / "mailbox.py"


def _record(kind: int, dlc: int, can_id: int) -> bytes:
    return struct.pack(">BBH", kind, dlc, (can_id << 5) & 0xFFFF)


def _synthetic_table_image(
    records: list[bytes],
    *,
    table_start: int = 0x1000,
    rom_size: int = 0x2000,
) -> bytearray:
    buf = bytearray(b"\xff" * rom_size)
    for idx, entry in enumerate(records):
        off = table_start + idx * 4
        buf[off : off + 4] = entry
    return buf


def _spec_for_registered_rom(rom: str) -> mailbox.Hcan1MailboxTableSpec:
    return rom_address_profiles.profile_for_rom(rom).hcan1_mailbox_table


def test_mailbox_module_is_layer0_stdlib_only():
    tree = ast.parse(MAILBOX_PATH.read_text(encoding="utf-8"), filename=str(MAILBOX_PATH))
    stdlib = sys.stdlib_module_names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root in stdlib, f"non-stdlib import in mailbox.py: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                assert node.level == 1 and node.module == "errors", (
                    f"unexpected relative import in mailbox.py: level={node.level} {node.module}"
                )
            else:
                assert node.module is not None
                root = node.module.split(".")[0]
                assert root in stdlib, f"non-stdlib from-import in mailbox.py: {node.module}"

    probe = (
        "import sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from tools.rom_builder import mailbox\n"
        "regs = mailbox.bank_registers(15)\n"
        "assert regs.txpr == 0xFFFFD822\n"
    )
    res = subprocess.run(
        [sys.executable, "-I", "-S", "-c", probe, str(ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize("mb", range(32))
def test_bank_registers_exact_sh7058_sh7059_addresses(mb: int):
    regs = mailbox.bank_registers(mb)
    is_bank1 = mb >= 16
    offset = 0 if is_bank1 else 2
    assert regs.mailbox_index == mb
    assert regs.bank == (1 if is_bank1 else 0)
    assert regs.register_offset == offset
    assert regs.mailbox_ctrl == 0xFFFFD900 + mb * 0x20
    assert regs.mailbox_data == 0xFFFFD900 + mb * 0x20 + 8
    assert regs.mailbox_mask == 1 << (mb & 15)
    assert regs.txpr == 0xFFFFD820 + offset
    assert regs.txcr == 0xFFFFD828 + offset
    assert regs.txack == 0xFFFFD830 + offset
    assert regs.aback == 0xFFFFD838 + offset
    assert regs.rxpr == 0xFFFFD840 + offset
    assert regs.rfpr == 0xFFFFD848 + offset
    assert regs.mbimr == 0xFFFFD850 + offset
    assert regs.umsr == 0xFFFFD858 + offset
    assert regs.irr1 == 0xFFFFD808


@pytest.mark.parametrize("bad_mb", (-1, 32, True, False, "26"))
def test_bank_registers_rejects_out_of_range_and_non_int(bad_mb):
    with pytest.raises(errors.MailboxAllocationError):
        mailbox.bank_registers(bad_mb)  # type: ignore[arg-type]


def test_jk08a_allocation_and_symbols():
    image = rom_homology.load_images()["JK08A"].data
    spec = _spec_for_registered_rom("JK08A")
    alloc = mailbox.allocate_mailboxes(image, spec)

    assert alloc.tx_mailbox == 26
    assert alloc.rx_mailbox == 31
    assert alloc.tx_record_address == 0x000097BE
    assert alloc.rx_record_address is None
    assert alloc.tx_regs.bank == 1
    assert alloc.rx_regs.bank == 1
    assert alloc.scan.table_free_mailboxes == (26,)
    assert alloc.scan.off_table_free_mailboxes == (31,)
    assert alloc.scan.all_free_mailboxes == (26, 31)

    can_syms = alloc.can_telemetry_symbols()
    assert can_syms == {
        "CAN_MAILBOX_CTRL": 0xFFFFDC40,
        "CAN_TXPR": 0xFFFFD820,
        "CAN_TXCR": 0xFFFFD828,
        "CAN_TXACK": 0xFFFFD830,
        "CAN_ABACK": 0xFFFFD838,
        "CAN_TX_MBIMR": 0xFFFFD850,
        "CAN_IRR1": 0xFFFFD808,
        "CAN_MAILBOX_MASK": 0x0400,
        "CAN_MB28_TXACK": 0xFFFFD830,
        "CAN_MB28_ABACK": 0xFFFFD838,
        "CAN_CTRL_MAILBOX": 0xFFFFDCE0,
        "CAN_CTRL_RXPR": 0xFFFFD840,
        "CAN_CTRL_RFPR": 0xFFFFD848,
        "CAN_CTRL_MBIMR": 0xFFFFD850,
        "CAN_CTRL_UMSR": 0xFFFFD858,
        "CAN_CTRL_MAILBOX_MASK": 0x8000,
    }
    lt_syms = alloc.live_tuning_symbols()
    assert lt_syms == {
        "LT_TX_MAILBOX": 0xFFFFDC40,
        "LT_TX_MASK": 0x0400,
        "LT_TXPR": 0xFFFFD820,
        "LT_TXCR": 0xFFFFD828,
        "LT_TXACK": 0xFFFFD830,
        "LT_ABACK": 0xFFFFD838,
        "LT_TX_MBIMR": 0xFFFFD850,
        "LT_IRR1": 0xFFFFD808,
        "LT_RX_MAILBOX": 0xFFFFDCE0,
        "LT_RX_MASK": 0x8000,
        "LT_RXPR": 0xFFFFD840,
        "LT_RFPR": 0xFFFFD848,
        "LT_RX_MBIMR": 0xFFFFD850,
        "LT_UMSR": 0xFFFFD858,
    }


def test_ju66b_cross_bank_allocation_and_mb1_aliasing():
    image = rom_homology.load_images()["JU66B"].data
    spec = _spec_for_registered_rom("JU66B")
    alloc = mailbox.allocate_mailboxes(image, spec)

    # MB26 is occupied by 0x1A5; MB1 is aliased by records 31..34 even though rec[0] == 0x05000000.
    assert alloc.scan.records[25].can_id == 0x1A5
    assert alloc.scan.records[0].raw_word == mailbox.STOCK_INACTIVE_RECORD
    assert {31, 32, 33, 34}.issubset(set(alloc.scan.aliased_to_mb1_entries))
    assert 1 in alloc.scan.occupied_mailboxes
    assert 0 not in alloc.scan.all_free_mailboxes
    assert 1 not in alloc.scan.all_free_mailboxes
    assert alloc.scan.table_free_mailboxes == (5, 13, 15, 31)
    assert alloc.scan.off_table_free_mailboxes == ()

    # Default preference (tx=26, rx=31) selects TX=MB15 (Bank 0) + RX=MB31 (Bank 1).
    assert alloc.tx_mailbox == 15
    assert alloc.rx_mailbox == 31
    assert alloc.tx_record_address == 0x00009720
    assert alloc.rx_record_address == 0x00009760
    assert alloc.tx_regs.bank == 0
    assert alloc.tx_regs.txpr == 0xFFFFD822
    assert alloc.tx_regs.txcr == 0xFFFFD82A
    assert alloc.tx_regs.txack == 0xFFFFD832
    assert alloc.tx_regs.aback == 0xFFFFD83A
    assert alloc.tx_regs.mbimr == 0xFFFFD852
    assert alloc.tx_regs.mailbox_ctrl == 0xFFFFDAE0
    assert alloc.tx_regs.mailbox_mask == 0x8000
    assert alloc.rx_regs.bank == 1
    assert alloc.rx_regs.rxpr == 0xFFFFD840
    assert alloc.rx_regs.rfpr == 0xFFFFD848
    assert alloc.rx_regs.mbimr == 0xFFFFD850
    assert alloc.rx_regs.umsr == 0xFFFFD858
    assert alloc.rx_regs.mailbox_ctrl == 0xFFFFDCE0
    assert alloc.rx_regs.mailbox_mask == 0x8000

    # Preferred TX=31, RX=None selects TX=MB31 (Bank 1) + RX=MB15 (Bank 0).
    swapped = mailbox.allocate_mailboxes(image, spec, preferred_tx=31, preferred_rx=None)
    assert swapped.tx_mailbox == 31
    assert swapped.rx_mailbox == 15
    assert swapped.tx_record_address == 0x00009760
    assert swapped.rx_record_address == 0x00009720
    assert swapped.tx_regs.bank == 1
    assert swapped.rx_regs.bank == 0
    assert swapped.rx_regs.rxpr == 0xFFFFD842
    assert swapped.rx_regs.mbimr == 0xFFFFD852


def test_1me3b_allocation_avoids_occupied_mb31():
    image = rom_homology.load_images()["1ME3B"].data
    spec = _spec_for_registered_rom("1ME3B")
    alloc = mailbox.allocate_mailboxes(image, spec)

    assert alloc.scan.records[30].can_id == 0x292
    assert 31 in alloc.scan.occupied_mailboxes
    assert alloc.tx_mailbox == 26
    assert alloc.rx_mailbox == 22
    assert alloc.tx_record_address == 0x00009830
    assert alloc.rx_record_address == 0x00009820
    assert alloc.tx_regs.bank == 1
    assert alloc.rx_regs.bank == 1


@pytest.mark.parametrize(
    ("rom", "expected_tx", "expected_rx"),
    (
        ("JK00A", 26, 31),
        ("JK03A", 26, 31),
        ("JK03B", 26, 31),
        ("JK00C", 26, 31),
        ("JK00D", 26, 31),
        ("JK78C", 26, 31),
        ("1ND0A", 26, 31),
        ("1ND3B", 26, 31),
        ("1EK7A", 26, 31),
    ),
)
def test_all_other_registered_runtime_roms_allocate_cleanly(
    rom: str,
    expected_tx: int,
    expected_rx: int,
):
    image = rom_homology.load_images()[rom].data
    spec = _spec_for_registered_rom(rom)
    alloc = mailbox.allocate_mailboxes(image, spec)

    assert (alloc.tx_mailbox, alloc.rx_mailbox) == (expected_tx, expected_rx)
    assert alloc.tx_mailbox != alloc.rx_mailbox
    assert alloc.tx_mailbox not in mailbox.RESERVED_DIAG_MAILBOXES
    assert alloc.rx_mailbox not in mailbox.RESERVED_DIAG_MAILBOXES
    assert 0 not in alloc.scan.all_free_mailboxes
    assert mailbox.RESERVED_DIAG_MAILBOXES.isdisjoint(alloc.scan.all_free_mailboxes)


def test_bank0_only_synthetic_rom_allocates_both_tx_and_rx_in_bank0():
    # 36-entry SH7059 table where all Bank 1 slots (16..31) are occupied,
    # MB1 is aliased by record 32, and only MB5, MB14, MB15 in Bank 0 are free.
    records = [_record(0x01, 8, 0x100 + i) for i in range(31)]
    records.append(_record(0xA3, 8, 0x551))  # entry 31 -> aliases MB1
    records[0] = mailbox.STOCK_INACTIVE_RECORD.to_bytes(4, "big")  # MB1 (aliased!)
    for mb in (5, 14, 15):
        records[mb - 1] = mailbox.STOCK_INACTIVE_RECORD.to_bytes(4, "big")
    image = _synthetic_table_image(records)
    spec = mailbox.Hcan1MailboxTableSpec(
        mailbox_table_start=0x1000,
        mailbox_record_count=len(records),
        valid_tx_types=mailbox.SH7059_VALID_TX_TYPES,
        off_table_mb31_available=False,
    )
    alloc = mailbox.allocate_mailboxes(image, spec)
    assert alloc.tx_mailbox == 15
    assert alloc.rx_mailbox == 14
    assert alloc.tx_regs.bank == 0
    assert alloc.rx_regs.bank == 0
    assert alloc.tx_regs.txpr == 0xFFFFD822
    assert alloc.tx_regs.txack == 0xFFFFD832
    assert alloc.tx_regs.mbimr == 0xFFFFD852
    assert alloc.rx_regs.rxpr == 0xFFFFD842
    assert alloc.rx_regs.mbimr == 0xFFFFD852


def test_fail_closed_cases_and_invariants():
    # 1. Invalid Hcan1MailboxTableSpec bounds
    bad_specs: tuple[tuple[int, int, tuple[int, ...], bool], ...] = (
        (-4, 30, (0x03,), True),
        (0, 0, (0x03,), False),
        (0, 65, (0x03,), False),
        (0, 30, (), True),
        (0, 31, (0x03,), True),
        (0, 30, (0x01,), True),
        (0, 30, (0x05,), True),
    )
    for start, count, tx_types, off_table in bad_specs:
        with pytest.raises(errors.MailboxAllocationError):
            mailbox.Hcan1MailboxTableSpec(start, count, tx_types, off_table)

    # 2. Fewer than 2 free slots -> MailboxAllocationError
    all_occupied = [_record(0x03, 8, 0x100 + i) for i in range(31)]
    all_occupied[14] = mailbox.STOCK_INACTIVE_RECORD.to_bytes(4, "big")  # only MB15 free
    one_free_img = _synthetic_table_image(all_occupied)
    spec31 = mailbox.Hcan1MailboxTableSpec(
        mailbox_table_start=0x1000,
        mailbox_record_count=31,
        valid_tx_types=mailbox.SH7059_VALID_TX_TYPES,
        off_table_mb31_available=False,
    )
    with pytest.raises(errors.MailboxAllocationError, match="insufficient free"):
        mailbox.allocate_mailboxes(one_free_img, spec31)

    # 3. Diagnostic slots 27..30 inactive in table are NEVER allocated even if preferred
    diag_only = [_record(0x03, 8, 0x100 + i) for i in range(31)]
    for mb in (27, 28, 29, 30):
        diag_only[mb - 1] = mailbox.STOCK_INACTIVE_RECORD.to_bytes(4, "big")
    diag_only[14] = mailbox.STOCK_INACTIVE_RECORD.to_bytes(4, "big")  # only 1 non-diag free
    diag_img = _synthetic_table_image(diag_only)
    scan_diag = mailbox.scan_mailbox_table(diag_img, spec31)
    assert scan_diag.all_free_mailboxes == (15,)
    with pytest.raises(errors.MailboxAllocationError, match="insufficient free"):
        mailbox.allocate_mailboxes(diag_img, spec31, preferred_tx=28, preferred_rx=29)

    # 4. MB0 is NEVER allocated even if preferred_tx=0 or preferred_rx=0
    two_free = list(all_occupied)
    two_free[13] = mailbox.STOCK_INACTIVE_RECORD.to_bytes(4, "big")  # MB14
    two_free_img = _synthetic_table_image(two_free)
    alloc_no_mb0 = mailbox.allocate_mailboxes(two_free_img, spec31, preferred_tx=0, preferred_rx=0)
    assert {alloc_no_mb0.tx_mailbox, alloc_no_mb0.rx_mailbox} == {14, 15}

    # 5. Entry > 30 aliases onto MB1 even when rec[0] == 0x05000000
    aliased_recs = list(all_occupied)
    aliased_recs[0] = mailbox.STOCK_INACTIVE_RECORD.to_bytes(4, "big")  # MB1 looks inactive
    aliased_recs.append(_record(0x03, 8, 0x410))  # entry_index 31 -> aliases MB1!
    spec32 = mailbox.Hcan1MailboxTableSpec(
        mailbox_table_start=0x1000,
        mailbox_record_count=32,
        valid_tx_types=mailbox.SH7059_VALID_TX_TYPES,
        off_table_mb31_available=False,
    )
    aliased_img = _synthetic_table_image(aliased_recs)
    aliased_scan = mailbox.scan_mailbox_table(aliased_img, spec32)
    assert 1 in aliased_scan.occupied_mailboxes
    assert 1 not in aliased_scan.all_free_mailboxes
    assert aliased_scan.aliased_to_mb1_entries == (31,)
    with pytest.raises(errors.MailboxAllocationError, match="insufficient free"):
        mailbox.allocate_mailboxes(aliased_img, spec32)

    # 6. High-nibble firmware type at entry < 31 also aliases MB1
    hi_nibble_recs = list(all_occupied)
    hi_nibble_recs[0] = mailbox.STOCK_INACTIVE_RECORD.to_bytes(4, "big")
    hi_nibble_recs[5] = _record(0xA3, 8, 0x411)  # entry 5 with 0xA3 aliases MB1!
    hi_scan = mailbox.scan_mailbox_table(_synthetic_table_image(hi_nibble_recs), spec31)
    assert 1 in hi_scan.occupied_mailboxes
    assert 1 not in hi_scan.all_free_mailboxes
    assert hi_scan.aliased_to_mb1_entries == (5,)

    # 7. Stock CAN ID conflict in 0x6F0..0x6FF -> MailboxAllocationError
    conflict_recs = list(two_free)
    conflict_recs[2] = _record(0x03, 8, 0x6F5)
    with pytest.raises(errors.MailboxAllocationError, match="0x6f5"):
        mailbox.allocate_mailboxes(_synthetic_table_image(conflict_recs), spec31)

    # 8. Invalid CAN ID window bounds
    ok_scan = mailbox.scan_mailbox_table(two_free_img, spec31)
    for bad_base, bad_end in ((0x000, 0x6FF), (0x6F0, 0x700), (0x6FF, 0x6F0)):
        with pytest.raises(errors.MailboxAllocationError):
            mailbox.verify_can_id_window(ok_scan, base_can_id=bad_base, window_end=bad_end)

    # 9. Invalid firmware_type
    bad_type_recs = list(two_free)
    bad_type_recs[2] = _record(0x77, 8, 0x200)
    with pytest.raises(errors.MailboxAllocationError, match="unreviewed stock HCAN1 record type"):
        mailbox.scan_mailbox_table(_synthetic_table_image(bad_type_recs), spec31)

    # 10. Non-canonical inactive record (0x05010000) is NOT treated as table-free
    dirty_inactive = list(all_occupied)
    dirty_inactive[13] = struct.pack(">I", 0x05010000)
    dirty_scan = mailbox.scan_mailbox_table(_synthetic_table_image(dirty_inactive), spec31)
    assert 14 not in dirty_scan.table_free_mailboxes

    # 11. Table exceeding image bounds
    with pytest.raises(errors.MailboxAllocationError, match="exceeds ROM image length"):
        mailbox.scan_mailbox_table(b"\x00" * 0x1010, spec31)

    # 12. require_table_tx=True refuses off-table MB31 when no table slot is free
    sh7058_full = [_record(0x03, 8, 0x100 + i) for i in range(30)]
    spec30 = mailbox.Hcan1MailboxTableSpec(
        mailbox_table_start=0x1000,
        mailbox_record_count=30,
        valid_tx_types=mailbox.SH7058_VALID_TX_TYPES,
        off_table_mb31_available=True,
    )
    with pytest.raises(errors.MailboxAllocationError, match="insufficient free"):
        mailbox.allocate_mailboxes(
            _synthetic_table_image(sh7058_full), spec30, require_table_tx=True
        )


def test_cross_bank_assembly_parameterization_for_live_tuning_and_can_telemetry():
    # 1. Standalone 1ME3B wrappers parsed with JU66B cross-bank allocation
    #    (TX=MB15 Bank 0, RX=MB31 Bank 1).
    ju66b_alloc = mailbox.allocate_mailboxes(
        rom_homology.load_images()["JU66B"].data,
        _spec_for_registered_rom("JU66B"),
    )
    assert (ju66b_alloc.tx_mailbox, ju66b_alloc.rx_mailbox) == (15, 31)

    lt_1me3b = live_tuning_layout.load_layout("1ME3B")
    assert lt_1me3b.can is not None
    cross_can = replace(
        lt_1me3b.can,
        tx_mailbox_index=15,
        tx_mailbox_record_address=lt_1me3b.can.mailbox_table_start + 14 * 4,
        rx_mailbox_index=31,
        rx_mailbox_record_address=lt_1me3b.can.mailbox_table_start + 30 * 4,
    )
    cross_lt = replace(lt_1me3b, can=cross_can, tx_mailbox_index=15, rx_mailbox_index=31)
    live_tuning_layout.validate_structure(cross_lt)

    wrappers_unit = cross_lt.assembly_unit_by_key["wrappers"]
    parsed_1me3b = core_assembly.parse_source(
        ROOT / "patches" / "live_tuning" / wrappers_unit.source,
        wrappers_unit.span.start,
        wrappers_unit.span.end,
        symbols=live_tuning_assembly.wrappers_symbols(cross_lt),
    )
    live_tuning_assembly.validate_hcan_wrapper_literals(cross_lt, parsed_1me3b)

    longs = core_assembly.long_literals(parsed_1me3b)
    words = core_assembly.word_literals(parsed_1me3b)
    assert longs["lt_init_tx_mbimr"] == 0xFFFFD852  # Bank 0 MBIMR0 (independent of RX Bank 1!)
    assert longs["lt_init_rxpr1"] == 0xFFFFD840  # Bank 1 RXPR1 (RX MBIMR1 is +0x10 = 0xFFFFD850)
    assert longs["lt_init_txack1"] == 0xFFFFD832  # Bank 0 TXACK0
    assert longs["lt_main_txpr1"] == 0xFFFFD822  # Bank 0 TXPR0
    assert longs["lt_main_rxpr1"] == 0xFFFFD840  # Bank 1 RXPR1
    assert longs["lt_init_mb26"] == 0xFFFFDAE0  # MB15
    assert longs["lt_init_mb22"] == 0xFFFFDCE0  # MB31
    assert words["lt_init_mb26_mask"] == 0x8000
    assert words["lt_init_mb22_mask"] == 0x8000
    # Verify lt_hcan1_init_wrapper stays strictly inside its 0x001405A0..0x00140680 span.
    init_stmts = [s for s in parsed_1me3b.statements if 0x001405A0 <= s.address < 0x00140680]
    assert init_stmts[-1].address + init_stmts[-1].size <= 0x00140680

    # 2. Layered JK08A wrappers parsed with cross-bank TX=MB15 (Bank 0), RX=MB31 (Bank 1)
    lt_jk08a = live_tuning_layout.load_layout("JK08A")
    cross_jk08a = replace(lt_jk08a, tx_mailbox_index=15, rx_mailbox_index=31)
    live_tuning_layout.validate_structure(cross_jk08a)
    jk_unit = cross_jk08a.assembly_unit_by_key["wrappers"]
    parsed_jk = core_assembly.parse_source(
        ROOT / "patches" / "live_tuning" / jk_unit.source,
        jk_unit.span.start,
        jk_unit.span.end,
        symbols=live_tuning_assembly.wrappers_symbols(cross_jk08a),
    )
    live_tuning_assembly.validate_hcan_wrapper_literals(cross_jk08a, parsed_jk)
    jk_longs = core_assembly.long_literals(parsed_jk)
    assert jk_longs["lt_main_txpr1"] == 0xFFFFD822
    assert jk_longs["lt_isr_txack1"] == 0xFFFFD832
    assert jk_longs["lt_main_rxpr1"] == 0xFFFFD840

    # 3. CAN Telemetry completion.s keeps stock MB28 on Bank 1 (0xFFFFD830/0xFFFFD838)
    #    even when telemetry TX is on Bank 0 (MB15 -> TXACK0=0xFFFFD832, ABACK0=0xFFFFD83A)!
    can_layout = can_telemetry_layout.load_layout()
    cross_can_layout = replace(can_layout, mailbox_index=15, control_mailbox=31)
    assert cross_can_layout.txack_address == 0xFFFFD832
    assert cross_can_layout.aback_address == 0xFFFFD83A
    assert cross_can_layout.tx_mbimr_address == 0xFFFFD852
    assert cross_can_layout.txcr_address == 0xFFFFD82A
    assert cross_can_layout.control_rxpr_address == 0xFFFFD840
    assert cross_can_layout.control_mbimr_address == 0xFFFFD850

    parsed_can = can_telemetry_assembly.validate_assembly_sources(cross_can_layout)
    comp_longs = core_assembly.long_literals(parsed_can["completion"])
    comp_words = core_assembly.word_literals(parsed_can["completion"])
    assert comp_longs["telemetry_isr_txack1"] == 0xFFFFD830  # Stock MB28 always Bank 1!
    assert comp_longs["telemetry_isr_aback1"] == 0xFFFFD838  # Stock MB28 always Bank 1!
    assert comp_longs["telemetry_completion_txack1"] == 0xFFFFD832  # Telemetry TX Bank 0!
    assert comp_longs["telemetry_completion_aback1"] == 0xFFFFD83A  # Telemetry TX Bank 0!
    assert comp_words["telemetry_mailbox28_mask"] == 0x1000
    assert comp_words["telemetry_completion_mailbox26_mask"] == 0x8000
    assert parsed_can["completion"] is not None
    assert target_symbols.symbols_for_rom("JK08A")["CAN_TXACK"] == 0xFFFFD830


# Verified stock HCAN1 mailbox table starts across all 34 ECM layouts (187 ROMs).
_FLEET_HCAN1_TABLES: dict[str, tuple[int, int]] = {
    "1ba0a": (0x987A, 30),
    "1bf0a": (0x98A6, 30),
    "1bu4a": (0x9798, 36),
    "1ca4a": (0x99E4, 30),
    "1cj0c": (0x99E8, 30),
    "1cj1b": (0x99E8, 30),
    "1ek7a": (0x9944, 36),
    "1mb6a": (0x9620, 36),
    "1me3b": (0x97CC, 36),
    "1mh2a": (0x9818, 36),
    "1my2a": (0x9950, 36),
    "1nb0a": (0x97FE, 30),
    "1nd": (0x96E8, 36),
    "1nf2d": (0x9624, 36),
    "1nh0c": (0x9620, 36),
    "1nh0d": (0x9624, 36),
    "1nk6a": (0x97EC, 36),
    "1pn5a": (0x9944, 36),
    "1ww3b": (0x97D8, 36),
    "3wj0c": (0x99B4, 37),
    "6ga0b": (0x99B4, 37),
    "6gc0b": (0x99F8, 37),
    "6ge0c": (0x9B08, 37),
    "6gg0c": (0x9BB0, 37),
    "6wa0b": (0x99C8, 37),
    "7mfk": (0x975A, 30),
    "ey00e": (0x9904, 36),
    "jk00c": (0x981E, 30),
    "jk00d": (0x982E, 30),
    "jk71b": (0x941A, 30),
    "jk75c": (0x9426, 30),
    "jk78c": (0x944A, 30),
    "jl20a": (0x975A, 30),
    "jl26b": (0x9978, 36),
}
_ZERO_TABLE_FREE_ICC_ROMS = frozenset({"1BF2A", "1CA5A", "1CJ1A", "1CJ1B"})
_GEN_D_LAYOUTS = ("3wj0c", "6wa0b", "6ga0b", "6gc0b", "6ge0c", "6gg0c")
_GEN_B_LAYOUTS = ("1nh0c", "1nh0d", "1nf2d", "1mb6a")


def _fleet_spec(layout_id: str) -> mailbox.Hcan1MailboxTableSpec:
    start, count = _FLEET_HCAN1_TABLES[layout_id]
    off_table = count <= 30
    return mailbox.Hcan1MailboxTableSpec(
        mailbox_table_start=start,
        mailbox_record_count=count,
        valid_tx_types=mailbox.SH7058_VALID_TX_TYPES
        if off_table
        else mailbox.SH7059_VALID_TX_TYPES,
        off_table_mb31_available=off_table,
    )


def test_gen_d_hcan1_types_and_rec36_maps_to_mb0_not_mb1_alias():
    from romcore.layout_model import load_layout_model

    model = load_layout_model()
    images = rom_homology.load_images()
    for layout_id in _GEN_D_LAYOUTS:
        canonical = model.by_code_layout[layout_id].canonical_rom
        spec = _fleet_spec(layout_id)
        scan = mailbox.scan_mailbox_table(images[canonical].data, spec)
        rec21 = scan.records[21]
        rec36 = scan.records[36]
        assert rec21.firmware_type == mailbox.HCAN1_GEN_D_TX_TYPE == 0x0F
        assert rec21.direction == "TX"
        assert rec21.can_id == 0x621
        assert rec36.firmware_type == mailbox.HCAN1_GEN_D_RX_TYPE == 0x0E
        assert rec36.direction == "RX"
        assert rec36.can_id == 0x620
        assert rec36.record_address == spec.mailbox_table_start + 0x90
        assert rec36.physical_mailbox == 0
        assert 0 in scan.occupied_mailboxes
        assert 36 not in scan.aliased_to_mb1_entries
        assert spec.record_address_for(0) == spec.mailbox_table_start + 0x90
        alloc = mailbox.allocate_mailboxes(images[canonical].data, spec, require_table_tx=True)
        assert alloc.tx_mailbox != alloc.rx_mailbox
        assert alloc.rx_mailbox != 0


def test_gen_b_zero_inactive_and_decoupled_36rec_detection():
    images = rom_homology.load_images()
    # 1NH0C / 1NH0D carry 0x00000000 inactive records at rec[30] (MB31) and rec[35] on 1 MiB ROM.
    spec_1nh0c = _fleet_spec("1nh0c")
    assert spec_1nh0c.uses_mb1_alias_driver is True
    scan_1nh0c = mailbox.scan_mailbox_table(images["1NH0C"].data, spec_1nh0c)
    assert scan_1nh0c.records[30].raw_word == mailbox.STOCK_ZERO_INACTIVE_RECORD
    assert scan_1nh0c.records[30].is_inactive is True
    assert scan_1nh0c.records[35].raw_word == mailbox.STOCK_ZERO_INACTIVE_RECORD
    assert scan_1nh0c.records[35].is_inactive is True
    assert 31 in scan_1nh0c.table_free_mailboxes

    # Non-zero type 0x00 word must still fail closed.
    bad_zero = [_record(0x03, 8, 0x100 + i) for i in range(36)]
    bad_zero[30] = struct.pack(">I", 0x00081234)
    with pytest.raises(errors.MailboxAllocationError, match="unreviewed stock HCAN1 record type"):
        mailbox.scan_mailbox_table(
            _synthetic_table_image(bad_zero),
            mailbox.Hcan1MailboxTableSpec(
                0x1000, 36, mailbox.SH7059_VALID_TX_TYPES, off_table_mb31_available=False
            ),
        )

    # can_telemetry_layout.resolve_mailbox_table_spec decouples 36-record driver from rom_size.
    base_can = can_telemetry_layout.load_layout()
    gen_b_can = replace(
        base_can, mailbox_table_spec=None, mailbox_index=26, mailbox_record_address=0x9684
    )
    resolved = gen_b_can.resolve_mailbox_table_spec(0x100000, mailbox_record_count=36)
    assert resolved.mailbox_table_start == 0x9620
    assert resolved.mailbox_record_count == 36
    assert resolved.off_table_mb31_available is False
    assert resolved.uses_mb1_alias_driver is True


def test_fleet_187_roms_allocation_and_4_zero_table_free_icc_contract():
    from romcore.layout_model import load_layout_model

    model = load_layout_model()
    images = rom_homology.load_images()
    assert set(model.code_layout_ids) == set(_FLEET_HCAN1_TABLES)
    assert len(model.by_rom) == 187

    normal_count = 0
    icc_fallback_roms: set[str] = set()
    for layout_id in sorted(model.code_layout_ids):
        spec = _fleet_spec(layout_id)
        for rom_id in model.by_code_layout[layout_id].roms:
            data = images[rom_id].data
            scan = mailbox.scan_mailbox_table(data, spec)
            if not scan.table_free_mailboxes:
                icc_fallback_roms.add(rom_id)
                # Strict can_telemetry-only off-table MB31 TX + MB0 RX fallback.
                alloc = mailbox.allocate_mailboxes(
                    data,
                    spec,
                    allow_off_table_mb31_mb0_fallback=True,
                )
                assert (alloc.tx_mailbox, alloc.rx_mailbox) == (31, 0)
                assert alloc.tx_record_address is None
                assert alloc.rx_record_address is None
                assert alloc.uses_off_table_mb31_tx is True
                assert alloc.uses_off_table_mb0_rx is True
                assert alloc.txcr_write_prohibited is True
                assert alloc.live_tuning_allowed is False
                # Live tuning is strictly disallowed on these 4 zero-table-free ICC ROMs.
                with pytest.raises(errors.MailboxAllocationError, match="Section 17.8.3"):
                    mailbox.allocate_mailboxes(
                        data,
                        spec,
                        allow_off_table_mb31_mb0_fallback=True,
                        for_live_tuning=True,
                    )
            else:
                normal_count += 1
                alloc = mailbox.allocate_mailboxes(data, spec, require_table_tx=True)
                assert alloc.tx_mailbox != alloc.rx_mailbox
                assert alloc.tx_record_address is not None
                assert alloc.tx_mailbox not in mailbox.RESERVED_DIAG_MAILBOXES
                assert alloc.rx_mailbox not in mailbox.RESERVED_DIAG_MAILBOXES
                assert alloc.rx_mailbox != 0

    assert normal_count == 183
    assert icc_fallback_roms == _ZERO_TABLE_FREE_ICC_ROMS

    # Guard Renesas SH7058 Section 17.8.3: CAN Telemetry assembly never references CAN_TXCR.
    for asm_path in sorted((ROOT / "patches" / "can_telemetry").glob("*.s")):
        text = asm_path.read_text(encoding="utf-8")
        assert "CAN_TXCR" not in text, f"{asm_path.name} must not write TXCR1 (MB31 errata)"
        assert "0xFFFFD828" not in text.upper()
