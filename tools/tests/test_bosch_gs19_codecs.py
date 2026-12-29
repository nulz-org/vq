"""Roundtrip, physical-unit, and COW allocation tests for Bosch GS19 codecs on JK04C."""

from __future__ import annotations

import struct

import pytest
from romcore import bosch_gs19_codecs as bc
from romcore import rom as romkit

from tools.nulz_vq_plugin.checksums import BoschMpc555ChecksumProvider


@pytest.fixture(scope="module")
def jk04c_stock() -> bytes:
    return romkit.load("JK04C").data


def test_q4_u8_curves_roundtrip_all_1395_pool_and_atf_curves(jk04c_stock: bytes) -> None:
    pool1, pool2 = bc.scan_jk04c_curve_pools(jk04c_stock)
    assert len(pool1) == 1371
    assert len(pool2) == 24
    for pool in (pool1, pool2):
        for addr, (curve, end) in pool.items():
            assert curve.encode() == jk04c_stock[addr:end], f"mismatch @0x{addr:06X}"

    # Verify WOT 1->2 upshift curve (0x06A9E4) preserves vertical kickdown step & units.
    up12, _ = pool1[0x06A9E4]
    assert up12.points[-1].x == 44
    assert up12.points[-1].y == 255
    assert up12.evaluate(0) == up12.points[0].y
    assert up12.evaluate(44) == 224  # slope_q4 == 0 vertical step at WOT breakpoint
    assert up12.evaluate(45) == 255
    kmh_pedal = up12.to_shift_kmh_pedal()
    assert kmh_pedal[-1] == (44, 100.0)

    # ATF inverted-NTC curves (0x0535B8, 0x05363A) roundtrip, convert to degC,
    # and match 0x0004DC6C tail extrapolation past x=248 (x=254 => 250 / +195 C).
    for atf_addr in (0x0535B8, 0x05363A):
        atf_curve, end = bc.decode_q4_u8_curve(jk04c_stock, atf_addr)
        assert atf_curve.encode() == jk04c_stock[atf_addr:end]
        adc_degc = atf_curve.to_atf_ntc_degc()
        assert adc_degc[0][1] <= -40
        assert adc_degc[-1][1] >= 150
    atf_main, _ = bc.decode_q4_u8_curve(jk04c_stock, 0x0535B8)
    assert atf_main.evaluate(254) == 250

    tail_desc = bc.Q4U8Curve(points=(bc.Q4U8Point(x=10, y=100, slope_q4=32),))
    assert tail_desc.evaluate(20, descending=False) == 120
    assert tail_desc.evaluate(20, descending=True) == 80

    built = bc.Q4U8Curve.from_xy([(10, 0), (30, 128), (50, 255)])
    assert built.evaluate(10) == 0
    assert 120 <= built.evaluate(30) <= 136
    assert built.evaluate(50) == 255


def test_q4_u16_and_u8x_u16y_curves_roundtrip_and_units(jk04c_stock: bytes) -> None:
    lp_addrs = (
        0x058530,
        0x05876C,
        0x0587B6,
        0x058806,
        0x058E34,
        0x058E78,
        0x058EC2,
        0x058F0C,
        0x058F5C,
        0x058FA6,
        0x058FF0,
        0x05903A,
        0x059084,
    )
    for addr in lp_addrs:
        curve, end = bc.decode_q4_u16_curve(jk04c_stock, addr)
        assert curve.encode() == jk04c_stock[addr:end], f"LP mismatch @0x{addr:06X}"

    # Verify cavitation ceiling rolloff at 0x058E34 (7150 RPM -> 1372 kPa, 7550 RPM -> 1275 kPa).
    cav, _ = bc.decode_q4_u16_curve(jk04c_stock, 0x058E34)
    rpm_kpa = dict(cav.to_rpm_pressure_rpm_kpa())
    assert rpm_kpa[7150] == pytest.approx(1372.0, abs=0.2)
    assert rpm_kpa[7550] == pytest.approx(1275.0, abs=0.2)
    assert cav.evaluate(7150) == 13720

    # Verify Base LP G1 physical (Nm, kPa) conversion.
    lp_g1, _ = bc.decode_q4_u16_curve(jk04c_stock, 0x058F5C)
    nm_kpa = lp_g1.to_torque_pressure_nm_kpa()
    assert nm_kpa[0][0] == 0.0
    assert nm_kpa[-1][1] >= 1300.0

    # Verify all 84 RevMatch precharge curves (signed slope Q4) at 0x0661FC..0x06691B.
    pos = 0x0661FC
    count = 0
    while pos < 0x0661FC + 1824:
        rm_curve, nxt = bc.decode_q4_u16_curve(jk04c_stock, pos, signed_slope=True)
        assert rm_curve.encode() == jk04c_stock[pos:nxt]
        pos = nxt
        count += 1
    assert count == 84
    assert pos == 0x06691C

    # Verify 0x0004DD98 signed-slope Q4U16 truncation toward zero, negative outputs,
    # signed int16 clamping [-32768, 32767], and tail extrapolation.
    signed_curve = bc.Q4U16Curve(
        points=(
            bc.Q4U16Point(x=10, y=100, slope_q4=-5),
            bc.Q4U16Point(x=30, y=10, slope_q4=-160),
        ),
        signed_slope=True,
    )
    assert signed_curve.evaluate(11) == 100  # int(-5 / 16) == 0 (toward zero, not -1)
    assert signed_curve.evaluate(14) == 99  # int(-20 / 16) == -1 (toward zero, not -2)
    assert signed_curve.evaluate(40) == -90  # tail extrapolation below zero
    assert signed_curve.evaluate(10000) == -32768
    hi_signed = bc.Q4U16Curve(
        points=(bc.Q4U16Point(x=0, y=32700, slope_q4=320),), signed_slope=True
    )
    assert hi_signed.evaluate(100) == 32767

    # Verify 0x05777E cold-ATF torque multiplier (q4_u8x_u16y_curve: 1.70x at -40 degC -> 1.00x).
    cold_mult, cold_end = bc.decode_q4_u8x_u16y_curve(jk04c_stock, 0x05777E, terminator_size=2)
    assert cold_mult.encode() == jk04c_stock[0x05777E:cold_end]
    assert cold_mult.evaluate(15) == 435  # -40 degC -> 1.70x Q8
    assert cold_mult.evaluate(35) == 256  # -20 degC -> 1.00x Q8
    extrap_u8x = bc.Q4U8XU16YCurve(points=(bc.Q4U8XU16YPoint(x=10, y=500, slope_q4=32),))
    assert extrap_u8x.evaluate(20, descending=False) == 520
    assert extrap_u8x.evaluate(20, descending=True) == 480


def test_jk04d_profile8_garage_shift_curve_delta_and_dac_parity(jk04c_stock: bytes) -> None:
    jk04d_stock = romkit.load("JK04D").data
    # DAC14933 partition (all 64 KiB, 1,395 shift/TCC curves, 5 4D cubes) is byte-identical.
    assert jk04d_stock[0x060000:0x070000] == jk04c_stock[0x060000:0x070000]

    # Sole functional calibration delta in 31000-JK04D: Profile #8 cold fast-idle P/N->R curve.
    c_curve, c_end = bc.decode_q4_u16_curve(jk04c_stock, 0x058B54)
    d_curve, d_end = bc.decode_q4_u16_curve(jk04d_stock, 0x058B54)
    assert c_end == d_end == 0x058B92
    assert c_curve.encode() == jk04c_stock[0x058B54:c_end]
    assert d_curve.encode() == jk04d_stock[0x058B54:d_end]
    assert len(c_curve.points) == len(d_curve.points) == 10

    # 0..1000 RPM unchanged (716.0 kPa); 1200..2400 RPM raised by +24..+110 kPa at knots,
    # with 0x0004DD00 left-segment endpoint rounding (739.7 kPa at 1200, 809.5 kPa at 1600,
    # +102.4 kPa at 2324).
    assert [p.y for p in c_curve.points] == [
        7160,
        7160,
        7160,
        7160,
        7300,
        7500,
        7700,
        7900,
        8200,
        8300,
    ]
    assert [p.y for p in d_curve.points] == [
        7160,
        7160,
        7160,
        7400,
        7720,
        8100,
        8500,
        8800,
        9100,
        9400,
    ]
    assert d_curve.evaluate(1000) == c_curve.evaluate(1000) == 7160
    assert c_curve.evaluate(1200) == 7160
    assert d_curve.evaluate(1200) == 7397
    assert c_curve.evaluate(1600) == 7500
    assert d_curve.evaluate(1600) == 8095
    assert c_curve.evaluate(2000) == 7900
    assert d_curve.evaluate(2000) == 8800
    assert c_curve.evaluate(2324) == 8262
    assert d_curve.evaluate(2324) == 9286
    assert c_curve.evaluate(2400) == 8300
    assert d_curve.evaluate(2400) == 9400


def test_q16_u16_solenoid_pi_bank_and_kl_u16_curves(jk04c_stock: bytes) -> None:
    bank = bc.decode_solenoid_pi_bank(jk04c_stock)
    assert len(bank) == bc.SOLENOID_PI_CURVE_COUNT
    for slot, (addr, curve) in enumerate(bank):
        assert curve.encode() == jk04c_stock[addr : addr + bc.SOLENOID_PI_CURVE_BYTES]
        assert len(curve.points) == bc.SOLENOID_PI_POINT_COUNT
        assert curve.evaluate(0) == 0
        assert curve.evaluate_ma(25501) == pytest.approx(798.75, abs=0.1)
        expected_at_25500 = 280 if slot >= 32 else 320
        assert curve.evaluate(25500) == expected_at_25500

    # Verify 0x0003F6E8 rounding (+0x8000 >> 16) and lower clamp at x_in <= points[0].x.
    slot0_curve = bank[0][1]
    assert slot0_curve.evaluate(1800) == 60  # 40 + ((1800 * 728 + 0x8000) >> 16) == 60
    assert slot0_curve.evaluate(25500) == 320
    nonzero_start = bc.Q16U16Curve.from_xy([(100, 50), (200, 150)])
    assert nonzero_start.evaluate(25) == 50

    assert bc.solenoid_raw_to_ma(320) == pytest.approx(798.75, abs=0.05)
    assert bc.solenoid_raw_to_ma(360) == pytest.approx(898.60, abs=0.05)
    assert bc.solenoid_ma_to_raw(798.75) == 320

    # KL_u16 curves in DAC14933 (PCB overtemp derating & KL15/VSOL ADC scaling).
    pcb, pcb_end = bc.decode_kl_u16(jk04c_stock, bc.KL_U16_PCB_DERATING_ADDR)
    assert pcb.encode() == jk04c_stock[bc.KL_U16_PCB_DERATING_ADDR : pcb_end]
    assert pcb.to_pcb_derating_mv_degc() == (
        (16460, 140),
        (18510, 120),
        (19540, 110),
        (24970, 60),
        (25000, -40),
    )
    assert pcb.evaluate(12000) == 180  # clamped to y[0]
    assert pcb.evaluate(17000) == 175  # descending segment: 0x0001BA1C neg+divwu+subf (not 174)
    assert pcb.evaluate(30000) == 0  # clamped to y[-1]

    vsol, vsol_end = bc.decode_kl_u16(jk04c_stock, bc.KL_U16_KL15_VSOL_ADDR)
    assert vsol.encode() == jk04c_stock[bc.KL_U16_KL15_VSOL_ADDR : vsol_end]
    assert vsol.to_adc_mv()[0] == (0, 0)
    assert vsol.to_adc_mv()[-1] == (976, 24000)


def test_map2d_torque_cut_asc_tcc_shift_matrices_and_clutch_geometry(jk04c_stock: bytes) -> None:
    # 1. All 56 strided torque-cut maps (map2d_s16y_u8z).
    tc_maps = bc.decode_all_torque_cut_maps(jk04c_stock)
    assert len(tc_maps) == 56
    for m_addr, x_addr, tbl in tc_maps.values():
        m_bytes, x_bytes = tbl.encode()
        assert m_bytes == jk04c_stock[m_addr : m_addr + tbl.map_byte_length]
        assert x_bytes == jk04c_stock[x_addr : x_addr + 32]

    # Verify known Auto vs Manual 2->3 torque-cut asymmetry and 0x0002C3A0 ceiling-bin selection
    # (including 0x7FFF row and 0xFFFF column sentinel bins without interpolation).
    _a_m, _a_x, up_auto_23 = tc_maps[("up_auto", 1)]
    _m_m, _m_x, up_man_23 = tc_maps[("up_manual", 1)]
    _a45_m, _a45_x, up_auto_45 = tc_maps[("up_auto", 3)]
    assert up_auto_23.evaluate_q8(5000, 2600) == 205
    assert up_man_23.evaluate_q8(5000, 2600) == 167
    assert up_auto_23.evaluate_pct(5000, 260.0) == pytest.approx(205 * 100.0 / 256.0, abs=0.01)
    assert up_man_23.evaluate_pct(5000, 260.0) == pytest.approx(167 * 100.0 / 256.0, abs=0.01)
    assert up_auto_23.evaluate_q8(5000, 3500) == 167  # 0x7FFF sentinel row
    assert up_auto_45.evaluate_q8(5600, 3500) == 154  # 0x7FFF sentinel row
    assert up_auto_45.evaluate_q8(6500, 1050) == 58  # 0xFFFF sentinel column

    # Sentinel validation rejects non-roundtrippable torque-cut tables.
    bad_rpm = bc.TorqueCutMap2D(rpm_axis=(*up_auto_23.rpm_axis[:-1], 6000), rows=up_auto_23.rows)
    with pytest.raises(ValueError, match="0xFFFF sentinel"):
        bad_rpm.encode()
    bad_final_row = bc.TorqueCutMap2D(
        rpm_axis=up_auto_23.rpm_axis,
        rows=(*up_auto_23.rows[:-1], bc.TorqueCutRow(3000, up_auto_23.rows[-1].cut_q8)),
    )
    with pytest.raises(ValueError, match="0x7FFF sentinel"):
        bad_final_row.encode()
    early_sentinel = bc.TorqueCutMap2D(
        rpm_axis=up_auto_23.rpm_axis,
        rows=(bc.TorqueCutRow(0x7FFF, up_auto_23.rows[0].cut_q8), *up_auto_23.rows[1:]),
    )
    with pytest.raises(ValueError, match="premature 0x7FFF"):
        early_sentinel.encode()

    # 2. All 7 ASC Desc2D maps + both inline TCC slip-target maps (map2d_u16).
    for desc_addr in bc.ASC_DESC2D_ADDRS.values():
        desc = bc.decode_desc2d_u16(jk04c_stock, desc_addr)
        assert desc.encode_descriptor() == jk04c_stock[desc_addr : desc_addr + 16]
        assert desc.encode_x_axis() == jk04c_stock[desc.px : desc.px + len(desc.x_axis) * 2]
        assert desc.encode_y_axis() == jk04c_stock[desc.py : desc.py + len(desc.y_axis) * 2]
        assert (
            desc.encode_z()
            == jk04c_stock[desc.pz : desc.pz + len(desc.x_axis) * len(desc.y_axis) * 2]
        )
    hypot = bc.decode_desc2d_u16(jk04c_stock, bc.ASC_DESC2D_ADDRS["hypot"])
    assert hypot.evaluate(96, 128) == pytest.approx(160.0, abs=1.0)  # 3-4-5 triangle (3, 4 -> 5)

    for slip_addr in (bc.TCC_SLIP_TARGET_DRIVE_ADDR, bc.TCC_SLIP_TARGET_COAST_ADDR):
        slip_map = bc.decode_inline_tcc_slip_map2d(jk04c_stock, slip_addr)
        assert slip_map.encode() == jk04c_stock[slip_addr : slip_addr + bc.TCC_SLIP_TARGET_BYTES]
        assert slip_map.evaluate_drive_rpm(1500, 11) == 20
        assert slip_map.evaluate_drive_rpm(1500, 12) == 30  # 0x00037A48 ceiling-bin step
        assert slip_map.evaluate_drive_rpm(1500, 26) == 70
        assert all(val == 70 for val in slip_map.coast_rpm)

    bad_tcc_x = bc.InlineTccSlipMap2D(
        x_axis=(*slip_map.x_axis[:-1], 5000),
        y_axis=slip_map.y_axis,
        drive_rpm=slip_map.drive_rpm,
        coast_rpm=slip_map.coast_rpm,
    )
    with pytest.raises(ValueError, match="0xFFFF sentinel"):
        bad_tcc_x.encode()
    bad_tcc_y = bc.InlineTccSlipMap2D(
        x_axis=slip_map.x_axis,
        y_axis=(*slip_map.y_axis[:-1], 200),
        drive_rpm=slip_map.drive_rpm,
        coast_rpm=slip_map.coast_rpm,
    )
    with pytest.raises(ValueError, match="0xFF sentinel"):
        bad_tcc_y.encode()

    # 3. All 6 u16[56][9] shift phase matrices.
    for mat_addr in bc.SHIFT_PHASE_MATRIX_ADDRS.values():
        mat = bc.decode_shift_phase_matrix(jk04c_stock, mat_addr)
        assert mat.encode() == jk04c_stock[mat_addr : mat_addr + bc.SHIFT_PHASE_MATRIX_BYTES]
        assert (
            mat.encode_torque_axis()
            == jk04c_stock[bc.SHIFT_PHASE_TORQUE_AXIS_ADDR : bc.SHIFT_PHASE_TORQUE_AXIS_ADDR + 16]
        )
        assert len(mat.phase_durations_ms(0, 0)) == 8
        assert mat.phase_ratio(0, 0) >= 0.0

    # 4. 5-clutch geometry table (M+0x1CE0 @ 0x056C14) and 0x00028D0C physics conversion.
    cg = bc.decode_clutch_geometry(jk04c_stock)
    assert (
        cg.encode()
        == jk04c_stock[bc.CLUTCH_GEOMETRY_ADDR : bc.CLUTCH_GEOMETRY_ADDR + bc.CLUTCH_GEOMETRY_BYTES]
    )
    assert [c.gain_nm_per_bar for c in cg.clutches] == [19.8, 47.5, 21.4, 52.1, 10.8]
    assert [c.spring_kpa for c in cg.clutches] == [252.0, 104.0, 121.0, 127.0, 150.0]
    # D/C(4-5): T=100 Nm (1000 * 0.1 Nm) -> (1000*1000)//198 + 2520 = 5050 + 2520 = 7570 = 757.0 kPa
    assert cg.clutches[0].torque_to_pressure_kpa(100.0) == pytest.approx(757.0)
    # Huge torque clamps at 1372.0 kPa ceiling (ROM 0x0536F8).
    assert cg.clutches[0].torque_to_pressure_kpa(500.0) == pytest.approx(1372.0)

    # Signed int16 oncoming/offgoing offsets roundtrip via ">HHhh" and subtract pressure accurately.
    neg_entry = bc.ClutchGeometryEntry(
        name=cg.clutches[0].name,
        gain_0p1nm_per_bar=cg.clutches[0].gain_0p1nm_per_bar,
        spring_0p1kpa=cg.clutches[0].spring_0p1kpa,
        oncoming_offset_0p1kpa=-50,
        offgoing_offset_0p1kpa=-120,
    )
    neg_tbl = bc.ClutchGeometryTable(clutches=(neg_entry, *cg.clutches[1:]))
    decoded_neg = bc.decode_clutch_geometry(neg_tbl.encode(), 0)
    assert decoded_neg == neg_tbl
    assert decoded_neg.clutches[0].torque_to_pressure_0p1kpa(1000, role="oncoming") == 7520
    assert decoded_neg.clutches[0].torque_to_pressure_0p1kpa(1000, role="offgoing") == 7450


def test_pointer_cubes_cow_free_flash_allocator_and_guards(jk04c_stock: bytes) -> None:
    all_cubes = bc.decode_all_jk04c_cubes(jk04c_stock)
    assert set(all_cubes) == set(bc.JK04C_CUBE_SPECS)
    for cube in all_cubes.values():
        assert (
            cube.encode()
            == jk04c_stock[cube.spec.address : cube.spec.address + cube.spec.byte_length]
        )

    # Cube #4 8-vs-9 mode stride anomaly guard rejects mode 8 loudly.
    cube4 = all_cubes["cube4_tcc_flex_b"]
    assert cube4.spec.has_stride_anomaly is True
    with pytest.raises(IndexError, match="stride anomaly"):
        cube4.get_pointer(8, 0, 0, 0)

    # Copy-on-write allocation into 4,816 B erased 0xFF region (0x06ED1C..0x06FFEB)
    # never mutates shared curves referenced by other cube slots.
    buf = bytearray(jk04c_stock)
    alloc = bc.FreeFlashAllocator.from_rom(buf)
    assert alloc.remaining_bytes == bc.FREE_FLASH_SIZE == 4816

    # Pick a curve shared across multiple cube slots (e.g. Manual Permit shares with Cube #1 M4).
    shared_coord = (0, 0, 0, 1)
    orig_ptr = all_cubes["manual_permit"].get_pointer(*shared_coord)
    orig_refs = bc.find_global_curve_references(buf, orig_ptr)
    assert len(orig_refs) > 1  # shared curve -> must COW-allocate even for same-length edit
    orig_curve, orig_end = bc.decode_q4_u8_curve(buf, orig_ptr)

    # Same-length replacement on a shared slot MUST still COW-allocate so other refs stay intact.
    same_len_pts = [(p.x, min(255, p.y + 1)) for p in orig_curve.points]
    same_len_curve = bc.Q4U8Curve.from_xy(same_len_pts)
    assert same_len_curve.byte_length == orig_end - orig_ptr
    cow_shared_addr = bc.update_cube_curve_cow(
        buf,
        cube_name="manual_permit",
        slots=[shared_coord],
        curve=same_len_curve,
        allocator=alloc,
    )
    assert cow_shared_addr == bc.FREE_FLASH_START
    assert buf[orig_ptr:orig_end] == orig_curve.encode()  # original shared curve untouched
    for other_cube, other_coord in orig_refs:
        if (other_cube, other_coord) != ("manual_permit", shared_coord):
            assert bc.decode_pointer_cube(buf, other_cube).get_pointer(*other_coord) == orig_ptr

    # Updating a Pool 1 curve even when unique across cubes MUST still COW-allocate so
    # stock Pool 1/Pool 2 curves (potentially referenced from COBB0202) remain read-only.
    pool_unique_coord = (0, 0, 3, 1)
    orig_g4_ptr = all_cubes["cube2_tcc_full"].get_pointer(*pool_unique_coord)
    orig_g4_curve, orig_g4_end = bc.decode_q4_u8_curve(buf, orig_g4_ptr)
    assert len(bc.find_global_curve_references(buf, orig_g4_ptr)) == 1
    same_len_pool_edit = bc.Q4U8Curve.from_xy(
        [(p.x, min(255, p.y + 1)) for p in orig_g4_curve.points]
    )
    assert same_len_pool_edit.byte_length == orig_g4_end - orig_g4_ptr
    pool_cow_addr = bc.update_cube_curve_cow(
        buf,
        cube_name="cube2_tcc_full",
        slots=[pool_unique_coord],
        curve=same_len_pool_edit,
        allocator=alloc,
    )
    assert pool_cow_addr == bc.FREE_FLASH_START + same_len_curve.byte_length
    assert buf[orig_g4_ptr:orig_g4_end] == orig_g4_curve.encode()

    # Adding a longer custom G4 TCC Full Lock-Up curve also allocates from free flash.
    custom_g4_lock = bc.Q4U8Curve.from_xy([(0, 0), (43, 0), (44, 128), (60, 128), (61, 255)])
    new_addr = bc.update_cube_curve_cow(
        buf,
        cube_name="cube2_tcc_full",
        slots=[pool_unique_coord],
        curve=custom_g4_lock,
        allocator=alloc,
    )
    assert (
        new_addr
        == bc.FREE_FLASH_START + same_len_curve.byte_length + same_len_pool_edit.byte_length
    )
    assert (
        alloc.used_bytes
        == same_len_curve.byte_length + same_len_pool_edit.byte_length + custom_g4_lock.byte_length
    )
    assert bc.decode_pointer_cube(buf, "cube2_tcc_full").resolve_curve(buf, 0, 0, 3, 1) == (
        custom_g4_lock
    )

    # Updating the now-unique free-flash slot with same length reuses it in place (0 extra flash).
    used_before = alloc.used_bytes
    tweaked = bc.Q4U8Curve.from_xy([(0, 0), (45, 0), (46, 130), (62, 130), (63, 255)])
    reused_addr = bc.update_cube_curve_cow(
        buf,
        cube_name="cube2_tcc_full",
        slots=[pool_unique_coord],
        curve=tweaked,
        allocator=alloc,
    )
    assert reused_addr == new_addr
    assert alloc.used_bytes == used_before

    # Sequential allocator=None COW calls preserve 0xFF terminators (including y=255, slope=255).
    seq_buf = bytearray(jk04c_stock)
    c1 = bc.Q4U8Curve(
        points=(
            bc.Q4U8Point(x=10, y=50, slope_q4=16),
            bc.Q4U8Point(x=40, y=255, slope_q4=255),
        )
    )
    c2 = bc.Q4U8Curve.from_xy([(5, 10), (35, 200)])
    addr1 = bc.update_cube_curve_cow(
        seq_buf, cube_name="cube2_tcc_full", slots=[(0, 0, 3, 1)], curve=c1, allocator=None
    )
    addr2 = bc.update_cube_curve_cow(
        seq_buf, cube_name="manual_permit", slots=[(0, 0, 0, 1)], curve=c2, allocator=None
    )
    assert addr1 == bc.FREE_FLASH_START
    assert addr2 == bc.FREE_FLASH_START + c1.byte_length
    assert (
        bc.decode_pointer_cube(seq_buf, "cube2_tcc_full").resolve_curve(seq_buf, 0, 0, 3, 1) == c1
    )
    assert bc.decode_pointer_cube(seq_buf, "manual_permit").resolve_curve(seq_buf, 0, 0, 0, 1) == c2
    resumed = bc.FreeFlashAllocator.from_rom(seq_buf)
    assert resumed.cursor == bc.FREE_FLASH_START + c1.byte_length + c2.byte_length

    # End-to-end checksum recalculation after COW allocation produces a valid image.
    prov = BoschMpc555ChecksumProvider()
    final_img = prov.recalculate(buf)
    assert prov.verify(final_img).valid is True
    assert final_img[:0x10000] == jk04c_stock[:0x10000]

    # Fail-closed exhaustion and corruption checks (including stray byte near free-flash end).
    with pytest.raises(bc.FreeFlashExhaustedError):
        alloc.allocate(buf, b"\x01" * (alloc.remaining_bytes + 1))

    corrupt_buf = bytearray(jk04c_stock)
    fresh_alloc = bc.FreeFlashAllocator.from_rom(corrupt_buf)
    corrupt_buf[bc.FREE_FLASH_START + 5] = 0xAA
    with pytest.raises(bc.FreeFlashCorruptionError):
        fresh_alloc.allocate(corrupt_buf, b"\x01" * 16)

    tail_corrupt = bytearray(jk04c_stock)
    tail_corrupt[bc.FREE_FLASH_END - 10] = 0xAA
    with pytest.raises(bc.FreeFlashCorruptionError):
        bc.FreeFlashAllocator.from_rom(tail_corrupt)

    # Verify pointer encoding helper rejects out-of-DAC pointers.
    with pytest.raises(ValueError, match="outside DAC14933"):
        all_cubes["cube1_std_shift"].with_pointer((0, 0, 0, 0), 0x050000)

    # Verify Manual Permit (10 ptrs @ 0x06E45C) matches packed u32 pointers.
    mp = all_cubes["manual_permit"]
    assert mp.spec.slot_count == 10
    assert struct.unpack_from(">10I", jk04c_stock, 0x06E45C) == mp.pointers
