"""Silicon-policy tests for semantic OEM group_enable BitwiseSwitch DTC emission."""

from __future__ import annotations

from typing import Any

import pytest
from romcore import rom as romkit

from tools.mapkit import dtc_group_enable

CAT_C2_LAYOUTS = frozenset(
    {
        "1bu4a",
        "1ek7a",
        "1me3b",
        "1mh2a",
        "1my2a",
        "1nk6a",
        "1pn5a",
        "1ww3b",
        "3wj0c",
        "6ga0b",
        "6gc0b",
        "6ge0c",
        "6gg0c",
        "6wa0b",
        "ey00e",
        "jl26b",
    }
)


def _index_bits_by_coord(
    switches: list[dict[str, Any]], base_addr: int
) -> dict[tuple[int, int], tuple[dict[str, Any], dict[str, Any]]]:
    out: dict[tuple[int, int], tuple[dict[str, Any], dict[str, Any]]] = {}
    for sw in switches:
        for bit in sw["bit"]:
            coord = (int(str(bit["address"]), 0) - base_addr, int(bit["position"]))
            assert coord not in out, f"duplicate coord {coord} across semantic DTC groups"
            out[coord] = (sw, bit)
    return out


def test_check_all_roms_passes_across_34_layouts_and_187_roms():
    layouts, roms, total_bits = dtc_group_enable.check_all_roms()
    assert layouts == 34
    assert roms >= 187
    assert total_bits > 10_000


def test_p1217_published_with_warning_and_all_ui_text_hygienic_on_every_layout():
    policy = dtc_group_enable.load_policy()
    titles = dtc_group_enable.load_ecm_dtc_titles()
    sem = dtc_group_enable.load_semantic_groups()
    for layout_id, lp in sorted(policy.layouts.items()):
        switches = dtc_group_enable.build_dtc_bitwise_switches(
            lp.rom,
            romkit.load(lp.rom),
            layout_id=layout_id,
            policy=policy,
            titles=titles,
            semantic_groups=sem,
        )
        by_coord = _index_bits_by_coord(switches, lp.group_enable_start)
        cool_sw, p1217_bit = by_coord[(0x01, 0)]
        assert cool_sw["name"] == "Cooling, Oil & Cold Start"
        assert p1217_bit["name"].startswith("P1217 - ")
        assert "CAUTION: disables overheat fuel-cut" in p1217_bit["name"]
        assert "WARNING:" in p1217_bit["description"]

        for sw in switches:
            for field in ("name", "description"):
                violations = dtc_group_enable.find_dtc_ui_hygiene_violations(sw[field])
                assert not violations, f"{layout_id} {sw['name']} {field}: {violations}"
            for bit in sw["bit"]:
                for field in ("name", "description"):
                    violations = dtc_group_enable.find_dtc_ui_hygiene_violations(bit[field])
                    assert not violations, f"{layout_id} {bit['name']} {field}: {violations}"


def test_warn_code_mismatch_fails_closed():
    policy = dtc_group_enable.load_policy()
    titles = dtc_group_enable.load_ecm_dtc_titles()
    sem = dtc_group_enable.load_semantic_groups()
    lp = policy.layouts["7mfk"]
    with pytest.raises(dtc_group_enable.DtcGroupEnableError, match="expected P1217, found P0420"):
        dtc_group_enable._build_bit_entry(
            "JK08A",
            0,
            0x01,
            0,
            "P0420",
            lp=lp,
            pol=policy,
            ecm_titles=titles,
            sem=sem,
            code_counts={"P0420": 1},
            master_notes_map={},
        )


def test_category_b_untested_and_unlisted_bits_excluded_with_master_guidance():
    pol = dtc_group_enable.load_policy()

    # JK08A (7mfk): P0301..P0306 byte +0x05 excluded; P0300 carries master guidance;
    # P0420 lives in Catalyst & Rear O2 Sensors with rear-O2 trim warning.
    jk_base = pol.layouts["7mfk"].group_enable_start
    jk08a = dtc_group_enable.build_dtc_bitwise_switches("JK08A", romkit.load("JK08A"))
    jk_by_coord = _index_bits_by_coord(jk08a, jk_base)
    for bpos in range(6):
        assert (0x05, bpos) not in jk_by_coord
    mis_sw, p0300_bit = jk_by_coord[(0x06, 7)]
    assert mis_sw["name"] == "Misfire & Ignition"
    assert "P0301" in p0300_bit["description"] and "P0306" in p0300_bit["description"]
    cat_sw, p0420_bit = jk_by_coord[(0x06, 6)]
    assert cat_sw["name"] == "Catalyst & Rear O2 Sensors"
    assert "CAUTION: disables rear-O2 A/F trim" in p0420_bit["name"]
    assert "WARNING:" in p0420_bit["description"]

    # 1EK7A (1ek7a): Cat C2 P0011/P0021 warned; unlisted group 0x26 bit 7 omitted; no phantom
    # +0x64 bit 3/4 master notes (those descriptors exist on 1pn5a, not 1ek7a).
    ek_base = pol.layouts["1ek7a"].group_enable_start
    ek7a = dtc_group_enable.build_dtc_bitwise_switches("1EK7A", romkit.load("1EK7A"))
    ek_by_coord = _index_bits_by_coord(ek7a, ek_base)
    for pos, code in ((3, "P0011"), (2, "P0021")):
        vtc_sw, bit = ek_by_coord[(0x37, pos)]
        assert vtc_sw["name"] == "Valve Timing (CVTC & VVEL)"
        assert bit["name"].startswith(f"{code} - ")
        assert "VVEL/LTFT shift" in bit["name"]
    assert (0x26, 7) not in ek_by_coord
    assert (0x26, 4) not in ek_by_coord
    ecm_sw, p0605_cvn = ek_by_coord[(0x25, 7)]
    assert ecm_sw["name"] == "ECM Internal, Power & Battery"
    assert "NOTE: secondary checksum flag remains active" in p0605_cvn["name"]
    assert "NOTE:" in p0605_cvn["description"]
    _maf_sw, p0101_ek = ek_by_coord[(0x64, 6)]
    assert "Master control" not in p0101_ek["description"]

    # 1PN5A (1pn5a): group 0x64 bit 4/3 excluded and documented on master bits 6/5.
    pn_base = pol.layouts["1pn5a"].group_enable_start
    pn5a = dtc_group_enable.build_dtc_bitwise_switches("1PN5A", romkit.load("1PN5A"))
    pn_by_coord = _index_bits_by_coord(pn5a, pn_base)
    assert (0x64, 4) not in pn_by_coord and (0x64, 3) not in pn_by_coord
    _maf_sw1, p0101_pn = pn_by_coord[(0x64, 6)]
    _maf_sw2, p010b_pn = pn_by_coord[(0x64, 5)]
    assert "Master control for P0101" in p0101_pn["description"]
    assert "Master control for P010B" in p010b_pn["description"]

    # 6GG0C (6gg0c): typed extra_excluded_bits hide P0524 (0x55 bit 7/6) and P1421 (0x46 bit 0)
    # and document the exclusions in the Cooling, Oil & Cold Start group description.
    gg_base = pol.layouts["6gg0c"].group_enable_start
    gg0c = dtc_group_enable.build_dtc_bitwise_switches("6GG0C", romkit.load("6GG0C"))
    gg_by_coord = _index_bits_by_coord(gg0c, gg_base)
    assert (0x55, 7) not in gg_by_coord and (0x55, 6) not in gg_by_coord
    assert (0x46, 0) not in gg_by_coord
    cool_gg = next(sw for sw in gg0c if sw["name"] == "Cooling, Oil & Cold Start")
    assert "Excluded on this calibration (P0524)" in cool_gg["description"]
    assert "Excluded on this calibration (P1421)" in cool_gg["description"]


def test_cat_c2_warning_scoped_strictly_to_16_post_1nd_sh7059_layouts():
    policy = dtc_group_enable.load_policy()
    actual_c2 = {lid for lid, lp in policy.layouts.items() if lp.has_cat_c2_vvel_ltft}
    assert actual_c2 == CAT_C2_LAYOUTS
