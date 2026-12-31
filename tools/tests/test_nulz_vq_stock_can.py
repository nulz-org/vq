"""Regression tests for stock Nissan CAN decoding in ``tools/nulz_vq_plugin``."""

from __future__ import annotations

import struct
import tomllib
from pathlib import Path

import pytest

from tools.nulz_vq_plugin import presets, protocols

ROOT = Path(__file__).resolve().parents[2]
STOCK_CAN_TOML = ROOT / "defs" / "telemetry" / "nissan-stock-can.toml"


def _load_stock_enum(frame_id: str, signal_key: str) -> dict[int, str]:
    doc = tomllib.loads(STOCK_CAN_TOML.read_text(encoding="utf-8"))
    frame = next(row for row in doc["stock_frames"] if row["id"] == frame_id)
    signal = next(row for row in frame["signals"] if row["key"] == signal_key)
    return {int(code): str(label) for code, label in signal["codec"]["values"].items()}


def _pack_12bit_pair(first: int, second: int) -> bytes:
    word_a = first & 0xFFF
    word_b = second & 0xFFF
    return bytes(
        (
            (word_a >> 4) & 0xFF,
            ((word_a & 0x0F) << 4) | ((word_b >> 8) & 0x0F),
            word_b & 0xFF,
        )
    )


def test_vq_stock_can_ids_match_telemetry_def_stock_frames() -> None:
    decoder = protocols.VqCanFrameDecoder()
    assert decoder.telemetry_def is not None
    def_stock_ids = tuple(
        sorted(
            frame.can_id
            for frame in decoder.telemetry_def.frames
            if frame.group == "stock_bus" and frame.can_id is not None
        )
    )
    assert def_stock_ids == protocols.VQ_STOCK_CAN_IDS
    for can_id in (0x1A5, 0x1F9, 0x245, 0x2DE, 0x35D, 0x560, 0x5C5):
        assert can_id in protocols.VQ_STOCK_CAN_IDS
        assert decoder.can_handle_frame(can_id)


def test_0x180_rpm_uses_raw_div_8_scale_matching_telemetry_model() -> None:
    # 700 RPM -> raw = 5600 (0x15E0), matching JK08A.can.md and JK78C (RPM = raw / 8 = raw * 0.125).
    payload = struct.pack(">H", 700 * 8) + bytes((0x33, 0x43, 0x2B, 0x40, 0x00, 0x40))
    decoded = protocols.decode_stock_nissan_frame(0x180, payload)
    assert decoded["rpm"] == 700.0
    assert decoded["stock_rpm"] == 700.0
    assert decoded["ecm_180_torque_ctrl_status"] == 2.0

    # Cross-check high RPM and invalid sentinel 0xFFFF.
    high = protocols.decode_stock_nissan_frame(0x180, struct.pack(">H", 7500 * 8) + bytes(6))
    assert high["rpm"] == 7500.0
    assert high["stock_rpm"] == 7500.0

    invalid = protocols.decode_stock_nissan_frame(0x180, b"\xff\xff\xff\xff\xff\x00\x00\x00")
    assert invalid["rpm"] is None
    assert invalid["stock_rpm"] is None
    assert invalid["can_actual_torque"] is None
    assert invalid["can_request"] is None

    # End-to-end via VqCanFrameDecoder (the studio plugin entry point).
    decoder = protocols.VqCanFrameDecoder()
    frame_out = decoder.decode_frame(0x180, payload)
    assert frame_out is not None
    assert frame_out["rpm"] == 700.0
    assert frame_out["stock_rpm"] == 700.0

    # Channel descriptions must not reference the legacy bogus 3.125 factor.
    for key in ("rpm", "stock_rpm"):
        assert "3.125" not in presets.VQ_CHANNEL_DESCRIPTIONS[key]
        assert "0.125" in presets.VQ_CHANNEL_DESCRIPTIONS[key]


def test_0x239_ascd_and_0x421_selector_mask_lamp_bits_independently() -> None:
    ascd_codes = _load_stock_enum("stock_0x239_ascd_button", "ascd_button")
    prnd_codes = _load_stock_enum("stock_0x421_selector", "gear")

    # 0x239 byte 3 carries the one-hot steering-switch code (JK08A.can.md).
    for code, expected in ascd_codes.items():
        frame = bytes((0x00, 0x00, 0x00, code, 0x00))
        assert protocols.decode_stock_nissan_frame(0x239, frame) == {"ascd_button": expected}

    # Short <4 byte 0x239 frames must not misread byte 0.
    assert protocols.decode_stock_nissan_frame(0x239, bytes((0x08,))) == {}

    # 0x421 B0[7:3] decodes the 5-bit selector without losing gear state when B0[2:0] lamps fire.
    for code, expected in prnd_codes.items():
        for lamp_bits in (0x00, 0x01, 0x02, 0x04, 0x07):
            decoded = protocols.decode_stock_nissan_frame(
                0x421, bytes(((code << 3) | lamp_bits, 0x00))
            )
            assert decoded == {
                "gear": expected,
                "at_check_lamp": float((lamp_bits >> 2) & 1),
                "atf_warn_lamp": float((lamp_bits >> 1) & 1),
                "od_off_lamp": float(lamp_bits & 1),
            }

    # Critical regression cases: P (0x08) + AT CHECK = 0x0C, D (0x20) + AT CHECK = 0x24.
    assert protocols.decode_stock_nissan_frame(0x421, bytes((0x0C, 0x00))) == {
        "gear": "P",
        "at_check_lamp": 1.0,
        "atf_warn_lamp": 0.0,
        "od_off_lamp": 0.0,
    }
    assert protocols.decode_stock_nissan_frame(0x421, bytes((0x24, 0x00))) == {
        "gear": "D",
        "at_check_lamp": 1.0,
        "atf_warn_lamp": 0.0,
        "od_off_lamp": 0.0,
    }
    assert protocols.decode_stock_nissan_frame(0x421, bytes((0xFF,))) == {
        "gear": "0x1F",
        "at_check_lamp": 1.0,
        "atf_warn_lamp": 1.0,
        "od_off_lamp": 1.0,
    }


def test_12bit_torque_words_scale_to_nm_and_handle_sentinels() -> None:
    # 0.5 Nm/LSB, offset -400.0 Nm: 800 -> 0.0 Nm, 720 -> -40.0 Nm, 1300 -> +250.0 Nm.
    d160 = protocols.decode_stock_nissan_frame(0x160, _pack_12bit_pair(1300, 720))
    assert d160["can_limited_request"] == pytest.approx(250.0)
    assert d160["can_parallel_torque"] == pytest.approx(-40.0)

    d174 = protocols.decode_stock_nissan_frame(
        0x174, _pack_12bit_pair(800, 1820) + bytes((0x33, 0x65, 0x80))
    )
    assert d174["tcm_word_a"] == pytest.approx(0.0)
    assert d174["tcm_word_b"] == pytest.approx(510.0)

    d180 = protocols.decode_stock_nissan_frame(
        0x180, struct.pack(">H", 2000 * 8) + _pack_12bit_pair(1252, 820) + bytes(3)
    )
    assert d180["can_actual_torque"] == pytest.approx(226.0)
    assert d180["can_request"] == pytest.approx(10.0)

    # 0xFFE (4094) is inactive only on tcm_word_a (0x174 Word A) and is the 1647.0 Nm
    # upper clamp on the other five words; 0xFFF (4095) is invalid across all six words.
    for can_id, prefix, keys, ffe_invalid_first in (
        (0x160, b"", ("can_limited_request", "can_parallel_torque"), False),
        (0x174, b"", ("tcm_word_a", "tcm_word_b"), True),
        (0x180, b"\x10\x00", ("can_actual_torque", "can_request"), False),
    ):
        pad = b"\x33" if can_id == 0x174 else b""
        both_ffe = protocols.decode_stock_nissan_frame(
            can_id, prefix + _pack_12bit_pair(0xFFE, 0xFFE) + pad
        )
        if ffe_invalid_first:
            assert both_ffe[keys[0]] is None
        else:
            assert both_ffe[keys[0]] == pytest.approx(1647.0)
        assert both_ffe[keys[1]] == pytest.approx(1647.0)

        both_fff = protocols.decode_stock_nissan_frame(
            can_id, prefix + _pack_12bit_pair(0xFFF, 0xFFF) + pad
        )
        assert both_fff[keys[0]] is None
        assert both_fff[keys[1]] is None

    decoder = protocols.VqCanFrameDecoder()
    assert decoder.telemetry_def is not None
    by_key = {ch.key: ch for ch in decoder.telemetry_def.all_channel_defs()}
    for key in (
        "can_limited_request",
        "can_parallel_torque",
        "tcm_word_a",
        "tcm_word_b",
        "can_actual_torque",
        "can_request",
    ):
        assert by_key[key].unit == "Nm"
        assert by_key[key].digits == 1


def test_0x160_b3_to_b6_dual_app_and_flags() -> None:
    # Primary APP = 400 (50.0%), redundant complement = 1023 - 400 = 623 (50.0%).
    prim = 400
    comp = 1023 - prim
    b3 = (prim >> 2) & 0xFF
    b4 = ((prim & 0x03) << 6) | 0x20 | 0x10 | 0x08 | 0x02  # WOT + fault + closed + b4_status=2
    b5 = (comp >> 2) & 0xFF
    b6 = ((comp & 0x03) << 6) | 0x10 | 0x0A  # torque_cut_enable + b6_status=0xA
    payload = _pack_12bit_pair(800, 800) + bytes((b3, b4, b5, b6))

    decoded = protocols.decode_stock_nissan_frame(0x160, payload)
    assert decoded["app_160_pct"] == pytest.approx(50.0)
    assert decoded["app_160_redundant_pct"] == pytest.approx(50.0)
    assert decoded["wot_160"] == 1.0
    assert decoded["app_fault_160"] == 1.0
    assert decoded["closed_throttle_160"] == 1.0
    assert decoded["app_160_status_b4"] == 2.0
    assert decoded["torque_cut_enable_160"] == 1.0
    assert decoded["ecm_160_status_b6"] == 10.0

    # Short 3-byte frame omits B3..B6 signals cleanly.
    short = protocols.decode_stock_nissan_frame(0x160, _pack_12bit_pair(800, 800))
    assert "app_160_pct" not in short
    assert "app_160_redundant_pct" not in short


def test_0x174_full_gear_states_alive_drive_load_and_0x176_rpm_units() -> None:
    # 0x174: numeric tcm_gear/tcm_target_gear stay backward-compatible (valid_range = [1, 7]),
    # while tcm_gear_state / tcm_target_gear_state expose 9=R, 10=P/N, 15=PNP_FAULT.
    for nibble, expected_state, expected_num in (
        (1, "1", 1.0),
        (5, "5", 5.0),
        (9, "R", None),
        (10, "P/N", None),
        (15, "PNP_FAULT", None),
    ):
        b3 = (nibble << 4) | nibble
        frame = _pack_12bit_pair(0xFFE, 1000) + bytes((b3, (3 << 5) | 0x0B, 0x80))
        decoded = protocols.decode_stock_nissan_frame(0x174, frame)
        assert decoded["tcm_gear"] == expected_num
        assert decoded["tcm_target_gear"] == expected_num
        assert decoded["tcm_gear_state"] == expected_state
        assert decoded["tcm_target_gear_state"] == expected_state
        assert decoded["tcm_status"] == 3.0
        assert decoded["tcm_174_alive"] == 11.0
        assert decoded["tcm_drive_load"] == 2.0

    # 0x176: RPM units + B6[3:0] alive counter (with 4-byte short frames still supported).
    d176 = protocols.decode_stock_nissan_frame(0x176, struct.pack(">HHHB", 2500, 3000, 0, 0x0D))
    assert d176["tcm_output_speed"] == 2500.0
    assert d176["tcm_turbine_speed"] == 3000.0
    assert d176["tcm_176_alive"] == 13.0
    assert d176["tcm_speed_ratio"] == pytest.approx(2500.0 / 3000.0)

    short176 = protocols.decode_stock_nissan_frame(0x176, struct.pack(">HH", 1200, 2400))
    assert "tcm_176_alive" not in short176

    decoder = protocols.VqCanFrameDecoder()
    assert decoder.telemetry_def is not None
    by_key = {ch.key: ch for ch in decoder.telemetry_def.all_channel_defs()}
    assert by_key["tcm_output_speed"].unit == "RPM"
    assert by_key["tcm_turbine_speed"].unit == "RPM"
    assert "gear_current" in by_key["tcm_gear"].semantics
    assert "gear_target" in by_key["tcm_target_gear"].semantics


def test_0x354_vdc_brake_abs_and_0x35d_bcm_brake_sources() -> None:
    # 0x354 keeps brake_switch on B6[4] (0x10) and adds abs_active on B6[6] (0x40).
    for b6, exp_brake, exp_abs in (
        (0x00, 0.0, 0.0),
        (0x10, 1.0, 0.0),
        (0x40, 0.0, 1.0),
        (0x50, 1.0, 1.0),
    ):
        decoded = protocols.decode_stock_nissan_frame(0x354, bytes((0, 0, 0, 0, 0, 0x03, b6)))
        assert decoded["vdc_status_raw"] == 3.0
        assert decoded["brake_switch"] == exp_brake
        assert decoded["abs_active"] == exp_abs

    # 0x35D B4[5:4] != 0 is the brake input consumed by JK04C TCM; unrelated bits do not trigger it.
    for b4, expected in (
        (0x00, 0.0),
        (0xCF, 0.0),
        (0x10, 1.0),
        (0x20, 1.0),
        (0x30, 1.0),
    ):
        decoded = protocols.decode_stock_nissan_frame(0x35D, bytes((0, 0, 0, 0, b4)))
        assert decoded == {"bcm_brake_switch": expected}

    # brake_switch semantic stays canonically bound to 0x354 brake_switch.
    decoder = protocols.VqCanFrameDecoder()
    assert decoder.telemetry_def is not None
    assert decoder.telemetry_def.channel_lookup().key_for_semantic("brake_switch") == "brake_switch"


def test_0x560_0x182_0x2de_0x245_0x1f9_0x1a5_and_0x2a0_center() -> None:
    # 0x560: ATF temp (raw - 40 degC) + 12-tag CALID/CVN/MIL mux.
    for tag, label in (
        (0x10, "CALID_0"),
        (0x15, "CALID_5"),
        (0x16, "CVN_0"),
        (0x17, "CVN_1"),
        (0x40, "MIL_0"),
        (0x43, "MIL_3"),
        (0x99, "0x99"),
    ):
        d560 = protocols.decode_stock_nissan_frame(0x560, bytes((125, tag, 0x52)))
        assert d560 == {
            "atf_temp_c": 85.0,
            "tcm_diag_mux_tag": label,
            "tcm_diag_mux_data": 0x52,
        }

    # 0x182: B1[7] engine running, B4 throttle monitor, B5[4] shift/TCC inhibit, B6[5] cold gate.
    d182 = protocols.decode_stock_nissan_frame(0x182, bytes((0, 0x80, 0, 0, 144, 0x10, 0x20)))
    assert d182 == {
        "ecm_182_engine_running": 1.0,
        "throttle_monitor_182": 144.0,
        "ecm_182_shift_tcc_inhibit": 1.0,
        "cold_fast_idle_garage_gate": 1.0,
    }

    # 0x2DE: verify each of the 9 switch bits independently.
    switch_bits = (
        ("manual_mode_sw", 0, 0x01),
        ("non_manual_mode_sw", 0, 0x02),
        ("lever_upshift_sw", 0, 0x04),
        ("lever_downshift_sw", 0, 0x08),
        ("paddle_upshift_sw", 0, 0x10),
        ("paddle_downshift_sw", 0, 0x20),
        ("powershift_sw", 1, 0x04),
        ("od_cancel_sw", 1, 0x20),
        ("first_pos_sw", 1, 0x40),
    )
    for key, byte_idx, mask in switch_bits:
        buf = bytearray(2)
        buf[byte_idx] = mask
        d2de = protocols.decode_stock_nissan_frame(0x2DE, bytes(buf))
        assert d2de[key] == 1.0
        for other_key, _, _ in switch_bits:
            if other_key != key:
                assert d2de[other_key] == 0.0

    # 0x245: B3[4:3] != 3 -> TCS gear-keep, B3[1] & B5[6] VDC/TCS active, B5[2..1] TCS signals.
    d245_idle = protocols.decode_stock_nissan_frame(0x245, bytes((0, 0, 0, 0x18, 0, 0x00)))
    assert d245_idle == {
        "tcs_gear_keep": 0.0,
        "vdc_tcs_active_b3": 0.0,
        "vdc_tcs_active_b5": 0.0,
        "tcs_signal_2": 0.0,
        "tcs_signal_1": 0.0,
    }
    d245_active = protocols.decode_stock_nissan_frame(0x245, bytes((0, 0, 0, 0x0A, 0, 0x46)))
    assert d245_active == {
        "tcs_gear_keep": 1.0,
        "vdc_tcs_active_b3": 1.0,
        "vdc_tcs_active_b5": 1.0,
        "tcs_signal_2": 1.0,
        "tcs_signal_1": 1.0,
    }

    # 0x1F9: B0[3] ECM status bit.
    assert protocols.decode_stock_nissan_frame(0x1F9, bytes((0x08,))) == {"ecm_1f9_status": 1.0}
    assert protocols.decode_stock_nissan_frame(0x1F9, bytes((0xF7,))) == {"ecm_1f9_status": 0.0}

    # 0x1A5: B2 live AWD clutch command (u8 raw) + B3[5:4] == 3 ATTESA E-TS snow-lock mode.
    for b2, b3, exp_snow in (
        (0x00, 0x00, 0.0),
        (0x12, 0x10, 0.0),
        (0x24, 0x20, 0.0),
        (0x24, 0x30, 1.0),
        (0xFF, 0xCF, 0.0),
    ):
        assert protocols.decode_stock_nissan_frame(0x1A5, bytes((0, 0, b2, b3, 0))) == {
            "awd_clutch_cmd_raw": float(b2),
            "attesa_snow_lock": exp_snow,
        }
    assert protocols.decode_stock_nissan_frame(0x1A5, bytes((0, 0, 0x10))) == {}

    # 0x2A0: 0x7FFF zero-point (not 0x8000).
    d2a0_zero = protocols.decode_stock_nissan_frame(0x2A0, struct.pack(">BHH", 0, 0x7FFF, 0x7FFF))
    assert d2a0_zero["lateral_g"] == pytest.approx(0.0, abs=1e-9)
    assert d2a0_zero["yaw_rate_deg_s"] == pytest.approx(0.0, abs=1e-9)
    d2a0_plus1 = protocols.decode_stock_nissan_frame(0x2A0, struct.pack(">BHH", 0, 0x8000, 0x8000))
    assert d2a0_plus1["lateral_g"] == pytest.approx(-0.005, abs=1e-9)
    assert d2a0_plus1["yaw_rate_deg_s"] == pytest.approx(-0.20, abs=1e-9)


def test_0x284_0x285_wheel_speed_polarity_scale_and_sentinels() -> None:
    # Right turn per Nissan 0x002 convention: inner right wheels (bytes 0..1) < outer left (2..3).
    d284 = protocols.decode_stock_nissan_frame(0x284, struct.pack(">HHH", 9500, 9900, 5000))
    assert d284["wheel_speed_fr_kmh"] == pytest.approx(9500 * 0.00512)
    assert d284["wheel_speed_fl_kmh"] == pytest.approx(9900 * 0.00512)
    assert d284["wheel_speed_fr_kmh"] < d284["wheel_speed_fl_kmh"]
    assert d284["vehicle_speed_284_kmh"] == pytest.approx(50.0)

    d285 = protocols.decode_stock_nissan_frame(0x285, struct.pack(">HH", 9400, 9800))
    assert d285["wheel_speed_rr_kmh"] == pytest.approx(9400 * 0.00512)
    assert d285["wheel_speed_rl_kmh"] == pytest.approx(9800 * 0.00512)
    assert d285["wheel_speed_rr_kmh"] < d285["wheel_speed_rl_kmh"]

    # Straight-line calibration check: 0.00512 (= 1/195.3125) stays within < 0.5% of v284
    # across observed road ratios (mean 195.54..195.61, OLS slope 195.02..195.25).
    for obs_ratio in (195.02, 195.25, 195.54, 195.58, 195.61):
        assert abs(obs_ratio * 0.00512 - 1.0) < 0.005

    # Invalid sentinel 0xFFFF decodes to None; short frames return {}.
    inv284 = protocols.decode_stock_nissan_frame(0x284, struct.pack(">HHH", 0xFFFF, 0xFFFF, 0xFFFF))
    assert inv284 == {
        "wheel_speed_fr_kmh": None,
        "wheel_speed_fl_kmh": None,
        "vehicle_speed_284_kmh": None,
    }
    inv285 = protocols.decode_stock_nissan_frame(0x285, struct.pack(">HH", 0xFFFF, 0xFFFF))
    assert inv285 == {"wheel_speed_rr_kmh": None, "wheel_speed_rl_kmh": None}
    assert protocols.decode_stock_nissan_frame(0x284, b"\x00\x01\x00\x02") == {}
    assert protocols.decode_stock_nissan_frame(0x285, b"\x00\x01") == {}

    # Descriptions reflect updated factor and byte offsets (never legacy u16 / 200).
    for key in (
        "wheel_speed_fr_kmh",
        "wheel_speed_fl_kmh",
        "wheel_speed_rr_kmh",
        "wheel_speed_rl_kmh",
    ):
        assert "u16 / 200" not in presets.VQ_CHANNEL_DESCRIPTIONS[key]
        assert "0.00512" in presets.VQ_CHANNEL_DESCRIPTIONS[key]


def test_0x5c5_combination_meter_parking_brake_and_odometer() -> None:
    # Vehicle capture evidence: 0x44 ON / 0x40 OFF on byte 0 bit 2 (0x04);
    # bytes 1..3 u24be odometer (1 km/LSB; 0x04003F -> 0x040045 = +6 km).
    on_frame = bytes((0x44, 0x04, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x00))
    off_frame = bytes((0x40, 0x04, 0x00, 0x45, 0x00, 0x00, 0x00, 0x00))
    dec_on = protocols.decode_stock_nissan_frame(0x5C5, on_frame)
    dec_off = protocols.decode_stock_nissan_frame(0x5C5, off_frame)
    assert dec_on == {"parking_brake": 1.0, "odometer_km": 262207.0}
    assert dec_off == {"parking_brake": 0.0, "odometer_km": 262213.0}
    assert dec_off["odometer_km"] - dec_on["odometer_km"] == 6.0

    # Unrelated byte 0 bits (e.g. 0x80) do not trigger parking_brake; 0xFFFFFF odometer is invalid.
    assert protocols.decode_stock_nissan_frame(0x5C5, bytes((0x80, 0xFF, 0xFF, 0xFF))) == {
        "parking_brake": 0.0,
        "odometer_km": None,
    }
    assert protocols.decode_stock_nissan_frame(0x5C5, bytes((0x04, 0x00, 0x00, 0x01))) == {
        "parking_brake": 1.0,
        "odometer_km": 1.0,
    }
    assert protocols.decode_stock_nissan_frame(0x5C5, bytes((0x44, 0x04, 0x00))) == {}

    decoder = protocols.VqCanFrameDecoder()
    assert decoder.telemetry_def is not None
    by_key = {ch.key: ch for ch in decoder.telemetry_def.all_channel_defs()}
    assert by_key["odometer_km"].unit == "km"
    assert by_key["odometer_km"].digits == 0
    assert by_key["parking_brake"].digits == 0
    assert by_key["awd_clutch_cmd_raw"].unit == "raw"
