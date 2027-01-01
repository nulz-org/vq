"""Tests for 34-layout silicon-verified stock calibrations and DBW mirrors."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from romcore import rom as romkit
from romcore import rom_defs_pack

from patches import rom_address_profiles
from tools.mapkit import build_rom_defs_sharding, stock_calibrations

ROOT = Path(__file__).resolve().parents[3]
ROM_DEFS_DIR = ROOT / "defs" / "rom-defs"


def test_stock_calibrations_registry_loads_and_enforces_tdf_a_split():
    reg = stock_calibrations.load_registry()
    assert len(reg.by_layout) == 34
    assert len(reg.tables) >= 125
    assert reg.divergent_tdf_a_layouts == frozenset(
        {"1nd", "1pn5a", "3wj0c", "6wa0b", "ey00e", "jl26b"}
    )

    mirrored = reg.by_id["dbw_target_drive_force_a_mirrored"]
    primary = reg.by_id["dbw_target_drive_force_a_primary_split"]
    validation = reg.by_id["dbw_target_drive_force_a_validation_split"]
    assert set(mirrored.addr) | set(primary.addr) == set(reg.by_layout)
    assert set(mirrored.addr).isdisjoint(reg.divergent_tdf_a_layouts)
    assert set(primary.addr) == reg.divergent_tdf_a_layouts
    assert set(validation.addr) == reg.divergent_tdf_a_layouts
    assert not primary.mirror_addr
    assert not validation.mirror_addr


def test_stock_calibrations_check_all_187_roms_passes():
    layouts, roms, tables, mirrors = stock_calibrations.check_all_roms()
    assert layouts == 34
    assert roms >= 187
    assert tables >= 125
    assert mirrors == 600


def test_stock_calibrations_fail_closed_on_span_overlap():
    img = romkit.load("JK08A")
    reg = stock_calibrations.load_registry()
    fan_addr = reg.by_id["cooling_fan_pwm_coolant_duty"].addr["7mfk"]
    with pytest.raises(stock_calibrations.StockCalibrationError, match="overlaps"):
        stock_calibrations.build_json_tables(
            "JK08A",
            img,
            existing_spans=[(fan_addr, fan_addr + 16, "Synthetic Conflict")],
            lt_ctx=None,
            next_id=lambda addr, name: f"0x{addr:05X}:{name}",
            layout_id="7mfk",
            strict_descriptions=True,
            registry=reg,
        )


@pytest.mark.parametrize(
    ("rom_id", "expect_tdf_mirrored", "expect_mode0_accel", "expect_per_cyl_misfire"),
    [
        ("JK08A", True, False, True),
        ("JK78C", True, False, True),
        ("1ND0A", False, False, True),
        ("1EK7A", True, True, True),
        ("6GG0C", True, True, False),
    ],
)
def test_representative_romdefs_expose_stock_calibrations_and_safe_mirrors(
    rom_id: str,
    expect_tdf_mirrored: bool,
    expect_mode0_accel: bool,
    expect_per_cyl_misfire: bool,
):
    pack = rom_defs_pack.load_resolved_pack(ROM_DEFS_DIR)
    by_name = {tbl["name"]: tbl for tbl in pack[rom_id]["tables"]}

    assert "Cooling Fan PWM Duty - Coolant" in by_name
    assert "Vehicle Speed Limit - Fuel Cut" in by_name
    assert "Vehicle Speed Limit - Fuel Restore" in by_name
    assert "Gear Ratio - 5-Gear Sync Table" in by_name
    assert not by_name["Gear Ratio - 5-Gear Sync Table"].get("mirrors")
    assert "Idle Target RPM - Upper" in by_name
    assert "Injector Latency - 14V Base Offset" in by_name
    assert "Knock Control - Sensor Gain #1" in by_name
    assert "Engine Speed Limit - Fuel Cut Delay" in by_name
    assert "Target Drive Force B" in by_name
    assert by_name["Target Drive Force B"].get("mirrors")

    if expect_tdf_mirrored:
        assert "Target Drive Force A" in by_name
        assert by_name["Target Drive Force A"].get("mirrors")
        assert "Target Drive Force A (Primary)" not in by_name
    else:
        assert "Target Drive Force A" not in by_name
        assert "Target Drive Force A (Primary)" in by_name
        assert "Target Drive Force A (Validation)" in by_name
        assert not by_name["Target Drive Force A (Primary)"].get("mirrors")
        assert not by_name["Target Drive Force A (Validation)"].get("mirrors")
        tdf_p = by_name["Target Drive Force A (Primary)"]
        tdf_v = by_name["Target Drive Force A (Validation)"]
        tdf_b = by_name["Target Drive Force B"]
        assert set(tdf_p["x_axis"].get("mirrors") or ()) == {tdf_v["x_axis"]["address"]}
        assert set(tdf_v["x_axis"].get("mirrors") or ()) == {tdf_p["x_axis"]["address"]}
        assert {tdf_p["x_axis"]["address"], *tdf_p["x_axis"]["mirrors"]} == {
            tdf_b["x_axis"]["address"],
            *tdf_b["x_axis"]["mirrors"],
        }
        assert {tdf_p["y_axis"]["address"], *tdf_p["y_axis"]["mirrors"]} == {
            tdf_b["y_axis"]["address"],
            *tdf_b["y_axis"]["mirrors"],
        }

    if expect_mode0_accel:
        assert "Accelerator Pedal Map - Mode 0 Fast" in by_name
        assert by_name["Accelerator Pedal Map - Mode 0 Fast"].get("mirrors")
    else:
        assert "Accelerator Pedal Map - Normal Fast" in by_name
        assert by_name["Accelerator Pedal Map - Normal Fast"].get("mirrors")

    assert ("Misfire Monitor - Per-Cylinder Count Threshold" in by_name) is expect_per_cyl_misfire


def _sample_rom_axis(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "kind": "rom",
        "name": "Accelerator Pedal Opening [%]",
        "storage_type": "uint16",
        "length": 16,
        "units": "%",
        "expression": "x/8",
        "to_raw": "x*8",
        "scale_conf": "code",
        "format": "0.0",
    }
    raw.update(overrides)
    return raw


def _sample_static_axis(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "kind": "static",
        "name": "Coolant Temperature Index (8-Point)",
        "labels": ["-40", "-20", "0", "20", "40", "60", "80", "100"],
    }
    raw.update(overrides)
    return raw


def test_parse_axis_accepts_valid_rom_and_static_channel_keys():
    unbound = stock_calibrations._parse_axis(_sample_rom_axis(), ctx="t.x", expected_len=16)
    assert unbound is not None
    assert unbound.channel_key is None

    bound_rom = stock_calibrations._parse_axis(
        _sample_rom_axis(channel_key="app_180_pct"), ctx="t.x", expected_len=16
    )
    assert bound_rom is not None
    assert bound_rom.channel_key == "app_180_pct"

    bound_silicon = stock_calibrations._parse_axis(
        _sample_rom_axis(scale_conf="silicon", channel_key="app_180_pct"),
        ctx="t.x",
        expected_len=16,
    )
    assert bound_silicon is not None
    assert bound_silicon.channel_key == "app_180_pct"

    bound_static = stock_calibrations._parse_axis(
        _sample_static_axis(units="degC", format="0.0", channel_key="coolant_551_c"),
        ctx="t.x",
        expected_len=8,
    )
    assert bound_static is not None
    assert bound_static.channel_key == "coolant_551_c"
    assert bound_static.units == "degC"
    assert bound_static.fmt == "0.0"

    descending = stock_calibrations._parse_axis(
        {
            "kind": "static",
            "name": "Descending Coolant",
            "labels": ["100", "50", "0"],
            "units": "degC",
            "channel_key": "coolant_551_c",
        },
        ctx="t.x",
        expected_len=3,
    )
    assert descending is not None
    assert descending.channel_key == "coolant_551_c"

    gear = stock_calibrations._parse_axis(
        {
            "kind": "static",
            "name": "Gear Index",
            "labels": ["1", "2", "3", "4", "5"],
            "channel_key": "tcm_gear",
        },
        ctx="t.x",
        expected_len=5,
    )
    assert gear is not None
    assert gear.channel_key == "tcm_gear"

    gear_with_unit = stock_calibrations._parse_axis(
        {
            "kind": "static",
            "name": "Gear Index",
            "labels": ["1", "2", "3", "4", "5"],
            "units": "gear",
            "channel_key": "tcm_gear",
        },
        ctx="t.x",
        expected_len=5,
    )
    assert gear_with_unit is not None
    assert gear_with_unit.channel_key == "tcm_gear"
    assert gear_with_unit.units == "gear"


@pytest.mark.parametrize(
    ("raw_axis", "expected_len", "match"),
    [
        (_sample_rom_axis(channel_key="no_such_channel"), 16, "unknown or non-numeric"),
        (_sample_rom_axis(channel_key="tcm_gear_state"), 16, "unknown or non-numeric"),
        (_sample_rom_axis(channel_key=""), 16, "invalid channel_key"),
        (_sample_rom_axis(channel_key="app 180"), 16, "invalid channel_key"),
        (_sample_rom_axis(channel_key=123), 16, "invalid channel_key"),
        (
            _sample_rom_axis(scale_conf="candidate", channel_key="app_180_pct"),
            16,
            "established scale_conf",
        ),
        (
            _sample_rom_axis(scale_conf="hardware", channel_key="app_180_pct"),
            16,
            "invalid axis scale_conf",
        ),
        (
            _sample_rom_axis(units="RPM", channel_key="app_180_pct"),
            16,
            "unit '%' != axis units 'RPM'",
        ),
        (
            _sample_rom_axis(units="Axis Count", channel_key="app_180_pct"),
            16,
            "raw-count axis units",
        ),
        (
            _sample_rom_axis(units="RPM", channel_key="tcm_gear"),
            16,
            "unitless channel_key 'tcm_gear' cannot bind dimensional",
        ),
        (
            _sample_rom_axis(channel_keys="app_180_pct"),
            16,
            "unknown rom axis fields",
        ),
        (
            _sample_static_axis(channel_key="coolant_551_c"),
            8,
            "requires explicit static axis units 'degC'",
        ),
        (
            _sample_static_axis(
                labels=["Band 1", "Band 2"], units="degC", channel_key="coolant_551_c"
            ),
            2,
            "numeric static labels",
        ),
        (
            _sample_static_axis(
                labels=["0", "40", "20", "60"], units="degC", channel_key="coolant_551_c"
            ),
            4,
            "strictly monotonic",
        ),
        (
            _sample_static_axis(labels=["20", "20"], units="degC", channel_key="coolant_551_c"),
            2,
            "strictly monotonic",
        ),
        (
            _sample_static_axis(labels=["20"], units="degC", channel_key="coolant_551_c"),
            1,
            "at least 2",
        ),
        (
            _sample_static_axis(labels=["0", "nan"], units="degC", channel_key="coolant_551_c"),
            2,
            "not finite",
        ),
        (
            _sample_static_axis(units="RPM", channel_key="coolant_551_c"),
            8,
            "unit 'degC' != static axis units 'RPM'",
        ),
        (
            _sample_static_axis(labels=["1", "2", "3"], units="RPM", channel_key="tcm_gear"),
            3,
            "unitless channel_key 'tcm_gear' cannot bind dimensional",
        ),
        (
            _sample_static_axis(units="", channel_key="coolant_551_c"),
            8,
            "units is empty",
        ),
        (
            _sample_static_axis(format="", units="degC", channel_key="coolant_551_c"),
            8,
            "format must be a non-empty string",
        ),
        (
            _sample_static_axis(format=0, units="degC", channel_key="coolant_551_c"),
            8,
            "format must be a non-empty string",
        ),
        (
            _sample_static_axis(channel_keys="coolant_551_c"),
            8,
            "unknown static axis fields",
        ),
    ],
)
def test_parse_axis_rejects_invalid_channel_keys(
    raw_axis: dict[str, Any],
    expected_len: int,
    match: str,
):
    with pytest.raises(stock_calibrations.StockCalibrationError, match=match):
        stock_calibrations._parse_axis(raw_axis, ctx="t.x", expected_len=expected_len)


def test_resolve_axis_channel_key_respects_per_rom_telemetry_availability(
    monkeypatch: pytest.MonkeyPatch,
):
    assert stock_calibrations.resolve_axis_channel_key("JK08A", None) is None
    assert stock_calibrations.resolve_axis_channel_key("6GG0C", "nonexistent_channel") is None
    assert stock_calibrations.resolve_axis_channel_key("JK08A", "tcm_gear_state") is None

    # Stock CAN and stock-bus-only derived channels stay bound on every ROM.
    for rom in ("JK08A", "JK00C", "JK78C", "1ND0A", "1EK7A", "6GG0C"):
        for key in (
            "app_180_pct",
            "stock_rpm",
            "vehicle_speed_kmh",
            "coolant_551_c",
            "tcm_gear",
            "longitudinal_g",
            "rear_wheel_slip_pct",
        ):
            assert stock_calibrations.resolve_axis_channel_key(rom, key) == key

    # Direct ecu_stream and ecu_stream-derived channels emit only on telemetry-capable ROMs.
    ecu_dependent = ("normalized_load", "target_afr", "injection_average_ms", "lambda_error_b1_pct")
    for key in ecu_dependent:
        for rom in ("JK08A", "JK00A", "JK00C", "JK78C", "1ND0A", "1EK7A"):
            assert stock_calibrations.resolve_axis_channel_key(rom, key) == key
        assert stock_calibrations.resolve_axis_channel_key("6GG0C", key) is None

    profile = rom_address_profiles.profile_for_rom("1ND0A")
    disabled = replace(profile, capabilities=replace(profile.capabilities, can_telemetry=False))
    monkeypatch.setattr(rom_address_profiles, "profile_for_rom", lambda _rom: disabled)
    for key in ecu_dependent:
        assert stock_calibrations.resolve_axis_channel_key("1ND0A", key) is None

    unavailable = replace(
        profile,
        telemetry_unavailable=(
            *profile.telemetry_unavailable,
            "normalized_load_raw",
            "af_state_factor_raw",
        ),
    )
    monkeypatch.setattr(rom_address_profiles, "profile_for_rom", lambda _rom: unavailable)
    assert stock_calibrations.resolve_axis_channel_key("1ND0A", "normalized_load") is None
    assert stock_calibrations.resolve_axis_channel_key("1ND0A", "target_afr") is None
    assert stock_calibrations.resolve_axis_channel_key("1ND0A", "lambda_error_b1_pct") is None
    assert (
        stock_calibrations.resolve_axis_channel_key("1ND0A", "injection_average_ms")
        == "injection_average_ms"
    )


def test_readonly_rom_axis_fallback_preserves_channel_key():
    img = romkit.load("JK08A")
    reg = stock_calibrations.load_registry()
    spec = reg.by_id["dbw_accel_norm_fast"]
    axis_ctx = stock_calibrations._AxisBuildCtx(
        rom_name="JK08A",
        image=img,
        writable=(),
        strict_descriptions=True,
    )
    emitted = stock_calibrations._build_axis_json(
        spec.x_axis,
        ctx=axis_ctx,
        axis_addr=spec.x_axis_addr["7mfk"],
        axis_mirror=spec.x_axis_mirror_addr["7mfk"],
    )
    assert emitted is not None
    assert emitted["kind"] == "static"
    assert emitted["address"] is None
    assert emitted["logparam"] is None
    assert emitted["channel_key"] == "app_180_pct"
    assert emitted["scaling"]["units"] == "%"
    assert emitted["scaling"]["format"] == "0.0"
    assert len(emitted["static_values"]) == 16


def test_all_34_layouts_bind_verified_stock_calibration_channel_keys():
    pack = rom_defs_pack.load_resolved_pack(ROM_DEFS_DIR)
    reg = stock_calibrations.load_registry()
    rom_to_layout = build_rom_defs_sharding.load_rom_layout_map(module="ecm")

    rep_rom_by_layout: dict[str, str] = {}
    for rom, lid in sorted(rom_to_layout.items()):
        if rom in pack and lid not in rep_rom_by_layout:
            rep_rom_by_layout[lid] = rom

    assert set(rep_rom_by_layout) == set(reg.by_layout)
    assert len(rep_rom_by_layout) == 34

    accel_bound_layouts: set[str] = set()
    for lid, rom in sorted(rep_rom_by_layout.items()):
        by_name = {tbl["name"]: tbl for tbl in pack[rom]["tables"]}
        for spec in reg.by_layout[lid]:
            tbl = by_name[spec.name]
            for axis_key, spec_ax in (("x_axis", spec.x_axis), ("y_axis", spec.y_axis)):
                if spec_ax is None:
                    continue
                expected = stock_calibrations.resolve_axis_channel_key(rom, spec_ax.channel_key)
                assert tbl[axis_key]["channel_key"] == expected, (
                    f"{rom} ({lid}) {spec.name}.{axis_key}"
                )
                assert tbl[axis_key]["logparam"] is None
                if spec_ax.name == "Accelerator Pedal Opening [%]":
                    assert expected == "app_180_pct"
                    accel_bound_layouts.add(lid)
                if spec_ax.channel_key == "coolant_551_c":
                    assert tbl[axis_key]["scaling"]["units"] == "degC"
                if spec_ax.name == "Target Drive Force Pedal [%]":
                    assert expected is None

        # Silicon-verified RPM/25, normalized load, and 16-point HR CVTC blend axes.
        ub = by_name["Throttle Target - Upper Bound vs RPM"]
        assert ub["x_axis"]["scaling"]["expression"] == "x*25"
        assert ub["x_axis"]["scaling"]["to_raw"] == "x/25"
        assert ub["x_axis"]["channel_key"] == "stock_rpm"

        decel = by_name["Transient Fuel - Deceleration Negative Term Gain"]
        assert decel["x_axis"]["kind"] == "static"
        assert decel["x_axis"]["name"] == "Normalized Engine Load Index (8-Point)"
        assert tuple(decel["x_axis"]["static_values"]) == (
            0.0,
            12.5,
            25.0,
            37.5,
            50.0,
            62.5,
            75.0,
            87.5,
        )
        assert decel["x_axis"]["scaling"]["units"] == "%"
        assert decel["x_axis"]["scaling"]["format"] == "0.0"
        assert decel["x_axis"]["channel_key"] == stock_calibrations.resolve_axis_channel_key(
            rom, "normalized_load"
        )

        if "Intake CVTC - Cold Idle Blend Coefficient" in by_name:
            blend = by_name["Intake CVTC - Cold Idle Blend Coefficient"]
            assert blend["size_x"] == 16
            assert blend["x_axis"]["name"] == "Coolant Temperature Index (16-Point)"
            assert len(blend["x_axis"]["static_values"]) == 16
            assert blend["x_axis"]["static_values"][0] == -40.0
            assert blend["x_axis"]["static_values"][-1] == 110.0
            assert blend["x_axis"]["scaling"]["units"] == "degC"
            assert blend["x_axis"]["channel_key"] == "coolant_551_c"

        # Unverified axes must stay unbound.
        assert by_name["Idle Target RPM - Floor A"]["x_axis"]["channel_key"] is None

    assert accel_bound_layouts == set(reg.by_layout)
    assert len(reg.by_id["hr_intake_cvtc_cold_idle_blend"].addr) == 14
    assert pack["JK08A"]["tables"]
    jk08a_by_name = {tbl["name"]: tbl for tbl in pack["JK08A"]["tables"]}
    ek7a_by_name = {tbl["name"]: tbl for tbl in pack["1EK7A"]["tables"]}
    gg0c_by_name = {tbl["name"]: tbl for tbl in pack["6GG0C"]["tables"]}
    assert (
        jk08a_by_name["Transient Fuel - Deceleration Negative Term Gain"]["x_axis"]["channel_key"]
        == "normalized_load"
    )
    assert (
        ek7a_by_name["Transient Fuel - Deceleration Negative Term Gain"]["x_axis"]["channel_key"]
        == "normalized_load"
    )
    assert (
        gg0c_by_name["Transient Fuel - Deceleration Negative Term Gain"]["x_axis"]["channel_key"]
        is None
    )
