"""Tab layout builders for the 7-tab VQ Default Preset workspace."""

from __future__ import annotations

from nulz_studio_sdk import TabSpec, VehicleDynoProfile, WidgetSpec

_AFR_B1_LOAD_ALERT: dict[str, object] = {
    "alert_mode": "all",
    "alerts": [
        {"channel": "normalized_load", "op": ">", "value": "70"},
        {"channel": "measured_afr_b1", "op": ">", "value": "13.6"},
    ],
}
_AFR_B2_LOAD_ALERT: dict[str, object] = {
    "alert_mode": "all",
    "alerts": [
        {"channel": "normalized_load", "op": ">", "value": "70"},
        {"channel": "measured_afr_b2", "op": ">", "value": "13.6"},
    ],
}
_COOLANT_ALERT: dict[str, object] = {
    "alerts": [{"channel": "coolant", "op": ">", "value": "100"}],
}
_ATF_ALERT: dict[str, object] = {
    "alerts": [{"channel": "atf_temp_c", "op": ">", "value": "115"}],
}
_KR_ALERT: dict[str, object] = {
    "alerts": [{"channel": "knock_timing_state", "op": "<", "value": "0"}],
}
_IDC_B1_ALERT: dict[str, object] = {
    "alerts": [{"channel": "idc_b1_pct", "op": ">", "value": "85"}],
}
_IDC_B2_ALERT: dict[str, object] = {
    "alerts": [{"channel": "idc_b2_pct", "op": ">", "value": "85"}],
}
_OVERVIEW_THERMAL_ALERTS: dict[str, object] = {
    "alert_mode": "any",
    "alerts": [
        {"channel": "coolant", "op": ">", "value": "100"},
        {"channel": "oil_temperature_did_source", "op": ">", "value": "125"},
        {"channel": "atf_temp_c", "op": ">", "value": "115"},
        {"channel": "battery_voltage", "op": "<", "value": "12.2"},
    ],
}
_IGNITION_THERMAL_ALERTS: dict[str, object] = {
    "alert_mode": "any",
    "alerts": [
        {"channel": "coolant", "op": ">", "value": "100"},
        {"channel": "oil_temperature_did_source", "op": ">", "value": "125"},
        {"channel": "battery_voltage", "op": "<", "value": "12.2"},
    ],
}
_KNOCK_SUMMARY_ALERTS: dict[str, object] = {
    "alert_mode": "any",
    "alerts": [
        {"channel": "knock_timing_state", "op": "<", "value": "0"},
        {"channel": "knock_surface_state", "op": "==", "value": "HIGH_DETONATION"},
    ],
}
_FUEL_PAIRED_ALERTS: dict[str, object] = {
    "alert_mode": "any",
    "alerts": [
        {"channel": "idc_b1_pct", "op": ">", "value": "85"},
        {"channel": "idc_b2_pct", "op": ">", "value": "85"},
        {"channel": "total_fuel_trim_b1_pct", "op": "outside", "value": "-10", "value_max": "10"},
        {"channel": "total_fuel_trim_b2_pct", "op": "outside", "value": "-10", "value_max": "10"},
    ],
}
_PULL_SUMMARY_ALERTS: dict[str, object] = {
    "alert_mode": "any",
    "alerts": [
        {"channel": "idc_b1_pct", "op": ">", "value": "85"},
        {"channel": "idc_b2_pct", "op": ">", "value": "85"},
        {"channel": "atf_temp_c", "op": ">", "value": "115"},
        {"channel": "knock_timing_state", "op": "<", "value": "0"},
    ],
}

_DUAL: dict[str, object] = {"yMode": "dual"}
_TABLE_TREND: dict[str, object] = {"history": True}
_PLAIN: dict[str, object] = {"face": "plain"}
_WHEEL_SPEEDS: tuple[str, ...] = (
    "wheel_speed_fl_kmh",
    "wheel_speed_fr_kmh",
    "wheel_speed_rl_kmh",
    "wheel_speed_rr_kmh",
)


def _w(
    header: tuple[str, str, str],
    ids: tuple[str, ...] | list[str],
    rect: tuple[int, int, int, int],
    *,
    options: dict[str, object] | None = None,
) -> WidgetSpec:
    widget_id, widget_type, title = header
    x, y, w, h = rect
    return WidgetSpec(
        id=widget_id,
        type=widget_type,
        title=title,
        ids=tuple(ids),
        x=x,
        y=y,
        w=w,
        h=h,
        options=dict(options or {}),
    )


def _kpi(
    spec: tuple[str, str, str],
    x: int,
    *,
    w: int = 4,
    options: dict[str, object] | None = None,
) -> WidgetSpec:
    wid, title, key = spec
    opts: dict[str, object] = {"face": "history"}
    if options is not None:
        opts.update(options)
    return _w((wid, "instrument", title), (key,), (x, 0, w, 3), options=opts)


def _scale(
    spec: tuple[str, str, str],
    x: int,
    bounds: tuple[float, float],
    *,
    w: int = 4,
    options: dict[str, object] | None = None,
) -> WidgetSpec:
    wid, title, key = spec
    opts: dict[str, object] = {"face": "scale", "min": bounds[0], "max": bounds[1]}
    if options is not None:
        opts.update(options)
    return _w((wid, "scale", title), (key,), (x, 0, w, 3), options=opts)


def _plot(
    wid: str,
    title: str,
    panes: list[list[str]],
    rect: tuple[int, int, int, int],
    *,
    options: dict[str, object] | None = None,
) -> WidgetSpec:
    ids = tuple(dict.fromkeys(key for pane in panes for key in pane))
    opts: dict[str, object] = {"panes": panes}
    if options is not None:
        opts.update(options)
    return _w((wid, "plot", title), ids, rect, options=opts)


def _table(
    wid: str,
    title: str,
    ids: tuple[str, ...],
    rect: tuple[int, int, int, int],
    *,
    options: dict[str, object] | None = None,
) -> WidgetSpec:
    return _w((wid, "table", title), ids, rect, options=options)


def _bars(
    wid: str,
    title: str,
    ids: tuple[str, ...],
    rect: tuple[int, int, int, int],
    *,
    options: dict[str, object],
) -> WidgetSpec:
    return _w((wid, "bars", title), ids, rect, options=options)


def _overview_tab() -> TabSpec:
    bank_cols = (
        "maf_b1",
        "maf_b2",
        "measured_afr_b1",
        "measured_afr_b2",
        "stft_b1",
        "stft_b2",
        "ltft_b1",
        "ltft_b2",
        "total_fuel_trim_b1_pct",
        "total_fuel_trim_b2_pct",
        "idc_b1_pct",
        "idc_b2_pct",
    )
    context_cols = (
        "selected_map",
        "rolling_launch_phase",
        "tcm_gear",
        "gear",
        "ascd_button",
        "dashboard_state",
        "mil_on_551",
        "fuel_inhibit_mask",
    )
    temp_cols = (
        "coolant",
        "iat",
        "oil_temperature_did_source",
        "atf_temp_c",
        "battery_voltage",
    )
    widgets = (
        _scale(("ovr-rpm", "ENGINE SPEED", "rpm"), 0, (0.0, 7500.0)),
        _kpi(("ovr-vss", "VEHICLE SPEED", "vehicle_speed_kmh"), 4),
        _scale(("ovr-load", "ENGINE LOAD", "normalized_load"), 8, (0.0, 120.0)),
        _kpi(("ovr-ign", "TIMING COMMAND", "final_timing"), 12),
        _kpi(("ovr-maf", "TOTAL AIRFLOW", "maf_total"), 16),
        _kpi(("ovr-inj", "INJECTION AVG", "injection_average_ms"), 20),
        _kpi(("ovr-ect", "COOLANT", "coolant"), 24, options=_COOLANT_ALERT),
        _plot(
            "ovr-main-plot",
            "Primary Trend",
            [
                ["rpm", "absolute_throttle"],
                ["normalized_load", "final_timing", "knock_timing_state"],
                ["maf_total", "measured_afr_b1", "measured_afr_b2"],
            ],
            (0, 3, 18, 12),
            options=_DUAL,
        ),
        _table(
            "ovr-banks-table",
            "Bank Comparison",
            bank_cols,
            (18, 3, 10, 12),
            options={"paired": True, **_TABLE_TREND},
        ),
        _table(
            "ovr-context-table",
            "Engine Context",
            context_cols,
            (0, 15, 14, 9),
            options={
                "alert_mode": "any",
                "alerts": [{"channel": "mil_on_551", "op": ">", "value": "0"}],
            },
        ),
        _table(
            "ovr-temps-table",
            "Temperatures & Supply",
            temp_cols,
            (14, 15, 14, 9),
            options={**_OVERVIEW_THERMAL_ALERTS, **_TABLE_TREND},
        ),
    )
    return TabSpec(id="tab-overview", name="Overview", widgets=widgets)


def _fuel_tab() -> TabSpec:
    paired_cols = (
        "maf_b1",
        "maf_b2",
        "measured_afr_b1",
        "measured_afr_b2",
        "lambda_error_b1_pct",
        "lambda_error_b2_pct",
        "stft_b1",
        "stft_b2",
        "ltft_b1",
        "ltft_b2",
        "total_fuel_trim_b1_pct",
        "total_fuel_trim_b2_pct",
        "injection_0",
        "injection_1",
        "idc_b1_pct",
        "idc_b2_pct",
    )
    airflow_cols = (
        "bfs",
        "alpha_n_flow",
        "maf_total",
        "af_state_factor",
        "target_afr",
        "normalized_load",
        "fuel_inhibit_mask",
    )
    widgets = (
        _kpi(("fuel-afr-b1", "AFR B1", "measured_afr_b1"), 0, options=_AFR_B1_LOAD_ALERT),
        _kpi(("fuel-afr-b2", "AFR B2", "measured_afr_b2"), 4, options=_AFR_B2_LOAD_ALERT),
        _kpi(("fuel-tgt-afr", "TARGET AFR", "target_afr"), 8),
        _kpi(("fuel-maf-avg", "MAF AVG", "fx:maf_avg"), 12),
        _kpi(("fuel-maf-total", "TOTAL AIRFLOW", "maf_total"), 16),
        _scale(("fuel-idc-b1", "IDC B1", "idc_b1_pct"), 20, (0.0, 100.0), options=_IDC_B1_ALERT),
        _scale(("fuel-idc-b2", "IDC B2", "idc_b2_pct"), 24, (0.0, 100.0), options=_IDC_B2_ALERT),
        _plot(
            "fuel-plot",
            "Dual-Bank Fueling",
            [
                ["measured_afr_b1", "measured_afr_b2", "target_afr"],
                [
                    "lambda_error_b1_pct",
                    "lambda_error_b2_pct",
                    "total_fuel_trim_b1_pct",
                    "total_fuel_trim_b2_pct",
                ],
                ["maf_b1", "maf_b2"],
            ],
            (0, 3, 18, 12),
        ),
        _bars(
            "fuel-deltas-bars",
            "Bank Deltas",
            ("fx:maf_delta", "fx:stft_delta", "fx:afr_delta"),
            (18, 3, 10, 6),
            options={"orientation": "horizontal", "scaleMode": "per-channel"},
        ),
        _bars(
            "fuel-trims-bars",
            "Fuel Trim Balance",
            (
                "stft_b1",
                "stft_b2",
                "ltft_b1",
                "ltft_b2",
                "total_fuel_trim_b1_pct",
                "total_fuel_trim_b2_pct",
            ),
            (18, 9, 10, 6),
            options={"orientation": "horizontal", "scaleMode": "fixed", "min": -15.0, "max": 15.0},
        ),
        _table(
            "fuel-paired-table",
            "Bank 1 / Bank 2 Fueling",
            paired_cols,
            (0, 15, 16, 11),
            options={"paired": True, **_FUEL_PAIRED_ALERTS, **_TABLE_TREND},
        ),
        _table(
            "fuel-airflow-table",
            "Airflow Model",
            airflow_cols,
            (16, 15, 12, 11),
            options=_TABLE_TREND,
        ),
    )
    return TabSpec(id="tab-fuel", name="Fuel", widgets=widgets)


def _ignition_tab(knock_margin_keys: tuple[str, ...]) -> TabSpec:
    knock_cols = (
        "knock_timing_state",
        "knock_surface_state",
        "knock_count_latched",
        "knock_channel_mask_latched",
        "selected_map",
        "rolling_launch_phase",
        "rolling_launch_abort_reason",
    )
    thermal_cols = (
        "coolant",
        "iat",
        "oil_temperature_did_source",
        "battery_voltage",
    )
    widgets = (
        _kpi(("ign-final", "TIMING COMMAND", "final_timing"), 0),
        _kpi(("ign-apc", "APC COMMAND", "apc_command"), 4),
        _kpi(("ign-kr", "KNOCK RETARD", "knock_timing_state"), 8, options=_KR_ALERT),
        _kpi(("ign-kcnt", "KNOCK COUNT", "knock_count_latched"), 12, options=_PLAIN),
        _scale(("ign-rpm", "ENGINE SPEED", "rpm"), 16, (0.0, 7500.0)),
        _scale(("ign-load", "ENGINE LOAD", "normalized_load"), 20, (0.0, 120.0)),
        _kpi(("ign-iat", "INTAKE AIR", "iat"), 24),
        _plot(
            "ign-plot",
            "Ignition & Knock",
            [
                ["knock_timing_state", "final_timing", "apc_command"],
                ["rpm", "normalized_load"],
                ["iat", "measured_afr_b1", "measured_afr_b2"],
            ],
            (0, 3, 18, 12),
            options={**_DUAL, **_KR_ALERT},
        ),
        _bars(
            "ign-knock-bars",
            "Knock Margins",
            knock_margin_keys,
            (18, 3, 10, 12),
            options={
                "orientation": "vertical",
                "scaleMode": "fixed",
                "min": 0.0,
                "max": 50.0,
                "alerts": [{"channel": "*", "op": "<", "value": "20"}],
            },
        ),
        _table(
            "ign-knock-table",
            "Knock & Launch/Map",
            knock_cols,
            (0, 15, 16, 9),
            options=_KNOCK_SUMMARY_ALERTS,
        ),
        _table(
            "ign-thermal-table",
            "Thermal Context",
            thermal_cols,
            (16, 15, 12, 9),
            options={**_IGNITION_THERMAL_ALERTS, **_TABLE_TREND},
        ),
    )
    return TabSpec(id="tab-ignition", name="Ignition & Knock", widgets=widgets)


def _cvtc_throttle_tab() -> TabSpec:
    cvtc_cols = (
        "intake_cvtc_actual_b1",
        "intake_cvtc_actual_b2",
        "intake_cvtc_duty_b1",
        "intake_cvtc_duty_b2",
        "exhaust_cvtc_actual_b1",
        "exhaust_cvtc_actual_b2",
    )
    qh0_cols = (
        "intake_cvtc_target",
        "exhaust_cvtc_target",
        "app_180_pct",
        "throttle_target_channel_0",
        "absolute_throttle",
        "request_flow",
        "alpha_n_flow",
    )
    widgets = (
        _kpi(("cvtc-in-tgt", "IN CVTC TGT", "intake_cvtc_target"), 0),
        _kpi(("cvtc-in-delta", "IN CAM DELTA", "fx:cvtc_in_delta"), 4),
        _kpi(("cvtc-ex-tgt", "EX CVTC TGT", "exhaust_cvtc_target"), 8),
        _kpi(("cvtc-ex-delta", "EX CAM DELTA", "fx:cvtc_ex_delta"), 12),
        _scale(("cvtc-app", "ACCEL PEDAL", "app_180_pct"), 16, (0.0, 100.0)),
        _scale(("cvtc-thr-tgt", "THROTTLE TGT", "throttle_target_channel_0"), 20, (0.0, 100.0)),
        _scale(("cvtc-tps", "ABS THROTTLE", "absolute_throttle"), 24, (0.0, 100.0)),
        _plot(
            "cvtc-plot",
            "CVTC & Throttle",
            [
                ["intake_cvtc_target", "intake_cvtc_actual_b1", "intake_cvtc_actual_b2"],
                ["exhaust_cvtc_target", "exhaust_cvtc_actual_b1", "exhaust_cvtc_actual_b2"],
                ["app_180_pct", "throttle_target_channel_0", "absolute_throttle"],
            ],
            (0, 3, 18, 12),
        ),
        _bars(
            "cvtc-delta-bars",
            "Cam Phase Deltas",
            ("fx:cvtc_in_delta", "fx:cvtc_ex_delta"),
            (18, 3, 10, 6),
            options={"orientation": "horizontal", "scaleMode": "fixed", "min": -5.0, "max": 5.0},
        ),
        _bars(
            "cvtc-dbw-bars",
            "Throttle & CVTC Duty",
            (
                "app_180_pct",
                "throttle_target_channel_0",
                "absolute_throttle",
                "intake_cvtc_duty_b1",
                "intake_cvtc_duty_b2",
            ),
            (18, 9, 10, 6),
            options={"orientation": "horizontal", "scaleMode": "fixed", "min": 0.0, "max": 100.0},
        ),
        _table(
            "cvtc-paired-table",
            "Bank 1 / Bank 2 CVTC",
            cvtc_cols,
            (0, 15, 15, 9),
            options={"paired": True, **_TABLE_TREND},
        ),
        _table(
            "cvtc-qh0-table",
            "CVTC Targets, Throttle & QH0",
            qh0_cols,
            (15, 15, 13, 9),
            options=_TABLE_TREND,
        ),
    )
    return TabSpec(id="tab-cvtc-throttle", name="CVTC & Throttle", widgets=widgets)


def _transmission_torque_tab() -> TabSpec:
    tcm_cols = (
        "tcm_gear",
        "tcm_target_gear",
        "tcm_shift_code",
        "atf_temp_c",
        "gear",
        "tcm_output_speed",
        "tcm_turbine_speed",
        "tcm_speed_ratio",
    )
    controls_cols = (
        "brake_switch",
        "brake_pressure_raw",
        "powershift_sw",
        "can_actual_torque",
        "can_request",
        "can_limited_request",
        "can_parallel_torque",
    )
    widgets = (
        _kpi(("tcm-gear", "TCM GEAR", "tcm_gear"), 0, options=_PLAIN),
        _kpi(("tcm-tgt-gear", "TARGET GEAR", "tcm_target_gear"), 4, options=_PLAIN),
        _kpi(("tcm-selector", "SELECTOR", "gear"), 8, options=_PLAIN),
        _kpi(("tcm-ratio", "SPEED RATIO", "tcm_speed_ratio"), 12),
        _kpi(("tcm-torque", "ACTUAL TORQUE", "can_actual_torque"), 16),
        _kpi(("tcm-atf", "ATF TEMP", "atf_temp_c"), 20, options=_ATF_ALERT),
        _kpi(("tcm-vss", "VEHICLE SPEED", "vehicle_speed_kmh"), 24),
        _plot(
            "tcm-speed-plot",
            "TCM Output / Turbine Speed & Ratio",
            [["tcm_speed_ratio", "tcm_output_speed", "tcm_turbine_speed"]],
            (0, 3, 28, 6),
            options=_DUAL,
        ),
        _plot(
            "tcm-torque-plot",
            "CAN Torque Requests & Actual",
            [
                [
                    "can_actual_torque",
                    "can_request",
                    "can_limited_request",
                    "can_parallel_torque",
                ]
            ],
            (0, 9, 28, 6),
        ),
        _table(
            "tcm-status-table",
            "5AT / 7AT TCM",
            tcm_cols,
            (0, 15, 15, 10),
            options={"alert_mode": "any", **_ATF_ALERT, **_TABLE_TREND},
        ),
        _table(
            "tcm-controls-table",
            "Selector, Brake & Torque",
            controls_cols,
            (15, 15, 13, 10),
            options=_TABLE_TREND,
        ),
    )
    return TabSpec(id="tab-tcm-torque", name="Transmission & Torque", widgets=widgets)


def _pull_dyno_tab(dyno_preset_id: str, dyno_profile: VehicleDynoProfile) -> TabSpec:
    pull_cols = (
        "rpm",
        "vehicle_speed_kmh",
        "idc_b1_pct",
        "idc_b2_pct",
        "atf_temp_c",
        "rear_wheel_slip_pct",
        "knock_timing_state",
    )
    dyno_options: dict[str, object] = {
        **dyno_profile.to_dict(),
        "preset": dyno_preset_id,
    }
    widgets = (
        _scale(("pd-rpm", "ENGINE SPEED", "rpm"), 0, (0.0, 7500.0)),
        _kpi(("pd-vss", "SPEED", "vehicle_speed_kmh"), 4, w=3),
        _kpi(("pd-gear", "TCM GEAR", "tcm_gear"), 7, w=3, options=_PLAIN),
        _kpi(("pd-ign", "TIMING", "final_timing"), 10, w=3),
        _scale(("pd-idc", "IDC B1", "idc_b1_pct"), 13, (0.0, 100.0), w=3, options=_IDC_B1_ALERT),
        _w(
            ("pd-timers", "timers", "Accel Timers"),
            ("vehicle_speed_kmh",),
            (16, 0, 12, 5),
            options={"ranges": [{"from": 0.0, "to": 100.0}, {"from": 100.0, "to": 200.0}]},
        ),
        _plot(
            "pd-plot",
            "WOT Pull Trace",
            [
                ["rpm", "vehicle_speed_kmh"],
                ["final_timing", "knock_timing_state"],
            ],
            (0, 3, 16, 10),
            options=_DUAL,
        ),
        _plot(
            "pd-afr-plot",
            "Pull AFR & Target",
            [["measured_afr_b1", "measured_afr_b2", "target_afr"]],
            (0, 13, 16, 4),
        ),
        _table(
            "pd-summary-table",
            "Pull Summary",
            pull_cols,
            (16, 5, 12, 12),
            options={**_PULL_SUMMARY_ALERTS, **_TABLE_TREND},
        ),
        _w(
            ("pd-road-dyno", "road_dyno", "Road Dyno"),
            (),
            (0, 17, 28, 10),
            options=dyno_options,
        ),
    )
    return TabSpec(id="tab-pull-dyno", name="Pull & Dyno", widgets=widgets)


def _dynamics_tab() -> TabSpec:
    chassis_cols = (
        "lateral_g",
        "longitudinal_g",
        "yaw_rate_deg_s",
        "steering_angle_deg",
        "rear_wheel_slip_pct",
        "brake_pressure_raw",
        "brake_switch",
        "vdc_status_raw",
    )
    widgets = (
        _kpi(("dyn-lat-g", "LATERAL G", "lateral_g"), 0),
        _kpi(("dyn-lon-g", "LONGITUDINAL G", "longitudinal_g"), 4),
        _kpi(("dyn-yaw", "YAW RATE", "yaw_rate_deg_s"), 8),
        _kpi(("dyn-steer", "STEERING", "steering_angle_deg"), 12),
        _kpi(("dyn-slip", "REAR SLIP", "rear_wheel_slip_pct"), 16),
        _kpi(("dyn-vss", "VEHICLE SPEED", "vehicle_speed_kmh"), 20),
        _kpi(("dyn-brake", "BRAKE", "brake_switch"), 24, options=_PLAIN),
        _plot(
            "dyn-plot",
            "G-Force & Wheel Speeds",
            [
                ["lateral_g", "longitudinal_g"],
                list(_WHEEL_SPEEDS),
            ],
            (0, 3, 17, 11),
        ),
        _bars(
            "dyn-wheels-bars",
            "Wheel Speeds",
            _WHEEL_SPEEDS,
            (17, 3, 11, 6),
            options={"orientation": "horizontal", "scaleMode": "fixed", "min": 0.0, "max": 240.0},
        ),
        _bars(
            "dyn-g-bars",
            "G-Force Balance",
            ("lateral_g", "longitudinal_g"),
            (17, 9, 11, 5),
            options={"orientation": "horizontal", "scaleMode": "fixed", "min": -1.5, "max": 1.5},
        ),
        _plot(
            "dyn-steer-slip-plot",
            "Yaw, Steering & Slip",
            [
                ["yaw_rate_deg_s", "steering_angle_deg"],
                ["rear_wheel_slip_pct", "brake_pressure_raw"],
            ],
            (0, 14, 15, 10),
            options=_DUAL,
        ),
        _table(
            "dyn-chassis-table",
            "Chassis, Brake & VDC",
            chassis_cols,
            (15, 14, 13, 10),
            options=_TABLE_TREND,
        ),
    )
    return TabSpec(id="tab-dynamics", name="Dynamics", widgets=widgets)


def build_vq_default_tabs(
    *,
    knock_margin_keys: tuple[str, ...],
    dyno_preset_id: str,
    dyno_profile: VehicleDynoProfile,
) -> tuple[TabSpec, ...]:
    """Return all 7 tabs of the VQ Default Preset workspace."""
    return (
        _overview_tab(),
        _fuel_tab(),
        _ignition_tab(knock_margin_keys),
        _cvtc_throttle_tab(),
        _transmission_torque_tab(),
        _pull_dyno_tab(dyno_preset_id, dyno_profile),
        _dynamics_tab(),
    )


__all__ = ["build_vq_default_tabs"]
