"""Declarative catalog of fail-closed Service Actions for Nissan chassis/drivetrain ECUs."""

from __future__ import annotations

from .protocols_chassis_dids import (
    VQ_4WAS_MAIN_TARGET_ID,
    VQ_ABS_CAN_TARGET_ID,
    VQ_ABS_KLINE_TARGET_ID,
    VQ_AWD_CAN_TARGET_ID,
    VQ_AWD_KLINE_TARGET_ID,
    VQ_EPS_CAN_TARGET_ID,
    VQ_TCM_CAN_TARGET_ID,
)
from .service_actions_catalog import ParamDef, PrecondDef, VqActionDef

CHASSIS_WIRE_KINDS: frozenset[str] = frozenset(
    {
        "chassis_can_io",
        "chassis_can_io_specb00",
        "chassis_can_routine",
        "chassis_can_eps_sas",
        "chassis_kline_ddl2_io",
    }
)

# Optional DDL2 DID bitmap dependencies from C3P support_expr (EV=371, EV=604).
KLINE_REQUIRED_DIDS: dict[str, int] = {
    "nissan.vq.awd_kline.at.ets_solenoid": 0x1110,  # MICHECK_1109_1110 & 0x01
    "nissan.vq.awd_kline.ws.ets_air_bleeding": 0x1101,  # MICHECK_1101_1108 & 0x80
    "nissan.vq.abs_kline.ws.st_angle_adjust": 0x1101,  # MICHECK_1101_1108 & 0x80
    "nissan.vq.abs_kline.ws.decel_g_cal": 0x1101,  # MICHECK_1101_1108 & 0x80
}

CHASSIS_SERVICE_ACTION_DEFS: tuple[VqActionDef, ...] = (
    # --- ALL MODE AWD / 4WD (CAN 0x748/0x768) ---
    VqActionDef(
        action_id="nissan.vq.awd.at.ets_solenoid",
        name="ETS Solenoid Current Override (CAN)",
        category="active_test",
        wire_kind="chassis_can_io",
        lid=0x01,
        target_id=VQ_AWD_CAN_TARGET_ID,
        group="AWD Active Tests (0x30)",
        description=(
            "Command ATTESA E-TS transfer solenoid current via CAN SID 0x30 "
            "(IOLID 0x01, 0.02 A/LSB, 30 01 20 <raw> / 30 01 11 stop)."
        ),
        parameters=(
            ParamDef(
                name="current_a",
                label="Target Solenoid Current",
                kind="float",
                default=0.0,
                min_value=0.0,
                max_value=2.5,
                step=0.02,
                unit="A",
            ),
        ),
        preconditions=(
            PrecondDef(
                precondition_id="awd_can_stationary",
                label="Vehicle stationary (0 km/h)",
                channel_key="awd:wheel_speed_fr_kmh",
                max_value=0.0,
                blocking=False,
            ),
            PrecondDef(
                precondition_id="awd_can_no_dtcs",
                label="Verify no active AWD DTCs before testing solenoid",
            ),
        ),
        safety_warning=(
            "Engages the ATTESA E-TS front-axle clutch solenoid directly. Keep vehicle "
            "stationary or on a lift; do not energize continuously to prevent solenoid overheating."
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=400,
    ),
    VqActionDef(
        action_id="nissan.vq.awd.ws.oil_deterioration_reset",
        name="AWD Oil Deterioration Info Reset",
        category="work_support",
        wire_kind="chassis_can_routine",
        lid=0x04,
        target_id=VQ_AWD_CAN_TARGET_ID,
        group="AWD Work Support (0x31)",
        description=(
            "Reset AWD transfer fluid deterioration counter via SID 0x31 RID 0x04 "
            "(gated fail-closed against live 31 00 bitmap)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="awd_oil_changed",
                label="Transfer case / coupling fluid replacement completed",
            ),
        ),
        safety_warning="Resets stored fluid deterioration counter in AWD NVM.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=405,
    ),
    # --- ALL MODE AWD / 4WD (K-Line PR_DDL2 0x22, field-verified 41650-JK500) ---
    VqActionDef(
        action_id="nissan.vq.awd_kline.at.ets_solenoid",
        name="ETS Solenoid Current Override (K-Line)",
        category="active_test",
        wire_kind="chassis_kline_ddl2_io",
        lid=0x02,
        target_id=VQ_AWD_KLINE_TARGET_ID,
        group="AWD K-Line Active Tests (0x30)",
        description=(
            "Command early-V36 K-Line ATTESA E-TS solenoid current via DDL2 SID 0x30 "
            "(IOLID 0x02, 0.02 A/LSB, 30 02 <raw> 00 / 30 02 00 FF stop). "
            "Field-verified on 41650-JK500: holds 0.00 A up to ~2.0-2.5 km/h before "
            "firmware releases to stock torque control."
        ),
        parameters=(
            ParamDef(
                name="current_a",
                label="Target Solenoid Current",
                kind="float",
                default=0.0,
                min_value=0.0,
                max_value=2.5,
                step=0.02,
                unit="A",
            ),
        ),
        preconditions=(
            PrecondDef(
                precondition_id="awd_kline_stationary",
                label="Vehicle stationary (0 km/h)",
                channel_key="awd:wheel_speed_fr_kmh",
                max_value=0.0,
                blocking=False,
            ),
            PrecondDef(
                precondition_id="awd_kline_no_dtcs",
                label="Verify no active AWD DTCs before testing solenoid",
            ),
        ),
        safety_warning=(
            "Commands the ATTESA E-TS solenoid directly over K-Line. Do not energize "
            "continuously to avoid overheating the solenoid coil."
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=410,
    ),
    VqActionDef(
        action_id="nissan.vq.awd_kline.ws.ets_air_bleeding",
        name="ETS Air Bleeding (K-Line)",
        category="work_support",
        wire_kind="chassis_kline_ddl2_io",
        lid=0x01,
        target_id=VQ_AWD_KLINE_TARGET_ID,
        group="AWD K-Line Work Support (0x30)",
        description=(
            "Run DDL2 ETS hydraulic air bleeding procedure via SID 0x30 IOLID 0x01 "
            "(30 01 00 00 / 30 01 00 FF stop; gated fail-closed against live 30 00 and DID 0x1101)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="awd_bleed_stationary",
                label="Vehicle stationary on level lift with bleed equipment attached",
            ),
        ),
        safety_warning=(
            "Activates ETS hydraulic pump/actuator for air bleeding. Supported only on "
            "hydraulic-pump ATTESA units advertising IOLID 0x01 in 30 00."
        ),
        requires_keepalive=True,
        exclusive_target=True,
        order=415,
    ),
    # --- ABS / VDC / TCS (CAN 0x740/0x760) ---
    VqActionDef(
        action_id="nissan.vq.abs.ws.st_angle_adjust",
        name="Steering Angle Sensor Adjustment",
        category="work_support",
        wire_kind="chassis_can_io_specb00",
        lid=0x16,
        target_id=VQ_ABS_CAN_TARGET_ID,
        group="ABS / VDC Work Support (0x30)",
        description=(
            "One-shot zero-point calibration of steering angle sensor via CAN SID 0x30 "
            "IOLID 0x16 (30 16 00 00; C3P EV=603/681 W001, ESM BRC-9)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="abs_sas_stationary",
                label="Vehicle stationary (0 km/h)",
                channel_key="abs:wheel_speed_fr_kmh",
                max_value=0.0,
                blocking=False,
            ),
            PrecondDef(
                precondition_id="abs_sas_straight",
                label="Front wheels and steering wheel centered straight ahead",
            ),
        ),
        safety_warning=(
            "Overwrites steering angle zero point in ABS/VDC NVM. Keep steering wheel strictly "
            "straight ahead; cycle ignition OFF/ON after completion."
        ),
        commits_nvm=True,
        requires_keepalive=False,
        exclusive_target=True,
        order=425,
    ),
    VqActionDef(
        action_id="nissan.vq.abs.ws.decel_g_cal",
        name="Decel G-Sensor Calibration",
        category="work_support",
        wire_kind="chassis_can_io_specb00",
        lid=0x1C,
        target_id=VQ_ABS_CAN_TARGET_ID,
        group="ABS / VDC Work Support (0x30)",
        description=(
            "One-shot zero-point calibration of longitudinal decel G-sensor via CAN SID 0x30 "
            "IOLID 0x1C (30 1C 00 00; C3P EV=603/681 W002)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="abs_gcal_stationary",
                label="Vehicle stationary (0 km/h)",
                channel_key="abs:wheel_speed_fr_kmh",
                max_value=0.0,
                blocking=False,
            ),
            PrecondDef(
                precondition_id="abs_gcal_level",
                label="Vehicle parked on flat, level surface without rocking",
            ),
        ),
        safety_warning="Overwrites decel G-sensor zero offset in ABS/VDC NVM.",
        commits_nvm=True,
        requires_keepalive=False,
        exclusive_target=True,
        order=430,
    ),
    VqActionDef(
        action_id="nissan.vq.abs.ws.roller_bench_mode",
        name="Roller Bench Test Mode",
        category="work_support",
        wire_kind="chassis_can_routine",
        lid=0x23,
        target_id=VQ_ABS_CAN_TARGET_ID,
        group="ABS / VDC Work Support (0x31)",
        description=(
            "Activate or deactivate ABS/VDC Roller Bench Test Mode via CAN SID 0x31 RID 0x23 "
            "(31 23 00 <01|00>, gated fail-closed against live 31 00 / 31 20 bitmap)."
        ),
        parameters=(
            ParamDef(
                name="activate",
                label="Enable Roller Bench Mode",
                kind="bool",
                default=True,
            ),
        ),
        preconditions=(
            PrecondDef(
                precondition_id="abs_roller_stationary",
                label="Vehicle stationary on dyno / roller bench",
                channel_key="abs:wheel_speed_fr_kmh",
                max_value=0.0,
                blocking=False,
            ),
        ),
        safety_warning=(
            "Disables VDC/TCS stability intervention for chassis dyno / roller testing. "
            "Deactivate and cycle ignition before driving on public roads."
        ),
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=435,
    ),
    # --- ABS / VDC / TCS (K-Line PR_DDL2 0x28, early V36 47660-JK51A) ---
    VqActionDef(
        action_id="nissan.vq.abs_kline.ws.st_angle_adjust",
        name="Steering Angle Sensor Adjustment (K-Line)",
        category="work_support",
        wire_kind="chassis_kline_ddl2_io",
        lid=0x16,
        target_id=VQ_ABS_KLINE_TARGET_ID,
        group="ABS K-Line Work Support (0x30)",
        description=(
            "Zero-point steering angle sensor adjustment via early-V36 K-Line DDL2 SID 0x30 "
            "IOLID 0x16 (30 16 00 00 / 30 16 00 FF stop; ESM BRC-8)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="abs_kl_sas_stationary",
                label="Vehicle stationary (0 km/h)",
                channel_key="abs:wheel_speed_fr_kmh",
                max_value=0.0,
                blocking=False,
            ),
            PrecondDef(
                precondition_id="abs_kl_sas_straight",
                label="Front wheels and steering wheel centered straight ahead",
            ),
        ),
        safety_warning=(
            "Overwrites steering angle zero point in ABS/VDC NVM. Hold ~10 s, stop, "
            "and cycle ignition OFF/ON."
        ),
        commits_nvm=True,
        requires_keepalive=True,
        exclusive_target=True,
        order=440,
    ),
    VqActionDef(
        action_id="nissan.vq.abs_kline.ws.decel_g_cal",
        name="Decel G-Sensor Calibration (K-Line)",
        category="work_support",
        wire_kind="chassis_kline_ddl2_io",
        lid=0x1C,
        target_id=VQ_ABS_KLINE_TARGET_ID,
        group="ABS K-Line Work Support (0x30)",
        description=(
            "Decel G-sensor zero calibration via K-Line DDL2 SID 0x30 IOLID 0x1C "
            "(30 1C 00 00 / 30 1C 00 FF stop)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="abs_kl_gcal_stationary",
                label="Vehicle stationary (0 km/h)",
                channel_key="abs:wheel_speed_fr_kmh",
                max_value=0.0,
                blocking=False,
            ),
            PrecondDef(
                precondition_id="abs_kl_gcal_level",
                label="Vehicle parked on flat, level surface",
            ),
        ),
        safety_warning="Overwrites decel G-sensor zero offset in ABS/VDC NVM.",
        commits_nvm=True,
        requires_keepalive=True,
        exclusive_target=True,
        order=445,
    ),
    VqActionDef(
        action_id="nissan.vq.abs_kline.ws.side_g_cal",
        name="Side G-Sensor Calibration (K-Line)",
        category="work_support",
        wire_kind="chassis_kline_ddl2_io",
        lid=0x1D,
        target_id=VQ_ABS_KLINE_TARGET_ID,
        group="ABS K-Line Work Support (0x30)",
        description=(
            "Lateral G-sensor zero calibration via K-Line DDL2 SID 0x30 IOLID 0x1D "
            "(30 1D 00 00 / 30 1D 00 FF stop)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="abs_kl_sideg_level",
                label="Vehicle stationary on flat, level surface",
            ),
        ),
        safety_warning="Overwrites lateral G-sensor zero offset in ABS/VDC NVM.",
        commits_nvm=True,
        requires_keepalive=True,
        exclusive_target=True,
        order=450,
    ),
    VqActionDef(
        action_id="nissan.vq.abs_kline.ws.press_sen_cal",
        name="Brake Pressure Sensor Calibration (K-Line)",
        category="work_support",
        wire_kind="chassis_kline_ddl2_io",
        lid=0x1E,
        target_id=VQ_ABS_KLINE_TARGET_ID,
        group="ABS K-Line Work Support (0x30)",
        description=(
            "Master-cylinder brake pressure sensor zero calibration via K-Line DDL2 "
            "SID 0x30 IOLID 0x1E (30 1E 00 00 / 30 1E 00 FF stop)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="abs_kl_press_released",
                label="Brake pedal fully released and vehicle stationary",
            ),
        ),
        safety_warning="Overwrites brake pressure sensor zero offset in ABS/VDC NVM.",
        commits_nvm=True,
        requires_keepalive=True,
        exclusive_target=True,
        order=455,
    ),
    # --- TCM 7AT CAN (0x7E1/0x7E9, RE7R01A) ---
    VqActionDef(
        action_id="nissan.vq.tcm_can.ws.g_sensor_calibration",
        name="TCM 7AT G-Sensor Calibration",
        category="work_support",
        wire_kind="chassis_can_routine",
        lid=0x01,
        target_id=VQ_TCM_CAN_TARGET_ID,
        group="TCM 7AT Work Support (0x31)",
        description=(
            "Calibrate RE7R01A 7AT longitudinal G-sensor zero point via CAN SID 0x31 RID 0x01 "
            "(31 01 00 start / 31 01 01 poll; C3P EV=298/912 W001)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="tcm7_gcal_level",
                label="Vehicle stationary in Park/Neutral on flat, level surface (KOEO)",
            ),
        ),
        safety_warning="Commits 7AT TCM G-sensor zero offset to NVM.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=460,
    ),
    # --- 4WAS Main / RAS / HICAS (CAN 0x753/0x773) ---
    VqActionDef(
        action_id="nissan.vq.4was_main.at.self_diagnostic_mode",
        name="4WAS / RAS Self Diagnostic Mode",
        category="active_test",
        wire_kind="chassis_can_io",
        lid=0x01,
        target_id=VQ_4WAS_MAIN_TARGET_ID,
        group="4WAS / RAS Active Tests (0x30)",
        description=(
            "Actuate rear steering actuator in phase with steering wheel angle on a "
            "stationary vehicle via CAN SID 0x30 IOLID 0x01 (30 01 20 / 30 01 11 stop; ESM STC-46)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="4was_stationary",
                label="Vehicle stationary (0 km/h)",
            ),
            PrecondDef(
                precondition_id="4was_wheels_clear",
                label="Rear wheels clear of obstructions before steering test",
            ),
        ),
        safety_warning="Moves the rear steering actuator while vehicle is stationary.",
        requires_keepalive=True,
        exclusive_target=True,
        order=470,
    ),
    # --- EPS / EHPS (CAN 0x742/0x762) ---
    VqActionDef(
        action_id="nissan.vq.eps.ws.st_angle_adjust",
        name="EPS Steering Angle Sensor Adjustment",
        category="work_support",
        wire_kind="chassis_can_eps_sas",
        lid=0x16,
        target_id=VQ_EPS_CAN_TARGET_ID,
        group="EPS Work Support (0x30 / 0x31)",
        description=(
            "Zero-point EPS steering angle sensor calibration routed via live capability "
            "bitmaps: SpecB SID 0x30 IOLID 0x16 (EV=774) or SpecA SID 0x31 RID 0x01 (EV=469)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="eps_sas_stationary",
                label="Vehicle stationary (0 km/h)",
            ),
            PrecondDef(
                precondition_id="eps_sas_straight",
                label="Front wheels and steering wheel centered straight ahead",
            ),
        ),
        safety_warning="Overwrites steering angle zero offset in EPS NVM.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=480,
    ),
)

CHASSIS_ACTIONS_BY_ID: dict[str, VqActionDef] = {
    item.action_id: item for item in CHASSIS_SERVICE_ACTION_DEFS
}

__all__ = [
    "CHASSIS_ACTIONS_BY_ID",
    "CHASSIS_SERVICE_ACTION_DEFS",
    "CHASSIS_WIRE_KINDS",
    "KLINE_REQUIRED_DIDS",
]
