"""Declarative catalog of silicon-verified Nissan VQ HR CAN service actions.

Covers Active Tests (SID ``0x30``), Work Support Routines (SID ``0x31``/``0x32``),
and Write Work Support / VIN Registration (SID ``0x3B``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .protocols_ncs_codec import (
    NISSAN_WORK_SUPPORT_APPLY,
    NISSAN_WORK_SUPPORT_FINISH,
    NISSAN_WORK_SUPPORT_STORE,
)
from .protocols_ncs_services import NISSAN_IO_CONCURRENT_GROUP1_LIDS

VQ_ECM_TARGET_ID = "nissan.vq.ecm"
VQ_TCM_KLINE_TARGET_ID = "nissan.vq.tcm_kline"

ActionKind = Literal["active_test", "work_support", "routine"]
WireKind = Literal[
    "io_control",
    "routine",
    "work_support",
    "vin_write",
    "tcm_sid14_reset",
    "chassis_can_io",
    "chassis_can_io_specb00",
    "chassis_can_routine",
    "chassis_can_eps_sas",
    "chassis_kline_ddl2_io",
    "body_can_io",
    "body_can_ws_3b",
    "body_can_routine",
    "body_can_dual_adjust",
    "body_can_uds_routine",
    "body_kline_ddl2_io",
    "body_kline_ddl2_ws_3b",
    "bcm_ipdm_ncs_io",
]


@dataclass(frozen=True)
class ChoiceDef:
    value: int | str | bool
    label: str
    description: str = ""


@dataclass(frozen=True)
class ParamDef:
    name: str
    label: str
    kind: Literal["int", "float", "bool", "enum", "string", "bytes"] = "int"
    default: int | float | bool | str | bytes | None = None
    min_value: float | None = None
    max_value: float | None = None
    step: float | None = None
    unit: str = ""
    choices: tuple[ChoiceDef, ...] = ()
    required: bool = True
    description: str = ""
    min_length: int | None = None
    max_length: int | None = None


@dataclass(frozen=True)
class PrecondDef:
    precondition_id: str
    label: str
    description: str = ""
    channel_key: str = ""
    min_value: float | None = None
    max_value: float | None = None
    equals: float | int | bool | str | None = None
    blocking: bool = True


@dataclass(frozen=True)
class VqActionDef:
    action_id: str
    name: str
    category: ActionKind
    wire_kind: WireKind
    lid: int
    description: str
    group: str
    parameters: tuple[ParamDef, ...] = ()
    preconditions: tuple[PrecondDef, ...] = ()
    safety_warning: str = ""
    requires_confirmation: bool = True
    commits_nvm: bool = False
    requires_keepalive: bool = False
    supports_update: bool = False
    supports_poll: bool = False
    exclusive_target: bool = True
    order: int = 100
    target_id: str = VQ_ECM_TARGET_ID


WS_MODE_CHOICES: tuple[ChoiceDef, ...] = (
    ChoiceDef("apply", "Apply (RAM only)", "Apply adjustment without committing to EEPROM"),
    ChoiceDef("store", "Store (Commit EEPROM)", "Apply and commit adjustment to ECU EEPROM"),
    ChoiceDef("clear", "Reset / Finish (0xFF)", "Clear adjustment and finish work support"),
)

WS_MODE_MAP: dict[str, int] = {
    "apply": NISSAN_WORK_SUPPORT_APPLY,
    "store": NISSAN_WORK_SUPPORT_STORE,
    "clear": NISSAN_WORK_SUPPORT_FINISH,
}


VQ_SERVICE_ACTION_DEFS: tuple[VqActionDef, ...] = (
    # --- Active Tests (SID 0x30) ---
    VqActionDef(
        action_id="nissan.vq.at.power_balance",
        name="Power Balance (Cylinder Cut 1-6)",
        category="active_test",
        wire_kind="io_control",
        lid=0x0C,
        group="Active Tests (0x30)",
        description="Temporarily disable fuel injection on selected cylinder (Group 1 IOLID 0x0C).",
        parameters=(
            ParamDef(
                name="cylinder",
                label="Cylinder",
                kind="enum",
                default=1,
                choices=tuple(ChoiceDef(i, f"Cylinder {i}") for i in range(1, 7)),
            ),
        ),
        preconditions=(
            PrecondDef(
                precondition_id="engine_running",
                label="Engine running (RPM >= 400)",
                channel_key="rpm",
                min_value=400.0,
                blocking=False,
            ),
        ),
        safety_warning="Cuts fuel injection on the selected cylinder until stopped.",
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=0x0C not in NISSAN_IO_CONCURRENT_GROUP1_LIDS,
        order=10,
    ),
    VqActionDef(
        action_id="nissan.vq.at.cooling_fan",
        name="Cooling Fan Duty Override",
        category="active_test",
        wire_kind="io_control",
        lid=0x4E,
        group="Active Tests (0x30)",
        description="Command radiator cooling fan PWM duty (IOLID 0x4E, 0-100%).",
        parameters=(
            ParamDef(
                name="duty_pct",
                label="Fan Duty",
                kind="int",
                default=50,
                min_value=0,
                max_value=100,
                step=5,
                unit="%",
            ),
        ),
        preconditions=(
            PrecondDef(
                precondition_id="hands_clear",
                label="Keep hands and tools clear of radiator fans",
            ),
        ),
        safety_warning="Cooling fans will spin immediately at commanded duty.",
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=15,
    ),
    VqActionDef(
        action_id="nissan.vq.at.fuel_injection",
        name="Fuel Injection Trim Override",
        category="active_test",
        wire_kind="io_control",
        lid=0x02,
        group="Active Tests (0x30)",
        description=(
            "Command temporary fuel injection trim (-25% to +25%, IOLID 0x02; inhibits LTFT)."
        ),
        parameters=(
            ParamDef(
                name="trim_pct",
                label="Fuel Trim",
                kind="int",
                default=0,
                min_value=-25,
                max_value=25,
                step=1,
                unit="%",
            ),
        ),
        safety_warning="Alters air-fuel ratio directly; avoid lean trims under load.",
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=20,
    ),
    VqActionDef(
        action_id="nissan.vq.at.ignition_timing",
        name="Ignition Timing Retard Override",
        category="active_test",
        wire_kind="io_control",
        lid=0x03,
        group="Active Tests (0x30)",
        description="Command temporary ignition timing retard (-10 to 0 deg, IOLID 0x03).",
        parameters=(
            ParamDef(
                name="offset_deg",
                label="Timing Offset",
                kind="int",
                default=0,
                min_value=-10,
                max_value=0,
                step=1,
                unit="deg",
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=25,
    ),
    VqActionDef(
        action_id="nissan.vq.at.intake_vtc",
        name="Intake VTC Timing Override (INT/V TIM)",
        category="active_test",
        wire_kind="io_control",
        lid=0x19,
        group="Active Tests (0x30)",
        description=(
            "Command intake camshaft phase (-20 to +20 degCA, IOLID 0x19; "
            "VSS <= 4 km/h, ECT 60-120 C)."
        ),
        parameters=(
            ParamDef(
                name="angle_deg",
                label="Intake VTC Angle",
                kind="int",
                default=0,
                min_value=-20,
                max_value=20,
                step=1,
                unit="degCA",
            ),
        ),
        preconditions=(
            PrecondDef(
                precondition_id="ect_warm",
                label="Coolant Temp 60-120 C",
                channel_key="coolant",
                min_value=60.0,
                max_value=120.0,
                blocking=False,
            ),
            PrecondDef(
                precondition_id="vss_stationary",
                label="Vehicle speed <= 4 km/h",
                channel_key="vehicle_speed_kmh",
                max_value=4.0,
                blocking=False,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=30,
    ),
    VqActionDef(
        action_id="nissan.vq.at.exhaust_vtc",
        name="Exhaust VTC Timing Override (EXH/V TIM)",
        category="active_test",
        wire_kind="io_control",
        lid=0x1D,
        group="Active Tests (0x30)",
        description=(
            "Command exhaust camshaft phase (-20 to +20 degCA, IOLID 0x1D; HR engines only)."
        ),
        parameters=(
            ParamDef(
                name="angle_deg",
                label="Exhaust VTC Angle",
                kind="int",
                default=0,
                min_value=-20,
                max_value=20,
                step=1,
                unit="degCA",
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=35,
    ),
    VqActionDef(
        action_id="nissan.vq.at.purge_valve",
        name="EVAP Purge Control Valve (PURG VOL CONT/V)",
        category="active_test",
        wire_kind="io_control",
        lid=0x09,
        group="Active Tests (0x30)",
        description="Command EVAP purge solenoid duty (0-100% in 0.5% steps, IOLID 0x09).",
        parameters=(
            ParamDef(
                name="duty_pct",
                label="Purge Duty",
                kind="float",
                default=0.0,
                min_value=0.0,
                max_value=100.0,
                step=1.0,
                unit="%",
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=40,
    ),
    VqActionDef(
        action_id="nissan.vq.at.fuel_pump_relay",
        name="Fuel Pump Relay / Fuel Pressure Release",
        category="active_test",
        wire_kind="io_control",
        lid=0x2D,
        group="Active Tests (0x30)",
        description=(
            "Command fuel pump relay OFF/ON (IOLID 0x2D; used for fuel rail depressurization)."
        ),
        parameters=(
            ParamDef(
                name="enabled",
                label="Fuel Pump Relay ON",
                kind="bool",
                default=False,
                description="Uncheck to disable fuel pump and depressurize fuel rail",
            ),
        ),
        safety_warning="Turning fuel pump OFF stalls a running engine.",
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=45,
    ),
    VqActionDef(
        action_id="nissan.vq.at.evap_vent_valve",
        name="EVAP Vent Control Valve (EVAP System Close)",
        category="active_test",
        wire_kind="io_control",
        lid=0x36,
        group="Active Tests (0x30)",
        description=(
            "Command EVAP canister vent control valve (IOLID 0x36; USDM EVAP calibrations)."
        ),
        parameters=(
            ParamDef(
                name="closed",
                label="Close Vent Valve",
                kind="bool",
                default=True,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=50,
    ),
    # --- Work Support Routines (SID 0x31 / 0x32) ---
    VqActionDef(
        action_id="nissan.vq.rt.iavl",
        name="Idle Air Volume Learning (IAVL)",
        category="routine",
        wire_kind="routine",
        lid=0x03,
        group="Work Support Routines (0x31)",
        description=(
            "Run factory Idle Air Volume Learning (RID 0x03 RTASC): requires ECT 70-100 C, "
            "VBatt >= 12.88 V, P/N, VSS 0, fans OFF, A/C and electrical loads OFF."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="ect_iavl",
                label="Coolant Temp 70-100 C",
                channel_key="coolant",
                min_value=70.0,
                max_value=100.0,
                blocking=False,
            ),
            PrecondDef(
                precondition_id="vss_zero",
                label="Vehicle stationary (VSS = 0)",
                channel_key="vehicle_speed_kmh",
                max_value=0.5,
                blocking=False,
            ),
            PrecondDef(
                precondition_id="loads_off",
                label="P/N selected; A/C, steering, and electrical loads OFF",
            ),
        ),
        safety_warning="Modifies stored idle airflow adaptation in ECU EEPROM.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=100,
    ),
    VqActionDef(
        action_id="nissan.vq.rt.ctpl",
        name="Throttle Valve Closed Position Learning",
        category="routine",
        wire_kind="routine",
        lid=0x04,
        group="Work Support Routines (0x31)",
        description=(
            "Run dual-bank closed throttle position relearn (RID 0x04 WSRB04 on supported "
            "Gen2 / facelift layouts; verify live 0x31 bitmap first)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="koeo",
                label="Ignition ON, engine OFF (RPM = 0), foot off accelerator",
            ),
        ),
        safety_warning="Clears stored TPS closed-position learn flags in ECU memory.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=105,
    ),
    VqActionDef(
        action_id="nissan.vq.rt.clear_self_learn",
        name="Clear Self-Learning Control (LTFT Reset)",
        category="routine",
        wire_kind="routine",
        lid=0x06,
        group="Work Support Routines (0x31)",
        description="Reset A/F mixture self-learning adaptation (RID 0x06).",
        safety_warning="Resets stored long-term fuel trim adaptation in ECU memory.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=110,
    ),
    VqActionDef(
        action_id="nissan.vq.rt.exh_vtc_learn",
        name="Exhaust V/T Control Learn Reset",
        category="routine",
        wire_kind="routine",
        lid=0x0C,
        group="Work Support Routines (0x31)",
        description="Reset exhaust CVTC adaptive words (RID 0x0C; HR engines only).",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=115,
    ),
    VqActionDef(
        action_id="nissan.vq.rt.vvel_pos_prep",
        name="VVEL Position Sensor Adjust Prep",
        category="routine",
        wire_kind="routine",
        lid=0x0F,
        group="Work Support Routines (0x31)",
        description=(
            "Trigger VVEL sub-controller position adjustment prep (RID 0x0F; VQ37VHR only)."
        ),
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=120,
    ),
    VqActionDef(
        action_id="nissan.vq.rt.mt_neutral_learn",
        name="6MT Neutral Position Learn (SyncRev)",
        category="routine",
        wire_kind="routine",
        lid=0x10,
        group="Work Support Routines (0x31)",
        description="Calibrate 6MT neutral hall sensor trimmed mean to EEPROM (RID 0x10 WSRB10).",
        preconditions=(
            PrecondDef(
                precondition_id="gear_neutral",
                label="Transmission in Neutral, vehicle stationary",
            ),
        ),
        safety_warning="Writes neutral sensor calibration bytes to ECU EEPROM.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=125,
    ),
    # --- Write Work Support (SID 0x3B) ---
    VqActionDef(
        action_id="nissan.vq.ws.target_ign_timing",
        name="Target Ignition Timing Adjustment",
        category="work_support",
        wire_kind="work_support",
        lid=0x01,
        group="Work Support (0x3B)",
        description=(
            "Adjust target ignition timing offset (-5 to 0 deg retard, LID 0x01; ECT >= 60 C)."
        ),
        parameters=(
            ParamDef(
                name="offset_deg",
                label="Timing Offset",
                kind="int",
                default=0,
                min_value=-5,
                max_value=0,
                step=1,
                unit="deg",
            ),
            ParamDef(
                name="mode",
                label="Operation",
                kind="enum",
                default="apply",
                choices=WS_MODE_CHOICES,
            ),
        ),
        safety_warning="Selecting Store commits timing offset to ECU EEPROM record 0x74.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=200,
    ),
    VqActionDef(
        action_id="nissan.vq.ws.target_idle_rpm",
        name="Target Idle RPM Adjustment",
        category="work_support",
        wire_kind="work_support",
        lid=0x02,
        group="Work Support (0x3B)",
        description="Raise target idle RPM in 25 RPM steps (0 to +250 RPM, LID 0x02).",
        parameters=(
            ParamDef(
                name="offset_rpm",
                label="Idle RPM Offset",
                kind="int",
                default=0,
                min_value=0,
                max_value=250,
                step=25,
                unit="RPM",
            ),
            ParamDef(
                name="mode",
                label="Operation",
                kind="enum",
                default="apply",
                choices=WS_MODE_CHOICES,
            ),
        ),
        safety_warning="Selecting Store commits idle RPM offset to ECU EEPROM record 0x74.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=205,
    ),
    VqActionDef(
        action_id="nissan.vq.ws.vin_registration",
        name="VIN Registration (3B 81 + CRC-16/X-25)",
        category="work_support",
        wire_kind="vin_write",
        lid=0x81,
        group="Work Support (0x3B)",
        description=(
            "Write 17-character uppercase ASCII VIN with little-endian CRC-16/X-25 via "
            "SID 0x3B LID 0x81 and verify readback via SID 0x21 LID 0x81."
        ),
        parameters=(
            ParamDef(
                name="vin",
                label="17-Char VIN",
                kind="string",
                min_length=17,
                max_length=17,
                description="17 uppercase ASCII alphanumeric characters",
            ),
        ),
        safety_warning="Permanently writes VIN and CRC-16/X-25 bytes into ECU EEPROM.",
        commits_nvm=True,
        exclusive_target=True,
        order=210,
    ),
    # --- RE5R05A 5AT TCM K-Line SID 0x14 Work Supports (31000-JK04C 0x00026200) ---
    VqActionDef(
        action_id="nissan.vq.tcm.ws.adaptation_reset",
        name="TCM Adaptation & History Reset (Level 11)",
        category="work_support",
        wire_kind="tcm_sid14_reset",
        lid=11,
        target_id=VQ_TCM_KLINE_TARGET_ID,
        group="TCM K-Line Work Support (0x14)",
        description=(
            "Execute RE5R05A Level 11 NVM adaptation/history reset (13 blocks; preserves "
            "135-byte adaptation BLK 0x0C and valve-body trims BLK 0x00..0x06)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="tcm_koeo_rpm_zero",
                label="Ignition ON, engine OFF (0 RPM)",
                channel_key="tcm:engine_speed",
                max_value=0.0,
                blocking=True,
            ),
            PrecondDef(
                precondition_id="tcm_vss_zero",
                label="Vehicle stationary (0 km/h)",
                channel_key="tcm:vehicle_speed",
                max_value=0.0,
                blocking=True,
            ),
            PrecondDef(
                precondition_id="tcm_selector_reverse",
                label="Selector lever in Reverse (R / 0x8C)",
                blocking=True,
            ),
            PrecondDef(
                precondition_id="tcm_throttle_depressed",
                label="Accelerator pedal depressed (W/O_THL_POS=1 or CLSD_THL_POS=0)",
                blocking=True,
            ),
            PrecondDef(
                precondition_id="tcm_brake_released",
                label="Brake pedal RELEASED (BRAKE_SW=0)",
                blocking=True,
            ),
        ),
        safety_warning=(
            "Clears 13 TCM NVM adaptation/history blocks via SID 0x14. Requires KOEO, "
            "0 RPM, 0 VSS, Reverse, accelerator depressed, and brake pedal RELEASED."
        ),
        commits_nvm=True,
        exclusive_target=True,
        order=300,
    ),
    VqActionDef(
        action_id="nissan.vq.tcm.ws.factory_init",
        name="TCM Full Factory Init (Level 12)",
        category="work_support",
        wire_kind="tcm_sid14_reset",
        lid=12,
        target_id=VQ_TCM_KLINE_TARGET_ID,
        group="TCM K-Line Work Support (0x14)",
        description=(
            "Execute RE5R05A Level 12 full factory NVM init (all 14 blocks including "
            "135-byte shift/TCC adaptation BLK 0x0C; preserves valve-body trims BLK 0x00..0x06)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="tcm_koeo_rpm_zero",
                label="Ignition ON, engine OFF (0 RPM)",
                channel_key="tcm:engine_speed",
                max_value=0.0,
                blocking=True,
            ),
            PrecondDef(
                precondition_id="tcm_vss_zero",
                label="Vehicle stationary (0 km/h)",
                channel_key="tcm:vehicle_speed",
                max_value=0.0,
                blocking=True,
            ),
            PrecondDef(
                precondition_id="tcm_selector_reverse",
                label="Selector lever in Reverse (R / 0x8C)",
                blocking=True,
            ),
            PrecondDef(
                precondition_id="tcm_throttle_depressed",
                label="Accelerator pedal depressed (W/O_THL_POS=1 or CLSD_THL_POS=0)",
                blocking=True,
            ),
            PrecondDef(
                precondition_id="tcm_brake_depressed",
                label="Brake pedal DEPRESSED (BRAKE_SW=1)",
                blocking=True,
            ),
        ),
        safety_warning=(
            "Clears all 14 TCM NVM adaptation/history blocks including 135-byte BLK 0x0C "
            "via SID 0x14. Requires KOEO, 0 RPM, 0 VSS, Reverse, accelerator depressed, "
            "and brake pedal DEPRESSED."
        ),
        commits_nvm=True,
        exclusive_target=True,
        order=305,
    ),
)

VQ_ACTIONS_BY_ID: dict[str, VqActionDef] = {item.action_id: item for item in VQ_SERVICE_ACTION_DEFS}

__all__ = [
    "VQ_ACTIONS_BY_ID",
    "VQ_ECM_TARGET_ID",
    "VQ_SERVICE_ACTION_DEFS",
    "VQ_TCM_KLINE_TARGET_ID",
    "WS_MODE_CHOICES",
    "WS_MODE_MAP",
    "ActionKind",
    "ChoiceDef",
    "ParamDef",
    "PrecondDef",
    "VqActionDef",
    "WireKind",
]
