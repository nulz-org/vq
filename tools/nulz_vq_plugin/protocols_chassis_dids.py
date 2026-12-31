"""CONSULT-III Plus verified chassis/drivetrain DID catalogs and module profiles.

Covers FM-platform (V36/G35/G37/Z34/FX/M) CAN (``PR_DiagOnCANSpecA``/``SpecB``) and early-V36
K-Line (``PR_DDL2``) diagnostic modules:
- ALL MODE AWD / 4WD: CAN ``0x748/0x768`` (EV 778) and K-Line ``0x22`` (EV 371, JK500).
- ABS / VDC / TCS: CAN ``0x740/0x760`` (EV 603/681) and K-Line ``0x28`` (EV 604).
- TCM 7AT CAN ``0x7E1/0x7E9`` (RE7R01A, EV 298/912).
- 4WAS Main / RAS / HICAS CAN ``0x753/0x773`` (EV 321), 4WAS Front ``0x701/0x721`` (EV 124).
- EPS / EHPS CAN ``0x742/0x762`` (EV 754/774/1032/593/469).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from nulz_studio_sdk import DtcEntry, ProtocolError, ProtocolParameter, decode_j2012_dtc

from .protocols_tcm_codec import TCM_DDL2_MONITOR_MAX_BYTES

if TYPE_CHECKING:
    from collections.abc import Sequence

ChassisTransportKind = Literal["can", "kline"]

VQ_AWD_CAN_TARGET_ID = "nissan.vq.awd"
VQ_AWD_KLINE_TARGET_ID = "nissan.vq.awd_kline"
VQ_ABS_CAN_TARGET_ID = "nissan.vq.abs"
VQ_ABS_KLINE_TARGET_ID = "nissan.vq.abs_kline"
VQ_TCM_CAN_TARGET_ID = "nissan.vq.tcm_can"
VQ_4WAS_MAIN_TARGET_ID = "nissan.vq.4was_main"
VQ_4WAS_FRONT_TARGET_ID = "nissan.vq.4was_front"
VQ_EPS_CAN_TARGET_ID = "nissan.vq.eps"

_AWD_MODE_2BIT_MAP: tuple[tuple[int, float], ...] = ((0, 1.0), (2, 2.0), (1, 3.0))


@dataclass(frozen=True)
class ChassisDidSpec:
    """Declarative Nissan SID ``0x22`` scalar or bitfield DID decoder specification."""

    key: str
    label: str
    group: str
    unit: str
    digits: int
    did: int
    wire_length: int = 1
    signed: bool = False
    scale: float = 1.0
    offset: float = 0.0
    bit_shift: int | None = None
    bit_width: int = 1
    invert_bit: bool = False
    mask: int | None = None
    value_map: tuple[tuple[int, float], ...] = ()
    byte_offset: int = 0
    description: str = ""

    def decode(self, raw: bytes) -> float:
        """Decode big-endian SID ``0x22`` payload bytes into engineering units."""
        end = self.byte_offset + self.wire_length
        if len(raw) < end:
            raise ProtocolError(
                f"DID 0x{self.did:04X} ({self.key}) returned {len(raw)} B (expected >= {end} B)"
            )
        chunk = raw[self.byte_offset : end]
        if self.bit_shift is not None:
            val = int.from_bytes(chunk, "big", signed=False)
            bit_mask = (1 << self.bit_width) - 1
            extracted = (val >> self.bit_shift) & bit_mask
            if self.invert_bit and self.bit_width == 1:
                extracted = 0 if extracted else 1
            if self.value_map:
                for raw_code, mapped in self.value_map:
                    if extracted == raw_code:
                        return mapped
                return 0.0
            return float(extracted)
        raw_int = int.from_bytes(chunk, "big", signed=self.signed)
        if self.mask is not None:
            raw_int &= self.mask
        return float(raw_int) * self.scale + self.offset

    def to_parameter(self, prefix: str) -> ProtocolParameter:
        """Project this DID spec to a ``nulz_studio_sdk.ProtocolParameter``."""
        if self.wire_length == 1:
            storage = "int8" if self.signed else "uint8"
        elif self.wire_length == 4:
            storage = "int32" if self.signed else "uint32"
        else:
            storage = "int16" if self.signed else "uint16"
        if self.bit_shift is not None:
            param_id = f"0x{self.did:04X}:b{self.bit_shift}"
        elif self.byte_offset > 0:
            param_id = f"0x{self.did:04X}@{self.byte_offset}"
        else:
            param_id = f"0x{self.did:04X}"
        return ProtocolParameter(
            key=f"{prefix}:{self.key}",
            param_id=param_id,
            label=self.label,
            group=self.group,
            unit=self.unit,
            digits=self.digits,
            numeric=True,
            description=self.description or f"SID 0x22 DID {param_id}",
            length=self.wire_length,
            bit=self.bit_shift,
            storage_type=storage,
            endian="big",
        )


@dataclass(frozen=True)
class ChassisModuleProfile:
    """Declarative diagnostic/live-data profile for one chassis/drivetrain ECU variant."""

    profile_id: str
    target_id: str
    display_name: str
    key_prefix: str
    transport_kind: ChassisTransportKind
    dids: tuple[ChassisDidSpec, ...]
    default_poll_keys: tuple[str, ...]
    bitmap_banks: tuple[int, ...]
    default_tx_id: int = 0
    default_rx_id: int = 0
    default_target_addr: int = 0
    default_source_addr: int = 0xF1
    supports_0xac: bool = False
    max_0xac_entries: int = 12
    prefer_2183_ecu_id: bool = False


def _d(  # noqa: PLR0913
    key: str,
    label: str,
    group: str,
    did: int,
    *,
    u: str = "",
    dg: int = 0,
    w: int = 1,
    s: bool = False,
    k: float = 1.0,
    b: float = 0.0,
) -> ChassisDidSpec:
    return ChassisDidSpec(key, label, group, u, dg, did, w, s, k, b)


def _bit(  # noqa: PLR0913
    key: str,
    label: str,
    did: int,
    msb: int,
    *,
    w: int = 1,
    inv: bool = False,
    grp: str = "Flags",
    vmap: tuple[tuple[int, float], ...] = (),
) -> ChassisDidSpec:
    return ChassisDidSpec(
        key,
        label,
        grp,
        "",
        0,
        did,
        1,
        bit_shift=8 - (msb + w),
        bit_width=w,
        invert_bit=inv,
        value_map=vmap,
    )


def _cdiag(key: str, label: str, did: int) -> ChassisDidSpec:
    return ChassisDidSpec(
        key,
        label,
        "CAN Diagnostics",
        "",
        0,
        did,
        1,
        mask=0x3F,
        description=f"DDL2 CAN diagnostic counter (DID 0x{did:04X} & 0x3F)",
    )


# ---------------------------------------------------------------------------
# ALL MODE AWD / 4WD (K-Line PR_DDL2 0x22, C3P EV=371, field-verified JK500)
# ---------------------------------------------------------------------------

AWD_KLINE_DIDS: tuple[ChassisDidSpec, ...] = (
    _d("wheel_speed_fr_coarse_kmh", "FR Wheel Speed (Coarse)", "Wheels", 0x1102, u="km/h"),
    _d("wheel_speed_fl_coarse_kmh", "FL Wheel Speed (Coarse)", "Wheels", 0x1103, u="km/h"),
    _d("wheel_speed_rr_coarse_kmh", "RR Wheel Speed (Coarse)", "Wheels", 0x1104, u="km/h"),
    _d("wheel_speed_rl_coarse_kmh", "RL Wheel Speed (Coarse)", "Wheels", 0x1105, u="km/h"),
    _d("battery_v", "Battery Voltage", "Power", 0x1106, u="V", dg=2, k=0.12),
    _d("decel_g", "Decel G-Sensor", "Dynamics", 0x1107, u="G", dg=2, k=0.01, b=-1.28),
    _d("g_sensor_v", "G-Sensor Voltage", "Dynamics", 0x1108, u="V", dg=2, k=0.12),
    _d("throttle_pos_pct", "Throttle Position", "Powertrain", 0x1109, u="%", dg=1, k=0.5),
    _d("ets_solenoid_fine_a", "ETS Solenoid Current (Fine)", "AWD", 0x110A, u="A", dg=3, k=0.004),
    _d("request_torque_nm", "Request Engine Torque", "Powertrain", 0x110B, u="Nm", k=3.0, b=150.0),
    _d("current_torque_nm", "Current Engine Torque", "Powertrain", 0x110C, u="Nm", k=3.0, b=150.0),
    _d("accel_pos_pct", "Accel Pedal Position", "Powertrain", 0x110D, u="%", dg=1, k=0.392),
    _d("target_torque_nm", "Target Torque", "AWD", 0x110E, u="Nm", k=2.0),
    _d("req_com_torque_nm", "VDC Request Torque", "AWD", 0x110F, u="Nm", k=5.0),
    _d("ets_solenoid_a", "ETS Solenoid Current", "AWD", 0x1110, u="A", dg=2, k=0.02),
    _d("wheel_speed_fr_kmh", "FR Wheel Speed", "Wheels", 0x1202, u="km/h", dg=2, w=2, k=1 / 256),
    _d("wheel_speed_fl_kmh", "FL Wheel Speed", "Wheels", 0x1203, u="km/h", dg=2, w=2, k=1 / 256),
    _d("wheel_speed_rr_kmh", "RR Wheel Speed", "Wheels", 0x1204, u="km/h", dg=2, w=2, k=1 / 256),
    _d("wheel_speed_rl_kmh", "RL Wheel Speed", "Wheels", 0x1205, u="km/h", dg=2, w=2, k=1 / 256),
    _d("ets_tets_kgm", "ETS Transfer Torque (TETS)", "AWD", 0x1206, u="kgm", dg=2, w=2, k=1 / 256),
    _d("ets_tdv_kgm", "ETS Speed-Diff Torque (TDV)", "AWD", 0x1207, u="kgm", dg=2, w=2, k=1 / 256),
    _d("ets_teng_kgm", "ETS Engine Torque (TENG)", "AWD", 0x1208, u="kgm", dg=2, w=2, k=1 / 256),
    _d("ets_lockt_kgm", "ETS Lock Torque (LOCKT)", "AWD", 0x1209, u="kgm", dg=2, w=2, k=1 / 256),
    _bit("eng_speed_sig", "Engine Speed Signal", 0x1301, 2, grp="Switches"),
    _bit("stop_lamp_sw", "Stop Lamp Switch", 0x1301, 3, inv=True, grp="Switches"),
    _bit("reverse_pos_sig", "Reverse Position Signal", 0x1301, 4, grp="Switches"),
    _bit("snow_mode_sw", "Snow Mode Switch", 0x1301, 5, grp="Switches"),
    _bit("air_bleed_sw", "Air Bleed Switch", 0x1301, 6, inv=True, grp="Switches"),
    _bit("pressure_sw", "Pressure Switch", 0x1301, 7, grp="Switches"),
    _bit("awd_warn_lamp", "4WD Warning Lamp", 0x1302, 4, inv=True, grp="Outputs"),
    _bit("ets_actuator", "ETS Actuator", 0x1302, 5, inv=True, grp="Outputs"),
    _bit("ets_motor_rly", "ETS Motor Relay", 0x1302, 6, inv=True, grp="Outputs"),
    _bit("ets_motor", "ETS Motor", 0x1302, 7, inv=True, grp="Outputs"),
    _bit("dis_tire_mon", "Tire Diff Mon", 0x1304, 2, w=2, grp="AWD", vmap=_AWD_MODE_2BIT_MAP),
    _bit("awd_mode_mon", "4WD Mode Mon", 0x1304, 4, w=2, grp="AWD", vmap=_AWD_MODE_2BIT_MAP),
    _bit("awd_mode_sw", "4WD Mode SW", 0x1304, 6, w=2, grp="Switches", vmap=_AWD_MODE_2BIT_MAP),
    _bit("ecm_etscanok", "ECM ETS CAN OK", 0x1305, 0),
    _bit("ecm_etcok", "ECM ETC OK", 0x1305, 1),
    _bit("vdc_act", "VDC Active", 0x1305, 2),
    _bit("tcs_flag_bmr", "TCS Flag BMR", 0x1305, 3),
    _bit("tcs_flag_amr", "TCS Flag AMR", 0x1305, 4),
    _bit("abs_act", "ABS Active", 0x1305, 5),
    _bit("ebd_ope_flag", "EBD Operating", 0x1305, 6),
    _bit("parking_brake_sw", "Parking Brake Switch", 0x1305, 7, grp="Switches"),
    _bit("ets_ftemp", "ETS High Fluid Temp Flag", 0x1306, 3, grp="AWD"),
    _bit("ets_mode", "ETS Operating Mode", 0x1306, 4, w=2, grp="AWD"),
    _cdiag("can_busoff_diag", "CAN Bus-Off Diag", 0x1603),
    _cdiag("can_tx_diag", "CAN Transmit Diag", 0x1604),
    _cdiag("can_ecm_diag", "CAN ECM Comm Diag", 0x1605),
    _cdiag("can_abs_diag", "CAN ABS/VDC Comm Diag", 0x1606),
    _cdiag("can_meter_diag", "CAN Meter Comm Diag", 0x1607),
    _cdiag("can_tcm_diag", "CAN TCM Comm Diag", 0x160D),
    _cdiag("can_strg_diag", "CAN Steering Comm Diag", 0x1612),
)

AWD_KLINE_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "awd:ets_solenoid_a",
    "awd:wheel_speed_fr_kmh",
    "awd:wheel_speed_fl_kmh",
    "awd:wheel_speed_rr_kmh",
    "awd:wheel_speed_rl_kmh",
    "awd:ets_tets_kgm",
)

# ---------------------------------------------------------------------------
# ALL MODE AWD / 4WD (CAN PR_DiagOnCANSpecB 0x748/0x768, C3P EV=778)
# ---------------------------------------------------------------------------

AWD_CAN_DIDS: tuple[ChassisDidSpec, ...] = (
    _d("battery_v", "Battery Voltage", "Power", 0x1101, u="V", dg=2, k=0.12),
    _d("throttle_pos_pct", "Throttle Position", "Powertrain", 0x1102, u="%", dg=1, k=0.5),
    _d("ets_solenoid_a", "ETS Solenoid Current", "AWD", 0x1103, u="A", dg=2, k=0.02),
    _d("req_eng_torque_nm", "Request Engine Torque", "Powertrain", 0x1104, u="Nm", k=3.0, b=-50.0),
    _d("est_eng_torque_nm", "Estimated Eng Torque", "Powertrain", 0x1105, u="Nm", k=3.0, b=-50.0),
    _d("accel_pos_pct", "Accel Pedal Position", "Powertrain", 0x1106, u="%", dg=1, k=100 / 255),
    _d("target_tcs_torque_nm", "Target TCS Torque", "AWD", 0x1107, u="Nm", k=2.0),
    _d("vdc_req_torque_nm", "VDC Request Drive Torque", "AWD", 0x1108, u="Nm", k=5.0),
    _d("atf_temp_c", "Transmission Fluid Temp", "Temperatures", 0x110E, u="degC", b=-40.0),
    _d("coolant_temp_c", "Engine Coolant Temp", "Temperatures", 0x1113, u="degC", b=-40.0),
    _d("coupling_temp", "Coupling Temperature", "Temperatures", 0x1114, u="degC"),
    _d("wheel_speed_fr_kmh", "FR Wheel Speed", "Wheels", 0x1201, u="km/h", dg=2, w=2, k=1 / 256),
    _d("wheel_speed_fl_kmh", "FL Wheel Speed", "Wheels", 0x1202, u="km/h", dg=2, w=2, k=1 / 256),
    _d("wheel_speed_rr_kmh", "RR Wheel Speed", "Wheels", 0x1203, u="km/h", dg=2, w=2, k=1 / 256),
    _d("wheel_speed_rl_kmh", "RL Wheel Speed", "Wheels", 0x1204, u="km/h", dg=2, w=2, k=1 / 256),
    _d("split_torque_kgm", "4WD Split Torque", "AWD", 0x1205, u="kgm", dg=2, w=2, k=1 / 256),
    _d(
        "rev_inhibit_torque_kgm",
        "Reverse Inhibit Trq",
        "AWD",
        0x1206,
        u="kgm",
        dg=2,
        w=2,
        k=1 / 256,
    ),
    _d("drive_dist_torque_kgm", "Drive Dist Torque", "AWD", 0x1207, u="kgm", dg=2, w=2, k=1 / 256),
    _d("lock_torque_kgm", "Lock Torque", "AWD", 0x1208, u="kgm", dg=2, w=2, k=1 / 256),
    _d(
        "steering_angle_deg",
        "Steering Angle",
        "Dynamics",
        0x1209,
        u="deg",
        dg=1,
        w=2,
        s=True,
        k=0.1,
    ),
    _d("torque_limit_kgm", "Torque Limit", "AWD", 0x120A, u="kgm", dg=2, w=2, k=1 / 256),
    _d(
        "tire_diff_torque_limit_kgm",
        "Tire Diff Limit",
        "AWD",
        0x120B,
        u="kgm",
        dg=2,
        w=2,
        k=1 / 256,
    ),
    _d("yaw_rate_deg_s", "Yaw Rate", "Dynamics", 0x120C, u="deg/s", dg=1, w=2, s=True, k=0.1),
    _d(
        "target_yaw_rate_deg_s",
        "Target Yaw Rate",
        "Dynamics",
        0x120D,
        u="deg/s",
        dg=1,
        w=2,
        s=True,
        k=0.1,
    ),
    _d("vdc_malf_sig", "VDC Malfunction Signal", "Flags", 0x1301),
    _d("str_angle_sen_status", "Steering Angle Sensor Status", "Flags", 0x1302),
    _d("ets_actuator", "ETS Actuator", "Outputs", 0x1303),
    _d("awd_warn_lamp", "4WD Warning Lamp", "Outputs", 0x1304),
    _d("stop_lamp_sw", "Stop Lamp Switch", "Switches", 0x1305),
    _d("eng_speed_sig", "Engine Speed Signal", "Switches", 0x1306),
    _d("awd_mode_sw", "4WD Mode Switch", "Switches", 0x1307),
    _d("awd_mode_mon", "4WD Mode Monitor", "AWD", 0x1308),
    _d("dis_tire_mon", "Tire Size Diff Monitor", "AWD", 0x1309),
    _d("parking_brake_sw", "Parking Brake Switch", "Switches", 0x130A),
    _d("abs_ope_sig", "ABS Operating Signal", "Flags", 0x130B),
    _d("tcs_eng_ope_sig", "TCS Engine Control Active", "Flags", 0x130C),
    _d("tcs_brk_ope_sig", "TCS Brake Control Active", "Flags", 0x130D),
    _d("vdc_ope_sig", "VDC Operating Signal", "Flags", 0x130E),
    _d("awd_trq_split_stat", "4WD Torque Split Control", "AWD", 0x1310),
    _d("awd_drive_protect", "4WD Drive Protection", "AWD", 0x1311),
    _d("clutch_hi_temp_1", "Clutch High Temp Signal 1", "AWD", 0x1314),
    _d("clutch_hi_temp_2", "Clutch High Temp Signal 2", "AWD", 0x1315),
)

AWD_CAN_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "awd:ets_solenoid_a",
    "awd:wheel_speed_fr_kmh",
    "awd:wheel_speed_fl_kmh",
    "awd:wheel_speed_rr_kmh",
    "awd:wheel_speed_rl_kmh",
    "awd:split_torque_kgm",
    "awd:drive_dist_torque_kgm",
    "awd:battery_v",
    "awd:throttle_pos_pct",
    "awd:awd_warn_lamp",
    "awd:parking_brake_sw",
)

# ---------------------------------------------------------------------------
# ABS / VDC / TCS (shared DID map across CAN EV=603/681 and K-Line EV=604)
# ---------------------------------------------------------------------------

_ABS_COMMON_DIDS: tuple[ChassisDidSpec, ...] = (
    # C3P EV=603/604 ordering: 0x1102=FL, 0x1103=FR, 0x1104=RL, 0x1105=RR.
    _d("wheel_speed_fl_kmh", "FL Wheel Speed", "Wheels", 0x1102, u="km/h"),
    _d("wheel_speed_fr_kmh", "FR Wheel Speed", "Wheels", 0x1103, u="km/h"),
    _d("wheel_speed_rl_kmh", "RL Wheel Speed", "Wheels", 0x1104, u="km/h"),
    _d("wheel_speed_rr_kmh", "RR Wheel Speed", "Wheels", 0x1105, u="km/h"),
    _d("ref_speed_kmh", "Reference Vehicle Speed", "Wheels", 0x1107, u="km/h"),
    _d("battery_v_1108", "Battery Voltage (0x1108)", "Power", 0x1108, u="V", dg=2, k=37 / 510),
    _d("decel_g_1109", "Decel G (0x1109)", "Dynamics", 0x1109, u="G", dg=2, k=4 / 255, b=-2.0),
    _d("accel_pos_pct", "Accel Pedal Position", "Powertrain", 0x1115, u="%", dg=1, k=0.5),
    _d("side_g_ms2", "Lateral G-Sensor", "Dynamics", 0x1117, u="m/s2", dg=2, s=True, k=0.19),
    _d("battery_v_1118", "Battery Voltage (0x1118)", "Power", 0x1118, u="V", dg=2, k=0.078),
    _d("battery_v_1119", "Battery Voltage (0x1119)", "Power", 0x1119, u="V", dg=2, k=0.12),
    _d("decel_g", "Decel G-Sensor", "Dynamics", 0x111A, u="G", dg=2, k=0.01, b=-1.28),
    _d("g_sensor_v", "G-Sensor Voltage", "Dynamics", 0x111B, u="V", dg=2, k=0.12),
    _d("battery_v", "Battery Voltage", "Power", 0x111C, u="V", dg=2, k=0.08),
    _d(
        "engine_speed_1202_rpm",
        "Engine Speed (0x1202)",
        "Powertrain",
        0x1202,
        u="rpm",
        w=2,
        k=3.125,
    ),
    _d(
        "steering_angle_deg",
        "Steering Angle",
        "Dynamics",
        0x1208,
        u="deg",
        dg=1,
        w=2,
        s=True,
        k=0.1,
    ),
    _d(
        "brake_pressure_bar",
        "Master Brake Press",
        "Brakes",
        0x1209,
        u="bar",
        dg=2,
        w=2,
        s=True,
        k=0.3255,
    ),
    _d("engine_rpm_120a", "Engine RPM (0x120A)", "Powertrain", 0x120A, u="rpm", w=2),
    _d("vso_kmh", "Vehicle Speed Output (VSO)", "Wheels", 0x120B, u="km/h", dg=2, w=2, k=0.01),
    # High-resolution wheel RPM (1/24 RPM/LSB): 0x120C=FR, 0x120D=FL, 0x120E=RR, 0x120F=RL.
    _d("wheel_rpm_fr", "FR Wheel Speed (RPM)", "Wheels", 0x120C, u="rpm", dg=2, w=2, k=1 / 24),
    _d("wheel_rpm_fl", "FL Wheel Speed (RPM)", "Wheels", 0x120D, u="rpm", dg=2, w=2, k=1 / 24),
    _d("wheel_rpm_rr", "RR Wheel Speed (RPM)", "Wheels", 0x120E, u="rpm", dg=2, w=2, k=1 / 24),
    _d("wheel_rpm_rl", "RL Wheel Speed (RPM)", "Wheels", 0x120F, u="rpm", dg=2, w=2, k=1 / 24),
    _d("yaw_rate_deg_s", "Yaw Rate", "Dynamics", 0x1210, u="deg/s", dg=2, w=2, s=True, k=0.2715),
    _d("engine_rpm", "Engine RPM", "Powertrain", 0x1213, u="rpm", w=2, k=0.125),
    _d(
        "brake_pressure_2_bar",
        "Brake Press 2",
        "Brakes",
        0x1214,
        u="bar",
        dg=2,
        w=2,
        s=True,
        k=0.3255,
    ),
    _bit("slip_lamp", "SLIP Indicator Lamp", 0x1303, 0, grp="Outputs"),
    _bit("vdc_off_sw", "VDC OFF Switch", 0x1303, 1, grp="Switches"),
    _bit("vdc_off_lamp", "VDC OFF Indicator Lamp", 0x1303, 2, grp="Outputs"),
    _bit("actuator_rly", "ABS Actuator Relay", 0x1303, 3, grp="Outputs"),
    _bit("motor_rly", "ABS Motor Relay", 0x1303, 4, grp="Outputs"),
    _bit("abs_warn_lamp", "ABS Warning Lamp", 0x1303, 5, grp="Outputs"),
    _bit("stop_lamp_sw", "Stop Lamp Switch", 0x1303, 6, grp="Switches"),
    _bit("m_mode_sig", "Manual Mode Signal", 0x1304, 2, grp="Switches"),
    _bit("snow_mode_sw", "Snow Mode Switch", 0x1304, 7, grp="Switches"),
    _bit("vdc_fail_sig", "VDC Fail Signal", 0x1306, 0),
    _bit("tcs_fail_sig", "TCS Fail Signal", 0x1306, 1),
    _bit("abs_fail_sig", "ABS Fail Signal", 0x1306, 2),
    _bit("ebd_fail_sig", "EBD Fail Signal", 0x1306, 3),
    _bit("vdc_signal", "VDC Operating Signal", 0x1306, 4),
    _bit("tcs_signal", "TCS Operating Signal", 0x1306, 5),
    _bit("abs_signal", "ABS Operating Signal", 0x1306, 6),
    _bit("ebd_signal", "EBD Operating Signal", 0x1306, 7),
    _bit("next_gear", "Next Gear Position", 0x1307, 2, w=3, grp="Powertrain"),
    _bit("gear", "Current Gear", 0x1307, 5, w=3, grp="Powertrain"),
    _bit("parking_brake_sw", "Parking Brake Switch", 0x130D, 5, grp="Switches"),
    _bit("brake_fluid_low_sw", "Brake Fluid Level Switch", 0x130D, 6, grp="Switches"),
)

ABS_CAN_DIDS: tuple[ChassisDidSpec, ...] = (
    *_ABS_COMMON_DIDS,
    _d("fl_press_bar", "FL Brake Press", "Brakes", 0x1216, u="bar", dg=2, w=2, s=True, k=0.3255),
    _d("fr_press_bar", "FR Brake Press", "Brakes", 0x1217, u="bar", dg=2, w=2, s=True, k=0.3255),
    _d("rl_press_bar", "RL Brake Press", "Brakes", 0x1218, u="bar", dg=2, w=2, s=True, k=0.3255),
    _d("rr_press_bar", "RR Brake Press", "Brakes", 0x1219, u="bar", dg=2, w=2, s=True, k=0.3255),
)

ABS_KLINE_DIDS: tuple[ChassisDidSpec, ...] = (
    *_ABS_COMMON_DIDS,
    _cdiag("can_busoff_diag", "CAN Bus-Off Diag", 0x1603),
    _cdiag("can_tx_diag", "CAN Transmit Diag", 0x1604),
    _cdiag("can_ecm_diag", "CAN ECM Comm Diag", 0x1605),
    _cdiag("can_meter_diag", "CAN Meter Comm Diag", 0x1607),
    _cdiag("can_tcm_diag", "CAN TCM Comm Diag", 0x160D),
    _cdiag("can_strg_diag", "CAN Steering Comm Diag", 0x1612),
    _cdiag("can_awd_diag", "CAN AWD Comm Diag", 0x162B),
    _cdiag("can_4was_diag", "CAN 4WAS Main Comm Diag", 0x162D),
)

ABS_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "abs:wheel_speed_fr_kmh",
    "abs:wheel_speed_fl_kmh",
    "abs:wheel_speed_rr_kmh",
    "abs:wheel_speed_rl_kmh",
    "abs:steering_angle_deg",
    "abs:brake_pressure_bar",
    "abs:yaw_rate_deg_s",
    "abs:side_g_ms2",
    "abs:decel_g",
    "abs:stop_lamp_sw",
    "abs:vdc_signal",
    "abs:tcs_signal",
    "abs:abs_signal",
)

# ---------------------------------------------------------------------------
# K-Line PR_DDL2 stateless DTC & 0xAC batch codecs (shared with protocols_chassis_kline)
# ---------------------------------------------------------------------------


def decode_ddl2_sid_a3_dtc_records(body: bytes) -> list[DtcEntry]:
    """Decode DDL2 ``SID 0xA3`` response ``<count> [<hi> <lo> <status> ...]`` (JK500 verified)."""
    if not body:
        return []
    count = min(body[0], len(body[1:]) // 3)
    records = body[1:]
    out: list[DtcEntry] = []
    for idx in range(count):
        off = idx * 3
        raw16 = (records[off] << 8) | records[off + 1]
        if raw16 == 0:
            continue
        code = decode_j2012_dtc(raw16)
        if code is not None:
            out.append(
                DtcEntry(
                    code=code, raw_code=raw16, status="confirmed", status_byte=records[off + 2]
                )
            )
    return out


def pack_chassis_0xac_batches(
    unique_dids: Sequence[ChassisDidSpec], *, max_entries: int = 12
) -> tuple[tuple[ChassisDidSpec, ...], ...]:
    """Partition unique DDL2 DIDs into ``SID 0xAC 81`` + ``21 81 04 01`` batches."""
    limit = max(1, int(max_entries))
    batches: list[tuple[ChassisDidSpec, ...]] = []
    cur: list[ChassisDidSpec] = []
    cur_bytes = 0
    for spec in unique_dids:
        if cur and (cur_bytes + spec.wire_length > TCM_DDL2_MONITOR_MAX_BYTES or len(cur) >= limit):
            batches.append(tuple(cur))
            cur = [spec]
            cur_bytes = spec.wire_length
        else:
            cur.append(spec)
            cur_bytes += spec.wire_length
    if cur:
        batches.append(tuple(cur))
    return tuple(batches)


def unpack_chassis_0xac_batch(raw: bytes, specs: Sequence[ChassisDidSpec]) -> dict[int, bytes]:
    """Decode one ``SID 0x21 0x81`` payload into ``{did: raw_bytes}``."""
    expected = sum(sp.wire_length for sp in specs)
    if len(raw) < expected:
        raise ProtocolError(f"SID 0x21 0x81 returned {len(raw)} B (expected {expected} B)")
    out: dict[int, bytes] = {}
    pos = 0
    for sp in specs:
        out[sp.did] = raw[pos : pos + sp.wire_length]
        pos += sp.wire_length
    return out


# ---------------------------------------------------------------------------
# Profile registries
# ---------------------------------------------------------------------------

CHASSIS_CAN_PROFILES: dict[str, ChassisModuleProfile] = {
    "awd_can": ChassisModuleProfile(
        profile_id="awd_can",
        target_id=VQ_AWD_CAN_TARGET_ID,
        display_name="Nissan ALL MODE AWD / 4WD (CAN)",
        key_prefix="awd",
        transport_kind="can",
        dids=AWD_CAN_DIDS,
        default_poll_keys=AWD_CAN_DEFAULT_POLL_KEYS,
        bitmap_banks=(0x1100, 0x1200, 0x1300),
        default_tx_id=0x748,
        default_rx_id=0x768,
    ),
    "abs_can": ChassisModuleProfile(
        profile_id="abs_can",
        target_id=VQ_ABS_CAN_TARGET_ID,
        display_name="Nissan ABS / VDC / TCS (CAN)",
        key_prefix="abs",
        transport_kind="can",
        dids=ABS_CAN_DIDS,
        default_poll_keys=ABS_DEFAULT_POLL_KEYS,
        bitmap_banks=(0x1100, 0x1120, 0x1200, 0x1300),
        default_tx_id=0x740,
        default_rx_id=0x760,
    ),
    "tcm_can": ChassisModuleProfile(
        profile_id="tcm_can",
        target_id=VQ_TCM_CAN_TARGET_ID,
        display_name="Nissan TCM 7AT (CAN)",
        key_prefix="tcm7",
        transport_kind="can",
        # RE7R01A (C3P EV=298/912) exposes live data via SID 0x21 rather than SID 0x22;
        # keep DID table empty until verified SID 0x21 byte layouts are extracted.
        dids=(),
        default_poll_keys=(),
        bitmap_banks=(),
        default_tx_id=0x7E1,
        default_rx_id=0x7E9,
    ),
    "4was_main": ChassisModuleProfile(
        profile_id="4was_main",
        target_id=VQ_4WAS_MAIN_TARGET_ID,
        display_name="Nissan 4WAS Main / RAS / HICAS",
        key_prefix="4was",
        transport_kind="can",
        # C3P EV=321 data_monitors only contain 0x1401..0x140F Freeze Frame DIDs (FFD01..FFD20);
        # live telemetry uses SID 0x21 and stays disabled until verified layouts are extracted.
        dids=(),
        default_poll_keys=(),
        bitmap_banks=(),
        default_tx_id=0x753,
        default_rx_id=0x773,
    ),
    "4was_front": ChassisModuleProfile(
        profile_id="4was_front",
        target_id=VQ_4WAS_FRONT_TARGET_ID,
        display_name="Nissan 4WAS Front Actuator",
        key_prefix="4was_fr",
        transport_kind="can",
        dids=(),
        default_poll_keys=(),
        bitmap_banks=(),
        default_tx_id=0x701,
        default_rx_id=0x721,
    ),
    "eps_can": ChassisModuleProfile(
        profile_id="eps_can",
        target_id=VQ_EPS_CAN_TARGET_ID,
        display_name="Nissan EPS / EHPS (CAN)",
        key_prefix="eps",
        transport_kind="can",
        # C3P EV=754/774/1032 data_monitors only contain 0x1401..0x1408 Freeze Frame DIDs;
        # live telemetry stays disabled until verified SID 0x21/0x22 live layouts are extracted.
        dids=(),
        default_poll_keys=(),
        bitmap_banks=(),
        default_tx_id=0x742,
        default_rx_id=0x762,
    ),
}

CHASSIS_KLINE_PROFILES: dict[str, ChassisModuleProfile] = {
    "awd_kline": ChassisModuleProfile(
        profile_id="awd_kline",
        target_id=VQ_AWD_KLINE_TARGET_ID,
        display_name="Nissan ALL MODE AWD / 4WD (K-Line)",
        key_prefix="awd",
        transport_kind="kline",
        dids=AWD_KLINE_DIDS,
        default_poll_keys=AWD_KLINE_DEFAULT_POLL_KEYS,
        bitmap_banks=(0x1100, 0x1200, 0x1300, 0x1600),
        default_target_addr=0x22,
        default_source_addr=0xF1,
        supports_0xac=True,
        max_0xac_entries=6,
    ),
    "abs_kline": ChassisModuleProfile(
        profile_id="abs_kline",
        target_id=VQ_ABS_KLINE_TARGET_ID,
        display_name="Nissan ABS / VDC / TCS (K-Line)",
        key_prefix="abs",
        transport_kind="kline",
        dids=ABS_KLINE_DIDS,
        default_poll_keys=ABS_DEFAULT_POLL_KEYS,
        bitmap_banks=(0x1100, 0x1120, 0x1200, 0x1300, 0x1600),
        default_target_addr=0x28,
        default_source_addr=0xF1,
        supports_0xac=True,
        max_0xac_entries=12,
    ),
}

_CAN_PROFILE_BY_TX: dict[int, ChassisModuleProfile] = {
    prof.default_tx_id: prof for prof in CHASSIS_CAN_PROFILES.values()
}
_KLINE_PROFILE_BY_ADDR: dict[int, ChassisModuleProfile] = {
    prof.default_target_addr: prof for prof in CHASSIS_KLINE_PROFILES.values()
}


def resolve_chassis_can_profile(
    profile_id: str | None = None,
    *,
    tx_id: int | None = None,
) -> ChassisModuleProfile:
    """Resolve a CAN chassis profile by explicit ``profile_id`` or ``tx_id``."""
    if profile_id is not None and profile_id.strip():
        key = profile_id.strip().lower()
        prof = CHASSIS_CAN_PROFILES.get(key)
        if prof is None:
            raise ProtocolError(f"unknown CAN chassis module_profile: {profile_id!r}")
        return prof
    if tx_id is not None:
        prof = _CAN_PROFILE_BY_TX.get(int(tx_id))
        if prof is not None:
            return prof
    return CHASSIS_CAN_PROFILES["awd_can"]


def resolve_chassis_kline_profile(
    profile_id: str | None = None,
    *,
    target_addr: int | None = None,
) -> ChassisModuleProfile:
    """Resolve a K-Line chassis profile by explicit ``profile_id`` or ``target_addr``."""
    if profile_id is not None and profile_id.strip():
        key = profile_id.strip().lower()
        prof = CHASSIS_KLINE_PROFILES.get(key)
        if prof is None:
            raise ProtocolError(f"unknown K-Line chassis module_profile: {profile_id!r}")
        return prof
    if target_addr is not None:
        prof = _KLINE_PROFILE_BY_ADDR.get(int(target_addr) & 0xFF)
        if prof is not None:
            return prof
    return CHASSIS_KLINE_PROFILES["awd_kline"]


ALL_CHASSIS_CHANNEL_KEYS: frozenset[str] = frozenset(
    f"{prof.key_prefix}:{spec.key}"
    for prof in (*CHASSIS_CAN_PROFILES.values(), *CHASSIS_KLINE_PROFILES.values())
    for spec in prof.dids
)

__all__ = [
    "ABS_CAN_DIDS",
    "ABS_DEFAULT_POLL_KEYS",
    "ABS_KLINE_DIDS",
    "ALL_CHASSIS_CHANNEL_KEYS",
    "AWD_CAN_DEFAULT_POLL_KEYS",
    "AWD_CAN_DIDS",
    "AWD_KLINE_DEFAULT_POLL_KEYS",
    "AWD_KLINE_DIDS",
    "CHASSIS_CAN_PROFILES",
    "CHASSIS_KLINE_PROFILES",
    "VQ_4WAS_FRONT_TARGET_ID",
    "VQ_4WAS_MAIN_TARGET_ID",
    "VQ_ABS_CAN_TARGET_ID",
    "VQ_ABS_KLINE_TARGET_ID",
    "VQ_AWD_CAN_TARGET_ID",
    "VQ_AWD_KLINE_TARGET_ID",
    "VQ_EPS_CAN_TARGET_ID",
    "VQ_TCM_CAN_TARGET_ID",
    "ChassisDidSpec",
    "ChassisModuleProfile",
    "ChassisTransportKind",
    "decode_ddl2_sid_a3_dtc_records",
    "pack_chassis_0xac_batches",
    "resolve_chassis_can_profile",
    "resolve_chassis_kline_profile",
    "unpack_chassis_0xac_batch",
]
