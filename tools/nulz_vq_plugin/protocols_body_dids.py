"""CONSULT-III Plus verified body, comfort, lighting, and ADAS DID catalogs & module profiles.

Covers FM-platform (V36/G35/G37/Z34/FX/M/EX) CAN (``PR_DiagOnCANSpecA``/``SpecB``/``PR_UDSOnCAN``)
and K-Line (``PR_DDL2``) modules beyond powertrain/chassis:
- Core comfort/body: HVAC (``0x744/0x764``), TPMS (``0x758/0x778``), Auto Drive Positioner
  (``0x74F/0x76F``), Intelligent Key (``0x74C/0x76C``), Adaptive Front-lighting / AFS
  (``0x75C/0x77C``), and K-Line Head Lamp Levelizer (``0x71``).
- Optional trim-dependent targets: Sonar (``0x74E/0x76E``), Around View Monitor / AVM
  (``0x775/0x776``), Multi AV (``0x747/0x767``), ICC / ADAS (``0x75D/0x77D``), Laser / Radar
  (``0x723/0x735``), Precrash Seatbelt (``0x754/0x774``), Convertible Roof (``0x74B/0x76B``).

Air Bag / SRS (``0x752/0x772``) is intentionally excluded for safety.
"""

from __future__ import annotations

from nulz_studio_sdk import ProtocolError

from .protocols_chassis_dids import (
    CHASSIS_CAN_PROFILES,
    CHASSIS_KLINE_PROFILES,
    ChassisDidSpec,
    ChassisModuleProfile,
)

# Core comfort / body / lighting targets
VQ_HVAC_CAN_TARGET_ID = "nissan.vq.hvac"
VQ_TPMS_CAN_TARGET_ID = "nissan.vq.tpms"
VQ_AUTO_DRIVE_POS_CAN_TARGET_ID = "nissan.vq.auto_drive_pos"
VQ_IKEY_CAN_TARGET_ID = "nissan.vq.ikey"
VQ_AFS_CAN_TARGET_ID = "nissan.vq.afs"
VQ_HEADLAMP_LEVELIZER_KLINE_TARGET_ID = "nissan.vq.headlamp_levelizer"

# Optional trim-dependent targets
VQ_SONAR_CAN_TARGET_ID = "nissan.vq.sonar"
VQ_AVM_CAN_TARGET_ID = "nissan.vq.avm"
VQ_MULTI_AV_CAN_TARGET_ID = "nissan.vq.multi_av"
VQ_ICC_CAN_TARGET_ID = "nissan.vq.icc"
VQ_LASER_RADAR_CAN_TARGET_ID = "nissan.vq.laser_radar"
VQ_PRECRASH_SEATBELT_CAN_TARGET_ID = "nissan.vq.precrash_seatbelt"
VQ_CONVERTIBLE_ROOF_CAN_TARGET_ID = "nissan.vq.convertible_roof"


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
    off: int = 0,
    mask: int | None = None,
    bit_shift: int | None = None,
    bit_width: int = 1,
    desc: str = "",
) -> ChassisDidSpec:
    return ChassisDidSpec(
        key=key,
        label=label,
        group=group,
        unit=u,
        digits=dg,
        did=did,
        wire_length=w,
        signed=s,
        scale=k,
        offset=b,
        bit_shift=bit_shift,
        bit_width=bit_width,
        mask=mask,
        byte_offset=off,
        description=desc,
    )


# ---------------------------------------------------------------------------
# HVAC / Auto A/C (CAN 0x744/0x764, family_id=8)
# FM SpecB uses SID 0x21 for live monitors; Nissan UDS variants (ev=897..1315)
# expose verified SID 0x22 live DIDs below (unsupported DIDs cache cleanly on NRC).
# Variant-conflicting DIDs (0x4009/0x400A 8-bit vs 16-bit & 1.0 vs 0.1 scale,
# 0x4019 X/2-3 vs X-6 vs X-40) are intentionally omitted to avoid mis-scaled
# readings; filtered 1-byte equivalents 0x400D and 0x400F are used instead.
# ---------------------------------------------------------------------------

HVAC_CAN_DIDS: tuple[ChassisDidSpec, ...] = (
    _d("ambient_temp_c", "Ambient Temp Sensor", "Sensors", 0x4008, u="degC", b=-40.0),
    _d("sunload_wm2", "Sunload Sensor", "Sensors", 0x400B, u="W/m2", k=5.0),
    _d("ambient_temp_cal_c", "Ambient Temp (Filtered)", "Sensors", 0x400C, u="degC", b=-40.0),
    _d("in_vehicle_temp_cal_c", "In-Vehicle Temp (Filtered)", "Sensors", 0x400D, u="degC", b=-40.0),
    _d("evaporator_temp_cal_c", "Evaporator Temp (Filtered)", "Sensors", 0x400F, u="degC", b=-40.0),
    _d("sunload_cal_wm2", "Sunload (Filtered)", "Sensors", 0x4010, u="W/m2", k=5.0),
    _d("target_mix_temp_c", "Target Mix Temp (XM)", "Control", 0x4012, u="degC", b=-100.0),
    _d("blower_req", "Blower Fan Request", "Actuators", 0x4013, mask=0x01),
    _d("blower_duty_pct", "Blower Fan Duty", "Actuators", 0x4014, u="%", mask=0x7F),
    _d("compressor_req", "A/C Compressor Request", "Actuators", 0x4015, mask=0x01),
    _d("compressor_ecv_duty_pct", "Compressor ECV Duty", "Actuators", 0x4016, u="%", mask=0x7F),
    _d("compressor_clutch_status", "A/C Compressor Clutch", "Actuators", 0x4017),
    _d("target_evap_temp_c", "Target Evaporator Temp", "Control", 0x4067, u="degC", b=-40.0),
    _d("air_outlet_temp_c", "Air Outlet Temp", "Sensors", 0x40BA, u="degC", b=-40.0),
    _d("blower_cmd_duty_pct", "Blower Command Duty", "Actuators", 0x422F, u="%"),
    _d("intake_door_angle_pct", "Intake Door Position", "Doors", 0x4230, u="%"),
    _d("mode_door_angle_pct", "Mode Door Position", "Doors", 0x4231, u="%"),
    _d("driver_mix_door_pct", "Driver Air Mix Door Position", "Doors", 0x4232, u="%"),
    _d("pass_mix_door_pct", "Passenger Air Mix Door Position", "Doors", 0x4233, u="%"),
    _d("refrigerant_press_bar", "Refrigerant Pressure", "Sensors", 0x426C, u="bar", dg=1, k=0.1),
    _d("battery_v", "Battery Voltage", "Power", 0xD001, u="V", dg=1, k=0.1),
    _d("engine_rpm", "Engine RPM", "Powertrain", 0xF40C, u="rpm", w=2, k=0.125),
    _d("coolant_temp_c", "Engine Coolant Temp", "Powertrain", 0xF467, u="degC", b=-40.0),
)

HVAC_CAN_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "hvac:ambient_temp_c",
    "hvac:in_vehicle_temp_cal_c",
    "hvac:evaporator_temp_cal_c",
    "hvac:sunload_wm2",
    "hvac:blower_duty_pct",
    "hvac:compressor_req",
    "hvac:intake_door_angle_pct",
    "hvac:mode_door_angle_pct",
    "hvac:driver_mix_door_pct",
    "hvac:pass_mix_door_pct",
    "hvac:battery_v",
    "hvac:coolant_temp_c",
)

# ---------------------------------------------------------------------------
# Air Pressure Monitor / TPMS (CAN 0x758/0x778, family_id=21)
# Verified Nissan UDS (ev=789) single-signal DIDs + SpecB/UDS shared 0x1510
# 16-byte 4-wheel sensor IDs (FL/FR/RR/RL) and 0x1608 TPMS On/Off flag.
# ---------------------------------------------------------------------------

TPMS_CAN_DIDS: tuple[ChassisDidSpec, ...] = (
    _d("vehicle_speed_kmh", "Vehicle Speed", "Vehicle", 0x0200, u="km/h", dg=2, w=2, k=0.01),
    _d("pressure_fl_kpa", "FL Tire Pressure", "Pressure", 0x0201, u="kPa", dg=1, k=1.72),
    _d("pressure_fr_kpa", "FR Tire Pressure", "Pressure", 0x0202, u="kPa", dg=1, k=1.72),
    _d("pressure_rr_kpa", "RR Tire Pressure", "Pressure", 0x0203, u="kPa", dg=1, k=1.72),
    _d("pressure_rl_kpa", "RL Tire Pressure", "Pressure", 0x0204, u="kPa", dg=1, k=1.72),
    _d("low_pressure_lamp", "Low Tire Pressure Lamp", "Alerts", 0x0205, mask=0x01),
    _d("warn_buzzer_2", "TPMS Warning Buzzer 2", "Alerts", 0x0206, mask=0x01),
    _d("horn_chirp", "TPMS Horn Chirp", "Alerts", 0x0207, mask=0x01),
    _d("hazard_flash", "TPMS Hazard Turn-On", "Alerts", 0x0208, mask=0x01),
    _d("auto_loc_fl", "FL Auto Location Status", "Status", 0x0209, mask=0x03),
    _d("auto_loc_fr", "FR Auto Location Status", "Status", 0x020A, mask=0x03),
    _d("auto_loc_rr", "RR Auto Location Status", "Status", 0x020B, mask=0x03),
    _d("auto_loc_rl", "RL Auto Location Status", "Status", 0x020C, mask=0x03),
    _d("warn_press_fl_kpa", "FL Warning Threshold", "Thresholds", 0x020D, u="kPa", dg=1, k=1.72),
    _d("warn_press_fr_kpa", "FR Warning Threshold", "Thresholds", 0x020E, u="kPa", dg=1, k=1.72),
    _d("warn_press_rr_kpa", "RR Warning Threshold", "Thresholds", 0x020F, u="kPa", dg=1, k=1.72),
    _d("warn_press_rl_kpa", "RL Warning Threshold", "Thresholds", 0x0210, u="kPa", dg=1, k=1.72),
    _d(
        "set_press_1_fl_kpa", "FL Target Cold Pressure", "Thresholds", 0x0220, u="kPa", dg=1, k=1.72
    ),
    _d(
        "set_press_1_fr_kpa", "FR Target Cold Pressure", "Thresholds", 0x0221, u="kPa", dg=1, k=1.72
    ),
    _d(
        "set_press_1_rr_kpa", "RR Target Cold Pressure", "Thresholds", 0x0222, u="kPa", dg=1, k=1.72
    ),
    _d(
        "set_press_1_rl_kpa", "RL Target Cold Pressure", "Thresholds", 0x0223, u="kPa", dg=1, k=1.72
    ),
    _d("temp_fl_c", "FL Tire Temperature", "Temperature", 0x0224, u="degC", b=-30.0),
    _d("temp_fr_c", "FR Tire Temperature", "Temperature", 0x0225, u="degC", b=-30.0),
    _d("temp_rr_c", "RR Tire Temperature", "Temperature", 0x0226, u="degC", b=-30.0),
    _d("temp_rl_c", "RL Tire Temperature", "Temperature", 0x0227, u="degC", b=-30.0),
    _d(
        "set_press_2_fl_kpa", "FL Target Warm Pressure", "Thresholds", 0x0228, u="kPa", dg=1, k=1.72
    ),
    _d(
        "set_press_2_fr_kpa", "FR Target Warm Pressure", "Thresholds", 0x0229, u="kPa", dg=1, k=1.72
    ),
    _d(
        "set_press_2_rr_kpa", "RR Target Warm Pressure", "Thresholds", 0x022A, u="kPa", dg=1, k=1.72
    ),
    _d(
        "set_press_2_rl_kpa", "RL Target Warm Pressure", "Thresholds", 0x022B, u="kPa", dg=1, k=1.72
    ),
    _d("set_temp_c", "Reference Tire Temp", "Temperature", 0x022C, u="degC", b=-30.0),
    _d("reset_sw", "TPMS Set Switch", "Status", 0x022D, mask=0x01),
    _d("warn_buzzer_3", "TPMS I-Key Buzzer", "Alerts", 0x0258, mask=0x01),
    _d(
        "sensor_id_fl",
        "FL Sensor ID",
        "Sensor IDs",
        0x1510,
        w=4,
        off=0,
        desc="32-bit FL TPMS sensor ID",
    ),
    _d(
        "sensor_id_fr",
        "FR Sensor ID",
        "Sensor IDs",
        0x1510,
        w=4,
        off=4,
        desc="32-bit FR TPMS sensor ID",
    ),
    _d(
        "sensor_id_rr",
        "RR Sensor ID",
        "Sensor IDs",
        0x1510,
        w=4,
        off=8,
        desc="32-bit RR TPMS sensor ID",
    ),
    _d(
        "sensor_id_rl",
        "RL Sensor ID",
        "Sensor IDs",
        0x1510,
        w=4,
        off=12,
        desc="32-bit RL TPMS sensor ID",
    ),
    _d("tpms_enabled", "TPMS Enabled Status", "Status", 0x1608, mask=0x01),
)

TPMS_CAN_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "tpms:pressure_fl_kpa",
    "tpms:pressure_fr_kpa",
    "tpms:pressure_rr_kpa",
    "tpms:pressure_rl_kpa",
    "tpms:temp_fl_c",
    "tpms:temp_fr_c",
    "tpms:temp_rr_c",
    "tpms:temp_rl_c",
    "tpms:low_pressure_lamp",
    "tpms:sensor_id_fl",
    "tpms:sensor_id_fr",
    "tpms:sensor_id_rr",
    "tpms:sensor_id_rl",
)

# ---------------------------------------------------------------------------
# Auto Drive Positioner (CAN 0x74F/0x76F, family_id=37)
# FM SpecA/SpecB uses SID 0x21; UDS ev=1253 exposes single-signal SID 0x22
# Easy Exit settings, slide end-stop learned flags, supply voltage, and speed.
# ---------------------------------------------------------------------------

AUTO_DRIVE_POS_CAN_DIDS: tuple[ChassisDidSpec, ...] = (
    _d("front_slide_learnt", "Front Slide End-Stop Learnt", "Learning", 0x0140, mask=0x01),
    _d("rear_slide_learnt", "Rear Slide End-Stop Learnt", "Learning", 0x0141, mask=0x01),
    _d(
        "easy_exit_seat",
        "Easy Exit Seat Assist",
        "Settings",
        0x0501,
        bit_shift=7,
        bit_width=1,
    ),
    _d(
        "easy_exit_steering",
        "Easy Exit Steering Assist",
        "Settings",
        0x0502,
        bit_shift=7,
        bit_width=1,
    ),
    _d("supply_v", "Supply Voltage", "Power", 0xF100, u="V", dg=2, k=0.06),
    _d("vehicle_speed_kmh", "Vehicle Speed", "Vehicle", 0xF102, u="km/h", dg=2, w=2, k=0.01),
)

AUTO_DRIVE_POS_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "adp:front_slide_learnt",
    "adp:rear_slide_learnt",
    "adp:easy_exit_seat",
    "adp:easy_exit_steering",
    "adp:supply_v",
    "adp:vehicle_speed_kmh",
)

# ---------------------------------------------------------------------------
# Intelligent Key (CAN 0x74C/0x76C, family_id=32)
# FM SpecA uses SID 0x21; UDS ev=976/1072 share 5 identical single-byte
# read-only Hands-Free / comfort status flags below (no NATS/key secrets read).
# ---------------------------------------------------------------------------

IKEY_CAN_DIDS: tuple[ChassisDidSpec, ...] = (
    _d("selective_unlock", "Selective Unlock Setting", "Settings", 0x1210, mask=0x01),
    _d("answer_back", "Answer Back Setting", "Settings", 0x1217, mask=0x01),
    _d("handsfree_lock_unlock", "Lock/Unlock by I-Key", "Settings", 0x1401, mask=0x01),
    _d("handsfree_eng_start", "Engine Start by I-Key", "Settings", 0x1402, mask=0x01),
    _d("ign_acc_battery_saver", "IGN/ACC Battery Saver", "Settings", 0x1404, mask=0x01),
)

IKEY_CAN_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "ikey:selective_unlock",
    "ikey:answer_back",
    "ikey:handsfree_lock_unlock",
    "ikey:handsfree_eng_start",
    "ikey:ign_acc_battery_saver",
)

# ---------------------------------------------------------------------------
# Adaptive Front-lighting / AFS (CAN 0x75C/0x77C, family_id=43)
# FM SpecA/SpecB uses SID 0x21; UDS ev=1272 exposes 8 verified SID 0x22 DIDs.
# ---------------------------------------------------------------------------

AFS_CAN_DIDS: tuple[ChassisDidSpec, ...] = (
    _d("mbl_enabled", "Adaptive Bending Light Setting", "Settings", 0x1100, mask=0x01),
    _d("vehicle_speed_kmh", "Vehicle Speed", "Vehicle", 0xA000, u="km/h", dg=2, w=2, k=0.01),
    _d("headlamp_on", "Head Lamp ON Signal", "Inputs", 0xA002, mask=0x01),
    _d(
        "steering_angle_deg",
        "Steering Angle",
        "Inputs",
        0xA003,
        u="deg",
        dg=1,
        w=2,
        k=0.1,
        b=-1080.0,
    ),
    _d(
        "swivel_lh_pos_deg",
        "Left Swivel Current Angle",
        "Actuators",
        0xA100,
        u="deg",
        dg=1,
        w=2,
        k=0.1,
        b=-3200.0,
    ),
    _d(
        "swivel_rh_pos_deg",
        "Right Swivel Current Angle",
        "Actuators",
        0xA101,
        u="deg",
        dg=1,
        w=2,
        k=0.1,
        b=-3200.0,
    ),
    _d(
        "swivel_lh_target_deg",
        "Left Swivel Target Angle",
        "Actuators",
        0xA102,
        u="deg",
        dg=1,
        w=2,
        k=0.1,
        b=-3200.0,
    ),
    _d(
        "swivel_rh_target_deg",
        "Right Swivel Target Angle",
        "Actuators",
        0xA103,
        u="deg",
        dg=1,
        w=2,
        k=0.1,
        b=-3200.0,
    ),
)

AFS_CAN_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "afs:vehicle_speed_kmh",
    "afs:headlamp_on",
    "afs:steering_angle_deg",
    "afs:swivel_lh_pos_deg",
    "afs:swivel_rh_pos_deg",
    "afs:swivel_lh_target_deg",
    "afs:swivel_rh_target_deg",
)

# ---------------------------------------------------------------------------
# Head Lamp Levelizer (K-Line PR_DDL2 0x71, family_id=29, ev=518/519)
# ---------------------------------------------------------------------------

HEADLAMP_LEVELIZER_KLINE_DIDS: tuple[ChassisDidSpec, ...] = (
    _d("sensor_customize_mode", "Height Sensor Customize Mode", "Status", 0x1101),
    _d("sensor_init_status", "Height Sensor Initialise Status", "Status", 0x1103),
)

HEADLAMP_LEVELIZER_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "hll:sensor_customize_mode",
    "hll:sensor_init_status",
)

# ---------------------------------------------------------------------------
# Sonar / Parking Sensors (CAN 0x74E/0x76E, family_id=41)
# Conflict-free SID 0x22 live DIDs shared across FM SpecB (ev=670) and UDS.
# Variant-conflicting DIDs (0x2030 0.01 vs 0.1 km/h, 0x2037/38 1x vs 2x cm)
# are intentionally omitted to avoid mis-scaled distance/speed readings.
# ---------------------------------------------------------------------------

SONAR_CAN_DIDS: tuple[ChassisDidSpec, ...] = (
    _d("buzzer_volume", "Buzzer Volume Setting", "Settings", 0x2008),
    _d("trailer_hitch_range_cm", "Trailer Hitch Detection Range", "Settings", 0x200D, u="cm"),
    _d("ecu_supply_v", "Sonar ECU Power Supply", "Power", 0x2031, u="V", dg=1, k=0.1),
    _d("sensor_v", "Sonar Sensor Voltage", "Power", 0x2032, u="V", dg=1, k=0.1),
    _d("detection_mode", "Sonar Detection Mode", "Status", 0x2033, mask=0x01),
    _d("rear_min_dist_cm", "Rear Shortest Distance", "Distance", 0x2035, u="cm"),
    _d("front_min_dist_cm", "Front Shortest Distance", "Distance", 0x2036, u="cm"),
    _d("sonar_led", "Sonar Indicator LED", "Status", 0x2042, mask=0x01),
)

SONAR_CAN_DEFAULT_POLL_KEYS: tuple[str, ...] = (
    "sonar:ecu_supply_v",
    "sonar:sensor_v",
    "sonar:detection_mode",
    "sonar:rear_min_dist_cm",
    "sonar:front_min_dist_cm",
    "sonar:buzzer_volume",
)


# ---------------------------------------------------------------------------
# Profile registries
# ---------------------------------------------------------------------------

BODY_CAN_PROFILES: dict[str, ChassisModuleProfile] = {
    "hvac_can": ChassisModuleProfile(
        profile_id="hvac_can",
        target_id=VQ_HVAC_CAN_TARGET_ID,
        display_name="Nissan HVAC / Auto A/C (CAN)",
        key_prefix="hvac",
        transport_kind="can",
        dids=HVAC_CAN_DIDS,
        default_poll_keys=HVAC_CAN_DEFAULT_POLL_KEYS,
        bitmap_banks=(),
        default_tx_id=0x744,
        default_rx_id=0x764,
        prefer_2183_ecu_id=True,
    ),
    "tpms_can": ChassisModuleProfile(
        profile_id="tpms_can",
        target_id=VQ_TPMS_CAN_TARGET_ID,
        display_name="Nissan TPMS / Air Pressure Monitor (CAN)",
        key_prefix="tpms",
        transport_kind="can",
        dids=TPMS_CAN_DIDS,
        default_poll_keys=TPMS_CAN_DEFAULT_POLL_KEYS,
        bitmap_banks=(),
        default_tx_id=0x758,
        default_rx_id=0x778,
        prefer_2183_ecu_id=True,
    ),
    "auto_drive_pos_can": ChassisModuleProfile(
        profile_id="auto_drive_pos_can",
        target_id=VQ_AUTO_DRIVE_POS_CAN_TARGET_ID,
        display_name="Nissan Auto Drive Positioner (CAN)",
        key_prefix="adp",
        transport_kind="can",
        dids=AUTO_DRIVE_POS_CAN_DIDS,
        default_poll_keys=AUTO_DRIVE_POS_DEFAULT_POLL_KEYS,
        bitmap_banks=(),
        default_tx_id=0x74F,
        default_rx_id=0x76F,
        prefer_2183_ecu_id=True,
    ),
    "ikey_can": ChassisModuleProfile(
        profile_id="ikey_can",
        target_id=VQ_IKEY_CAN_TARGET_ID,
        display_name="Nissan Intelligent Key (CAN)",
        key_prefix="ikey",
        transport_kind="can",
        dids=IKEY_CAN_DIDS,
        default_poll_keys=IKEY_CAN_DEFAULT_POLL_KEYS,
        bitmap_banks=(),
        default_tx_id=0x74C,
        default_rx_id=0x76C,
        prefer_2183_ecu_id=True,
    ),
    "afs_can": ChassisModuleProfile(
        profile_id="afs_can",
        target_id=VQ_AFS_CAN_TARGET_ID,
        display_name="Nissan Adaptive Front-lighting / AFS (CAN)",
        key_prefix="afs",
        transport_kind="can",
        dids=AFS_CAN_DIDS,
        default_poll_keys=AFS_CAN_DEFAULT_POLL_KEYS,
        bitmap_banks=(),
        default_tx_id=0x75C,
        default_rx_id=0x77C,
        prefer_2183_ecu_id=True,
    ),
    "sonar_can": ChassisModuleProfile(
        profile_id="sonar_can",
        target_id=VQ_SONAR_CAN_TARGET_ID,
        display_name="Nissan Sonar / Parking Sensors (CAN)",
        key_prefix="sonar",
        transport_kind="can",
        dids=SONAR_CAN_DIDS,
        default_poll_keys=SONAR_CAN_DEFAULT_POLL_KEYS,
        bitmap_banks=(),
        default_tx_id=0x74E,
        default_rx_id=0x76E,
        prefer_2183_ecu_id=True,
    ),
    "avm_can": ChassisModuleProfile(
        profile_id="avm_can",
        target_id=VQ_AVM_CAN_TARGET_ID,
        display_name="Nissan Around View Monitor / AVM (CAN)",
        key_prefix="avm",
        transport_kind="can",
        # C3P FM 0x775/0x776 (ev=844) exposes 0 SID 0x22 live monitors (uses SID 0x21).
        dids=(),
        default_poll_keys=(),
        bitmap_banks=(),
        default_tx_id=0x775,
        default_rx_id=0x776,
        prefer_2183_ecu_id=True,
    ),
    "multi_av_can": ChassisModuleProfile(
        profile_id="multi_av_can",
        target_id=VQ_MULTI_AV_CAN_TARGET_ID,
        display_name="Nissan Multi AV (CAN)",
        key_prefix="multi_av",
        transport_kind="can",
        # C3P FM IT-06/IT-08 (ev=53..745) exposes 0 SID 0x22 live monitors.
        dids=(),
        default_poll_keys=(),
        bitmap_banks=(),
        default_tx_id=0x747,
        default_rx_id=0x767,
        prefer_2183_ecu_id=True,
    ),
    "icc_can": ChassisModuleProfile(
        profile_id="icc_can",
        target_id=VQ_ICC_CAN_TARGET_ID,
        display_name="Nissan ICC / ADAS (CAN)",
        key_prefix="icc",
        transport_kind="can",
        # C3P FM SpecA/SpecB (ev=66..1051) exposes 0 SID 0x22 live monitors; post-FM UDS
        # Gen1/Gen2 variants have incompatible DID layouts without VDIAG gating.
        dids=(),
        default_poll_keys=(),
        bitmap_banks=(),
        default_tx_id=0x75D,
        default_rx_id=0x77D,
        prefer_2183_ecu_id=True,
    ),
    "laser_radar_can": ChassisModuleProfile(
        profile_id="laser_radar_can",
        target_id=VQ_LASER_RADAR_CAN_TARGET_ID,
        display_name="Nissan Laser / Radar Sensor (CAN)",
        key_prefix="radar",
        transport_kind="can",
        # C3P FM SpecA/SpecB (ev=320..1033) exposes 0 SID 0x22 live monitors; post-FM UDS
        # variants span 3 mutually incompatible supplier DID maps.
        dids=(),
        default_poll_keys=(),
        bitmap_banks=(),
        default_tx_id=0x723,
        default_rx_id=0x735,
        prefer_2183_ecu_id=True,
    ),
    "precrash_seatbelt_can": ChassisModuleProfile(
        profile_id="precrash_seatbelt_can",
        target_id=VQ_PRECRASH_SEATBELT_CAN_TARGET_ID,
        display_name="Nissan Precrash Seatbelt (CAN)",
        key_prefix="psb",
        transport_kind="can",
        # C3P FM SpecA/SpecB (ev=29..300) exposes 0 SID 0x22 live monitors.
        dids=(),
        default_poll_keys=(),
        bitmap_banks=(),
        default_tx_id=0x754,
        default_rx_id=0x774,
        prefer_2183_ecu_id=True,
    ),
    "convertible_roof_can": ChassisModuleProfile(
        profile_id="convertible_roof_can",
        target_id=VQ_CONVERTIBLE_ROOF_CAN_TARGET_ID,
        display_name="Nissan Convertible Roof (CAN)",
        key_prefix="roof",
        transport_kind="can",
        # C3P SpecB (ev=304/358/645) data_monitors on 0x0101 are Freeze Frame FFD01..FFD196 only.
        dids=(),
        default_poll_keys=(),
        bitmap_banks=(),
        default_tx_id=0x74B,
        default_rx_id=0x76B,
        prefer_2183_ecu_id=True,
    ),
}

BODY_KLINE_PROFILES: dict[str, ChassisModuleProfile] = {
    "headlamp_levelizer_kline": ChassisModuleProfile(
        profile_id="headlamp_levelizer_kline",
        target_id=VQ_HEADLAMP_LEVELIZER_KLINE_TARGET_ID,
        display_name="Nissan Head Lamp Levelizer (K-Line)",
        key_prefix="hll",
        transport_kind="kline",
        dids=HEADLAMP_LEVELIZER_KLINE_DIDS,
        default_poll_keys=HEADLAMP_LEVELIZER_DEFAULT_POLL_KEYS,
        bitmap_banks=(0x1100,),
        default_target_addr=0x71,
        default_source_addr=0xF1,
        supports_0xac=False,
    ),
}

ALL_PLATFORM_CAN_PROFILES: dict[str, ChassisModuleProfile] = {
    **CHASSIS_CAN_PROFILES,
    **BODY_CAN_PROFILES,
}
ALL_PLATFORM_KLINE_PROFILES: dict[str, ChassisModuleProfile] = {
    **CHASSIS_KLINE_PROFILES,
    **BODY_KLINE_PROFILES,
}
_PLATFORM_CAN_PROFILE_BY_TX: dict[int, ChassisModuleProfile] = {
    prof.default_tx_id: prof for prof in ALL_PLATFORM_CAN_PROFILES.values()
}
_PLATFORM_KLINE_PROFILE_BY_ADDR: dict[int, ChassisModuleProfile] = {
    prof.default_target_addr: prof for prof in ALL_PLATFORM_KLINE_PROFILES.values()
}


def resolve_platform_can_profile(
    profile_id: str | None = None,
    *,
    tx_id: int | None = None,
) -> ChassisModuleProfile:
    """Resolve any chassis/body/comfort/ADAS CAN profile by ``profile_id`` or ``tx_id``."""
    if profile_id is not None and profile_id.strip():
        key = profile_id.strip().lower()
        prof = ALL_PLATFORM_CAN_PROFILES.get(key)
        if prof is None:
            raise ProtocolError(f"unknown CAN module_profile: {profile_id!r}")
        return prof
    if tx_id is not None:
        prof = _PLATFORM_CAN_PROFILE_BY_TX.get(int(tx_id))
        if prof is not None:
            return prof
    return CHASSIS_CAN_PROFILES["awd_can"]


def resolve_platform_kline_profile(
    profile_id: str | None = None,
    *,
    target_addr: int | None = None,
) -> ChassisModuleProfile:
    """Resolve any chassis/body K-Line PR_DDL2 profile by ``profile_id`` or ``target_addr``."""
    if profile_id is not None and profile_id.strip():
        key = profile_id.strip().lower()
        prof = ALL_PLATFORM_KLINE_PROFILES.get(key)
        if prof is None:
            raise ProtocolError(f"unknown K-Line module_profile: {profile_id!r}")
        return prof
    if target_addr is not None:
        prof = _PLATFORM_KLINE_PROFILE_BY_ADDR.get(int(target_addr) & 0xFF)
        if prof is not None:
            return prof
    return CHASSIS_KLINE_PROFILES["awd_kline"]


ALL_BODY_CHANNEL_KEYS: frozenset[str] = frozenset(
    f"{prof.key_prefix}:{spec.key}"
    for prof in (*BODY_CAN_PROFILES.values(), *BODY_KLINE_PROFILES.values())
    for spec in prof.dids
)

__all__ = [
    "AFS_CAN_DEFAULT_POLL_KEYS",
    "AFS_CAN_DIDS",
    "ALL_BODY_CHANNEL_KEYS",
    "ALL_PLATFORM_CAN_PROFILES",
    "ALL_PLATFORM_KLINE_PROFILES",
    "AUTO_DRIVE_POS_CAN_DIDS",
    "AUTO_DRIVE_POS_DEFAULT_POLL_KEYS",
    "BODY_CAN_PROFILES",
    "BODY_KLINE_PROFILES",
    "HEADLAMP_LEVELIZER_DEFAULT_POLL_KEYS",
    "HEADLAMP_LEVELIZER_KLINE_DIDS",
    "HVAC_CAN_DEFAULT_POLL_KEYS",
    "HVAC_CAN_DIDS",
    "IKEY_CAN_DEFAULT_POLL_KEYS",
    "IKEY_CAN_DIDS",
    "SONAR_CAN_DEFAULT_POLL_KEYS",
    "SONAR_CAN_DIDS",
    "TPMS_CAN_DEFAULT_POLL_KEYS",
    "TPMS_CAN_DIDS",
    "VQ_AFS_CAN_TARGET_ID",
    "VQ_AUTO_DRIVE_POS_CAN_TARGET_ID",
    "VQ_AVM_CAN_TARGET_ID",
    "VQ_CONVERTIBLE_ROOF_CAN_TARGET_ID",
    "VQ_HEADLAMP_LEVELIZER_KLINE_TARGET_ID",
    "VQ_HVAC_CAN_TARGET_ID",
    "VQ_ICC_CAN_TARGET_ID",
    "VQ_IKEY_CAN_TARGET_ID",
    "VQ_LASER_RADAR_CAN_TARGET_ID",
    "VQ_MULTI_AV_CAN_TARGET_ID",
    "VQ_PRECRASH_SEATBELT_CAN_TARGET_ID",
    "VQ_SONAR_CAN_TARGET_ID",
    "VQ_TPMS_CAN_TARGET_ID",
    "resolve_platform_can_profile",
    "resolve_platform_kline_profile",
]
