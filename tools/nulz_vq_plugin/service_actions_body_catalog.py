"""Declarative catalog of fail-closed Service Actions for Nissan body, comfort, & lighting ECUs.

Covers safe non-security Active Tests and Work Supports verified against CONSULT-III Plus:
- HVAC / Auto A/C (``0x744/0x764``): actuator/door test, display test, Door Motor Starting
  Position Reset (``31 03``), and user comfort settings (``3B 01..03``).
- TPMS / Air Pressure Monitor (``0x758/0x778``): warning lamp & flasher tests, bitmap-routed
  Sensor ID Registration (SpecB ``31 11`` / SpecA ``31 01``).
- Auto Drive Positioner (``0x74F/0x76F``): collision-free seat & steering column motor tests
  (``30 01..06``), Easy Exit settings (``3B 01..03``), and UDS end-stop learning (``31 0402``).
- Intelligent Key (``0x74C/0x76C``): safe antenna, buzzer, indicator, and illumination Active
  Tests only; key/NATS/immobilizer/ESCL/starter/VIN commands remain strictly excluded.
- Adaptive Front-lighting / AFS (``0x75C/0x77C``): swivel & levelizer actuator tests plus
  bitmap-routed ``ST ANG SEN ADJUSTMENT`` and ``LEVELIZER ADJUSTMENT`` (SpecA ``0x30`` / SpecB
  ``0x31``).
- Head Lamp Levelizer K-Line (``0x71``, ``PR_DDL2``): actuator ``LAMP TEST`` (``30 01``) and
  one-shot ``SENSOR INITIALISE`` (``3B 01 02 00 55``).
"""

from __future__ import annotations

from .protocols_body_dids import (
    VQ_AFS_CAN_TARGET_ID,
    VQ_AUTO_DRIVE_POS_CAN_TARGET_ID,
    VQ_HEADLAMP_LEVELIZER_KLINE_TARGET_ID,
    VQ_HVAC_CAN_TARGET_ID,
    VQ_IKEY_CAN_TARGET_ID,
    VQ_TPMS_CAN_TARGET_ID,
)
from .service_actions_catalog import ChoiceDef, ParamDef, PrecondDef, VqActionDef

BODY_WIRE_KINDS: frozenset[str] = frozenset(
    {
        "body_can_io",
        "body_can_ws_3b",
        "body_can_routine",
        "body_can_dual_adjust",
        "body_can_uds_routine",
        "body_kline_ddl2_io",
        "body_kline_ddl2_ws_3b",
    }
)

_ADP_DIR_CHOICES: tuple[ChoiceDef, ...] = (
    ChoiceDef(1, "Forward / Up"),
    ChoiceDef(2, "Backward / Down"),
)
_AFS_SWIVEL_CHOICES: tuple[ChoiceDef, ...] = (
    ChoiceDef(0, "Center"),
    ChoiceDef(1, "Left"),
    ChoiceDef(2, "Right"),
)
_LEVELIZER_POS_CHOICES: tuple[ChoiceDef, ...] = (
    ChoiceDef(0, "Center / Standard"),
    ChoiceDef(1, "Up"),
    ChoiceDef(2, "Down"),
)
_IKEY_ANTENNA_CHOICES: tuple[ChoiceDef, ...] = (
    ChoiceDef(1, "Driver Door Outside Antenna"),
    ChoiceDef(2, "Passenger Door Outside Antenna"),
    ChoiceDef(3, "Rear Bumper / Trunk Outside Antenna"),
    ChoiceDef(4, "Cabin Inside Antenna 1"),
    ChoiceDef(5, "Cabin Inside Antenna 2"),
)


def _adp_motor(
    action_id: str,
    name: str,
    lid: int,
    desc: str,
    order: int,
) -> VqActionDef:
    return VqActionDef(
        action_id=action_id,
        name=name,
        category="active_test",
        wire_kind="body_can_io",
        lid=lid,
        target_id=VQ_AUTO_DRIVE_POS_CAN_TARGET_ID,
        group="Auto Drive Pos Active Tests (0x30)",
        description=desc,
        parameters=(
            ParamDef(
                name="direction",
                label="Motor Direction",
                kind="enum",
                default=1,
                choices=_ADP_DIR_CHOICES,
            ),
        ),
        preconditions=(
            PrecondDef(
                precondition_id=f"adp_clear_{lid:02x}",
                label="Keep hands and obstructions clear of seat and steering column",
            ),
        ),
        safety_warning="Drives the seat or steering column motor directly while active.",
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=order,
    )


def _ikey_bool_test(
    action_id: str,
    name: str,
    lid: int,
    desc: str,
    order: int,
) -> VqActionDef:
    return VqActionDef(
        action_id=action_id,
        name=name,
        category="active_test",
        wire_kind="body_can_io",
        lid=lid,
        target_id=VQ_IKEY_CAN_TARGET_ID,
        group="Intelligent Key Active Tests (0x30)",
        description=desc,
        parameters=(
            ParamDef(
                name="enabled",
                label="Activate Output",
                kind="bool",
                default=True,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=order,
    )


BODY_SERVICE_ACTION_DEFS: tuple[VqActionDef, ...] = (
    # --- HVAC / Auto A/C (CAN 0x744/0x764) ---
    VqActionDef(
        action_id="nissan.vq.hvac.at.hvac_test",
        name="HVAC Actuator / Door Test",
        category="active_test",
        wire_kind="body_can_io",
        lid=0x02,
        target_id=VQ_HVAC_CAN_TARGET_ID,
        group="HVAC Active Tests (0x30)",
        description=(
            "Command HVAC door/blower/compressor test pattern via CAN SID 0x30 IOLID 0x02 "
            "(30 02 20 <pattern> / 30 02 11 stop; C3P SpecB A011)."
        ),
        parameters=(
            ParamDef(
                name="pattern",
                label="Test Pattern (1-6)",
                kind="int",
                default=1,
                min_value=1,
                max_value=6,
                step=1,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=500,
    ),
    VqActionDef(
        action_id="nissan.vq.hvac.at.all_seg",
        name="HVAC Display All-Segments Test",
        category="active_test",
        wire_kind="body_can_io",
        lid=0x01,
        target_id=VQ_HVAC_CAN_TARGET_ID,
        group="HVAC Active Tests (0x30)",
        description=(
            "Illuminate all HVAC display segments and indicators via CAN SID 0x30 IOLID 0x01 "
            "(30 01 20 <01|00> / 30 01 11 stop; C3P SpecB A010)."
        ),
        parameters=(
            ParamDef(
                name="enabled",
                label="All Segments ON",
                kind="bool",
                default=True,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=505,
    ),
    VqActionDef(
        action_id="nissan.vq.hvac.ws.door_motor_reset",
        name="HVAC Door Motor Starting Position Reset",
        category="work_support",
        wire_kind="body_can_routine",
        lid=0x03,
        target_id=VQ_HVAC_CAN_TARGET_ID,
        group="HVAC Work Support (0x31)",
        description=(
            "Re-index HVAC blend/mode/intake door actuators via CAN SID 0x31 RID 0x03 "
            "(31 03 00 start / 31 03 01 poll; C3P SpecB W017, gated on live 31 00 bitmap)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="hvac_koeo_or_idle",
                label="Ignition ON; allow HVAC doors to sweep through full travel",
            ),
        ),
        safety_warning="Sweeps blend/mode/intake door actuators and updates stored stop positions.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=510,
    ),
    VqActionDef(
        action_id="nissan.vq.hvac.ws.temp_set_correct",
        name="HVAC Temperature Set Correction",
        category="work_support",
        wire_kind="body_can_ws_3b",
        lid=0x01,
        target_id=VQ_HVAC_CAN_TARGET_ID,
        group="HVAC Work Support (0x3B)",
        description=(
            "Adjust automatic A/C cabin temperature offset (-3.0 to +3.0 degC in 0.5 degC steps) "
            "via CAN SID 0x3B LID 0x01 (3B 01 01 <raw>; C3P SpecB W006)."
        ),
        parameters=(
            ParamDef(
                name="offset_c",
                label="Temperature Offset",
                kind="float",
                default=0.0,
                min_value=-3.0,
                max_value=3.0,
                step=0.5,
                unit="degC",
            ),
        ),
        commits_nvm=True,
        exclusive_target=True,
        order=515,
    ),
    VqActionDef(
        action_id="nissan.vq.hvac.ws.rec_memory_set",
        name="HVAC Recirculation Memory Setting",
        category="work_support",
        wire_kind="body_can_ws_3b",
        lid=0x02,
        target_id=VQ_HVAC_CAN_TARGET_ID,
        group="HVAC Work Support (0x3B)",
        description=(
            "Enable or disable HVAC recirculation mode memory across ignition cycles via "
            "CAN SID 0x3B LID 0x02 (3B 02 01 <00|01>; C3P SpecB W002)."
        ),
        parameters=(
            ParamDef(
                name="enabled",
                label="Remember Recirculation State",
                kind="bool",
                default=True,
            ),
        ),
        commits_nvm=True,
        exclusive_target=True,
        order=520,
    ),
    VqActionDef(
        action_id="nissan.vq.hvac.ws.fre_memory_set",
        name="HVAC Fresh-Air Memory Setting",
        category="work_support",
        wire_kind="body_can_ws_3b",
        lid=0x03,
        target_id=VQ_HVAC_CAN_TARGET_ID,
        group="HVAC Work Support (0x3B)",
        description=(
            "Enable or disable HVAC fresh-air intake memory across ignition cycles via "
            "CAN SID 0x3B LID 0x03 (3B 03 01 <00|01>; C3P SpecB W003)."
        ),
        parameters=(
            ParamDef(
                name="enabled",
                label="Remember Fresh-Air State",
                kind="bool",
                default=True,
            ),
        ),
        commits_nvm=True,
        exclusive_target=True,
        order=525,
    ),
    # --- TPMS / Air Pressure Monitor (CAN 0x758/0x778) ---
    VqActionDef(
        action_id="nissan.vq.tpms.at.warning_lamp",
        name="TPMS Warning Lamp Test",
        category="active_test",
        wire_kind="body_can_io",
        lid=0x03,
        target_id=VQ_TPMS_CAN_TARGET_ID,
        group="TPMS Active Tests (0x30)",
        description=(
            "Command low tire pressure warning lamp via CAN SID 0x30 IOLID 0x03 "
            "(30 03 20 <01|00> / 30 03 11 00 stop; C3P SpecB A040)."
        ),
        parameters=(
            ParamDef(
                name="enabled",
                label="Warning Lamp ON",
                kind="bool",
                default=True,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=540,
    ),
    VqActionDef(
        action_id="nissan.vq.tpms.at.flasher",
        name="TPMS Hazard Flasher Test",
        category="active_test",
        wire_kind="body_can_io",
        lid=0x05,
        target_id=VQ_TPMS_CAN_TARGET_ID,
        group="TPMS Active Tests (0x30)",
        description=(
            "Command TPMS hazard flasher confirmation output via CAN SID 0x30 IOLID 0x05 "
            "(30 05 20 <01|00> / 30 05 11 00 stop; C3P SpecB A017)."
        ),
        parameters=(
            ParamDef(
                name="enabled",
                label="Hazard Flasher ON",
                kind="bool",
                default=True,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=545,
    ),
    VqActionDef(
        action_id="nissan.vq.tpms.ws.id_registration",
        name="TPMS Sensor ID Registration",
        category="work_support",
        wire_kind="body_can_dual_adjust",
        lid=0x11,
        target_id=VQ_TPMS_CAN_TARGET_ID,
        group="TPMS Work Support (0x31)",
        description=(
            "Run TPMS wheel transmitter ID registration mode routed fail-closed via live "
            "31 00 bitmap: SpecB RID 0x11 (ev=753) or SpecA RID 0x01 (ev=62/639)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="tpms_tires_set",
                label="Set all 4 tires to service-manual registration pressures (or use LF tool)",
            ),
        ),
        safety_warning=(
            "Overwrites registered 4-wheel TPMS sensor IDs in TPMS NVM once wheel signals "
            "are received."
        ),
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=550,
    ),
    # --- Auto Drive Positioner (CAN 0x74F/0x76F) ---
    # LIDs 0x01..0x06 are collision-free across all SpecA (ev=21/136) and SpecB (ev=327/999) units.
    _adp_motor(
        "nissan.vq.adp.at.seat_slide",
        "Seat Slide Motor Test",
        0x01,
        "Drive driver seat slide motor via CAN SID 0x30 IOLID 0x01 (30 01 20 <dir> / 30 01 11 00).",
        560,
    ),
    _adp_motor(
        "nissan.vq.adp.at.seat_recline",
        "Seat Reclining Motor Test",
        0x02,
        "Drive driver seat reclining motor via CAN SID 0x30 IOLID 0x02 "
        "(30 02 20 <dir> / 30 02 11 00).",
        562,
    ),
    _adp_motor(
        "nissan.vq.adp.at.seat_lifter_fr",
        "Seat Lifter Front Motor Test",
        0x03,
        "Drive front seat cushion lifter motor via CAN SID 0x30 IOLID 0x03 "
        "(30 03 20 <dir> / 30 03 11 00).",
        564,
    ),
    _adp_motor(
        "nissan.vq.adp.at.seat_lifter_rr",
        "Seat Lifter Rear Motor Test",
        0x04,
        "Drive rear seat cushion lifter motor via CAN SID 0x30 IOLID 0x04 "
        "(30 04 20 <dir> / 30 04 11 00).",
        566,
    ),
    _adp_motor(
        "nissan.vq.adp.at.steering_tilt",
        "Steering Column Tilt Motor Test",
        0x05,
        "Drive steering column tilt motor via CAN SID 0x30 IOLID 0x05 "
        "(30 05 20 <dir> / 30 05 11 00).",
        568,
    ),
    _adp_motor(
        "nissan.vq.adp.at.steering_telesco",
        "Steering Column Telescopic Motor Test",
        0x06,
        "Drive steering column telescopic motor via CAN SID 0x30 IOLID 0x06 "
        "(30 06 20 <dir> / 30 06 11 00).",
        570,
    ),
    VqActionDef(
        action_id="nissan.vq.adp.ws.exit_seat_slide",
        name="Easy Exit Seat Slide Setting",
        category="work_support",
        wire_kind="body_can_ws_3b",
        lid=0x01,
        target_id=VQ_AUTO_DRIVE_POS_CAN_TARGET_ID,
        group="Auto Drive Pos Work Support (0x3B)",
        description=(
            "Enable or disable Easy Entry/Exit driver seat slide retraction via CAN SID 0x3B "
            "LID 0x01 (3B 01 01 <00|01>; C3P SpecA/SpecB W001)."
        ),
        parameters=(
            ParamDef(
                name="enabled",
                label="Easy Exit Seat Slide ON",
                kind="bool",
                default=True,
            ),
        ),
        commits_nvm=True,
        exclusive_target=True,
        order=575,
    ),
    VqActionDef(
        action_id="nissan.vq.adp.ws.exit_tilt",
        name="Easy Exit Steering Tilt Setting",
        category="work_support",
        wire_kind="body_can_ws_3b",
        lid=0x02,
        target_id=VQ_AUTO_DRIVE_POS_CAN_TARGET_ID,
        group="Auto Drive Pos Work Support (0x3B)",
        description=(
            "Enable or disable Easy Entry/Exit steering column tilt-up via CAN SID 0x3B "
            "LID 0x02 (3B 02 01 <00|01>; C3P SpecA/SpecB W002)."
        ),
        parameters=(
            ParamDef(
                name="enabled",
                label="Easy Exit Steering Tilt ON",
                kind="bool",
                default=True,
            ),
        ),
        commits_nvm=True,
        exclusive_target=True,
        order=580,
    ),
    VqActionDef(
        action_id="nissan.vq.adp.ws.seat_slide_volume",
        name="Easy Exit Seat Slide Distance",
        category="work_support",
        wire_kind="body_can_ws_3b",
        lid=0x03,
        target_id=VQ_AUTO_DRIVE_POS_CAN_TARGET_ID,
        group="Auto Drive Pos Work Support (0x3B)",
        description=(
            "Configure Easy Exit seat slide travel step (0-3) via CAN SID 0x3B LID 0x03 "
            "(3B 03 01 <level>; C3P SpecA/SpecB W003)."
        ),
        parameters=(
            ParamDef(
                name="level",
                label="Slide Volume Step (0-3)",
                kind="int",
                default=1,
                min_value=0,
                max_value=3,
                step=1,
            ),
        ),
        commits_nvm=True,
        exclusive_target=True,
        order=585,
    ),
    VqActionDef(
        action_id="nissan.vq.adp.ws.end_stop_learning",
        name="Seat Positioning & End-Stop Learning (UDS)",
        category="work_support",
        wire_kind="body_can_uds_routine",
        lid=0x0402,
        target_id=VQ_AUTO_DRIVE_POS_CAN_TARGET_ID,
        group="Auto Drive Pos Work Support (UDS 0x31)",
        description=(
            "Run UDS seat end-stop learning routine (31 01 04 02 / 31 03 04 02 / 31 02 04 02; "
            "C3P ev=1253 VP00043). Fail-closed gated on live UDS DIDs 0x0140 and 0x0141."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="adp_endstop_clear",
                label="Ensure full driver seat travel is unobstructed before end-stop sweep",
            ),
            PrecondDef(
                precondition_id="adp_endstop_stationary",
                label="Vehicle stationary (0 km/h)",
                channel_key="adp:vehicle_speed_kmh",
                max_value=0.0,
                blocking=False,
            ),
        ),
        safety_warning="Sweeps seat motors to physical limits and updates learned stroke NVM.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=590,
    ),
    # --- Intelligent Key (CAN 0x74C/0x76C) - safe antenna/indicator/buzzer tests ONLY ---
    VqActionDef(
        action_id="nissan.vq.ikey.at.antenna",
        name="Intelligent Key Antenna Test",
        category="active_test",
        wire_kind="body_can_io",
        lid=0x03,
        target_id=VQ_IKEY_CAN_TARGET_ID,
        group="Intelligent Key Active Tests (0x30)",
        description=(
            "Energize selected I-Key LF detection antenna via CAN SID 0x30 IOLID 0x03 "
            "(30 03 20 <antenna> / 30 03 11 stop; C3P SpecA A002)."
        ),
        parameters=(
            ParamDef(
                name="antenna",
                label="LF Antenna",
                kind="enum",
                default=1,
                choices=_IKEY_ANTENNA_CHOICES,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=600,
    ),
    _ikey_bool_test(
        "nissan.vq.ikey.at.outside_buzzer",
        "Intelligent Key Outside Buzzer Test",
        0x04,
        "Sound exterior Intelligent Key buzzer via CAN SID 0x30 IOLID 0x04 "
        "(30 04 20 <01|00> / 30 04 11 00 stop; C3P SpecA A003).",
        605,
    ),
    _ikey_bool_test(
        "nissan.vq.ikey.at.inside_buzzer",
        "Intelligent Key Inside Buzzer Test",
        0x05,
        "Sound interior Intelligent Key chime/buzzer via CAN SID 0x30 IOLID 0x05 "
        "(30 05 20 <01|00> / 30 05 11 00 stop; C3P SpecA A004).",
        610,
    ),
    _ikey_bool_test(
        "nissan.vq.ikey.at.indicator",
        "Intelligent Key Indicator Lamp Test",
        0x06,
        "Command Intelligent Key cluster warning indicator via CAN SID 0x30 IOLID 0x06 "
        "(30 06 20 <01|00> / 30 06 11 00 stop; C3P SpecA A005).",
        615,
    ),
    _ikey_bool_test(
        "nissan.vq.ikey.at.engine_sw_illumi",
        "Push-Button Ignition Illumination Test",
        0x0C,
        "Illuminate push-button ignition switch backlight via CAN SID 0x30 IOLID 0x0C "
        "(30 0C 20 <01|00> / 30 0C 11 00 stop; C3P SpecA A009).",
        620,
    ),
    _ikey_bool_test(
        "nissan.vq.ikey.at.key_slot_illumi",
        "Key Slot Illumination Test",
        0x10,
        "Illuminate Intelligent Key backup slot lamp via CAN SID 0x30 IOLID 0x10 "
        "(30 10 20 <01|00> / 30 10 11 00 stop; C3P SpecA A013).",
        625,
    ),
    # --- Adaptive Front-lighting / AFS (CAN 0x75C/0x77C) ---
    VqActionDef(
        action_id="nissan.vq.afs.at.low_beam_right",
        name="AFS Low Beam Swivel Test (Right)",
        category="active_test",
        wire_kind="body_can_io",
        lid=0x10,
        target_id=VQ_AFS_CAN_TARGET_ID,
        group="AFS Active Tests (0x30)",
        description=(
            "Swivel right low-beam projector actuator via CAN SID 0x30 IOLID 0x10 "
            "(30 10 20 <dir> / 30 10 11 stop; C3P SpecA/SpecB A001/AC00015)."
        ),
        parameters=(
            ParamDef(
                name="direction",
                label="Swivel Direction",
                kind="enum",
                default=2,
                choices=_AFS_SWIVEL_CHOICES,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=640,
    ),
    VqActionDef(
        action_id="nissan.vq.afs.at.low_beam_left",
        name="AFS Low Beam Swivel Test (Left)",
        category="active_test",
        wire_kind="body_can_io",
        lid=0x11,
        target_id=VQ_AFS_CAN_TARGET_ID,
        group="AFS Active Tests (0x30)",
        description=(
            "Swivel left low-beam projector actuator via CAN SID 0x30 IOLID 0x11 "
            "(30 11 20 <dir> / 30 11 11 stop; C3P SpecA/SpecB A002/AC00016)."
        ),
        parameters=(
            ParamDef(
                name="direction",
                label="Swivel Direction",
                kind="enum",
                default=1,
                choices=_AFS_SWIVEL_CHOICES,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=645,
    ),
    VqActionDef(
        action_id="nissan.vq.afs.at.levelizer_test",
        name="AFS Headlamp Levelizer Actuator Test",
        category="active_test",
        wire_kind="body_can_io",
        lid=0x12,
        target_id=VQ_AFS_CAN_TARGET_ID,
        group="AFS Active Tests (0x30)",
        description=(
            "Command AFS vertical headlamp leveling motors via CAN SID 0x30 IOLID 0x12 "
            "(30 12 20 <pos> / 30 12 11 stop; C3P SpecA/SpecB A003/AC00017)."
        ),
        parameters=(
            ParamDef(
                name="position",
                label="Beam Aim Position",
                kind="enum",
                default=1,
                choices=_LEVELIZER_POS_CHOICES,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=650,
    ),
    VqActionDef(
        action_id="nissan.vq.afs.ws.st_angle_adjust",
        name="AFS Steering Angle Sensor Adjustment",
        category="work_support",
        wire_kind="body_can_dual_adjust",
        lid=0x02,
        target_id=VQ_AFS_CAN_TARGET_ID,
        group="AFS Work Support (0x30 / 0x31)",
        description=(
            "Zero-point AFS steering angle sensor calibration routed fail-closed via live "
            "bitmaps: SpecB SID 0x31 RID 0x02 (ev=743/1017) or SpecA SID 0x30 IOLID 0x01 "
            "(ev=32/33/131/453)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="afs_sas_straight",
                label="Vehicle stationary on level ground with steering wheel centered straight",
            ),
        ),
        safety_warning="Overwrites AFS steering angle sensor neutral reference in NVM.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=655,
    ),
    VqActionDef(
        action_id="nissan.vq.afs.ws.levelizer_adjust",
        name="AFS Headlamp Levelizer Adjustment",
        category="work_support",
        wire_kind="body_can_dual_adjust",
        lid=0x03,
        target_id=VQ_AFS_CAN_TARGET_ID,
        group="AFS Work Support (0x30 / 0x31)",
        description=(
            "Initialize AFS height-sensor zero point routed fail-closed via live bitmaps: "
            "SpecB SID 0x31 RID 0x03 (ev=743/1017) or SpecA SID 0x30 IOLID 0x13 (ev=32/131)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="afs_level_flat",
                label="Vehicle unloaded on flat level ground with correct tire pressures",
            ),
        ),
        safety_warning="Overwrites AFS auto-levelizer zero height reference in NVM.",
        commits_nvm=True,
        requires_keepalive=True,
        supports_poll=True,
        exclusive_target=True,
        order=660,
    ),
    # --- Head Lamp Levelizer (K-Line PR_DDL2 0x71, family_id=29) ---
    VqActionDef(
        action_id="nissan.vq.hll.at.lamp_test",
        name="Head Lamp Levelizer Actuator Test (K-Line)",
        category="active_test",
        wire_kind="body_kline_ddl2_io",
        lid=0x01,
        target_id=VQ_HEADLAMP_LEVELIZER_KLINE_TARGET_ID,
        group="Head Lamp Levelizer Active Tests (0x30)",
        description=(
            "Command K-Line PR_DDL2 headlamp levelizer motor via SID 0x30 IOLID 0x01 "
            "(30 01 <pos> 00 / 30 01 00 FF stop; C3P ev=518/519 AC001)."
        ),
        parameters=(
            ParamDef(
                name="position",
                label="Beam Aim Position",
                kind="enum",
                default=1,
                choices=_LEVELIZER_POS_CHOICES,
            ),
        ),
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=670,
    ),
    VqActionDef(
        action_id="nissan.vq.hll.ws.sensor_initialise",
        name="Head Lamp Levelizer Height Sensor Initialise (K-Line)",
        category="work_support",
        wire_kind="body_kline_ddl2_ws_3b",
        lid=0x01,
        target_id=VQ_HEADLAMP_LEVELIZER_KLINE_TARGET_ID,
        group="Head Lamp Levelizer Work Support (0x3B)",
        description=(
            "One-shot K-Line PR_DDL2 height-sensor zero initialization via SID 0x3B Write LID 0x01 "
            "(3B 01 02 00 55; C3P ev=518/519 WS001, gated fail-closed on live 3B 00 bitmap)."
        ),
        preconditions=(
            PrecondDef(
                precondition_id="hll_level_flat",
                label="Vehicle unloaded on flat level surface with low-beam aiming verified",
            ),
        ),
        safety_warning="Commits K-Line Head Lamp Levelizer zero height reference to NVM.",
        commits_nvm=True,
        requires_keepalive=False,
        exclusive_target=True,
        order=675,
    ),
)

BODY_ACTIONS_BY_ID: dict[str, VqActionDef] = {
    item.action_id: item for item in BODY_SERVICE_ACTION_DEFS
}

__all__ = [
    "BODY_ACTIONS_BY_ID",
    "BODY_SERVICE_ACTION_DEFS",
    "BODY_WIRE_KINDS",
]
