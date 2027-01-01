"""Declarative catalog of verified Nissan V36/FM BCM and IPDM E/R Active Tests (SID 0x30).

Cross-referenced against CONSULT-III Plus v202 (``c3p_v202.sqlite``, ``family_id=4`` BCM and
``family_id=20`` IPDM E/R), 2007 Infiniti G35 / 2013 G37 Sedan ESM (sections ``BCS`` and
``PCS``), and live JDM 11/2007 V36 Skyline (``23710-JK08A``) hardware captures:

BCM (``0x745 -> 0x765``, ``284B2-JK00A``, C3P ``ev=130/322/307/675``) captured 42 IOLIDs:
- Bank ``0x00 = 45 E6 8A 51``: ``0x02, 0x06, 0x08, 0x09, 0x0A, 0x0B, 0x0E, 0x0F, 0x11, 0x15,
  0x17, 0x1A, 0x1C``
- Bank ``0x20 = D4 32 82 69``: ``0x21, 0x22, 0x24, 0x26, 0x2B, 0x2C, 0x2F, 0x31, 0x37, 0x3A,
  0x3B, 0x3D``
- Bank ``0x40 = 28 0F E0 01``: ``0x43, 0x45, 0x4D, 0x4E, 0x4F, 0x50, 0x51, 0x52, 0x53``
- Bank ``0x60 = 00 00 03 FA`` (terminal; ``30 80`` -> NRC ``0x12``): ``0x77, 0x78, 0x79, 0x7A,
  0x7B, 0x7C, 0x7D, 0x7F``
- Physically verified on vehicle: ``IOLID 0x3B`` (``HEAD LAMP``, ``30 3B 20 01`` / ``00`` OK,
  20/20 frames); ``IOLID 0x11`` (``LIGHT WARN ALM``) rejected with NRC ``0x12``.
- Exposed (19 safe binary ON/OFF tests): ``0x08, 0x0B, 0x0E, 0x0F, 0x15, 0x17, 0x1A, 0x21,
  0x2B, 0x2C, 0x3A, 0x3B, 0x3D, 0x4F, 0x50, 0x51, 0x52, 0x53, 0x77``.
- Excluded for safety, security, power-rail, or untestable/variant risk (18): ``0x02``
  (DOOR LOCK), ``0x06`` (INSIDE ANT DIAGNOSIS / config), ``0x11`` (rejected NRC 0x12 on V36),
  ``0x22`` (VEHICLE SECURITY HORN), ``0x24`` (TRUNK/BACK DOOR), ``0x26`` (TRUNK/GLASS HATCH),
  ``0x31`` (IGN CONT2), ``0x37`` (absent from ``ev=130/322/307/675``; DDL2 RETAINED PWR),
  ``0x43`` (ILL DIM SIGNAL, ESM untestable), ``0x4D`` (P RANGE power), ``0x4E`` (MIRROR+5),
  ``0x78`` (BRAKE SW override), ``0x79`` (ACC CONT / SpecA collision), ``0x7A`` (IGN CONT1 /
  STARTER CUT RELAY), ``0x7B`` (IGNITION RELAY / SpecA collision), ``0x7C`` (ST CONT LOW),
  ``0x7D`` (SL 12V CPU / ESCL), ``0x7F`` (CONFIRM KEY FOB ID).
- Deferred pending multi-state enum byte capture (5): ``0x09`` (INSIDE BUZZER 4 chimes),
  ``0x0A`` (INDICATOR ON/FSH), ``0x1C`` (LCD 10 screens), ``0x2F`` (FLASHER LH/RH/hazard),
  ``0x45`` (FR WIPER INT/LO/HI).

IPDM E/R (``0x74D -> 0x76D``, ``JA000``, C3P ``ev=34/104/142/481/677``) captured 7 IOLIDs:
- Bank ``0x00 = 89 D2 00 00`` (terminal): ``0x01, 0x05, 0x08, 0x09, 0x0A, 0x0C, 0x0F``.
- Exposed (4 safe binary ON/OFF FM IPDM tests, live bitmap gated): ``0x0A`` (AC COMPRESSOR,
  live on ``JA000``), plus FM IPDM relay tests ``0x04`` (TAIL LAMP), ``0x03`` (FRONT FOG
  LAMP), and ``0x07`` (REAR DEFOGGER) gated fail-closed on modules that advertise them.
- Deferred / excluded (6 live ``JA000`` items): ``0x01`` (CORNERING LAMP, ESM untestable +
  multi-state), ``0x05`` (HORN, ``opt=0x00`` pulse payload unverified), ``0x08`` (FRONT WIPER
  Off/Lo/Hi unverified enum), ``0x09`` (MOTOR FAN 1..4 unverified enum; ECM ``0x4E`` provides
  0..100% fan duty override), ``0x0C`` (HEAD LAMP WASHER, ESM untestable + ``opt=0x00``),
  ``0x0F`` (EXTERNAL LAMPS 5-state unverified enum; BCM ``0x3A/0x3B/0x3D`` cover individual
  binary lamp tests).
"""

from __future__ import annotations

from .service_actions_catalog import ParamDef, PrecondDef, VqActionDef

VQ_BCM_TARGET_ID = "nissan.vq.bcm"
VQ_IPDM_TARGET_ID = "nissan.vq.ipdm"

BCM_IPDM_WIRE_KINDS: frozenset[str] = frozenset({"bcm_ipdm_ncs_io"})


def _bcm_bool_test(  # noqa: PLR0913
    action_id: str,
    name: str,
    lid: int,
    desc: str,
    order: int,
    *,
    param_label: str = "Activate Output",
    safety_warning: str = "",
    preconditions: tuple[PrecondDef, ...] = (),
) -> VqActionDef:
    return VqActionDef(
        action_id=action_id,
        name=name,
        category="active_test",
        wire_kind="bcm_ipdm_ncs_io",
        lid=lid,
        target_id=VQ_BCM_TARGET_ID,
        group="BCM Active Tests (0x30)",
        description=desc,
        parameters=(
            ParamDef(
                name="enabled",
                label=param_label,
                kind="bool",
                default=True,
            ),
        ),
        preconditions=preconditions,
        safety_warning=safety_warning,
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=order,
    )


def _ipdm_bool_test(  # noqa: PLR0913
    action_id: str,
    name: str,
    lid: int,
    desc: str,
    order: int,
    *,
    param_label: str = "Activate Relay",
    safety_warning: str = "",
    preconditions: tuple[PrecondDef, ...] = (),
) -> VqActionDef:
    return VqActionDef(
        action_id=action_id,
        name=name,
        category="active_test",
        wire_kind="bcm_ipdm_ncs_io",
        lid=lid,
        target_id=VQ_IPDM_TARGET_ID,
        group="IPDM E/R Active Tests (0x30)",
        description=desc,
        parameters=(
            ParamDef(
                name="enabled",
                label=param_label,
                kind="bool",
                default=True,
            ),
        ),
        preconditions=preconditions,
        safety_warning=safety_warning,
        requires_keepalive=True,
        supports_update=True,
        exclusive_target=True,
        order=order,
    )


BCM_IPDM_SERVICE_ACTION_DEFS: tuple[VqActionDef, ...] = (
    # --- BCM Exterior Lighting (CAN 0x745 -> 0x765, C3P family_id=4) ---
    _bcm_bool_test(
        "nissan.vq.bcm.at.head_lamp",
        "BCM Headlamp Test (Low Beam)",
        0x3B,
        "Command headlamp low-beam request via BCM SID 0x30 IOLID 0x3B "
        "(30 3B 20 <01|00>; C3P A011 HEAD LAMP, verified on V36 284B2-JK00A).",
        700,
        param_label="Headlamp ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.tail_lamp",
        "BCM Tail / Position Lamp Test",
        0x3A,
        "Command tail, parking, and license plate lamps via BCM SID 0x30 IOLID 0x3A "
        "(30 3A 20 <01|00>; C3P A010 TAIL LAMP, ESM BCS-19).",
        705,
        param_label="Tail Lamp ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.front_fog_lamp",
        "BCM Front Fog Lamp Test",
        0x3D,
        "Command front fog lamp request via BCM SID 0x30 IOLID 0x3D "
        "(30 3D 20 <01|00>; C3P A012 FR FOG LAMP, ESM BCS-19).",
        710,
        param_label="Front Fog Lamp ON",
    ),
    # --- BCM Interior Lighting & Defogger ---
    _bcm_bool_test(
        "nissan.vq.bcm.at.int_lamp",
        "BCM Interior Room Lamp Test",
        0x17,
        "Command interior room/map lamp timer output via BCM SID 0x30 IOLID 0x17 "
        "(30 17 20 <01|00>; C3P A008 INT LAMP, ESM BCS-17).",
        715,
        param_label="Interior Lamp ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.step_lamp",
        "BCM Step Lamp Test",
        0x2B,
        "Command door step lamp output via BCM SID 0x30 IOLID 0x2B "
        "(30 2B 20 <01|00>; C3P A009 STEP LAMP TEST, ESM BCS-17).",
        720,
        param_label="Step Lamp ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.luggage_lamp",
        "BCM Trunk / Luggage Lamp Test",
        0x2C,
        "Command trunk/luggage compartment lamp output via BCM SID 0x30 IOLID 0x2C "
        "(30 2C 20 <01|00>; C3P A052 LUGGAGE LAMP TEST, ESM BCS-17).",
        725,
        param_label="Luggage Lamp ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.battery_saver",
        "BCM Interior Lamp Battery Saver Test",
        0x1A,
        "Command interior room lamp battery saver power output via BCM SID 0x30 IOLID 0x1A "
        "(30 1A 20 <01|00>; C3P A022 BATTERY SAVER, ESM BCS-27).",
        730,
        param_label="Room Lamp Power ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.rear_defogger",
        "BCM Rear Window Defogger Test",
        0x0B,
        "Command rear window defogger relay via BCM SID 0x30 IOLID 0x0B "
        "(30 0B 20 <01|00>; C3P A003 REAR DEFOGGER, ESM BCS-15).",
        735,
        param_label="Rear Defogger ON",
        safety_warning="Energizes the high-current rear window defogger grid while active.",
    ),
    # --- BCM Indicators & Push-Button Illumination ---
    _bcm_bool_test(
        "nissan.vq.bcm.at.theft_ind",
        "BCM Security Indicator Lamp Test",
        0x21,
        "Illuminate dashboard security indicator LED via BCM SID 0x30 IOLID 0x21 "
        "(30 21 20 <01|00>; C3P A021 THEFT IND, ESM BCS-26).",
        740,
        param_label="Security Indicator ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.oil_pressure_sw",
        "BCM Oil Pressure Warning Lamp Test",
        0x77,
        "Transmit oil pressure switch signal to illuminate the cluster oil pressure warning "
        "lamp via BCM SID 0x30 IOLID 0x77 (30 77 20 <01|00>; C3P A025 OIL PRESSURE SW, "
        "ESM BCS-29).",
        745,
        param_label="Oil Pressure Warning ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.engine_sw_illumi",
        "BCM Push-Button Switch Illumination Test",
        0x4F,
        "Illuminate push-button ignition switch backlight via BCM SID 0x30 IOLID 0x4F "
        "(30 4F 20 <01|00>; C3P A058 ENGINE SW ILLUMI, ESM BCS-24).",
        750,
        param_label="Switch Backlight ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.lock_indicator",
        "BCM Push-Button LOCK Indicator Test",
        0x50,
        "Illuminate push-button ignition LOCK indicator LED via BCM SID 0x30 IOLID 0x50 "
        "(30 50 20 <01|00>; C3P A059 LOCK INDICATOR, ESM BCS-24).",
        755,
        param_label="LOCK Indicator ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.acc_indicator",
        "BCM Push-Button ACC Indicator Test",
        0x51,
        "Illuminate push-button ignition ACC indicator LED via BCM SID 0x30 IOLID 0x51 "
        "(30 51 20 <01|00>; C3P A060 ACC INDICATOR, ESM BCS-24).",
        760,
        param_label="ACC Indicator ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.ign_on_indicator",
        "BCM Push-Button ON Indicator Test",
        0x52,
        "Illuminate push-button ignition ON indicator LED via BCM SID 0x30 IOLID 0x52 "
        "(30 52 20 <01|00>; C3P A061 IGNITION ON IND, ESM BCS-24).",
        765,
        param_label="ON Indicator ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.key_slot_illumi",
        "BCM Key Slot / Push Switch Illumination Test",
        0x53,
        "Illuminate Intelligent Key backup slot lamp (ev=130/322 KEY SLOT ILLUMI) or push "
        "switch indicator (ev=307/675) via BCM SID 0x30 IOLID 0x53 (30 53 20 <01|00>; C3P A062).",
        770,
        param_label="Key Slot Lamp ON",
    ),
    # --- BCM Warning Chimes & Buzzers ---
    _bcm_bool_test(
        "nissan.vq.bcm.at.outside_buzzer",
        "BCM Outside Warning Buzzer Test",
        0x08,
        "Sound exterior Intelligent Key warning buzzer via BCM SID 0x30 IOLID 0x08 "
        "(30 08 20 <01|00>; C3P A049 OUTSIDE BUZZER, ESM BCS-23).",
        775,
        param_label="Outside Buzzer ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.ign_key_warn_alm",
        "BCM Ignition Key Warning Chime Test",
        0x0E,
        "Sound combination meter ignition key warning chime via BCM SID 0x30 IOLID 0x0E "
        "(30 0E 20 <01|00>; C3P A004 IGN KEY WARN ALM, ESM BCS-15).",
        780,
        param_label="Key Warning Chime ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.seat_belt_warn",
        "BCM Seat Belt Warning Chime Test",
        0x0F,
        "Sound combination meter seat belt warning chime via BCM SID 0x30 IOLID 0x0F "
        "(30 0F 20 <01|00>; C3P A005 SEAT BELT WARN TEST, ESM BCS-15).",
        785,
        param_label="Seat Belt Chime ON",
    ),
    _bcm_bool_test(
        "nissan.vq.bcm.at.reverse_warning",
        "BCM Reverse Warning Chime Test",
        0x15,
        "Sound interior reverse-gear warning chime via BCM SID 0x30 IOLID 0x15 "
        "(30 15 20 <01|00>; C3P A007 REVERSE WARNING).",
        790,
        param_label="Reverse Chime ON",
    ),
    # --- IPDM E/R Active Tests (CAN 0x74D -> 0x76D, C3P family_id=20) ---
    _ipdm_bool_test(
        "nissan.vq.ipdm.at.ac_compressor",
        "IPDM A/C Compressor Clutch Relay Test",
        0x0A,
        "Command A/C compressor magnetic clutch relay via IPDM E/R SID 0x30 IOLID 0x0A "
        "(30 0A 20 <01|00>; C3P A007 AC COMPRESSOR, live on V36 JA000).",
        800,
        param_label="A/C Clutch Relay ON",
        preconditions=(
            PrecondDef(
                precondition_id="ipdm_ac_belt_clear",
                label="Keep hands and tools clear of drive belts and A/C compressor pulley",
            ),
        ),
        safety_warning="Energizes the A/C compressor magnetic clutch relay directly while active.",
    ),
    _ipdm_bool_test(
        "nissan.vq.ipdm.at.tail_lamp",
        "IPDM Tail Lamp Relay Test",
        0x04,
        "Command tail/parking lamp relay via IPDM E/R SID 0x30 IOLID 0x04 "
        "(30 04 20 <01|00>; C3P A003 TAIL LAMP, fail-closed gated on live 30 00 bitmap).",
        805,
        param_label="Tail Lamp Relay ON",
    ),
    _ipdm_bool_test(
        "nissan.vq.ipdm.at.front_fog_lamp",
        "IPDM Front Fog Lamp Relay Test",
        0x03,
        "Command front fog lamp relay via IPDM E/R SID 0x30 IOLID 0x03 "
        "(30 03 20 <01|00>; C3P A002 FRONT FOG LAMP, fail-closed gated on live 30 00 bitmap).",
        810,
        param_label="Front Fog Relay ON",
    ),
    _ipdm_bool_test(
        "nissan.vq.ipdm.at.rear_defogger",
        "IPDM Rear Defogger Relay Test",
        0x07,
        "Command rear window defogger relay via IPDM E/R SID 0x30 IOLID 0x07 "
        "(30 07 20 <01|00>; C3P A004 REAR DEFOGGER, fail-closed gated on live 30 00 bitmap).",
        815,
        param_label="Rear Defogger Relay ON",
        safety_warning="Energizes the high-current rear window defogger relay while active.",
    ),
)

BCM_IPDM_ACTIONS_BY_ID: dict[str, VqActionDef] = {
    item.action_id: item for item in BCM_IPDM_SERVICE_ACTION_DEFS
}

__all__ = [
    "BCM_IPDM_ACTIONS_BY_ID",
    "BCM_IPDM_SERVICE_ACTION_DEFS",
    "BCM_IPDM_WIRE_KINDS",
    "VQ_BCM_TARGET_ID",
    "VQ_IPDM_TARGET_ID",
]
