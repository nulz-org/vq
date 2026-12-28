"""Silicon-verified RE5R05A Bosch MPC555 TCM K-Line DID/LID/DTC catalogs.

All addresses, bit layouts, scaling factors, and signedness rules match verified
``31000-JK04C`` (``JK04CRX2339``) firmware silicon (``0x000257BC`` / ``0x00025CD4``).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from nulz_studio_sdk import ProtocolError, ProtocolParameter

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

# Support bitmap DIDs (8) and LIDs (5); bare requests without 0x04 0x01 trailer.
TCM_DID_SUPPORT_BITMAPS: tuple[int, ...] = (
    0x1100,
    0x1120,
    0x1200,
    0x1220,
    0x1300,
    0x1320,
    0x1400,
    0x1500,
)
TCM_LID_SUPPORT_BITMAPS: tuple[int, ...] = (0x00, 0x20, 0x40, 0x60, 0x80)

# Freeze-frame DIDs captured by 0x00025CD4 into NVRAM block 0x23.
TCM_FREEZE_FRAME_DIDS: tuple[int, ...] = (
    0x1401,
    0x1402,
    0x1403,
    0x1404,
    0x1405,
    0x1406,
    0x1407,
    0x1408,
    0x1409,
    0x140A,
    0x1501,
)

# All 39 ROM DTC codes in exact 31000-JK04C table order (0x051D9C..0x051DE9).
TCM_ROM_DTC_CODES: tuple[str, ...] = (
    "U1000",
    "P0720",
    "P0725",
    "P0744",
    "P1701",
    "P1702",
    "P1703",
    "P1704",
    "P1709",
    "P0717",
    "P1721",
    "P1815",
    "P1710",
    "P0705",
    "P0740",
    "P0745",
    "P1752",
    "P1757",
    "P1762",
    "P1767",
    "P1772",
    "P1774",
    "P0615",
    "P1705",
    "P1730",
    "P1731",
    "P1812",
    "P1841",
    "P1842",
    "P1843",
    "P1845",
    "P1846",
    "P1825",
    "P0700",
    "P0731",
    "P0732",
    "P0733",
    "P0734",
    "P0735",
)

# Nissan + Bosch SID 0x1A identification sub-IDs (0x000260A4 + table @ 0x012288).
TCM_NISSAN_ECU_ID_SUBS: tuple[tuple[str, int, bool], ...] = (
    ("ddl2_id_80", 0x80, False),  # 2B binary 0x01 0x08 on JK04C; ASCII on legacy variants
    ("hw_id", 0x81, True),  # 6B b"\x00JK04C" -> "JK04C"
    ("cal_id", 0x84, True),  # 6B b"RX2339" -> "RX2339"
)
TCM_BOSCH_ECU_ID_SUBS: tuple[tuple[str, int, bool], ...] = (
    ("bosch_hw_mfg_id", 0x89, True),  # 9B EEPROM off 0x34 (0x3F9B9A)
    ("bosch_supplier_hw_id", 0x92, True),  # 10B EEPROM off 0x3D (0x3F9BA3)
    ("bosch_sw_id", 0x94, True),  # 10B SW ID buffer (0x3FA101)
    ("bosch_cal_id", 0x95, True),  # 11B ROM 0x0602AE ("149149C3333")
    ("bosch_reprog_counter", 0x9A, False),  # 1B reprogramming counter (0x3F9BAD)
    ("bosch_prog_date_id", 0x9D, False),  # 4B programming date / tester ID (0x3F9BAE)
)

# Live DID 0x130A selector lever encoding (DAT_003FBA8E).
TCM_SELECTOR_REVERSE = 0x8C
TCM_SELECTOR_LABELS: Mapping[int, str] = {
    0x84: "P/N",
    0x8C: "R",
    0x80: "D",
    0x85: "4",
    0x81: "3",
    0x82: "2",
    0x83: "1",
}

# Verified 31000-JK04C RE5R05A gear ratios (Q10 @ 0x054F58..0x054F63) for DID 0x1124 unwrap.
TCM_NOMINAL_GEAR_RATIOS: Mapping[int, float] = {
    1: 3934 / 1024.0,  # 3.8418
    2: 2409 / 1024.0,  # 2.3525
    3: 1566 / 1024.0,  # 1.5293
    4: 1024 / 1024.0,  # 1.0000
    5: 859 / 1024.0,  # 0.8389
    0xFF: 2831 / 1024.0,  # 2.7646 (Reverse)
}

# DID 0x1124 silicon scale: (Q10 * 50) >> 8 = ratio * 200 -> 0.005/LSB, wrapping every 1.280.
TCM_DID_1124_LSB = 0.005
TCM_DID_1124_WRAP_STEP = 256 * TCM_DID_1124_LSB  # 1.280

# SID 0x14 NVM block clears (table @ 0x051A1C): Level 2 vs 11 vs 12.
TCM_SID14_LEVEL2_BLOCKS: tuple[int, ...] = (0x0E, 0x0B)
TCM_SID14_LEVEL11_BLOCKS: tuple[int, ...] = (
    0x0E,
    0x0B,
    0x21,
    0x0F,
    0x10,
    0x11,
    0x13,
    0x15,
    0x16,
    0x17,
    0x18,
    0x19,
    0x23,
)
TCM_SID14_LEVEL12_BLOCKS: tuple[int, ...] = (*TCM_SID14_LEVEL11_BLOCKS, 0x0C)


def decode_target_gear_ratio(
    raw_byte: int,
    *,
    reference_ratio: float | None = None,
) -> float:
    """Decode ``DID 0x1124`` compensating Bosch's 3.125x scale mismatch and u8 wrap.

    ``31000-JK04C`` computes ``(core_Q10 * 50) >> 8`` = ``ratio * 200`` (``0.005/LSB``),
    wrapping ``u8`` every ``1.280`` while CONSULT EV 107/512 erroneously divide by ``64``.
    When a live ``reference_ratio`` (from ``DID 0x111C`` or the engaged gear's nominal
    ratio) is supplied, unwrap the ``1.280`` period to the nearest physical ratio.
    """
    base = (int(raw_byte) & 0xFF) * TCM_DID_1124_LSB
    if reference_ratio is None or reference_ratio < 0.0:
        return base
    candidates = tuple(base + k * TCM_DID_1124_WRAP_STEP for k in range(4))
    return min(candidates, key=lambda cand: abs(cand - reference_ratio))


def decode_did_1305_flags(raw_byte: int) -> dict[str, bool]:
    """Decode ``DID 0x1305`` using actual ``31000-JK04C`` silicon bit positions.

    Silicon ``0x000257BC`` shifts bits 2 places left relative to CONSULT EV 107/512:
    b7=ABS_SIGNAL (masked off by ROM mask 0x3F), b6=ACC_OD_CUT (masked off),
    b5=ACC_SIGNAL, b4=TCS_GRP_KEEP, b3=TCS_SIGNAL_2, b2=TCS_SIGNAL_1,
    b1=W/O_THL_POS, b0=CLSD_THL_POS.
    """
    val = int(raw_byte) & 0xFF
    return {
        "abs_signal": bool(val & 0x80),
        "acc_od_cut": bool(val & 0x40),
        "acc_signal": bool(val & 0x20),
        "tcs_grp_keep": bool(val & 0x10),
        "tcs_signal_2": bool(val & 0x08),
        "tcs_signal_1": bool(val & 0x04),
        "wot_pos": bool(val & 0x02),
        "closed_throttle_pos": bool(val & 0x01),
    }


def decode_did_1305_consult_aligned(raw_byte: int) -> int:
    """Right-shift silicon ``DID 0x1305`` by 2 bits to align with CONSULT bit order."""
    return (int(raw_byte) >> 2) & 0x3F


@dataclass(frozen=True)
class TcmDidSpec:
    """Descriptor for one verified ``31000-JK04C`` ``SID 0x22`` data DID or bitfield flag."""

    key: str
    label: str
    group: str
    unit: str
    digits: int
    did: int
    ram_address: int
    length: int = 1
    wire_length: int = 1
    signed: bool = False
    scale: float = 1.0
    offset: float = 0.0
    bit: int | None = None
    decoder: Callable[[bytes], float] | None = None
    description: str = ""
    is_freeze_frame: bool = False

    def decode(self, raw: bytes, *, reference_ratio: float | None = None) -> float:
        """Decode raw DID bytes (from ``0x22``, ``0x2C+0x21 0xF0``, or ``0xAC+0x21 0x81``)."""
        if len(raw) < self.length:
            raise ProtocolError(
                f"TCM DID 0x{self.did:04X} ({self.key}) expected {self.length} B, got {len(raw)} B"
            )
        if self.did == 0x1124 and self.bit is None:
            return decode_target_gear_ratio(raw[0], reference_ratio=reference_ratio)
        if self.bit is not None:
            return 1.0 if (raw[0] & (1 << self.bit)) else 0.0
        chunk = raw[: self.length]
        if self.decoder is not None:
            return float(self.decoder(chunk))
        if self.length == 1:
            val = struct.unpack(">b" if self.signed else ">B", chunk)[0]
        elif self.length == 2:
            val = struct.unpack(">h" if self.signed else ">H", chunk)[0]
        else:
            val = int.from_bytes(chunk, "big", signed=self.signed)
        return float(val) * self.scale + self.offset

    def to_parameter(self, prefix: str = "tcm") -> ProtocolParameter:
        """Convert this DID descriptor to a ``nulz_studio_sdk.ProtocolParameter``."""
        param_id = f"22_{self.did:04X}" if self.bit is None else f"22_{self.did:04X}_b{self.bit}"
        if self.length == 2:
            storage = "int16" if self.signed else "uint16"
        else:
            storage = "int8" if self.signed else "uint8"
        return ProtocolParameter(
            key=f"{prefix}:{self.key}" if not self.key.startswith(f"{prefix}:") else self.key,
            param_id=param_id,
            label=self.label,
            group=self.group,
            unit=self.unit,
            digits=self.digits,
            numeric=True,
            description=self.description or f"RE5R05A TCM K-Line DID 0x{self.did:04X}",
            address=self.ram_address,
            length=self.length,
            bit=self.bit,
            storage_type=storage,
            endian="big",
        )


@dataclass(frozen=True)
class TcmLidSpec:
    """Descriptor for one verified ``31000-JK04C`` ``SID 0x21`` Local Identifier (18 total)."""

    lid: int
    key: str
    label: str
    group: str
    description: str
    requires_ddl2_trailer: bool = True
    is_bitmap: bool = False
    is_dynamic: bool = False

    def to_parameter(self, prefix: str = "tcm") -> ProtocolParameter:
        return ProtocolParameter(
            key=f"{prefix}:{self.key}" if not self.key.startswith(f"{prefix}:") else self.key,
            param_id=f"21_{self.lid:02X}",
            label=self.label,
            group=self.group,
            unit="B",
            digits=0,
            numeric=True,
            description=self.description,
            address=self.lid,
            length=1,
            storage_type="uint8",
            endian="big",
        )


def _parse_ratio(token: str) -> float:
    if "/" in token:
        num, den = token.split("/", 1)
        return float(num) / float(den)
    return float(token)


# Verified 31000-JK04C live SID 0x22 data DIDs (85 total: 47x 0x11xx, 19x 0x12xx, 19x 0x13xx).
# Fields: key, label, group, unit, digits, did, ram_addr, len, wire_len, signed, scale, offset.
_LIVE_DID_TABLE = """
vss_at|Vehicle Speed Sensor A/T|Speeds|km/h|0|0x1101|0x3FA69D|1|1|0|1|0
vss_mtr|Vehicle Speed Sensor Meter|Speeds|km/h|0|0x1102|0x3FA69E|1|1|0|1|0
output_rev|Output Shaft Speed|Speeds|RPM|0|0x1103|0x3FA69F|1|1|0|32|0
input_speed|Input / Turbine Speed|Speeds|RPM|0|0x1104|0x3FA6A0|1|1|0|32|0
f_sun_gr_rev|Front Sun Gear Speed|Speeds|RPM|0|0x1105|0x3FA6A1|1|1|0|32|0
f_carr_gr_rev|Front Carrier Speed|Speeds|RPM|0|0x1106|0x3FA6A2|1|1|0|32|0
engine_speed|Engine Speed (TCM)|Speeds|RPM|0|0x1107|0x3FA6A3|1|1|0|32|0
tc_slip_speed|Torque Converter Slip Speed|Speeds|RPM|0|0x1108|0x3FA6A4|1|1|1|2|0
accel_pos|Accelerator Pedal Position|Driver|1/8|2|0x1109|0x3FA6A5|1|1|0|8/255|0
throttle_pos|Throttle Position|Driver|1/8|2|0x110A|0x3FA6A6|1|1|0|8/255|0
atf_temp_1|ATF Temperature 1|Temperatures|degC|0|0x110B|0x3FA6A7|1|1|0|1|-40
atf_temp_2|ATF Temperature 2|Temperatures|degC|0|0x110C|0x3FA6A8|1|1|0|1|-40
atf_temp_se_1|ATF Temp Sensor 1 Voltage|Temperatures|V|2|0x110D|0x3FA6A9|1|1|0|0.02|0
atf_temp_se_2|ATF Temp Sensor 2 Voltage|Temperatures|V|2|0x110E|0x3FA6AA|1|1|0|0.02|0
battery_voltage|TCM Battery Voltage|Electrical|V|2|0x110F|0x3FA6AB|1|1|0|0.08|0
tcc_solenoid|TCC Solenoid Target Current|Solenoids|A|3|0x1110|0x3FA6AC|1|1|0|0.005|0
line_pres_sol|Line Pressure Solenoid Target|Solenoids|A|3|0x1111|0x3FA6AD|1|1|0|0.005|0
ic_solenoid|Input Clutch Solenoid Target|Solenoids|A|3|0x1112|0x3FA6AE|1|1|0|0.005|0
frb_solenoid|Front Brake Solenoid Target|Solenoids|A|3|0x1113|0x3FA6AF|1|1|0|0.005|0
dc_solenoid|Direct Clutch Solenoid Target|Solenoids|A|3|0x1114|0x3FA6B0|1|1|0|0.005|0
hlrc_solenoid|HLR Clutch Solenoid Target|Solenoids|A|3|0x1115|0x3FA6B1|1|1|0|0.005|0
tcc_sol_mon|TCC Solenoid Monitor|Solenoids|A|3|0x1116|0x3FA6B2|1|1|0|0.005|0
lp_sol_mon|Line Pressure Solenoid Monitor|Solenoids|A|3|0x1117|0x3FA6B3|1|1|0|0.005|0
ic_sol_mon|Input Clutch Solenoid Monitor|Solenoids|A|3|0x1118|0x3FA6B4|1|1|0|0.005|0
frb_sol_mon|Front Brake Solenoid Monitor|Solenoids|A|3|0x1119|0x3FA6B5|1|1|0|0.005|0
dc_sol_mon|Direct Clutch Solenoid Monitor|Solenoids|A|3|0x111A|0x3FA6B6|1|1|0|0.005|0
hlrc_sol_mon|HLR Clutch Solenoid Monitor|Solenoids|A|3|0x111B|0x3FA6B7|1|1|0|0.005|0
gear_ratio|Actual Gear Ratio|Gear & Shift||3|0x111C|0x3FA6B8|1|1|0|1/64|0
cv_clb_id1|Control Valve Calibration ID 1|Calibration||0|0x111D|0x3FA6B9|1|1|0|1|0
cv_clb_id2|Control Valve Calibration ID 2|Calibration||0|0x111E|0x3FA6BA|1|1|0|1|0
cv_clb_id3|Control Valve Calibration ID 3|Calibration||0|0x111F|0x3FA6BB|1|1|0|1|0
unit_clb_id1|TCM Unit Calibration ID 1|Calibration||0|0x1121|0x3FA6BD|1|1|0|1|0
unit_clb_id2|TCM Unit Calibration ID 2|Calibration||0|0x1122|0x3FA6BE|1|1|0|1|0
unit_clb_id3|TCM Unit Calibration ID 3|Calibration||0|0x1123|0x3FA6BF|1|1|0|1|0
target_gear_ratio|Target Gear Ratio|Gear & Shift||3|0x1124|0x3FA6C0|1|1|0|0.005|0
engine_torque|Engine Actual Torque (TCM)|Torque|Nm|1|0x1125|0x3FA6C1|1|1|1|6.4|0
engine_torque_driver|Driver Demand Torque|Torque|Nm|1|0x1126|0x3FA6C2|1|1|1|6.4|0
input_torque_shift|Input Shift Torque|Torque|Nm|1|0x1127|0x3FA6C3|1|1|1|6.4|0
input_torque_lp|Input Line Pressure Torque|Torque|Nm|1|0x1128|0x3FA6C4|1|1|0|6.4|0
target_pres_tcc|Target TCC Pressure|Hydraulics|kPa|0|0x1129|0x3FA6C5|1|1|0|10|0
target_pres_lp|Target Line Pressure|Hydraulics|kPa|0|0x112A|0x3FA6C6|1|1|0|10|0
target_pres_ic|Target Input Clutch Pressure|Hydraulics|kPa|0|0x112B|0x3FA6C7|1|1|0|10|0
target_pres_frb|Target Front Brake Pressure|Hydraulics|kPa|0|0x112C|0x3FA6C8|1|1|0|10|0
target_pres_dc|Target Direct Clutch Pressure|Hydraulics|kPa|0|0x112D|0x3FA6C9|1|1|0|10|0
target_pres_hlrc|Target HLR Clutch Pressure|Hydraulics|kPa|0|0x112E|0x3FA6CA|1|1|0|10|0
shift_pattern|Shift Pattern / Code|Gear & Shift||0|0x113B|0x3FA6D7|1|1|0|1|0
vehicle_speed|Vehicle Speed (TCM Composite)|Speeds|km/h|0|0x113C|0x3FA6D8|1|1|0|1|0
rtdtc|Real-Time DTC Cursor Word|Diagnostics||0|0x1201|0x3FA6FE|2|2|0|1|0
gain_lu|Valve Body Gain TCC (LU)|Calibration||4|0x1202|0x3FA700|2|2|0|1/256|0
gain_pl|Valve Body Gain Line Pressure|Calibration||4|0x1203|0x3FA702|2|2|0|1/256|0
gain_ic|Valve Body Gain Input Clutch|Calibration||4|0x1204|0x3FA704|2|2|0|1/256|0
gain_frb|Valve Body Gain Front Brake|Calibration||4|0x1205|0x3FA706|2|2|0|1/256|0
gain_dc|Valve Body Gain Direct Clutch|Calibration||4|0x1206|0x3FA708|2|2|0|1/256|0
gain_hlrc|Valve Body Gain HLR Clutch|Calibration||4|0x1207|0x3FA70A|2|2|0|1/256|0
map_no_lu|Valve Body Map Index TCC|Calibration||0|0x122F|0x3FA75A|2|2|0|1|0
map_no_pl|Valve Body Map Index Line Pres|Calibration||0|0x1230|0x3FA75C|2|2|0|1|0
map_no_ic|Valve Body Map Index Input Cl|Calibration||0|0x1231|0x3FA75E|2|2|0|1|0
map_no_frb|Valve Body Map Index Front Brk|Calibration||0|0x1232|0x3FA760|2|2|0|1|0
map_no_dc|Valve Body Map Index Direct Cl|Calibration||0|0x1233|0x3FA762|2|2|0|1|0
map_no_hlrc|Valve Body Map Index HLR Cl|Calibration||0|0x1234|0x3FA764|2|2|0|1|0
offset_lu|Valve Body Trim TCC (LU)|Calibration|kPa|0|0x1235|0x3FA766|2|2|1|10|0
offset_pl|Valve Body Trim Line Pressure|Calibration|kPa|0|0x1236|0x3FA768|2|2|1|10|0
offset_ic|Valve Body Trim Input Clutch|Calibration|kPa|0|0x1237|0x3FA76A|2|2|1|10|0
offset_frb|Valve Body Trim Front Brake|Calibration|kPa|0|0x1238|0x3FA76C|2|2|1|10|0
offset_dc|Valve Body Trim Direct Clutch|Calibration|kPa|0|0x1239|0x3FA76E|2|2|1|10|0
offset_hlrc|Valve Body Trim HLR Clutch|Calibration|kPa|0|0x123A|0x3FA770|2|2|1|10|0
range_sw_bits|Range Switch Bitfield|Switches||0|0x1301|0x3FA77D|1|2|0|1|0
atf_pres_sw_bits|ATF Pressure Switches 1-6|Switches||0|0x1302|0x3FA77E|1|2|0|1|0
manual_sw_bits|Manual Shift / Paddle Switches|Switches||0|0x1303|0x3FA77F|1|2|0|1|0
control_sw_bits|Control Switches (Brake/DS/OD)|Switches||0|0x1304|0x3FA780|1|2|0|1|0
chassis_tcs_sw_bits|Chassis/TCS/Throttle 0x1305|Switches||0|0x1305|0x3FA781|1|2|0|1|0
throttle_sw_bits|Throttle Switches (WOT/Closed)|Switches||0|0x1306|0x3FA782|1|2|0|1|0
pos_ind_bits|Position Indicator Outputs|Switches||0|0x1307|0x3FA783|1|2|0|1|0
lamp_ind_bits|Warning / Mode Lamps Bitfield|Switches||0|0x1308|0x3FA784|1|2|0|1|0
relay_sol_bits|Relays & ON/OFF Solenoid|Switches||0|0x1309|0x3FA785|1|2|0|1|0
selector_pos|Selector Lever Position|Gear & Shift||0|0x130A|0x3FA786|1|2|0|1|0
gear|Engaged Gear|Gear & Shift||0|0x130B|0x3FA787|1|2|0|1|0
next_gear|Next / Target Gear|Gear & Shift||0|0x130D|0x3FA789|1|2|0|1|0
shift_mode|Active Shift Mode|Gear & Shift||0|0x130F|0x3FA78B|1|2|0|1|0
manual_gear_pos|Manual Mode Requested Gear|Gear & Shift||0|0x1310|0x3FA78C|1|2|0|1|0
can_diag_bits|CAN Circuit Diagnostics|Diagnostics||0|0x1311|0x3FA78D|1|2|0|1|0
clutch_diag_flags|Clutch Diagnostics Flags|Diagnostics||0|0x1321|0x3FA79D|1|2|0|1|0
tcc_lcb_diag_flags|TCC & LCB Diagnostics Flags|Diagnostics||0|0x1322|0x3FA79E|1|2|0|1|0
obd_gear_ratio_mon_1_4|OBD Gear Ratio Mon 1st-4th|Diagnostics||0|0x1323|0x3FA79F|1|2|0|1|0
obd_gear_ratio_mon_5|OBD Gear Ratio Mon 5th|Diagnostics||0|0x1324|0x3FA7A0|1|2|0|1|0
""".strip()

# Silicon-aligned decoded bit switches from DIDs 0x1304, 0x1305 (+2b shift), 0x1306.
# Fields: key, label, did, ram_addr, bit.
_DECODED_SWITCH_TABLE = """
ds_range_sw|DS Sport Range Active|0x1304|0x3FA780|7
brake_sw|Brake Switch (BCM 0x35D)|0x1304|0x3FA780|3
abs_signal_sw|ABS Active Signal (0x1305 b7)|0x1305|0x3FA781|7
acc_od_cut_sw|ACC OD Cut Signal (0x1305 b6)|0x1305|0x3FA781|6
acc_signal_sw|ACC Signal (0x1305 b5)|0x1305|0x3FA781|5
tcs_grp_keep_sw|TCS Gear Keep Signal (0x1305 b4)|0x1305|0x3FA781|4
tcs_signal_2_sw|TCS Signal 2 (0x1305 b3)|0x1305|0x3FA781|3
tcs_signal_1_sw|TCS Signal 1 (0x1305 b2)|0x1305|0x3FA781|2
wot_pos_sw|WOT Switch (W/O THL POS)|0x1306|0x3FA782|7
closed_throttle_sw|Closed Throttle (CLSD THL POS)|0x1306|0x3FA782|6
drv_cst_judge_sw|Drive / Coast Judge|0x1306|0x3FA782|5
""".strip()

# Freeze-frame SID 0x22 DIDs (11 total: 0x1401..0x140A + 0x1501).
_FREEZE_FRAME_DID_TABLE = """
ff_dtc_hi|Freeze Frame DTC High Byte|Freeze Frame||0|0x1401|0x3FA6DD|1|1|0|1|0
ff_dtc_lo|Freeze Frame DTC Low Byte|Freeze Frame||0|0x1402|0x3FA6DE|1|1|0|1|0
ff_vehicle_speed|Freeze Frame Vehicle Speed|Freeze Frame|km/h|0|0x1403|0x3FA6DF|1|1|0|1|0
ff_input_speed|Freeze Frame Input Speed|Freeze Frame|RPM|0|0x1404|0x3FA6E0|1|1|0|32|0
ff_engine_speed|Freeze Frame Engine Speed|Freeze Frame|RPM|0|0x1405|0x3FA6E1|1|1|0|32|0
ff_accel_pos|Freeze Frame Accel Pos|Freeze Frame|1/8|2|0x1406|0x3FA6E2|1|1|0|8/255|0
ff_gear_ratio|Freeze Frame Gear Ratio|Freeze Frame||3|0x1407|0x3FA6E3|1|1|0|1/64|0
ff_atf_temp_1|Freeze Frame ATF Temp 1|Freeze Frame|degC|0|0x1408|0x3FA6E4|1|1|0|1|-40
ff_atf_temp_2|Freeze Frame ATF Temp 2|Freeze Frame|degC|0|0x1409|0x3FA6E5|1|1|0|1|-40
ff_tc_slip_speed|Freeze Frame TC Slip Speed|Freeze Frame|RPM|0|0x140A|0x3FA6E6|1|1|1|2|0
ff_atf_pres_sw_bits|Freeze Frame ATF Pres SW|Freeze Frame||0|0x1501|0x3FA7BD|1|2|0|1|0
""".strip()


def _parse_did_rows(table_text: str, *, is_freeze_frame: bool) -> list[TcmDidSpec]:
    specs: list[TcmDidSpec] = []
    for line in table_text.splitlines():
        (
            key,
            label,
            grp,
            unit,
            digits_s,
            did_s,
            ram_s,
            len_s,
            wlen_s,
            sgn_s,
            scale_s,
            off_s,
        ) = line.split("|")
        specs.append(
            TcmDidSpec(
                key=key,
                label=label,
                group=f"Nissan TCM / {grp}",
                unit=unit,
                digits=int(digits_s),
                did=int(did_s, 16),
                ram_address=int(ram_s, 16),
                length=int(len_s),
                wire_length=int(wlen_s),
                signed=sgn_s == "1",
                scale=_parse_ratio(scale_s),
                offset=float(off_s),
                is_freeze_frame=is_freeze_frame,
            )
        )
    return specs


def _build_did_catalog() -> tuple[
    tuple[TcmDidSpec, ...],
    tuple[TcmDidSpec, ...],
    tuple[TcmDidSpec, ...],
]:
    live_primary = _parse_did_rows(_LIVE_DID_TABLE, is_freeze_frame=False)
    switches: list[TcmDidSpec] = []
    for line in _DECODED_SWITCH_TABLE.splitlines():
        key, label, did_s, ram_s, bit_s = line.split("|")
        switches.append(
            TcmDidSpec(
                key=key,
                label=label,
                group="Nissan TCM / Switches",
                unit="",
                digits=0,
                did=int(did_s, 16),
                ram_address=int(ram_s, 16),
                length=1,
                wire_length=2,
                signed=False,
                scale=1.0,
                offset=0.0,
                bit=int(bit_s),
                is_freeze_frame=False,
            )
        )
    ff_specs = _parse_did_rows(_FREEZE_FRAME_DID_TABLE, is_freeze_frame=True)
    return tuple(live_primary), tuple(switches), tuple(ff_specs)


_LIVE_PRIMARY_DIDS, _DECODED_SWITCH_DIDS, NISSAN_TCM_FREEZE_FRAME_DIDS = _build_did_catalog()

NISSAN_TCM_STANDARD_DIDS: tuple[TcmDidSpec, ...] = (
    *_LIVE_PRIMARY_DIDS,
    *_DECODED_SWITCH_DIDS,
)

# Primary 1-to-1 lookup over all 96 verified JK04C data DIDs (0x11xx..0x15xx).
NISSAN_TCM_DIDS_BY_ID: Mapping[int, TcmDidSpec] = {
    spec.did: spec for spec in (*_LIVE_PRIMARY_DIDS, *NISSAN_TCM_FREEZE_FRAME_DIDS)
}

# Verified 18 SID 0x21 LIDs on 31000-JK04C.
NISSAN_TCM_LIDS: tuple[TcmLidSpec, ...] = (
    TcmLidSpec(
        0x00,
        "lid_00_bitmap",
        "SID 0x21 Support Bitmap 0x00",
        "Nissan TCM / Bitmaps",
        "SID 0x21 support bitmap bank 0x00",
        requires_ddl2_trailer=False,
        is_bitmap=True,
    ),
    TcmLidSpec(
        0x20,
        "lid_20_bitmap",
        "SID 0x21 Support Bitmap 0x20",
        "Nissan TCM / Bitmaps",
        "SID 0x21 support bitmap bank 0x20",
        requires_ddl2_trailer=False,
        is_bitmap=True,
    ),
    TcmLidSpec(
        0x30,
        "lid_30_variant_key",
        "TCM Variant Key (LID 0x30)",
        "Nissan TCM / NVM & LIDs",
        "6-byte TCM variant key snapshot (0x003FB38A)",
    ),
    TcmLidSpec(
        0x31,
        "lid_31_nvm_adapt_1",
        "TCM NVM Adaptation Block 1 (LID 0x31)",
        "Nissan TCM / NVM & LIDs",
        "NVM adaptation / history blocks 0xFD, 0x0F, 0x10",
    ),
    TcmLidSpec(
        0x32,
        "lid_32_nvm_adapt_2",
        "TCM NVM Adaptation Block 2 (LID 0x32)",
        "Nissan TCM / NVM & LIDs",
        "NVM adaptation / history block 0x11",
    ),
    TcmLidSpec(
        0x33,
        "lid_33_nvm_adapt_3",
        "TCM NVM Adaptation Block 3 (LID 0x33)",
        "Nissan TCM / NVM & LIDs",
        "NVM adaptation / history block 0x13",
    ),
    TcmLidSpec(
        0x34,
        "lid_34_fault_ring_1",
        "TCM Fault Snapshot Ring 1 (LID 0x34)",
        "Nissan TCM / NVM & LIDs",
        "35-byte NVM fault snapshot ring block 0x15",
    ),
    TcmLidSpec(
        0x35,
        "lid_35_fault_ring_2",
        "TCM Fault Snapshot Ring 2 (LID 0x35)",
        "Nissan TCM / NVM & LIDs",
        "35-byte NVM fault snapshot ring block 0x16",
    ),
    TcmLidSpec(
        0x36,
        "lid_36_fault_ring_3",
        "TCM Fault Snapshot Ring 3 (LID 0x36)",
        "Nissan TCM / NVM & LIDs",
        "35-byte NVM fault snapshot ring block 0x17",
    ),
    TcmLidSpec(
        0x37,
        "lid_37_fault_ring_4",
        "TCM Fault Snapshot Ring 4 (LID 0x37)",
        "Nissan TCM / NVM & LIDs",
        "NVM fault snapshot / history block 0x18",
    ),
    TcmLidSpec(
        0x38,
        "lid_38_fault_ring_5",
        "TCM Fault Snapshot Ring 5 (LID 0x38)",
        "Nissan TCM / NVM & LIDs",
        "NVM fault snapshot / history block 0x19",
    ),
    TcmLidSpec(
        0x40,
        "lid_40_bitmap",
        "SID 0x21 Support Bitmap 0x40",
        "Nissan TCM / Bitmaps",
        "SID 0x21 support bitmap bank 0x40",
        requires_ddl2_trailer=False,
        is_bitmap=True,
    ),
    TcmLidSpec(
        0x60,
        "lid_60_bitmap",
        "SID 0x21 Support Bitmap 0x60",
        "Nissan TCM / Bitmaps",
        "SID 0x21 support bitmap bank 0x60",
        requires_ddl2_trailer=False,
        is_bitmap=True,
    ),
    TcmLidSpec(
        0x80,
        "lid_80_bitmap",
        "SID 0x21 Support Bitmap 0x80",
        "Nissan TCM / Bitmaps",
        "SID 0x21 support bitmap bank 0x80",
        requires_ddl2_trailer=False,
        is_bitmap=True,
    ),
    TcmLidSpec(
        0x81,
        "lid_81_ddl2_monitor",
        "DDL2 Dynamic Monitor List 0x81",
        "Nissan TCM / Dynamic",
        "Nissan DDL2 dynamic monitor list readout (defined via SID 0xAC)",
        is_dynamic=True,
    ),
    TcmLidSpec(
        0x82,
        "lid_82_ddl2_monitor",
        "DDL2 Dynamic Monitor List 0x82",
        "Nissan TCM / Dynamic",
        "Nissan DDL2 dynamic monitor list readout (defined via SID 0xAC)",
        is_dynamic=True,
    ),
    TcmLidSpec(
        0x83,
        "lid_83_ddl2_monitor",
        "DDL2 Dynamic Monitor List 0x83",
        "Nissan TCM / Dynamic",
        "Nissan DDL2 dynamic monitor list readout (defined via SID 0xAC)",
        is_dynamic=True,
    ),
    TcmLidSpec(
        0xF0,
        "lid_f0_bosch_dynamic",
        "Bosch Dynamic LID 0xF0",
        "Nissan TCM / Dynamic",
        "Bosch dynamic memory slice readout (defined via SID 0x2C)",
        requires_ddl2_trailer=False,
        is_dynamic=True,
    ),
)

NISSAN_TCM_LIDS_BY_ID: Mapping[int, TcmLidSpec] = {spec.lid: spec for spec in NISSAN_TCM_LIDS}

# Non-bitmap, non-dynamic SID 0x21 blob LIDs (opt-in via options["lids"] or read_lid_raw()).
NISSAN_TCM_POLLABLE_LIDS: tuple[TcmLidSpec, ...] = tuple(
    spec for spec in NISSAN_TCM_LIDS if not spec.is_bitmap and not spec.is_dynamic
)

# Curated compact default live poll subset (18 DIDs: 1 short SID 0xAC frame / 22 B reply).
DEFAULT_TCM_POLL_KEYS: tuple[str, ...] = (
    "tcm:vss_at",
    "tcm:output_rev",
    "tcm:input_speed",
    "tcm:engine_speed",
    "tcm:tc_slip_speed",
    "tcm:accel_pos",
    "tcm:atf_temp_1",
    "tcm:atf_temp_2",
    "tcm:battery_voltage",
    "tcm:gear_ratio",
    "tcm:target_gear_ratio",
    "tcm:engine_torque",
    "tcm:target_pres_tcc",
    "tcm:target_pres_lp",
    "tcm:brake_sw",
    "tcm:selector_pos",
    "tcm:gear",
    "tcm:next_gear",
)

__all__ = [
    "DEFAULT_TCM_POLL_KEYS",
    "NISSAN_TCM_DIDS_BY_ID",
    "NISSAN_TCM_FREEZE_FRAME_DIDS",
    "NISSAN_TCM_LIDS",
    "NISSAN_TCM_LIDS_BY_ID",
    "NISSAN_TCM_POLLABLE_LIDS",
    "NISSAN_TCM_STANDARD_DIDS",
    "TCM_BOSCH_ECU_ID_SUBS",
    "TCM_DID_1124_LSB",
    "TCM_DID_1124_WRAP_STEP",
    "TCM_DID_SUPPORT_BITMAPS",
    "TCM_FREEZE_FRAME_DIDS",
    "TCM_LID_SUPPORT_BITMAPS",
    "TCM_NISSAN_ECU_ID_SUBS",
    "TCM_NOMINAL_GEAR_RATIOS",
    "TCM_ROM_DTC_CODES",
    "TCM_SELECTOR_LABELS",
    "TCM_SELECTOR_REVERSE",
    "TCM_SID14_LEVEL2_BLOCKS",
    "TCM_SID14_LEVEL11_BLOCKS",
    "TCM_SID14_LEVEL12_BLOCKS",
    "TcmDidSpec",
    "TcmLidSpec",
    "decode_did_1305_consult_aligned",
    "decode_did_1305_flags",
    "decode_target_gear_ratio",
]
