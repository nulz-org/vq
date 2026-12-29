"""Shared schema types, scaling presets, and writable bounds for the JK04C TCM family."""

from __future__ import annotations

from dataclasses import dataclass

from romcore.bosch_gs19_maps import CLUTCH_NAMES, SHIFT_PATTERN_NAMES

JK04C_COBB_CAL_RANGES: tuple[tuple[int, int], ...] = (
    (0x04EE9C, 0x059380),
    (0x05EC40, 0x05F364),
)
JK04C_DAC_CAL_RANGES: tuple[tuple[int, int], ...] = ((0x060090, 0x06FFEC),)
JK04C_WRITABLE_RANGES: tuple[tuple[int, int], ...] = (
    *JK04C_COBB_CAL_RANGES,
    *JK04C_DAC_CAL_RANGES,
)

SHIFT_PHASE_ROW_LABELS: tuple[str, ...] = tuple(
    f"{pat} Ph{ph}" for pat in SHIFT_PATTERN_NAMES for ph in range(1, 5)
)
DOWNSHIFT_PATTERN_NAMES: tuple[str, ...] = SHIFT_PATTERN_NAMES[4:]
UPSHIFT_PATTERN_NAMES: tuple[str, ...] = SHIFT_PATTERN_NAMES[:4]


@dataclass(frozen=True)
class ScalingSpec:
    units: str
    expression: str = "x"
    to_raw: str = "x"
    fmt: str = "0"
    fine: float | None = 1.0
    coarse: float | None = 10.0


@dataclass(frozen=True)
class StaticAxisSpec:
    name: str
    values: tuple[str | float, ...]
    units: str = "raw"


@dataclass(frozen=True)
class RomAxisSpec:
    name: str
    kb_symbol: str
    storage_type: str
    length: int
    scaling: ScalingSpec
    byte_offset: int = 0


@dataclass(frozen=True)
class Desc2DAxisSpec:
    """Resolve axis address and length directly from an ASC ``Desc2D`` KB descriptor."""

    name: str
    desc_kb_symbol: str
    axis_slot: str  # "x" or "y"
    scaling: ScalingSpec


@dataclass(frozen=True)
class SynchroRevVssAxisSpec:
    """Extract read-only VSS breakpoints from packed ``tcm_synchrorev_ceiling_vss_axes``."""

    name: str
    kb_symbol: str
    slice_offset: int
    length: int
    units: str = "km/h"


AxisSpec = StaticAxisSpec | RomAxisSpec | Desc2DAxisSpec | SynchroRevVssAxisSpec


@dataclass(frozen=True)
class SwitchStateSpec:
    name: str
    data_hex: str


@dataclass(frozen=True)
class TcmTableSpec:
    """One flat rectangular TCM calibration table, scalar, or switch projected from ``kb/``."""

    kb_symbol: str
    partition: str  # "COBB0202" or "DAC14933"
    name: str
    category: str
    table_type: str  # "1D", "2D", "3D", "Switch"
    storage_type: str
    size_x: int = 1
    size_y: int = 1
    byte_offset: int = 0
    scaling: ScalingSpec | None = None
    x_axis: AxisSpec | None = None
    y_axis: AxisSpec | None = None
    switch_states: tuple[SwitchStateSpec, ...] = ()
    kl_u16_validate: bool = False
    desc2d_kb_symbol: str | None = None


SC_RAW = ScalingSpec("raw", "x", "x", "0", 1.0, 10.0)
SC_RPM = ScalingSpec("RPM", "x", "x", "0", 25.0, 100.0)
SC_KMH = ScalingSpec("km/h", "x", "x", "0", 1.0, 5.0)
SC_MV = ScalingSpec("mV", "x", "x", "0", 10.0, 100.0)
SC_KPA = ScalingSpec("kPa", "x*0.1", "x/0.1", "0.0", 0.5, 5.0)
SC_KPA_Q8 = ScalingSpec("kPa", "x/25.6", "x*25.6", "0.0", 0.5, 5.0)
SC_NM = ScalingSpec("Nm", "x*0.1", "x/0.1", "0.0", 0.5, 5.0)
SC_NM_2 = ScalingSpec("Nm", "x*2", "x/2", "0", 2.0, 10.0)
SC_MS20 = ScalingSpec("ms", "x*20", "x/20", "0", 20.0, 100.0)
SC_MS10 = ScalingSpec("ms", "x*10", "x/10", "0", 10.0, 100.0)
SC_ATF_C = ScalingSpec("degC", "x-55", "x+55", "0", 1.0, 5.0)
SC_PCB_C = ScalingSpec("degC", "x-40", "x+40", "0", 1.0, 5.0)
SC_PEDAL = ScalingSpec("%", "x*100/255", "x*255/100", "0.0", 0.5, 5.0)
SC_Q8 = ScalingSpec("ratio", "x/256", "x*256", "0.000", 0.01, 0.05)
SC_Q10 = ScalingSpec("ratio", "x/1024", "x*1024", "0.000", 0.01, 0.05)
SC_SIGMOID = ScalingSpec("ratio", "x/255", "x*255", "0.000", 0.01, 0.05)
SC_ACCEL = ScalingSpec("m/s^2", "x/32", "x*32", "0.00", 0.1, 0.5)

CAT_COBB_DRIVELINE = "TCM [COBB0202] / Driveline and Variant Config"
CAT_COBB_SHIFT_MAT = "TCM [COBB0202] / Shift Phase Matrices"
CAT_COBB_HYD = "TCM [COBB0202] / Hydraulics and Clutches"
CAT_COBB_TCC = "TCM [COBB0202] / Torque Converter"
CAT_COBB_ADAPT = "TCM [COBB0202] / Adaptive Learning"
CAT_COBB_TRQ_REV = "TCM [COBB0202] / Torque Cut and SynchroRev"
CAT_COBB_ASC = "TCM [COBB0202] / Adaptive Shift Control (ASC)"

CAT_DAC_BASE = "TCM [DAC14933] / Base and Power Supply"
CAT_DAC_TRQ_AXES = "TCM [DAC14933] / Torque Cut RPM Axes"

GEAR6_AXIS = StaticAxisSpec("TCM Gear (1st-5th, R)", ("1st", "2nd", "3rd", "4th", "5th", "R"))
GEAR5_AXIS = StaticAxisSpec("TCM Forward Gear (1st-5th)", ("1st", "2nd", "3rd", "4th", "5th"))
SHIFT14_AXIS = StaticAxisSpec("TCM Shift Pattern (14)", SHIFT_PATTERN_NAMES)
DOWNSHIFT10_AXIS = StaticAxisSpec("TCM Downshift Pattern (10)", DOWNSHIFT_PATTERN_NAMES)
UPSHIFT4_AXIS = StaticAxisSpec("TCM Upshift Pattern (4)", UPSHIFT_PATTERN_NAMES)
CLUTCH4_AXIS = StaticAxisSpec("TCM Primary Clutch (4)", ("D/C", "HLR/C", "I/C", "FR/B"))
CLUTCH5_AXIS = StaticAxisSpec("TCM Clutch Element (5)", CLUTCH_NAMES)
RPM_BIN16_AXIS = StaticAxisSpec("TCM Torque-Cut RPM Breakpoint Index", tuple(range(1, 17)))
STABILITY2_AXIS = StaticAxisSpec("TCM Stability Limit", ("Max 4-Tick Step", "Max End Delta"))
VWIN2_AXIS = StaticAxisSpec("TCM Voltage Window Bound", ("Upper Ceiling", "Lower Floor"))
