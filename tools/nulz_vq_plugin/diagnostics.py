"""Nissan VQ HR / Hitachi diagnostic targets and manufacturer DTC descriptions for ``nulz.vq``."""

from __future__ import annotations

import dataclasses
import importlib
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import (
    DiagnosticsExtensionProvider,
    DiagnosticTargetSpec,
    DtcEntry,
    ProtocolError,
)

from .dtc_catalog import load_dtc_catalog
from .protocols import (
    NISSAN_CHASSIS_CAN_PROTOCOL_ID,
    NISSAN_CHASSIS_KLINE_PROTOCOL_ID,
    NISSAN_NCS_PROTOCOL_ID,
    NISSAN_TCM_KLINE_PROTOCOL_ID,
)
from .protocols_body_dids import (
    VQ_AFS_CAN_TARGET_ID,
    VQ_AUTO_DRIVE_POS_CAN_TARGET_ID,
    VQ_AVM_CAN_TARGET_ID,
    VQ_CONVERTIBLE_ROOF_CAN_TARGET_ID,
    VQ_HEADLAMP_LEVELIZER_KLINE_TARGET_ID,
    VQ_HVAC_CAN_TARGET_ID,
    VQ_ICC_CAN_TARGET_ID,
    VQ_IKEY_CAN_TARGET_ID,
    VQ_LASER_RADAR_CAN_TARGET_ID,
    VQ_MULTI_AV_CAN_TARGET_ID,
    VQ_PRECRASH_SEATBELT_CAN_TARGET_ID,
    VQ_SONAR_CAN_TARGET_ID,
    VQ_TPMS_CAN_TARGET_ID,
)
from .protocols_chassis_can import NissanChassisCanSession
from .protocols_chassis_dids import (
    VQ_4WAS_FRONT_TARGET_ID,
    VQ_4WAS_MAIN_TARGET_ID,
    VQ_ABS_CAN_TARGET_ID,
    VQ_ABS_KLINE_TARGET_ID,
    VQ_AWD_CAN_TARGET_ID,
    VQ_AWD_KLINE_TARGET_ID,
    VQ_EPS_CAN_TARGET_ID,
    VQ_TCM_CAN_TARGET_ID,
)
from .protocols_chassis_kline import NissanChassisKlineSession
from .protocols_tcm import NissanTcmKlineSession

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from .data_pack import VqDataPack
    from .protocols_tcm_codec import TcmFreezeFrame

    NISSAN_VQ_DTC_DESCRIPTIONS: Mapping[str, str]
    NISSAN_VQ_DTC_DESCRIPTIONS_BY_TARGET: Mapping[str, Mapping[str, str]]

VQ_METER_CAN_TARGET_ID = "nissan.vq.meter"
VQ_METER_EARLY_CAN_TARGET_ID = "nissan.vq.meter_early"

_EMPTY_DTC_MAP: Mapping[str, str] = MappingProxyType({})
# Early-V36 Combination Meter (0x75B/0x77B, C3P family_id=3 ev=102/330/357) shares
# the exact Combination Meter DTC vocabulary with the later 0x743/0x763 target.
_DTC_CATALOG_TARGET_ALIASES: Mapping[str, str] = MappingProxyType(
    {
        VQ_METER_EARLY_CAN_TARGET_ID: VQ_METER_CAN_TARGET_ID,
    }
)


def _expand_dtc_catalog_aliases(
    by_target: Mapping[str, Mapping[str, str]],
) -> Mapping[str, Mapping[str, str]]:
    missing_aliases = {
        target_id: by_target[source_id]
        for target_id, source_id in _DTC_CATALOG_TARGET_ALIASES.items()
        if target_id not in by_target and source_id in by_target
    }
    if not missing_aliases:
        return by_target
    return MappingProxyType({**by_target, **missing_aliases})


def _spec_supports_live_polling_field(spec_cls: type[Any]) -> bool:
    return dataclasses.is_dataclass(spec_cls) and any(
        f.name == "supports_live_polling" for f in dataclasses.fields(spec_cls)
    )


def _format_tcm_freeze_frame_snapshot(
    protocol_id: str,
    ff: TcmFreezeFrame | None,
) -> Any:  # noqa: ANN401
    """Convert ``TcmFreezeFrame`` to SDK v1.1+ ``FreezeFrameSnapshot`` when available."""
    try:
        diag_mod = importlib.import_module("nulz_studio_sdk.diagnostics")
    except ImportError:
        return ff
    snap_cls = getattr(diag_mod, "FreezeFrameSnapshot", None)
    field_cls = getattr(diag_mod, "FreezeFrameField", None)
    if snap_cls is None or field_cls is None:
        return ff
    if ff is None:
        return snap_cls(
            protocol_id=protocol_id,
            dtc_code=None,
            note="No RE5R05A TCM freeze frame stored",
        )
    active_sw = [
        str(idx) for idx in range(1, 7) if ff.atf_pres_switches.get(f"atf_pres_sw_{idx}", False)
    ]
    sw_label = ", ".join(active_sw) if active_sw else "none"
    fields = (
        field_cls(name="Vehicle Speed", value=round(ff.vehicle_speed_kmh, 1), unit="km/h"),
        field_cls(name="Input Speed", value=round(ff.input_speed_rpm, 1), unit="RPM"),
        field_cls(name="Engine Speed", value=round(ff.engine_speed_rpm, 1), unit="RPM"),
        field_cls(name="Accel Position", value=round(ff.accel_pos_eighths, 2), unit="1/8"),
        field_cls(name="Gear Ratio", value=round(ff.gear_ratio, 3), unit=""),
        field_cls(name="ATF Temp 1", value=round(ff.atf_temp_1_c, 1), unit="degC"),
        field_cls(name="ATF Temp 2", value=round(ff.atf_temp_2_c, 1), unit="degC"),
        field_cls(name="TC Slip Speed", value=round(ff.tc_slip_rpm, 1), unit="RPM"),
        field_cls(
            name="ATF Pressure Switches (1-6)",
            value=f"{sw_label} (0x{ff.atf_pres_sw_raw:02X})",
            unit="",
        ),
    )
    return snap_cls(
        protocol_id=protocol_id,
        dtc_code=ff.dtc_code,
        fields=fields,
    )


class _NissanTcmKlineDiagnosticsDelegate:
    """Session-bound ``DiagnosticsProviderProtocol`` delegate for RE5R05A TCM K-Line."""

    def __init__(self, session: NissanTcmKlineSession) -> None:
        self._session = session

    @property
    def protocol_id(self) -> str:
        return self._session.protocol_id

    def read_dtcs(
        self,
        *,
        include_pending: bool = True,
        include_permanent: bool = False,
        timeout_s: float = 1.0,
    ) -> list[DtcEntry]:
        del include_pending, include_permanent
        return self._session.read_dtcs(timeout_s=timeout_s)

    def clear_dtcs(
        self,
        *,
        confirmed: bool = False,
        timeout_s: float = 2.0,
    ) -> bool:
        if confirmed is not True:
            raise ProtocolError(
                "Clearing RE5R05A TCM DTCs requires explicit operator confirmation (confirmed=True)"
            )
        return self._session.clear_dtcs(timeout_s=timeout_s)

    def read_freeze_frame(
        self,
        *,
        dtc_entry: DtcEntry | None = None,
        frame_number: int | None = None,
        timeout_s: float = 1.5,
    ) -> Any:  # noqa: ANN401
        del dtc_entry, frame_number
        ff = self._session.read_freeze_frame(timeout_s=timeout_s)
        return _format_tcm_freeze_frame_snapshot(self.protocol_id, ff)


class _NissanChassisDiagnosticsDelegate:
    """Session-bound ``DiagnosticsProviderProtocol`` delegate for CAN/K-Line chassis ECUs."""

    def __init__(self, session: NissanChassisCanSession | NissanChassisKlineSession) -> None:
        self._session = session

    @property
    def protocol_id(self) -> str:
        return self._session.protocol_id

    def read_dtcs(
        self,
        *,
        include_pending: bool = True,
        include_permanent: bool = False,
        timeout_s: float = 1.0,
    ) -> list[DtcEntry]:
        del include_pending, include_permanent
        return self._session.read_dtcs(timeout_s=timeout_s)

    def clear_dtcs(
        self,
        *,
        confirmed: bool = False,
        timeout_s: float = 2.0,
    ) -> bool:
        if confirmed is not True:
            raise ProtocolError(
                f"Clearing {self._session.target_id} DTCs requires explicit operator confirmation "
                "(confirmed=True)"
            )
        return self._session.clear_dtcs(timeout_s=timeout_s)


def _build_vq_diagnostic_targets() -> tuple[DiagnosticTargetSpec, ...]:
    live_poll_on: dict[str, Any] = (
        {"supports_live_polling": True}
        if _spec_supports_live_polling_field(DiagnosticTargetSpec)
        else {}
    )
    return (
        DiagnosticTargetSpec(
            target_id="nissan.vq.ecm",
            name="Nissan ECM (Engine)",
            protocol_id=NISSAN_NCS_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={"tx_id": 0x7E0, "rx_id": 0x7E8},
            supports_clear=True,
            supports_freeze_frame=False,
            description="Engine Control Module (Nissan NCS)",
            order=20,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_TCM_CAN_TARGET_ID,
            name="Nissan TCM (7AT Transmission)",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x7E1,
                "rx_id": 0x7E9,
                "module_profile": "tcm_can",
                "target_id": VQ_TCM_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="7-speed automatic transmission control module (RE7R01A)",
            order=25,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_AWD_CAN_TARGET_ID,
            name="Nissan ALL MODE AWD / 4WD",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x748,
                "rx_id": 0x768,
                "module_profile": "awd_can",
                "target_id": VQ_AWD_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="ATTESA E-TS ALL MODE AWD / 4WD control module (CAN)",
            order=28,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_ABS_CAN_TARGET_ID,
            name="Nissan ABS / VDC / TCS",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x740,
                "rx_id": 0x760,
                "module_profile": "abs_can",
                "target_id": VQ_ABS_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="ABS, Vehicle Dynamic Control, and Traction Control module (CAN)",
            order=30,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_METER_CAN_TARGET_ID,
            name="Nissan Combination Meter",
            protocol_id=NISSAN_NCS_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={"tx_id": 0x743, "rx_id": 0x763},
            supports_clear=True,
            supports_freeze_frame=False,
            description="Unified Meter & A/C Amp / Instrument Cluster (later V36 / G37 / Z34 CAN)",
            order=35,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_METER_EARLY_CAN_TARGET_ID,
            name="Nissan Combination Meter (Early V36)",
            protocol_id=NISSAN_NCS_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={"tx_id": 0x75B, "rx_id": 0x77B},
            supports_clear=True,
            supports_freeze_frame=False,
            description=(
                "Early-V36 Unified Meter & A/C Amp / Instrument Cluster "
                "(2007-2008 CAN, e.g. 27760-JK100)"
            ),
            order=36,
        ),
        DiagnosticTargetSpec(
            target_id="nissan.vq.bcm",
            name="Nissan BCM (Body Control)",
            protocol_id=NISSAN_NCS_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={"tx_id": 0x745, "rx_id": 0x765},
            supports_clear=True,
            supports_freeze_frame=False,
            description="Body Control Module / NATS / Keyless",
            order=40,
        ),
        DiagnosticTargetSpec(
            target_id="nissan.vq.ipdm",
            name="Nissan IPDM E/R",
            protocol_id=NISSAN_NCS_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={"tx_id": 0x74D, "rx_id": 0x76D},
            supports_clear=True,
            supports_freeze_frame=False,
            description="Intelligent Power Distribution Module (Engine Room)",
            order=45,
        ),
        DiagnosticTargetSpec(
            target_id="nissan.vq.tcm_kline",
            name="Nissan TCM (5AT K-Line)",
            protocol_id=NISSAN_TCM_KLINE_PROTOCOL_ID,
            transport_hint="kline",
            protocol_options={"target_addr": 0x18, "source_addr": 0xF1},
            supports_clear=True,
            supports_freeze_frame=True,
            description="5-speed automatic transmission control module (RE5R05A over K-Line)",
            order=55,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_AWD_KLINE_TARGET_ID,
            name="Nissan ALL MODE AWD / 4WD (K-Line)",
            protocol_id=NISSAN_CHASSIS_KLINE_PROTOCOL_ID,
            transport_hint="kline",
            protocol_options={
                "target_addr": 0x22,
                "source_addr": 0xF1,
                "module_profile": "awd_kline",
                "target_id": VQ_AWD_KLINE_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Early-V36 ATTESA E-TS ALL MODE AWD / 4WD control module (K-Line DDL2)",
            order=58,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_ABS_KLINE_TARGET_ID,
            name="Nissan ABS / VDC / TCS (K-Line)",
            protocol_id=NISSAN_CHASSIS_KLINE_PROTOCOL_ID,
            transport_hint="kline",
            protocol_options={
                "target_addr": 0x28,
                "source_addr": 0xF1,
                "module_profile": "abs_kline",
                "target_id": VQ_ABS_KLINE_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Early-V36 ABS / VDC / TCS control module (K-Line DDL2)",
            order=60,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_4WAS_MAIN_TARGET_ID,
            name="Nissan 4WAS Main / RAS / HICAS",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x753,
                "rx_id": 0x773,
                "module_profile": "4was_main",
                "target_id": VQ_4WAS_MAIN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Optional 4-Wheel Active Steer Main / Rear Active Steer control unit",
            order=65,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_4WAS_FRONT_TARGET_ID,
            name="Nissan 4WAS Front Actuator",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x701,
                "rx_id": 0x721,
                "module_profile": "4was_front",
                "target_id": VQ_4WAS_FRONT_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Optional 4-Wheel Active Steer Front actuator control unit",
            order=68,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_EPS_CAN_TARGET_ID,
            name="Nissan EPS / EHPS (Power Steering)",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x742,
                "rx_id": 0x762,
                "module_profile": "eps_can",
                "target_id": VQ_EPS_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Optional Electric / Electro-Hydraulic Power Steering control unit",
            order=70,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_HVAC_CAN_TARGET_ID,
            name="Nissan HVAC / Auto A/C",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x744,
                "rx_id": 0x764,
                "module_profile": "hvac_can",
                "target_id": VQ_HVAC_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Automatic climate control / HVAC amplifier module (CAN)",
            order=75,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_TPMS_CAN_TARGET_ID,
            name="Nissan TPMS (Air Pressure Monitor)",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x758,
                "rx_id": 0x778,
                "module_profile": "tpms_can",
                "target_id": VQ_TPMS_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Standalone Tire Pressure Monitoring System module (CAN)",
            order=78,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_AUTO_DRIVE_POS_CAN_TARGET_ID,
            name="Nissan Auto Drive Positioner",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x74F,
                "rx_id": 0x76F,
                "module_profile": "auto_drive_pos_can",
                "target_id": VQ_AUTO_DRIVE_POS_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Driver seat, steering column, and mirror memory control unit (CAN)",
            order=80,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_IKEY_CAN_TARGET_ID,
            name="Nissan Intelligent Key",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x74C,
                "rx_id": 0x76C,
                "module_profile": "ikey_can",
                "target_id": VQ_IKEY_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description=(
                "Standalone Intelligent Key unit (DTC, read-only settings, safe indicator tests)"
            ),
            order=82,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_AFS_CAN_TARGET_ID,
            name="Nissan Adaptive Front-lighting (AFS)",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x75C,
                "rx_id": 0x77C,
                "module_profile": "afs_can",
                "target_id": VQ_AFS_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Adaptive Front-lighting System swivel & auto-levelizer module (CAN)",
            order=85,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_HEADLAMP_LEVELIZER_KLINE_TARGET_ID,
            name="Nissan Head Lamp Levelizer (K-Line)",
            protocol_id=NISSAN_CHASSIS_KLINE_PROTOCOL_ID,
            transport_hint="kline",
            protocol_options={
                "target_addr": 0x71,
                "source_addr": 0xF1,
                "module_profile": "headlamp_levelizer_kline",
                "target_id": VQ_HEADLAMP_LEVELIZER_KLINE_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Head Lamp Auto-Levelizer control unit (K-Line DDL2)",
            order=88,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_SONAR_CAN_TARGET_ID,
            name="Nissan Sonar (Parking Sensors)",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x74E,
                "rx_id": 0x76E,
                "module_profile": "sonar_can",
                "target_id": VQ_SONAR_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Optional front/rear ultrasonic parking sonar control unit (CAN)",
            order=90,
            **live_poll_on,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_AVM_CAN_TARGET_ID,
            name="Nissan Around View Monitor (AVM)",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x775,
                "rx_id": 0x776,
                "module_profile": "avm_can",
                "target_id": VQ_AVM_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Optional Around View Monitor camera control unit (read-only DTC)",
            order=92,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_MULTI_AV_CAN_TARGET_ID,
            name="Nissan Multi AV (Audio / Navigation)",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x747,
                "rx_id": 0x767,
                "module_profile": "multi_av_can",
                "target_id": VQ_MULTI_AV_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description=(
                "Optional Multi AV / IT-06 / IT-08 infotainment control unit (read-only DTC)"
            ),
            order=94,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_ICC_CAN_TARGET_ID,
            name="Nissan ICC / ADAS",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x75D,
                "rx_id": 0x77D,
                "module_profile": "icc_can",
                "target_id": VQ_ICC_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Optional Intelligent Cruise Control / ADAS control unit (read-only DTC)",
            order=96,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_LASER_RADAR_CAN_TARGET_ID,
            name="Nissan Laser / Radar Sensor",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x723,
                "rx_id": 0x735,
                "module_profile": "laser_radar_can",
                "target_id": VQ_LASER_RADAR_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Optional ICC front laser / millimeter-wave radar sensor (read-only DTC)",
            order=98,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_PRECRASH_SEATBELT_CAN_TARGET_ID,
            name="Nissan Precrash Seatbelt",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x754,
                "rx_id": 0x774,
                "module_profile": "precrash_seatbelt_can",
                "target_id": VQ_PRECRASH_SEATBELT_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Optional Precrash Seatbelt control unit (strictly read-only DTC)",
            order=100,
        ),
        DiagnosticTargetSpec(
            target_id=VQ_CONVERTIBLE_ROOF_CAN_TARGET_ID,
            name="Nissan Convertible Roof",
            protocol_id=NISSAN_CHASSIS_CAN_PROTOCOL_ID,
            transport_hint="can",
            protocol_options={
                "tx_id": 0x74B,
                "rx_id": 0x76B,
                "module_profile": "convertible_roof_can",
                "target_id": VQ_CONVERTIBLE_ROOF_CAN_TARGET_ID,
            },
            supports_clear=True,
            supports_freeze_frame=False,
            description="Optional Convertible Roof control unit (strictly read-only DTC)",
            order=102,
        ),
    )


NISSAN_VQ_DIAGNOSTIC_TARGETS: tuple[DiagnosticTargetSpec, ...] = _build_vq_diagnostic_targets()


class VqDiagnosticsProvider(DiagnosticsExtensionProvider):
    """Contributes Nissan VQ HR / VHR diagnostic module targets and DTC descriptions."""

    provider_id = "nulz.vq.diagnostics"
    display_name = "Nissan VQ HR / Hitachi Diagnostics"

    def __init__(self, *, data_pack: VqDataPack | None = None) -> None:
        self._data_pack = data_pack
        self._cached: tuple[Mapping[str, Mapping[str, str]], Mapping[str, str]] | None = None

    def set_data_pack(self, data_pack: VqDataPack | None) -> None:
        """Bind a refreshed ``VqDataPack`` and invalidate the cached DTC catalog."""
        self._data_pack = data_pack
        self._cached = None

    def _catalog(self) -> tuple[Mapping[str, Mapping[str, str]], Mapping[str, str]]:
        if self._cached is None:
            by_target, flat_safe = load_dtc_catalog(self._data_pack)
            self._cached = (_expand_dtc_catalog_aliases(by_target), flat_safe)
        return self._cached

    def dtc_descriptions(self) -> Mapping[str, str]:
        return self._catalog()[1]

    def dtc_descriptions_for_target(self, target_id: str) -> Mapping[str, str]:
        """Return target-scoped DTC descriptions without cross-module code collisions."""
        by_target = self._catalog()[0]
        if target_id in by_target:
            return by_target[target_id]
        return by_target.get(target_id.strip().lower(), _EMPTY_DTC_MAP)

    def diagnostic_targets(self) -> Sequence[DiagnosticTargetSpec]:
        return NISSAN_VQ_DIAGNOSTIC_TARGETS

    def create_provider(
        self,
        session: Any,  # noqa: ANN401
    ) -> Any:  # noqa: ANN401
        if isinstance(session, NissanTcmKlineSession):
            return _NissanTcmKlineDiagnosticsDelegate(session)
        if isinstance(session, (NissanChassisCanSession, NissanChassisKlineSession)):
            return _NissanChassisDiagnosticsDelegate(session)
        return None


def __getattr__(name: str) -> object:
    if name == "NISSAN_VQ_DTC_DESCRIPTIONS":
        return load_dtc_catalog()[1]
    if name == "NISSAN_VQ_DTC_DESCRIPTIONS_BY_TARGET":
        return _expand_dtc_catalog_aliases(load_dtc_catalog()[0])
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "NISSAN_VQ_DIAGNOSTIC_TARGETS",
    "VQ_METER_CAN_TARGET_ID",
    "VQ_METER_EARLY_CAN_TARGET_ID",
    "VqDiagnosticsProvider",
]
