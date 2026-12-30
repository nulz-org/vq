"""VQ HR workspace presets, virtuals, channel metadata, QH0 rules, and dyno profiles."""

from __future__ import annotations

from typing import TYPE_CHECKING

from nulz_studio_sdk import (
    WORKSPACE_VERSION,
    AxisBindingRule,
    PresetProvider,
    SessionPreset,
    VehicleDynoProfile,
    VirtualParam,
    Workspace,
    tire_diameter_mm_from_size,
)
from nulz_telemetry import load_telemetry_def

from .data_pack import VqDataPack, discover_default_data_pack
from .presets_tabs import build_vq_default_tabs

if TYPE_CHECKING:
    from collections.abc import Mapping

VQ_PRESET_ID = "vq-default-preset"
VQ_PRESET_NAME = "VQ Default Preset"
VQ_PRESET_DESCRIPTION = (
    "Seven-tab workspace preset for VQ25HR / VQ35HR / VQ37VHR Telemetry v3: "
    "Overview, Fuel, Ignition & Knock, CVTC & Throttle, Transmission & Torque, "
    "Pull & Dyno, and Dynamics."
)

KNOCK_MARGIN_KEYS: tuple[str, ...] = (
    "knock_margin_min_ch1",
    "knock_margin_min_ch2",
    "knock_margin_min_ch4",
    "knock_margin_min_ch6",
)


def _load_telemetry_channel_metadata(
    data_pack: VqDataPack | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    descriptions: dict[str, str] = {}
    aliases: dict[str, str] = {}
    pack = data_pack or discover_default_data_pack()
    raw_doc = pack.load_telemetry_def()
    if raw_doc is not None:
        tdef = load_telemetry_def(raw_doc)
        for ch in tdef.all_channel_defs():
            if ch.description and ch.key not in descriptions:
                descriptions[ch.key] = ch.description
            if ch.alias and ch.key not in aliases:
                aliases[ch.key] = ch.alias
    return descriptions, aliases


VQ_CHANNEL_DESCRIPTIONS: dict[str, str] = {}
VQ_CHANNEL_ALIASES: dict[str, str] = {}
try:
    VQ_CHANNEL_DESCRIPTIONS, VQ_CHANNEL_ALIASES = _load_telemetry_channel_metadata()
except (OSError, ValueError, KeyError, TypeError):
    VQ_CHANNEL_DESCRIPTIONS = {}
    VQ_CHANNEL_ALIASES = {}

VQ_QH0_AXIS_RULES: tuple[AxisBindingRule, ...] = (
    AxisBindingRule(
        rule_id="nulz.vq.qh0_flow_qty_pct",
        channel_key="alpha_n_flow",
        units_all=("qh0 flow quantity", "%"),
        scale_expr="100 / 256",
        priority=10,
    ),
    AxisBindingRule(
        rule_id="nulz.vq.qh0_flow_qty_raw",
        channel_key="alpha_n_flow",
        units_all=("qh0 flow quantity",),
        scale_expr="1",
        priority=20,
    ),
    AxisBindingRule(
        rule_id="nulz.vq.qh0_flow_pot_pct",
        channel_key="request_flow",
        units_all=("qh0 flow potential", "%"),
        scale_expr="100 / 65536",
        priority=10,
    ),
    AxisBindingRule(
        rule_id="nulz.vq.qh0_flow_pot_raw",
        channel_key="request_flow",
        units_all=("qh0 flow potential",),
        scale_expr="1",
        priority=20,
    ),
)

VQ_DYNO_PRESETS: Mapping[str, VehicleDynoProfile] = {
    "vq25hr_v36_5at": VehicleDynoProfile(
        name="V36 Skyline 250GT (VQ25HR 5AT, 3rd)",
        mass_kg=1620.0,
        cd=0.29,
        frontal_area_m2=2.22,
        crr=0.013,
        gear_ratio=1.531,
        final_drive=3.692,
        tire_diameter_mm=tire_diameter_mm_from_size(225, 55, 17),
        max_rpm=7500.0,
    ),
    "vq37vhr_370z_6mt": VehicleDynoProfile(
        name="Nissan 370Z (VQ37VHR 6MT, 3rd)",
        mass_kg=1560.0,
        cd=0.30,
        frontal_area_m2=2.09,
        crr=0.013,
        gear_ratio=1.453,
        final_drive=3.692,
        tire_diameter_mm=tire_diameter_mm_from_size(275, 35, 19),
        max_rpm=7500.0,
    ),
}


def default_virtuals() -> tuple[VirtualParam, ...]:
    """Return built-in bank-average and bank-delta virtual (fx) parameters."""
    return (
        VirtualParam(
            id="vp-maf-avg",
            name="MAF AVG",
            alias="maf_avg",
            formula="(mafb1 + mafb2) / 2",
            unit="V",
            digits=2,
            description="Average MAF sensor voltage across Bank 1 and Bank 2.",
        ),
        VirtualParam(
            id="vp-maf-delta",
            name="MAF Delta",
            alias="maf_delta",
            formula="mafb1 - mafb2",
            unit="V",
            digits=2,
            description="Bank-to-bank MAF voltage imbalance (B1 - B2).",
        ),
        VirtualParam(
            id="vp-stft-delta",
            name="STFT Delta",
            alias="stft_delta",
            formula="stft1 - stft2",
            unit="%",
            digits=2,
            description="Short-term fuel trim spread between Bank 1 and Bank 2.",
        ),
        VirtualParam(
            id="vp-afr-delta",
            name="AFR Delta",
            alias="afr_delta",
            formula="afr1 - afr2",
            unit="AFR",
            digits=2,
            description="Measured wideband AFR spread between Bank 1 and Bank 2.",
        ),
        VirtualParam(
            id="vp-cvtc-in-delta",
            name="Intake Cam Delta",
            alias="cvtc_in_delta",
            formula="cvtc_in1 - cvtc_in2",
            unit="degCA",
            digits=1,
            description="Intake CVTC actual phase spread between Bank 1 and Bank 2.",
        ),
        VirtualParam(
            id="vp-cvtc-ex-delta",
            name="Exhaust Cam Delta",
            alias="cvtc_ex_delta",
            formula="cvtc_ex1 - cvtc_ex2",
            unit="degCA",
            digits=1,
            description="Exhaust CVTC actual phase spread between Bank 1 and Bank 2.",
        ),
    )


def vq_default_workspace() -> Workspace:
    """Return the VQ Default Preset seven-tab workspace."""
    tabs = build_vq_default_tabs(
        knock_margin_keys=KNOCK_MARGIN_KEYS,
        dyno_preset_id="vq25hr_v36_5at",
        dyno_profile=VQ_DYNO_PRESETS["vq25hr_v36_5at"],
    )
    return Workspace(
        version=WORKSPACE_VERSION,
        active_tab_id=tabs[0].id,
        tabs=tabs,
        color_mode="significant",
        colors={},
        virtuals=default_virtuals(),
    )


class VqPresetProvider(PresetProvider):
    """VQ HR workspace preset, default virtuals, descriptions, and aliases."""

    provider_id = "nulz.vq.presets"
    display_name = "VQ HR Workspace Presets"
    default_preset_id = VQ_PRESET_ID

    _data_pack: VqDataPack | None
    _cached_meta: tuple[dict[str, str], dict[str, str]] | None

    def __init__(self, *, data_pack: VqDataPack | None = None) -> None:
        self._data_pack = data_pack
        self._cached_meta = None

    def set_data_pack(self, data_pack: VqDataPack | None) -> None:
        self._data_pack = data_pack
        self._cached_meta = None

    def _metadata(self) -> tuple[Mapping[str, str], Mapping[str, str]]:
        if self._data_pack is None:
            return VQ_CHANNEL_DESCRIPTIONS, VQ_CHANNEL_ALIASES
        if self._cached_meta is None:
            self._cached_meta = _load_telemetry_channel_metadata(self._data_pack)
        return self._cached_meta

    def presets(self) -> tuple[SessionPreset, ...]:
        return (
            SessionPreset(
                id=VQ_PRESET_ID,
                name=VQ_PRESET_NAME,
                workspace=vq_default_workspace(),
                description=VQ_PRESET_DESCRIPTION,
                builtin=True,
            ),
        )

    def default_virtuals(self) -> tuple[VirtualParam, ...]:
        return default_virtuals()

    def channel_descriptions(self) -> Mapping[str, str]:
        return self._metadata()[0]

    def channel_aliases(self) -> Mapping[str, str]:
        return self._metadata()[1]


__all__ = [
    "KNOCK_MARGIN_KEYS",
    "VQ_CHANNEL_ALIASES",
    "VQ_CHANNEL_DESCRIPTIONS",
    "VQ_DYNO_PRESETS",
    "VQ_PRESET_DESCRIPTION",
    "VQ_PRESET_ID",
    "VQ_PRESET_NAME",
    "VQ_QH0_AXIS_RULES",
    "VqPresetProvider",
    "default_virtuals",
    "vq_default_workspace",
]
