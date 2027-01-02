"""Layer-0 ``LayoutBuildSpec`` factory for all 33 qualified VQ ROM layouts."""

from __future__ import annotations

import tomllib
from functools import cache
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING

from romcore import layout_model, rom_checksums

from patches import _target_symbols_features, rom_address_profiles, runtime_targets
from patches._layout_build_spec_can_lt import (
    FeatureSpecParts,
    build_can_telemetry_parts,
    build_live_tuning_parts,
    read_can_cfg_base_id,
    rewrite_can_cfg_base_id,
)
from patches._layout_build_spec_lc_ri import (
    build_launch_control_parts,
    build_rotational_idle_parts,
)
from patches._layout_build_spec_ms import build_map_switching_spec_parts
from patches._runtime_endpoints_legacy import RETIRED_7MFK_DIAGNOSTIC_ADDRESSES
from tools.rom_builder import (
    CODE_REGION_START,
    HOOK_KIND_RAM_PTR,
    LOW_ROM_IMMUTABLE_END,
    AddressInterval,
    AllocationPlan,
    AtomicGroup,
    ChainParticipantSpec,
    CodeFingerprintSpec,
    CustomDataWriter,
    DataSectionSpec,
    FeatureCapability,
    LayoutBuildSpec,
    MailboxAllocation,
    StaticHookSpec,
    TemplateBundle,
    TemplateUnitSpec,
    compute_code_fingerprint,
    derive_hook_kinds_for_spec,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

__all__ = [
    "build_layout_spec",
    "load_default_bundle",
]


def load_default_bundle() -> TemplateBundle:
    """Load the committed archetype SH-2E template bundle (``patches/archetype-templates.json``)."""
    return runtime_targets.load_template_bundle()


_LIVE_TUNING_FEATURE_TOML = (
    Path(__file__).resolve().parents[1] / "kb" / "feature" / "live_tuning.toml"
)


@cache
def _live_tuning_supported_layouts() -> frozenset[str]:
    """Read supported ``live_tuning`` layout IDs from ``kb/feature/live_tuning.toml``."""
    doc = tomllib.loads(_LIVE_TUNING_FEATURE_TOML.read_text(encoding="utf-8"))
    return frozenset(
        str(row["layout"]).strip().lower()
        for row in doc.get("target", ())
        if isinstance(row, dict) and str(row.get("status", "")).strip().lower() == "supported"
    )


def _capabilities_for_profile(
    profile: rom_address_profiles.AddressProfile,
) -> dict[str, FeatureCapability]:
    lt_supported = profile.layout_id in _live_tuning_supported_layouts()
    if profile.is_canonical_7mfk:
        return {
            "map_switching": FeatureCapability("map_switching", supported=True, requires=()),
            "launch_control": FeatureCapability("launch_control", supported=True, requires=()),
            "can_telemetry": FeatureCapability("can_telemetry", supported=True, requires=()),
            "rotational_idle": FeatureCapability("rotational_idle", supported=True, requires=()),
            "live_tuning": FeatureCapability("live_tuning", supported=lt_supported, requires=()),
        }
    return {
        "map_switching": FeatureCapability("map_switching", supported=True, requires=()),
        "launch_control": FeatureCapability("launch_control", supported=False),
        "can_telemetry": FeatureCapability(
            "can_telemetry", supported=profile.capabilities.can_telemetry, requires=()
        ),
        "rotational_idle": FeatureCapability("rotational_idle", supported=False),
        "live_tuning": FeatureCapability("live_tuning", supported=lt_supported, requires=()),
    }


def _chain_hook_maps(
    profile: rom_address_profiles.AddressProfile,
) -> tuple[dict[str, tuple[int, ...]], dict[str, int]]:
    map_hooks = profile.map_hook_by_key
    addrs: dict[str, tuple[int, ...]] = {
        "startup_initializer": (map_hooks["startup_initializer"].address,),
        "selector_host": (map_hooks["selector_host_call"].address,),
        "feedback_serializer": (map_hooks["cruise_feedback_serializer"].address,),
        "tach_180": (map_hooks["tach_180_serializer"].address,),
        "tach_1f9": (map_hooks["tach_1f9_serializer"].address,),
    }
    stocks: dict[str, int] = {
        "startup_initializer": map_hooks["startup_initializer"].stock,
        "selector_host": map_hooks["selector_host_call"].stock,
        "feedback_serializer": map_hooks["cruise_feedback_serializer"].stock,
        "tach_180": map_hooks["tach_180_serializer"].stock,
        "tach_1f9": map_hooks["tach_1f9_serializer"].stock,
    }
    if profile.is_canonical_7mfk:
        rolling_hooks = profile.rolling_hook_by_key
        addrs["periodic_10ms"] = (rolling_hooks["displaced_periodic_task"].address,)
        stocks["periodic_10ms"] = rolling_hooks["displaced_periodic_task"].stock
        addrs["ignition_command"] = (rolling_hooks["primary_ignition_command"].address,)
        stocks["ignition_command"] = rolling_hooks["primary_ignition_command"].stock
    return addrs, stocks


def _fingerprint_for_layout(
    layout_id: str,
    stock_data: bytes,
) -> tuple[str, CodeFingerprintSpec, str]:
    model = layout_model.load_layout_model()
    info = model.code_layout(layout_id)
    cs_id = info.default_checksum_layout_id
    cs_layout = rom_checksums.layout_by_key(cs_id, for_build=False)
    masks: list[tuple[int, int]] = list(info.low_rom_stamp_masks)
    for _name, field_off, width in cs_layout.checksum_fields:
        end_off = field_off + width
        if end_off <= LOW_ROM_IMMUTABLE_END or (
            field_off >= CODE_REGION_START and end_off <= info.flash_size
        ):
            masks.append((field_off, end_off))
    fp_spec = CodeFingerprintSpec(
        flash_size=info.flash_size,
        masked_ranges=tuple(sorted(set(masks))),
    )
    code_fp = compute_code_fingerprint(stock_data, fp_spec)
    return cs_id, fp_spec, code_fp


def _make_extra_symbol_resolver(
    profile: rom_address_profiles.AddressProfile,
) -> Callable[
    [AllocationPlan, AllocationPlan, tuple[str, ...], bool, MailboxAllocation | None],
    Mapping[str, int],
]:
    ee_prof = profile.eeprom_persistence
    if ee_prof is None:
        raise ValueError(f"{profile.rom}: missing eeprom_persistence profile")
    use_cold_pr = ee_prof.startup_cold_return_pc != 0
    is_vq37 = profile.is_vq37

    def _resolve(
        flash_plan: AllocationPlan,
        ram_plan: AllocationPlan,
        active_features: tuple[str, ...],
        has_mspe: bool,  # noqa: FBT001
        _mailbox_alloc: MailboxAllocation | None,
    ) -> dict[str, int]:
        out: dict[str, int] = {}
        has_ms = "map_switching" in active_features
        has_ct = "can_telemetry" in active_features
        has_lt = "live_tuning" in active_features

        if has_ms:
            # CAN Telemetry v3 telemetry_startup_wrapper tail-jumps via jmp @r0
            # without modifying PR or pushing onto r15.
            out["MS_STARTUP_USE_COLD_PR"] = 1 if use_cold_pr else 0
            out["MS_STARTUP_HAS_CAN_RETURN_PC"] = 0
            out["MS_STARTUP_HAS_MSPE"] = 1 if has_mspe else 0
            out["MS_STARTUP_CAN_PR"] = 0
            if has_mspe:
                out["EE_TELEMETRY_STATUS"] = (
                    ram_plan.addr("can_state") + 0x07 if has_ct else ram_plan.addr("ee_ram") + 0x3F
                )

        if has_lt:
            out.update(
                _target_symbols_features.live_tuning_stock_symbols(
                    profile,
                    standalone_can=not has_ct,
                )
            )
            out["LT_CRC16_ORG"] = (
                flash_plan.addr("can_capture") + 0x180
                if has_ct
                else flash_plan.addr("lt_wrappers") + 0x460
            )
            if not has_ms:
                if is_vq37:
                    out.update(
                        {
                            "MS_THROTTLE_PTRS": 0,
                            "MS_VQ37_FUEL_CAP_PTRS": 0,
                            "MS_VQ37_FUEL_CAP_SHADOW": 0,
                            "MS_VQ37_FUEL_CURVE_PTRS": 0,
                            "MS_VQ37_FUEL_CURVE_SHADOW": 0,
                            "MS_VQ37_THROTTLE_SELECTED_SHADOW": 0,
                        }
                    )
                else:
                    out.update(
                        {
                            "MS_FUEL_CUT_PTRS": 0,
                            "MS_FUEL_CUT_SHADOW": 0,
                            "MS_THROTTLE_PTRS": 0,
                            "MS_THROTTLE_RUNTIME_SCALAR": 0,
                            "MS_THROTTLE_SELECTED_SHADOW": 0,
                        }
                    )
        return out

    return _resolve


def _resolve_profile(
    rom_or_layout: str,
    profile: rom_address_profiles.AddressProfile | None,
) -> rom_address_profiles.AddressProfile:
    if profile is not None:
        return profile
    raw = str(rom_or_layout).strip()
    lower = raw.lower()
    if lower in runtime_targets.SUPPORTED_LAYOUTS:
        return rom_address_profiles.profile_for_layout(lower)
    return rom_address_profiles.profile_for_rom(raw.upper())


def _collect_hook_stocks(
    profile: rom_address_profiles.AddressProfile,
    stock_data: bytes,
    all_hook_addrs: set[int],
) -> tuple[dict[int, bytes], dict[int, str] | None]:
    free_rom_intervals = tuple(w.interval for w in profile.free_rom_windows)
    hook_stock_by_address = {
        addr: bytes(stock_data[addr : addr + 4])
        for addr in sorted(all_hook_addrs)
        if not any(iv.contains_addr(addr) for iv in free_rom_intervals)
    }
    if profile.layout_id != "7mfk":
        return hook_stock_by_address, None
    for addr in RETIRED_7MFK_DIAGNOSTIC_ADDRESSES:
        hook_stock_by_address[addr] = bytes(stock_data[addr : addr + 4])
    extra_hook_kinds = dict.fromkeys(RETIRED_7MFK_DIAGNOSTIC_ADDRESSES, HOOK_KIND_RAM_PTR)
    return hook_stock_by_address, extra_hook_kinds


def _build_layout_spec_impl(
    profile: rom_address_profiles.AddressProfile,
) -> LayoutBuildSpec:
    target = runtime_targets.load_runtime_target(profile.canonical_rom)
    stock_data = target.stock_image.data

    capabilities = _capabilities_for_profile(profile)
    lt_supported = bool(capabilities["live_tuning"].supported)

    ms_parts = build_map_switching_spec_parts(profile, target)
    feature_parts: list[FeatureSpecParts] = [build_can_telemetry_parts(profile, target)]
    if profile.is_canonical_7mfk:
        feature_parts.append(build_launch_control_parts(profile, target))
        feature_parts.append(build_rotational_idle_parts(profile, target))
    if lt_supported:
        feature_parts.append(
            build_live_tuning_parts(profile, target, map_families=ms_parts.map_families)
        )

    flash_by_feat: dict[str, tuple[AtomicGroup, ...]] = {"map_switching": ms_parts.flash_groups}
    ram_by_feat: dict[str, tuple[AtomicGroup, ...]] = {"map_switching": ms_parts.ram_groups}
    templates_by_feat: dict[str, tuple[TemplateUnitSpec, ...]] = {
        "map_switching": ms_parts.templates
    }
    chains_by_feat: dict[str, tuple[ChainParticipantSpec, ...]] = {
        "map_switching": ms_parts.chain_participants
    }
    hooks_by_feat: dict[str, tuple[StaticHookSpec, ...]] = {"map_switching": ms_parts.static_hooks}
    sections_by_feat: dict[str, tuple[DataSectionSpec, ...]] = {
        "map_switching": ms_parts.data_sections
    }
    writers: dict[str, CustomDataWriter] = {}
    base_symbols = dict(ms_parts.base_symbols)
    aliases = dict(ms_parts.unit_symbol_aliases)
    all_hook_addrs: set[int] = set(ms_parts.hook_addresses)
    lt_pool_key = ""
    lt_pool_size = 0
    conditional_min_sizes = []

    for part in feature_parts:
        flash_by_feat[part.feature] = part.flash_groups
        ram_by_feat[part.feature] = part.ram_groups
        templates_by_feat[part.feature] = part.templates
        chains_by_feat[part.feature] = part.chain_participants
        hooks_by_feat[part.feature] = part.static_hooks
        sections_by_feat[part.feature] = part.data_sections
        base_symbols.update(part.base_symbols)
        aliases.update(part.unit_symbol_aliases)
        all_hook_addrs.update(part.hook_addresses)
        conditional_min_sizes.extend(part.conditional_unit_min_sizes)
        if part.custom_writer is not None:
            writers[part.feature] = part.custom_writer
        if part.lt_pool_ram_unit_key:
            lt_pool_key = part.lt_pool_ram_unit_key
            lt_pool_size = part.lt_pool_size

    hook_stock_by_address, extra_hook_kinds = _collect_hook_stocks(
        profile, stock_data, all_hook_addrs
    )
    chain_addrs, chain_stocks = _chain_hook_maps(profile)
    hook_kinds_by_address = derive_hook_kinds_for_spec(
        hooks_by_feat,
        chain_addrs,
        chains_by_feat,
        hook_stock_by_address,
        extra_hook_kinds=extra_hook_kinds,
    )
    cs_id, fp_spec, code_fp = _fingerprint_for_layout(profile.layout_id, stock_data)
    cs_by_rom = MappingProxyType(
        dict(layout_model.load_layout_model().code_layout(profile.layout_id).checksum_layout_by_rom)
    )
    ram_bounds = (0xFFFE8000, 0xFFFFC000) if profile.is_sh7059 else (0xFFFF0000, 0xFFFFC000)
    rollback_extra_flash = (
        (AddressInterval(0x0013F800, 0x00140100, "1me3b_canonical_eeprom"),)
        if profile.layout_id == "1me3b"
        else ()
    )

    return LayoutBuildSpec(
        code_layout_id=profile.layout_id,
        checksum_layout_id=cs_id,
        checksum_layout_by_rom=cs_by_rom,
        canonical_rom=profile.canonical_rom,
        flash_size=profile.rom_size,
        header_anchor_addr=profile.header_anchor_addr,
        flash_windows=profile.free_rom_windows,
        ram_windows=profile.free_ram_windows,
        capabilities=MappingProxyType(capabilities),
        flash_groups_by_feature=MappingProxyType(flash_by_feat),
        ram_groups_by_feature=MappingProxyType(ram_by_feat),
        templates_by_feature=MappingProxyType(templates_by_feat),
        chain_hook_addresses=MappingProxyType(chain_addrs),
        chain_hook_stocks=MappingProxyType(chain_stocks),
        chain_participants_by_feature=MappingProxyType(chains_by_feat),
        static_hooks_by_feature=MappingProxyType(hooks_by_feat),
        data_sections_by_feature=MappingProxyType(sections_by_feat),
        base_symbols=MappingProxyType(base_symbols),
        unit_symbol_aliases=MappingProxyType(aliases),
        hook_stock_by_address=MappingProxyType(hook_stock_by_address),
        hook_kinds_by_address=hook_kinds_by_address,
        hcan1_mailbox_table=profile.hcan1_mailbox_table,
        live_tuning_standalone_can=lt_supported,
        conditional_unit_min_sizes=tuple(conditional_min_sizes),
        supports_mspe=True,
        mspe_flash_groups=ms_parts.mspe_flash_groups,
        mspe_ram_groups=ms_parts.mspe_ram_groups,
        mscf_stock_targets=MappingProxyType(ms_parts.mscf_stock_targets),
        mscf_lt_target_offsets=MappingProxyType(ms_parts.mscf_lt_target_offsets),
        map_families=ms_parts.map_families,
        lt_pool_ram_unit_key=lt_pool_key,
        lt_pool_size=lt_pool_size,
        default_base_can_id=0x6F0,
        rollback_extra_flash_intervals=rollback_extra_flash,
        can_cfg_read_base_id=read_can_cfg_base_id,
        can_cfg_with_base_id=rewrite_can_cfg_base_id,
        ram_bounds=ram_bounds,
        fingerprint_spec=fp_spec,
        code_fingerprint_sha256=code_fp,
        custom_data_writers=MappingProxyType(writers),
        extra_symbol_resolver=_make_extra_symbol_resolver(profile),
    )


@cache
def _cached_layout_spec(layout_id: str) -> LayoutBuildSpec:
    return _build_layout_spec_impl(rom_address_profiles.profile_for_layout(layout_id))


def build_layout_spec(
    rom_or_layout: str,
    *,
    profile: rom_address_profiles.AddressProfile | None = None,
) -> LayoutBuildSpec:
    """Return the declarative Layer-0 ``LayoutBuildSpec`` for any supported ROM or layout."""
    if profile is not None:
        return _build_layout_spec_impl(profile)
    resolved = _resolve_profile(rom_or_layout, None)
    return _cached_layout_spec(resolved.layout_id)
