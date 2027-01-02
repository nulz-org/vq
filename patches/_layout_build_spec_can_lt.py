"""CAN Telemetry and Live Tuning parts for ``patches.layout_build_spec``."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from patches import _target_symbols_features, runtime_targets
from patches._runtime_targets_types import BIT_MOVE_TABLE_OFFSET
from patches.can_telemetry import can_telemetry, can_telemetry_profile
from patches.live_tuning import live_tuning
from tools.rom_builder import (
    AllocationUnit,
    AtomicGroup,
    BuildPlan,
    ChainParticipantSpec,
    ConditionalUnitMinSize,
    CustomDataWriter,
    DataSectionSpec,
    MapFamilySlotSpec,
    PreservedPatchState,
    StaticHookSpec,
    TemplateUnitSpec,
    resolve_ltcf_allowed_windows,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from patches import rom_address_profiles

_CAN_DYN_SH7058 = 0x00FF0000
_CAN_DYN_SH7059 = 0x00FE8000
_LT_SYSTEM_HOOK_KEYS = frozenset(
    {
        "startup_chain",
        "warm_startup_chain",
        "hcan1_init_1",
        "hcan1_init_2",
        "main_loop_transport",
        "hcan1_sle1_vector",
    }
)
_LT_LAYERED_WRAPPERS_SIZE = 0x300
_LT_STANDALONE_WRAPPERS_SIZE = 0x500
_CAN_LT_OVERRIDDEN_HOOKS = frozenset({"coherent_snapshot_call", "hcan1_sle1_vector"})


def read_can_cfg_base_id(raw: bytes) -> int:
    """Decode ``CAN_CFG`` bytes and return its validated base CAN ID."""
    return can_telemetry.Configuration.from_bytes(raw).can_id


def rewrite_can_cfg_base_id(raw: bytes, base_can_id: int) -> bytes:
    """Return ``CAN_CFG`` bytes with ``can_id`` updated and integrity fields recomputed."""
    return replace(can_telemetry.Configuration.from_bytes(raw), can_id=base_can_id).to_bytes()


@dataclass(frozen=True)
class FeatureSpecParts:
    """Declarative non-MS feature slices for one ``LayoutBuildSpec``."""

    feature: str
    flash_groups: tuple[AtomicGroup, ...]
    ram_groups: tuple[AtomicGroup, ...]
    templates: tuple[TemplateUnitSpec, ...]
    chain_participants: tuple[ChainParticipantSpec, ...]
    static_hooks: tuple[StaticHookSpec, ...]
    data_sections: tuple[DataSectionSpec, ...]
    unit_symbol_aliases: dict[str, tuple[str, int, str]]
    base_symbols: dict[str, int]
    hook_addresses: tuple[int, ...]
    custom_writer: CustomDataWriter | None = None
    lt_pool_ram_unit_key: str = ""
    lt_pool_size: int = 0
    conditional_unit_min_sizes: tuple[ConditionalUnitMinSize, ...] = ()


def _code_group(
    group_name: str,
    unit_key: str,
    size: int,
    feature: str,
    *,
    prefer_code_region: bool = False,
) -> AtomicGroup:
    return AtomicGroup(
        group_name,
        units=(AllocationUnit(unit_key, size=size, align=4, feature=feature),),
        align=4,
        feature=feature,
        prefer_code_region=prefer_code_region,
    )


def _data_group(  # noqa: PLR0913
    group_name: str,
    unit_key: str,
    size: int,
    feature: str,
    *,
    section_id: str | None = None,
    prefer_code_region: bool = False,
) -> AtomicGroup:
    return AtomicGroup(
        group_name,
        units=(
            AllocationUnit(
                unit_key,
                size=size,
                align=4,
                feature=feature,
                section_id=section_id,
                is_data=True,
            ),
        ),
        align=4,
        feature=feature,
        prefer_code_region=prefer_code_region,
    )


def _telemetry_field_base(  # noqa: PLR0913
    field_item: can_telemetry_profile.Field,
    manifest: can_telemetry_profile.Manifest,
    target_sources: dict[str, int],
    *,
    can_cfg: int,
    can_state: int,
    ms_sel: int,
    lc_base: int,
    has_lc: bool,
    zero_ram: int,
) -> int:
    if field_item.kind == "ecu_ram":
        return target_sources.get(field_item.name, zero_ram)
    if field_item.kind == "rom_configuration":
        return can_cfg + (field_item.source - manifest.configuration_address)
    if field_item.kind == "telemetry_state":
        return can_state + (field_item.source - manifest.state_address)
    runtime_map = {
        "active_map_index": ms_sel,
        "rolling_launch_phase": lc_base,
        "rolling_launch_abort_reason": lc_base + 1 if has_lc else zero_ram,
    }
    return runtime_map.get(field_item.name, zero_ram)


def _make_can_tables_writer(
    profile: rom_address_profiles.AddressProfile,
) -> CustomDataWriter:
    manifest = can_telemetry_profile.load_manifest()
    moves = runtime_targets.bit_moves(profile.layout_id)
    target_sources = dict(profile.telemetry_source_by_name)

    def _write_can_tables(
        buf: bytearray,
        _base_image: bytes,
        plan: BuildPlan,
        _preserved: PreservedPatchState | None,
    ) -> None:
        can_state = plan.ram_plan.addr("can_state")
        can_cfg = plan.flash_plan.addr("can_cfg")
        zero_ram = can_state + 0x1E
        has_ms = "map_switching" in plan.features
        has_lc = "launch_control" in plan.features
        ms_sel = plan.ram_plan.addr("ms_selector") if has_ms else zero_ram
        lc_base = plan.ram_plan.addr("lc_base_ram") if has_lc else zero_ram

        slot_addrs: dict[tuple[int, int], int] = {}
        for field_item in manifest.fields:
            base_addr = _telemetry_field_base(
                field_item,
                manifest,
                target_sources,
                can_cfg=can_cfg,
                can_state=can_state,
                ms_sel=ms_sel,
                lc_base=lc_base,
                has_lc=has_lc,
                zero_ram=zero_ram,
            )
            for byte_idx in range(field_item.width):
                slot_addrs[(field_item.frame, field_item.offset + byte_idx)] = base_addr + byte_idx

        placed = plan.flash_plan.placements["can_tables"]
        out = bytearray(b"\xff" * placed.size)
        off = 0
        for frame in manifest.frames:
            for byte_off in range(8):
                out[off : off + 4] = slot_addrs[(frame.frame, byte_off)].to_bytes(4, "big")
                off += 4
        if off != BIT_MOVE_TABLE_OFFSET:
            raise ValueError(f"can_tables pointer table ended at {off:#x}")
        for move in moves:
            out[off : off + 4] = move.to_descriptor_bytes()
            off += 4
        out[off : off + 4] = b"\xff\xff\xff\xff"
        buf[placed.start : placed.end] = out

    return _write_can_tables


def build_can_telemetry_parts(
    profile: rom_address_profiles.AddressProfile,
    target: runtime_targets.RuntimeTarget,
) -> FeatureSpecParts:
    """Build CAN Telemetry v3 groups, hooks, templates, and dynamic tables writer."""
    stock_data = target.stock_image.data
    can_hooks = profile.can_hook_by_key
    can_sym = profile.can_symbol_by_key
    tail_chain = profile.uses_tail_chain_completion

    flash_groups = (
        _data_group(
            "can.cfg",
            "can_cfg",
            16,
            "can_telemetry",
            section_id="CAN_CFG",
            prefer_code_region=True,
        ),
        _data_group("can.tables", "can_tables", 0x1B0, "can_telemetry", prefer_code_region=True),
        _code_group("can.wrappers", "can_wrappers", 0xC0, "can_telemetry", prefer_code_region=True),
        _code_group("can.capture", "can_capture", 0x4C0, "can_telemetry", prefer_code_region=True),
        _code_group(
            "can.completion", "can_completion", 0x400, "can_telemetry", prefer_code_region=True
        ),
        _code_group("can.control", "can_control", 0x230, "can_telemetry", prefer_code_region=True),
        _code_group(
            "can.ecu_control", "can_ecu_control", 0x260, "can_telemetry", prefer_code_region=True
        ),
    )
    ram_groups = (
        AtomicGroup(
            "can.ram",
            units=(
                AllocationUnit(
                    "can_state", size=0x20, offset_in_group=0x00, feature="can_telemetry"
                ),
                AllocationUnit(
                    "can_bank_a", size=0x48, offset_in_group=0x20, feature="can_telemetry"
                ),
                AllocationUnit(
                    "can_bank_b", size=0x48, offset_in_group=0x68, feature="can_telemetry"
                ),
                AllocationUnit(
                    "can_watch", size=0xF0, offset_in_group=0xB0, feature="can_telemetry"
                ),
            ),
            align=4,
            feature="can_telemetry",
        ),
    )
    templates = (
        TemplateUnitSpec("can_wrappers", "can_telemetry", "can-telemetry-wrappers.s"),
        TemplateUnitSpec("can_capture", "can_telemetry", "can-telemetry-capture.s"),
        TemplateUnitSpec("can_completion", "can_telemetry", "can-telemetry-completion.s"),
        TemplateUnitSpec("can_control", "can_telemetry", "can-telemetry-control.s"),
        TemplateUnitSpec("can_ecu_control", "can_telemetry", "can-telemetry-ecu-control.s"),
    )
    chain_participants = (
        ChainParticipantSpec(
            hook_point="startup_initializer",
            feature="can_telemetry",
            unit_key="can_wrappers",
            entry_offset=0x70,
            next_symbol="NEXT_STARTUP_INITIALIZER",
        ),
    )
    hook_targets: dict[str, tuple[str, int]] = {
        "coherent_snapshot_call": ("can_wrappers", 0x00),
        "knock_interval_latch": ("can_wrappers", 0x30),
        "knock_margin_latch": ("can_capture", 0x2C0),
        "hcan1_sle1_vector": ("can_completion", 0x00),
        "hcan1_primary_init": ("can_control", 0x00),
        "hcan1_recovery_init": ("can_control", 0x00),
    }
    static_hooks = tuple(
        StaticHookSpec(
            key=key,
            feature="can_telemetry",
            address=can_hooks[key].address,
            stock_bytes=bytes(stock_data[can_hooks[key].address : can_hooks[key].address + 4]),
            target_unit_key=u_key,
            target_offset=u_off,
            target_space="flash",
            only_when_feature_absent="live_tuning" if key in _CAN_LT_OVERRIDDEN_HOOKS else None,
        )
        for key, (u_key, u_off) in hook_targets.items()
    )
    aliases: dict[str, tuple[str, int, str]] = {
        "CAN_CONFIG_ADDR": ("can_cfg", 0x00, "flash"),
        "CAN_FRAME_TABLE_ORG": ("can_tables", 0x00, "flash"),
        "CAN_BIT_MOVE_TABLE_ORG": ("can_tables", BIT_MOVE_TABLE_OFFSET, "flash"),
        "CAN_MAIN_WRAPPER_ORG": ("can_wrappers", 0x00, "flash"),
        "CAN_KNOCK_WRAPPER_ORG": ("can_wrappers", 0x30, "flash"),
        "CAN_STARTUP_WRAPPER_ORG": ("can_wrappers", 0x70, "flash"),
        "CAN_CAPTURE_ORG": ("can_capture", 0x00, "flash"),
        "CAN_CONFIG_VALID_ORG": ("can_capture", 0xC0, "flash"),
        "CAN_WATCH_SLOT_ORG": ("can_capture", 0x130, "flash"),
        "CAN_CRC16_ORG": ("can_capture", 0x180, "flash"),
        "CAN_BUILD_BANK_ORG": ("can_capture", 0x1D4, "flash"),
        "CAN_KNOCK_MARGIN_ORG": ("can_capture", 0x2C0, "flash"),
        "CAN_REQUEST_FRAME_ORG": ("can_capture", 0x390, "flash"),
        "CAN_SLE1_ISR_ORG": ("can_completion", 0x00, "flash"),
        "CAN_COMPLETION_ORG": ("can_completion", 0x80, "flash"),
        "CAN_CONTROL_DISPATCH_ORG": ("can_completion", 0x1F0, "flash"),
        "CAN_HCAN1_INIT_ORG": ("can_control", 0x00, "flash"),
        "CAN_CONTROL_POLL_ORG": ("can_control", 0x70, "flash"),
        "CAN_ECU_CONTROL_ORG": ("can_ecu_control", 0x00, "flash"),
        "CAN_STATE_RAM": ("can_state", 0x00, "ram"),
        "CAN_TX_ACTIVE": ("can_state", 0x02, "ram"),
        "CAN_TELEMETRY_STATUS": ("can_state", 0x07, "ram"),
        "CAN_MARGIN_LATCH_RAM": ("can_state", 0x10, "ram"),
        "CAN_BANK_A_RAM": ("can_bank_a", 0x00, "ram"),
        "CAN_BANK_B_RAM": ("can_bank_b", 0x00, "ram"),
        "CAN_WATCH_RAM": ("can_watch", 0x00, "ram"),
    }
    base_symbols: dict[str, int] = {
        "CAN_COMPLETION_TAIL_CHAIN": 1 if tail_chain else 0,
        "CAN_TX_OFF_TABLE_INIT": 0,
        "CAN_MAIN_STOCK": can_hooks["coherent_snapshot_call"].stock,
        "CAN_KNOCK_STOCK": can_hooks["knock_interval_latch"].stock,
        "CAN_KNOCK_MARGIN_STOCK": can_hooks["knock_margin_latch"].stock,
        "CAN_HCAN1_INIT_STOCK": can_hooks["hcan1_primary_init"].stock,
        "CAN_STOCK_SLE1_ISR": can_hooks["hcan1_sle1_vector"].stock,
        "CAN_KNOCK_COUNT": can_sym["knock_count"],
        "CAN_KNOCK_MASK": can_sym["knock_mask"],
        "CAN_MARGIN_SELECTOR": can_sym["knock_selector_config"],
        "CAN_MARGIN_CH_ALT": can_sym["knock_channel_alternate"],
        "CAN_MARGIN_CH_PRI": can_sym["knock_channel_primary"],
        "CAN_MARGIN_METRIC": can_sym["knock_metric_base"],
        "CAN_MARGIN_THRESHOLD": can_sym["knock_threshold_base"],
        "CAN_DYN_WINDOW_START": _CAN_DYN_SH7059 if profile.is_sh7059 else _CAN_DYN_SH7058,
    }
    if not tail_chain:
        base_symbols["CAN_STOCK_ACTIVITY_STATE"] = can_sym["stock_activity_state"]
        base_symbols["CAN_STOCK_MB28_COMPLETE"] = can_sym["stock_isr_helper"]

    data_sections = (
        DataSectionSpec(
            "CAN_CFG",
            "can_telemetry",
            "can_cfg",
            default_bytes=can_telemetry.default_configuration().to_bytes(),
            preservable=True,
        ),
    )
    return FeatureSpecParts(
        feature="can_telemetry",
        flash_groups=flash_groups,
        ram_groups=ram_groups,
        templates=templates,
        chain_participants=chain_participants,
        static_hooks=static_hooks,
        data_sections=data_sections,
        unit_symbol_aliases=aliases,
        base_symbols=base_symbols,
        hook_addresses=tuple(h.address for h in profile.can_hooks),
        custom_writer=_make_can_tables_writer(profile),
    )


def _make_live_tuning_writer(
    canonical_rom: str,
    map_families: Sequence[MapFamilySlotSpec] = (),
) -> CustomDataWriter:
    scalar_table_bytes = live_tuning.encode_scalar_table(
        live_tuning.static_scalars_for_rom(canonical_rom)
    )
    families = tuple(map_families)

    def _write_lt_data(
        buf: bytearray,
        _base_image: bytes,
        plan: BuildPlan,
        _preserved: PreservedPatchState | None,
    ) -> None:
        scalars_placed = plan.flash_plan.placements["lt_scalars"]
        buf[scalars_placed.start : scalars_placed.end] = scalar_table_bytes

        cfg_placed = plan.flash_plan.placements["lt_cfg"]
        current = live_tuning.decode_config(bytes(buf[cfg_placed.start : cfg_placed.end]))
        has_ms = "map_switching" in plan.features
        cap_flags = (
            current.cap_flags | live_tuning.CAP_MSCF_PRESENT
            if has_ms
            else current.cap_flags & ~live_tuning.CAP_MSCF_PRESENT
        )
        normalized = replace(
            current,
            pool_size=plan.header.lt_pool_size,
            cap_flags=cap_flags,
            allowed_windows=resolve_ltcf_allowed_windows(plan, map_families=families),
        )
        buf[cfg_placed.start : cfg_placed.end] = live_tuning.encode_config(normalized)

    return _write_lt_data


def build_live_tuning_parts(
    profile: rom_address_profiles.AddressProfile,
    target: runtime_targets.RuntimeTarget,
    *,
    map_families: Sequence[MapFamilySlotSpec] = (),
) -> FeatureSpecParts:
    """Build Live Tuning (LTCF v1) groups, hooks, templates, and config/scalar writer."""
    lt_layout = target.live_tuning_layout
    if lt_layout is None:
        raise ValueError(f"{target.rom}: live_tuning_layout is None")
    stock_data = target.stock_image.data
    hooks_unit = lt_layout.assembly_unit_by_key["hooks"]
    wrappers_unit = lt_layout.assembly_unit_by_key["wrappers"]
    protocol_unit = lt_layout.assembly_unit_by_key["protocol"]
    pool_size = (
        profile.live_tuning_pool_size
        if profile.live_tuning_pool_size is not None
        else lt_layout.ram.pool.size
    )

    flash_groups = (
        _data_group(
            "lt.cfg",
            "lt_cfg",
            lt_layout.configuration.size,
            "live_tuning",
            section_id="LT_CFG",
            prefer_code_region=True,
        ),
        _data_group(
            "lt.scalars",
            "lt_scalars",
            lt_layout.scalar_table.size,
            "live_tuning",
            prefer_code_region=True,
        ),
        _code_group(
            "lt.hooks", "lt_hooks", hooks_unit.span.size, "live_tuning", prefer_code_region=True
        ),
        _code_group(
            "lt.wrappers",
            "lt_wrappers",
            _LT_LAYERED_WRAPPERS_SIZE,
            "live_tuning",
            prefer_code_region=True,
        ),
        _code_group(
            "lt.protocol",
            "lt_protocol",
            protocol_unit.span.size,
            "live_tuning",
            prefer_code_region=True,
        ),
    )
    ram_groups = (
        AtomicGroup(
            "lt.ram",
            units=(
                AllocationUnit(
                    "lt_control_state", size=0x40, offset_in_group=0x000, feature="live_tuning"
                ),
                AllocationUnit(
                    "lt_scalar_shadow", size=0x40, offset_in_group=0x040, feature="live_tuning"
                ),
                AllocationUnit(
                    "lt_redirect_table", size=0x80, offset_in_group=0x080, feature="live_tuning"
                ),
                AllocationUnit(
                    "lt_redirect_meta", size=0x40, offset_in_group=0x100, feature="live_tuning"
                ),
                AllocationUnit(
                    "lt_staging", size=0x40, offset_in_group=0x140, feature="live_tuning"
                ),
                AllocationUnit(
                    "lt_pool", size=pool_size, offset_in_group=0x180, feature="live_tuning"
                ),
            ),
            align=4,
            feature="live_tuning",
        ),
    )
    templates = (
        TemplateUnitSpec("lt_hooks", "live_tuning", hooks_unit.source),
        TemplateUnitSpec("lt_wrappers", "live_tuning", wrappers_unit.source),
        TemplateUnitSpec("lt_protocol", "live_tuning", protocol_unit.source),
    )
    extra_startup = (
        (_target_symbols_features.LT_1ME3B_WARM_STARTUP_HOOK,)
        if profile.layout_id == "1me3b"
        else ()
    )
    chain_participants = (
        ChainParticipantSpec(
            hook_point="startup_initializer",
            feature="live_tuning",
            unit_key="lt_wrappers",
            entry_offset=0x00,
            next_symbol="NEXT_STARTUP_INITIALIZER",
            extra_hook_addresses=extra_startup,
        ),
    )

    free_rom_intervals = tuple(w.interval for w in profile.free_rom_windows)
    static_hooks: list[StaticHookSpec] = []
    hook_addrs: list[int] = list(extra_startup)
    scalar_shadow_span = lt_layout.ram.scalar_shadow
    for hook in lt_layout.hooks:
        if any(iv.contains_addr(hook.address) for iv in free_rom_intervals):
            continue
        hook_addrs.append(hook.address)
        if hook.key in _LT_SYSTEM_HOOK_KEYS:
            continue
        if scalar_shadow_span.start <= hook.replacement < scalar_shadow_span.end:
            u_key, u_off, u_space = (
                "lt_scalar_shadow",
                hook.replacement - scalar_shadow_span.start,
                "ram",
            )
        elif hooks_unit.span.start <= hook.replacement < hooks_unit.span.end:
            u_key, u_off, u_space = ("lt_hooks", hook.replacement - hooks_unit.span.start, "flash")
        elif wrappers_unit.span.start <= hook.replacement < wrappers_unit.span.end:
            u_key, u_off, u_space = (
                "lt_wrappers",
                hook.replacement - wrappers_unit.span.start,
                "flash",
            )
        else:
            raise ValueError(
                f"{profile.layout_id}: LT hook {hook.key!r} replacement {hook.replacement:#x} "
                "targets unknown span"
            )
        static_hooks.append(
            StaticHookSpec(
                key=hook.key,
                feature="live_tuning",
                address=hook.address,
                stock_bytes=bytes(stock_data[hook.address : hook.address + 4]),
                target_unit_key=u_key,
                target_offset=u_off,
                target_space=u_space,
            )
        )

    can_hooks = profile.can_hook_by_key
    mode_hooks: tuple[tuple[str, int, int, str | None, str | None], ...] = (
        (
            "lt_layered_main",
            can_hooks["coherent_snapshot_call"].address,
            0x80,
            "can_telemetry",
            None,
        ),
        (
            "lt_layered_sle1",
            can_hooks["hcan1_sle1_vector"].address,
            0x1C0,
            "can_telemetry",
            None,
        ),
        (
            "lt_standalone_hcan1_init_1",
            can_hooks["hcan1_primary_init"].address,
            0xA0,
            None,
            "can_telemetry",
        ),
        (
            "lt_standalone_hcan1_init_2",
            can_hooks["hcan1_recovery_init"].address,
            0xA0,
            None,
            "can_telemetry",
        ),
        (
            "lt_standalone_main",
            can_hooks["coherent_snapshot_call"].address,
            0x180,
            None,
            "can_telemetry",
        ),
        (
            "lt_standalone_sle1",
            can_hooks["hcan1_sle1_vector"].address,
            0x300,
            None,
            "can_telemetry",
        ),
    )
    for h_key, h_addr, w_off, req_present, req_absent in mode_hooks:
        hook_addrs.append(h_addr)
        static_hooks.append(
            StaticHookSpec(
                key=h_key,
                feature="live_tuning",
                address=h_addr,
                stock_bytes=bytes(stock_data[h_addr : h_addr + 4]),
                target_unit_key="lt_wrappers",
                target_offset=w_off,
                target_space="flash",
                only_when_feature_present=req_present,
                only_when_feature_absent=req_absent,
            )
        )

    aliases: dict[str, tuple[str, int, str]] = {
        "LT_HOOKS_ORG": ("lt_hooks", 0x00, "flash"),
        "LT_WRAPPERS_ORG": ("lt_wrappers", 0x00, "flash"),
        "LT_PROTOCOL_ORG": ("lt_protocol", 0x00, "flash"),
        "LT_CFG_ADDR": ("lt_cfg", 0x00, "flash"),
        "LT_SCALAR_TABLE_ADDR": ("lt_scalars", 0x00, "flash"),
        "LT_STATE_RAM": ("lt_control_state", 0x00, "ram"),
        "LT_SCALAR_SHADOW_RAM": ("lt_scalar_shadow", 0x00, "ram"),
        "LT_REDIR_TABLE_RAM": ("lt_redirect_table", 0x00, "ram"),
        "LT_REDIR_META_RAM": ("lt_redirect_meta", 0x00, "ram"),
        "LT_STAGING_RAM": ("lt_staging", 0x00, "ram"),
        "LT_POOL_RAM": ("lt_pool", 0x00, "ram"),
    }

    default_lt = live_tuning.default_config_for_rom(profile.canonical_rom)
    data_sections = (
        DataSectionSpec(
            "LT_CFG",
            "live_tuning",
            "lt_cfg",
            default_bytes=live_tuning.encode_config(default_lt),
            preservable=True,
        ),
    )
    return FeatureSpecParts(
        feature="live_tuning",
        flash_groups=flash_groups,
        ram_groups=ram_groups,
        templates=templates,
        chain_participants=chain_participants,
        static_hooks=tuple(static_hooks),
        data_sections=data_sections,
        unit_symbol_aliases=aliases,
        base_symbols={},
        hook_addresses=tuple(hook_addrs),
        custom_writer=_make_live_tuning_writer(profile.canonical_rom, map_families),
        lt_pool_ram_unit_key="lt_pool",
        lt_pool_size=pool_size,
        conditional_unit_min_sizes=(
            ConditionalUnitMinSize(
                feature="live_tuning",
                absent_feature="can_telemetry",
                unit_key="lt_wrappers",
                min_size=_LT_STANDALONE_WRAPPERS_SIZE,
            ),
        ),
    )
