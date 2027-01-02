"""Layer-0 stdlib-only ``plan_build`` and ``build_rom`` modular ROM builder.

Packs arbitrary valid feature subsets across N verified Flash/RAM windows
(``>= 0x008200``), chains shared hooks via ``NEXT_<HOOK>``, decouples sibling
references, stamps ``VQBH``, and rolls back ``VQBH`` images stocklessly.
Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/builder.py`` (stdlib-only).
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import replace
from types import MappingProxyType
from typing import TYPE_CHECKING

from ._builder_types import (
    BuildPlan,
    BuildRequest,
    BuiltRom,
    ChainParticipantSpec,
    ConditionalUnitMinSize,
    CustomDataWriter,
    DataSectionSpec,
    HookWrite,
    LayoutBuildSpec,
    MapFamilySlotSpec,
    StaticHookSpec,
    TemplateUnitSpec,
    allocate_can_mailboxes,
    auto_size_lt_ram_groups,
    ensure_min_unit_size,
    live_tuning_clear_longs,
    resize_lt_pool_ram_groups,
)
from ._vqbh_rollback import derive_hook_kinds_for_spec
from .allocator import (
    AddressInterval,
    AllocationPlan,
    AtomicGroup,
    carve_intervals,
    coalesce_intervals,
    occupied_cal_region_windows,
    pack_groups,
)
from .errors import BuildPlanError
from .feature_graph import (
    ChainHookNode,
    ResolvedHookChain,
    bind_mscf_adapter_targets,
    build_sibling_feature_table,
    resolve_feature_subset,
    resolve_hook_chains,
)
from .identify import compute_code_fingerprint, extract_embedded_rom_id
from .mailbox import (
    HCAN1_RECORD_STRIDE,
    MailboxAllocation,
    can_telemetry_symbols_for_registers,
    live_tuning_symbols_for_registers,
)
from .relocator import TemplateBundle, relocate_template
from .vqbh import (
    VQBH_SLOT_SIZE,
    PreservedPatchState,
    SectionEntry,
    VqBuildHeader,
    encode_vqbh,
    mask_from_features,
    parse_vqbh,
    rollback_vqbh_image,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

ChecksumRecalculator = Callable[[bytes, str], bytes]

__all__ = [
    "OFF_TABLE_CAN_CONTROL_MIN_SIZE",
    "BuildPlan",
    "BuildRequest",
    "BuiltRom",
    "ChainParticipantSpec",
    "ChecksumRecalculator",
    "ConditionalUnitMinSize",
    "CustomDataWriter",
    "DataSectionSpec",
    "HookWrite",
    "LayoutBuildSpec",
    "MapFamilySlotSpec",
    "StaticHookSpec",
    "TemplateUnitSpec",
    "build_rom",
    "plan_build",
]


def _prepare_base_image(
    image: bytes | bytearray,
    spec: LayoutBuildSpec,
    request: BuildRequest,
) -> tuple[bytes, VqBuildHeader | None, PreservedPatchState | None]:
    raw = bytes(image)
    if len(raw) != spec.flash_size:
        raise BuildPlanError(
            f"{spec.code_layout_id}: image length {len(raw):#x} != flash_size {spec.flash_size:#x}"
        )
    existing = parse_vqbh(raw, spec.header_anchor_addr)
    if existing is None:
        return raw, None, None

    fp_check: Callable[[bytes], bool] | None = None
    if spec.fingerprint_spec is not None and spec.code_fingerprint_sha256 is not None:
        fp_spec = spec.fingerprint_spec
        expected_fp = spec.code_fingerprint_sha256

        def _verify_fp(candidate: bytes) -> bool:
            return compute_code_fingerprint(candidate, fp_spec) == expected_fp

        fp_check = _verify_fp

    carved_flash = carve_intervals(
        spec.flash_windows,
        space="flash",
        flash_size=spec.flash_size,
        reserved=spec.reserved_flash_ranges,
        allow_tail_windows=True,
    )
    allowed_flash = coalesce_intervals(
        (*(iv for _name, iv in carved_flash), *spec.rollback_extra_flash_intervals)
    )
    if spec.hcan1_mailbox_table is not None:
        mb_tbl = spec.hcan1_mailbox_table
        mb_end = mb_tbl.mailbox_table_start + mb_tbl.mailbox_record_count * HCAN1_RECORD_STRIDE
        allowed_journal = (mb_tbl.mailbox_table_start, mb_end, HCAN1_RECORD_STRIDE)
    else:
        allowed_journal = (0, 0, HCAN1_RECORD_STRIDE)

    hook_kinds = spec.hook_kinds_by_address or derive_hook_kinds_for_spec(
        spec.static_hooks_by_feature,
        spec.chain_hook_addresses,
        spec.chain_participants_by_feature,
        spec.hook_stock_by_address,
    )
    rb = rollback_vqbh_image(
        raw,
        anchor_addr=spec.header_anchor_addr,
        hook_stock_by_address=spec.hook_stock_by_address,
        allowed_non_window_hook_values=spec.allowed_non_window_hook_values,
        hook_kinds_by_address=hook_kinds,
        verify_code_fingerprint=fp_check,
        expected_code_layout_id=spec.code_layout_id,
        allowed_flash_intervals=allowed_flash,
        allowed_ram_bounds=spec.ram_bounds,
        allowed_journal_table=allowed_journal,
    )
    preserved = rb.preserved if request.preserve_existing else None
    return rb.data, rb.header, preserved


def _collect_groups(
    groups_by_feature: Mapping[str, tuple[AtomicGroup, ...]],
    active_features: tuple[str, ...],
    *,
    extra_groups: tuple[AtomicGroup, ...] = (),
    pin_fixed_bases: bool,
) -> tuple[AtomicGroup, ...]:
    collected: list[AtomicGroup] = []
    for fid in active_features:
        collected.extend(
            grp if pin_fixed_bases else replace(grp, fixed_base=None)
            for grp in groups_by_feature.get(fid, ())
        )
    collected.extend(
        grp if pin_fixed_bases else replace(grp, fixed_base=None) for grp in extra_groups
    )
    return tuple(collected)


def _resolve_placement_symbols(  # noqa: PLR0913
    spec: LayoutBuildSpec,
    flash_plan: AllocationPlan,
    ram_plan: AllocationPlan,
    active_features: tuple[str, ...],
    *,
    has_mspe: bool,
    mailbox_alloc: MailboxAllocation | None,
) -> dict[str, int]:
    symbols: dict[str, int] = dict(spec.base_symbols)
    for sym_name, (unit_key, offset, space) in spec.unit_symbol_aliases.items():
        plan = flash_plan if space == "flash" else ram_plan
        if unit_key in plan.placements:
            symbols[sym_name] = plan.placements[unit_key].start + offset

    if mailbox_alloc is not None:
        if "can_telemetry" in active_features:
            symbols.update(
                can_telemetry_symbols_for_registers(mailbox_alloc.tx_regs, mailbox_alloc.rx_regs)
            )
            symbols["CAN_TX_OFF_TABLE_INIT"] = 1 if mailbox_alloc.uses_off_table_mb31_tx else 0
        if "live_tuning" in active_features:
            symbols.update(
                live_tuning_symbols_for_registers(mailbox_alloc.tx_regs, mailbox_alloc.rx_regs)
            )

    lt_targets: dict[str, int] = {}
    if "live_tuning" in active_features:
        for sym_name, (lt_unit_key, offset) in spec.mscf_lt_target_offsets.items():
            if lt_unit_key in flash_plan.placements:
                lt_targets[sym_name] = flash_plan.placements[lt_unit_key].start + offset
    symbols.update(
        bind_mscf_adapter_targets(
            spec.mscf_stock_targets,
            live_tuning_enabled="live_tuning" in active_features,
            live_tuning_targets=lt_targets,
        )
    )

    if spec.extra_symbol_resolver is not None:
        symbols.update(
            spec.extra_symbol_resolver(
                flash_plan, ram_plan, active_features, has_mspe, mailbox_alloc
            )
        )
    return symbols


def _build_chain_nodes(
    spec: LayoutBuildSpec,
    flash_plan: AllocationPlan,
    active_features: tuple[str, ...],
) -> tuple[ChainHookNode, ...]:
    nodes: list[ChainHookNode] = []
    for fid in active_features:
        for part in spec.chain_participants_by_feature.get(fid, ()):
            if part.unit_key not in flash_plan.placements:
                raise BuildPlanError(
                    f"{spec.code_layout_id}: chain hook {part.hook_point!r} ({fid}) "
                    f"references unplaced unit {part.unit_key!r}"
                )
            entry = flash_plan.placements[part.unit_key].start + part.entry_offset
            nodes.append(
                ChainHookNode(
                    hook_point=part.hook_point,
                    feature_id=fid,
                    entry_addr=entry,
                    next_symbol=part.next_symbol,
                    extra_hook_addresses=part.extra_hook_addresses,
                )
            )
    return tuple(nodes)


def _assemble_feature_symbols(
    active_features: tuple[str, ...],
    global_symbols: Mapping[str, int],
    hook_chains: Mapping[str, ResolvedHookChain],
) -> Mapping[str, Mapping[str, int]]:
    by_feature: dict[str, Mapping[str, int]] = {}
    for fid in active_features:
        feat_syms = dict(global_symbols)
        for chain in hook_chains.values():
            if fid in chain.next_by_feature:
                feat_syms[chain.next_symbol_by_feature[fid]] = chain.next_by_feature[fid]
        by_feature[fid] = MappingProxyType(feat_syms)
    return MappingProxyType(by_feature)


def _resolve_static_hook_bytes(
    hspec: StaticHookSpec,
    flash_plan: AllocationPlan,
    ram_plan: AllocationPlan,
) -> bytes:
    if hspec.fixed_bytes is not None:
        return hspec.fixed_bytes
    unit_key = hspec.target_unit_key
    if unit_key is None:
        raise BuildPlanError(f"hook {hspec.key!r}: missing target_unit_key")
    plan = flash_plan if hspec.target_space == "flash" else ram_plan
    if unit_key not in plan.placements:
        raise BuildPlanError(f"hook {hspec.key!r}: target unit {unit_key!r} not placed")
    addr = plan.placements[unit_key].start + hspec.target_offset
    return addr.to_bytes(4, "big")


def _collect_hook_writes(  # noqa: PLR0913
    spec: LayoutBuildSpec,
    flash_plan: AllocationPlan,
    ram_plan: AllocationPlan,
    active_features: tuple[str, ...],
    *,
    has_mspe: bool,
    hook_chains: Mapping[str, ResolvedHookChain],
) -> tuple[HookWrite, ...]:
    active_set = frozenset(active_features)
    writes_by_addr: dict[int, HookWrite] = {}

    for fid in active_features:
        for hspec in spec.static_hooks_by_feature.get(fid, ()):
            if hspec.only_when_mspe and not has_mspe:
                continue
            if (
                hspec.only_when_feature_present is not None
                and hspec.only_when_feature_present not in active_set
            ):
                continue
            if (
                hspec.only_when_feature_absent is not None
                and hspec.only_when_feature_absent in active_set
            ):
                continue
            repl = _resolve_static_hook_bytes(hspec, flash_plan, ram_plan)
            if hspec.address in writes_by_addr:
                existing = writes_by_addr[hspec.address]
                raise BuildPlanError(
                    f"{spec.code_layout_id}: duplicate static hook at "
                    f"{hspec.address:#010x}: {existing.label} vs {fid}.{hspec.key}"
                )
            writes_by_addr[hspec.address] = HookWrite(
                address=hspec.address,
                stock_bytes=hspec.stock_bytes,
                replacement_bytes=repl,
                label=f"{fid}.{hspec.key}",
            )

    for point, chain in hook_chains.items():
        repl = chain.top_entry.to_bytes(4, "big")
        for addr in chain.hook_addresses:
            if addr in writes_by_addr:
                existing = writes_by_addr[addr]
                raise BuildPlanError(
                    f"{spec.code_layout_id}: chain hook {point!r} collides with "
                    f"hook {existing.label} at {addr:#010x}"
                )
            stock = spec.hook_stock_by_address.get(addr, chain.stock_target.to_bytes(4, "big"))
            writes_by_addr[addr] = HookWrite(
                address=addr,
                stock_bytes=stock,
                replacement_bytes=repl,
                label=f"chain.{point}",
            )

    return tuple(writes_by_addr[a] for a in sorted(writes_by_addr))


def _collect_sections(
    spec: LayoutBuildSpec,
    flash_plan: AllocationPlan,
    active_features: tuple[str, ...],
    *,
    has_mspe: bool,
) -> tuple[SectionEntry, ...]:
    sections: list[SectionEntry] = []
    seen: set[str] = set()
    for fid in active_features:
        for dspec in spec.data_sections_by_feature.get(fid, ()):
            if dspec.only_when_mspe and not has_mspe:
                continue
            if dspec.unit_key not in flash_plan.placements:
                raise BuildPlanError(
                    f"data section {dspec.section_id!r}: unit {dspec.unit_key!r} not placed"
                )
            placed = flash_plan.placements[dspec.unit_key]
            if dspec.section_id in seen:
                raise BuildPlanError(f"duplicate data section {dspec.section_id!r}")
            seen.add(dspec.section_id)
            sections.append(SectionEntry(dspec.section_id, placed.start, placed.size))
    return tuple(sections)


def _sibling_buckets(
    symbols: Mapping[str, int],
) -> tuple[dict[str, int], dict[str, int], dict[str, int], dict[str, int], dict[str, int]]:
    groups = (
        (
            "MS_SELECTOR_STATE",
            "MS_LIMITER_COMMIT_ORG",
            "CF_ROM_BASE",
            "CF_RAM_BASE",
            "CF_VALIDATE_CFG",
            "CF_ACCEL_PRESSED",
            "CF_STATIONARY_LIVE",
        ),
        ("LC_CFG_ADDR", "LC_VALIDATOR_ORG", "LC_BASE_RAM", "LC_ADJ_RAM"),
        (
            "CAN_CONFIG_ADDR",
            "CAN_STATE_RAM",
            "CAN_TELEMETRY_STATUS",
            "CAN_TX_ACTIVE",
            "CAN_CRC16_ORG",
        ),
        ("RI_CFG_ADDR", "RI_STATE_RAM", "RI_CAN_CMD_RAM"),
        ("LT_CFG_ADDR", "LT_STATE_RAM"),
    )
    ms, lc, can, ri, lt = ({k: symbols[k] for k in keys if k in symbols} for keys in groups)
    return ms, lc, can, ri, lt


OFF_TABLE_CAN_CONTROL_MIN_SIZE = 0x2A0


def _apply_conditional_unit_sizes(
    spec: LayoutBuildSpec,
    flash_groups: tuple[AtomicGroup, ...],
    active_features: tuple[str, ...],
    mailbox_alloc: MailboxAllocation | None,
) -> tuple[AtomicGroup, ...]:
    if mailbox_alloc is not None and mailbox_alloc.uses_off_table_mb31_tx:
        flash_groups = ensure_min_unit_size(
            flash_groups, "can_control", OFF_TABLE_CAN_CONTROL_MIN_SIZE
        )
    for rule in spec.conditional_unit_min_sizes:
        if rule.feature in active_features and rule.absent_feature not in active_features:
            flash_groups = ensure_min_unit_size(flash_groups, rule.unit_key, rule.min_size)
    return flash_groups


def _prepare_ram_groups(
    spec: LayoutBuildSpec,
    active_features: tuple[str, ...],
    *,
    has_mspe: bool,
    request: BuildRequest,
) -> tuple[AtomicGroup, ...]:
    ram_groups = _collect_groups(
        spec.ram_groups_by_feature,
        active_features,
        extra_groups=spec.mspe_ram_groups if has_mspe else (),
        pin_fixed_bases=request.pin_fixed_bases,
    )
    if "live_tuning" not in active_features or not spec.lt_pool_ram_unit_key:
        return ram_groups
    if request.lt_pool_size is None and spec.lt_pool_size == 0:
        return auto_size_lt_ram_groups(spec, ram_groups)
    if request.lt_pool_size is not None:
        return resize_lt_pool_ram_groups(
            ram_groups, pool_unit_key=spec.lt_pool_ram_unit_key, pool_size=request.lt_pool_size
        )
    return ram_groups


def plan_build(
    image: bytes | bytearray,
    spec: LayoutBuildSpec,
    bundle: TemplateBundle,
    request: BuildRequest,
) -> BuildPlan:
    """Validate features, allocate N Flash/RAM windows, chain hooks, and plan a ROM build."""
    base_image, rolled_back_from, preserved = _prepare_base_image(image, spec, request)
    active_features = resolve_feature_subset(
        request.features,
        spec.capabilities,
        auto_include_requires=request.auto_include_requires,
    )
    has_mspe = "map_switching" in active_features and request.enable_mspe and spec.supports_mspe
    features_mask = mask_from_features(active_features, has_mspe=has_mspe)

    mailbox_alloc, base_can_id, journal_entries, mb_write = allocate_can_mailboxes(
        base_image, spec, active_features, request, preserved
    )

    flash_groups = _collect_groups(
        spec.flash_groups_by_feature,
        active_features,
        extra_groups=spec.mspe_flash_groups if has_mspe else (),
        pin_fixed_bases=request.pin_fixed_bases,
    )
    flash_groups = _apply_conditional_unit_sizes(spec, flash_groups, active_features, mailbox_alloc)
    ram_groups = _prepare_ram_groups(spec, active_features, has_mspe=has_mspe, request=request)
    vqbh_reserve = AddressInterval(
        spec.header_anchor_addr, spec.header_anchor_addr + VQBH_SLOT_SIZE, "vqbh_slot"
    )
    flash_plan = pack_groups(
        flash_groups,
        spec.flash_windows,
        space="flash",
        flash_size=spec.flash_size,
        reserved=(vqbh_reserve, *spec.reserved_flash_ranges),
        allow_tail_windows=request.allow_tail_windows,
        image=base_image,
    )
    ram_plan = pack_groups(
        ram_groups,
        spec.ram_windows,
        space="ram",
        ram_bounds=spec.ram_bounds,
    )
    lt_pool_base = 0
    lt_pool_size = 0
    if "live_tuning" in active_features and spec.lt_pool_ram_unit_key in ram_plan.placements:
        lt_pool_base = ram_plan.placements[spec.lt_pool_ram_unit_key].start
        lt_pool_size = ram_plan.placements[spec.lt_pool_ram_unit_key].size

    global_syms = _resolve_placement_symbols(
        spec,
        flash_plan,
        ram_plan,
        active_features,
        has_mspe=has_mspe,
        mailbox_alloc=mailbox_alloc,
    )
    if lt_pool_size > 0:
        global_syms["LT_CLEAR_LONGS"] = live_tuning_clear_longs(lt_pool_size)
    if "live_tuning" in active_features and "can_telemetry" not in active_features and base_can_id:
        global_syms["LT_CTRL0_RX"] = (base_can_id + 0x0F) << 4
        global_syms["LT_CTRL0_TX"] = (base_can_id + 0x0E) << 4
    ms_s, lc_s, can_s, ri_s, lt_s = _sibling_buckets(global_syms)
    sibling_table = build_sibling_feature_table(
        active_features,
        ms_symbols=ms_s,
        lc_symbols=lc_s,
        can_symbols=can_s,
        ri_symbols=ri_s,
        lt_symbols=lt_s,
    )
    global_syms.update(sibling_table.merged_symbols())

    # Validate every required template exists in the bundle ahead of build_rom.
    chain_nodes = _build_chain_nodes(spec, flash_plan, active_features)
    hook_chains = resolve_hook_chains(
        active_features,
        hook_addresses_by_point=spec.chain_hook_addresses,
        stock_target_by_point=spec.chain_hook_stocks,
        participants=chain_nodes,
    )
    symbols_by_feature = _assemble_feature_symbols(active_features, global_syms, hook_chains)
    for fid in active_features:
        fsyms = symbols_by_feature[fid]
        for tspec in spec.templates_by_feature.get(fid, ()):
            if tspec.only_when_mspe and not has_mspe:
                continue
            merged_flags = {**fsyms, **tspec.extra_flags}
            bundle.select(tspec.source, merged_flags)

    sections = _collect_sections(spec, flash_plan, active_features, has_mspe=has_mspe)
    hooks_to_write = _collect_hook_writes(
        spec,
        flash_plan,
        ram_plan,
        active_features,
        has_mspe=has_mspe,
        hook_chains=hook_chains,
    )

    embedded_id = extract_embedded_rom_id(base_image)
    req_xmlid = request.base_xmlid.strip().upper()
    if (
        req_xmlid
        and embedded_id is not None
        and req_xmlid in spec.checksum_layout_by_rom
        and embedded_id in spec.checksum_layout_by_rom
        and spec.checksum_layout_by_rom[req_xmlid] != spec.checksum_layout_by_rom[embedded_id]
    ):
        raise BuildPlanError(
            f"base_xmlid {req_xmlid!r} (checksum {spec.checksum_layout_by_rom[req_xmlid]!r}) "
            f"conflicts with embedded ROM ID {embedded_id!r} "
            f"(checksum {spec.checksum_layout_by_rom[embedded_id]!r})"
        )
    base_xmlid = (req_xmlid or embedded_id or spec.canonical_rom).strip().upper()
    checksum_layout_id = (
        spec.checksum_layout_by_rom.get(base_xmlid)
        or (spec.checksum_layout_by_rom.get(embedded_id) if embedded_id is not None else None)
        or spec.checksum_layout_id
    )
    header = VqBuildHeader(
        code_layout_id=spec.code_layout_id,
        checksum_layout_id=checksum_layout_id,
        features_mask=features_mask,
        patch_pack_version=request.patch_pack_version,
        base_xmlid=base_xmlid,
        sections=sections,
        lt_pool_ram_base=lt_pool_base,
        lt_pool_size=lt_pool_size,
        tx_mailbox=mailbox_alloc.tx_mailbox if mailbox_alloc is not None else None,
        rx_mailbox=mailbox_alloc.rx_mailbox if mailbox_alloc is not None else None,
        base_can_id=base_can_id,
        flash_windows=flash_plan.occupied_windows,
        ram_windows=ram_plan.occupied_windows,
        write_journal=journal_entries,
        anchor_addr=spec.header_anchor_addr,
    )
    header_bytes = encode_vqbh(header)
    if len(header_bytes) > VQBH_SLOT_SIZE:
        raise BuildPlanError(
            f"encoded VQBH size {len(header_bytes)}B exceeds slot size {VQBH_SLOT_SIZE}B"
        )
    header_final = replace(
        header,
        header_size=len(header_bytes),
        header_crc32=int.from_bytes(header_bytes[8:12], "big"),
    )

    cal_windows = occupied_cal_region_windows(flash_plan)
    return BuildPlan(
        code_layout_id=spec.code_layout_id,
        checksum_layout_id=checksum_layout_id,
        base_xmlid=base_xmlid,
        features=active_features,
        has_mspe=has_mspe,
        features_mask=features_mask,
        flash_plan=flash_plan,
        ram_plan=ram_plan,
        mailbox_allocation=mailbox_alloc,
        base_can_id=base_can_id,
        hook_chains=hook_chains,
        sibling_table=sibling_table,
        global_symbols=MappingProxyType(global_syms),
        symbols_by_feature=symbols_by_feature,
        sections=sections,
        hooks_to_write=hooks_to_write,
        journal_entries=journal_entries,
        mailbox_record_write=mb_write,
        header_anchor_addr=spec.header_anchor_addr,
        header=header_final,
        header_bytes=header_bytes,
        cal_region_windows=cal_windows,
        requires_full_write=True,
        rolled_back_from=rolled_back_from,
        preserved=preserved,
    )


def _write_map_slots_and_pointers(
    buf: bytearray,
    base_image: bytes,
    spec: LayoutBuildSpec,
    plan: BuildPlan,
    preserved_sections: list[str],
) -> None:
    if "map_switching" not in plan.features or not spec.map_families:
        return
    preserved_map = plan.preserved.sections if plan.preserved is not None else {}

    # Track sections that were restored wholesale from preserved Map 2..5 slots.
    restored_section_ids: set[str] = set()
    for sec in plan.sections:
        if (
            sec.section_id.startswith("MS_SLOTS")
            and sec.section_id in preserved_map
            and len(preserved_map[sec.section_id]) == sec.size
        ):
            buf[sec.flash_addr : sec.end] = preserved_map[sec.section_id]
            restored_section_ids.add(sec.section_id)
            if sec.section_id not in preserved_sections:
                preserved_sections.append(sec.section_id)

    for fam in spec.map_families:
        copy_addrs: list[int] = []
        stock_slice = base_image[fam.stock_address : fam.stock_address + fam.byte_length]
        for copy_unit_key, copy_off in zip(fam.copy_unit_keys, fam.copy_offsets, strict=True):
            placed = plan.flash_plan.placements[copy_unit_key]
            c_addr = placed.start + copy_off
            copy_addrs.append(c_addr)
            if fam.section_id not in restored_section_ids:
                buf[c_addr : c_addr + fam.byte_length] = stock_slice
        ptr_placed = plan.flash_plan.placements[fam.pointer_unit_key]
        ptr_addr = ptr_placed.start + fam.pointer_offset
        ptrs = (fam.stock_address, *copy_addrs)
        buf[ptr_addr : ptr_addr + 20] = struct.pack(">5I", *ptrs)


def _resolve_section_payload(
    dspec: DataSectionSpec,
    expected_size: int,
    request: BuildRequest,
    preserved_map: Mapping[str, bytes],
    preserved_sections: list[str],
) -> bytes | None:
    if dspec.section_id in request.configs:
        return bytes(request.configs[dspec.section_id])
    if dspec.preservable and dspec.section_id in preserved_map:
        cand = preserved_map[dspec.section_id]
        if len(cand) == expected_size:
            preserved_sections.append(dspec.section_id)
            return cand
    return dspec.default_bytes or None


def _write_data_sections(
    buf: bytearray,
    spec: LayoutBuildSpec,
    plan: BuildPlan,
    request: BuildRequest,
    preserved_sections: list[str],
) -> None:
    preserved_map = plan.preserved.sections if plan.preserved is not None else {}
    for fid in plan.features:
        for dspec in spec.data_sections_by_feature.get(fid, ()):
            if (dspec.only_when_mspe and not plan.has_mspe) or dspec.section_id.startswith(
                "MS_SLOTS"
            ):
                continue
            placed = plan.flash_plan.placements[dspec.unit_key]
            payload = _resolve_section_payload(
                dspec, placed.size, request, preserved_map, preserved_sections
            )
            if payload is None:
                continue
            if (
                dspec.section_id == "CAN_CFG"
                and dspec.section_id not in request.configs
                and spec.can_cfg_with_base_id is not None
                and plan.base_can_id > 0
            ):
                try:
                    payload = spec.can_cfg_with_base_id(payload, plan.base_can_id)
                except ValueError as err:
                    raise BuildPlanError(
                        f"{spec.code_layout_id}: failed to sync CAN_CFG base ID "
                        f"{plan.base_can_id:#05x}: {err}"
                    ) from err
            if len(payload) != placed.size:
                raise BuildPlanError(
                    f"data section {dspec.section_id!r}: payload {len(payload)}B != "
                    f"allocated size {placed.size}B"
                )
            buf[placed.start : placed.end] = payload


def _emit_relocated_templates(
    buf: bytearray,
    spec: LayoutBuildSpec,
    bundle: TemplateBundle,
    plan: BuildPlan,
) -> None:
    for fid in plan.features:
        fsyms = plan.symbols_by_feature[fid]
        for tspec in spec.templates_by_feature.get(fid, ()):
            if tspec.only_when_mspe and not plan.has_mspe:
                continue
            placed = plan.flash_plan.placements[tspec.unit_key]
            merged_syms = {**fsyms, **tspec.extra_flags}
            tmpl = bundle.select(tspec.source, merged_syms)
            blob = relocate_template(
                tmpl,
                base_address=placed.start,
                symbols=merged_syms,
                span_size=placed.size,
            )
            buf[placed.start : placed.end] = blob


def _apply_hooks_and_vqbh(buf: bytearray, plan: BuildPlan) -> None:
    if plan.mailbox_record_write is not None:
        mb_addr, mb_bytes = plan.mailbox_record_write
        buf[mb_addr : mb_addr + len(mb_bytes)] = mb_bytes

    for hw in plan.hooks_to_write:
        end = hw.address + len(hw.stock_bytes)
        if bytes(buf[hw.address : end]) != hw.stock_bytes:
            raise BuildPlanError(
                f"hook {hw.label!r} at {hw.address:#08x}: expected stock {hw.stock_bytes.hex()}, "
                f"got {bytes(buf[hw.address : end]).hex()}"
            )
        buf[hw.address : end] = hw.replacement_bytes

    anchor = plan.header_anchor_addr
    if any(b != 0xFF for b in buf[anchor : anchor + len(plan.header_bytes)]):
        raise BuildPlanError(
            f"VQBH anchor [{anchor:#08x}..{anchor + len(plan.header_bytes):#08x}) is not erased"
        )
    buf[anchor : anchor + len(plan.header_bytes)] = plan.header_bytes


def build_rom(
    image: bytes | bytearray,
    spec: LayoutBuildSpec,
    bundle: TemplateBundle,
    request: BuildRequest,
    *,
    checksum_recalculator: ChecksumRecalculator | None = None,
) -> BuiltRom:
    """Plan, relocate, compose, stamp VQBH, and recalculate checksums for a ROM build."""
    base_image, _prev_hdr, _prev_state = _prepare_base_image(image, spec, request)
    plan = plan_build(image, spec, bundle, request)
    buf = bytearray(base_image)
    preserved_sections: list[str] = []

    _emit_relocated_templates(buf, spec, bundle, plan)
    _write_map_slots_and_pointers(buf, base_image, spec, plan, preserved_sections)
    _write_data_sections(buf, spec, plan, request, preserved_sections)
    for fid in plan.features:
        writer = spec.custom_data_writers.get(fid)
        if writer is not None:
            writer(buf, base_image, plan, plan.preserved)
    _apply_hooks_and_vqbh(buf, plan)

    final_bytes = bytes(buf)
    if checksum_recalculator is not None:
        final_bytes = bytes(checksum_recalculator(final_bytes, plan.checksum_layout_id))

    return BuiltRom(
        data=final_bytes,
        plan=plan,
        header=plan.header,
        header_bytes=plan.header_bytes,
        rolled_back=plan.rolled_back_from is not None,
        preserved_sections=tuple(preserved_sections),
    )
