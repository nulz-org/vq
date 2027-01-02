"""Layer-0 stdlib-only ``LayoutBuildSpec`` loader from committed ``defs/patch-pack/``.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/spec_loader.py``.
Reconstructs a complete ``LayoutBuildSpec`` and executes fail-closed 4-invariant
``VQBH`` rollback purely from ``patch-pack/index.json`` and one layout shard,
with zero ``patches/`` imports and zero stock ``.bin`` files.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from ._builder_types import (
    BuildPlan,
    ChainParticipantSpec,
    ConditionalUnitMinSize,
    CustomDataWriter,
    DataSectionSpec,
    LayoutBuildSpec,
    MapFamilySlotSpec,
    StaticHookSpec,
    TemplateUnitSpec,
)
from ._patch_pack_validate import decode_fused_callsite_sites
from ._vqbh_rollback import derive_hook_kinds_for_spec
from .allocator import (
    AddressInterval,
    AllocationPlan,
    AllocationUnit,
    AtomicGroup,
    MemoryWindow,
    carve_intervals,
    coalesce_intervals,
)
from .codecs import (
    LTCF_CAP_MSCF_PRESENT,
    compute_lc_efficiency_table,
    decode_ltcf_config,
    encode_ltcf_config,
    read_can_cfg_base_id,
    recalculate_hitachi_checksums,
    resolve_ltcf_allowed_windows,
    rewrite_can_cfg_base_id,
    write_can_tables_section,
)
from .errors import BuildPlanError, RollbackError
from .feature_graph import FeatureCapability
from .identify import CodeFingerprintSpec, compute_code_fingerprint
from .mailbox import HCAN1_RECORD_STRIDE, Hcan1MailboxTableSpec, MailboxAllocation
from .vqbh import FEATURE_ORDER, PreservedPatchState, RollbackResult, rollback_vqbh_image

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

__all__ = [
    "build_layout_spec_from_patch_pack",
    "derive_hook_kinds_for_spec",
    "make_checksum_recalculator",
    "rollback_vqbh_with_spec",
]


def _parse_group(raw: Mapping[str, Any]) -> AtomicGroup:
    units = tuple(
        AllocationUnit(
            key=str(u["key"]),
            size=int(u["size"]),
            align=int(u.get("align", 4)),
            offset_in_group=int(u["offset_in_group"])
            if u.get("offset_in_group") is not None
            else None,
            feature=str(u.get("feature", "")),
            section_id=str(u["section_id"]) if u.get("section_id") is not None else None,
            is_data=bool(u.get("is_data", False)),
        )
        for u in raw["units"]
    )
    return AtomicGroup(
        key=str(raw["key"]),
        units=units,
        align=int(raw.get("align", 4)),
        max_span=int(raw["max_span"]) if raw.get("max_span") is not None else None,
        fixed_base=int(raw["fixed_base"]) if raw.get("fixed_base") is not None else None,
        feature=str(raw.get("feature", "")),
        prefer_code_region=bool(raw.get("prefer_code_region", False)),
    )


def _parse_template(feature: str, raw: str | Mapping[str, Any]) -> TemplateUnitSpec:
    if isinstance(raw, str):
        uk, src, mspe_s = raw.split("|")
        return TemplateUnitSpec(uk, feature, src, only_when_mspe=mspe_s == "1")
    extra = {str(k): int(v) for k, v in (raw.get("extra_flags") or {}).items()}
    return TemplateUnitSpec(
        unit_key=str(raw["unit_key"]),
        feature=feature,
        source=str(raw["source"]),
        extra_flags=MappingProxyType(extra),
        only_when_mspe=bool(raw.get("only_when_mspe", False)),
    )


def _parse_static_hook(feature: str, raw: str) -> StaticHookSpec:
    parts = raw.split("|")
    if len(parts) != 10:
        raise BuildPlanError(f"invalid serialized static hook {raw!r}")
    key, addr_h, stock_h, unit, off_h, space_s, fixed_h, mspe_s, req_p, req_a = parts
    return StaticHookSpec(
        key=key,
        feature=feature,
        address=int(addr_h, 16),
        stock_bytes=bytes.fromhex(stock_h),
        target_unit_key=unit or None,
        target_offset=int(off_h, 16),
        target_space="flash" if space_s == "f" else "ram",
        fixed_bytes=bytes.fromhex(fixed_h) if fixed_h else None,
        only_when_mspe=mspe_s == "1",
        only_when_feature_present=req_p or None,
        only_when_feature_absent=req_a or None,
    )


def _parse_map_family(raw: str) -> MapFamilySlotSpec:
    parts = raw.split("|")
    if len(parts) != 8:
        raise BuildPlanError(f"invalid serialized map family {raw!r}")
    key, stock_h, blen_h, ptr_u, ptr_off_h, copy_u_s, offs_s, sec_id = parts
    copy_parts = copy_u_s.split(",")
    copy_units = (
        (copy_parts[0], copy_parts[0], copy_parts[0], copy_parts[0])
        if len(copy_parts) == 1
        else (copy_parts[0], copy_parts[1], copy_parts[2], copy_parts[3])
    )
    o = [int(x, 16) for x in offs_s.split(",")]
    if len(o) != 4:
        raise BuildPlanError(f"map family {key!r}: expected 4 copy offsets")
    return MapFamilySlotSpec(
        key=key,
        stock_address=int(stock_h, 16),
        byte_length=int(blen_h, 16),
        pointer_unit_key=ptr_u,
        pointer_offset=int(ptr_off_h, 16),
        copy_unit_keys=copy_units,
        copy_offsets=(o[0], o[1], o[2], o[3]),
        section_id=sec_id,
    )


def _parse_windows(raw_list: Sequence[Mapping[str, Any]]) -> tuple[MemoryWindow, ...]:
    out: list[MemoryWindow] = []
    for item in raw_list:
        excls = tuple(
            AddressInterval(int(a), int(b), f"{item['name']}_excl_{i}")
            for i, (a, b) in enumerate(item.get("exclusions") or ())
        )
        out.append(
            MemoryWindow(
                name=str(item["name"]),
                start=int(item["start"]),
                end=int(item["end"]),
                verified=bool(item.get("verified", True)),
                is_tail=bool(item.get("is_tail", False)),
                exclusions=excls,
            )
        )
    return tuple(out)


def _parse_intervals(raw_list: Sequence[Sequence[Any]]) -> tuple[AddressInterval, ...]:
    return tuple(AddressInterval(int(a), int(b), str(lbl)) for a, b, lbl in raw_list)


_FUSED_ABI_BASE: Mapping[str, int] = MappingProxyType({"exp2d": 0x000, "exp1d": 0x1E0, "r4": 0x320})
_FUSED_ABI_LIMIT: Mapping[str, int] = MappingProxyType({"exp2d": 17, "exp1d": 9, "r4": 13})
_FUSED_ABI_STRIDE = 0x10


def _verify_fused_callsite_symbol(
    sym_key: str,
    interp: int,
    lt_layered: Mapping[str, Any],
    lt_standalone: Mapping[str, Any],
) -> None:
    for sym_label, sym_map in (
        ("lt_stock_symbols_layered", lt_layered),
        ("lt_stock_symbols_standalone", lt_standalone),
    ):
        if sym_key not in sym_map:
            raise BuildPlanError(f"fused callsite {sym_key} missing from {sym_label}")
        if int(sym_map[sym_key]) != interp:
            raise BuildPlanError(
                f"fused callsite {sym_key} mismatch: callsite {interp:#08x} != "
                f"{sym_label} {int(sym_map[sym_key]):#08x}"
            )


def _expand_fused_callsite_hooks(
    shard_doc: Mapping[str, Any],
    bspec: Mapping[str, Any],
    existing_lt_hooks: tuple[StaticHookSpec, ...],
) -> tuple[StaticHookSpec, ...]:
    raw_groups = shard_doc.get("fused_live_tuning_callsites")
    if not isinstance(raw_groups, list) or not raw_groups:
        raise BuildPlanError(
            "fused_hooks_from_callsites requires non-empty shard fused_live_tuning_callsites"
        )
    lt_layered = bspec.get("lt_stock_symbols_layered")
    lt_standalone = bspec.get("lt_stock_symbols_standalone")
    if not isinstance(lt_layered, Mapping) or not isinstance(lt_standalone, Mapping):
        raise BuildPlanError(
            "fused_hooks_from_callsites requires lt_stock_symbols_layered and "
            "lt_stock_symbols_standalone"
        )
    existing_addrs = {h.address for h in existing_lt_hooks}
    abi_counts: dict[str, int] = dict.fromkeys(_FUSED_ABI_BASE, 0)
    expanded: list[StaticHookSpec] = []
    seen_addrs: set[int] = set()
    for g_idx, grp in enumerate(raw_groups):
        if not isinstance(grp, Mapping):
            raise BuildPlanError(f"fused_live_tuning_callsites[{g_idx}] must be a mapping")
        abi = str(grp["abi"])
        if abi not in _FUSED_ABI_BASE:
            raise BuildPlanError(f"unknown fused ABI class {abi!r}")
        slot_idx = abi_counts[abi]
        if slot_idx >= _FUSED_ABI_LIMIT[abi]:
            raise BuildPlanError(
                f"fused ABI {abi!r} group count exceeds limit {_FUSED_ABI_LIMIT[abi]}"
            )
        abi_counts[abi] = slot_idx + 1
        interp = int(grp["interp"])
        _verify_fused_callsite_symbol(
            f"LT_FUSED_{abi.upper()}_{slot_idx}", interp, lt_layered, lt_standalone
        )
        stock = interp.to_bytes(4, "big")
        target_off = _FUSED_ABI_BASE[abi] + slot_idx * _FUSED_ABI_STRIDE
        for addr in decode_fused_callsite_sites(grp, label=f"fused_live_tuning_callsites[{g_idx}]"):
            if addr in seen_addrs or addr in existing_addrs:
                raise BuildPlanError(f"duplicate fused live_tuning hook address {addr:#08x}")
            seen_addrs.add(addr)
            expanded.append(
                StaticHookSpec(
                    key=f"{abi}_{interp:x}_{addr:06x}",
                    feature="live_tuning",
                    address=addr,
                    stock_bytes=stock,
                    target_unit_key="lt_hooks",
                    target_offset=target_off,
                    target_space="flash",
                )
            )
    return (*expanded, *existing_lt_hooks)


def _make_extra_symbol_resolver(
    *,
    use_cold_pr: bool,
    is_vq37: bool,
    lt_layered: Mapping[str, int],
    lt_standalone: Mapping[str, int],
) -> Callable[
    [AllocationPlan, AllocationPlan, tuple[str, ...], bool, MailboxAllocation | None],
    Mapping[str, int],
]:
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
            out["MS_STARTUP_USE_COLD_PR"] = 1 if use_cold_pr else 0
            out["MS_STARTUP_HAS_CAN_RETURN_PC"] = 0
            out["MS_STARTUP_HAS_MSPE"] = 1 if has_mspe else 0
            out["MS_STARTUP_CAN_PR"] = 0
            if has_mspe:
                out["EE_TELEMETRY_STATUS"] = (
                    ram_plan.addr("can_state") + 0x07 if has_ct else ram_plan.addr("ee_ram") + 0x3F
                )
        if has_lt:
            out.update(lt_layered if has_ct else lt_standalone)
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


def _make_custom_writers(
    bspec: Mapping[str, Any],
    manifest: Mapping[str, Any],
    map_families: Sequence[MapFamilySlotSpec] = (),
) -> dict[str, CustomDataWriter]:
    writers: dict[str, CustomDataWriter] = {}
    telemetry_sources = {str(k): int(v) for k, v in bspec["telemetry_sources"].items()}
    bit_moves = tuple(bytes.fromhex(str(b)) for b in bspec.get("bit_moves") or ())
    families = tuple(map_families)

    def _write_can(
        buf: bytearray,
        _base_image: bytes,
        plan: BuildPlan,
        _preserved: PreservedPatchState | None,
    ) -> None:
        write_can_tables_section(
            buf,
            plan,
            manifest=manifest,
            telemetry_sources=telemetry_sources,
            bit_moves=bit_moves,
        )

    writers["can_telemetry"] = _write_can

    lc_curve = bspec.get("lc_eff_curve")
    if isinstance(lc_curve, Mapping):
        axis_addr = int(lc_curve["axis_addr"])
        table_addr = int(lc_curve["table_addr"])
        points = int(lc_curve["points"])

        def _write_lc(
            buf: bytearray,
            base_image: bytes,
            plan: BuildPlan,
            _preserved: PreservedPatchState | None,
        ) -> None:
            eff_bytes = compute_lc_efficiency_table(
                base_image, axis_addr=axis_addr, table_addr=table_addr, points=points
            )
            placed = plan.flash_plan.placements["lc_eff"]
            buf[placed.start : placed.end] = eff_bytes

        writers["launch_control"] = _write_lc

    lt_scalars_hex = bspec.get("lt_scalar_table_hex")
    if isinstance(lt_scalars_hex, str) and lt_scalars_hex:
        scalar_bytes = bytes.fromhex(lt_scalars_hex)

        def _write_lt(
            buf: bytearray,
            _base_image: bytes,
            plan: BuildPlan,
            _preserved: PreservedPatchState | None,
        ) -> None:
            scalars_placed = plan.flash_plan.placements["lt_scalars"]
            buf[scalars_placed.start : scalars_placed.end] = scalar_bytes
            cfg_placed = plan.flash_plan.placements["lt_cfg"]
            current = decode_ltcf_config(bytes(buf[cfg_placed.start : cfg_placed.end]))
            has_ms = "map_switching" in plan.features
            cap_flags = (
                current.cap_flags | LTCF_CAP_MSCF_PRESENT
                if has_ms
                else current.cap_flags & ~LTCF_CAP_MSCF_PRESENT
            )
            normalized = replace(
                current,
                pool_size=plan.header.lt_pool_size,
                cap_flags=cap_flags,
                allowed_windows=resolve_ltcf_allowed_windows(plan, map_families=families),
            )
            buf[cfg_placed.start : cfg_placed.end] = encode_ltcf_config(normalized)

        writers["live_tuning"] = _write_lt

    return writers


def _assemble_hook_stocks(
    static_hooks: Mapping[str, tuple[StaticHookSpec, ...]],
    chain_addrs: Mapping[str, tuple[int, ...]],
    chain_stocks: Mapping[str, int],
    bspec: Mapping[str, Any],
) -> tuple[dict[int, bytes], dict[int, bytes]]:
    hook_stock: dict[int, bytes] = {}
    for hlist in static_hooks.values():
        for hspec in hlist:
            hook_stock[hspec.address] = hspec.stock_bytes
    for point, addrs in chain_addrs.items():
        word = chain_stocks[point].to_bytes(4, "big")
        for addr in addrs:
            hook_stock.setdefault(addr, word)
    extra_hooks = {
        int(ah, 16): bytes.fromhex(str(sh))
        for ah, sh in (bspec.get("extra_hook_stocks") or {}).items()
    }
    hook_stock.update(extra_hooks)
    return hook_stock, extra_hooks


def build_layout_spec_from_patch_pack(
    layout_id: str,
    index_doc: Mapping[str, Any],
    shard_doc: Mapping[str, Any],
) -> LayoutBuildSpec:
    """Materialize a complete Layer-0 ``LayoutBuildSpec`` from sharded ``patch-pack`` docs."""
    lid = layout_id.strip().lower()
    idx_lay = index_doc["layouts"][lid]
    rspec = shard_doc.get("runtime_spec")
    if not isinstance(rspec, Mapping) or not isinstance(rspec.get("build_spec"), Mapping):
        raise BuildPlanError(f"layout {lid!r} patch-pack shard is missing runtime_spec.build_spec")
    bspec = rspec["build_spec"]
    manifest = index_doc["feature_graph"]["can_telemetry_manifest"]
    schema_crc16 = int(manifest["schema_crc16"])

    supported_set = set(idx_lay.get("supported_features") or ())
    capabilities = {
        fid: FeatureCapability(fid, supported=fid in supported_set, requires=())
        for fid in FEATURE_ORDER
    }
    flash_groups = {
        fid: tuple(_parse_group(g) for g in glist) for fid, glist in bspec["flash_groups"].items()
    }
    ram_groups = {
        fid: tuple(_parse_group(g) for g in glist) for fid, glist in bspec["ram_groups"].items()
    }
    templates = {
        fid: tuple(_parse_template(fid, t) for t in tlist)
        for fid, tlist in bspec["templates"].items()
    }
    chain_addrs = {
        pt: tuple(int(a) for a in addrs) for pt, addrs in bspec["chain_hook_addresses"].items()
    }
    chain_stocks = {pt: int(v) for pt, v in bspec["chain_hook_stocks"].items()}
    chain_parts = {
        fid: tuple(
            ChainParticipantSpec(
                hook_point=str(p["hook_point"]),
                feature=fid,
                unit_key=str(p["unit_key"]),
                entry_offset=int(p.get("entry_offset", 0)),
                next_symbol=str(p.get("next_symbol", "")),
                extra_hook_addresses=tuple(int(a) for a in p.get("extra_hook_addresses") or ()),
            )
            for p in plist
        )
        for fid, plist in bspec["chain_participants"].items()
    }
    static_hooks = {
        fid: tuple(_parse_static_hook(fid, h) for h in hlist)
        for fid, hlist in bspec["static_hooks"].items()
    }
    if bspec.get("fused_hooks_from_callsites") is True:
        static_hooks["live_tuning"] = _expand_fused_callsite_hooks(
            shard_doc, bspec, static_hooks.get("live_tuning", ())
        )
    data_sections = {
        fid: tuple(
            DataSectionSpec(
                section_id=str(d["section_id"]),
                feature=fid,
                unit_key=str(d["unit_key"]),
                default_bytes=bytes.fromhex(str(d["default_hex"])) if d.get("default_hex") else b"",
                preservable=bool(d.get("preservable", True)),
                only_when_mspe=bool(d.get("only_when_mspe", False)),
            )
            for d in dlist
        )
        for fid, dlist in bspec["data_sections"].items()
    }
    unit_aliases: dict[str, tuple[str, int, str]] = {}
    for sym, enc in bspec["unit_symbol_aliases"].items():
        u_key, off_h, sp = str(enc).split("|")
        unit_aliases[str(sym)] = (u_key, int(off_h, 16), "flash" if sp == "f" else "ram")
    lt_targets: dict[str, tuple[str, int]] = {}
    for sym, enc in bspec["mscf_lt_target_offsets"].items():
        u_key, off_h = str(enc).split("|")
        lt_targets[str(sym)] = (u_key, int(off_h, 16))
    cond_mins = tuple(
        ConditionalUnitMinSize(f, a, u, int(ms_h, 16))
        for raw in (bspec.get("conditional_unit_min_sizes") or ())
        for f, a, u, ms_h in (str(raw).split("|"),)
    )
    hook_stock, extra_hooks = _assemble_hook_stocks(static_hooks, chain_addrs, chain_stocks, bspec)
    extra_hook_kinds = {
        int(ah, 16): str(kind) for ah, kind in (bspec.get("extra_hook_kinds") or {}).items()
    }
    hook_kinds = derive_hook_kinds_for_spec(
        static_hooks,
        chain_addrs,
        chain_parts,
        extra_hooks,
        extra_hook_kinds=extra_hook_kinds or None,
    )
    allowed_non_win = {
        int(ah, 16): frozenset(bytes.fromhex(str(v)) for v in vals)
        for ah, vals in (bspec.get("allowed_non_window_hook_values") or {}).items()
    }

    mb_raw = shard_doc["hcan1_mailbox_table"]
    mb_spec = Hcan1MailboxTableSpec(
        mailbox_table_start=int(mb_raw["mailbox_table_start"]),
        mailbox_record_count=int(mb_raw["mailbox_record_count"]),
        valid_tx_types=tuple(int(t) for t in mb_raw["valid_tx_types"]),
        off_table_mb31_available=bool(mb_raw["off_table_mb31_available"]),
    )
    fp_raw = idx_lay.get("fingerprint") or {}
    code_fp = str(fp_raw.get("code_fingerprint_sha256") or "").lower() or None
    fp_spec = (
        CodeFingerprintSpec(
            flash_size=int(idx_lay["flash_size"]),
            masked_ranges=tuple((int(a), int(b)) for a, b in fp_raw.get("masked_ranges") or ()),
        )
        if code_fp is not None
        else None
    )
    rb_lo, rb_hi = int(bspec["ram_bounds"][0]), int(bspec["ram_bounds"][1])
    lt_layered = {str(k): int(v) for k, v in (bspec.get("lt_stock_symbols_layered") or {}).items()}
    lt_standalone = {
        str(k): int(v) for k, v in (bspec.get("lt_stock_symbols_standalone") or {}).items()
    }

    map_families = tuple(_parse_map_family(str(f)) for f in bspec["map_families"])

    return LayoutBuildSpec(
        code_layout_id=lid,
        checksum_layout_id=str(idx_lay["checksum_layout_id"]),
        checksum_layout_by_rom=MappingProxyType(
            {str(r): str(c) for r, c in idx_lay["checksum_layout_by_rom"].items()}
        ),
        canonical_rom=str(idx_lay["canonical_rom"]),
        flash_size=int(idx_lay["flash_size"]),
        header_anchor_addr=int(idx_lay["header_anchor_addr"]),
        flash_windows=_parse_windows(shard_doc["free_rom_windows"]),
        ram_windows=_parse_windows(shard_doc["free_ram_windows"]),
        hcan1_mailbox_table=mb_spec,
        live_tuning_standalone_can=bool(bspec["live_tuning_standalone_can"]),
        conditional_unit_min_sizes=cond_mins,
        capabilities=MappingProxyType(capabilities),
        supports_mspe=bool(bspec["supports_mspe"]),
        flash_groups_by_feature=MappingProxyType(flash_groups),
        ram_groups_by_feature=MappingProxyType(ram_groups),
        mspe_flash_groups=tuple(_parse_group(g) for g in bspec.get("mspe_flash_groups") or ()),
        mspe_ram_groups=tuple(_parse_group(g) for g in bspec.get("mspe_ram_groups") or ()),
        templates_by_feature=MappingProxyType(templates),
        chain_hook_addresses=MappingProxyType(chain_addrs),
        chain_hook_stocks=MappingProxyType(chain_stocks),
        chain_participants_by_feature=MappingProxyType(chain_parts),
        static_hooks_by_feature=MappingProxyType(static_hooks),
        data_sections_by_feature=MappingProxyType(data_sections),
        base_symbols=MappingProxyType({str(k): int(v) for k, v in bspec["base_symbols"].items()}),
        unit_symbol_aliases=MappingProxyType(unit_aliases),
        mscf_stock_targets=MappingProxyType(
            {str(k): int(v) for k, v in bspec["mscf_stock_targets"].items()}
        ),
        mscf_lt_target_offsets=MappingProxyType(lt_targets),
        map_families=map_families,
        lt_pool_ram_unit_key=str(bspec.get("lt_pool_ram_unit_key", "")),
        lt_pool_size=int(bspec.get("lt_pool_size", 0)),
        default_base_can_id=int(bspec.get("default_base_can_id", 0x6F0)),
        reserved_flash_ranges=_parse_intervals(bspec.get("reserved_flash_ranges") or ()),
        rollback_extra_flash_intervals=_parse_intervals(
            bspec.get("rollback_extra_flash_intervals") or ()
        ),
        hook_stock_by_address=MappingProxyType(hook_stock),
        hook_kinds_by_address=hook_kinds,
        allowed_non_window_hook_values=MappingProxyType(allowed_non_win),
        can_cfg_read_base_id=lambda raw: read_can_cfg_base_id(
            raw, expected_schema_crc16=schema_crc16
        ),
        can_cfg_with_base_id=lambda raw, cid: rewrite_can_cfg_base_id(
            raw, cid, expected_schema_crc16=schema_crc16
        ),
        ram_bounds=(rb_lo, rb_hi),
        fingerprint_spec=fp_spec,
        code_fingerprint_sha256=code_fp,
        custom_data_writers=MappingProxyType(_make_custom_writers(bspec, manifest, map_families)),
        extra_symbol_resolver=_make_extra_symbol_resolver(
            use_cold_pr=bool(bspec["use_cold_pr"]),
            is_vq37=bool(bspec["is_vq37"]),
            lt_layered=lt_layered,
            lt_standalone=lt_standalone,
        ),
    )


def rollback_vqbh_with_spec(
    image: bytes | bytearray,
    spec: LayoutBuildSpec,
    *,
    require_fingerprint: bool = True,
) -> RollbackResult:
    """Execute fail-closed 4-invariant VQBH rollback for ``image`` using ``spec``."""
    raw = bytes(image)
    if len(raw) != spec.flash_size:
        raise RollbackError(
            f"{spec.code_layout_id}: image length {len(raw):#x} != flash_size {spec.flash_size:#x}"
        )
    if require_fingerprint and (
        spec.fingerprint_spec is None or spec.code_fingerprint_sha256 is None
    ):
        raise RollbackError(f"{spec.code_layout_id}: missing stock code_fingerprint for rollback")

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
    return rollback_vqbh_image(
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


def make_checksum_recalculator(
    checksum_schemas: Mapping[str, Mapping[str, Any]],
) -> Callable[[bytes, str], bytes]:
    """Return a Layer-0 ``ChecksumRecalculator`` backed by ``patch-pack.checksum_schemas``."""

    def _recalc(data: bytes, checksum_layout_id: str) -> bytes:
        schema = checksum_schemas.get(checksum_layout_id)
        if schema is None:
            raise BuildPlanError(f"unknown checksum_layout_id {checksum_layout_id!r}")
        return recalculate_hitachi_checksums(data, schema)

    return _recalc
