"""Serialize declarative Layer-0 ``LayoutBuildSpec`` payloads into ``defs/patch-pack/`` shards."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from patches import _target_symbols_features, launch_control, live_tuning, runtime_targets
from tools.rom_builder import HOOK_KIND_BRANCH12, HOOK_KIND_FLASH_PTR

if TYPE_CHECKING:
    from collections.abc import Sequence

    from patches import rom_address_profiles
    from tools.rom_builder import (
        AtomicGroup,
        ChainParticipantSpec,
        ConditionalUnitMinSize,
        DataSectionSpec,
        LayoutBuildSpec,
        MapFamilySlotSpec,
        StaticHookSpec,
        TemplateUnitSpec,
    )


def _assert_no_pipe(text: str, label: str) -> str:
    if "|" in text:
        raise ValueError(f"{label} must not contain '|': {text!r}")
    return text


def _serialize_group(group: AtomicGroup) -> dict[str, Any]:
    units: list[dict[str, Any]] = []
    for unit in group.units:
        ud: dict[str, Any] = {
            "key": unit.key,
            "size": unit.size,
            "align": unit.align,
            "feature": unit.feature,
        }
        if unit.offset_in_group is not None:
            ud["offset_in_group"] = unit.offset_in_group
        if unit.section_id is not None:
            ud["section_id"] = unit.section_id
        if unit.is_data:
            ud["is_data"] = True
        units.append(ud)
    out: dict[str, Any] = {
        "key": group.key,
        "align": group.align,
        "feature": group.feature,
        "units": units,
    }
    if group.max_span is not None:
        out["max_span"] = group.max_span
    if group.fixed_base is not None:
        out["fixed_base"] = group.fixed_base
    if group.prefer_code_region:
        out["prefer_code_region"] = True
    return out


def _serialize_template(tspec: TemplateUnitSpec) -> str | dict[str, Any]:
    if tspec.extra_flags:
        return {
            "unit_key": tspec.unit_key,
            "source": tspec.source,
            "only_when_mspe": tspec.only_when_mspe,
            "extra_flags": {k: int(v) for k, v in sorted(tspec.extra_flags.items())},
        }
    uk = _assert_no_pipe(tspec.unit_key, "template.unit_key")
    src = _assert_no_pipe(tspec.source, "template.source")
    mspe_flag = "1" if tspec.only_when_mspe else "0"
    return f"{uk}|{src}|{mspe_flag}"


def _serialize_static_hook(hspec: StaticHookSpec) -> str:
    key = _assert_no_pipe(hspec.key, "static_hook.key")
    unit = _assert_no_pipe(hspec.target_unit_key or "", "static_hook.target_unit_key")
    space = "f" if hspec.target_space == "flash" else "r"
    fixed_hex = hspec.fixed_bytes.hex() if hspec.fixed_bytes is not None else ""
    mspe = "1" if hspec.only_when_mspe else ""
    req_p = _assert_no_pipe(
        hspec.only_when_feature_present or "", "static_hook.only_when_feature_present"
    )
    req_a = _assert_no_pipe(
        hspec.only_when_feature_absent or "", "static_hook.only_when_feature_absent"
    )
    return (
        f"{key}|{hspec.address:x}|{hspec.stock_bytes.hex()}|{unit}|"
        f"{hspec.target_offset:x}|{space}|{fixed_hex}|{mspe}|{req_p}|{req_a}"
    )


def _serialize_chain_participant(part: ChainParticipantSpec) -> dict[str, Any]:
    out: dict[str, Any] = {
        "hook_point": part.hook_point,
        "unit_key": part.unit_key,
        "entry_offset": part.entry_offset,
    }
    if part.next_symbol:
        out["next_symbol"] = part.next_symbol
    if part.extra_hook_addresses:
        out["extra_hook_addresses"] = list(part.extra_hook_addresses)
    return out


def _serialize_data_section(dspec: DataSectionSpec) -> dict[str, Any]:
    out: dict[str, Any] = {
        "section_id": dspec.section_id,
        "unit_key": dspec.unit_key,
        "preservable": dspec.preservable,
    }
    if dspec.default_bytes:
        out["default_hex"] = dspec.default_bytes.hex()
    if dspec.only_when_mspe:
        out["only_when_mspe"] = True
    return out


def _serialize_map_family(fam: MapFamilySlotSpec) -> str:
    key = _assert_no_pipe(fam.key, "map_family.key")
    ptr_u = _assert_no_pipe(fam.pointer_unit_key, "map_family.pointer_unit_key")
    sec_id = _assert_no_pipe(fam.section_id, "map_family.section_id")
    if len(set(fam.copy_unit_keys)) == 1:
        copy_u = _assert_no_pipe(fam.copy_unit_keys[0], "map_family.copy_unit_keys")
    else:
        copy_u = ",".join(
            _assert_no_pipe(u, "map_family.copy_unit_keys") for u in fam.copy_unit_keys
        )
    offs = ",".join(f"{o:x}" for o in fam.copy_offsets)
    return (
        f"{key}|{fam.stock_address:x}|{fam.byte_length:x}|{ptr_u}|"
        f"{fam.pointer_offset:x}|{copy_u}|{offs}|{sec_id}"
    )


def _serialize_conditional_min(rule: ConditionalUnitMinSize) -> str:
    feat = _assert_no_pipe(rule.feature, "conditional_unit_min_sizes.feature")
    absent = _assert_no_pipe(rule.absent_feature, "conditional_unit_min_sizes.absent_feature")
    ukey = _assert_no_pipe(rule.unit_key, "conditional_unit_min_sizes.unit_key")
    return f"{feat}|{absent}|{ukey}|{rule.min_size:x}"


def _derive_extra_hook_stocks(spec: LayoutBuildSpec) -> dict[str, str]:
    known: dict[int, bytes] = {}
    for hooks in spec.static_hooks_by_feature.values():
        for hspec in hooks:
            known[hspec.address] = bytes(hspec.stock_bytes)
    for point, addrs in spec.chain_hook_addresses.items():
        stock_word = spec.chain_hook_stocks[point].to_bytes(4, "big")
        for addr in addrs:
            known.setdefault(addr, stock_word)
    extra: dict[str, str] = {}
    for addr, stock_bytes in sorted(spec.hook_stock_by_address.items()):
        raw = bytes(stock_bytes)
        if known.get(addr) != raw:
            extra[f"{addr:x}"] = raw.hex()
    return extra


def _derive_extra_hook_kinds(
    spec: LayoutBuildSpec,
    extra_hooks: dict[str, str],
) -> dict[str, str]:
    kinds_out: dict[str, str] = {}
    for addr_hex, stock_hex in sorted(extra_hooks.items()):
        addr = int(addr_hex, 16)
        default_kind = (
            frozenset({HOOK_KIND_BRANCH12})
            if len(bytes.fromhex(stock_hex)) == 2
            else frozenset({HOOK_KIND_FLASH_PTR})
        )
        explicit = spec.hook_kinds_by_address.get(addr)
        if explicit is not None and explicit != default_kind:
            if len(explicit) != 1:
                got = sorted(explicit)
                raise ValueError(
                    f"extra hook {addr:#08x} requires a single explicit kind, got {got}"
                )
            kinds_out[addr_hex] = next(iter(explicit))
    return kinds_out


def _attach_extra_hooks(out: dict[str, Any], spec: LayoutBuildSpec) -> None:
    extra_hooks = _derive_extra_hook_stocks(spec)
    if not extra_hooks:
        return
    out["extra_hook_stocks"] = extra_hooks
    extra_kinds = _derive_extra_hook_kinds(spec, extra_hooks)
    if extra_kinds:
        out["extra_hook_kinds"] = extra_kinds


def _serialize_intervals(intervals: Sequence[Any]) -> list[list[Any]]:
    return [[iv.start, iv.end, iv.label] for iv in intervals]


def _is_fused_callsite_hook(hspec: StaticHookSpec) -> bool:
    return (
        hspec.target_unit_key == "lt_hooks"
        and hspec.target_space == "flash"
        and hspec.fixed_bytes is None
        and hspec.only_when_feature_present is None
        and hspec.only_when_feature_absent is None
    )


def serialize_layout_build_spec(
    spec: LayoutBuildSpec,
    profile: rom_address_profiles.AddressProfile,
) -> dict[str, Any]:
    """Serialize one layout's full Layer-0 ``LayoutBuildSpec`` for ``defs/patch-pack/``."""
    ee_prof = profile.eeprom_persistence
    use_cold_pr = bool(ee_prof is not None and ee_prof.startup_cold_return_pc != 0)
    has_lt = bool(
        spec.capabilities.get("live_tuning") and spec.capabilities["live_tuning"].supported
    )
    fused_from_callsites = has_lt and profile.interp_model == "fused"
    out: dict[str, Any] = {
        "supports_mspe": spec.supports_mspe,
        "live_tuning_standalone_can": spec.live_tuning_standalone_can,
        "default_base_can_id": spec.default_base_can_id,
        "ram_bounds": [spec.ram_bounds[0], spec.ram_bounds[1]],
        "use_cold_pr": use_cold_pr,
        "is_vq37": profile.is_vq37,
        "lt_pool_ram_unit_key": spec.lt_pool_ram_unit_key,
        "lt_pool_size": spec.lt_pool_size,
        "flash_groups": {
            fid: [_serialize_group(g) for g in groups]
            for fid, groups in sorted(spec.flash_groups_by_feature.items())
        },
        "ram_groups": {
            fid: [_serialize_group(g) for g in groups]
            for fid, groups in sorted(spec.ram_groups_by_feature.items())
        },
        "mspe_flash_groups": [_serialize_group(g) for g in spec.mspe_flash_groups],
        "mspe_ram_groups": [_serialize_group(g) for g in spec.mspe_ram_groups],
        "templates": {
            fid: [_serialize_template(t) for t in tlist]
            for fid, tlist in sorted(spec.templates_by_feature.items())
        },
        "chain_hook_addresses": {
            pt: list(addrs) for pt, addrs in sorted(spec.chain_hook_addresses.items())
        },
        "chain_hook_stocks": {pt: int(v) for pt, v in sorted(spec.chain_hook_stocks.items())},
        "chain_participants": {
            fid: [_serialize_chain_participant(p) for p in plist]
            for fid, plist in sorted(spec.chain_participants_by_feature.items())
        },
        "static_hooks": {
            fid: [
                _serialize_static_hook(h)
                for h in hlist
                if not (
                    fused_from_callsites and fid == "live_tuning" and _is_fused_callsite_hook(h)
                )
            ]
            for fid, hlist in sorted(spec.static_hooks_by_feature.items())
        },
        "data_sections": {
            fid: [_serialize_data_section(d) for d in dlist]
            for fid, dlist in sorted(spec.data_sections_by_feature.items())
        },
        "map_families": [_serialize_map_family(f) for f in spec.map_families],
        "base_symbols": {k: int(v) for k, v in sorted(spec.base_symbols.items())},
        "unit_symbol_aliases": {
            k: f"{_assert_no_pipe(u, 'alias')}|{off:x}|{'f' if sp == 'flash' else 'r'}"
            for k, (u, off, sp) in sorted(spec.unit_symbol_aliases.items())
        },
        "mscf_stock_targets": {k: int(v) for k, v in sorted(spec.mscf_stock_targets.items())},
        "mscf_lt_target_offsets": {
            k: f"{_assert_no_pipe(u, 'lt_target')}|{off:x}"
            for k, (u, off) in sorted(spec.mscf_lt_target_offsets.items())
        },
        "telemetry_sources": {
            k: int(v) for k, v in sorted(profile.telemetry_source_by_name.items())
        },
    }
    if fused_from_callsites:
        out["fused_hooks_from_callsites"] = True
    if spec.conditional_unit_min_sizes:
        out["conditional_unit_min_sizes"] = [
            _serialize_conditional_min(r) for r in spec.conditional_unit_min_sizes
        ]
    _attach_extra_hooks(out, spec)
    if spec.allowed_non_window_hook_values:
        out["allowed_non_window_hook_values"] = {
            f"{addr:x}": sorted(b.hex() for b in vals)
            for addr, vals in sorted(spec.allowed_non_window_hook_values.items())
        }
    if spec.reserved_flash_ranges:
        out["reserved_flash_ranges"] = _serialize_intervals(spec.reserved_flash_ranges)
    if spec.rollback_extra_flash_intervals:
        out["rollback_extra_flash_intervals"] = _serialize_intervals(
            spec.rollback_extra_flash_intervals
        )
    moves = runtime_targets.bit_moves(profile.layout_id)
    if moves:
        out["bit_moves"] = [m.to_descriptor_bytes().hex() for m in moves]
    if spec.capabilities.get("launch_control") and spec.capabilities["launch_control"].supported:
        out["lc_eff_curve"] = {
            "axis_addr": launch_control.TRIM_AXIS_ADDRESS,
            "table_addr": launch_control.TRIM_TABLE_ADDRESS,
            "points": launch_control.TRIM_POINTS,
        }
    if spec.capabilities.get("live_tuning") and spec.capabilities["live_tuning"].supported:
        scalar_bytes = live_tuning.encode_scalar_table(
            live_tuning.static_scalars_for_rom(profile.canonical_rom)
        )
        out["lt_scalar_table_hex"] = scalar_bytes.hex()
        out["lt_stock_symbols_layered"] = {
            k: int(v)
            for k, v in sorted(
                _target_symbols_features.live_tuning_stock_symbols(
                    profile, standalone_can=False
                ).items()
            )
        }
        out["lt_stock_symbols_standalone"] = {
            k: int(v)
            for k, v in sorted(
                _target_symbols_features.live_tuning_stock_symbols(
                    profile, standalone_can=True
                ).items()
            )
        }
    return out
