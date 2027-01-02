"""Live-tuning classification and metadata annotation for JSON ROM definitions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from patches import layout_build_spec, live_tuning, rom_address_profiles, runtime_targets
from patches._layout_build_spec_ms import partition_map_families
from tools.mapkit import (
    definition_model,
    definition_projections,
    editor_ranges,
    vq37_native_tables,
)
from tools.protocols import live_tuning_protocol

_LIVE_TUNING_PROTOCOL = "vq_ramtune_v1"
_DUAL_MAF_BANK1_ADDR = 0x00014274
_DUAL_MAF_BANK2_ADDR = 0x000141F4
# Verified direct-indexed VQ37 native arrays that read via mov.w @(r0, rN)
# without invoking any hooked interpolation routine.
_DIRECT_MEMORY_NATIVE_IDENTIFIERS: frozenset[str] = frozenset(
    {
        "request_transition_recovery_decrement",
        "request_transition_reference_multiplier",
    }
)
# Tables and axes with verified direct Flash reads outside the hooked
# interpolation routines (ETCS/DBW primary + validation copies and the Ignition
# Engine Load axis whose terminal breakpoint is read directly by
# ignition_bfs_ramp_builder). Projected to every non-7mfk layout from JK08A.
_JK08A_DIRECT_READ_FLASH_ONLY_ANCHORS: tuple[tuple[str, str], ...] = (
    ("Map", "0000e98e"),  # Requested Torque Conversion by QH0 (primary)
    ("Map", "000175c8"),  # Requested Torque Conversion by QH0 (validation mirror)
    ("Axis", "00011d0c"),  # Requested Torque Conversion by QH0 Y-axis (primary)
    ("Axis", "00018716"),  # Requested Torque Conversion by QH0 Y-axis (validation mirror)
    ("Map", "00013202"),  # Throttle Angle-to-Area Conversion (primary)
    ("Map", "00018766"),  # Throttle Angle-to-Area Conversion (validation mirror)
    ("Axis", "00011ebe"),  # Ignition Engine Load X-axis (direct top-breakpoint read)
)
_JK08A_DIRECT_READ_FLASH_ONLY_ADDRS: frozenset[int] = frozenset(
    int(addr_hex, 16) for _ent, addr_hex in _JK08A_DIRECT_READ_FLASH_ONLY_ANCHORS
)
_MS_LIMITER_FAMILY_KEYS: frozenset[str] = frozenset(
    {
        "rev_limit_fuel_cut",
        "rev_limit_throttle_cut",
        "rev_limit_fuel_cut_caps",
        "rev_limit_fuel_cut_curves",
    }
)
_PARENT_LIVE_AXIS_CAPS: frozenset[str] = frozenset(
    {"2d_finisher", "explicit_1d", "ms_limiter_shadow"}
)
_AXIS_MONO_BY_STORAGE: dict[str, str] = {
    "uint8": "u8",
    "uint16": "u16",
}
_VQ_LIVE_SAFETY_SEMANTICS: tuple[str, ...] = (
    "engine_speed",
    "knock_retard",
    "afr_b1",
    "afr_b2",
    "total_fuel_trim_b1",
    "total_fuel_trim_b2",
    "coolant_temp",
)


@dataclass(frozen=True)
class LiveTableCandidate:
    address: int
    byte_len: int
    model: dict[str, Any] | None
    x_axis: dict[str, Any] | None
    is_axisview: bool
    storage_type: str
    length: int


def _axis_byte_len(axis: dict[str, Any]) -> int:
    return editor_ranges.STORAGE_BYTES[axis["storage_type"]] * int(axis["length"])


def _table_byte_len(table: dict[str, Any]) -> int:
    if table["type"] == "Switch":
        lengths: list[int] = []
        for st in table.get("states") or ():
            segs = st.get("segments")
            if segs:
                lengths.append(sum(len(bytes.fromhex(seg["data_hex"])) for seg in segs))
            else:
                lengths.append(len(bytes.fromhex(st["data_hex"])))
        return max(lengths)
    return (
        editor_ranges.STORAGE_BYTES[table["storage_type"]]
        * int(table.get("size_x", 1))
        * int(table.get("size_y", 1))
    )


def _in_allowed_windows(windows: tuple[tuple[int, int], ...], address: int, byte_len: int) -> bool:
    return byte_len > 0 and any(
        start <= address and address + byte_len <= end for start, end in windows
    )


def _live_table_meta(
    capability: str,
    *,
    axis_mono: str | None = None,
    scalar: tuple[int, int] | None = None,
    linked_addresses: list[int] | None = None,
    map_slot: int | None = None,
) -> dict[str, Any]:
    if capability == "flash_only":
        return {"live_tunable": False, "mode": "flash_only"}
    mode = (
        "direct_scalar" if capability in ("direct_scalar", "ms_limiter_shadow") else "ram_overlay"
    )
    proto: dict[str, Any] = {"capability": capability}
    if scalar is not None:
        proto["scalar_id"], proto["sub_off"] = scalar
    if linked_addresses is not None and linked_addresses:
        proto["linked_addresses"] = list(linked_addresses)
    out: dict[str, Any] = {
        "live_tunable": True,
        "mode": mode,
        "protocol_meta": proto,
    }
    if axis_mono is not None:
        out["axis_mono"] = axis_mono
    if map_slot is not None:
        out["context_selector"] = {"active_map_slot": map_slot}
    return out


def _serialize_direct_scalars(
    specs: tuple[live_tuning.DirectScalarSpec, ...],
) -> list[dict[str, Any]]:
    return [
        {
            "scalar_id": spec.scalar_id,
            "name": spec.name,
            "rom_addr": spec.rom_addr,
            "shadow_off": spec.shadow_off,
            "width": spec.width,
            "total_bytes": spec.total_bytes,
            "allowed_sub_offs": list(spec.allowed_sub_offs),
            "reject_zero": spec.reject_zero,
            "requires_mscf": spec.requires_mscf,
        }
        for spec in specs
    ]


def _resolve_projected_live_anchors(
    profile: rom_address_profiles.AddressProfile,
) -> tuple[int, int, frozenset[int]]:
    """Resolve Dual-MAF bank addresses and direct-read flash-only addresses for ``profile``."""
    if profile.is_canonical_7mfk:
        return (
            _DUAL_MAF_BANK1_ADDR,
            _DUAL_MAF_BANK2_ADDR,
            _JK08A_DIRECT_READ_FLASH_ONLY_ADDRS,
        )
    proj = definition_projections.projection_for_rom(profile.canonical_rom)
    if proj is None:
        raise ValueError(
            f"{profile.canonical_rom}: missing definition projection for live_tuning anchors"
        )
    by_ent_src = {
        (binding.entity, binding.source.lower()): int(binding.target, 16)
        for binding in proj.bindings
        if binding.mapped
    }
    try:
        dual_maf_b1 = by_ent_src[("Map", f"{_DUAL_MAF_BANK1_ADDR:08x}")]
        dual_maf_b2 = by_ent_src[("Map", f"{_DUAL_MAF_BANK2_ADDR:08x}")]
        direct_read_addrs = frozenset(
            by_ent_src[anchor] for anchor in _JK08A_DIRECT_READ_FLASH_ONLY_ANCHORS
        )
    except KeyError as exc:
        raise ValueError(
            f"{profile.canonical_rom}: missing projected live_tuning anchor {exc.args[0]!r}"
        ) from exc
    return dual_maf_b1, dual_maf_b2, direct_read_addrs


def _derive_allowed_windows_for_layout(
    ms_layout: Any,  # noqa: ANN401
    profile: rom_address_profiles.AddressProfile,
) -> tuple[tuple[int, int], ...]:
    """Derive stock calibration + non-rev-limit ``MS_SLOTS*`` allowed windows."""
    windows: list[tuple[int, int]] = [(0x00008200, 0x00020000)]
    for sec in partition_map_families(ms_layout, profile):
        spans = [
            (copy_addr, copy_addr + fam.byte_length)
            for fam in sec.families
            if not fam.key.startswith("rev_limit_")
            for copy_addr in fam.copies
        ]
        if not spans:
            continue
        spans.sort()
        merged: list[tuple[int, int]] = [spans[0]]
        for lo, hi in spans[1:]:
            prev_lo, prev_hi = merged[-1]
            if lo <= prev_hi:
                merged[-1] = (prev_lo, max(prev_hi, hi))
            else:
                merged.append((lo, hi))
        windows.extend(merged)
    windows.sort()
    return tuple(windows)


def _classify_native_vq37_tables(
    canonical_rom: str,
    *,
    is_fused: bool,
    ms_limiters: dict[int, tuple[int, int, int]],
    ms_slots_by_canon: dict[int, tuple[int, ...]],
) -> tuple[set[int], set[int], set[int]]:
    native_entry = vq37_native_tables.load_registry().get(canonical_rom)
    native_hooked_2d: set[int] = set()
    native_hooked_1d_explicit: set[int] = set()
    native_hooked_1d_implicit: set[int] = set()
    if native_entry is None:
        return native_hooked_2d, native_hooked_1d_explicit, native_hooked_1d_implicit
    for tbl in native_entry.tables:
        if tbl.address in ms_limiters or tbl.identifier in _DIRECT_MEMORY_NATIVE_IDENTIFIERS:
            continue
        addrs = ms_slots_by_canon.get(tbl.address, (tbl.address,))
        if tbl.height > 1:
            native_hooked_2d.update(addrs)
        elif tbl.width > 1:
            if tbl.axis_x:
                native_hooked_1d_explicit.update(addrs)
            elif is_fused:
                native_hooked_1d_implicit.update(addrs)
    return native_hooked_2d, native_hooked_1d_explicit, native_hooked_1d_implicit


def _load_live_tuning_context(rom: str) -> dict[str, Any] | None:
    """Build exact data-driven live-tuning classification tables for any LT-enabled layout."""
    profile = rom_address_profiles.load_registry().get(rom.upper())
    if profile is None:
        return None
    spec = layout_build_spec.build_layout_spec(profile.canonical_rom)
    if not (spec.capabilities.get("live_tuning") and spec.capabilities["live_tuning"].supported):
        return None

    canonical_rom = profile.canonical_rom
    is_fused = profile.interp_model == "fused"
    target = runtime_targets.load_runtime_target(canonical_rom)
    ms_layout = target.map_layout

    all_scalars = live_tuning.scalars_for_rom(canonical_rom)
    scalar_by_name = {s.name: s for s in all_scalars}
    direct_scalars = tuple(s for s in all_scalars if not s.requires_mscf and s.rom_addr is not None)

    ms_limiters: dict[int, tuple[int, int, int]] = {}
    ms_slots_by_canon: dict[int, tuple[int, ...]] = {}
    ms_implicit_1d: set[int] = set()
    for family in ms_layout.families:
        ms_slots_by_canon[family.canonical_address] = family.all_slot_addresses
        if family.key in _MS_LIMITER_FAMILY_KEYS:
            scalar_spec = scalar_by_name[family.key]
            sub_off = int(family.selected_offset)
            for slot_idx, addr in enumerate(family.all_slot_addresses):
                ms_limiters[addr] = (scalar_spec.scalar_id, sub_off, slot_idx)
        elif not is_fused and family.adapter in (
            "full_dfco_adapter",
            "idle_ignition_adapter",
            "idle_ignition_pool_2_adapter",
        ):
            ms_implicit_1d.update(family.all_slot_addresses)

    dual_maf_b1, dual_maf_b2, direct_read_addrs = _resolve_projected_live_anchors(profile)
    dual_maf_linked: dict[int, tuple[int, ...]] = {
        dual_maf_b1: (dual_maf_b2,),
        dual_maf_b2: (dual_maf_b1,),
    }
    native_2d, native_1d_exp, native_1d_imp = _classify_native_vq37_tables(
        canonical_rom,
        is_fused=is_fused,
        ms_limiters=ms_limiters,
        ms_slots_by_canon=ms_slots_by_canon,
    )

    cfg = live_tuning.default_config_for_rom(canonical_rom)
    if profile.is_canonical_7mfk:
        allowed_windows = cfg.allowed_windows
        pm_extra: dict[str, Any] = {
            "config_addr": live_tuning.JK08A_CONFIG_ADDR,
            "pool_size": cfg.pool_size,
            "pool_base": live_tuning.JK08A_POOL_BASE,
        }
    elif profile.layout_id == "1me3b":
        allowed_windows = cfg.allowed_windows
        pm_extra = {
            "config_addr": live_tuning.ME3B_CONFIG_ADDR,
            "pool_size": cfg.pool_size,
            "pool_base": live_tuning.ME3B_POOL_BASE,
        }
    else:
        allowed_windows = _derive_allowed_windows_for_layout(ms_layout, profile)
        pm_extra = {
            "pool_size": 0,
            "pool_base": 0,
        }

    rom_meta = {
        "protocol": _LIVE_TUNING_PROTOCOL,
        "allowed_windows": [[start, end] for start, end in allowed_windows],
        "capabilities": ["ram_overlay", "direct_scalar", "ms_limiter_shadow"],
        "bus_coexistence": "shared_can_control",
        "safety_semantics": list(_VQ_LIVE_SAFETY_SEMANTICS),
        "protocol_meta": {
            **pm_extra,
            "max_slots": cfg.max_slots,
            "max_slot_length": live_tuning_protocol.MAX_SLOT_LENGTH,
            "staging_size": live_tuning_protocol.STAGING_SIZE,
            "direct_scalars": _serialize_direct_scalars(all_scalars),
        },
    }
    return {
        "rom_meta": rom_meta,
        "allowed_windows": allowed_windows,
        "max_slot_length": live_tuning_protocol.MAX_SLOT_LENGTH,
        "direct_scalars": direct_scalars,
        "ms_limiters": ms_limiters,
        "hooked_implicit_1d": frozenset(
            {dual_maf_b1, dual_maf_b2} | ms_implicit_1d | native_1d_imp
        ),
        "all_implicit_1d_hooked": is_fused,
        "native_hooked_2d": frozenset(native_2d),
        "native_hooked_1d_explicit": frozenset(native_1d_exp),
        "native_hooked_1d_implicit": frozenset(native_1d_imp),
        "dual_maf_linked": dual_maf_linked,
        "direct_read_flash_only_addrs": direct_read_addrs,
    }


def _classify_live_tuning_axis(axis: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    """Classify a ROM axis entry on a live-tuning-enabled ROM."""
    if axis.get("kind") != "rom" or axis.get("address") is None:
        return _live_table_meta("flash_only")
    mono = _AXIS_MONO_BY_STORAGE.get(str(axis.get("storage_type") or ""))
    length = int(axis.get("length", 0))
    if mono is None or length < 2:
        return _live_table_meta("flash_only")
    byte_len = _axis_byte_len(axis)
    if byte_len > ctx["max_slot_length"]:
        return _live_table_meta("flash_only")
    windows = ctx["allowed_windows"]
    excluded = ctx["direct_read_flash_only_addrs"]
    addrs = (axis["address"], *(axis.get("mirrors") or ()))
    if any(addr in excluded for addr in addrs):
        return _live_table_meta("flash_only")
    if not all(_in_allowed_windows(windows, addr, byte_len) for addr in addrs):
        return _live_table_meta("flash_only")
    return _live_table_meta("explicit_axis", axis_mono=mono)


def _classify_scalar_or_limiter(
    candidate: LiveTableCandidate,
    ctx: dict[str, Any],
) -> dict[str, Any] | None:
    address = candidate.address
    byte_len = candidate.byte_len
    if address in ctx["ms_limiters"]:
        scalar_id, sub_off, map_slot = ctx["ms_limiters"][address]
        return _live_table_meta(
            "ms_limiter_shadow",
            scalar=(scalar_id, sub_off),
            map_slot=map_slot,
        )
    for spec in ctx["direct_scalars"]:
        total = spec.total_bytes if spec.total_bytes is not None else spec.width
        if spec.rom_addr <= address and address + byte_len <= spec.rom_addr + total:
            sub_off = address - spec.rom_addr
            if sub_off in spec.allowed_sub_offs and (byte_len % spec.width) == 0:
                return _live_table_meta("direct_scalar", scalar=(spec.scalar_id, sub_off))
    return None


def _classify_ram_overlay_table(
    candidate: LiveTableCandidate,
    model: dict[str, Any],
    ctx: dict[str, Any],
) -> dict[str, Any]:
    address = candidate.address
    byte_len = candidate.byte_len
    windows = ctx["allowed_windows"]
    max_slot_length = ctx["max_slot_length"]
    if byte_len > max_slot_length or not _in_allowed_windows(windows, address, byte_len):
        return _live_table_meta("flash_only")

    family = model.get("family")
    is_hooked_implicit_1d = address in ctx["hooked_implicit_1d"] or (
        ctx["all_implicit_1d_hooked"]
        and not definition_model.is_scalar_1d(model)
        and model["dims"] == 1
        and family == "implicit"
    )
    if is_hooked_implicit_1d:
        linked = ctx["dual_maf_linked"]
        return _live_table_meta(
            "hooked_implicit_1d",
            linked_addresses=list(linked[address]) if address in linked else None,
        )

    if model["dims"] == 2 and (
        family in ("explicit", "implicit-2d") or address in ctx["native_hooked_2d"]
    ):
        return _live_table_meta("2d_finisher")

    x_axis = candidate.x_axis
    if (
        not definition_model.is_scalar_1d(model)
        and model["dims"] == 1
        and (family == "explicit" or address in ctx["native_hooked_1d_explicit"])
        and x_axis is not None
        and x_axis.get("kind") == "rom"
        and x_axis.get("address") is not None
        and _in_allowed_windows(windows, x_axis["address"], _axis_byte_len(x_axis))
    ):
        return _live_table_meta("explicit_1d")

    return _live_table_meta("flash_only")


def _classify_live_tuning_table(
    candidate: LiveTableCandidate,
    ctx: dict[str, Any],
) -> dict[str, Any]:
    """Classify one table/parameter entry on a live-tuning-enabled ROM."""
    if candidate.address in ctx["direct_read_flash_only_addrs"]:
        return _live_table_meta("flash_only")

    if candidate.is_axisview:
        mono = _AXIS_MONO_BY_STORAGE.get(candidate.storage_type)
        if (
            mono is not None
            and candidate.length >= 2
            and candidate.byte_len <= ctx["max_slot_length"]
            and _in_allowed_windows(ctx["allowed_windows"], candidate.address, candidate.byte_len)
        ):
            return _live_table_meta("explicit_axis", axis_mono=mono)
        return _live_table_meta("flash_only")

    if candidate.model is None:
        return _live_table_meta("flash_only")

    scalar_meta = _classify_scalar_or_limiter(candidate, ctx)
    if scalar_meta is not None:
        return scalar_meta

    return _classify_ram_overlay_table(candidate, candidate.model, ctx)


def _annotate_live_tuning(tables: list[dict[str, Any]], ctx: dict[str, Any]) -> None:
    """Finalize axis and mirrored-table live_tuning metadata after mirror folding."""
    windows = ctx["allowed_windows"]
    excluded = ctx["direct_read_flash_only_addrs"]
    pool_caps = frozenset({"2d_finisher", "explicit_1d", "explicit_axis", "hooked_implicit_1d"})
    for table in tables:
        lt = table.get("live_tuning")
        cap = (lt.get("protocol_meta") or {}).get("capability") if isinstance(lt, dict) else None
        if cap in pool_caps:
            byte_len = _table_byte_len(table)
            mirrors = table.get("mirrors") or ()
            if mirrors and (
                any(addr in excluded for addr in mirrors)
                or not all(_in_allowed_windows(windows, addr, byte_len) for addr in mirrors)
            ):
                table["live_tuning"] = _live_table_meta("flash_only")
                cap = None
        parent_allows_axis = cap in _PARENT_LIVE_AXIS_CAPS
        for axis_key in ("x_axis", "y_axis"):
            axis = table.get(axis_key)
            if axis is not None and axis.get("kind") == "rom":
                axis_copy = dict(axis)
                axis_copy["live_tuning"] = (
                    _classify_live_tuning_axis(axis_copy, ctx)
                    if parent_allows_axis
                    else _live_table_meta("flash_only")
                )
                table[axis_key] = axis_copy
