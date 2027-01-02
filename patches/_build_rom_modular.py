"""VQBH v2 stamping for canonical builds and Layer-0 modular ROM build glue."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from romcore import rom_checksums

from patches import (
    byte_diff,
    launch_control,
    layout_build_spec,
    registry,
    rom_address_profiles,
    runtime_targets,
)
from patches._build_rom_types import (
    BuildError,
    BuildResult,
    Profile,
    SeriesContext,
    _require_stock,
    builtin_profile,
    md5,
    sha256,
)
from patches._layout_build_spec_ms import partition_map_families
from patches.can_telemetry import can_telemetry
from patches.core.layout import AddressRange
from patches.live_tuning import live_tuning
from patches.map_switching import map_switching_cruise_free, map_switching_eeprom
from patches.rotational_idle import rotational_idle
from tools.rom_builder import (
    BuildRequest,
    RomBuilderError,
    allocator,
    build_rom,
    mailbox,
    vqbh,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

_CANONICAL_FEATURE_ORDER: tuple[str, ...] = (
    "map_switching",
    "launch_control",
    "can_telemetry",
    "rotational_idle",
    "live_tuning",
)
_PATCH_PACK_INDEX_PATH = Path(__file__).resolve().parents[1] / "defs" / "patch-pack" / "index.json"
_PACK_VERSION_CACHE: tuple[tuple[int, int] | None, str] = (None, "")


def _default_patch_pack_version() -> str:
    """Return ``pack_version`` from ``defs/patch-pack/index.json`` (or ``""`` if absent)."""
    global _PACK_VERSION_CACHE  # noqa: PLW0603
    if not _PATCH_PACK_INDEX_PATH.is_file():
        return ""
    stat = _PATCH_PACK_INDEX_PATH.stat()
    sig = (stat.st_mtime_ns, stat.st_size)
    cached_sig, cached_ver = _PACK_VERSION_CACHE
    if cached_sig == sig:
        return cached_ver
    doc = json.loads(_PATCH_PACK_INDEX_PATH.read_text(encoding="utf-8"))
    ver = str(doc.get("pack_version") or "").strip()
    _PACK_VERSION_CACHE = (sig, ver)
    return ver


def vqbh_slot_range(profile: rom_address_profiles.AddressProfile) -> AddressRange:
    """Return the fixed 256-byte VQBH anchor slot range for ``profile``."""
    return AddressRange(
        profile.header_anchor_addr,
        profile.header_anchor_addr + vqbh.VQBH_SLOT_SIZE,
        "vqbh_header",
    )


def _coalesce_intervals(
    intervals: Sequence[allocator.AddressInterval],
) -> tuple[allocator.AddressInterval, ...]:
    ordered = sorted(intervals, key=lambda iv: (iv.start, iv.end))
    merged: list[allocator.AddressInterval] = []
    for iv in ordered:
        if merged and iv.start <= merged[-1].end:
            merged[-1] = allocator.AddressInterval(
                merged[-1].start,
                max(merged[-1].end, iv.end),
                merged[-1].label,
            )
        else:
            merged.append(iv)
    return tuple(merged)


def _subtract_interval(
    window: allocator.AddressInterval,
    cut: allocator.AddressInterval,
) -> tuple[allocator.AddressInterval, ...]:
    if cut.end <= window.start or cut.start >= window.end:
        return (window,)
    parts: list[allocator.AddressInterval] = []
    if window.start < cut.start:
        parts.append(allocator.AddressInterval(window.start, cut.start, window.label))
    if cut.end < window.end:
        parts.append(allocator.AddressInterval(cut.end, window.end, window.label))
    return tuple(parts)


def _canonical_active_features(target: runtime_targets.RuntimeTarget) -> tuple[str, ...]:
    skip_can = target.has_standalone_live_tuning
    return tuple(
        fid
        for fid in _CANONICAL_FEATURE_ORDER
        if target.layout_for(fid) is not None and not (skip_can and fid == "can_telemetry")
    )


def _canonical_flash_windows(
    target: runtime_targets.RuntimeTarget,
    addr_profile: rom_address_profiles.AddressProfile,
) -> tuple[allocator.AddressInterval, ...]:
    carved = allocator.carve_intervals(
        addr_profile.free_rom_windows, space="flash", flash_size=addr_profile.rom_size
    )
    anchor_cut = allocator.AddressInterval(
        addr_profile.header_anchor_addr,
        addr_profile.header_anchor_addr + vqbh.VQBH_SLOT_SIZE,
        "vqbh",
    )
    sub_windows: list[allocator.AddressInterval] = []
    for _name, win in carved:
        sub_windows.extend(_subtract_interval(win, anchor_cut))

    active = frozenset(_canonical_active_features(target))
    by_win: dict[int, list[tuple[int, int]]] = {}
    standalone: list[tuple[int, int]] = []
    for desc in registry.FEATURES:
        if desc.key not in active:
            continue
        layout = target.layout_for(desc.key)
        if layout is None:
            continue
        for item in desc.composition_write_ranges(layout):
            if item.key.startswith(("hook.", "did.", "restored.")) or item.key == "mailbox_record":
                continue
            placed = False
            for idx, win in enumerate(sub_windows):
                if win.start <= item.start and item.end <= win.end:
                    by_win.setdefault(idx, []).append((item.start, item.end))
                    placed = True
                    break
            if not placed:
                standalone.append((item.start, item.end))

    intervals = [
        allocator.AddressInterval(
            min(s for s, _ in pts), max(e for _, e in pts), f"flash_win_{idx}"
        )
        for idx, pts in by_win.items()
    ]
    intervals.extend(allocator.AddressInterval(s, e, "flash_ext") for s, e in standalone)
    return _coalesce_intervals(intervals)


def _canonical_ram_windows(
    target: runtime_targets.RuntimeTarget,
) -> tuple[allocator.AddressInterval, ...]:
    active = frozenset(_canonical_active_features(target))
    intervals: list[allocator.AddressInterval] = []
    for desc in registry.FEATURES:
        if desc.key not in active:
            continue
        layout: Any = target.layout_for(desc.key)
        if layout is None:
            continue
        for idx, span in enumerate(desc.active_ram_spans(layout)):
            intervals.append(allocator.AddressInterval(span.start, span.end, f"{desc.key}_{idx}"))
    return _coalesce_intervals(intervals)


def _canonical_sections(
    target: runtime_targets.RuntimeTarget,
    addr_profile: rom_address_profiles.AddressProfile,
) -> tuple[vqbh.SectionEntry, ...]:
    active = frozenset(_canonical_active_features(target))
    sections: list[vqbh.SectionEntry] = [
        vqbh.SectionEntry(sec.section_id, sec.canonical_base, sec.size)
        for sec in partition_map_families(target.map_layout, addr_profile)
    ]
    if target.map_layout.cruise_free is not None:
        cfg = target.map_layout.cruise_free.config
        sections.append(vqbh.SectionEntry("MS_CFG", cfg.start, cfg.size))
    if target.map_layout.eeprom_persistence is not None:
        ee = target.map_layout.eeprom_persistence.config
        sections.append(vqbh.SectionEntry("MS_PE", ee.start, ee.size))
    if "can_telemetry" in active and target.telemetry_layout is not None:
        ct = target.telemetry_layout.configuration
        sections.append(vqbh.SectionEntry("CAN_CFG", ct.start, ct.size))
    if target.launch_control_layout is not None:
        lc = target.launch_control_layout.configuration
        sections.append(vqbh.SectionEntry("LC_CFG", lc.start, lc.size))
    if target.rotational_idle_layout is not None:
        ri = target.rotational_idle_layout.configuration
        sections.append(vqbh.SectionEntry("RI_CFG", ri.start, ri.size))
    if target.live_tuning_layout is not None:
        lt = target.live_tuning_layout.configuration
        sections.append(vqbh.SectionEntry("LT_CFG", lt.start, lt.size))
    return tuple(sections)


def stamp_canonical_vqbh(
    final_data: bytes,
    target: runtime_targets.RuntimeTarget,
    addr_profile: rom_address_profiles.AddressProfile,
    validated_profile: Profile,
    selected_rom: str,
) -> tuple[bytes, bytes, tuple[str, ...]]:
    """Stamp a compact binary VQBH v2 at ``addr_profile.header_anchor_addr`` and re-checksum."""
    active_features = _canonical_active_features(target)
    has_mspe = (
        "map_switching" in active_features and target.map_layout.eeprom_persistence is not None
    )
    features_mask = vqbh.mask_from_features(active_features, has_mspe=has_mspe)

    cs_id = target.checksum_layout.key

    tx_mailbox: int | None = None
    rx_mailbox: int | None = None
    base_can_id = 0
    journal: tuple[vqbh.JournalEntry, ...] = ()

    if "can_telemetry" in active_features and target.telemetry_layout is not None:
        base_can_id = validated_profile.telemetry.can_id
        scan = mailbox.scan_mailbox_table(
            target.stock_image.data,
            addr_profile.hcan1_mailbox_table,
        )
        use_icc_fallback = not scan.table_free_mailboxes
        mb_alloc = mailbox.allocate_mailboxes(
            target.stock_image.data,
            addr_profile.hcan1_mailbox_table,
            base_can_id=base_can_id,
            window_end=base_can_id + 0x0F,
            require_table_tx=not use_icc_fallback,
            allow_off_table_mb31_mb0_fallback=use_icc_fallback,
        )
        tx_mailbox = mb_alloc.tx_mailbox
        rx_mailbox = mb_alloc.rx_mailbox
        if (
            target.telemetry_layout.mailbox_record_address is not None
            and target.telemetry_layout.mailbox_record_stock is not None
        ):
            journal = (
                vqbh.JournalEntry(
                    target.telemetry_layout.mailbox_record_address,
                    target.telemetry_layout.mailbox_record_stock.to_bytes(4, "big"),
                ),
            )
    elif (
        target.live_tuning_layout is not None
        and target.live_tuning_layout.standalone_can
        and target.live_tuning_layout.can is not None
    ):
        tx_mailbox = target.live_tuning_layout.can.tx_mailbox_index
        rx_mailbox = target.live_tuning_layout.can.rx_mailbox_index
        base_can_id = target.live_tuning_layout.can.base_can_id

    lt_pool_base = 0
    lt_pool_size = 0
    if target.live_tuning_layout is not None:
        lt_pool_base = target.live_tuning_layout.ram.pool.start
        lt_pool_size = target.live_tuning_layout.ram.pool.size

    header = vqbh.VqBuildHeader(
        code_layout_id=addr_profile.layout_id,
        checksum_layout_id=cs_id,
        features_mask=features_mask,
        patch_pack_version="1",
        base_xmlid=selected_rom,
        sections=_canonical_sections(target, addr_profile),
        lt_pool_ram_base=lt_pool_base,
        lt_pool_size=lt_pool_size,
        tx_mailbox=tx_mailbox,
        rx_mailbox=rx_mailbox,
        base_can_id=base_can_id,
        flash_windows=_canonical_flash_windows(target, addr_profile),
        ram_windows=_canonical_ram_windows(target),
        write_journal=journal,
        anchor_addr=addr_profile.header_anchor_addr,
    )
    vqbh_bytes = vqbh.encode_vqbh(header)
    if len(vqbh_bytes) > vqbh.VQBH_SLOT_SIZE:
        raise BuildError(
            f"{selected_rom}: encoded VQBH size {len(vqbh_bytes)}B exceeds {vqbh.VQBH_SLOT_SIZE}B"
        )

    anchor = addr_profile.header_anchor_addr
    buf = bytearray(final_data)
    if any(byte != 0xFF for byte in buf[anchor : anchor + len(vqbh_bytes)]):
        raise BuildError(
            f"{selected_rom}: VQBH anchor [{anchor:#08x}..{anchor + len(vqbh_bytes):#08x}) "
            "is not erased before stamping"
        )
    buf[anchor : anchor + len(vqbh_bytes)] = vqbh_bytes
    stamped = bytes(rom_checksums.recalculate(buf, target.checksum_layout))
    if vqbh.parse_vqbh(stamped, anchor) is None:
        raise BuildError(f"{selected_rom}: stamped VQBH failed parse round-trip at {anchor:#08x}")
    return stamped, vqbh_bytes, active_features


def _profile_configs_for_modular(
    validated_profile: Profile,
    requested_features: tuple[str, ...],
    *,
    enable_mspe: bool,
) -> tuple[dict[str, bytes], int | None]:
    active = frozenset(requested_features)
    configs: dict[str, bytes] = {}
    base_can_id: int | None = None
    if "map_switching" in active:
        configs["MS_CFG"] = validated_profile.map_switching.to_bytes()
        if enable_mspe:
            configs["MS_PE"] = validated_profile.map_switching_eeprom.to_bytes()
    if "can_telemetry" in active:
        configs["CAN_CFG"] = validated_profile.telemetry.to_bytes()
        base_can_id = validated_profile.telemetry.can_id
    if "launch_control" in active:
        configs["LC_CFG"] = validated_profile.calibration.to_bytes()
    if "rotational_idle" in active:
        configs["RI_CFG"] = validated_profile.rotational_idle.to_bytes()
    if "live_tuning" in active and validated_profile.live_tuning is not None:
        configs["LT_CFG"] = live_tuning.encode_config(validated_profile.live_tuning)
    return configs, base_can_id


def _slice_unit(data: bytes, placements: dict[str, allocator.PlacedUnit], unit_key: str) -> bytes:
    placed = placements.get(unit_key)
    if placed is None:
        return b""
    return data[placed.start : placed.end]


def _effective_profile_from_built(  # noqa: PLR0913
    explicit_profile: Profile | None,
    context: SeriesContext,
    *,
    ms_cfg_bytes: bytes,
    ms_pe_bytes: bytes,
    can_cfg_bytes: bytes,
    lc_cfg_bytes: bytes,
    ri_cfg_bytes: bytes,
    lt_cfg_bytes: bytes,
) -> Profile:
    if explicit_profile is not None:
        return explicit_profile
    base = builtin_profile(context.key)
    try:
        ms_cfg = (
            map_switching_cruise_free.CruiseFreeConfig.from_bytes(ms_cfg_bytes)
            if ms_cfg_bytes
            else base.map_switching
        )
        ms_pe = (
            map_switching_eeprom.EepromPersistenceConfig.from_bytes(ms_pe_bytes)
            if ms_pe_bytes
            else base.map_switching_eeprom
        )
        can_cfg = (
            can_telemetry.Configuration.from_bytes(can_cfg_bytes)
            if can_cfg_bytes
            else base.telemetry
        )
        lc_cal = (
            launch_control.Calibration.from_bytes(lc_cfg_bytes)
            if lc_cfg_bytes
            else base.calibration
        )
        ri_cal = (
            rotational_idle.Calibration.from_bytes(ri_cfg_bytes)
            if ri_cfg_bytes
            else base.rotational_idle
        )
        lt_cfg = live_tuning.decode_config(lt_cfg_bytes) if lt_cfg_bytes else base.live_tuning
    except ValueError as error:
        raise BuildError(f"preserved runtime configuration is invalid: {error}") from error
    if ms_cfg_bytes and not ms_cfg.is_valid():
        raise BuildError("preserved MS_CFG record is invalid")
    if ms_pe_bytes and not ms_pe.is_valid():
        raise BuildError("preserved MS_PE record is invalid")
    if can_cfg_bytes and not can_cfg.is_valid():
        raise BuildError("preserved CAN_CFG record is invalid")
    if lc_cfg_bytes and not lc_cal.is_valid():
        raise BuildError("preserved LC_CFG record is invalid")
    if ri_cfg_bytes and not ri_cal.is_valid():
        raise BuildError("preserved RI_CFG record is invalid")
    return Profile(
        name=base.name,
        rom=base.rom,
        calibration=lc_cal,
        telemetry=can_cfg,
        source=base.source,
        sha256=base.sha256,
        map_switching=ms_cfg,
        map_switching_eeprom=ms_pe,
        rotational_idle=ri_cal,
        live_tuning=lt_cfg,
    )


def build_modular_image(  # noqa: PLR0913
    source: bytes,
    *,
    selected_rom: str,
    detection: str,
    context: SeriesContext,
    target: runtime_targets.RuntimeTarget,
    addr_profile: rom_address_profiles.AddressProfile,
    profile: Profile | None,
    validated_profile: Profile | None,
    source_name: str,
    features: Sequence[str] | None,
    enable_mspe: bool,
    allow_tail_windows: bool,
    preserve_existing: bool,
    existing_vqbh: vqbh.VqBuildHeader | None,
) -> BuildResult:
    """Build or stocklessly rebuild a ROM via Layer-0 ``tools.rom_builder.build_rom``."""
    if existing_vqbh is None:
        source_checksums = _require_stock(source, source_name, target).stored
    else:
        source_checksums = rom_checksums.stored_values(source, target.checksum_layout)

    if features is not None:
        requested_features = tuple(features)
        effective_mspe = enable_mspe
    elif existing_vqbh is not None:
        requested_features = existing_vqbh.features
        effective_mspe = enable_mspe and existing_vqbh.has_mspe
    else:
        requested_features = _canonical_active_features(target)
        effective_mspe = enable_mspe

    configs: dict[str, bytes] = {}
    base_can_id: int | None = None
    if profile is not None and validated_profile is not None:
        configs, base_can_id = _profile_configs_for_modular(
            validated_profile, requested_features, enable_mspe=effective_mspe
        )

    spec = layout_build_spec.build_layout_spec(selected_rom)
    bundle = layout_build_spec.load_default_bundle()
    request = BuildRequest(
        features=requested_features,
        enable_mspe=effective_mspe,
        allow_tail_windows=allow_tail_windows,
        preserve_existing=preserve_existing,
        configs=configs,
        base_can_id=base_can_id,
        patch_pack_version=_default_patch_pack_version(),
        base_xmlid=selected_rom,
    )

    def _recalc(data: bytes, _cs_id: str) -> bytes:
        return bytes(rom_checksums.recalculate(data, target.checksum_layout))

    try:
        built = build_rom(source, spec, bundle, request, checksum_recalculator=_recalc)
        output_verification = rom_checksums.require_valid(
            built.data, target.checksum_layout, f"modular {selected_rom} output"
        )
    except (RomBuilderError, rom_checksums.ChecksumError, ValueError) as error:
        raise BuildError(str(error)) from error

    placements = dict(built.plan.flash_plan.placements)
    ms_cfg_bytes = _slice_unit(built.data, placements, "ms_cfg")
    ms_pe_bytes = _slice_unit(built.data, placements, "ms_pe")
    can_cfg_bytes = _slice_unit(built.data, placements, "can_cfg")
    lc_cfg_bytes = _slice_unit(built.data, placements, "lc_cfg")
    lc_eff_bytes = _slice_unit(built.data, placements, "lc_eff")
    ri_cfg_bytes = _slice_unit(built.data, placements, "ri_cfg")
    lt_cfg_bytes = _slice_unit(built.data, placements, "lt_cfg")
    mb_record = (
        built.plan.mailbox_record_write[1] if built.plan.mailbox_record_write is not None else b""
    )

    effective_profile = _effective_profile_from_built(
        validated_profile if profile is not None else None,
        context,
        ms_cfg_bytes=ms_cfg_bytes,
        ms_pe_bytes=ms_pe_bytes,
        can_cfg_bytes=can_cfg_bytes,
        lc_cfg_bytes=lc_cfg_bytes,
        ri_cfg_bytes=ri_cfg_bytes,
        lt_cfg_bytes=lt_cfg_bytes,
    )

    checksum_offsets = set(rom_checksums.checksum_byte_offsets(target.checksum_layout))
    changed = byte_diff.diff_offsets(source, built.data)
    out_sha = sha256(built.data)

    return BuildResult(
        data=built.data,
        rom=selected_rom,
        series=context.key,
        detection=detection,
        profile=effective_profile,
        configuration=lc_cfg_bytes,
        telemetry_configuration=can_cfg_bytes,
        telemetry_mailbox_record=mb_record,
        source_sha256=sha256(source),
        map_stage_sha256=out_sha if "map_switching" in built.plan.features else "",
        rolling_stage_sha256=out_sha if "launch_control" in built.plan.features else "",
        output_sha256=out_sha,
        output_md5=md5(built.data),
        source_checksums=source_checksums,
        output_checksums=output_verification.stored,
        retained_checksum_calculations=tuple(
            (field, getattr(output_verification.calculated, field))
            for field in output_verification.retained
            if getattr(output_verification.stored, field)
            != getattr(output_verification.calculated, field)
        ),
        changed_bytes=len(changed),
        permitted_write_bytes=len(changed | checksum_offsets),
        checksum_changed_bytes=len(changed & checksum_offsets),
        map_instruction_count=0,
        rolling_instruction_count=0,
        rolling_code_entry_count=0,
        telemetry_instruction_count=0,
        telemetry_code_entry_count=0,
        diagnostic_count=0,
        rolling_efficiency=lc_eff_bytes,
        map_switching_configuration=ms_cfg_bytes,
        map_switching_eeprom_configuration=ms_pe_bytes,
        telemetry_stage_sha256=out_sha if "can_telemetry" in built.plan.features else "",
        rotational_idle_configuration=ri_cfg_bytes,
        rotational_idle_stage_sha256=out_sha if "rotational_idle" in built.plan.features else "",
        live_tuning_configuration=lt_cfg_bytes,
        features=built.plan.features,
        header_anchor_addr=addr_profile.header_anchor_addr,
        vqbh_bytes=built.header_bytes,
        rolled_back=built.rolled_back,
        preserved_sections=built.preserved_sections,
    )
