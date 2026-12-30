"""Project and validate production runtime layouts for registered ROMs.

The canonical SH-2E sources and layouts remain in JK08A coordinates. Exact
address profiles provide every nonuniform stock binding, while the Layer-0
SH-2E relocator (``tools.rom_builder``) materializes target machine-code
payloads directly from committed archetype ELF templates (``archetype-templates.json``)
and per-target symbol bindings from ``patches/target_symbols.py``.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import replace
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from romcore import rom as romkit
from romcore import rom_checksums, rom_homology

from patches import (
    archetypes,
    can_telemetry,
    launch_control,
    live_tuning,
    map_switching,
    registry,
    rom_address_profiles,
    rotational_idle,
    runtime_bindings,
    target_symbols,
)
from patches._runtime_targets_project_map import _project_map
from patches._runtime_targets_render import (
    _render_relocated_telemetry_tables,
    encode_relocated_telemetry_tables,
    resolve_patch_source,
)
from patches._runtime_targets_types import (
    ASCD_STATE,
    BIT_MOVE_TABLE_OFFSET,
    CAN_DYNAMIC_WINDOW_START,
    CANONICAL_ASCD_MAIN_MASK,
    DEFAULT_TEMPLATES,
    EXACT_FAMILY,
    EXACT_ROMS,
    IGNITION_STATE_ADAPTER_SOURCE,
    IGNITION_STATE_FAMILY_NAMES,
    IGNITION_STATE_TEMPLATE_LAYOUT,
    IGNITION_STATE_TEMPLATE_LOOKUP,
    INTAKE_CVTC_TARGET_NAME,
    RELOCATED_8MFK_FAMILY,
    RELOCATED_8MFK_ROMS,
    RELOCATED_ROMS,
    SH7058_JK78C_FAMILY,
    SH7058_JK78C_ROMS,
    SH7059_1EK7A_FAMILY,
    SH7059_1EK7A_ROMS,
    SH7059_1ME3B_FAMILY,
    SH7059_1ME3B_ROMS,
    SH7059_1ND_FAMILY,
    SH7059_1ND_ROMS,
    SH7059_CAN_DYNAMIC_WINDOW_START,
    SUPPORTED_ROMS,
    VQ37_MAP_VARIANTS,
    VQ37_RUNTIME_ROMS,
    ZERO_SHA256,
    BitMove,
    RuntimeTarget,
    RuntimeTargetError,
    _sha256,
    ascd_main_mask,
    bit_moves,
    canonical_symbols,
    field_bits,
    ignition_state_template,
    load_template_bundle,
    map_hook_keys,
)
from patches._runtime_targets_types import (
    template_source_sha256 as _template_source_sha256_path,
)
from patches._runtime_targets_validate import (
    _aligned_literal_sites,
    _project_can,
    _validate_ignition_state_pool,
    _validate_projected_bindings,
    _validate_state_dispatch_coordinator,
    _validate_vq37_ignition_halves,
)
from patches.can_telemetry import can_telemetry_assembly
from patches.map_switching import map_switching_assembly
from tools import rom_builder

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from patches.core import layout as core_layout

ROOT = Path(__file__).resolve().parents[1]

render_relocated_telemetry_tables = _render_relocated_telemetry_tables
project_can_layout = _project_can

__all__ = [
    "ASCD_STATE",
    "BIT_MOVE_TABLE_OFFSET",
    "CANONICAL_ASCD_MAIN_MASK",
    "CAN_DYNAMIC_WINDOW_START",
    "DEFAULT_TEMPLATES",
    "EXACT_FAMILY",
    "EXACT_ROMS",
    "IGNITION_STATE_ADAPTER_SOURCE",
    "IGNITION_STATE_FAMILY_NAMES",
    "IGNITION_STATE_TEMPLATE_LAYOUT",
    "IGNITION_STATE_TEMPLATE_LOOKUP",
    "INTAKE_CVTC_TARGET_NAME",
    "RELOCATED_8MFK_FAMILY",
    "RELOCATED_8MFK_ROMS",
    "RELOCATED_ROMS",
    "ROOT",
    "SH7058_JK78C_FAMILY",
    "SH7058_JK78C_ROMS",
    "SH7059_1EK7A_FAMILY",
    "SH7059_1EK7A_ROMS",
    "SH7059_1ME3B_FAMILY",
    "SH7059_1ME3B_ROMS",
    "SH7059_1ND_FAMILY",
    "SH7059_1ND_ROMS",
    "SH7059_CAN_DYNAMIC_WINDOW_START",
    "SUPPORTED_ROMS",
    "VQ37_MAP_VARIANTS",
    "VQ37_RUNTIME_ROMS",
    "ZERO_SHA256",
    "BitMove",
    "RuntimeTarget",
    "RuntimeTargetError",
    "_aligned_literal_sites",
    "_validate_ignition_state_pool",
    "_validate_state_dispatch_coordinator",
    "_validate_vq37_ignition_halves",
    "ascd_main_mask",
    "bit_moves",
    "canonical_symbols",
    "encode_relocated_telemetry_tables",
    "field_bits",
    "ignition_state_template",
    "load_runtime_target",
    "load_template_bundle",
    "main",
    "map_hook_keys",
    "project_can_layout",
    "project_relocated_target",
    "relocate_unit_payloads",
    "render_relocated_telemetry_tables",
    "resolve_patch_source",
    "runtime_bindings",
    "template_source_sha256",
    "validate_all_relocated_targets",
    "validate_relocated_target",
    "validate_template_bundle_freshness",
]


def template_source_sha256(source_name: str, *, feature_key: str | None = None) -> str:
    """Return the canonical source+header SHA-256 for one archetype ``.s`` file."""
    path = resolve_patch_source(source_name, feature_key=feature_key)
    return _template_source_sha256_path(source_name, source_path=path)


def relocate_unit_payloads(
    units: Sequence[core_layout.AssemblyUnit],
    *,
    symbols: Mapping[str, int],
    bundle: rom_builder.TemplateBundle,
    profile: rom_address_profiles.AddressProfile | None = None,
) -> dict[str, bytes]:
    """Relocate all assembly units in ``units`` using the Layer-0 SH-2E engine."""
    blobs: dict[str, bytes] = {}
    for unit in units:
        if unit.key == "tables" and profile is not None:
            blobs[unit.key] = encode_relocated_telemetry_tables(
                profile, unit.span.size, fill=unit.fill
            )
            continue
        try:
            tmpl = bundle.select(unit.source, symbols)
            blobs[unit.key] = rom_builder.relocate_template(
                tmpl,
                base_address=unit.span.start,
                span_size=unit.span.size,
                symbols=symbols,
            )
        except rom_builder.RomBuilderError as error:
            raise RuntimeTargetError(f"{unit.key} ({unit.source}): {error}") from error
    return blobs


def _bind_unit_digests(
    units: tuple[core_layout.AssemblyUnit, ...],
    payloads: Mapping[str, bytes],
) -> tuple[core_layout.AssemblyUnit, ...]:
    return tuple(replace(unit, expected_sha256=_sha256(payloads[unit.key])) for unit in units)


def project_relocated_target(
    rom: str,
    *,
    bundle: rom_builder.TemplateBundle | None = None,
    template_path: Path | str = DEFAULT_TEMPLATES,
) -> RuntimeTarget:
    rom = str(rom).upper()
    if rom not in RELOCATED_ROMS:
        raise RuntimeTargetError(f"no relocated runtime target for {rom}")
    active_bundle = load_template_bundle(template_path) if bundle is None else bundle
    profile = rom_address_profiles.profile_for_rom(rom)
    images = rom_homology.load_images()
    stock = images[rom]
    rom_address_profiles.validate_stock_profile(profile, stock.data)
    stock_sha256 = _sha256(stock.data)
    symbols = target_symbols.symbols_for_profile(profile)

    raw_map_layout = _project_map(profile, stock_sha256, None)
    map_payloads = relocate_unit_payloads(
        raw_map_layout.assembly_units,
        symbols=symbols,
        bundle=active_bundle,
    )
    map_layout = replace(
        raw_map_layout,
        assembly_units=_bind_unit_digests(raw_map_layout.assembly_units, map_payloads),
    )

    # A relocated target carries no Launch Control stage, and telemetry
    # composes on the map stage only when capabilities.can_telemetry is True.
    if registry.feature("can_telemetry").supports_rom(rom, profile=profile):
        raw_can_layout = _project_can(profile, stock_sha256)
        telemetry_payloads = relocate_unit_payloads(
            raw_can_layout.assembly_units,
            symbols=symbols,
            bundle=active_bundle,
            profile=profile,
        )
        telemetry_layout: can_telemetry.Layout | None = replace(
            raw_can_layout,
            assembly_units=_bind_unit_digests(raw_can_layout.assembly_units, telemetry_payloads),
        )
    else:
        telemetry_layout = None
        telemetry_payloads = {}

    lt_feature = registry.feature("live_tuning")
    lt_layout: live_tuning.Layout | None = None
    lt_payloads: dict[str, bytes] | None = None
    if lt_feature.supports_rom(rom, profile=profile):
        loaded_lt = lt_feature.load_layout(rom)
        if not isinstance(loaded_lt, live_tuning.Layout):
            raise RuntimeTargetError(f"{rom}: unexpected live_tuning layout type")
        lt_layout = loaded_lt
        lt_payloads = lt_feature.load_payloads(lt_layout)

    return RuntimeTarget(
        rom=rom,
        family=profile.family,
        stock_image=romkit.Image(rom, str(stock.path), stock.data),
        checksum_layout=rom_checksums.layout_for_rom(rom, for_build=True),
        map_layout=map_layout,
        launch_control_layout=None,
        telemetry_layout=telemetry_layout,
        map_payloads=map_payloads,
        launch_control_payloads={},
        telemetry_payloads=telemetry_payloads,
        live_tuning_layout=lt_layout,
        live_tuning_payloads=lt_payloads,
    )


@cache
def load_runtime_target(rom: str, template_path: Path | str = DEFAULT_TEMPLATES) -> RuntimeTarget:
    rom = str(rom).upper()
    if rom in EXACT_ROMS:
        images = rom_homology.load_images()
        layouts = {desc.key: desc.load_layout(rom) for desc in registry.FEATURES}
        payloads = {desc.key: desc.load_payloads(layouts[desc.key]) for desc in registry.FEATURES}
        map_layout = layouts["map_switching"]
        lc_layout = layouts["launch_control"]
        ct_layout = layouts["can_telemetry"]
        ri_layout = layouts["rotational_idle"]
        lt_layout = layouts["live_tuning"]
        if (
            not isinstance(map_layout, map_switching.Layout)
            or not isinstance(lc_layout, launch_control.Layout)
            or not isinstance(ct_layout, can_telemetry.Layout)
            or not isinstance(ri_layout, rotational_idle.Layout)
            or not isinstance(lt_layout, live_tuning.Layout)
        ):
            raise RuntimeTargetError(f"{rom}: unexpected layout type returned by feature registry")
        stock = images[rom]
        return RuntimeTarget(
            rom=rom,
            family=EXACT_FAMILY,
            stock_image=romkit.Image(rom, str(stock.path), stock.data),
            checksum_layout=rom_checksums.layout_for_rom(rom),
            map_layout=map_layout,
            launch_control_layout=lc_layout,
            telemetry_layout=ct_layout,
            map_payloads=payloads["map_switching"],
            launch_control_payloads=payloads["launch_control"],
            telemetry_payloads=payloads["can_telemetry"],
            rotational_idle_layout=ri_layout,
            rotational_idle_payloads=payloads["rotational_idle"],
            live_tuning_layout=lt_layout,
            live_tuning_payloads=payloads["live_tuning"],
        )
    if rom in RELOCATED_ROMS:
        return project_relocated_target(rom, template_path=Path(template_path))
    raise RuntimeTargetError(
        f"unsupported runtime target {rom!r}; supported ROMs: {', '.join(SUPPORTED_ROMS)}"
    )


def validate_template_bundle_freshness(
    bundle: rom_builder.TemplateBundle,
) -> None:
    """Verify every template matches the tracked .s source digest and canonical 7MFK payloads."""
    expected_ids = {
        archetypes.archetype_template_id(spec, dict(variant))
        for spec in archetypes.ARCHETYPE_SPECS
        for variant in spec.flag_variants
    }
    actual_ids = {item.template_id for item in bundle.templates}
    if actual_ids != expected_ids:
        raise RuntimeTargetError(
            "archetype template set differs from ARCHETYPE_SPECS; "
            f"missing={sorted(expected_ids - actual_ids)}; "
            f"extra={sorted(actual_ids - expected_ids)}"
        )
    for tmpl in bundle.templates:
        expected_sha = template_source_sha256(tmpl.source, feature_key=tmpl.feature)
        if tmpl.source_sha256 != expected_sha:
            raise RuntimeTargetError(
                f"archetype template {tmpl.template_id} is stale for {tmpl.source}: "
                f"template has {tmpl.source_sha256}, source has {expected_sha}; "
                "regenerate with make runtime-targets-generate"
            )
    # Cross-check canonical 7MFK payloads directly against Python relocation.
    symbols_7mfk = target_symbols.symbols_for_rom("JK08A")
    ms_layout = map_switching.load_layout()
    ms_tracked = map_switching.load_payloads(ms_layout)
    ms_relocated = relocate_unit_payloads(
        ms_layout.assembly_units, symbols=symbols_7mfk, bundle=bundle
    )
    for key, tracked in ms_tracked.items():
        if ms_relocated[key] != tracked:
            raise RuntimeTargetError(
                f"7mfk map_switching.{key}: relocated archetype bytes differ from tracked payload"
            )
    can_layout = can_telemetry.load_layout()
    can_tracked = can_telemetry.load_payloads(can_layout)
    can_symbolic = tuple(unit for unit in can_layout.assembly_units if unit.key != "tables")
    can_relocated = relocate_unit_payloads(can_symbolic, symbols=symbols_7mfk, bundle=bundle)
    for unit in can_symbolic:
        if can_relocated[unit.key] != can_tracked[unit.key]:
            raise RuntimeTargetError(
                f"7mfk can_telemetry.{unit.key}: relocated archetype bytes differ from tracked"
            )


def validate_relocated_target(target: RuntimeTarget) -> RuntimeTarget:
    """Validate one projected target through structure, instruction semantics, and composition."""
    _validate_projected_bindings(target)
    map_feat = registry.feature("map_switching")
    lc_feat = registry.feature("launch_control")
    can_feat = registry.feature("can_telemetry")
    for feat in (map_feat, lc_feat, can_feat):
        layout = target.layout_for(feat.key)
        if layout is not None:
            feat.validate_structure(layout)
    map_parsed = map_feat.validate_assembly(target.map_layout)
    if target.launch_control_layout is not None:
        lc_feat.validate_assembly(target.launch_control_layout)
    telemetry_parsed = (
        can_feat.validate_assembly(target.telemetry_layout)
        if target.telemetry_layout is not None
        else None
    )
    map_switching_assembly.validate_instruction_semantics(
        target.map_layout, map_parsed, target.map_payloads
    )
    if target.telemetry_layout is not None and telemetry_parsed is not None:
        can_telemetry_assembly.validate_instruction_semantics(
            target.telemetry_layout,
            telemetry_parsed,
            target.telemetry_payloads,
        )
    map_result = map_feat.compose(
        layout=target.map_layout,
        image=target.stock_image,
        blobs=target.map_payloads,
    )
    launch_result = (
        lc_feat.compose(
            layout=target.launch_control_layout,
            base=map_result.data,
            blobs=target.launch_control_payloads,
        )
        if target.launch_control_layout is not None
        else None
    )
    telemetry_base = launch_result.data if launch_result is not None else map_result.data
    if target.telemetry_layout is not None:
        can_feat.compose(
            layout=replace(
                target.telemetry_layout,
                base_composition_sha256=(
                    launch_result.sha256 if launch_result is not None else map_result.sha256
                ),
            ),
            base=telemetry_base,
            blobs=target.telemetry_payloads,
        )
    return target


def validate_all_relocated_targets(
    path: Path | str = DEFAULT_TEMPLATES,
) -> dict[str, RuntimeTarget]:
    """Validate archetype templates and all registered relocated target layouts and payloads."""
    bundle = load_template_bundle(Path(path))
    validate_template_bundle_freshness(bundle)
    profiles = rom_address_profiles.validate_all_stock_profiles()
    if set(profiles) != set(RELOCATED_ROMS):
        raise RuntimeTargetError("relocated address-profile set differs")
    return {
        rom: validate_relocated_target(project_relocated_target(rom, bundle=bundle))
        for rom in RELOCATED_ROMS
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--templates", type=Path, default=DEFAULT_TEMPLATES)
    args = parser.parse_args(argv)
    if not args.check:
        parser.error("--check is required")
    try:
        targets = validate_all_relocated_targets(args.templates)
    except (OSError, ValueError, RuntimeTargetError) as error:
        print(f"status=FAIL reason={error}", file=sys.stderr)
        return 1
    instructions = sum(
        target.map_layout.assembled_instruction_count
        + (
            0
            if target.launch_control_layout is None
            else target.launch_control_layout.assembled_instruction_count
        )
        + (
            0
            if target.telemetry_layout is None
            else target.telemetry_layout.assembled_instruction_count
        )
        for target in targets.values()
    )
    print(
        f"status=PASS targets={len(targets)} "
        f"map_families={sum(len(x.map_layout.families) for x in targets.values())} "
        f"instructions={instructions}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
