"""Load and verify layout-first stock-address profiles for all registered runtimes.

The registry has no implicit ROM selection. Each ``[layout.<layout_id>]`` entry
declares its canonical ROM, member ROMs, orthogonal archetype attributes,
HCAN1 mailbox table geometry, and explicit stock anchors.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from dataclasses import replace
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from romcore import layout_model, rom_homology

from patches._rom_address_profiles_parse import _parse_profile, _require_table
from patches._rom_address_profiles_schema import (
    CAN_COMPLETION_VARIANTS,
    CAN_HOOK_KEYS,
    CAN_SYMBOL_KEYS_BY_VARIANT,
    CAN_SYMBOL_KEYS_COMMON,
    CAN_SYMBOL_KEYS_DUAL_CVTC,
    CAN_SYMBOL_KEYS_INLINE_MB28,
    CAPABILITY_KEYS,
    CRUISE_FREE_PROFILE_KEYS,
    CVTC_MODELS,
    DEFAULT_REGISTRY,
    DUAL_CVTC_MAP_FAMILY_KEYS,
    DUAL_CVTC_MAP_HOOK_KEYS,
    DUAL_CVTC_MAP_SYMBOL_KEYS,
    EEPROM_PERSISTENCE_PROFILE_KEYS,
    EVIDENCE_KEYS,
    EXTRA_CVTC_ADAPTER_CANONICAL,
    EXTRA_STORAGE_KEYS,
    GATED_IGNITION_MAP_VARIANTS,
    HCAN1_MAILBOX_TABLE_KEYS,
    IGNITION_COORDINATORS,
    IGNITION_STATE_ADAPTER_BYTES,
    IGNITION_STATE_ADAPTER_CANONICAL,
    IGNITION_STATE_FAMILY_BYTES,
    IGNITION_STATE_FAMILY_KEYS,
    IGNITION_STATE_FAMILY_STORAGE_KEYS,
    IGNITION_STATE_MAP_VARIANTS,
    IGNITION_STATE_STORAGE_KEYS,
    INTERP_MODELS,
    MAP_FAMILY_KEYS_BY_VARIANT,
    MAP_HOOK_KEYS_BY_VARIANT,
    MAP_SYMBOL_KEYS_BY_VARIANT,
    MCU_VALUES,
    PACKAGE3_MAP_HOOK_KEYS,
    PACKAGE3_MAP_SYMBOL_KEYS,
    PROFILE_BASE_FIELDS,
    ROLLING_DIAGNOSTIC_KEYS,
    ROLLING_HOOK_KEYS,
    ROLLING_HOOK_KEYS_BY_VARIANT,
    ROLLING_SYMBOL_KEYS,
    ROLLING_SYMBOL_KEYS_BY_VARIANT,
    SINGLE_CVTC_MAP_FAMILY_KEYS,
    SINGLE_CVTC_MAP_HOOK_KEYS,
    SINGLE_CVTC_MAP_SYMBOL_KEYS,
    SINGLE_CVTC_ROLLING_DIAGNOSTIC_KEYS,
    SINGLE_CVTC_ROLLING_HOOK_KEYS,
    TELEMETRY_COMPLETIONS,
    UNREFERENCED_ROUTINE_KEYS,
    VQ37_1ND_MAP_FAMILY_KEYS,
    VQ37_1ND_MAP_HOOK_KEYS,
    VQ37_COMMON_MAP_HOOK_KEYS,
    VQ37_FUSED_MAP_HOOK_KEYS,
    VQ37_FUSED_MAP_SYMBOL_KEYS,
    VQ37_JK78_MAP_HOOK_KEYS,
    VQ37_MAP_FAMILY_KEYS,
    VQ37_MAP_SYMBOL_KEYS,
    VQ37_MAP_VARIANTS,
    VQ37_ROLLING_HOOK_KEYS,
    VQ37_ROLLING_SYMBOL_KEYS,
    AddressProfile,
    AddressProfileError,
    AddressRange,
    Capabilities,
    CruiseFreeProfile,
    DiagnosticBinding,
    EepromPersistenceProfile,
    ExtraCvtcStorage,
    FamilyStorage,
    HookBinding,
    IgnitionStateStorage,
    expected_can_symbol_keys,
    expected_map_family_keys,
    expected_map_hook_keys,
    expected_map_symbol_keys,
    expected_rolling_diagnostic_keys,
    expected_rolling_hook_keys,
    expected_rolling_symbol_keys,
)
from patches._rom_address_profiles_stock import (
    COHERENT_SNAPSHOT_CALL_OFFSET_MAX,
    COHERENT_SNAPSHOT_CALL_OFFSET_MIN,
    COHERENT_SNAPSHOT_PROLOGUE_BYTES,
    COHERENT_SNAPSHOT_SHC_SEQUENCE,
    validate_coherent_snapshot_callsite,
    validate_coherent_snapshot_target,
    validate_stock_profile,
)
from patches.can_telemetry import can_telemetry_layout, can_telemetry_profile
from patches.map_switching import map_switching_layout

if TYPE_CHECKING:
    from collections.abc import Sequence

ROOT = Path(__file__).resolve().parents[1]

__all__ = [
    "CAN_COMPLETION_VARIANTS",
    "CAN_HOOK_KEYS",
    "CAN_SYMBOL_KEYS_BY_VARIANT",
    "CAN_SYMBOL_KEYS_COMMON",
    "CAN_SYMBOL_KEYS_DUAL_CVTC",
    "CAN_SYMBOL_KEYS_INLINE_MB28",
    "CAPABILITY_KEYS",
    "COHERENT_SNAPSHOT_CALL_OFFSET_MAX",
    "COHERENT_SNAPSHOT_CALL_OFFSET_MIN",
    "COHERENT_SNAPSHOT_PROLOGUE_BYTES",
    "COHERENT_SNAPSHOT_SHC_SEQUENCE",
    "CRUISE_FREE_PROFILE_KEYS",
    "CVTC_MODELS",
    "DEFAULT_REGISTRY",
    "DUAL_CVTC_MAP_FAMILY_KEYS",
    "DUAL_CVTC_MAP_HOOK_KEYS",
    "DUAL_CVTC_MAP_SYMBOL_KEYS",
    "EEPROM_PERSISTENCE_PROFILE_KEYS",
    "EVIDENCE_KEYS",
    "EXTRA_CVTC_ADAPTER_CANONICAL",
    "EXTRA_STORAGE_KEYS",
    "GATED_IGNITION_MAP_VARIANTS",
    "HCAN1_MAILBOX_TABLE_KEYS",
    "IGNITION_COORDINATORS",
    "IGNITION_STATE_ADAPTER_BYTES",
    "IGNITION_STATE_ADAPTER_CANONICAL",
    "IGNITION_STATE_FAMILY_BYTES",
    "IGNITION_STATE_FAMILY_KEYS",
    "IGNITION_STATE_FAMILY_STORAGE_KEYS",
    "IGNITION_STATE_MAP_VARIANTS",
    "IGNITION_STATE_STORAGE_KEYS",
    "INTERP_MODELS",
    "MAP_FAMILY_KEYS_BY_VARIANT",
    "MAP_HOOK_KEYS_BY_VARIANT",
    "MAP_SYMBOL_KEYS_BY_VARIANT",
    "MCU_VALUES",
    "PACKAGE3_MAP_HOOK_KEYS",
    "PACKAGE3_MAP_SYMBOL_KEYS",
    "PROFILE_BASE_FIELDS",
    "ROLLING_DIAGNOSTIC_KEYS",
    "ROLLING_HOOK_KEYS",
    "ROLLING_HOOK_KEYS_BY_VARIANT",
    "ROLLING_SYMBOL_KEYS",
    "ROLLING_SYMBOL_KEYS_BY_VARIANT",
    "ROOT",
    "SINGLE_CVTC_MAP_FAMILY_KEYS",
    "SINGLE_CVTC_MAP_HOOK_KEYS",
    "SINGLE_CVTC_MAP_SYMBOL_KEYS",
    "SINGLE_CVTC_ROLLING_DIAGNOSTIC_KEYS",
    "SINGLE_CVTC_ROLLING_HOOK_KEYS",
    "TELEMETRY_COMPLETIONS",
    "UNREFERENCED_ROUTINE_KEYS",
    "VQ37_1ND_MAP_FAMILY_KEYS",
    "VQ37_1ND_MAP_HOOK_KEYS",
    "VQ37_COMMON_MAP_HOOK_KEYS",
    "VQ37_FUSED_MAP_HOOK_KEYS",
    "VQ37_FUSED_MAP_SYMBOL_KEYS",
    "VQ37_JK78_MAP_HOOK_KEYS",
    "VQ37_MAP_FAMILY_KEYS",
    "VQ37_MAP_SYMBOL_KEYS",
    "VQ37_MAP_VARIANTS",
    "VQ37_ROLLING_HOOK_KEYS",
    "VQ37_ROLLING_SYMBOL_KEYS",
    "AddressProfile",
    "AddressProfileError",
    "AddressRange",
    "Capabilities",
    "CruiseFreeProfile",
    "DiagnosticBinding",
    "EepromPersistenceProfile",
    "ExtraCvtcStorage",
    "FamilyStorage",
    "HookBinding",
    "IgnitionStateStorage",
    "can_telemetry_layout",
    "can_telemetry_profile",
    "expected_can_symbol_keys",
    "expected_map_family_keys",
    "expected_map_hook_keys",
    "expected_map_symbol_keys",
    "expected_rolling_diagnostic_keys",
    "expected_rolling_hook_keys",
    "expected_rolling_symbol_keys",
    "layout_id_for_rom",
    "load_layout_registry",
    "load_registry",
    "main",
    "map_switching_layout",
    "parse_layout_registry",
    "parse_registry",
    "profile_for_layout",
    "profile_for_rom",
    "rom_homology",
    "validate_all_stock_profiles",
    "validate_coherent_snapshot_callsite",
    "validate_coherent_snapshot_target",
    "validate_stock_profile",
]


def parse_layout_registry(document: object, source: str) -> dict[str, AddressProfile]:
    """Parse a schema-4 ``[layout.<layout_id>]`` registry without file caching."""
    root = _require_table(document, {"schema_version", "layout"}, source)
    if root["schema_version"] != 4:
        raise AddressProfileError(f"{source}: unsupported schema_version")
    rows = root["layout"]
    if not isinstance(rows, dict) or not rows:
        raise AddressProfileError(f"{source}: no layout profiles")
    layouts: dict[str, AddressProfile] = {}
    seen_roms: dict[str, str] = {}
    for layout_id, row in sorted(rows.items()):
        if not isinstance(layout_id, str) or not layout_id.strip():
            raise AddressProfileError(f"{source}: invalid layout identifier {layout_id!r}")
        context = f"{source} [layout.{layout_id}]"
        profile = _parse_profile(layout_id, row, context)
        for rom in profile.roms:
            previous = seen_roms.get(rom)
            if previous is not None:
                raise AddressProfileError(
                    f"{source}: ROM {rom!r} is declared in both layout {previous!r} "
                    f"and layout {layout_id!r}"
                )
            seen_roms[rom] = layout_id
        layouts[layout_id] = profile
    return layouts


def _expand_by_rom(layouts: dict[str, AddressProfile]) -> dict[str, AddressProfile]:
    profiles: dict[str, AddressProfile] = {}
    for layout_profile in layouts.values():
        for rom in layout_profile.roms:
            profiles[rom] = (
                layout_profile if rom == layout_profile.rom else replace(layout_profile, rom=rom)
            )
    return profiles


def parse_registry(document: object, source: str) -> dict[str, AddressProfile]:
    """Parse a schema-4 layout registry and index every member ROM explicitly."""
    return _expand_by_rom(parse_layout_registry(document, source))


@cache
def _load_layout_registry_cached(resolved: Path) -> dict[str, AddressProfile]:
    try:
        with resolved.open("rb") as source:
            document = tomllib.load(source)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise AddressProfileError(
            f"address profile registry cannot be loaded: {resolved}: {error}"
        ) from error
    return parse_layout_registry(document, str(resolved))


def load_layout_registry(path: Path | str = DEFAULT_REGISTRY) -> dict[str, AddressProfile]:
    """Load all layout profiles keyed by ``layout_id``."""
    return _load_layout_registry_cached(Path(path).resolve())


@cache
def _load_registry_cached(resolved: Path) -> dict[str, AddressProfile]:
    return _expand_by_rom(_load_layout_registry_cached(resolved))


def load_registry(path: Path | str = DEFAULT_REGISTRY) -> dict[str, AddressProfile]:
    """Load all exact profiles indexed by ROM label without selecting a default ROM."""
    return _load_registry_cached(Path(path).resolve())


def profile_for_layout(layout_id: str, path: Path | str = DEFAULT_REGISTRY) -> AddressProfile:
    """Return one explicitly selected canonical layout profile."""
    if not isinstance(layout_id, str) or not layout_id:
        raise AddressProfileError("an exact layout identifier is required")
    layouts = load_layout_registry(path)
    try:
        return layouts[layout_id.lower()]
    except KeyError as error:
        raise AddressProfileError(
            f"no runtime address profile is registered for layout {layout_id!r}"
        ) from error


def profile_for_rom(rom: str, path: Path | str = DEFAULT_REGISTRY) -> AddressProfile:
    """Return one explicitly selected ROM-bound profile or reject the ROM label."""
    if not isinstance(rom, str) or not rom:
        raise AddressProfileError("an exact ROM label is required")
    profiles = load_registry(path)
    try:
        return profiles[rom.upper()]
    except KeyError as error:
        raise AddressProfileError(f"no runtime address profile is registered for {rom}") from error


def layout_id_for_rom(rom: str, path: Path | str = DEFAULT_REGISTRY) -> str:
    """Return the registered ``layout_id`` owning ``rom``."""
    return profile_for_rom(rom, path).layout_id


def validate_all_stock_profiles(path: Path | str = DEFAULT_REGISTRY) -> dict[str, AddressProfile]:
    """Verify all layout profiles, ROM identities, homology/layout membership, and stock anchors."""
    layouts = load_layout_registry(path)
    profiles = load_registry(path)
    images = rom_homology.load_images()
    _settings, families, _relationships = rom_homology.load_homology()
    rom_homology.validate_families(images, families)
    identity_model = layout_model.load_layout_model()

    for layout_id, layout_profile in layouts.items():
        try:
            info = identity_model.code_layout(layout_id)
        except layout_model.LayoutModelError as error:
            raise AddressProfileError(
                f"{layout_id}: layout is absent from ECM layout model: {error}"
            ) from error
        if (
            info.family != layout_profile.family
            or info.canonical_rom != layout_profile.canonical_rom
            or info.mcu != layout_profile.mcu
            or info.flash_size != layout_profile.rom_size
            or info.roms != layout_profile.roms
        ):
            raise AddressProfileError(
                f"{layout_id}: profile metadata differs from ECM layout model"
            )

    for rom, profile in profiles.items():
        if rom not in images:
            raise AddressProfileError(f"{rom}: stock image is not registered")
        validate_stock_profile(profile, images[rom].data)
    return profiles


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify all profiles")
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    args = parser.parse_args(argv)
    if not args.check:
        parser.error("--check is required")
    try:
        layouts = load_layout_registry(args.registry)
        profiles = validate_all_stock_profiles(args.registry)
    except (AddressProfileError, ValueError) as error:
        print(f"status=FAIL reason={error}", file=sys.stderr)
        return 1
    telemetry_count = sum(len(item.telemetry_sources) for item in layouts.values())
    hook_count = sum(
        len(item.map_hooks) + len(item.rolling_hooks) + len(item.can_hooks)
        for item in layouts.values()
    )
    print(
        f"status=PASS layouts={len(layouts)} profiles={len(profiles)} hooks={hook_count} "
        f"telemetry_sources={telemetry_count}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
