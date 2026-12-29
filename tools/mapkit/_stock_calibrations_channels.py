"""Canonical telemetry channel validation and per-ROM resolution for stock calibrations."""

from __future__ import annotations

import math
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from nulz_telemetry import (
    FormulaError,
    TelemetryDef,
    compile_formula,
    detect_cycle,
    load_telemetry_def,
)

from patches import rom_address_profiles, runtime_targets
from tools.mapkit import definition_model

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

ROOT = Path(__file__).resolve().parents[2]
TELEMETRY_DEF_PATH = ROOT / "defs" / "telemetry" / "vq-telemetry-def.json"

RAW_AXIS_UNITS = frozenset({"raw", "count", "axis count", "sensor count", "offset count"})
UNITLESS_AXIS_UNITS = RAW_AXIS_UNITS | frozenset({"gear", "index", "ratio"})


@cache
def canonical_channel_units(path: Path = TELEMETRY_DEF_PATH) -> Mapping[str, str]:
    """Return ``{channel_key: unit}`` for every numeric canonical telemetry channel."""
    tdef = load_telemetry_def(path)
    return {ch.key: str(ch.unit or "").strip() for ch in tdef.all_channel_defs() if ch.is_numeric}


def _direct_ecu_fields(tdef: TelemetryDef) -> dict[str, frozenset[str]]:
    direct: dict[str, frozenset[str]] = {ch.key: frozenset() for ch in tdef.all_channel_defs()}
    for frame in tdef.frames:
        if frame.group == "ecu_stream":
            for sig in frame.signals:
                direct[sig.key] = frozenset({sig.raw_name or sig.key})
    return direct


def _derived_dependencies(tdef: TelemetryDef) -> dict[str, tuple[str, ...]]:
    lookup = tdef.channel_lookup()
    deps_by_key: dict[str, tuple[str, ...]] = {}
    for derived in tdef.derived:
        try:
            comp = compile_formula(derived.formula, lookup, allow_stateful=True)
        except FormulaError as exc:
            raise ValueError(f"invalid derived formula for {derived.key!r}: {exc.message}") from exc
        deps_by_key[derived.key] = comp.dependencies
    for key, deps in deps_by_key.items():
        cycle = detect_cycle(key, deps, deps_by_key)
        if cycle is not None:
            raise ValueError(f"circular derived formula dependency: {' -> '.join(cycle)}")
    return deps_by_key


@cache
def channel_required_ecu_fields(
    path: Path = TELEMETRY_DEF_PATH,
) -> Mapping[str, frozenset[str]]:
    """Return ``{channel_key: frozenset(ecu_stream_raw_fields)}`` for all canonical channels.

    Stock CAN bus signals map to an empty set. Direct ``ecu_stream`` signals map
    to their wire raw field name. Derived channels take the transitive union of
    their formula dependencies so per-ROM telemetry filtering covers derived
    channels as well as direct ``ecu_stream`` fields.
    """
    tdef = load_telemetry_def(path)
    direct = _direct_ecu_fields(tdef)
    derived_deps = _derived_dependencies(tdef)
    resolved: dict[str, frozenset[str]] = {}

    def _resolve(key: str) -> frozenset[str]:
        cached = resolved.get(key)
        if cached is not None:
            return cached
        fields = set(direct.get(key, ()))
        for dep in derived_deps.get(key, ()):
            fields.update(_resolve(dep))
        result = frozenset(fields)
        resolved[key] = result
        return result

    for ch in tdef.all_channel_defs():
        _resolve(ch.key)
    return resolved


def resolve_axis_channel_key(rom_name: str, channel_key: str | None) -> str | None:
    """Resolve an axis ``channel_key`` against canonical numeric channels and ROM telemetry."""
    if channel_key is None or channel_key not in canonical_channel_units():
        return None
    required = channel_required_ecu_fields().get(channel_key)
    if required is None:
        return None
    if not required:
        return channel_key
    rom = rom_name.upper()
    if rom in runtime_targets.EXACT_ROMS:
        return channel_key
    if rom not in runtime_targets.SUPPORTED_ROMS:
        return None
    profile = rom_address_profiles.profile_for_rom(rom)
    available = profile.capabilities.can_telemetry and not (
        required & set(profile.telemetry_unavailable)
    )
    return channel_key if available else None


def validate_static_channel_labels(
    labels: Sequence[str],
    *,
    ctx: str,
    channel_key: str,
    error_cls: type[Exception],
) -> None:
    """Verify that a channel-bound static axis carries >=2 strictly monotonic finite numbers."""
    if len(labels) < 2:
        raise error_cls(
            f"{ctx}: channel_key {channel_key!r} requires at least 2 numeric static labels"
        )
    parsed: list[float] = []
    for label in labels:
        try:
            num = float(label)
        except ValueError as exc:
            raise error_cls(
                f"{ctx}: channel_key {channel_key!r} requires numeric static labels, got {label!r}"
            ) from exc
        if not math.isfinite(num):
            raise error_cls(
                f"{ctx}: channel_key {channel_key!r} static label {label!r} is not finite"
            )
        parsed.append(num)
    is_asc = all(parsed[i] < parsed[i + 1] for i in range(len(parsed) - 1))
    is_desc = all(parsed[i] > parsed[i + 1] for i in range(len(parsed) - 1))
    if not (is_asc or is_desc):
        raise error_cls(
            f"{ctx}: channel_key {channel_key!r} requires strictly monotonic static labels"
        )


def _validate_rom_channel_key(  # noqa: PLR0913
    key: str,
    *,
    ch_unit: str,
    ctx: str,
    units: str | None,
    scale_conf: str,
    error_cls: type[Exception],
) -> None:
    if scale_conf not in definition_model.ESTABLISHED_SCALE:
        raise error_cls(
            f"{ctx}: channel_key {key!r} requires established scale_conf "
            f"({sorted(definition_model.ESTABLISHED_SCALE)}), got {scale_conf!r}"
        )
    axis_units = (units or "").strip()
    if ch_unit:
        if axis_units.lower() in RAW_AXIS_UNITS and ch_unit not in ("raw", "cnt"):
            raise error_cls(
                f"{ctx}: channel_key {key!r} ({ch_unit!r}) cannot bind raw-count "
                f"axis units {axis_units!r}"
            )
        if axis_units != ch_unit:
            raise error_cls(
                f"{ctx}: channel_key {key!r} unit {ch_unit!r} != axis units {axis_units!r}"
            )
    elif axis_units.lower() not in UNITLESS_AXIS_UNITS:
        raise error_cls(
            f"{ctx}: unitless channel_key {key!r} cannot bind dimensional axis units {axis_units!r}"
        )


def _validate_static_channel_key(  # noqa: PLR0913
    key: str,
    *,
    ch_unit: str,
    ctx: str,
    units: str | None,
    labels: Sequence[str],
    error_cls: type[Exception],
) -> None:
    validate_static_channel_labels(labels, ctx=ctx, channel_key=key, error_cls=error_cls)
    if ch_unit:
        if units is None:
            raise error_cls(
                f"{ctx}: channel_key {key!r} requires explicit static axis units {ch_unit!r}"
            )
        if units != ch_unit:
            raise error_cls(
                f"{ctx}: channel_key {key!r} unit {ch_unit!r} != static axis units {units!r}"
            )
    elif units is not None and units.lower() not in UNITLESS_AXIS_UNITS:
        raise error_cls(
            f"{ctx}: unitless channel_key {key!r} cannot bind dimensional "
            f"static axis units {units!r}"
        )


def validate_axis_channel_key(  # noqa: PLR0913
    raw_key: object,
    *,
    ctx: str,
    kind: str,
    error_cls: type[Exception],
    units: str | None = None,
    scale_conf: str = "code",
    labels: Sequence[str] = (),
) -> str | None:
    """Validate an optional axis ``channel_key`` fail-closed against canonical telemetry."""
    if raw_key is None:
        return None
    if (
        not isinstance(raw_key, str)
        or not raw_key
        or not definition_model.CHANNEL_KEY_RE.match(raw_key)
    ):
        raise error_cls(f"{ctx}: invalid channel_key {raw_key!r}")
    channels = canonical_channel_units()
    if raw_key not in channels:
        raise error_cls(f"{ctx}: unknown or non-numeric canonical channel_key {raw_key!r}")
    ch_unit = channels[raw_key]
    if kind == "rom":
        _validate_rom_channel_key(
            raw_key,
            ch_unit=ch_unit,
            ctx=ctx,
            units=units,
            scale_conf=scale_conf,
            error_cls=error_cls,
        )
    else:
        _validate_static_channel_key(
            raw_key,
            ch_unit=ch_unit,
            ctx=ctx,
            units=units,
            labels=labels,
            error_cls=error_cls,
        )
    return raw_key
