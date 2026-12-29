"""Declarative whole-bus stock VQ HR/VHR CAN ID registry for ROM build checks."""

from __future__ import annotations

import tomllib
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

ROOT = Path(__file__).resolve().parents[2]
STOCK_CAN_REGISTRY = ROOT / "defs" / "telemetry" / "nissan-stock-can.toml"
_MAX_STOCK_CAN_ID = 0x6FF


def _validated_can_id(value: object, *, source: str) -> int:
    if type(value) is not int or not (0 <= value <= _MAX_STOCK_CAN_ID):
        raise ValueError(f"{source}: stock CAN ID must be in 0x000..0x6FF, got {value!r}")
    return value


def _parse_stock_bus_list(
    stock_bus: Mapping[str, object],
    key: str,
    *,
    source_name: str,
    already_declared: set[int],
) -> set[int]:
    items = stock_bus.get(key)
    if items is None:
        return set()
    if not isinstance(items, (list, tuple)):
        raise TypeError(f"{source_name}: [stock_bus].{key} must be a list of integers")
    parsed: set[int] = set()
    for item in items:
        cid = _validated_can_id(item, source=f"{source_name} [stock_bus].{key}")
        if cid in parsed:
            raise ValueError(f"{source_name}: duplicate [stock_bus].{key} entry {cid:#05x}")
        if cid in already_declared:
            raise ValueError(
                f"{source_name}: [stock_bus].{key} ID {cid:#05x} duplicates an earlier stock CAN ID"
            )
        parsed.add(cid)
    return parsed


def parse_stock_bus_can_ids(
    raw: Mapping[str, object],
    *,
    source_name: str = STOCK_CAN_REGISTRY.name,
) -> frozenset[int]:
    """Validate and return decoded, observed, and reserved stock vehicle 11-bit CAN IDs."""
    decoded: set[int] = set()
    frames = raw.get("stock_frames")
    if frames is not None:
        if not isinstance(frames, (list, tuple)):
            raise TypeError(f"{source_name}: [[stock_frames]] must be a list of tables")
        for frame in frames:
            if not isinstance(frame, dict):
                raise TypeError(f"{source_name}: [[stock_frames]] entry must be a table")
            cid = _validated_can_id(frame.get("can_id"), source=f"{source_name} [[stock_frames]]")
            if cid in decoded:
                raise ValueError(f"{source_name}: duplicate stock_frames can_id {cid:#05x}")
            decoded.add(cid)

    stock_bus = raw.get("stock_bus")
    if stock_bus is None:
        return frozenset(decoded)
    if not isinstance(stock_bus, dict):
        raise TypeError(f"{source_name}: [stock_bus] must be a table")

    seen = set(decoded)
    observed = _parse_stock_bus_list(
        stock_bus,
        "observed_non_decoded_can_ids",
        source_name=source_name,
        already_declared=seen,
    )
    seen |= observed
    reserved = _parse_stock_bus_list(
        stock_bus,
        "reserved_module_can_ids",
        source_name=source_name,
        already_declared=seen,
    )
    return frozenset(seen | reserved)


@lru_cache(maxsize=4)
def known_stock_bus_can_ids(path: Path = STOCK_CAN_REGISTRY) -> frozenset[int]:
    """Return all decoded, observed, and reserved stock vehicle 11-bit CAN IDs."""
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    return parse_stock_bus_can_ids(raw, source_name=path.name)


def validate_against_stock_bus(
    rom: str,
    subject: str,
    identifiers: Iterable[tuple[str, int]],
    *,
    path: Path = STOCK_CAN_REGISTRY,
) -> None:
    """Reject any custom CAN ID that collides with a known stock vehicle bus ID."""
    stock_ids = known_stock_bus_can_ids(path)
    for role, identifier in identifiers:
        if identifier in stock_ids:
            raise ValueError(
                f"{rom}: {subject} {role} CAN ID {identifier:#05x} conflicts with "
                "known stock vehicle CAN bus ID (defs/telemetry/nissan-stock-can.toml)"
            )
