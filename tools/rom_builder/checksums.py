"""Layer-0 stdlib-only Hitachi SH7058/SH7059 checksum calculation and verification.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/checksums.py``.
Reuses the core sum16 and runtime32 implementation in ``codecs.py`` without
duplication and exposes schema-registry helpers across all ``checksum_schemas``
in ``defs/patch-pack/``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .codecs import (
    HITACHI_LOW_ROM_IMMUTABLE_END,
    HITACHI_LOW_ROM_PROTECTED_END,
    ChecksumDomainResult,
    ChecksumVerificationResult,
    is_unrewritable_vector_sum16,
    recalculate_hitachi_checksums,
    verify_hitachi_checksums,
)
from .errors import BuildPlanError

__all__ = [
    "HITACHI_LOW_ROM_IMMUTABLE_END",
    "HITACHI_LOW_ROM_PROTECTED_END",
    "ChecksumDomainResult",
    "ChecksumVerificationResult",
    "checksum_byte_offsets",
    "detect_matching_checksum_layouts",
    "is_unrewritable_vector_sum16",
    "recalculate_checksum_layout",
    "recalculate_hitachi_checksums",
    "verify_checksum_layout",
    "verify_hitachi_checksums",
]


def _resolve_schema(
    checksum_layout_id: str,
    checksum_schemas: Mapping[str, Mapping[str, Any]],
) -> Mapping[str, Any]:
    key = checksum_layout_id.strip()
    schema = checksum_schemas.get(key)
    if schema is None:
        raise BuildPlanError(f"unknown checksum_layout_id {checksum_layout_id!r}")
    return schema


def verify_checksum_layout(
    image: bytes | bytearray,
    checksum_layout_id: str,
    checksum_schemas: Mapping[str, Mapping[str, Any]],
    *,
    strict_stock_prefix: bool = False,
) -> ChecksumVerificationResult:
    """Verify all Hitachi sum16 and runtime32 domains for ``checksum_layout_id``."""
    schema = _resolve_schema(checksum_layout_id, checksum_schemas)
    return verify_hitachi_checksums(image, schema, strict_stock_prefix=strict_stock_prefix)


def recalculate_checksum_layout(
    image: bytes | bytearray,
    checksum_layout_id: str,
    checksum_schemas: Mapping[str, Mapping[str, Any]],
    *,
    strict_stock_prefix: bool = False,
) -> bytes:
    """Recalculate all writable Hitachi checksums for ``checksum_layout_id``."""
    schema = _resolve_schema(checksum_layout_id, checksum_schemas)
    return recalculate_hitachi_checksums(image, schema, strict_stock_prefix=strict_stock_prefix)


def checksum_byte_offsets(
    schema: Mapping[str, Any],
    *,
    writable_only: bool = False,
) -> frozenset[int]:
    """Return all byte offsets occupied by sum16 and runtime32 fields in ``schema``."""
    bsp = schema.get("build_stock_prefix")
    prefix_end = int(bsp["end"]) if isinstance(bsp, Mapping) else HITACHI_LOW_ROM_PROTECTED_END
    offsets: set[int] = set()
    for dom in schema["sum16"]:
        field = int(dom["field"])
        if writable_only and field < prefix_end:
            continue
        offsets.update(range(field, field + 2))
    for dom in schema["runtime32"]:
        for field_key in ("xor_field", "sum_field"):
            field = int(dom[field_key])
            if writable_only and field < prefix_end:
                continue
            offsets.update(range(field, field + 4))
    return frozenset(offsets)


def detect_matching_checksum_layouts(
    image: bytes | bytearray,
    checksum_schemas: Mapping[str, Mapping[str, Any]],
    *,
    strict_stock_prefix: bool = False,
) -> tuple[str, ...]:
    """Return sorted ``checksum_layout_id`` keys whose schemas validate ``image``."""
    size = len(image)
    matches: list[str] = []
    for key in sorted(checksum_schemas):
        schema = checksum_schemas[key]
        if int(schema["rom_size"]) != size:
            continue
        result = verify_hitachi_checksums(image, schema, strict_stock_prefix=strict_stock_prefix)
        if result.valid:
            matches.append(key)
    return tuple(matches)
