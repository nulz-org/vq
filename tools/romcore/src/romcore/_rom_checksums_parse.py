"""TOML parsing helpers for registered Hitachi ROM checksum layouts."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .rom_checksums import BuildStockPrefix, ChecksumLayout, Runtime32Domain, Sum16Domain

LAYOUT_FIELDS = frozenset(
    {
        "roms",
        "rom_size",
        "recalculation_order",
        "sum16",
        "runtime32",
        "evidence",
    }
)
SUM16_FIELDS = frozenset({"key", "field", "start", "end", "exclusions"})
RUNTIME32_FIELDS = frozenset({"key", "xor_field", "sum_field", "start", "end", "exclusions"})


def _require_int(row: dict[str, object], key: str, context: str) -> int:
    from .rom_checksums import ChecksumError  # noqa: PLC0415

    value = row[key]
    if not isinstance(value, int) or type(value) is not int or value < 0:
        raise ChecksumError(f"{context}.{key} must be a nonnegative integer")
    return value


def _validate_range(start: int, end: int, alignment: int, limit: int, context: str) -> None:
    from .rom_checksums import ChecksumError  # noqa: PLC0415

    if start >= end or start % alignment or end % alignment or end > limit:
        raise ChecksumError(
            f"{context} must be a nonempty {alignment}-byte-aligned range inside 0x0..{limit:#x}"
        )


def _validate_key(value: object, context: str) -> str:
    from .rom_checksums import ChecksumError  # noqa: PLC0415

    if (
        not isinstance(value, str)
        or not value
        or not value[0].isalpha()
        or not value.replace("_", "").isalnum()
        or value.lower() != value
    ):
        raise ChecksumError(f"{context}.key must be a lowercase identifier")
    return value


def _parse_exclusions(
    row: dict[str, object],
    start: int,
    end: int,
    alignment: int,
    context: str,
) -> frozenset[int]:
    from .rom_checksums import ChecksumError  # noqa: PLC0415

    raw = row["exclusions"]
    if (
        not isinstance(raw, list)
        or len(raw) != len(set(raw))
        or any(type(value) is not int for value in raw)
    ):
        raise ChecksumError(f"{context}.exclusions must be a unique integer array")
    values = [value for value in raw if isinstance(value, int)]
    if any(value % alignment or not start <= value < end for value in values):
        raise ChecksumError(f"{context}.exclusions contains an unaligned or out-of-range value")
    return frozenset(values)


def _parse_domain_rows(
    raw: object,
    expected_fields: frozenset[str],
    context: str,
) -> Iterator[tuple[dict[str, object], str]]:
    from .rom_checksums import ChecksumError  # noqa: PLC0415

    if not isinstance(raw, list) or not raw:
        raise ChecksumError(f"{context} must be a nonempty array of tables")
    for index, row in enumerate(raw, 1):
        row_context = f"{context}[{index}]"
        if not isinstance(row, dict) or set(row) != expected_fields:
            actual = set(row) if isinstance(row, dict) else set()
            raise ChecksumError(
                f"{row_context}: fields differ; "
                f"missing={sorted(expected_fields - actual)}; "
                f"extra={sorted(actual - expected_fields)}"
            )
        typed_row: dict[str, object] = {
            key: value for key, value in row.items() if isinstance(key, str)
        }
        yield typed_row, row_context


def parse_sum16_domains(
    raw_rows: object,
    rom_size: int,
    context: str,
) -> tuple[Sum16Domain, ...]:
    from .rom_checksums import ChecksumError, Sum16Domain  # noqa: PLC0415

    sum16_domains: list[Sum16Domain] = []
    for domain_row, domain_context in _parse_domain_rows(
        raw_rows, SUM16_FIELDS, f"{context}.sum16"
    ):
        domain_key = _validate_key(domain_row["key"], domain_context)
        field = _require_int(domain_row, "field", domain_context)
        start = _require_int(domain_row, "start", domain_context)
        end = _require_int(domain_row, "end", domain_context)
        _validate_range(start, end, 2, rom_size, domain_context)
        if field % 2 or field + 2 > rom_size:
            raise ChecksumError(f"{domain_context}.field is not an in-image u16")
        sum16_domains.append(
            Sum16Domain(
                key=domain_key,
                field=field,
                start=start,
                end=end,
                exclusions=_parse_exclusions(domain_row, start, end, 2, domain_context),
            )
        )
    return tuple(sum16_domains)


def parse_runtime32_domains(
    raw_rows: object,
    rom_size: int,
    context: str,
) -> tuple[Runtime32Domain, ...]:
    from .rom_checksums import ChecksumError, Runtime32Domain  # noqa: PLC0415

    runtime32_domains: list[Runtime32Domain] = []
    for domain_row, domain_context in _parse_domain_rows(
        raw_rows, RUNTIME32_FIELDS, f"{context}.runtime32"
    ):
        domain_key = _validate_key(domain_row["key"], domain_context)
        start = _require_int(domain_row, "start", domain_context)
        end = _require_int(domain_row, "end", domain_context)
        _validate_range(start, end, 4, rom_size, domain_context)
        xor_field = _require_int(domain_row, "xor_field", domain_context)
        sum_field = _require_int(domain_row, "sum_field", domain_context)
        for name, field in (("xor_field", xor_field), ("sum_field", sum_field)):
            if field % 4 or field + 4 > rom_size:
                raise ChecksumError(f"{domain_context}.{name} is not an in-image u32")
        runtime32_domains.append(
            Runtime32Domain(
                key=domain_key,
                xor_field=xor_field,
                sum_field=sum_field,
                start=start,
                end=end,
                exclusions=_parse_exclusions(domain_row, start, end, 4, domain_context),
            )
        )
    return tuple(runtime32_domains)


def validate_domain_exclusions(
    sum16_domains: tuple[Sum16Domain, ...],
    runtime32_domains: tuple[Runtime32Domain, ...],
    order: tuple[str, ...],
    context: str,
) -> tuple[tuple[str, str, int, int], ...]:
    from .rom_checksums import ChecksumError  # noqa: PLC0415

    checksum_fields = tuple(
        (domain.key, domain.key, domain.field, 2) for domain in sum16_domains
    ) + tuple(
        field
        for domain in runtime32_domains
        for field in (
            (domain.key, f"{domain.key}_xor", domain.xor_field, 4),
            (domain.key, f"{domain.key}_sum", domain.sum_field, 4),
        )
    )
    occupied: set[int] = set()
    for _domain_key, field_name, field, width in checksum_fields:
        field_bytes = set(range(field, field + width))
        if occupied & field_bytes:
            raise ChecksumError(f"{context}: checksum field {field_name} overlaps")
        occupied.update(field_bytes)
    order_index = {domain_key: index for index, domain_key in enumerate(order)}
    for domain in sum16_domains:
        required = {
            offset
            for field_domain, _name, field, width in checksum_fields
            if (field_domain == domain.key or order_index[field_domain] > order_index[domain.key])
            for offset in range(field, field + width, 2)
            if domain.start <= offset < domain.end
        }
        if not required <= domain.exclusions:
            missing = ", ".join(hex(value) for value in sorted(required - domain.exclusions))
            raise ChecksumError(
                f"{context}.{domain.key}.exclusions misses stored fields: {missing}"
            )
    for domain in runtime32_domains:
        required = {
            field & ~3
            for field_domain, _name, field, width in checksum_fields
            if (
                domain.start <= field
                and field + width <= domain.end
                and (
                    field_domain == domain.key
                    or order_index[field_domain] > order_index[domain.key]
                )
            )
        }
        if not required <= domain.exclusions:
            missing = ", ".join(hex(value) for value in sorted(required - domain.exclusions))
            raise ChecksumError(
                f"{context}.{domain.key}.exclusions misses stored field words: {missing}"
            )
    return checksum_fields


def parse_build_stock_prefix(
    raw: object,
    rom_size: int,
    sum16_domains: tuple[Sum16Domain, ...],
    checksum_fields: tuple[tuple[str, str, int, int], ...],
    context: str,
) -> BuildStockPrefix:
    from .rom_checksums import BuildStockPrefix, ChecksumError  # noqa: PLC0415

    prefix_context = f"{context}.build_stock_prefix"
    if not isinstance(raw, dict) or set(raw) != {"end", "sha256", "retained_sum16"}:
        raise ChecksumError(f"{prefix_context}: expected end, sha256 and retained_sum16")
    end = _require_int(raw, "end", prefix_context)
    _validate_range(0, end, 2, rom_size, prefix_context)
    digest = raw["sha256"]
    if not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
        raise ChecksumError(f"{prefix_context}.sha256 must be a lowercase SHA-256")
    retained = raw["retained_sum16"]
    if not isinstance(retained, str) or not any(
        domain.key == retained and domain.end <= end and domain.field + 2 <= end
        for domain in sum16_domains
    ):
        raise ChecksumError(f"{prefix_context}.retained_sum16 must lie entirely in the prefix")
    if any(field < end < field + width for _, _, field, width in checksum_fields):
        raise ChecksumError(f"{prefix_context}.end bisects a checksum field")
    return BuildStockPrefix(end, digest, retained)


def parse_layout(key: str, row: object, context: str) -> ChecksumLayout:
    from .rom_checksums import ChecksumError, ChecksumLayout  # noqa: PLC0415

    actual = set(row) if isinstance(row, dict) else set()
    required = LAYOUT_FIELDS
    allowed = required | {"build_stock_prefix"}
    if not isinstance(row, dict) or not required <= actual <= allowed:
        raise ChecksumError(
            f"{context}: fields differ; "
            f"missing={sorted(required - actual)}; "
            f"extra={sorted(actual - allowed)}"
        )
    roms = row["roms"]
    if (
        not isinstance(roms, list)
        or not roms
        or len(set(roms)) != len(roms)
        or any(not isinstance(rom, str) or not rom for rom in roms)
    ):
        raise ChecksumError(f"{context}.roms must be a unique nonempty array")
    evidence = row["evidence"]
    if not isinstance(evidence, str) or not evidence.strip():
        raise ChecksumError(f"{context}.evidence must be nonempty text")
    rom_size = _require_int(row, "rom_size", context)
    if rom_size <= 0:
        raise ChecksumError(f"{context}.rom_size must be positive")

    sum16_domains = parse_sum16_domains(row["sum16"], rom_size, context)
    runtime32_domains = parse_runtime32_domains(row["runtime32"], rom_size, context)

    domains: tuple[Sum16Domain | Runtime32Domain, ...] = sum16_domains + runtime32_domains
    domain_keys = tuple(domain.key for domain in domains)
    if len(set(domain_keys)) != len(domain_keys):
        raise ChecksumError(f"{context}: checksum domain keys must be unique")
    raw_order = row["recalculation_order"]
    if (
        not isinstance(raw_order, list)
        or len(raw_order) != len(set(raw_order))
        or set(raw_order) != set(domain_keys)
    ):
        raise ChecksumError(f"{context}.recalculation_order must contain every domain key once")
    order = tuple(str(item) for item in raw_order)

    checksum_fields = validate_domain_exclusions(sum16_domains, runtime32_domains, order, context)
    prefix = (
        parse_build_stock_prefix(
            row["build_stock_prefix"], rom_size, sum16_domains, checksum_fields, context
        )
        if "build_stock_prefix" in row
        else None
    )

    return ChecksumLayout(
        key=key,
        roms=tuple(roms),
        rom_size=rom_size,
        sum16_domains=sum16_domains,
        runtime32_domains=runtime32_domains,
        recalculation_order=order,
        evidence=evidence,
        build_stock_prefix=prefix,
    )
