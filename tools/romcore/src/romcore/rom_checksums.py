"""Calculate and verify registered ROM checksum layouts."""

from __future__ import annotations

import sys
import tomllib
from array import array
from dataclasses import dataclass, fields, replace
from functools import cache, reduce
from hashlib import sha256
from operator import xor
from pathlib import Path
from typing import TYPE_CHECKING

from ._rom_checksums_parse import parse_layout

if TYPE_CHECKING:
    from collections.abc import Container

DEFAULT_REGISTRY = Path(__file__).resolve().parents[4] / "patches" / "checksum-layouts.toml"
VALUE_FIELDS = (
    "sum16_a",
    "sum16_b",
    "runtime_a_xor",
    "runtime_a_sum",
    "runtime_b_sum",
    "runtime_b_xor",
)


class ChecksumError(ValueError):
    """Raised when a checksum layout or ROM does not satisfy its contract."""


@dataclass(frozen=True)
class Sum16Domain:
    key: str
    field: int
    start: int
    end: int
    exclusions: frozenset[int]


@dataclass(frozen=True)
class Runtime32Domain:
    key: str
    xor_field: int
    sum_field: int
    start: int
    end: int
    exclusions: frozenset[int]


@dataclass(frozen=True)
class BuildStockPrefix:
    end: int
    sha256: str
    retained_sum16: str


@dataclass(frozen=True)
class ChecksumLayout:
    key: str
    roms: tuple[str, ...]
    rom_size: int
    sum16_domains: tuple[Sum16Domain, ...]
    runtime32_domains: tuple[Runtime32Domain, ...]
    recalculation_order: tuple[str, ...]
    evidence: str
    build_stock_prefix: BuildStockPrefix | None = None

    def _sum16(self, key: str) -> Sum16Domain:
        for domain in self.sum16_domains:
            if domain.key == key:
                return domain
        raise AttributeError(f"checksum layout {self.key} has no {key} domain")

    def _runtime32(self, key: str) -> Runtime32Domain:
        for domain in self.runtime32_domains:
            if domain.key == key:
                return domain
        raise AttributeError(f"checksum layout {self.key} has no {key} domain")

    @property
    def sum16_a_field(self) -> int:
        return self._sum16("sum16_a").field

    @property
    def sum16_a_start(self) -> int:
        return self._sum16("sum16_a").start

    @property
    def sum16_a_end(self) -> int:
        return self._sum16("sum16_a").end

    @property
    def sum16_b_field(self) -> int:
        return self._sum16("sum16_b").field

    @property
    def sum16_b_start(self) -> int:
        return self._sum16("sum16_b").start

    @property
    def sum16_b_end(self) -> int:
        return self._sum16("sum16_b").end

    @property
    def runtime_a_xor_field(self) -> int:
        return self._runtime32("runtime_a").xor_field

    @property
    def runtime_a_sum_field(self) -> int:
        return self._runtime32("runtime_a").sum_field

    @property
    def runtime_a_start(self) -> int:
        return self._runtime32("runtime_a").start

    @property
    def runtime_a_end(self) -> int:
        return self._runtime32("runtime_a").end

    @property
    def runtime_a_exclusions(self) -> frozenset[int]:
        return self._runtime32("runtime_a").exclusions

    @property
    def runtime_b_xor_field(self) -> int:
        return self._runtime32("runtime_b").xor_field

    @property
    def runtime_b_sum_field(self) -> int:
        return self._runtime32("runtime_b").sum_field

    @property
    def runtime_b_start(self) -> int:
        return self._runtime32("runtime_b").start

    @property
    def runtime_b_end(self) -> int:
        return self._runtime32("runtime_b").end

    @property
    def runtime_b_exclusions(self) -> frozenset[int]:
        return self._runtime32("runtime_b").exclusions

    @property
    def checksum_fields(self) -> tuple[tuple[str, int, int], ...]:
        return tuple((domain.key, domain.field, 2) for domain in self.sum16_domains) + tuple(
            field
            for domain in self.runtime32_domains
            for field in (
                (f"{domain.key}_sum", domain.sum_field, 4),
                (f"{domain.key}_xor", domain.xor_field, 4),
            )
        )

    @property
    def domains(self) -> tuple[Sum16Domain | Runtime32Domain, ...]:
        return self.sum16_domains + self.runtime32_domains


@dataclass(frozen=True)
class ChecksumValues:
    sum16_a: int | None = None
    sum16_b: int | None = None
    runtime_a_xor: int | None = None
    runtime_a_sum: int | None = None
    runtime_b_sum: int | None = None
    runtime_b_xor: int | None = None
    extra: tuple[tuple[str, int], ...] = ()

    def items(self) -> tuple[tuple[str, int], ...]:
        standard: list[tuple[str, int]] = []
        for field in fields(self):
            if field.name == "extra":
                continue
            value = getattr(self, field.name)
            if isinstance(value, int):
                standard.append((field.name, value))
        return tuple(standard) + self.extra

    def __getattr__(self, name: str) -> int:
        for key, value in self.extra:
            if key == name:
                return value
        raise AttributeError(name)


@dataclass(frozen=True)
class ChecksumVerification:
    stored: ChecksumValues
    calculated: ChecksumValues
    retained: tuple[str, ...] = ()

    @property
    def mismatches(self) -> tuple[str, ...]:
        return tuple(
            name
            for name, value in self.stored.items()
            if name not in self.retained and value != getattr(self.calculated, name)
        )

    @property
    def valid(self) -> bool:
        return not self.mismatches


_parse_layout = parse_layout


@cache
def load_registry(
    path: Path | str = DEFAULT_REGISTRY,
) -> tuple[dict[str, ChecksumLayout], dict[str, ChecksumLayout]]:
    path = Path(path)
    try:
        with path.open("rb") as source:
            document = tomllib.load(source)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ChecksumError(f"checksum registry cannot be loaded: {path}: {error}") from error
    if set(document) != {"schema_version", "layout"}:
        raise ChecksumError(f"{path}: expected only schema_version and layout")
    if document["schema_version"] != 2:
        raise ChecksumError(f"{path}: unsupported schema_version")
    raw_layouts = document["layout"]
    if not isinstance(raw_layouts, dict) or not raw_layouts:
        raise ChecksumError(f"{path}: no [layout.*] entries")
    layouts: dict[str, ChecksumLayout] = {}
    for key, row in raw_layouts.items():
        if isinstance(key, str):
            layouts[key] = _parse_layout(key, row, f"{path} [layout.{key}]")
    by_rom: dict[str, ChecksumLayout] = {}
    for layout in layouts.values():
        for rom in layout.roms:
            if rom in by_rom:
                raise ChecksumError(f"{path}: ROM {rom} belongs to two layouts")
            by_rom[rom] = layout
    return layouts, by_rom


def layout_by_key(
    key: str,
    path: Path | str = DEFAULT_REGISTRY,
    *,
    for_build: bool = False,
) -> ChecksumLayout:
    """Return exact checksum geometry by ``checksum_layout_id`` key."""
    layouts, _by_rom = load_registry(Path(path))
    try:
        layout = layouts[key]
    except KeyError as error:
        raise ChecksumError(f"no checksum layout is registered for key {key!r}") from error
    if not for_build and layout.build_stock_prefix is not None:
        return replace(layout, build_stock_prefix=None)
    return layout


def layout_for_rom(
    rom: str,
    path: Path | str = DEFAULT_REGISTRY,
    *,
    for_build: bool = False,
) -> ChecksumLayout:
    """Return exact checksum geometry, optionally attaching ``build_stock_prefix``."""
    _layouts, by_rom = load_registry(Path(path))
    try:
        layout = by_rom[rom]
    except KeyError as error:
        raise ChecksumError(f"no checksum layout is registered for {rom}") from error
    if not for_build and layout.build_stock_prefix is not None:
        return replace(layout, build_stock_prefix=None)
    return layout


def _validated_data(image: bytes | bytearray, layout: ChecksumLayout) -> bytes:
    data = bytes(image)
    if len(data) != layout.rom_size:
        raise ChecksumError(
            f"image has {len(data)} bytes, expected {layout.rom_size} for {layout.key}"
        )
    return data


def _require_stock_prefix(data: bytes | bytearray, layout: ChecksumLayout) -> None:
    prefix = layout.build_stock_prefix
    if prefix is not None and sha256(data[: prefix.end]).hexdigest() != prefix.sha256:
        raise ChecksumError(f"{layout.key}: bytes below {prefix.end:#x} differ from stock")


def _read_unsigned(data: bytes | bytearray | memoryview, offset: int, width: int) -> int:
    return int.from_bytes(data[offset : offset + width], "big")


def _write_unsigned(data: bytearray, offset: int, width: int, value: int) -> None:
    data[offset : offset + width] = value.to_bytes(width, "big")


def _native_words(
    data: object,
    start: object,
    end: object,
    width: int,
    exclusions: object,
) -> array[int] | None:
    """Prepare current complete words without modifying the image.

    Zero is neutral for both checksum operations. Exclusions therefore
    require no per-word membership test after preparation. Other argument
    shapes retain the scalar reader's partial-range and input behavior.
    """
    if (
        not isinstance(data, (bytes, bytearray))
        or type(data) not in (bytes, bytearray)
        or not isinstance(start, int)
        or type(start) is not int
        or not isinstance(end, int)
        or type(end) is not int
        or not isinstance(exclusions, frozenset)
        or type(exclusions) is not frozenset
        or any(type(offset) is not int for offset in exclusions)
        or not 0 <= start <= end <= len(data)
        or (end - start) % width
    ):
        return None
    words = array("H" if width == 2 else "I")
    if words.itemsize != width:
        return None
    words.frombytes(memoryview(data)[start:end])
    if sys.byteorder != "big":
        words.byteswap()
    for offset in exclusions:
        if isinstance(offset, int) and start <= offset < end and (offset - start) % width == 0:
            words[(offset - start) // width] = 0
    return words


def _sum16(
    data: bytes | bytearray | memoryview,
    start: int,
    end: int,
    exclusions: Container[object] = frozenset(),
) -> int:
    words = _native_words(data, start, end, 2, exclusions)
    if words is not None:
        return sum(words) & 0xFFFF
    total = 0
    for offset in range(start, end, 2):
        if offset in exclusions:
            continue
        total = (total + _read_unsigned(data, offset, 2)) & 0xFFFF
    return total


def _runtime32(
    data: bytes | bytearray | memoryview,
    start: int,
    end: int,
    exclusions: Container[object] = frozenset(),
) -> tuple[int, int]:
    words = _native_words(data, start, end, 4, exclusions)
    if words is not None:
        return reduce(xor, words, 0), sum(words) & 0xFFFFFFFF
    xor_value = 0
    sum_value = 0
    for offset in range(start, end, 4):
        if offset in exclusions:
            continue
        value = _read_unsigned(data, offset, 4)
        xor_value ^= value
        sum_value = (sum_value + value) & 0xFFFFFFFF
    return xor_value, sum_value


def _checksum_values(values: dict[str, int]) -> ChecksumValues:
    standard = {key: values[key] for key in VALUE_FIELDS if key in values}
    extra = tuple((key, value) for key, value in values.items() if key not in VALUE_FIELDS)
    return ChecksumValues(**standard, extra=extra)


def stored_values(image: bytes | bytearray, layout: ChecksumLayout) -> ChecksumValues:
    """Read every stored checksum reference for one layout."""
    data = _validated_data(image, layout)
    values = {domain.key: _read_unsigned(data, domain.field, 2) for domain in layout.sum16_domains}
    for domain in layout.runtime32_domains:
        values[f"{domain.key}_xor"] = _read_unsigned(data, domain.xor_field, 4)
        values[f"{domain.key}_sum"] = _read_unsigned(data, domain.sum_field, 4)
    return _checksum_values(values)


def calculate_values(image: bytes | bytearray, layout: ChecksumLayout) -> ChecksumValues:
    """Calculate every reference from the currently stored image."""
    data = _validated_data(image, layout)
    values = {
        domain.key: _sum16(data, domain.start, domain.end, domain.exclusions)
        for domain in layout.sum16_domains
    }
    for domain in layout.runtime32_domains:
        xor_value, sum_value = _runtime32(data, domain.start, domain.end, domain.exclusions)
        values[f"{domain.key}_xor"] = xor_value
        values[f"{domain.key}_sum"] = sum_value
    return _checksum_values(values)


HITACHI_LOW_ROM_IMMUTABLE_END = 0x007000
HITACHI_LOW_ROM_PROTECTED_END = 0x008200


def is_unrewritable_vector_sum16(domain: Sum16Domain) -> bool:
    """Return True for SH7059 ``vector_sum16`` (field <0x7000, tail >0x7000).

    Factory 2FZ35YN21 low-ROM prefixes are never rewritten over CAN ``34 81/82``.
    Offline strict ``verify(image, layout(for_build=False))`` keeps reporting
    ``vector_sum16`` mathematically; editor/plugin flows without a pinned
    ``build_stock_prefix`` retain only domains matching this predicate while
    preserving strict ``boot_sum16`` verification.
    """
    return (
        domain.key == "vector_sum16"
        and domain.field < HITACHI_LOW_ROM_IMMUTABLE_END
        and domain.end > HITACHI_LOW_ROM_IMMUTABLE_END
    )


def _retained_domains(
    layout: ChecksumLayout,
    *,
    strict_stock_prefix: bool,
    retain_unrewritable_vector: bool,
) -> tuple[str, ...]:
    retained: list[str] = []
    if retain_unrewritable_vector:
        for domain in layout.sum16_domains:
            if is_unrewritable_vector_sum16(domain) and domain.key not in retained:
                retained.append(domain.key)
    prefix = layout.build_stock_prefix
    if (
        strict_stock_prefix
        and prefix is not None
        and prefix.retained_sum16
        and prefix.retained_sum16 not in retained
    ):
        retained.append(prefix.retained_sum16)
    return tuple(retained)


def verify(
    image: bytes | bytearray,
    layout: ChecksumLayout,
    *,
    strict_stock_prefix: bool = False,
    retain_unrewritable_vector: bool = True,
) -> ChecksumVerification:
    """Return stored and calculated values without mutating the image.

    Runtime verification is prefix-free by default: it verifies ``boot_sum16``
    and all writable domains while retaining unrewritable ``vector_sum16``
    domains (``field < 0x7000`` with ``end > 0x7000``). Pass
    ``strict_stock_prefix=True`` to opt into exact ``[:prefix.end]`` SHA-256
    stock prefix matching, or ``retain_unrewritable_vector=False`` for raw
    mathematical domain auditing.
    """
    data = _validated_data(image, layout)
    if strict_stock_prefix:
        _require_stock_prefix(data, layout)
    return ChecksumVerification(
        stored=stored_values(data, layout),
        calculated=calculate_values(data, layout),
        retained=_retained_domains(
            layout,
            strict_stock_prefix=strict_stock_prefix,
            retain_unrewritable_vector=retain_unrewritable_vector,
        ),
    )


def require_valid(
    image: bytes | bytearray,
    layout: ChecksumLayout,
    context: str = "ROM image",
    *,
    strict_stock_prefix: bool = False,
    retain_unrewritable_vector: bool = True,
) -> ChecksumVerification:
    """Return verification or raise with every mismatched field."""
    result = verify(
        image,
        layout,
        strict_stock_prefix=strict_stock_prefix,
        retain_unrewritable_vector=retain_unrewritable_vector,
    )
    if result.valid:
        return result
    details = ", ".join(
        f"{name}=stored:{getattr(result.stored, name):#x}"
        f"/calculated:{getattr(result.calculated, name):#x}"
        for name in result.mismatches
    )
    raise ChecksumError(f"{context}: checksum mismatch: {details}")


def recalculate(
    image: bytes | bytearray,
    layout: ChecksumLayout,
    *,
    strict_stock_prefix: bool = False,
    rewrite_low_rom: bool = False,
) -> bytes:
    """Close writable checksums in dependency order without rewriting protected low-ROM.

    Runtime recalculation is prefix-free by default: bytes below ``prefix_end``
    (``layout.build_stock_prefix.end`` or ``HITACHI_LOW_ROM_PROTECTED_END`` = ``0x8200``)
    remain untouched while ``boot_sum16`` stays strictly verified and unrewritable
    ``vector_sum16`` is retained. Pass ``strict_stock_prefix=True`` for opt-in
    stock prefix pinning or ``rewrite_low_rom=True`` for offline full-ROM closure.
    """
    data = bytearray(_validated_data(image, layout))
    if strict_stock_prefix:
        _require_stock_prefix(data, layout)
    prefix = layout.build_stock_prefix
    if rewrite_low_rom:
        prefix_end = 0
    else:
        prefix_end = HITACHI_LOW_ROM_PROTECTED_END if prefix is None else prefix.end
    sum16_by_key = {domain.key: domain for domain in layout.sum16_domains}
    runtime32_by_key = {domain.key: domain for domain in layout.runtime32_domains}
    for key in layout.recalculation_order:
        if key in sum16_by_key:
            domain = sum16_by_key[key]
            if domain.field < prefix_end:
                continue
            value = _sum16(data, domain.start, domain.end, domain.exclusions)
            _write_unsigned(data, domain.field, 2, value)
        else:
            rdomain = runtime32_by_key[key]
            xor_value, sum_value = _runtime32(data, rdomain.start, rdomain.end, rdomain.exclusions)
            if rdomain.sum_field >= prefix_end:
                _write_unsigned(data, rdomain.sum_field, 4, sum_value)
            if rdomain.xor_field >= prefix_end:
                _write_unsigned(data, rdomain.xor_field, 4, xor_value)

    result = bytes(data)
    require_valid(
        result,
        layout,
        f"recalculated {layout.key} image",
        strict_stock_prefix=strict_stock_prefix,
        retain_unrewritable_vector=not rewrite_low_rom,
    )
    return result


def checksum_byte_offsets(layout: ChecksumLayout) -> frozenset[int]:
    """Return the complete set of bytes owned by checksum references."""
    return frozenset(
        offset
        for _name, start, width in layout.checksum_fields
        for offset in range(start, start + width)
    )
