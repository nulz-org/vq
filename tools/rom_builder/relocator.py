"""Fail-closed SH-2E relocator and archetype template bundle codecs."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

from .errors import RelocationError, TemplateError

if TYPE_CHECKING:
    from collections.abc import Mapping

__all__ = [
    "MAX_TEMPLATE_BUNDLE_BYTES",
    "TEMPLATE_BUNDLE_SCHEMA_VERSION",
    "Relocation",
    "RelocationKind",
    "TemplateBundle",
    "UnitTemplate",
    "bundle_from_dict",
    "bundle_to_dict",
    "dumps_bundle",
    "load_bundle",
    "loads_bundle",
    "relocate_template",
    "save_bundle",
]

TEMPLATE_BUNDLE_SCHEMA_VERSION = 1
MAX_TEMPLATE_BUNDLE_BYTES = 250 * 1024

_VALID_DISP4_SCALES = frozenset({1, 2, 4})
_U32_MAX = 0xFFFFFFFF
_U16_MAX = 0xFFFF
_U8_MAX = 0xFF
_S8_MIN = -128
_S8_MAX = 127
_REL12W_MIN = -4096
_REL12W_MAX = 4094


class RelocationKind(StrEnum):
    """Supported fail-closed SH-2E relocation encodings."""

    U32_BE = "u32_be"
    U16_BE = "u16_be"
    IMM8_U = "imm8_u"
    IMM8_S = "imm8_s"
    DISP4_U = "disp4_u"
    REL12W = "rel12w"

    @property
    def byte_width(self) -> int:
        if self is RelocationKind.U32_BE:
            return 4
        if self in (RelocationKind.U16_BE, RelocationKind.DISP4_U, RelocationKind.REL12W):
            return 2
        return 1


def _require_strict_int(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TemplateError(f"{context}: expected int, got {type(value).__name__}")
    return value


def _require_nonempty_str(value: object, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise TemplateError(f"{context}: expected non-empty string")
    return value


@dataclass(frozen=True)
class Relocation:
    """One symbolic relocation inside a compiled SH-2E template blob."""

    offset: int
    kind: RelocationKind
    symbol: str
    addend: int = 0
    scale: int = 1

    def __post_init__(self) -> None:
        if isinstance(self.offset, bool) or self.offset < 0:
            raise TemplateError(f"relocation offset must be a non-negative int: {self.offset!r}")
        if not isinstance(self.kind, RelocationKind):
            raise TemplateError(f"unsupported relocation kind: {self.kind!r}")
        if not isinstance(self.symbol, str) or not self.symbol:
            raise TemplateError(f"relocation symbol must be a non-empty string: {self.symbol!r}")
        if isinstance(self.addend, bool) or not isinstance(self.addend, int):
            raise TemplateError(f"relocation addend must be an int: {self.addend!r}")
        if isinstance(self.scale, bool) or not isinstance(self.scale, int):
            raise TemplateError(f"relocation scale must be an int: {self.scale!r}")
        if self.kind is RelocationKind.DISP4_U:
            if self.scale not in _VALID_DISP4_SCALES:
                raise TemplateError(f"disp4_u scale must be in (1, 2, 4), got {self.scale}")
        elif self.scale != 1:
            raise TemplateError(f"{self.kind.value} relocation does not accept scale={self.scale}")


@dataclass(frozen=True)
class UnitTemplate:
    """One compiled archetype SH-2E unit template with unresolved relocations."""

    template_id: str
    feature: str
    unit_key: str
    source: str
    source_sha256: str
    flags: tuple[tuple[str, int], ...]
    raw_bytes: bytes
    relocations: tuple[Relocation, ...]
    align: int = 4
    fill: int = 0xFF

    def __post_init__(self) -> None:
        _require_nonempty_str(self.template_id, "template_id")
        _require_nonempty_str(self.feature, f"{self.template_id}.feature")
        _require_nonempty_str(self.unit_key, f"{self.template_id}.unit_key")
        _require_nonempty_str(self.source, f"{self.template_id}.source")
        if (
            not isinstance(self.source_sha256, str)
            or len(self.source_sha256) != 64
            or any(ch not in "0123456789abcdef" for ch in self.source_sha256)
        ):
            raise TemplateError(f"{self.template_id}: expected lowercase SHA-256")
        if self.align not in (1, 2, 4):
            raise TemplateError(f"{self.template_id}: unsupported alignment {self.align}")
        if isinstance(self.fill, bool) or not 0 <= self.fill <= _U8_MAX:
            raise TemplateError(f"{self.template_id}: fill byte out of range: {self.fill!r}")
        seen_flags: set[str] = set()
        for name, val in self.flags:
            _require_nonempty_str(name, f"{self.template_id}.flags")
            if isinstance(val, bool) or val not in (0, 1):
                raise TemplateError(f"{self.template_id}.flags[{name!r}]: expected 0 or 1")
            if name in seen_flags:
                raise TemplateError(f"{self.template_id}.flags: duplicate flag {name!r}")
            seen_flags.add(name)
        _validate_relocation_bounds(self.template_id, self.raw_bytes, self.relocations)

    @property
    def min_size(self) -> int:
        return len(self.raw_bytes)

    @property
    def flag_map(self) -> dict[str, int]:
        return dict(self.flags)

    @property
    def required_symbols(self) -> frozenset[str]:
        return frozenset(item.symbol for item in self.relocations)


def _validate_relocation_bounds(
    template_id: str,
    raw_bytes: bytes,
    relocations: tuple[Relocation, ...],
) -> None:
    size = len(raw_bytes)
    occupied: list[tuple[int, int]] = []
    for rel in relocations:
        end = rel.offset + rel.kind.byte_width
        if end > size:
            raise TemplateError(
                f"{template_id}: relocation {rel.symbol} ({rel.kind.value}) at "
                f"{rel.offset:#x}..{end:#x} exceeds template size {size:#x}"
            )
        occupied.append((rel.offset, end))
    occupied.sort()
    for index in range(1, len(occupied)):
        prev_start, prev_end = occupied[index - 1]
        cur_start, _cur_end = occupied[index]
        if cur_start < prev_end:
            raise TemplateError(
                f"{template_id}: overlapping relocations at "
                f"{prev_start:#x}..{prev_end:#x} and {cur_start:#x}"
            )


@dataclass(frozen=True)
class TemplateBundle:
    """Committed collection of compiled archetype SH-2E templates."""

    schema_version: int
    templates: tuple[UnitTemplate, ...]

    def __post_init__(self) -> None:
        if self.schema_version != TEMPLATE_BUNDLE_SCHEMA_VERSION:
            raise TemplateError(f"unsupported template bundle schema_version {self.schema_version}")
        ids = [item.template_id for item in self.templates]
        if len(set(ids)) != len(ids):
            raise TemplateError("duplicate template_id in template bundle")
        by_source: dict[str, set[tuple[str, ...]]] = {}
        seen_keys: set[tuple[str, tuple[tuple[str, int], ...]]] = set()
        for item in self.templates:
            flag_names = tuple(name for name, _ in item.flags)
            by_source.setdefault(item.source, set()).add(flag_names)
            key = (item.source, item.flags)
            if key in seen_keys:
                raise TemplateError(
                    f"duplicate archetype variant for {item.source} with flags {dict(item.flags)}"
                )
            seen_keys.add(key)
        for source, flag_sets in by_source.items():
            if len(flag_sets) > 1:
                raise TemplateError(f"{source}: inconsistent flag keys across archetype variants")

    @property
    def by_id(self) -> dict[str, UnitTemplate]:
        return {item.template_id: item for item in self.templates}

    @property
    def sources(self) -> frozenset[str]:
        return frozenset(item.source for item in self.templates)

    def select(self, source: str, flags: Mapping[str, int | bool]) -> UnitTemplate:
        """Select the unique archetype template for ``source`` and boolean ``flags``."""
        candidates = [item for item in self.templates if item.source == source]
        if not candidates:
            raise TemplateError(f"no archetype templates registered for {source!r}")
        required_flag_names = tuple(name for name, _ in candidates[0].flags)
        normalized: list[tuple[str, int]] = []
        for flag_name in required_flag_names:
            if flag_name not in flags:
                raise TemplateError(f"{source}: missing required .if flag {flag_name!r}")
            raw_val = flags[flag_name]
            if isinstance(raw_val, bool):
                val = int(raw_val)
            elif isinstance(raw_val, int) and raw_val in (0, 1):
                val = raw_val
            else:
                raise TemplateError(
                    f"{source}: flag {flag_name!r} must be 0, 1, or bool; got {raw_val!r}"
                )
            normalized.append((flag_name, val))
        wanted = tuple(normalized)
        for item in candidates:
            if item.flags == wanted:
                return item
        raise TemplateError(f"{source}: no archetype variant matches flags {dict(wanted)}")


def _validate_disp4_opcode(word: int, scale: int, context: str) -> None:
    if word & 0x000F != 0:
        raise RelocationError(f"{context}: disp4_u placeholder word {word:#06x} has non-zero disp4")
    if scale == 1:
        valid = (word & 0xFF00) in (0x8000, 0x8400)
    elif scale == 2:
        valid = (word & 0xFF00) in (0x8100, 0x8500)
    else:
        valid = (word & 0xF000) in (0x1000, 0x5000)
    if not valid:
        raise RelocationError(
            f"{context}: opcode {word:#06x} is incompatible with disp4_u scale={scale}"
        )


def _apply_u32_be(buf: bytearray, off: int, abs_addr: int, value: int, context: str) -> None:
    if abs_addr % 4 != 0:
        raise RelocationError(f"{context}: u32_be address {abs_addr:#010x} is not 4B aligned")
    if int.from_bytes(buf[off : off + 4], "big") != 0:
        raise RelocationError(f"{context}: u32_be placeholder is non-zero")
    if not 0 <= value <= _U32_MAX:
        raise RelocationError(f"{context}: u32_be value {value:#x} out of range")
    buf[off : off + 4] = value.to_bytes(4, "big")


def _apply_u16_be(buf: bytearray, off: int, abs_addr: int, value: int, context: str) -> None:
    if abs_addr % 2 != 0:
        raise RelocationError(f"{context}: u16_be address {abs_addr:#010x} is not 2B aligned")
    if int.from_bytes(buf[off : off + 2], "big") != 0:
        raise RelocationError(f"{context}: u16_be placeholder is non-zero")
    if not 0 <= value <= _U16_MAX:
        raise RelocationError(f"{context}: u16_be value {value:#x} out of range")
    buf[off : off + 2] = value.to_bytes(2, "big")


def _apply_imm8_u(buf: bytearray, off: int, abs_addr: int, value: int, context: str) -> None:
    if abs_addr % 2 != 1:
        raise RelocationError(
            f"{context}: imm8_u address {abs_addr:#010x} must be the low byte of a 16-bit opcode"
        )
    if buf[off] != 0:
        raise RelocationError(f"{context}: imm8_u placeholder byte {buf[off]:#04x} is non-zero")
    if not 0 <= value <= _U8_MAX:
        raise RelocationError(f"{context}: imm8_u value {value:#x} out of [0, 255]")
    buf[off] = value


def _apply_imm8_s(buf: bytearray, off: int, abs_addr: int, value: int, context: str) -> None:
    if abs_addr % 2 != 1:
        raise RelocationError(
            f"{context}: imm8_s address {abs_addr:#010x} must be the low byte of a 16-bit opcode"
        )
    if buf[off] != 0:
        raise RelocationError(f"{context}: imm8_s placeholder byte {buf[off]:#04x} is non-zero")
    if not _S8_MIN <= value <= _S8_MAX:
        raise RelocationError(f"{context}: imm8_s value {value} out of [-128, 127]")
    buf[off] = value & 0xFF


def _apply_disp4_u(
    buf: bytearray,
    rel: Relocation,
    abs_addr: int,
    value: int,
    context: str,
) -> None:
    if abs_addr % 2 != 0:
        raise RelocationError(f"{context}: disp4_u address {abs_addr:#010x} is not 2B aligned")
    word = int.from_bytes(buf[rel.offset : rel.offset + 2], "big")
    _validate_disp4_opcode(word, rel.scale, context)
    if value < 0 or value % rel.scale != 0:
        raise RelocationError(
            f"{context}: disp4_u value {value} is negative or misaligned for scale={rel.scale}"
        )
    encoded = value // rel.scale
    if encoded > 15:
        raise RelocationError(
            f"{context}: disp4_u scaled displacement {encoded} exceeds 4-bit range [0, 15]"
        )
    buf[rel.offset : rel.offset + 2] = (word | encoded).to_bytes(2, "big")


def _apply_rel12w(buf: bytearray, off: int, abs_addr: int, value: int, context: str) -> None:
    if abs_addr % 2 != 0:
        raise RelocationError(
            f"{context}: rel12w instruction at {abs_addr:#010x} is not 2B aligned"
        )
    word = int.from_bytes(buf[off : off + 2], "big")
    if (word & 0xF000) not in (0xA000, 0xB000):
        raise RelocationError(f"{context}: rel12w opcode {word:#06x} is neither BRA nor BSR")
    if (word & 0x0FFF) != 0:
        raise RelocationError(f"{context}: rel12w placeholder word {word:#06x} has non-zero disp12")
    if not 0 <= value <= _U32_MAX:
        raise RelocationError(f"{context}: rel12w target {value:#x} out of 32-bit range")
    if value % 2 != 0:
        raise RelocationError(f"{context}: rel12w target {value:#010x} is not 2B aligned")
    delta = value - (abs_addr + 4)
    if delta % 2 != 0 or not _REL12W_MIN <= delta <= _REL12W_MAX:
        raise RelocationError(
            f"{context}: rel12w displacement {delta} (target {value:#010x} from "
            f"PC {abs_addr:#010x}) is outside [-4096, +4094]"
        )
    disp12 = (delta >> 1) & 0x0FFF
    buf[off : off + 2] = ((word & 0xF000) | disp12).to_bytes(2, "big")


def _apply_relocation(
    buf: bytearray,
    rel: Relocation,
    *,
    base_address: int,
    symbols: Mapping[str, int],
    template_id: str,
) -> None:
    context = f"{template_id}@{rel.offset:#x}({rel.kind.value} {rel.symbol})"
    if rel.symbol not in symbols:
        raise RelocationError(f"{context}: missing symbol {rel.symbol!r}")
    sym_val = symbols[rel.symbol]
    if isinstance(sym_val, bool) or not isinstance(sym_val, int):
        raise RelocationError(f"{context}: symbol {rel.symbol!r} is not an int: {sym_val!r}")
    value = sym_val + rel.addend
    off = rel.offset
    abs_addr = base_address + off
    if rel.kind is RelocationKind.U32_BE:
        _apply_u32_be(buf, off, abs_addr, value, context)
    elif rel.kind is RelocationKind.U16_BE:
        _apply_u16_be(buf, off, abs_addr, value, context)
    elif rel.kind is RelocationKind.IMM8_U:
        _apply_imm8_u(buf, off, abs_addr, value, context)
    elif rel.kind is RelocationKind.IMM8_S:
        _apply_imm8_s(buf, off, abs_addr, value, context)
    elif rel.kind is RelocationKind.DISP4_U:
        _apply_disp4_u(buf, rel, abs_addr, value, context)
    else:
        _apply_rel12w(buf, off, abs_addr, value, context)


def relocate_template(
    template: UnitTemplate,
    *,
    base_address: int,
    symbols: Mapping[str, int],
    span_size: int | None = None,
) -> bytes:
    """Relocate ``template`` to ``base_address`` using ``symbols`` with fail-closed checks."""
    if isinstance(base_address, bool) or not 0 <= base_address <= _U32_MAX:
        raise RelocationError(f"{template.template_id}: invalid base_address {base_address!r}")
    if base_address % template.align != 0:
        raise RelocationError(
            f"{template.template_id}: base_address {base_address:#010x} is not "
            f"{template.align}B aligned"
        )
    target_size = template.min_size if span_size is None else span_size
    if isinstance(target_size, bool) or target_size < template.min_size:
        raise RelocationError(
            f"{template.template_id}: span_size {target_size} is smaller than "
            f"template min_size {template.min_size}"
        )
    if base_address + target_size > _U32_MAX + 1:
        raise RelocationError(
            f"{template.template_id}: relocated span [{base_address:#x}, "
            f"{base_address + target_size:#x}) exceeds 32-bit address space"
        )
    buf = bytearray(template.raw_bytes)
    if target_size > template.min_size:
        buf.extend(bytes([template.fill]) * (target_size - template.min_size))
    for rel in template.relocations:
        _apply_relocation(
            buf,
            rel,
            base_address=base_address,
            symbols=symbols,
            template_id=template.template_id,
        )
    return bytes(buf)


def _relocation_to_dict(rel: Relocation) -> dict[str, object]:
    row: dict[str, object] = {
        "kind": rel.kind.value,
        "offset": rel.offset,
        "symbol": rel.symbol,
    }
    if rel.addend != 0:
        row["addend"] = rel.addend
    if rel.kind is RelocationKind.DISP4_U:
        row["scale"] = rel.scale
    return row


def _relocation_from_dict(raw: object, context: str) -> Relocation:
    if not isinstance(raw, dict):
        raise TemplateError(f"{context}: relocation entry must be a JSON object")
    allowed = {"offset", "kind", "symbol", "addend", "scale"}
    extra = set(raw) - allowed
    if extra:
        raise TemplateError(f"{context}: unknown relocation fields {sorted(extra)}")
    kind_raw = _require_nonempty_str(raw.get("kind"), f"{context}.kind")
    try:
        kind = RelocationKind(kind_raw)
    except ValueError as error:
        raise TemplateError(f"{context}: unknown relocation kind {kind_raw!r}") from error
    offset = _require_strict_int(raw.get("offset"), f"{context}.offset")
    symbol = _require_nonempty_str(raw.get("symbol"), f"{context}.symbol")
    addend = _require_strict_int(raw.get("addend", 0), f"{context}.addend")
    scale = _require_strict_int(raw.get("scale", 1), f"{context}.scale")
    return Relocation(offset=offset, kind=kind, symbol=symbol, addend=addend, scale=scale)


def bundle_to_dict(bundle: TemplateBundle) -> dict[str, object]:
    """Serialize ``TemplateBundle`` into a canonical JSON-compatible dictionary."""
    templates_doc: dict[str, object] = {}
    for item in sorted(bundle.templates, key=lambda entry: entry.template_id):
        templates_doc[item.template_id] = {
            "align": item.align,
            "bytes_b64": base64.b64encode(item.raw_bytes).decode("ascii"),
            "feature": item.feature,
            "fill": item.fill,
            "flags": dict(item.flags),
            "min_size": item.min_size,
            "relocations": [_relocation_to_dict(rel) for rel in item.relocations],
            "source": item.source,
            "source_sha256": item.source_sha256,
            "unit_key": item.unit_key,
        }
    return {
        "schema_version": bundle.schema_version,
        "templates": templates_doc,
    }


def _template_from_dict(template_id: str, raw: object) -> UnitTemplate:
    if not isinstance(raw, dict):
        raise TemplateError(f"template {template_id!r} must be a JSON object")
    required = {
        "align",
        "bytes_b64",
        "feature",
        "fill",
        "flags",
        "min_size",
        "relocations",
        "source",
        "source_sha256",
        "unit_key",
    }
    if set(raw) != required:
        raise TemplateError(
            f"template {template_id!r}: fields differ; "
            f"missing={sorted(required - set(raw))}; extra={sorted(set(raw) - required)}"
        )
    b64_text = _require_nonempty_str(raw["bytes_b64"], f"{template_id}.bytes_b64")
    try:
        raw_bytes = base64.b64decode(b64_text.encode("ascii"), validate=True)
    except ValueError as error:
        raise TemplateError(f"{template_id}.bytes_b64: invalid base64") from error
    min_size = _require_strict_int(raw["min_size"], f"{template_id}.min_size")
    if len(raw_bytes) != min_size:
        raise TemplateError(
            f"{template_id}: decoded byte length {len(raw_bytes)} != min_size {min_size}"
        )
    raw_flags = raw["flags"]
    if not isinstance(raw_flags, dict):
        raise TemplateError(f"{template_id}.flags: expected JSON object")
    flags = tuple(
        sorted(
            (
                _require_nonempty_str(k, f"{template_id}.flags"),
                _require_strict_int(v, f"{template_id}.flags[{k!r}]"),
            )
            for k, v in raw_flags.items()
        )
    )
    raw_relocs = raw["relocations"]
    if not isinstance(raw_relocs, list):
        raise TemplateError(f"{template_id}.relocations: expected JSON array")
    relocations = tuple(
        _relocation_from_dict(entry, f"{template_id}.relocations[{idx}]")
        for idx, entry in enumerate(raw_relocs)
    )
    return UnitTemplate(
        template_id=template_id,
        feature=_require_nonempty_str(raw["feature"], f"{template_id}.feature"),
        unit_key=_require_nonempty_str(raw["unit_key"], f"{template_id}.unit_key"),
        source=_require_nonempty_str(raw["source"], f"{template_id}.source"),
        source_sha256=_require_nonempty_str(raw["source_sha256"], f"{template_id}.source_sha256"),
        flags=flags,
        raw_bytes=raw_bytes,
        relocations=relocations,
        align=_require_strict_int(raw["align"], f"{template_id}.align"),
        fill=_require_strict_int(raw["fill"], f"{template_id}.fill"),
    )


def bundle_from_dict(raw: object) -> TemplateBundle:
    """Deserialize and strictly validate a ``TemplateBundle`` dictionary."""
    if not isinstance(raw, dict):
        raise TemplateError("template bundle root must be a JSON object")
    if set(raw) != {"schema_version", "templates"}:
        raise TemplateError(
            "template bundle root must contain only schema_version and templates; "
            f"got {sorted(raw)}"
        )
    schema_version = _require_strict_int(raw["schema_version"], "schema_version")
    raw_templates = raw["templates"]
    if not isinstance(raw_templates, dict) or not raw_templates:
        raise TemplateError("template bundle templates must be a non-empty JSON object")
    templates = tuple(
        _template_from_dict(
            _require_nonempty_str(template_id, "templates key"),
            entry,
        )
        for template_id, entry in sorted(raw_templates.items())
    )
    return TemplateBundle(schema_version=schema_version, templates=templates)


def dumps_bundle(bundle: TemplateBundle) -> str:
    """Encode ``TemplateBundle`` into deterministic compact JSON text."""
    encoded = json.dumps(bundle_to_dict(bundle), indent=2, sort_keys=True) + "\n"
    size = len(encoded.encode("utf-8"))
    if size > MAX_TEMPLATE_BUNDLE_BYTES:
        raise TemplateError(
            f"serialized template bundle size {size} bytes exceeds "
            f"limit {MAX_TEMPLATE_BUNDLE_BYTES} bytes"
        )
    return encoded


def loads_bundle(text: str) -> TemplateBundle:
    """Parse and validate a ``TemplateBundle`` from JSON text."""
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as error:
        raise TemplateError(f"invalid template bundle JSON: {error}") from error
    return bundle_from_dict(raw)


def load_bundle(path: Path | str) -> TemplateBundle:
    """Read, validate, and return a ``TemplateBundle`` from disk."""
    target = Path(path)
    try:
        raw_bytes = target.read_bytes()
    except OSError as error:
        raise TemplateError(f"cannot read template bundle {target}: {error}") from error
    if len(raw_bytes) > MAX_TEMPLATE_BUNDLE_BYTES:
        raise TemplateError(
            f"template bundle {target} size {len(raw_bytes)} bytes exceeds "
            f"limit {MAX_TEMPLATE_BUNDLE_BYTES} bytes"
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise TemplateError(f"template bundle {target} is not valid UTF-8: {error}") from error
    return loads_bundle(text)


def save_bundle(bundle: TemplateBundle, path: Path | str) -> None:
    """Write ``TemplateBundle`` deterministically to ``path``."""
    Path(path).write_bytes(dumps_bundle(bundle).encode("utf-8"))
