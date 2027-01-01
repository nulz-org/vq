"""Source binding, telemetry-table rendering, and unit projection for runtime targets."""

from __future__ import annotations

from typing import TYPE_CHECKING

from patches import (
    can_telemetry,
    map_switching,
    registry,
    rom_address_profiles,
    target_symbols,
)
from patches._runtime_targets_types import (
    BIT_MOVE_TABLE_OFFSET,
    ZERO_SHA256,
    RuntimeTargetError,
    _sha256,
    bit_moves,
)
from patches.core import assembly as core_assembly
from patches.core import layout as core_layout

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from pathlib import Path


def resolve_patch_source(name: str, *, feature_key: str | None = None) -> Path:
    return registry.resolve_assembly_source(name, feature_key=feature_key)


def _read_source(name: str, *, feature_key: str | None = None) -> str:
    return resolve_patch_source(name, feature_key=feature_key).read_text(encoding="utf-8")


def _bind_target_source(
    rom: str,
    source_name: str,
    *,
    feature_key: str | None = None,
    equ_header: str | None = None,
) -> str:
    """Combine a target's ``.equ`` symbol header with a symbolic ``.s`` template."""
    header = target_symbols.render_equ_header(rom) if equ_header is None else equ_header
    return header + "\n" + _read_source(source_name, feature_key=feature_key)


def _envelope_offsets(profile: rom_address_profiles.AddressProfile) -> tuple[int, int]:
    base_map = map_switching.load_layout()
    return (
        profile.injected_rom.start - base_map.free_rom.start,
        profile.injected_ram.start - base_map.ram.reservation.start,
    )


def _can_rom_offset(profile: rom_address_profiles.AddressProfile) -> int:
    if profile.injected_can_rom is not None:
        return profile.injected_can_rom.start - can_telemetry.load_layout().owned_rom.start
    return _envelope_offsets(profile)[0]


def _telemetry_table_slots(
    profile: rom_address_profiles.AddressProfile,
) -> tuple[can_telemetry.Manifest, dict[tuple[int, int], int]]:
    manifest = can_telemetry.load_manifest()
    _rom_offset, ram_offset = _envelope_offsets(profile)
    can_rom_offset = _can_rom_offset(profile)
    can_state_zero = can_telemetry.load_layout().ram.state.start + ram_offset + 0x1E
    target_sources = profile.telemetry_source_by_name
    slot_addrs: dict[tuple[int, int], int] = {}
    for field_item in manifest.fields:
        if field_item.kind == "ecu_ram":
            base_addr = target_sources.get(field_item.name, profile.telemetry_zero_source)
            if base_addr is None:
                raise RuntimeTargetError(
                    f"{profile.rom}: telemetry field {field_item.name} has no source"
                )
        elif field_item.kind == "rom_configuration":
            base_addr = field_item.source + can_rom_offset
        elif not profile.capabilities.rolling_launch and field_item.name in (
            "rolling_launch_phase",
            "rolling_launch_abort_reason",
        ):
            base_addr = can_state_zero
        else:
            base_addr = field_item.source + ram_offset
        for index in range(field_item.width):
            slot_addrs[(field_item.frame, field_item.offset + index)] = base_addr + index
    return manifest, slot_addrs


def encode_relocated_telemetry_tables(
    profile: rom_address_profiles.AddressProfile,
    span_size: int,
    *,
    fill: int = 0xFF,
) -> bytes:
    """Encode the relocated 9x8 pointer table and bit-move descriptors directly in Python."""
    manifest, slot_addrs = _telemetry_table_slots(profile)
    moves = bit_moves(profile.layout_id)
    needed = BIT_MOVE_TABLE_OFFSET + (len(moves) + 1) * 4
    if span_size < needed:
        raise RuntimeTargetError(
            f"{profile.rom}: telemetry tables span {span_size} is smaller than {needed}"
        )
    buf = bytearray([fill] * span_size)
    offset = 0
    for frame in manifest.frames:
        for byte_off in range(8):
            buf[offset : offset + 4] = slot_addrs[(frame.frame, byte_off)].to_bytes(4, "big")
            offset += 4
    if offset != BIT_MOVE_TABLE_OFFSET:
        raise RuntimeTargetError(
            f"{profile.rom}: telemetry pointer table ended at {offset:#x}, "
            f"expected {BIT_MOVE_TABLE_OFFSET:#x}"
        )
    for move in moves:
        buf[offset : offset + 4] = move.to_descriptor_bytes()
        offset += 4
    buf[offset : offset + 4] = b"\xff\xff\xff\xff"
    return bytes(buf)


def _render_relocated_telemetry_tables(profile: rom_address_profiles.AddressProfile) -> str:
    """Generate the relocated 9x8 CAN telemetry pointer and bit-move descriptor tables."""
    manifest, slot_addrs = _telemetry_table_slots(profile)
    can_rom_offset = _can_rom_offset(profile)
    lines = [
        f"// Relocated CAN Telemetry v3 source-pointer table for {profile.rom}.",
        f".org 0x{manifest.table_address + can_rom_offset:08X}",
        "telemetry_frame_source_table:",
    ]
    for frame in manifest.frames:
        addrs = ", ".join(f"0x{slot_addrs[(frame.frame, off)]:08X}" for off in range(8))
        lines.append(
            f"// Frame {frame.frame} (base+0x{frame.frame:X}, {frame.name}, "
            f"div={frame.rate_div}, phase={frame.phase})"
        )
        lines.append(f".long {addrs}")
    moves = bit_moves(profile.layout_id)
    lines.extend(
        (
            "",
            "// Per-layout 1-bit field normalization table: [frame, offset, src_mask, wire_mask].",
            f".org 0x{manifest.table_address + can_rom_offset + BIT_MOVE_TABLE_OFFSET:08X}",
            "telemetry_bit_move_table:",
        )
    )
    for move in moves:
        lines.append(
            f"// {move.field}: frame {move.frame}, offset {move.offset}, "
            f"bit {move.source_bit} -> wire bit {move.wire_bit}"
        )
        lines.append(
            f".byte 0x{move.frame:02X}, 0x{move.offset:02X}, "
            f"0x{move.source_mask:02X}, 0x{move.wire_mask:02X}"
        )
    lines.append(".byte 0xFF, 0xFF, 0xFF, 0xFF")
    return "\n".join(lines) + "\n"


def _source_literals(
    source_texts: Mapping[str, str],
    units: Iterable[core_layout.AssemblyUnit],
) -> tuple[tuple[str, tuple[tuple[str, int], ...]], ...]:
    result = []
    for unit in units:
        parsed = core_assembly.parse_source_text(
            source_texts[unit.key],
            unit.source,
            unit.span.start,
            unit.span.end,
        )
        literals = {} if unit.key == "tables" else core_assembly.long_literals(parsed)
        result.append((unit.key, tuple(sorted(literals.items()))))
    return tuple(result)


def _projected_unit(
    unit: core_layout.AssemblyUnit,
    source: str,
    bounds: tuple[int, int],
    payloads: Mapping[str, bytes] | None,
) -> core_layout.AssemblyUnit:
    start, end = bounds
    parsed = core_assembly.parse_source_text(source, unit.source, start, end)
    blob = None if payloads is None else payloads.get(unit.key)
    return core_layout.AssemblyUnit(
        key=unit.key,
        source=unit.source,
        span=core_layout.AddressRange(start, end, f"assembly.{unit.key}"),
        fill=unit.fill,
        language=unit.language,
        expected_sha256=ZERO_SHA256 if blob is None else _sha256(blob),
        instruction_count=parsed.instruction_count,
        data_bytes=parsed.data_bytes,
        code_regions=tuple(unit.code_regions),
    )


def _shift_range(item: core_layout.AddressRange, delta: int) -> core_layout.AddressRange:
    return core_layout.AddressRange(item.start + delta, item.end + delta, item.key)
