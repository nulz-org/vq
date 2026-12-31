"""Compose the exact JK08A CAN telemetry verification endpoint in memory."""

from __future__ import annotations

import argparse
import hashlib
from dataclasses import dataclass
from itertools import chain, pairwise
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from patches import byte_diff, launch_control
from patches.can_telemetry import (
    can_telemetry,
    can_telemetry_assembly,
    can_telemetry_layout,
    can_telemetry_profile,
)
from patches.core import layout as common
from patches.core import stock_can_bus
from tools.protocols import live_tuning_protocol
from tools.rom_builder import mailbox

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence


@dataclass(frozen=True)
class ExpectedComposition:
    blobs: Mapping[str, bytes]
    configuration: bytes
    mailbox_record: bytes


@dataclass(frozen=True)
class Composition:
    data: bytes
    base_sha256: str
    sha256: str
    configuration: bytes
    mailbox_record: bytes
    changed_bytes: int
    permitted_write_bytes: int
    instruction_count: int
    code_entry_count: int
    checksums_recalculated: bool = False


def _byte_order(value: str) -> Literal["big", "little"]:
    if value == "big":
        return "big"
    if value == "little":
        return "little"
    raise ValueError(f"unsupported byte order {value!r}")


def build_base_composition() -> bytes:
    return launch_control.compose().data


def composition_write_ranges(
    layout: can_telemetry_layout.Layout,
) -> tuple[common.AddressRange, ...]:
    ranges = [
        common.AddressRange(unit.span.start, unit.span.end, f"assembly.{unit.key}")
        for unit in layout.assembly_units
    ]
    ranges.append(layout.configuration)
    if layout.mailbox_record_address is not None:
        ranges.append(
            common.AddressRange(
                layout.mailbox_record_address,
                layout.mailbox_record_address + 4,
                "mailbox_record",
            )
        )
    ranges.extend(
        common.AddressRange(hook.address, hook.address + hook.width, f"hook.{hook.key}")
        for hook in layout.hooks
    )
    ranges.sort(key=lambda item: (item.start, item.end, item.key))
    for left, right in pairwise(ranges):
        if left.overlaps(right):
            raise ValueError(f"telemetry writes overlap: {left.key} and {right.key}")
    return tuple(ranges)


def validated_blobs(
    layout: can_telemetry_layout.Layout,
    blobs: Mapping[str, bytes | bytearray | memoryview],
) -> dict[str, bytes]:
    expected = set(layout.assembly_unit_by_key)
    if set(blobs) != expected:
        raise ValueError(
            f"assembly blob set differs; missing={sorted(expected - set(blobs))}; "
            f"extra={sorted(set(blobs) - expected)}"
        )
    return {
        unit.key: can_telemetry_layout.validate_assembled_blob(unit, blobs[unit.key])
        for unit in layout.assembly_units
    }


def _require_telemetry_mailbox_free(
    rom: str,
    role: str,
    mailbox_index: int,
    scan: mailbox.MailboxTableScan,
) -> None:
    record_address = scan.spec.record_address_for(mailbox_index)
    if record_address is not None:
        if mailbox_index not in scan.table_free_mailboxes:
            record = scan.records[mailbox_index - 1]
            if mailbox_index in scan.occupied_mailboxes and record.is_inactive:
                raise ValueError(
                    f"{rom}: telemetry {role} mailbox {mailbox_index} is occupied via "
                    f"HCAN1 aliasing (entries {scan.aliased_to_mb1_entries})"
                )
            raise ValueError(
                f"{rom}: telemetry {role} mailbox {mailbox_index} ROM record at "
                f"{record_address:#010x} is not inactive "
                f"(expected {mailbox.STOCK_INACTIVE_RECORD:#010x}, got {record.raw_word:#010x})"
            )
    elif mailbox_index not in scan.off_table_free_mailboxes and not (
        role == "control RX" and mailbox_index in scan.off_table_rx_only_mailboxes
    ):
        raise ValueError(
            f"{rom}: telemetry {role} mailbox {mailbox_index} is not available off-table"
        )


def _validate_can_ids(
    layout: can_telemetry_layout.Layout,
    base: bytes,
    model: can_telemetry.Configuration,
) -> None:
    identifiers = [
        *((f"frame{offset}", model.can_id + offset) for offset in range(10)),
        ("response", model.can_id + live_tuning_protocol.LIVE_TUNING_RESPONSE_OFFSET),
        ("control", model.control_can_id),
    ]
    for role, identifier in identifiers:
        if identifier >= 0x700:
            raise ValueError(
                f"{layout.rom}: telemetry {role} CAN ID {identifier:#05x} "
                "must be below 0x700 (reserved diagnostic range)"
            )

    spec = layout.resolve_mailbox_table_spec(len(base))
    scan = mailbox.scan_mailbox_table(base, spec)
    _require_telemetry_mailbox_free(layout.rom, "TX", layout.mailbox_index, scan)
    _require_telemetry_mailbox_free(layout.rom, "control RX", layout.control_mailbox, scan)

    for record in scan.records:
        if record.is_inactive:
            continue
        for role, identifier in identifiers:
            if identifier == record.can_id:
                raise ValueError(
                    f"{layout.rom}: telemetry {role} CAN ID {identifier:#05x} "
                    f"conflicts with stock HCAN1 mailbox {record.physical_mailbox} "
                    f"({record.direction}, ROM record {record.entry_index + 1})"
                )
    mailbox.verify_can_id_window(
        scan,
        base_can_id=model.can_id,
        window_end=model.control_can_id,
    )
    stock_can_bus.validate_against_stock_bus(layout.rom, "telemetry", identifiers)


def validated_configuration(
    configuration: can_telemetry.Configuration | bytes | bytearray | memoryview | None,
    *,
    layout: can_telemetry_layout.Layout,
    base: bytes,
) -> tuple[can_telemetry.Configuration, bytes]:
    manifest = can_telemetry_profile.load_manifest()
    if configuration is None:
        configuration = can_telemetry.default_configuration()
    if isinstance(configuration, can_telemetry.Configuration):
        model = configuration
        data = model.to_bytes(manifest)
    else:
        data = bytes(configuration)
        model = can_telemetry.Configuration.from_bytes(data, manifest)
    if not model.is_valid(manifest) or model.to_bytes(manifest) != data:
        raise ValueError("CAN telemetry configuration round trip differs")
    _validate_can_ids(layout, base, model)
    return model, data


def build_expected(
    layout: can_telemetry_layout.Layout,
    base: bytes,
    blobs: Mapping[str, bytes],
    configuration: bytes,
    mailbox_record: bytes,
) -> bytes:
    data = bytearray(base)
    order = _byte_order(layout.byte_order)
    for unit in layout.assembly_units:
        data[unit.span.start : unit.span.end] = blobs[unit.key]
    data[layout.configuration.start : layout.configuration.end] = configuration
    if layout.mailbox_record_address is not None:
        start = layout.mailbox_record_address
        data[start : start + 4] = mailbox_record
    for hook in layout.hooks:
        data[hook.address : hook.address + hook.width] = hook.replacement.to_bytes(
            hook.width, order
        )
    return bytes(data)


def _validate_write_set(
    base: bytes,
    composed: bytes,
    ranges: Iterable[common.AddressRange],
) -> tuple[int, int]:
    permitted = set(chain.from_iterable(range(item.start, item.end) for item in ranges))
    changed = byte_diff.diff_offsets(base, composed)
    outside = changed - permitted
    if outside:
        raise ValueError(f"telemetry composition changes undeclared byte at {min(outside):#x}")
    return len(changed), len(permitted)


def _validate_instruction_placement(
    layout: can_telemetry_layout.Layout,
    composed: bytes,
    blobs: Mapping[str, bytes],
) -> tuple[int, int]:
    parsed = can_telemetry_assembly.validate_assembly_sources(layout)
    can_telemetry_assembly.validate_instruction_semantics(layout, parsed, blobs)
    instructions = 0
    entries: set[int] = set()
    for unit in layout.assembly_units:
        unit_instructions = {
            item.address for item in parsed[unit.key].statements if item.kind == "instruction"
        }
        for item in parsed[unit.key].statements:
            if item.kind != "instruction":
                continue
            offset = item.address - unit.span.start
            if (
                composed[item.address : item.address + item.size]
                != blobs[unit.key][offset : offset + item.size]
            ):
                raise ValueError(f"{unit.key}: instruction bytes differ at {item.address:#x}")
            instructions += 1
        for key in unit.code_regions:
            entry = layout.code_region_by_key[key].entry
            if entry not in unit_instructions:
                raise ValueError(f"{key}: code entry is not an instruction")
            entries.add(entry)
    if instructions != layout.assembled_instruction_count:
        raise ValueError(
            f"instruction count is {instructions}, expected {layout.assembled_instruction_count}"
        )
    return instructions, len(entries)


def validate_composed(
    layout: can_telemetry_layout.Layout,
    base: bytes,
    composed: bytes,
    expected_parts: ExpectedComposition,
) -> tuple[int, int, int, int]:
    if len(composed) != len(base):
        raise ValueError("telemetry composition length differs from its base")
    expected = build_expected(
        layout,
        base,
        expected_parts.blobs,
        expected_parts.configuration,
        expected_parts.mailbox_record,
    )
    if composed != expected:
        first = byte_diff.first_diff_offset(composed, expected)
        raise ValueError(f"telemetry composition differs at {first:#x}")
    order = _byte_order(layout.byte_order)
    for hook in layout.hooks:
        actual = int.from_bytes(composed[hook.address : hook.address + hook.width], order)
        if actual != hook.replacement:
            raise ValueError(f"{hook.key}: composed hook differs")
    if layout.mailbox_record_address is not None:
        start = layout.mailbox_record_address
        if composed[start : start + 4] != expected_parts.mailbox_record:
            raise ValueError(f"mailbox-{layout.mailbox_index} record differs")
    if (
        composed[layout.reserved_rom.start : layout.reserved_rom.end]
        != bytes([0xFF]) * layout.reserved_rom.size
    ):
        raise ValueError("telemetry future ROM reserve is not erased")
    instructions, entries = _validate_instruction_placement(layout, composed, expected_parts.blobs)
    changed, permitted = _validate_write_set(base, composed, composition_write_ranges(layout))
    return changed, permitted, instructions, entries


def compose(
    layout: can_telemetry_layout.Layout | None = None,
    base: bytes | bytearray | memoryview | None = None,
    blobs: Mapping[str, bytes | bytearray | memoryview] | None = None,
    configuration: can_telemetry.Configuration | bytes | bytearray | memoryview | None = None,
) -> Composition:
    layout = layout or can_telemetry_layout.load_layout()
    base_bytes = build_base_composition() if base is None else bytes(base)
    base_bytes = can_telemetry_layout.validate_base_composition(layout, base_bytes)
    validated_unit_blobs = validated_blobs(
        layout, blobs or can_telemetry_assembly.load_payloads(layout)
    )
    model, configuration_bytes = validated_configuration(
        configuration, layout=layout, base=base_bytes
    )
    mailbox_record = model.mailbox_record() if layout.mailbox_record_address is not None else b""
    data = build_expected(
        layout, base_bytes, validated_unit_blobs, configuration_bytes, mailbox_record
    )
    changed, permitted, instructions, entries = validate_composed(
        layout,
        base_bytes,
        data,
        ExpectedComposition(
            blobs=validated_unit_blobs,
            configuration=configuration_bytes,
            mailbox_record=mailbox_record,
        ),
    )
    output_sha256 = hashlib.sha256(data).hexdigest()
    if (
        model == can_telemetry.default_configuration()
        and layout.expected_composition_sha256
        not in {
            "0" * 64,
            output_sha256,
        }
    ):
        raise ValueError(
            f"default telemetry composition SHA-256 is {output_sha256}, "
            f"expected {layout.expected_composition_sha256}"
        )
    return Composition(
        data=data,
        base_sha256=hashlib.sha256(base_bytes).hexdigest(),
        sha256=output_sha256,
        configuration=configuration_bytes,
        mailbox_record=mailbox_record,
        changed_bytes=changed,
        permitted_write_bytes=permitted,
        instruction_count=instructions,
        code_entry_count=entries,
    )


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payloads", type=Path, default=can_telemetry_assembly.DEFAULT_PAYLOADS)
    args = parser.parse_args(argv)
    layout = can_telemetry_layout.load_layout()
    result = compose(
        layout=layout, blobs=can_telemetry_assembly.load_payloads(layout, args.payloads)
    )
    print(
        "status=PASS"
        f" rom={layout.rom}"
        f" base_sha256={result.base_sha256}"
        f" in_memory_sha256={result.sha256}"
        f" changed_bytes={result.changed_bytes}"
        f" permitted_write_bytes={result.permitted_write_bytes}"
        f" instructions={result.instruction_count}"
        f" entries={result.code_entry_count}"
    )
    print("flashable=false checksums_recalculated=false no ROM file was written")


_validated_blobs = validated_blobs
_validated_configuration = validated_configuration
_build_expected = build_expected

if __name__ == "__main__":
    main()
