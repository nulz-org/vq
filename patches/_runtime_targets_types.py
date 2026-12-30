"""Types, constants, binding accessors, and payload lock loader for runtime targets."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, ParamSpec, TypeVar

from patches import rom_address_profiles, runtime_bindings, target_symbols
from patches.can_telemetry import can_telemetry_profile
from patches.core import assembly as core_assembly
from tools import rom_builder

if TYPE_CHECKING:
    from collections.abc import Callable

    from romcore import rom as romkit
    from romcore import rom_checksums

    from patches.can_telemetry import can_telemetry_layout
    from patches.launch_control import launch_control_layout
    from patches.live_tuning.live_tuning_layout import Layout as LiveTuningLayout
    from patches.map_switching import map_switching_layout
    from patches.rotational_idle.rotational_idle_layout import Layout as RotationalIdleLayout

_P = ParamSpec("_P")
_R = TypeVar("_R")

DEFAULT_TEMPLATES = Path(__file__).with_name("archetype-templates.json")
EXACT_FAMILY = "sh7058_7mfkavn86"
RELOCATED_8MFK_FAMILY = "sh7058_8mfk"
SH7059_1ND_FAMILY = "sh7059_1nd"
SH7059_1ME3B_FAMILY = "sh7059_1me3b"
SH7059_1EK7A_FAMILY = "sh7059_1ek7a"
SH7058_JK78C_FAMILY = "sh7058_jk78c"
EXACT_ROMS = ("JK00A", "JK03A", "JK03B", "JK08A")
RELOCATED_8MFK_ROMS = ("JK00C", "JK00D")
SH7059_1ND_ROMS = ("1ND0A", "1ND3B", "JU66B")
SH7059_1ME3B_ROMS = ("1ME3B",)
SH7059_1EK7A_ROMS = ("1EK7A",)
SH7058_JK78C_ROMS = ("JK78C",)
VQ37_RUNTIME_ROMS = SH7059_1ND_ROMS + SH7059_1ME3B_ROMS + SH7059_1EK7A_ROMS + SH7058_JK78C_ROMS
VQ37_MAP_VARIANTS = rom_address_profiles.VQ37_MAP_VARIANTS
RELOCATED_ROMS = RELOCATED_8MFK_ROMS + VQ37_RUNTIME_ROMS
SUPPORTED_ROMS = EXACT_ROMS + RELOCATED_ROMS
ZERO_SHA256 = "0" * 64

CAN_DYNAMIC_WINDOW_START = target_symbols.CAN_DYNAMIC_WINDOW_START
SH7059_CAN_DYNAMIC_WINDOW_START = target_symbols.SH7059_CAN_DYNAMIC_WINDOW_START

# The dual-CVTC layout reuses the canonical exhaust-target family
# allocation for the target intake-cam family and allocates separate
# storage for the target exhaust-cam family.
INTAKE_CVTC_TARGET_NAME = "Intake CVTC Target - Main"

# The SH7059 VQ37 layouts switch the four 8x8 state-code ignition surfaces
# through an adapter of their own. Its source names the stock lookup and each
# table base of the template layout and the canonical coordinate of each
# pointer table; the projection binds all of them from the address profile.
IGNITION_STATE_ADAPTER_SOURCE = "map-switching-ignition-state-adapter.s"
IGNITION_STATE_TEMPLATE_LAYOUT = "1nd"
IGNITION_STATE_TEMPLATE_LOOKUP = 0x000285B4
IGNITION_STATE_FAMILY_NAMES = {
    "ignition_surface_state_3": "Ignition Timing Surface - VVEL State Code 3",
    "ignition_surface_state_4": "Ignition Timing Surface - VVEL State Code 4",
    "ignition_surface_state_5": "Ignition Timing Surface - VVEL State Code 5",
    "ignition_surface_state_6_7": "Ignition Timing Surface - VVEL State Codes 6 and 7",
}

# The selector host aborts while the MAIN switch bit of the ASCD flag byte is
# set. Its canonical source tests the bit of the canonical layout, and each
# target tests the bit of its own layout.
ASCD_STATE = "ascd_state/ram"
CANONICAL_ASCD_MAIN_MASK = 0x80
# A one-bit telemetry field carries the bit of the canonical layout, which the
# hosts decode. Layouts whose ECU RAM keeps the bit in another position supply
# 4-byte descriptors [frame, offset, src_mask, wire_mask] in the per-layout
# telemetry_bit_move_table (terminated by frame=0xFF).
BIT_MOVE_TABLE_OFFSET = 0x120


class RuntimeTargetError(ValueError):
    """Raised when a target projection or payload lock is incomplete."""


def _binding(read: Callable[_P, _R], *args: _P.args, **kwargs: _P.kwargs) -> _R:
    """Read a generated binding without loading the knowledge model."""
    try:
        return read(*args, **kwargs)
    except runtime_bindings.RuntimeBindingsError as error:
        raise RuntimeTargetError(f"runtime bindings: {error}") from error


@cache
def canonical_symbols(feature: str) -> dict[str, int]:
    """{key: value} of the JK08A target of a feature: symbol addresses,
    numbers, and record words."""
    return _binding(runtime_bindings.canonical_symbols, feature)


@cache
def map_hook_keys(rom: str) -> dict[int, str]:
    """{JK08A hook word: key} of the map hooks of the layout of a ROM."""
    return _binding(runtime_bindings.map_hook_keys, rom)


@cache
def ignition_state_template() -> dict[str, tuple[int, int]]:
    """{family key: (table, pointer table)} that the ignition state adapter
    source names: the table base of each state-code family on the template
    layout and the pointer table of its storage there, less the ROM
    relocation of the layout."""
    return _binding(runtime_bindings.ignition_state_template)


@dataclass(frozen=True)
class RuntimeTarget:
    rom: str
    family: str
    stock_image: romkit.Image
    checksum_layout: rom_checksums.ChecksumLayout
    map_layout: map_switching_layout.Layout
    launch_control_layout: launch_control_layout.Layout | None
    telemetry_layout: can_telemetry_layout.Layout | None
    map_payloads: dict[str, bytes]
    launch_control_payloads: dict[str, bytes]
    telemetry_payloads: dict[str, bytes]
    rotational_idle_layout: RotationalIdleLayout | None = None
    rotational_idle_payloads: dict[str, bytes] = field(default_factory=dict)
    live_tuning_layout: LiveTuningLayout | None = None
    live_tuning_payloads: dict[str, bytes] | None = None

    def layout_for(self, feature_key: str) -> object | None:
        return {
            "map_switching": self.map_layout,
            "launch_control": self.launch_control_layout,
            "can_telemetry": self.telemetry_layout,
            "rotational_idle": self.rotational_idle_layout,
            "live_tuning": self.live_tuning_layout,
        }[feature_key]

    def payloads_for(self, feature_key: str) -> dict[str, bytes] | None:
        return {
            "map_switching": self.map_payloads,
            "launch_control": self.launch_control_payloads,
            "can_telemetry": self.telemetry_payloads,
            "rotational_idle": self.rotational_idle_payloads,
            "live_tuning": self.live_tuning_payloads,
        }[feature_key]


@dataclass(frozen=True)
class BitMove:
    """One data-driven bit normalization entry for a CAN Telemetry v3 core field."""

    field: str
    frame: int
    offset: int
    source_bit: int
    wire_bit: int

    @property
    def source_mask(self) -> int:
        return 1 << self.source_bit

    @property
    def wire_mask(self) -> int:
        return 1 << self.wire_bit

    def to_descriptor_bytes(self) -> bytes:
        return bytes((self.frame, self.offset, self.source_mask, self.wire_mask))


def _sha256(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


@cache
def load_template_bundle(path: Path | str = DEFAULT_TEMPLATES) -> rom_builder.TemplateBundle:
    """Load and validate the committed Layer-0 SH-2E archetype template bundle."""
    try:
        return rom_builder.load_bundle(path)
    except rom_builder.RomBuilderError as error:
        raise RuntimeTargetError(
            f"archetype template bundle cannot be loaded: {path}: {error}"
        ) from error


def template_source_sha256(
    source_name: str,
    *,
    source_path: Path,
) -> str:
    """Hash a template .s file together with any included C identity header."""
    raw = source_path.read_bytes()
    hasher = hashlib.sha256()
    hasher.update(raw)
    for raw_line in raw.decode("utf-8").splitlines():
        stripped = core_assembly.strip_comment(raw_line).strip()
        inc = core_assembly.INCLUDE_RE.fullmatch(stripped)
        if inc is not None:
            header_path = source_path.parent / inc.group("name")
            if not header_path.is_file():
                raise RuntimeTargetError(
                    f"{source_name}: included header {inc.group('name')!r} is missing"
                )
            hasher.update(b"\x00")
            hasher.update(inc.group("name").encode("ascii"))
            hasher.update(b"\x00")
            hasher.update(header_path.read_bytes())
    return hasher.hexdigest()


@cache
def ascd_main_mask(layout: str) -> int:
    """The mask of the MAIN switch bit of the ASCD flag byte on a layout."""
    return 1 << _binding(runtime_bindings.layout, layout)["ascd_main_bit"]


@cache
def field_bits(layout: str) -> dict[str, tuple[int, int]]:
    """{field: (source bit, wire bit)} of the one-bit telemetry fields that a
    layout reads: the bit of the layout and the bit of the canonical layout,
    which the wire carries."""
    wire = _binding(runtime_bindings.layout, runtime_bindings.CANONICAL)["field_bits"]
    return {
        field_name: (bit, wire[field_name])
        for field_name, bit in _binding(runtime_bindings.layout, layout)["field_bits"].items()
    }


@cache
def bit_moves(layout: str) -> tuple[BitMove, ...]:
    """The data-driven capture bit moves of a layout in (frame, offset) order:
    one entry for each one-bit ECU RAM field whose source bit differs from its
    canonical 7MFK wire bit."""
    manifest = can_telemetry_profile.load_manifest()
    fields = {item.name: item for item in manifest.fields}
    moves: list[BitMove] = []
    for name, (bit, wire) in field_bits(layout).items():
        if bit == wire:
            continue
        field_item = fields.get(name)
        if (
            field_item is None
            or not 0 <= field_item.frame < manifest.core_frame_count
            or not 0 <= field_item.offset <= 7
            or field_item.width != 1
            or field_item.kind != "ecu_ram"
        ):
            raise RuntimeTargetError(f"{name}: expected one core byte field of ECU RAM")
        moves.append(
            BitMove(
                field=name,
                frame=field_item.frame,
                offset=field_item.offset,
                source_bit=bit,
                wire_bit=wire,
            )
        )
    return tuple(sorted(moves, key=lambda move: (move.frame, move.offset)))
