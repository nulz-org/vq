"""Many-to-many identity model separating ECM ``code_layout_id`` and ``checksum_layout_id``.

Models the 34 ECM ``code_layout_id`` families declared in ``rom-images/homology.toml``
and the 36 ``checksum_layout_id`` schemes declared in ``patches/checksum-layouts.toml``
as distinct many-to-many identifiers rather than assuming a 1:1 mapping.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from . import rom_checksums, rom_homology

if TYPE_CHECKING:
    from collections.abc import Mapping


class LayoutModelError(ValueError):
    """Raised when ECM code-layout and checksum-layout registries disagree."""


@dataclass(frozen=True)
class RomLayoutBinding:
    """Explicit binding of one active ECM ROM to its code and checksum layouts."""

    rom: str
    family: str
    code_layout_id: str
    checksum_layout_id: str
    mcu: str
    flash_size: int
    canonical_rom: str


@dataclass(frozen=True)
class CodeLayoutInfo:
    """Declarative metadata for one ECM ``code_layout_id``."""

    code_layout_id: str
    family: str
    canonical_rom: str
    mcu: str
    flash_size: int
    roms: tuple[str, ...]
    checksum_layout_by_rom: tuple[tuple[str, str], ...]
    default_checksum_layout_id: str
    checksum_layout_ids: tuple[str, ...]
    exact_ranges: tuple[tuple[int, int], ...]

    @property
    def rom_checksum_map(self) -> dict[str, str]:
        return dict(self.checksum_layout_by_rom)

    @property
    def low_rom_stamp_masks(self) -> tuple[tuple[int, int], ...]:
        """Return half-open gaps inside ``[0x000000, 0x007000)`` not covered by ``exact_ranges``."""
        if not self.exact_ranges:
            return ()
        immutable_end = rom_checksums.HITACHI_LOW_ROM_IMMUTABLE_END
        masks: list[tuple[int, int]] = []
        cursor = 0
        for start, end in sorted(self.exact_ranges):
            if start >= immutable_end:
                break
            if start > cursor:
                masks.append((cursor, min(start, immutable_end)))
            cursor = max(cursor, min(end, immutable_end))
        if cursor < immutable_end:
            masks.append((cursor, immutable_end))
        return tuple(masks)


@dataclass(frozen=True)
class LayoutIdentityModel:
    """Many-to-many index over ECM ``code_layout_id`` and ``checksum_layout_id`` schemes."""

    by_rom: Mapping[str, RomLayoutBinding]
    by_code_layout: Mapping[str, CodeLayoutInfo]
    checksum_layouts_by_code_layout: Mapping[str, tuple[str, ...]]
    code_layouts_by_checksum_layout: Mapping[str, tuple[str, ...]]

    @property
    def code_layout_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self.by_code_layout))

    @property
    def checksum_layout_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self.code_layouts_by_checksum_layout))

    def binding_for_rom(self, rom: str) -> RomLayoutBinding:
        key = str(rom).upper()
        try:
            return self.by_rom[key]
        except KeyError as error:
            raise LayoutModelError(f"no ECM layout binding registered for ROM {rom!r}") from error

    def code_layout(self, code_layout_id: str) -> CodeLayoutInfo:
        try:
            return self.by_code_layout[code_layout_id]
        except KeyError as error:
            raise LayoutModelError(f"unknown ECM code_layout_id {code_layout_id!r}") from error


def _parse_range_token(token: str, context: str) -> tuple[int, int]:
    parts = token.split(":")
    if len(parts) != 2:
        raise LayoutModelError(f"{context}: invalid range {token!r}")
    start, end = int(parts[0], 16), int(parts[1], 16)
    if start < 0 or end <= start:
        raise LayoutModelError(f"{context}: non-increasing range {token!r}")
    return start, end


def _geometry_signature(layout: rom_checksums.ChecksumLayout) -> object:
    """Prefix-free mathematical checksum geometry signature of a ``ChecksumLayout``."""
    return (
        layout.rom_size,
        layout.recalculation_order,
        layout.sum16_domains,
        layout.runtime32_domains,
    )


def _parse_exact_ranges(
    raw_ranges: object,
    family_key: str,
) -> tuple[tuple[int, int], ...]:
    if raw_ranges is None:
        return ()
    if not isinstance(raw_ranges, (list, tuple)):
        raise LayoutModelError(f"homology family {family_key!r}: malformed exact_ranges")
    return tuple(
        _parse_range_token(str(tok), f"homology.{family_key}.exact_ranges") for tok in raw_ranges
    )


def _extract_code_layout_groups(
    families: Mapping[str, Mapping[str, object]],
) -> dict[str, tuple[str, str, str, int, tuple[str, ...], tuple[tuple[int, int], ...]]]:
    groups: dict[str, tuple[str, str, str, int, tuple[str, ...], tuple[tuple[int, int], ...]]] = {}
    for family_key, raw in sorted(families.items()):
        if raw.get("module") == "tcm":
            continue
        mcu = str(raw["mcu"])
        raw_flash_size = raw.get("flash_size")
        if type(raw_flash_size) is not int:
            raise LayoutModelError(f"homology family {family_key!r}: invalid flash_size")
        flash_size = raw_flash_size
        raw_members = raw.get("members")
        raw_layouts = raw.get("layouts")
        if not isinstance(raw_members, list) or not isinstance(raw_layouts, dict):
            raise LayoutModelError(f"homology family {family_key!r}: malformed members/layouts")
        members = tuple(str(item).upper() for item in raw_members)
        exact_ranges = _parse_exact_ranges(raw.get("exact_ranges"), family_key)
        same_addr = bool(raw.get("same_address_inheritance", True))
        if same_addr:
            if len(raw_layouts) != 1:
                raise LayoutModelError(
                    f"homology family {family_key!r}: exact-code family must declare 1 layout"
                )
            lid, canonical = next(iter(raw_layouts.items()))
            if lid in groups:
                raise LayoutModelError(f"duplicate ECM code_layout_id {lid!r}")
            groups[str(lid)] = (
                family_key,
                str(canonical).upper(),
                mcu,
                flash_size,
                members,
                exact_ranges,
            )
        else:
            for lid, rom_name in sorted(raw_layouts.items()):
                rom_upper = str(rom_name).upper()
                if lid in groups:
                    raise LayoutModelError(f"duplicate ECM code_layout_id {lid!r}")
                groups[str(lid)] = (
                    family_key,
                    rom_upper,
                    mcu,
                    flash_size,
                    (rom_upper,),
                    exact_ranges,
                )
    return groups


@cache
def load_layout_model(
    homology_path: Path | str = rom_homology.HOMOLOGY_REGISTRY,
    checksum_path: Path | str = rom_checksums.DEFAULT_REGISTRY,
) -> LayoutIdentityModel:
    """Load and validate the ECM ``code_layout_id`` <-> ``checksum_layout_id`` model."""
    _settings, families, _relationships = rom_homology.load_homology(Path(homology_path))
    cs_by_key, cs_by_rom = rom_checksums.load_registry(Path(checksum_path))
    groups = _extract_code_layout_groups(families)

    by_rom: dict[str, RomLayoutBinding] = {}
    by_code_layout: dict[str, CodeLayoutInfo] = {}
    cs_by_code: dict[str, tuple[str, ...]] = {}
    code_by_cs_sets: dict[str, set[str]] = defaultdict(set)

    for code_layout_id, (
        family_key,
        canonical_rom,
        mcu,
        flash_size,
        roms,
        exact_ranges,
    ) in sorted(groups.items()):
        rom_cs_pairs: list[tuple[str, str]] = []
        unique_cs_ids: list[str] = []
        geometries: set[object] = set()
        for rom_name in roms:
            cs_layout = cs_by_rom.get(rom_name)
            if cs_layout is None:
                raise LayoutModelError(
                    f"ECM ROM {rom_name!r} (code_layout_id={code_layout_id!r}) "
                    "is missing from checksum-layouts.toml"
                )
            if cs_layout.rom_size != flash_size:
                raise LayoutModelError(
                    f"ECM ROM {rom_name!r}: checksum rom_size {cs_layout.rom_size:#x} "
                    f"differs from homology flash_size {flash_size:#x}"
                )
            rom_cs_pairs.append((rom_name, cs_layout.key))
            if cs_layout.key not in unique_cs_ids:
                unique_cs_ids.append(cs_layout.key)
            geometries.add(_geometry_signature(cs_layout))
            code_by_cs_sets[cs_layout.key].add(code_layout_id)
            if rom_name in by_rom:
                raise LayoutModelError(f"duplicate ECM ROM {rom_name!r} in homology registry")
            by_rom[rom_name] = RomLayoutBinding(
                rom=rom_name,
                family=family_key,
                code_layout_id=code_layout_id,
                checksum_layout_id=cs_layout.key,
                mcu=mcu,
                flash_size=flash_size,
                canonical_rom=canonical_rom,
            )

        if len(geometries) != 1:
            raise LayoutModelError(
                f"code_layout_id {code_layout_id!r}: member checksum layouts "
                f"{sorted(unique_cs_ids)} do not share identical prefix-free geometry"
            )
        default_cs = cs_by_rom[canonical_rom].key
        sorted_cs = tuple(sorted(unique_cs_ids))
        cs_by_code[code_layout_id] = sorted_cs
        by_code_layout[code_layout_id] = CodeLayoutInfo(
            code_layout_id=code_layout_id,
            family=family_key,
            canonical_rom=canonical_rom,
            mcu=mcu,
            flash_size=flash_size,
            roms=roms,
            checksum_layout_by_rom=tuple(rom_cs_pairs),
            default_checksum_layout_id=default_cs,
            checksum_layout_ids=sorted_cs,
            exact_ranges=exact_ranges,
        )

    uncovered_roms = set(cs_by_rom) - set(by_rom)
    if uncovered_roms:
        raise LayoutModelError(
            f"checksum-layouts.toml contains ROM(s) absent from ECM homology: "
            f"{sorted(uncovered_roms)}"
        )
    uncovered_cs = set(cs_by_key) - set(code_by_cs_sets)
    if uncovered_cs:
        raise LayoutModelError(
            f"checksum-layouts.toml contains unused checksum_layout_id(s): {sorted(uncovered_cs)}"
        )

    code_by_cs = {key: tuple(sorted(value)) for key, value in sorted(code_by_cs_sets.items())}
    return LayoutIdentityModel(
        by_rom=by_rom,
        by_code_layout=by_code_layout,
        checksum_layouts_by_code_layout=cs_by_code,
        code_layouts_by_checksum_layout=code_by_cs,
    )


def code_layout_for_rom(rom: str) -> str:
    """Return the ECM ``code_layout_id`` owning ``rom``."""
    return load_layout_model().binding_for_rom(rom).code_layout_id


def checksum_layout_for_rom(rom: str) -> str:
    """Return the exact ``checksum_layout_id`` owning ``rom``."""
    return load_layout_model().binding_for_rom(rom).checksum_layout_id


def code_layout_info(code_layout_id: str) -> CodeLayoutInfo:
    """Return ``CodeLayoutInfo`` for one ECM ``code_layout_id``."""
    return load_layout_model().code_layout(code_layout_id)


__all__ = [
    "CodeLayoutInfo",
    "LayoutIdentityModel",
    "LayoutModelError",
    "RomLayoutBinding",
    "checksum_layout_for_rom",
    "code_layout_for_rom",
    "code_layout_info",
    "load_layout_model",
]
