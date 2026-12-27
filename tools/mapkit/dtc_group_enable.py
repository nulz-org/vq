"""Build silicon-validated semantic OEM ``group_enable`` ``BitwiseSwitch`` DTC tables.

Publishes pure native OEM ``group_enable`` ``BitwiseSwitch`` controls across all
34 layouts organized into calibrator-oriented vehicle subsystem groups
(``defs/diagnostics/dtc-semantic-groups.toml``), backed by per-bit ROM addresses
and descriptions, silicon-verified safety rules
(``defs/diagnostics/dtc-group-enable-policy.toml``), and clean English DTC titles
(``defs/diagnostics/vq-dtc-catalog.json``).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from romcore import rom as romkit

from tools.mapkit import (
    build_rom_defs_sharding,
    calibrator_descriptions,
    definition_model_switches,
    dtc_projection,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = ROOT / "defs" / "diagnostics" / "dtc-group-enable-policy.toml"
SEMANTIC_GROUPS_PATH = ROOT / "defs" / "diagnostics" / "dtc-semantic-groups.toml"
CATALOG_PATH = ROOT / "defs" / "diagnostics" / "vq-dtc-catalog.json"

_FORBIDDEN_DTC_UI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("byte offset token", re.compile(r"\+0x[0-9a-fA-F]+")),
    ("raw group offset", re.compile(r"\bgroup\s+0x[0-9a-fA-F]+\b", re.IGNORECASE)),
    ("descriptor index tag", re.compile(r"\[idx\s+\d+\]", re.IGNORECASE)),
)


class DtcGroupEnableError(ValueError):
    """Raised when a layout policy, semantic group, or ROM DTC table violates invariants."""


@dataclass(frozen=True)
class WarnRule:
    byte_offset: int
    bit: int
    code: str
    scope: str
    tag: str
    reason: str


@dataclass(frozen=True)
class ExcludeRule:
    byte_offset: int
    bit: int
    code: str
    master_byte_offset: int | None
    master_bit: int | None
    master_code: str | None
    reason: str


@dataclass(frozen=True)
class ExtraExcludeRule:
    byte_offset: int
    bit: int
    code: str
    reason: str


@dataclass(frozen=True)
class LayoutDtcPolicy:
    layout: str
    rom: str
    mcu: str
    descriptor_start: int
    descriptor_count: int
    pointer_start: int
    group_enable_start: int
    group_enable_length: int
    has_cat_c2_vvel_ltft: bool
    has_unlisted_0x26_bit7: bool
    extra_excluded_bits: Mapping[tuple[int, int], ExtraExcludeRule]


@dataclass(frozen=True)
class DtcGroupEnablePolicy:
    warns: Mapping[tuple[int, int], WarnRule]
    excludes: Mapping[tuple[int, int], ExcludeRule]
    layouts: Mapping[str, LayoutDtcPolicy]


@dataclass(frozen=True)
class SemanticGroupSpec:
    id: str
    name: str
    category: str
    description: str
    codes: tuple[str, ...]


@dataclass(frozen=True)
class SlotRoleSpec:
    byte_offset: int
    bit: int
    code: str
    role: str
    description: str
    order: int


@dataclass(frozen=True)
class SemanticGroupsConfig:
    groups: tuple[SemanticGroupSpec, ...]
    code_to_group: Mapping[str, SemanticGroupSpec]
    slot_roles: Mapping[tuple[str, int, int], SlotRoleSpec]
    code_descriptions: Mapping[str, str]


def find_dtc_ui_hygiene_violations(text: str) -> list[str]:
    """Return any RE proof tokens or raw byte/index jargon forbidden in DTC UI text."""
    hits = calibrator_descriptions.find_hygiene_violations(text)
    for label, pattern in _FORBIDDEN_DTC_UI_PATTERNS:
        match = pattern.search(text or "")
        if match is not None:
            hits.append(f"{label}: {match.group(0)!r}")
    return hits


def _require_clean_text(text: str, context: str) -> str:
    clean = str(text).strip()
    if not clean:
        raise DtcGroupEnableError(f"{context}: empty text")
    violations = find_dtc_ui_hygiene_violations(clean)
    if violations:
        raise DtcGroupEnableError(
            f"{context}: forbidden technical/RE tokens in UI text: {', '.join(violations)}"
        )
    return clean


@cache
def load_ecm_dtc_titles(catalog_path: Path = CATALOG_PATH) -> Mapping[str, str]:
    """Load the 306/306 ECM DTC code -> English title table from the single-source JSON."""
    raw = json.loads(catalog_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise DtcGroupEnableError(f"{catalog_path}: unsupported DTC catalog schema")
    ecm = (raw.get("targets") or {}).get("nissan.vq.ecm")
    if not isinstance(ecm, dict) or not ecm:
        raise DtcGroupEnableError(f"{catalog_path}: missing targets['nissan.vq.ecm']")
    return {str(code).strip().upper(): str(title).strip() for code, title in ecm.items()}


def _parse_warns(raw_items: Sequence[Mapping[str, Any]]) -> dict[tuple[int, int], WarnRule]:
    out: dict[tuple[int, int], WarnRule] = {}
    for item in raw_items:
        coord = (int(item["byte_offset"]), int(item["bit"]))
        if coord in out:
            raise DtcGroupEnableError(f"duplicate warn rule for {coord}")
        code = str(item["code"]).strip().upper()
        tag = _require_clean_text(str(item["tag"]), f"warn {code} tag")
        reason = _require_clean_text(str(item["reason"]), f"warn {code} reason")
        out[coord] = WarnRule(
            byte_offset=coord[0],
            bit=coord[1],
            code=code,
            scope=str(item["scope"]).strip(),
            tag=tag,
            reason=reason,
        )
    return out


def _parse_excludes(raw_items: Sequence[Mapping[str, Any]]) -> dict[tuple[int, int], ExcludeRule]:
    out: dict[tuple[int, int], ExcludeRule] = {}
    for item in raw_items:
        coord = (int(item["byte_offset"]), int(item["bit"]))
        if coord in out:
            raise DtcGroupEnableError(f"duplicate exclude_untested rule for {coord}")
        mbo = item.get("master_byte_offset")
        mbit = item.get("master_bit")
        mcode = item.get("master_code")
        out[coord] = ExcludeRule(
            byte_offset=coord[0],
            bit=coord[1],
            code=str(item["code"]).strip().upper(),
            master_byte_offset=int(mbo) if mbo is not None else None,
            master_bit=int(mbit) if mbit is not None else None,
            master_code=str(mcode).strip().upper() if mcode is not None else None,
            reason=str(item["reason"]).strip(),
        )
    return out


def _parse_extra_excludes(
    layout_id: str,
    raw_items: Sequence[Any],
) -> dict[tuple[int, int], ExtraExcludeRule]:
    out: dict[tuple[int, int], ExtraExcludeRule] = {}
    for item in raw_items:
        if not isinstance(item, dict):
            raise DtcGroupEnableError(
                f"{layout_id}: extra_excluded_bits entry must be an inline table with "
                "byte_offset, bit, code, and reason"
            )
        coord = (int(item["byte_offset"]), int(item["bit"]))
        if coord in out:
            raise DtcGroupEnableError(
                f"{layout_id}: duplicate extra_excluded_bits rule for {coord}"
            )
        code = str(item["code"]).strip().upper()
        reason = _require_clean_text(
            str(item["reason"]), f"{layout_id}: extra_excluded_bits {code}"
        )
        if not code:
            raise DtcGroupEnableError(f"{layout_id}: extra_excluded_bits {coord} requires code")
        out[coord] = ExtraExcludeRule(
            byte_offset=coord[0],
            bit=coord[1],
            code=code,
            reason=reason,
        )
    return out


@cache
def load_policy(policy_path: Path = POLICY_PATH) -> DtcGroupEnablePolicy:
    """Load and validate the 34-layout ``dtc-group-enable-policy.toml`` specification."""
    raw = tomllib.loads(policy_path.read_text(encoding="utf-8"))
    if raw.get("schema_version") != 1:
        raise DtcGroupEnableError(f"{policy_path}: unsupported schema_version")
    warns = _parse_warns(raw.get("warn") or ())
    excludes = _parse_excludes(raw.get("exclude_untested") or ())
    raw_layouts = raw.get("layout") or {}
    if not isinstance(raw_layouts, dict) or not raw_layouts:
        raise DtcGroupEnableError(f"{policy_path}: missing [layout.*] entries")

    layouts: dict[str, LayoutDtcPolicy] = {}
    for layout_id, entry in sorted(raw_layouts.items()):
        extra = _parse_extra_excludes(str(layout_id), entry.get("extra_excluded_bits", ()))
        layouts[str(layout_id)] = LayoutDtcPolicy(
            layout=str(layout_id),
            rom=str(entry["rom"]).strip(),
            mcu=str(entry["mcu"]).strip(),
            descriptor_start=int(entry["descriptor_start"]),
            descriptor_count=int(entry["descriptor_count"]),
            pointer_start=int(entry["pointer_start"]),
            group_enable_start=int(entry["group_enable_start"]),
            group_enable_length=int(entry["group_enable_length"]),
            has_cat_c2_vvel_ltft=bool(entry["has_cat_c2_vvel_ltft"]),
            has_unlisted_0x26_bit7=bool(entry["has_unlisted_0x26_bit7"]),
            extra_excluded_bits=extra,
        )
    return DtcGroupEnablePolicy(
        warns=warns,
        excludes=excludes,
        layouts=layouts,
    )


def _parse_semantic_groups(
    raw_groups: Sequence[Mapping[str, Any]],
    ecm_titles: Mapping[str, str],
) -> tuple[tuple[SemanticGroupSpec, ...], dict[str, SemanticGroupSpec]]:
    groups: list[SemanticGroupSpec] = []
    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    code_to_group: dict[str, SemanticGroupSpec] = {}
    for item in raw_groups:
        gid = str(item["id"]).strip()
        name = _require_clean_text(str(item["name"]), f"semantic group {gid!r} name")
        category = _require_clean_text(
            str(item.get("category") or definition_model_switches.DTC_CATEGORY),
            f"semantic group {gid!r} category",
        )
        desc = _require_clean_text(str(item["description"]), f"semantic group {gid!r} description")
        if not gid or gid in seen_ids:
            raise DtcGroupEnableError(f"invalid or duplicate semantic group id {gid!r}")
        if name in seen_names:
            raise DtcGroupEnableError(f"duplicate semantic group name {name!r}")
        codes_raw = item.get("codes") or ()
        if not codes_raw:
            raise DtcGroupEnableError(f"semantic group {gid!r} declares no DTC codes")
        codes = tuple(str(c).strip().upper() for c in codes_raw)
        spec = SemanticGroupSpec(
            id=gid,
            name=name,
            category=category,
            description=desc,
            codes=codes,
        )
        for code in codes:
            if code not in ecm_titles:
                raise DtcGroupEnableError(
                    f"semantic group {gid!r}: unknown ECM DTC {code!r} absent from catalog"
                )
            if code in code_to_group:
                raise DtcGroupEnableError(
                    f"DTC {code!r} assigned to multiple semantic groups: "
                    f"{code_to_group[code].id!r} and {gid!r}"
                )
            code_to_group[code] = spec
        seen_ids.add(gid)
        seen_names.add(name)
        groups.append(spec)
    missing = sorted(set(ecm_titles) - set(code_to_group))
    if missing:
        raise DtcGroupEnableError(f"ECM DTC codes missing from semantic groups: {missing}")
    return tuple(groups), code_to_group


def _parse_slot_roles(
    raw_roles: Sequence[Mapping[str, Any]],
    ecm_titles: Mapping[str, str],
) -> dict[tuple[str, int, int], SlotRoleSpec]:
    out: dict[tuple[str, int, int], SlotRoleSpec] = {}
    role_names_by_code: dict[str, set[str]] = {}
    for order, item in enumerate(raw_roles):
        code = str(item["code"]).strip().upper()
        key = (code, int(item["byte_offset"]), int(item["bit"]))
        if key in out:
            raise DtcGroupEnableError(f"duplicate slot_role for {key}")
        if code not in ecm_titles:
            raise DtcGroupEnableError(f"slot_role {key}: unknown ECM DTC {code!r}")
        role = _require_clean_text(str(item["role"]), f"slot_role {key} role")
        desc = _require_clean_text(str(item["description"]), f"slot_role {key} description")
        seen_roles = role_names_by_code.setdefault(code, set())
        if role in seen_roles:
            raise DtcGroupEnableError(f"duplicate slot_role label {role!r} for {code}")
        seen_roles.add(role)
        out[key] = SlotRoleSpec(
            byte_offset=key[1],
            bit=key[2],
            code=code,
            role=role,
            description=desc,
            order=order,
        )
    return out


def _parse_code_descriptions(
    raw_descs: Mapping[str, Any],
    ecm_titles: Mapping[str, str],
) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_code, raw_text in raw_descs.items():
        code = str(raw_code).strip().upper()
        if code not in ecm_titles:
            raise DtcGroupEnableError(f"code_description: unknown ECM DTC {code!r}")
        out[code] = _require_clean_text(str(raw_text), f"code_description {code}")
    return out


@cache
def load_semantic_groups(
    groups_path: Path = SEMANTIC_GROUPS_PATH,
    catalog_path: Path = CATALOG_PATH,
) -> SemanticGroupsConfig:
    """Load and validate ``dtc-semantic-groups.toml`` against the 306/306 ECM catalog."""
    ecm_titles = load_ecm_dtc_titles(catalog_path)
    raw = tomllib.loads(groups_path.read_text(encoding="utf-8"))
    if raw.get("schema_version") != 1:
        raise DtcGroupEnableError(f"{groups_path}: unsupported schema_version")
    raw_groups = raw.get("group") or ()
    if not raw_groups:
        raise DtcGroupEnableError(f"{groups_path}: missing [[group]] entries")
    groups, code_to_group = _parse_semantic_groups(raw_groups, ecm_titles)
    slot_roles = _parse_slot_roles(raw.get("slot_role") or (), ecm_titles)
    code_descriptions = _parse_code_descriptions(raw.get("code_description") or {}, ecm_titles)
    return SemanticGroupsConfig(
        groups=groups,
        code_to_group=code_to_group,
        slot_roles=slot_roles,
        code_descriptions=code_descriptions,
    )


def _warn_applies(rule: WarnRule, layout_policy: LayoutDtcPolicy) -> bool:
    if rule.scope == "all":
        return True
    if rule.scope == "cat_c2_vvel_ltft":
        return layout_policy.has_cat_c2_vvel_ltft
    if rule.scope == "unlisted_0x26_bit7":
        return layout_policy.has_unlisted_0x26_bit7
    raise DtcGroupEnableError(f"unknown warn scope {rule.scope!r}")


def _extract_layout_descriptors(
    rom: str,
    data: bytes | bytearray,
    lp: LayoutDtcPolicy,
) -> list[tuple[int, int, int, str]]:
    """Validate ROM descriptor geometry and return ``[(index, byte_offset, bit, code)]``."""
    tables = dtc_projection.locate_tables(data)
    if (tables.start, tables.count, tables.pointer_base) != (
        lp.descriptor_start,
        lp.descriptor_count,
        lp.pointer_start,
    ):
        raise DtcGroupEnableError(
            f"{rom} ({lp.layout}): descriptor geometry "
            f"({tables.start:#x}, {tables.count}, {tables.pointer_base:#x}) != policy "
            f"({lp.descriptor_start:#x}, {lp.descriptor_count}, {lp.pointer_start:#x})"
        )
    if lp.group_enable_start + lp.group_enable_length > len(data):
        raise DtcGroupEnableError(f"{rom} ({lp.layout}): group_enable exceeds image size")

    seen: set[tuple[int, int]] = set()
    rows: list[tuple[int, int, int, str]] = []
    for index in range(tables.count):
        rec = tables.record(data, index)
        byte_off, bit = rec[0], rec[1]
        if byte_off >= lp.group_enable_length or bit >= 8:
            raise DtcGroupEnableError(
                f"{rom}[{index}]: coord (+0x{byte_off:02X}.{bit}) outside group_enable"
            )
        if (byte_off, bit) in seen:
            raise DtcGroupEnableError(
                f"{rom}[{index}]: duplicate descriptor coord (+0x{byte_off:02X}.{bit})"
            )
        seen.add((byte_off, bit))
        rows.append((index, byte_off, bit, dtc_projection.dtc_code(rec)))
    return rows


def _master_controlled_codes_by_coord(
    policy: DtcGroupEnablePolicy,
    present_coords: set[tuple[int, int]],
) -> dict[tuple[int, int], list[str]]:
    grouped: dict[tuple[int, int], list[str]] = {}
    for coord, rule in policy.excludes.items():
        if coord not in present_coords:
            continue
        if rule.master_byte_offset is None or rule.master_bit is None:
            continue
        key = (rule.master_byte_offset, rule.master_bit)
        grouped.setdefault(key, []).append(rule.code)
    return grouped


def _exclusion_note_for_descriptor(  # noqa: PLR0913
    rom: str,
    index: int,
    coord: tuple[int, int],
    code: str,
    *,
    pol: DtcGroupEnablePolicy,
    lp: LayoutDtcPolicy,
    seen_extra: set[tuple[int, int]],
) -> tuple[bool, str | None]:
    """Return ``(excluded, optional_note)`` for one descriptor under policy rules."""
    if coord in pol.excludes:
        ex = pol.excludes[coord]
        if ex.code != code:
            raise DtcGroupEnableError(
                f"{rom}[{index}]: exclude {coord} expected {ex.code}, found {code}"
            )
        return True, None
    extra = lp.extra_excluded_bits.get(coord)
    if extra is not None:
        if extra.code != code:
            raise DtcGroupEnableError(
                f"{rom}[{index}]: extra_excluded_bits {coord} expected {extra.code}, found {code}"
            )
        seen_extra.add(coord)
        return True, f"Excluded on this calibration ({extra.code}): {extra.reason}"
    return False, None


def _partition_descriptors_by_group(  # noqa: PLR0913
    rom: str,
    descriptors: Sequence[tuple[int, int, int, str]],
    *,
    pol: DtcGroupEnablePolicy,
    lp: LayoutDtcPolicy,
    ecm_titles: Mapping[str, str],
    sem: SemanticGroupsConfig,
) -> tuple[
    dict[str, list[tuple[int, int, int, str]]],
    dict[str, list[str]],
    dict[str, int],
]:
    by_group: dict[str, list[tuple[int, int, int, str]]] = {}
    excluded_by_group: dict[str, list[str]] = {}
    code_counts: dict[str, int] = {}
    seen_extra: set[tuple[int, int]] = set()
    for index, byte_off, bit, code in descriptors:
        if code not in ecm_titles:
            raise DtcGroupEnableError(f"{rom}[{index}]: {code} missing from vq-dtc-catalog.json")
        group = sem.code_to_group.get(code)
        if group is None:
            raise DtcGroupEnableError(
                f"{rom}[{index}]: {code} missing from dtc-semantic-groups.toml"
            )
        excluded, note = _exclusion_note_for_descriptor(
            rom,
            index,
            (byte_off, bit),
            code,
            pol=pol,
            lp=lp,
            seen_extra=seen_extra,
        )
        if excluded:
            if note is not None and note not in excluded_by_group.setdefault(group.id, []):
                excluded_by_group[group.id].append(note)
            continue
        by_group.setdefault(group.id, []).append((index, byte_off, bit, code))
        code_counts[code] = code_counts.get(code, 0) + 1
    missing_extra = sorted(set(lp.extra_excluded_bits) - seen_extra)
    if missing_extra:
        raise DtcGroupEnableError(
            f"{rom} ({lp.layout}): extra_excluded_bits coords absent from ROM: {missing_extra}"
        )
    return by_group, excluded_by_group, code_counts


def _format_master_note(code: str, controlled_codes: Sequence[str]) -> str:
    unique = sorted(set(controlled_codes))
    if unique == [code]:
        return f"Master control for {code}: also gates its secondary diagnostic slot."
    return f"Master control for {code}: disabling this monitor also suppresses {', '.join(unique)}."


def _build_bit_entry(  # noqa: PLR0913
    rom: str,
    idx: int,
    byte_off: int,
    bit: int,
    code: str,
    *,
    lp: LayoutDtcPolicy,
    pol: DtcGroupEnablePolicy,
    ecm_titles: Mapping[str, str],
    sem: SemanticGroupsConfig,
    code_counts: Mapping[str, int],
    master_notes_map: Mapping[tuple[int, int], Sequence[str]],
) -> tuple[tuple[str, int, int, int], dict[str, Any]]:
    coord = (byte_off, bit)
    title = ecm_titles[code]
    slot_role = sem.slot_roles.get((code, byte_off, bit))

    is_multi = code_counts[code] > 1
    if is_multi and slot_role is None:
        raise DtcGroupEnableError(
            f"{rom}[{idx}]: multi-slot DTC {code} at (+0x{byte_off:02X}.{bit}) "
            "requires an explicit [[slot_role]] in dtc-semantic-groups.toml"
        )

    label = f"{code} - {title} ({slot_role.role})" if slot_role is not None else f"{code} - {title}"
    desc_parts: list[str] = []
    if slot_role is not None:
        desc_parts.append(slot_role.description)
    elif code in sem.code_descriptions:
        desc_parts.append(sem.code_descriptions[code])
    else:
        desc_parts.append(f"Controls the factory diagnostic monitor for {code} ({title}).")

    controlled = master_notes_map.get(coord)
    if controlled is not None and controlled:
        desc_parts.append(_format_master_note(code, controlled))

    warn = pol.warns.get(coord)
    if warn is not None and _warn_applies(warn, lp):
        if warn.code != code:
            raise DtcGroupEnableError(
                f"{rom}[{idx}]: warn {coord} expected {warn.code}, found {code}"
            )
        label = f"{label} [{warn.tag}]"
        prefix = "NOTE:" if warn.tag.startswith("NOTE:") else "WARNING:"
        desc_parts.append(f"{prefix} {warn.reason}")

    description = _require_clean_text(" ".join(desc_parts), f"{rom} {code} bit description")
    clean_label = _require_clean_text(label, f"{rom} {code} bit label")
    role_order = slot_role.order if slot_role is not None else 1 << 20
    sort_key = (code, role_order, byte_off, bit)
    entry = {
        "name": clean_label,
        "position": bit,
        "address": f"0x{lp.group_enable_start + byte_off:X}",
        "description": description,
    }
    return sort_key, entry


def _build_group_switch(  # noqa: PLR0913
    rom: str,
    group: SemanticGroupSpec,
    raw_items: Sequence[tuple[int, int, int, str]],
    *,
    lp: LayoutDtcPolicy,
    pol: DtcGroupEnablePolicy,
    ecm_titles: Mapping[str, str],
    sem: SemanticGroupsConfig,
    code_counts: Mapping[str, int],
    master_notes_map: Mapping[tuple[int, int], Sequence[str]],
    excluded_reasons: Sequence[str],
) -> dict[str, Any]:
    built: list[tuple[tuple[str, int, int, int], dict[str, Any]]] = [
        _build_bit_entry(
            rom,
            idx,
            byte_off,
            bit,
            code,
            lp=lp,
            pol=pol,
            ecm_titles=ecm_titles,
            sem=sem,
            code_counts=code_counts,
            master_notes_map=master_notes_map,
        )
        for idx, byte_off, bit, code in raw_items
    ]
    built.sort(key=lambda pair: pair[0])
    bits = [item for _key, item in built]
    anchor_address = bits[0]["address"]

    desc_parts = [group.description, *excluded_reasons]
    description = _require_clean_text(" ".join(desc_parts), f"{rom} group {group.name}")
    return {
        "name": group.name,
        "category": group.category,
        "address": anchor_address,
        "storage": "uint8",
        "endian": "big",
        "description": description,
        "bit": bits,
    }


def build_dtc_bitwise_switches(  # noqa: PLR0913
    rom: str,
    image: romkit.Image,
    *,
    layout_id: str | None = None,
    policy: DtcGroupEnablePolicy | None = None,
    titles: Mapping[str, str] | None = None,
    semantic_groups: SemanticGroupsConfig | None = None,
) -> list[dict[str, Any]]:
    """Build semantic native OEM ``group_enable`` ``BitwiseSwitch`` definitions for ``rom``."""
    pol = load_policy() if policy is None else policy
    ecm_titles = load_ecm_dtc_titles() if titles is None else titles
    sem = load_semantic_groups() if semantic_groups is None else semantic_groups
    resolved_layout = (
        layout_id
        if layout_id is not None
        else build_rom_defs_sharding.load_rom_layout_map().get(rom)
    )
    if resolved_layout is None or resolved_layout not in pol.layouts:
        raise DtcGroupEnableError(f"{rom}: layout {resolved_layout!r} missing from DTC policy")
    lp = pol.layouts[resolved_layout]
    descriptors = _extract_layout_descriptors(rom, image.data, lp)
    present_coords = {(byte_off, bit) for _idx, byte_off, bit, _code in descriptors}
    master_notes_map = _master_controlled_codes_by_coord(pol, present_coords)
    by_group, excluded_by_group, code_counts = _partition_descriptors_by_group(
        rom, descriptors, pol=pol, lp=lp, ecm_titles=ecm_titles, sem=sem
    )
    return [
        _build_group_switch(
            rom,
            group,
            by_group[group.id],
            lp=lp,
            pol=pol,
            ecm_titles=ecm_titles,
            sem=sem,
            code_counts=code_counts,
            master_notes_map=master_notes_map,
            excluded_reasons=excluded_by_group.get(group.id, ()),
        )
        for group in sem.groups
        if group.id in by_group
    ]


_ADVISORY_TAG_RE = re.compile(r"(?:\s+\[(?:CAUTION|NOTE):[^\]]*\])+$")


def _validate_layout_switches(
    lp: LayoutDtcPolicy,
    layout_id: str,
    switches: Sequence[Mapping[str, Any]],
    base_name_by_slot: dict[tuple[str, int, int, str], tuple[str, str]],
) -> int:
    seen_coords: set[tuple[int, int]] = set()
    total_bits = 0
    for sw in switches:
        names = [bit["name"] for bit in sw["bit"]]
        if len(names) != len(set(names)):
            raise DtcGroupEnableError(f"{lp.rom}: duplicate bit names in {sw['name']}")
        for bit in sw["bit"]:
            bit_addr = int(str(bit["address"]), 0)
            bit_pos = int(bit["position"])
            coord = (bit_addr, bit_pos)
            if coord in seen_coords:
                raise DtcGroupEnableError(f"{lp.rom}: duplicate bit coord {coord} in {sw['name']}")
            seen_coords.add(coord)
            base_name = _ADVISORY_TAG_RE.sub("", str(bit["name"]))
            code = base_name.split(" - ", 1)[0]
            slot_key = (str(sw["name"]), bit_addr - lp.group_enable_start, bit_pos, code)
            prev = base_name_by_slot.get(slot_key)
            if prev is None:
                base_name_by_slot[slot_key] = (base_name, layout_id)
            elif prev[0] != base_name:
                raise DtcGroupEnableError(
                    f"{lp.rom} ({layout_id}): inconsistent cross-layout base bit name for "
                    f"{slot_key}: {base_name!r} != {prev[0]!r} ({prev[1]})"
                )
        total_bits += len(names)
    return total_bits


def check_all_roms() -> tuple[int, int, int]:
    """Validate semantic ``group_enable`` DTC policy across all 34 layouts and active ROMs."""
    pol = load_policy()
    titles = load_ecm_dtc_titles()
    sem = load_semantic_groups()
    rom_to_layout = build_rom_defs_sharding.load_rom_layout_map(module="ecm")
    active_roms = sorted(
        str(row["rom"])
        for row in romkit.registry()
        if bool(row.get("rom"))
        and str(row["rom"]) in rom_to_layout
        and ((row.get("stage") or "").strip() or "active") != "parked"
    )
    active_layouts = {rom_to_layout[rom] for rom in active_roms}
    if set(pol.layouts) != active_layouts:
        raise DtcGroupEnableError(
            f"policy layouts {sorted(pol.layouts)} != active layouts {sorted(active_layouts)}"
        )

    canonical_switches_by_layout: dict[str, list[dict[str, Any]]] = {}
    base_name_by_slot: dict[tuple[str, int, int, str], tuple[str, str]] = {}
    total_bits = 0
    for layout_id, lp in sorted(pol.layouts.items()):
        img = romkit.load(lp.rom)
        switches = build_dtc_bitwise_switches(
            lp.rom,
            img,
            layout_id=layout_id,
            policy=pol,
            titles=titles,
            semantic_groups=sem,
        )
        total_bits += _validate_layout_switches(lp, layout_id, switches, base_name_by_slot)
        canonical_switches_by_layout[layout_id] = switches

    for rom in active_roms:
        layout_id = rom_to_layout[rom]
        if rom == pol.layouts[layout_id].rom:
            continue
        img = romkit.load(rom)
        sib_switches = build_dtc_bitwise_switches(
            rom,
            img,
            layout_id=layout_id,
            policy=pol,
            titles=titles,
            semantic_groups=sem,
        )
        if sib_switches != canonical_switches_by_layout[layout_id]:
            raise DtcGroupEnableError(
                f"{rom} ({layout_id}): exact-code sibling DTC BitwiseSwitch differs from canonical"
            )
    return len(pol.layouts), len(active_roms), total_bits


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate 34-layout semantic group_enable policy across all active ROMs",
    )
    parser.parse_args(argv)
    try:
        layouts, roms, total_bits = check_all_roms()
    except (DtcGroupEnableError, dtc_projection.DtcProjectionError, OSError, ValueError) as error:
        print(f"dtc group_enable: {error}", file=sys.stderr)
        return 1
    print(
        f"status=PASS layouts={layouts} active_roms={roms} canonical_publishable_bits={total_bits}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
