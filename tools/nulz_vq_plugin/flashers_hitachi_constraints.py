"""Write-constraint and legacy non-VQBH probe helpers for ``HitachiCanFlashProvider``.

Evaluates declarative SDK 1.6 ``FlashWriteConstraints`` and derives fail-closed
``cal_only (34 81)`` patch-window / code-probe guards across VQBH and legacy
pre-VQBH Hitachi SH7058/SH7059 ROMs.
"""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import (
    FlashEcuIdentity,
    FlashResult,
    FlashWriteConstraints,
    ProtectedWriteWindow,
)

from .flashers_hitachi_support import (
    _AUTO_BLOCK_SIZE,
    _LOW_ROM_BLOCK_INDICES,
    HITACHI_CAL_START,
    HITACHI_CODE_START,
)
from .rom_resolver import _import_rom_identify

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence
    from types import ModuleType

    from nulz_studio_sdk import FlashCapabilities, RomImageResolution

_CAL_BASE_HEADER_START = HITACHI_CAL_START + 2
_EMBEDDED_ROM_ID_END = 0x00821A


def build_hitachi_flash_identity(ident: object, *, mcu_mode: str) -> FlashEcuIdentity:
    """Convert raw ``hitachi_flasher`` identity into SDK ``FlashEcuIdentity``."""
    raw: Any = ident
    extra: dict[str, str] = {}
    if raw.cal_id:
        extra["cal_id"] = raw.cal_id
    if raw.hw_id:
        extra["hw_id"] = raw.hw_id
    if raw.key32_5fe0 is not None:
        extra["key32_5fe0"] = f"0x{raw.key32_5fe0:08X}"
    if raw.sec27_c_ners is not None:
        extra["sec27_c_ners"] = f"0x{raw.sec27_c_ners:04X}"
    return FlashEcuIdentity(
        ecu_id=raw.part_number or raw.rom_id,
        rom_id=raw.rom_id,
        mcu=raw.mcu or ("" if mcu_mode == "AUTO" else mcu_mode),
        rom_size=raw.rom_size,
        protocol="hitachi-can-native",
        battery_voltage=raw.battery_voltage_v,
        in_bootloader=raw.in_bootloader,
        extra=extra,
    )


def validate_hitachi_write_blocks(
    image: bytes,
    blocks: Iterable[int],
    *,
    confirmed: bool,
    caps: FlashCapabilities,
    sha256_hex: str,
) -> tuple[set[int], FlashResult | None]:
    """Validate ``write_blocks`` preconditions and block indices."""
    if not confirmed:
        return set(), FlashResult(
            ok=False,
            detail="Hitachi CAN block write rejected: confirmed=True required.",
            ecu_modified=False,
        )
    if not image:
        return set(), FlashResult(
            ok=False,
            detail="Hitachi CAN block write rejected: image is empty.",
            ecu_modified=False,
        )
    block_set = {int(b) for b in blocks}
    if not block_set:
        return set(), FlashResult(
            ok=True,
            bytes_transferred=0,
            sha256=sha256_hex,
            detail="No differing erase blocks to write.",
            ecu_modified=False,
        )
    total_blocks = len(caps.erase_blocks) if caps.erase_blocks else (len(image) // _AUTO_BLOCK_SIZE)
    if total_blocks <= 0 or any(b < 0 or b >= total_blocks for b in block_set):
        return set(), FlashResult(
            ok=False,
            detail="Hitachi CAN block write rejected: block indices out of range.",
            ecu_modified=False,
        )
    protected = sorted(block_set & _LOW_ROM_BLOCK_INDICES)
    if protected:
        return set(), FlashResult(
            ok=False,
            detail=(
                f"Hitachi CAN block write rejected: blocks {protected} "
                "overlap protected low-ROM [0x0000..0x7FFF]."
            ),
            ecu_modified=False,
        )
    return block_set, None


def _clause_address(
    clause: Mapping[str, Any],
    sections: Mapping[str, Any],
) -> int | None:
    if "address" in clause and type(clause["address"]) is int:
        return int(clause["address"])
    sec_id = clause.get("section_id")
    off = clause.get("offset", 0)
    if isinstance(sec_id, str) and type(off) is int:
        sdata = sections.get(sec_id)
        if isinstance(sdata, Mapping) and type(sdata.get("base")) is int:
            return int(sdata["base"]) + off
    return None


def _probe_clause_matches(
    raw: bytes,
    clause: Mapping[str, Any],
    sections: Mapping[str, Any],
) -> bool:
    addr = _clause_address(clause, sections)
    if addr is None or addr < 0:
        return False
    any_of = clause.get("any_of")
    if isinstance(any_of, list) and any_of:
        for hex_val in any_of:
            expected = bytes.fromhex(str(hex_val))
            if addr + len(expected) <= len(raw) and raw[addr : addr + len(expected)] == expected:
                return True
        return False
    hex_str = str(clause.get("hex") or "")
    if not hex_str:
        return False
    expected = bytes.fromhex(hex_str)
    return addr + len(expected) <= len(raw) and raw[addr : addr + len(expected)] == expected


def _probe_matches(
    raw: bytes,
    probe: Mapping[str, Any],
    sections: Mapping[str, Any],
) -> bool:
    all_of = probe.get("all_of")
    if not isinstance(all_of, list) or not all_of:
        return False
    return all(
        isinstance(clause, Mapping) and _probe_clause_matches(raw, clause, sections)
        for clause in all_of
    )


def _detect_legacy_layout_cal_windows(
    raw: bytes,
    patch_pack_index: Mapping[str, Any] | None,
) -> tuple[str, tuple[tuple[int, int], ...]]:
    """Return ``(layout_id, cal_region_windows)`` if ``raw`` matches a legacy non-VQBH patch."""
    if not isinstance(patch_pack_index, Mapping):
        return "", ()
    layouts = patch_pack_index.get("layouts")
    if not isinstance(layouts, Mapping):
        return "", ()
    img_len = len(raw)
    for lid, entry in sorted(layouts.items()):
        if not isinstance(entry, Mapping) or int(entry.get("flash_size") or 0) != img_len:
            continue
        probes = entry.get("legacy_probes")
        sections = entry.get("sections")
        if not isinstance(probes, Mapping) or not probes or not isinstance(sections, Mapping):
            continue
        matched = any(
            isinstance(probe, Mapping) and _probe_matches(raw, probe, sections)
            for probe in probes.values()
        )
        if not matched:
            continue
        cal_wins: list[tuple[int, int]] = []
        for sdata in sections.values():
            if not isinstance(sdata, Mapping):
                continue
            base = int(sdata.get("base", -1))
            size = int(sdata.get("size", 0))
            if size > 0 and HITACHI_CAL_START <= base < HITACHI_CODE_START:
                cal_wins.append((base, base + size))
        return str(lid), tuple(sorted(set(cal_wins)))
    return "", ()


def legacy_cal_patch_windows_for_images(
    image: bytes | bytearray,
    reference_image: bytes | bytearray | None,
    *,
    patch_pack_index: Mapping[str, Any] | None,
) -> tuple[tuple[int, int], ...]:
    """Collect cal-region patch windows from legacy non-VQBH target/reference images."""
    out: set[tuple[int, int]] = set()
    for candidate in (image, reference_image):
        if candidate is None:
            continue
        _lid, wins = _detect_legacy_layout_cal_windows(bytes(candidate), patch_pack_index)
        out.update(wins)
    return tuple(sorted(out))


def _entry_legacy_code_probes(
    entry: Mapping[str, Any],
    flash_size: int,
    *,
    primary_only: bool,
) -> list[int]:
    probes = entry.get("legacy_probes")
    sections = entry.get("sections")
    if not isinstance(probes, Mapping) or not isinstance(sections, Mapping):
        return []
    out: list[int] = []
    seen: set[int] = set()
    for feat_key in ("map_switching", "live_tuning", "launch_control", "rotational_idle"):
        probe = probes.get(feat_key)
        if not isinstance(probe, Mapping):
            continue
        for clause in probe.get("all_of") or ():
            if not isinstance(clause, Mapping):
                continue
            is_direct = "address" in clause and type(clause["address"]) is int
            is_sec_head = isinstance(clause.get("section_id"), str) and clause.get("offset", 0) == 0
            if not (is_direct or is_sec_head):
                continue
            addr = _clause_address(clause, sections)
            if (
                addr is not None
                and HITACHI_CODE_START <= addr <= flash_size - 4
                and addr not in seen
            ):
                seen.add(addr)
                out.append(addr)
                if primary_only:
                    return out
    return out


def _matching_legacy_layout_entries(
    raw: bytes,
    layouts: Mapping[str, Any],
) -> list[Mapping[str, Any]]:
    flash_size = len(raw)
    ident_mod: Any = _import_rom_identify()
    eid = ident_mod.extract_embedded_rom_id(raw)
    low_cache: dict[tuple[tuple[int, int], ...], str] = {}
    matched: list[Mapping[str, Any]] = []
    for _lid, entry in sorted(layouts.items()):
        if not isinstance(entry, Mapping) or int(entry.get("flash_size") or 0) != flash_size:
            continue
        fp = entry.get("fingerprint")
        if not isinstance(fp, Mapping):
            continue
        low_expected = fp.get("low_rom_fingerprint_sha256")
        if not isinstance(low_expected, str) or not low_expected:
            continue
        raw_masks = fp.get("masked_ranges") or ()
        low_masks = tuple(
            sorted(
                {
                    (int(m[0]), int(m[1]))
                    for m in raw_masks
                    if isinstance(m, (list, tuple))
                    and len(m) == 2
                    and int(m[1]) <= ident_mod.LOW_ROM_IMMUTABLE_END
                }
            )
        )
        actual = low_cache.get(low_masks)
        if actual is None:
            actual = ident_mod.compute_low_rom_fingerprint(
                raw, ident_mod.CodeFingerprintSpec(flash_size, low_masks)
            )
            low_cache[low_masks] = actual
        if actual == low_expected:
            matched.append(entry)
    if eid is not None and len(matched) > 1:
        narrowed = [e for e in matched if eid in {str(r).upper() for r in (e.get("roms") or ())}]
        if narrowed:
            return narrowed
    return matched


def _collect_probes_from_entries(
    entries: Sequence[Mapping[str, Any]],
    flash_size: int,
    *,
    primary_only: bool,
) -> tuple[int, ...]:
    addrs: list[int] = []
    seen: set[int] = set()
    for entry in entries:
        for addr in _entry_legacy_code_probes(entry, flash_size, primary_only=primary_only):
            if addr not in seen:
                seen.add(addr)
                addrs.append(addr)
    return tuple(addrs)


def legacy_code_probe_addrs_for_image(
    image: bytes | bytearray,
    *,
    patch_pack_index: Mapping[str, Any] | None,
) -> tuple[int, ...]:
    """Collect legacy non-VQBH ``>= 0x020000`` probe addresses for ``image``."""
    if not isinstance(patch_pack_index, Mapping):
        return ()
    layouts = patch_pack_index.get("layouts")
    if not isinstance(layouts, Mapping):
        return ()
    raw = bytes(image)
    flash_size = len(raw)
    if flash_size <= HITACHI_CODE_START:
        return ()
    matched = _matching_legacy_layout_entries(raw, layouts)
    if matched:
        return _collect_probes_from_entries(matched, flash_size, primary_only=False)
    same_size = [
        entry
        for _lid, entry in sorted(layouts.items())
        if isinstance(entry, Mapping) and int(entry.get("flash_size") or 0) == flash_size
    ]
    return _collect_probes_from_entries(same_size, flash_size, primary_only=True)


def _vqbh_cal_windows(
    raw: bytes,
    *,
    label_prefix: str,
    vqbh_anchors: Sequence[int],
    hf_mod: ModuleType,
) -> tuple[bool, tuple[ProtectedWriteWindow, ...], str]:
    """Inspect ``raw`` for VQBH; return ``(corrupt, blocked_windows, reason)``."""
    try:
        found = hf_mod.find_vqbh_in_image(raw, anchors=vqbh_anchors)
    except hf_mod.FlashSafetyViolationError as exc:
        return True, (), f"{label_prefix} has corrupt VQ build-header (VQBH): {exc}"
    if found is None:
        return False, (), ""
    _anchor, hdr = found
    raw_wins: list[tuple[int, int]] = [
        (int(item[0]), int(item[1]))
        for item in (hdr.get("flash_windows") or ())
        if isinstance(item, (list, tuple)) and len(item) == 2
    ]
    if not raw_wins:
        sections = hdr.get("sections") or {}
        if isinstance(sections, Mapping):
            for sdata in sections.values():
                if isinstance(sdata, Mapping):
                    base = int(sdata.get("base", -1))
                    size = int(sdata.get("size", 0))
                    if base >= HITACHI_CAL_START and size > 0:
                        raw_wins.append((base, base + size))
    cal_hits = hf_mod.cal_region_patch_windows(raw_wins)
    blocked = tuple(
        ProtectedWriteWindow(
            start=start,
            end=end,
            label=f"{label_prefix} VQBH window [0x{start:06X}..0x{end:06X})",
            reason=(
                "VQBH patch allocation occupies calibration region [0x008200..0x01FFFF); "
                "cal_only (34 81) is blocked."
            ),
        )
        for start, end in cal_hits
    )
    return False, blocked, ""


def _evaluate_resolution_constraints(
    resolution: RomImageResolution | None,
    reasons: list[str],
) -> bool:
    if resolution is None:
        return False
    requires_full = False
    details = resolution.details or {}
    if (
        resolution.match_kind == "superseded"
        or details.get("requires_full_write") is True
        or details.get("required_write_mode") == "full"
    ):
        requires_full = True
        src = str(details.get("source_rom_id") or "")
        dst = str(details.get("target_rom_id") or resolution.base_xmlid or "")
        pair = f" ({src} -> {dst})" if src and dst else ""
        reasons.append(
            f"Superseded ROM upgrade{pair} replaces code >= 0x020000; Full Write (34 82) required."
        )
    if details.get("patch_format") == "corrupt_vq_build_header":
        requires_full = True
        reasons.append("Target image carries a corrupt VQBH header; cal_only (34 81) blocked.")
    return requires_full


def _evaluate_candidate_cal_windows(  # noqa: PLR0913
    label: str,
    cand_bytes: bytes,
    *,
    vqbh_anchors: Sequence[int],
    patch_pack_index: Mapping[str, Any] | None,
    hf_mod: ModuleType,
    reasons: list[str],
    blocked_map: dict[tuple[int, int], ProtectedWriteWindow],
) -> bool:
    corrupt, vqbh_blocked, corrupt_reason = _vqbh_cal_windows(
        cand_bytes,
        label_prefix=label,
        vqbh_anchors=vqbh_anchors,
        hf_mod=hf_mod,
    )
    if corrupt:
        reasons.append(corrupt_reason)
        return True
    for pw in vqbh_blocked:
        blocked_map.setdefault((pw.start, pw.end), pw)
    if vqbh_blocked:
        reasons.append(
            f"{label} VQBH occupies calibration region [0x008200..0x01FFFF); "
            "cal_only (34 81) blocked."
        )
        return True
    lid, leg_wins = _detect_legacy_layout_cal_windows(cand_bytes, patch_pack_index)
    if not leg_wins:
        return False
    for start, end in leg_wins:
        blocked_map.setdefault(
            (start, end),
            ProtectedWriteWindow(
                start=start,
                end=end,
                label=f"{label} legacy {lid} window [0x{start:06X}..0x{end:06X})",
                reason=(
                    f"Legacy non-VQBH {lid} patch occupies [0x008200..0x01FFFF); "
                    "cal_only (34 81) is blocked."
                ),
            ),
        )
    reasons.append(
        f"{label} legacy non-VQBH {lid} patch occupies [0x008200..0x01FFFF); "
        "cal_only (34 81) blocked."
    )
    return True


def evaluate_hitachi_write_constraints(  # noqa: PLR0913
    image: bytes,
    *,
    reference_image: bytes | None,
    resolution: RomImageResolution | None,
    rom_definition: Any,  # noqa: ANN401
    vqbh_anchors: Sequence[int],
    patch_pack_index: Mapping[str, Any] | None,
    hf_mod: ModuleType,
) -> FlashWriteConstraints:
    """Evaluate fail-closed ``FlashWriteConstraints`` for Hitachi SH7058/SH7059 flashing."""
    _ = rom_definition
    raw = bytes(image)
    pt_mod = importlib.import_module(f"{hf_mod.__name__}.protocol_types")
    if pt_mod.is_unqualified_1ux0e_image(raw):
        raise ValueError(
            "Refusing to flash unqualified 1UX0E / 6GG0C image (unqualified_1ux0e_image)."
        )
    donor_target = bool(pt_mod.is_synthetic_donor_prefix(raw))
    if donor_target:
        ref_valid_for_donor = (
            reference_image is not None
            and len(reference_image) == len(raw)
            and not pt_mod.is_synthetic_donor_prefix(reference_image)
            and not pt_mod.is_unqualified_1ux0e_image(reference_image)
        )
        if not ref_valid_for_donor:
            raise ValueError(
                "Refusing to flash synthetic donor-prefix (.dat) image; "
                "provide a real ECU readback."
            )

    reasons: list[str] = []
    blocked_map: dict[tuple[int, int], ProtectedWriteWindow] = {}
    requires_full = _evaluate_resolution_constraints(resolution, reasons)
    if donor_target:
        requires_full = True
        reasons.append(
            "Target image carries synthetic donor-prefix (.dat) low-ROM; "
            "Full Write (34 82) against real ECU reference required."
        )

    target_candidate = (
        bytes(reference_image[:HITACHI_CAL_START]) + raw[HITACHI_CAL_START:]
        if donor_target and reference_image is not None
        else raw
    )
    for label, candidate in (("Target", target_candidate), ("ECU reference", reference_image)):
        if candidate is not None and _evaluate_candidate_cal_windows(
            label,
            bytes(candidate),
            vqbh_anchors=vqbh_anchors,
            patch_pack_index=patch_pack_index,
            hf_mod=hf_mod,
            reasons=reasons,
            blocked_map=blocked_map,
        ):
            requires_full = True

    if reference_image is not None:
        ref = bytes(reference_image)
        if (
            len(ref) != len(raw)
            or ref[_CAL_BASE_HEADER_START:_EMBEDDED_ROM_ID_END]
            != raw[_CAL_BASE_HEADER_START:_EMBEDDED_ROM_ID_END]
            or ref[HITACHI_CODE_START:] != raw[HITACHI_CODE_START:]
        ):
            requires_full = True
            reasons.append(
                "Target image differs from ECU reference in cal base header/ROM ID "
                "[0x008202..0x00821A) or code region >= 0x020000; Full Write (34 82) required."
            )

    blocked = tuple(blocked_map[k] for k in sorted(blocked_map))
    if not requires_full:
        return FlashWriteConstraints(
            requires_full_write=False,
            full_write_reason="",
            cal_only_blocked_windows=(),
            flash_command_hint="",
        )
    return FlashWriteConstraints(
        requires_full_write=True,
        full_write_reason=" ".join(dict.fromkeys(reasons)),
        cal_only_blocked_windows=blocked,
        flash_command_hint="Full Write (34 82)",
    )
