"""Layer-0 pack resolution and reference/write-mode checks for ``tools.rom_builder.verify``.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/_verify_compat.py``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from .allocator import CAL_WINDOW_END, MIN_PATCH_FLASH_ADDR, AddressInterval
from .errors import BuildPlanError, IdentifyError, RollbackError, RomBuilderError
from .identify import (
    CODE_REGION_START,
    LOW_ROM_IMMUTABLE_END,
    IdentifyCatalog,
    RomClassification,
    classify_rom_image,
    is_synthetic_donor_prefix,
    is_unqualified_1ux0e_image,
)
from .patch_pack import (
    PATCH_PACK_FORMAT,
    PATCH_PACK_INDEX_FILENAME,
    PATCH_PACK_INDEX_FORMAT,
    load_patch_pack,
    load_patch_pack_index,
    load_patch_pack_shard,
)
from .spec_loader import build_layout_spec_from_patch_pack, rollback_vqbh_with_spec
from .vqbh import VQ_BUILD_HEADER_VERSION, VqBuildHeader, parse_vqbh

EMBEDDED_ROM_ID_START = 0x008204
EMBEDDED_ROM_ID_END = 0x00821A

VerifyMode = Literal["auto", "cal_only", "full"]
EffectiveWriteMode = Literal["cal_only", "full"]
VerificationStatus = Literal[
    "stock",
    "calibrated",
    "vq_patched",
    "legacy_patched",
    "superseded",
    "unsupported",
]

RawIssue = tuple[str, Literal["error", "warning", "info"], str, int | None]

_REFERENCE_VQBH_REJECT_REASONS: frozenset[str] = frozenset(
    {
        "corrupt_vq_build_header",
        "ambiguous_vq_build_header",
        "vqbh_anchor_mismatch",
        "vqbh_checksum_layout_mismatch",
        "vqbh_embedded_rom_id_layout_mismatch",
        "vqbh_supersession_conflict",
        "ambiguous_patch_layout",
    }
)


def cal_windows_from_intervals(
    windows: Sequence[AddressInterval],
) -> tuple[AddressInterval, ...]:
    return tuple(w for w in windows if w.start < CAL_WINDOW_END and w.end > MIN_PATCH_FLASH_ADDR)


def cal_windows_from_overlay_sections(
    sections: Mapping[str, Any],
) -> tuple[AddressInterval, ...]:
    hits: list[AddressInterval] = []
    for sid, meta in sorted(sections.items()):
        if not isinstance(meta, Mapping) or "base" not in meta or "size" not in meta:
            continue
        start = int(meta["base"])
        end = start + int(meta["size"])
        if start < CAL_WINDOW_END and end > MIN_PATCH_FLASH_ADDR:
            hits.append(AddressInterval(start, end, f"legacy:{sid}"))
    return tuple(hits)


def assembled_shard_from_doc(pack_doc: Mapping[str, Any], lid: str) -> Mapping[str, Any] | None:
    lay = pack_doc["layouts"].get(lid)
    if not isinstance(lay, Mapping) or "hcan1_mailbox_table" not in lay:
        return None
    shard: dict[str, Any] = {
        "layout_id": lid,
        "hcan1_mailbox_table": lay["hcan1_mailbox_table"],
        "free_rom_windows": lay["free_rom_windows"],
        "free_ram_windows": lay["free_ram_windows"],
    }
    for key in ("mandatory_ram_exclusions", "can_telemetry_only_roms", "runtime_spec"):
        if key in lay:
            shard[key] = lay[key]
    ov_layouts = (pack_doc.get("overlay_descriptors") or {}).get("layouts") or {}
    if lid in ov_layouts:
        shard["overlay_descriptor"] = ov_layouts[lid]
    callsites = (pack_doc.get("fused_live_tuning_callsites") or {}).get(lid)
    if callsites is not None:
        shard["fused_live_tuning_callsites"] = callsites
    return shard


def _load_sibling_supersessions(pack_dir: Path) -> Mapping[str, Any] | None:
    sup_path = pack_dir.parent / "rom-defs" / "supersessions.romdef.json"
    if sup_path.is_symlink() or not sup_path.is_file():
        return None
    try:
        parsed = json.loads(sup_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, Mapping) else None


def _resolve_path_pack(
    target: Path,
    *,
    supersessions_doc: Mapping[str, Any] | None,
) -> tuple[
    Mapping[str, Any],
    Callable[[str], Mapping[str, Any] | None],
    Mapping[str, Any] | None,
]:
    if target.is_dir() or (target.is_file() and target.name == PATCH_PACK_INDEX_FILENAME):
        base_dir = target if target.is_dir() else target.parent
        idx = load_patch_pack_index(target)
        sup = (
            supersessions_doc
            if supersessions_doc is not None
            else _load_sibling_supersessions(base_dir)
        )
        cache: dict[str, Mapping[str, Any]] = {}

        def _load_from_dir(lid: str) -> Mapping[str, Any] | None:
            if lid in cache:
                return cache[lid]
            lay_meta = idx["layouts"].get(lid)
            if not isinstance(lay_meta, Mapping):
                return None
            loaded = load_patch_pack_shard(
                base_dir / str(lay_meta["file"]),
                expected_layout_id=lid,
                index_doc=idx,
                verify_hash=True,
            )
            cache[lid] = loaded
            return loaded

        return idx, _load_from_dir, sup

    full_doc = load_patch_pack(target)
    sup = (
        supersessions_doc
        if supersessions_doc is not None
        else _load_sibling_supersessions(target.parent)
    )
    return full_doc, lambda lid: assembled_shard_from_doc(full_doc, lid), sup


def resolve_pack_inputs(
    patch_pack: Path | str | Mapping[str, Any],
    *,
    shard_loader: Callable[[str], Mapping[str, Any] | None] | None,
    shard_doc: Mapping[str, Any] | None,
    supersessions_doc: Mapping[str, Any] | None,
) -> tuple[
    Mapping[str, Any],
    Callable[[str], Mapping[str, Any] | None],
    Mapping[str, Any] | None,
]:
    """Normalize ``patch_pack`` input into ``(index_doc, shard_loader, supersessions)``."""
    if isinstance(patch_pack, (Path, str)):
        return _resolve_path_pack(Path(patch_pack), supersessions_doc=supersessions_doc)

    pack_map = patch_pack
    if pack_map.get("pack_format") == PATCH_PACK_FORMAT:
        return pack_map, lambda lid: assembled_shard_from_doc(pack_map, lid), supersessions_doc
    if pack_map.get("pack_format") != PATCH_PACK_INDEX_FORMAT and "layouts" not in pack_map:
        raise RomBuilderError("patch_pack must be a validated patch-pack index or document")

    def _resolve_mapping_shard(lid: str) -> Mapping[str, Any] | None:
        if shard_doc is not None and str(shard_doc.get("layout_id") or "") == lid:
            return shard_doc
        if shard_loader is not None:
            return shard_loader(lid)
        return assembled_shard_from_doc(pack_map, lid)

    return pack_map, _resolve_mapping_shard, supersessions_doc


def _extract_reference_cal_windows(
    ref_raw: bytes,
    ref_cls: RomClassification,
    index_doc: Mapping[str, Any],
) -> tuple[AddressInterval, ...]:
    if ref_cls.match_kind != "patched":
        return ()
    if ref_cls.patch_format == "vq_build_header":
        anchor = ref_cls.details.get("anchor_addr")
        if isinstance(anchor, int):
            hdr = parse_vqbh(ref_raw, anchor)
            if hdr is not None:
                return cal_windows_from_intervals(hdr.flash_windows)
    lay_meta = index_doc["layouts"].get(ref_cls.code_layout_id)
    if isinstance(lay_meta, Mapping) and isinstance(lay_meta.get("sections"), Mapping):
        return cal_windows_from_overlay_sections(lay_meta["sections"])
    return ()


def _check_no_reference_mode(
    status: VerificationStatus,
    cal_blocked: tuple[AddressInterval, ...],
    mode: VerifyMode,
    issues: list[RawIssue],
) -> EffectiveWriteMode:
    if mode != "cal_only":
        return "full"
    issues.append(
        (
            "cal_only_requires_reference",
            "error",
            "cal_only mode requires reference_image to verify [0x020000..end) parity",
            None,
        )
    )
    if cal_blocked:
        issues.append(
            (
                "cal_only_blocked_by_patch_window",
                "error",
                "patch window intersects [0x008200..0x01FFFF); full write (34 82) required",
                cal_blocked[0].start,
            )
        )
    if status == "superseded":
        issues.append(
            (
                "cal_only_blocked_by_supersession",
                "error",
                "superseded ROM requires full write (34 82)",
                None,
            )
        )
    return "cal_only"


def _check_reference_layout_compat(
    cls: RomClassification,
    ref_cls: RomClassification,
    issues: list[RawIssue],
) -> None:
    if not (
        cls.code_layout_id
        and ref_cls.code_layout_id
        and ref_cls.code_layout_id != cls.code_layout_id
    ):
        return
    sup_target = (
        str(ref_cls.supersession.get("target_rom_id") or "").upper()
        if ref_cls.match_kind == "superseded" and isinstance(ref_cls.supersession, Mapping)
        else ""
    )
    if sup_target and sup_target == cls.base_xmlid.upper():
        issues.append(
            (
                "reference_supersession_upgrade",
                "info",
                (
                    f"reference ROM {ref_cls.embedded_rom_id} upgrades to {sup_target}; "
                    "full write (34 82) required"
                ),
                None,
            )
        )
        return
    issues.append(
        (
            "reference_layout_mismatch",
            "error",
            (
                f"target layout {cls.code_layout_id!r} does not match reference layout "
                f"{ref_cls.code_layout_id!r}"
            ),
            None,
        )
    )


def _check_cal_only_constraints(
    status: VerificationStatus,
    combined_blocked: tuple[AddressInterval, ...],
    *,
    rom_id_match: bool,
    code_match: bool,
    issues: list[RawIssue],
) -> None:
    if status == "superseded":
        issues.append(
            (
                "cal_only_blocked_by_supersession",
                "error",
                "superseded ROM cannot use cal_only (34 81); full write (34 82) required",
                None,
            )
        )
    if combined_blocked:
        issues.append(
            (
                "cal_only_blocked_by_patch_window",
                "error",
                "patch window intersects [0x008200..0x01FFFF); cal_only (34 81) is forbidden",
                combined_blocked[0].start,
            )
        )
    if not rom_id_match:
        issues.append(
            (
                "cal_only_rom_id_mismatch",
                "error",
                (
                    "embedded ROM ID [0x008204..0x00821A) differs from reference; "
                    "cal_only (34 81) cannot change ROM ID"
                ),
                EMBEDDED_ROM_ID_START,
            )
        )
    if not code_match:
        issues.append(
            (
                "cal_only_code_region_differs",
                "error",
                (
                    "bytes at >= 0x020000 differ from reference image; "
                    "cal_only (34 81) requires full write (34 82)"
                ),
                CODE_REGION_START,
            )
        )


def check_reference_and_mode(  # noqa: PLR0913
    raw: bytes,
    status: VerificationStatus,
    cls: RomClassification,
    *,
    cal_blocked: tuple[AddressInterval, ...],
    reference_image: bytes | bytearray | None,
    mode: VerifyMode,
    catalog: IdentifyCatalog,
    index_doc: Mapping[str, Any],
) -> tuple[EffectiveWriteMode, tuple[AddressInterval, ...], list[RawIssue]]:
    """Evaluate write-mode compatibility against optional ``reference_image``."""
    issues: list[RawIssue] = []
    if reference_image is None:
        eff = _check_no_reference_mode(status, cal_blocked, mode, issues)
        return eff, cal_blocked, issues

    ref_raw = bytes(reference_image)
    if len(ref_raw) != len(raw):
        issues.append(
            (
                "reference_size_mismatch",
                "error",
                f"reference size {len(ref_raw):#x} != target size {len(raw):#x}",
                None,
            )
        )
        return ("cal_only" if mode == "cal_only" else "full"), cal_blocked, issues

    ref_is_unqualified = is_unqualified_1ux0e_image(ref_raw)
    if ref_is_unqualified:
        issues.append(
            (
                "reference_unqualified_1ux0e",
                "error",
                "reference image is an unqualified 23710-1UX0E (6GG*) image",
                None,
            )
        )
    ref_is_donor = is_synthetic_donor_prefix(ref_raw)
    if ref_is_donor:
        issues.append(
            (
                "reference_synthetic_donor_prefix",
                "error",
                "reference image carries synthetic 1PN5A/1UX0A .dat donor low-ROM prefix [:0x8200]",
                0x0000,
            )
        )
    if raw[:LOW_ROM_IMMUTABLE_END] != ref_raw[:LOW_ROM_IMMUTABLE_END]:
        issues.append(
            (
                "reference_low_rom_differs",
                "warning",
                (
                    "immutable low-ROM [0x0000..0x7000) differs from reference image; "
                    "34 81/82 never overwrites low-ROM on the ECU"
                ),
                0x0000,
            )
        )

    ref_cls = classify_rom_image(ref_raw, catalog)
    ref_vqbh_reason = (
        ref_cls.reject_reason
        if ref_cls.match_kind == "unsupported_code"
        and ref_cls.reject_reason in _REFERENCE_VQBH_REJECT_REASONS
        else None
    )
    if ref_vqbh_reason is not None:
        raw_anchor = ref_cls.details.get("anchor_addr")
        ref_anchor = raw_anchor if isinstance(raw_anchor, int) else None
        if mode == "cal_only":
            issues.append(
                (
                    "cal_only_blocked_by_reference_vqbh",
                    "error",
                    (
                        f"reference image VQBH/patch classification failed ({ref_vqbh_reason}); "
                        "cal_only (34 81) is forbidden, full write (34 82) required"
                    ),
                    ref_anchor,
                )
            )
        else:
            issues.append(
                (
                    "reference_vqbh_invalid",
                    "warning",
                    (
                        f"reference image VQBH/patch classification failed ({ref_vqbh_reason}); "
                        "full write (34 82) required"
                    ),
                    ref_anchor,
                )
            )
    combined_blocked = (
        *cal_blocked,
        *_extract_reference_cal_windows(ref_raw, ref_cls, index_doc),
    )
    _check_reference_layout_compat(cls, ref_cls, issues)

    rom_id_match = (
        raw[EMBEDDED_ROM_ID_START:EMBEDDED_ROM_ID_END]
        == ref_raw[EMBEDDED_ROM_ID_START:EMBEDDED_ROM_ID_END]
    )
    code_match = raw[CODE_REGION_START:] == ref_raw[CODE_REGION_START:]
    cal_only_possible = (
        rom_id_match
        and code_match
        and not combined_blocked
        and status != "superseded"
        and not ref_is_unqualified
        and not ref_is_donor
        and ref_vqbh_reason is None
    )
    if mode == "cal_only":
        _check_cal_only_constraints(
            status,
            combined_blocked,
            rom_id_match=rom_id_match,
            code_match=code_match,
            issues=issues,
        )
        return "cal_only", combined_blocked, issues
    if mode == "full":
        return "full", combined_blocked, issues
    return ("cal_only" if cal_only_possible else "full"), combined_blocked, issues


def _check_vqbh_structure(
    raw: bytes,
    header: VqBuildHeader,
    *,
    lid: str,
    anchor: int,
    lay_meta: Mapping[str, Any] | None,
) -> list[RawIssue]:
    issues: list[RawIssue] = []
    if header.header_version != VQ_BUILD_HEADER_VERSION:
        issues.append(
            (
                "vqbh_legacy_version",
                "warning",
                (
                    f"VQBH header version is v{header.header_version} "
                    f"(expected v{VQ_BUILD_HEADER_VERSION})"
                ),
                anchor,
            )
        )
    issues.extend(
        (
            "vqbh_flash_window_bounds",
            "error",
            f"VQBH flash_window [{fw.start:#08x}..{fw.end:#08x}) outside writable flash",
            fw.start,
        )
        for fw in header.flash_windows
        if fw.start < MIN_PATCH_FLASH_ADDR or fw.end > len(raw)
    )
    for sec in header.sections:
        if sec.flash_addr < MIN_PATCH_FLASH_ADDR or sec.end > len(raw):
            issues.append(
                (
                    "vqbh_section_bounds",
                    "error",
                    (
                        f"VQBH section {sec.section_id} [{sec.flash_addr:#08x}..{sec.end:#08x}) "
                        "outside writable flash"
                    ),
                    sec.flash_addr,
                )
            )
        elif header.flash_windows and not any(
            fw.start <= sec.flash_addr and sec.end <= fw.end for fw in header.flash_windows
        ):
            issues.append(
                (
                    "vqbh_section_outside_windows",
                    "error",
                    (
                        f"VQBH section {sec.section_id} [{sec.flash_addr:#08x}..{sec.end:#08x}) "
                        "not covered by VQBH flash_windows"
                    ),
                    sec.flash_addr,
                )
            )
    supported = (
        set(lay_meta.get("supported_features") or ()) if isinstance(lay_meta, Mapping) else set()
    )
    unsupported_feats = sorted(set(header.features) - supported)
    if unsupported_feats:
        issues.append(
            (
                "vqbh_unsupported_features",
                "error",
                f"VQBH declares unsupported features for layout {lid}: {unsupported_feats}",
                anchor,
            )
        )
    return issues


def check_vqbh_and_rollback(
    raw: bytes,
    cls: RomClassification,
    index_doc: Mapping[str, Any],
    shard_doc: Mapping[str, Any] | None,
    *,
    verify_rollback: bool,
) -> tuple[VqBuildHeader | None, bool, tuple[AddressInterval, ...], list[RawIssue]]:
    """Parse VQBH, validate window/section bounds, and run 4-invariant stockless rollback."""
    issues: list[RawIssue] = []
    lid = cls.code_layout_id
    lay_meta = index_doc["layouts"].get(lid)
    anchor = (
        int(cls.details["anchor_addr"])
        if "anchor_addr" in cls.details
        else int(lay_meta["header_anchor_addr"])
    )
    try:
        header = parse_vqbh(raw, anchor)
    except IdentifyError as err:
        issues.append(("vqbh_invalid", "error", str(err), anchor))
        return None, False, (), issues
    if header is None:
        issues.append(
            (
                "vqbh_missing",
                "error",
                f"expected VQBH at anchor {anchor:#08x} but none found",
                anchor,
            )
        )
        return None, False, (), issues

    issues.extend(
        _check_vqbh_structure(
            raw,
            header,
            lid=lid,
            anchor=anchor,
            lay_meta=lay_meta if isinstance(lay_meta, Mapping) else None,
        )
    )
    cal_blocked = cal_windows_from_intervals(header.flash_windows)
    rollback_ok = False
    if verify_rollback:
        if shard_doc is None:
            issues.append(
                (
                    "patch_pack_shard_missing",
                    "error",
                    f"layout shard for {lid!r} is required to verify VQBH rollback",
                    None,
                )
            )
        else:
            try:
                spec = build_layout_spec_from_patch_pack(lid, index_doc, shard_doc)
                rollback_vqbh_with_spec(raw, spec, require_fingerprint=True)
                rollback_ok = True
            except (RollbackError, BuildPlanError, IdentifyError, RomBuilderError) as err:
                issues.append(
                    (
                        "vqbh_rollback_failed",
                        "error",
                        f"stockless VQBH rollback verification failed: {err}",
                        anchor,
                    )
                )
    return header, rollback_ok, cal_blocked, issues
