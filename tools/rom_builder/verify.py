"""Layer-0 stdlib-only offline ROM image verification engine.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/verify.py``.
Performs fast stockless verification (~20-50 ms) with zero external dependencies:
- Hardware preflight invariants (1 MiB / 1.5 MiB flash size, boot header flags
  ``0x8000``/``0x8080``, ``NHU\\xF9`` tail magic, synthetic donor and
  unqualified ``1UX0E`` guards).
- Full Hitachi checksum layout verification across all ``checksum_schemas``.
- Stockless classification via ``classify_rom_image``.
- ``VQBH v2`` integrity, flash/RAM/mailbox bounds, and 4-invariant stockless
  rollback to ``code_fingerprint_sha256``.
- Feature safety invariants (``LCCF v1``, ``hold_actuator``, ``E[0..40]`` vs
  ``F``, misfire marker ``ROM8[0x00008C2E] != 1``, ``CAN_CFG``, ``LTCF v1``).
- Optional ``reference_image`` and ``mode`` (``auto`` / ``cal_only`` / ``full``)
  write-mode compatibility checks.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal

from ._verify_compat import (
    EMBEDDED_ROM_ID_END,
    EMBEDDED_ROM_ID_START,
    EffectiveWriteMode,
    VerificationStatus,
    VerifyMode,
    cal_windows_from_overlay_sections,
    check_reference_and_mode,
    check_vqbh_and_rollback,
    resolve_pack_inputs,
)
from ._verify_features import validate_feature_records
from .checksums import (
    ChecksumVerificationResult,
    verify_checksum_layout,
    verify_hitachi_checksums,
)
from .errors import BuildPlanError
from .identify import (
    IdentifyCatalog,
    RomClassification,
    catalog_from_dicts,
    classify_rom_image,
    extract_embedded_rom_id,
    has_valid_boot_header_flags,
    is_synthetic_donor_prefix,
    is_unqualified_1ux0e_image,
)
from .patch_pack import extract_overlay_index_for_identify
from .vqbh import VqBuildHeader, vqbh_to_dict

if TYPE_CHECKING:
    from pathlib import Path

    from .allocator import AddressInterval

SUPPORTED_FLASH_SIZES: frozenset[int] = frozenset({0x100000, 0x180000})
TAIL_MAGIC = b"\x4e\x48\x55\xf9"
TAIL_MAGIC_FROM_END = 0x7C

FindingSeverity = Literal["error", "warning", "info"]

_VALID_MODES: frozenset[str] = frozenset({"auto", "cal_only", "full"})
_REQUIRES_FULL_COMPAT_CODES: frozenset[str] = frozenset(
    {
        "cal_only_code_region_differs",
        "cal_only_rom_id_mismatch",
        "cal_only_blocked_by_patch_window",
        "cal_only_blocked_by_supersession",
        "cal_only_blocked_by_reference_vqbh",
        "reference_layout_mismatch",
        "reference_supersession_upgrade",
        "reference_vqbh_invalid",
    }
)


def _empty_details() -> Mapping[str, Any]:
    return MappingProxyType({})


__all__ = [
    "EMBEDDED_ROM_ID_END",
    "EMBEDDED_ROM_ID_START",
    "SUPPORTED_FLASH_SIZES",
    "TAIL_MAGIC",
    "TAIL_MAGIC_FROM_END",
    "EffectiveWriteMode",
    "FindingSeverity",
    "VerificationFinding",
    "VerificationReport",
    "VerificationStatus",
    "VerifyMode",
    "catalog_from_patch_pack",
    "has_valid_tail_magic",
    "verify_rom_image",
]


@dataclass(frozen=True)
class VerificationFinding:
    """One structured diagnostic emitted by ``verify_rom_image``."""

    code: str
    severity: FindingSeverity
    category: str
    message: str
    address: int | None = None
    details: Mapping[str, Any] = field(default_factory=_empty_details)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
        }
        if self.address is not None:
            out["address"] = self.address
        if self.details:
            out["details"] = dict(self.details)
        return out


@dataclass(frozen=True)
class VerificationReport:
    """Structured result of ``verify_rom_image``."""

    ok: bool
    status: VerificationStatus
    sha256: str
    md5: str
    flash_size: int
    rom_id: str
    embedded_rom_id: str | None
    code_layout_id: str
    checksum_layout_id: str
    mcu: str
    mode: VerifyMode
    write_mode: EffectiveWriteMode
    requires_full_write: bool
    cal_only_blocked_windows: tuple[AddressInterval, ...]
    active_features: tuple[str, ...]
    classification: RomClassification | None
    checksums: ChecksumVerificationResult | None
    vqbh: VqBuildHeader | None
    rollback_verified: bool
    findings: tuple[VerificationFinding, ...]

    @property
    def errors(self) -> tuple[VerificationFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "error")

    @property
    def warnings(self) -> tuple[VerificationFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "warning")

    @property
    def infos(self) -> tuple[VerificationFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "info")

    def summary(self) -> str:
        verdict = "PASS" if self.ok else "FAIL"
        feats = ",".join(self.active_features) if self.active_features else "none"
        return " ".join(
            (
                f"status={verdict}",
                f"kind={self.status}",
                f"rom={self.rom_id or 'unknown'}",
                f"layout={self.code_layout_id or 'unknown'}",
                f"checksum_layout={self.checksum_layout_id or 'unknown'}",
                f"write_mode={self.write_mode}",
                f"features={feats}",
                f"errors={len(self.errors)}",
                f"warnings={len(self.warnings)}",
            )
        )

    def to_dict(self) -> dict[str, Any]:
        cs_dict: dict[str, Any] | None = None
        if self.checksums is not None:
            cs_dict = {
                "valid": self.checksums.valid,
                "prefix_mismatch": self.checksums.prefix_mismatch,
                "domains": [
                    {
                        "key": d.key,
                        "kind": d.kind,
                        "valid": d.valid,
                        "retained": d.retained,
                        "expected": list(d.expected)
                        if isinstance(d.expected, tuple)
                        else d.expected,
                        "stored": list(d.stored) if isinstance(d.stored, tuple) else d.stored,
                    }
                    for d in self.checksums.domains
                ],
            }
        return {
            "ok": self.ok,
            "status": self.status,
            "sha256": self.sha256,
            "md5": self.md5,
            "flash_size": self.flash_size,
            "rom_id": self.rom_id,
            "embedded_rom_id": self.embedded_rom_id,
            "code_layout_id": self.code_layout_id,
            "checksum_layout_id": self.checksum_layout_id,
            "mcu": self.mcu,
            "mode": self.mode,
            "write_mode": self.write_mode,
            "requires_full_write": self.requires_full_write,
            "cal_only_blocked_windows": [[w.start, w.end] for w in self.cal_only_blocked_windows],
            "active_features": list(self.active_features),
            "rollback_verified": self.rollback_verified,
            "checksums": cs_dict,
            "vqbh": vqbh_to_dict(self.vqbh) if self.vqbh is not None else None,
            "findings": [f.to_dict() for f in self.findings],
        }


def has_valid_tail_magic(image: bytes | bytearray) -> bool:
    """Return True when ``image`` carries ``NHU\\xF9`` at ``len(image) - 0x7C``."""
    if len(image) < TAIL_MAGIC_FROM_END + 4:
        return False
    off = len(image) - TAIL_MAGIC_FROM_END
    return bytes(image[off : off + 4]) == TAIL_MAGIC


def catalog_from_patch_pack(
    patch_pack: Mapping[str, Any],
    *,
    supersessions_doc: Mapping[str, Any] | None = None,
    rom_defs_index: Mapping[str, Any] | None = None,
    vqbh_anchors: Sequence[int] = (),
) -> IdentifyCatalog:
    """Build a Layer-0 ``IdentifyCatalog`` directly from a validated ``patch-pack`` index/doc."""
    code_layouts: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for lid in sorted(patch_pack["layouts"]):
        lay = patch_pack["layouts"][lid]
        fp = lay.get("fingerprint")
        if not isinstance(fp, Mapping):
            continue
        cs_by_rom = {str(r).upper(): str(c) for r, c in lay["checksum_layout_by_rom"].items()}
        default_cs = str(lay["checksum_layout_id"])
        cs_ids = sorted(set(cs_by_rom.values()) | {default_cs})
        code_layouts.append(
            {
                "code_layout_id": lid,
                "family": lid,
                "canonical_rom": str(lay["canonical_rom"]).upper(),
                "mcu": str(lay["mcu"]),
                "flash_size": int(lay["flash_size"]),
                "shard_file": str(lay.get("file") or f"{lid}.json"),
                "default_checksum_layout_id": default_cs,
                "checksum_layout_ids": cs_ids,
                "roms": cs_by_rom,
                "masked_ranges": [list(pair) for pair in fp.get("masked_ranges") or ()],
                "code_fingerprint_sha256": str(fp["code_fingerprint_sha256"]),
                "low_rom_fingerprint_sha256": str(fp["low_rom_fingerprint_sha256"]),
                "header_anchor_addr": int(lay["header_anchor_addr"]),
                "qualified": True,
            }
        )
        seen_ids.add(lid)

    if isinstance(rom_defs_index, Mapping):
        for raw_entry in rom_defs_index.get("code_layouts") or ():
            if isinstance(raw_entry, Mapping):
                clid = str(raw_entry.get("code_layout_id") or "").strip()
                if clid and clid not in seen_ids:
                    code_layouts.append(dict(raw_entry))
                    seen_ids.add(clid)

    return catalog_from_dicts(
        {"code_layouts": code_layouts},
        supersessions_doc=supersessions_doc,
        patch_overlays_index=extract_overlay_index_for_identify(patch_pack),
        vqbh_anchors=vqbh_anchors,
    )


def _dual_sum16_schema(flash_size: int) -> dict[str, Any]:
    sum16 = [
        {"key": "sum16_a", "field": 0x8200, "start": 0x8202, "end": 0x20000, "exclusions": []},
        {
            "key": "sum16_b",
            "field": 0x20000,
            "start": 0x20002,
            "end": flash_size,
            "exclusions": [],
        },
    ]
    order = ["sum16_a", "sum16_b"]
    if flash_size == 0x180000:
        sum16.append(
            {"key": "boot_sum16", "field": 0x5FFE, "start": 0x0, "end": 0x5FFE, "exclusions": []}
        )
        order.append("boot_sum16")
    return {
        "rom_size": flash_size,
        "recalculation_order": order,
        "sum16": sum16,
        "runtime32": [],
    }


def _find_schema_for_rom(
    rom_id: str | None,
    flash_size: int,
    checksum_schemas: Mapping[str, Mapping[str, Any]],
) -> str | None:
    if rom_id is None or not rom_id:
        return None
    target = rom_id.strip().upper()
    for key, schema in checksum_schemas.items():
        if int(schema["rom_size"]) != flash_size:
            continue
        if target in {str(r).upper() for r in schema.get("roms") or ()}:
            return key
    return None


def _check_hardware_preflight(raw: bytes, findings: list[VerificationFinding]) -> None:
    size = len(raw)
    if size not in SUPPORTED_FLASH_SIZES:
        allowed = ", ".join(f"{s:#x}" for s in sorted(SUPPORTED_FLASH_SIZES))
        findings.append(
            VerificationFinding(
                "unsupported_flash_size",
                "error",
                "preflight",
                f"flash size {size:#x} is not supported (expected {allowed})",
            )
        )
    if not has_valid_boot_header_flags(raw):
        b0 = raw[0x8000] if size > 0x8000 else 0xFF
        b1 = raw[0x8080] if size > 0x8080 else 0xFF
        findings.append(
            VerificationFinding(
                "invalid_boot_header_flags",
                "error",
                "preflight",
                f"invalid boot header flags (0x8000={b0:#04x}, 0x8080={b1:#04x})",
                address=0x8000,
            )
        )
    if not has_valid_tail_magic(raw):
        off = size - TAIL_MAGIC_FROM_END if size >= TAIL_MAGIC_FROM_END + 4 else None
        actual = raw[off : off + 4].hex() if off is not None else ""
        findings.append(
            VerificationFinding(
                "invalid_tail_magic",
                "error",
                "preflight",
                f"missing NHU\\xF9 tail magic at len-0x7C (got {actual!r})",
                address=off,
            )
        )
    if is_unqualified_1ux0e_image(raw):
        findings.append(
            VerificationFinding(
                "unqualified_1ux0e_image",
                "error",
                "preflight",
                "unqualified 23710-1UX0E (6GG*) image with synthetic/1UX0A low-ROM prefix",
                address=0x6F00,
            )
        )
    if is_synthetic_donor_prefix(raw):
        findings.append(
            VerificationFinding(
                "synthetic_donor_prefix",
                "error",
                "preflight",
                "image carries synthetic 1PN5A/1UX0A .dat donor low-ROM prefix [:0x8200]",
                address=0x0000,
            )
        )


def _map_status(cls: RomClassification) -> VerificationStatus:
    if cls.match_kind == "known_stock":
        return "stock"
    if cls.match_kind == "calibration_variant":
        return "calibrated"
    if cls.match_kind == "patched":
        return "vq_patched" if cls.patch_format == "vq_build_header" else "legacy_patched"
    if cls.match_kind == "superseded":
        return "superseded"
    return "unsupported"


def _check_classification_expectations(
    cls: RomClassification,
    status: VerificationStatus,
    *,
    expected_layout_id: str | None,
    expected_rom_id: str | None,
    findings: list[VerificationFinding],
) -> None:
    if status == "unsupported":
        reason = cls.reject_reason or "unknown_code_fingerprint"
        if not any(f.code == reason and f.severity == "error" for f in findings):
            findings.append(
                VerificationFinding(
                    reason,
                    "error",
                    "classification",
                    f"ROM image classification failed: {reason}",
                    details=dict(cls.details),
                )
            )
    elif status == "superseded":
        findings.extend(
            VerificationFinding(
                "superseded_rom_requires_upgrade",
                "warning",
                "classification",
                warn,
                details=dict(cls.supersession or {}),
            )
            for warn in cls.warnings
        )
    if expected_layout_id is not None:
        exp_lid = expected_layout_id.strip().lower()
        if cls.code_layout_id.lower() != exp_lid:
            findings.append(
                VerificationFinding(
                    "expected_layout_mismatch",
                    "error",
                    "classification",
                    f"detected layout {cls.code_layout_id!r} != expected {exp_lid!r}",
                )
            )
    if expected_rom_id is not None:
        exp_rom = expected_rom_id.strip().upper()
        actual_rom = (cls.embedded_rom_id or cls.base_xmlid).upper()
        if actual_rom != exp_rom:
            findings.append(
                VerificationFinding(
                    "expected_rom_mismatch",
                    "error",
                    "classification",
                    f"detected ROM ID {actual_rom!r} != expected {exp_rom!r}",
                )
            )


def _check_checksums(  # noqa: PLR0913
    raw: bytes,
    status: VerificationStatus,
    cls: RomClassification,
    checksum_schemas: Mapping[str, Mapping[str, Any]],
    *,
    strict_stock_prefix: bool,
    findings: list[VerificationFinding],
) -> ChecksumVerificationResult | None:
    if len(raw) not in SUPPORTED_FLASH_SIZES:
        return None
    if status in ("stock", "calibrated", "vq_patched", "legacy_patched") and cls.checksum_layout_id:
        try:
            cs_res = verify_checksum_layout(
                raw,
                cls.checksum_layout_id,
                checksum_schemas,
                strict_stock_prefix=strict_stock_prefix,
            )
        except BuildPlanError as err:
            findings.append(
                VerificationFinding("checksum_schema_error", "error", "checksums", str(err))
            )
            return None
    else:
        src_schema = _find_schema_for_rom(cls.embedded_rom_id, len(raw), checksum_schemas)
        cs_res = (
            verify_checksum_layout(
                raw, src_schema, checksum_schemas, strict_stock_prefix=strict_stock_prefix
            )
            if src_schema is not None
            else verify_hitachi_checksums(raw, _dual_sum16_schema(len(raw)))
        )

    if cs_res.prefix_mismatch:
        findings.append(
            VerificationFinding(
                "checksum_stock_prefix_mismatch",
                "error",
                "checksums",
                "low-ROM prefix SHA-256 differs from declared build_stock_prefix",
                address=0x0000,
            )
        )
    findings.extend(
        VerificationFinding(
            "checksum_domain_invalid",
            "error",
            "checksums",
            f"checksum domain {dom.key} ({dom.kind}) mismatch: "
            f"stored={dom.stored!r} expected={dom.expected!r}",
            details={"domain": dom.key, "kind": dom.kind},
        )
        for dom in cs_res.domains
        if not dom.valid
    )
    return cs_res


def _check_patch_and_features(  # noqa: PLR0913
    raw: bytes,
    status: VerificationStatus,
    cls: RomClassification,
    index_doc: Mapping[str, Any],
    resolve_shard: Callable[[str], Mapping[str, Any] | None],
    *,
    verify_rollback: bool,
    findings: list[VerificationFinding],
) -> tuple[VqBuildHeader | None, bool, tuple[AddressInterval, ...], tuple[str, ...]]:
    lay_meta = index_doc["layouts"].get(cls.code_layout_id) if cls.code_layout_id else None
    if status not in ("vq_patched", "legacy_patched"):
        return None, False, (), cls.detected_features

    loaded_shard = resolve_shard(cls.code_layout_id)
    vqbh_hdr: VqBuildHeader | None = None
    rollback_ok = False
    cal_blocked: tuple[AddressInterval, ...] = ()
    active_features = cls.detected_features

    if status == "vq_patched":
        vqbh_hdr, rollback_ok, cal_blocked, vqbh_issues = check_vqbh_and_rollback(
            raw,
            cls,
            index_doc,
            loaded_shard,
            verify_rollback=verify_rollback,
        )
        findings.extend(
            VerificationFinding(code, sev, "vqbh", msg, address=addr)
            for code, sev, msg, addr in vqbh_issues
        )
        if vqbh_hdr is not None:
            active_features = vqbh_hdr.features
    else:
        findings.append(
            VerificationFinding(
                "legacy_non_vqbh_patch",
                "warning",
                "vqbh",
                "image carries legacy non-VQBH patch layout without VQBH v2 rollback header",
            )
        )
        if isinstance(lay_meta, Mapping) and isinstance(lay_meta.get("sections"), Mapping):
            cal_blocked = cal_windows_from_overlay_sections(lay_meta["sections"])

    if active_features:
        vqbh_secs = (
            {sec.section_id: (sec.flash_addr, sec.size) for sec in vqbh_hdr.sections}
            if vqbh_hdr is not None
            else {}
        )
        vqbh_fwins = (
            tuple((w.start, w.end) for w in vqbh_hdr.flash_windows) if vqbh_hdr is not None else ()
        )
        ov_secs = (
            lay_meta.get("sections")
            if isinstance(lay_meta, Mapping) and isinstance(lay_meta.get("sections"), Mapping)
            else {}
        )
        findings.extend(
            VerificationFinding(
                code,
                "error" if sev == "error" else "warning",
                "features",
                msg,
                address=addr,
            )
            for code, sev, msg, addr in validate_feature_records(
                raw,
                active_features=active_features,
                vqbh_sections=vqbh_secs,
                vqbh_flash_windows=vqbh_fwins,
                vqbh_base_can_id=vqbh_hdr.base_can_id if vqbh_hdr is not None else 0,
                vqbh_lt_pool_size=vqbh_hdr.lt_pool_size if vqbh_hdr is not None else 0,
                overlay_sections=ov_secs,
                index_doc=index_doc,
                shard_doc=loaded_shard,
                is_vqbh=status == "vq_patched",
            )
        )
    return vqbh_hdr, rollback_ok, cal_blocked, active_features


def verify_rom_image(  # noqa: PLR0913
    image: bytes | bytearray,
    *,
    patch_pack: Path | str | Mapping[str, Any],
    reference_image: bytes | bytearray | None = None,
    mode: VerifyMode = "auto",
    shard_loader: Callable[[str], Mapping[str, Any] | None] | None = None,
    shard_doc: Mapping[str, Any] | None = None,
    supersessions_doc: Mapping[str, Any] | None = None,
    rom_defs_index: Mapping[str, Any] | None = None,
    catalog: IdentifyCatalog | None = None,
    expected_rom_id: str | None = None,
    expected_layout_id: str | None = None,
    strict_stock_prefix: bool = False,
    verify_rollback: bool = True,
) -> VerificationReport:
    """Verify a Hitachi SH7058/SH7059 ROM image offline without stock ``.bin`` files."""
    if mode not in _VALID_MODES:
        raise ValueError(f"unsupported verify mode {mode!r} (expected auto, cal_only, or full)")

    raw = bytes(image)
    findings: list[VerificationFinding] = []
    index_doc, resolve_shard, resolved_sup = resolve_pack_inputs(
        patch_pack,
        shard_loader=shard_loader,
        shard_doc=shard_doc,
        supersessions_doc=supersessions_doc,
    )
    _check_hardware_preflight(raw, findings)

    cat = (
        catalog
        if catalog is not None
        else catalog_from_patch_pack(
            index_doc,
            supersessions_doc=resolved_sup,
            rom_defs_index=rom_defs_index,
        )
    )
    cls = classify_rom_image(raw, cat)
    status = _map_status(cls)
    _check_classification_expectations(
        cls,
        status,
        expected_layout_id=expected_layout_id,
        expected_rom_id=expected_rom_id,
        findings=findings,
    )
    cs_res = _check_checksums(
        raw,
        status,
        cls,
        index_doc["checksum_schemas"],
        strict_stock_prefix=strict_stock_prefix,
        findings=findings,
    )
    vqbh_hdr, rollback_ok, cal_blocked, active_features = _check_patch_and_features(
        raw,
        status,
        cls,
        index_doc,
        resolve_shard,
        verify_rollback=verify_rollback,
        findings=findings,
    )
    write_mode, combined_blocked, compat_issues = check_reference_and_mode(
        raw,
        status,
        cls,
        cal_blocked=cal_blocked,
        reference_image=reference_image,
        mode=mode,
        catalog=cat,
        index_doc=index_doc,
    )
    findings.extend(
        VerificationFinding(code, sev, "compatibility", msg, address=addr)
        for code, sev, msg, addr in compat_issues
    )

    lay_meta = index_doc["layouts"].get(cls.code_layout_id) if cls.code_layout_id else None
    mcu = str(lay_meta["mcu"]) if isinstance(lay_meta, Mapping) else ""
    if not mcu and status == "superseded" and isinstance(cls.supersession, Mapping):
        mcu = str(cls.supersession.get("mcu") or "")
    requires_full = (
        cls.requires_full_write
        or status == "superseded"
        or bool(combined_blocked)
        or write_mode == "full"
        or any(code in _REQUIRES_FULL_COMPAT_CODES for code, _sev, _msg, _addr in compat_issues)
    )
    rom_id = cls.base_xmlid or (cls.embedded_rom_id or extract_embedded_rom_id(raw) or "")
    return VerificationReport(
        ok=not any(f.severity == "error" for f in findings),
        status=status,
        sha256=hashlib.sha256(raw).hexdigest(),
        md5=hashlib.md5(raw, usedforsecurity=False).hexdigest(),
        flash_size=len(raw),
        rom_id=rom_id,
        embedded_rom_id=cls.embedded_rom_id,
        code_layout_id=cls.code_layout_id,
        checksum_layout_id=cls.checksum_layout_id,
        mcu=mcu,
        mode=mode,
        write_mode=write_mode,
        requires_full_write=requires_full,
        cal_only_blocked_windows=combined_blocked,
        active_features=active_features,
        classification=cls,
        checksums=cs_res,
        vqbh=vqbh_hdr,
        rollback_verified=rollback_ok,
        findings=tuple(findings),
    )
