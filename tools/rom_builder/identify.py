"""Layer-0 stdlib-only ROM identification, code fingerprinting, and fail-closed classifier.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/identify.py``. Contains zero
imports from ``tools.*``, ``romcore``, ``patches``, ``kb``, or third-party packages.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
import zlib
from array import array
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from ._identify_parse import (
    CODE_REGION_START,
    LOW_ROM_IMMUTABLE_END,
    VQ_BUILD_HEADER_PREFIX_SIZE,
    CodeFingerprintSpec,
    CodeLayoutEntry,
    IdentifyCatalog,
    OverlayLayoutEntry,
    RomClassification,
    RomMatchKind,
    SupersessionRule,
    _merge_ranges,
    _req_str,
    catalog_from_dicts,
)
from .errors import IdentifyError

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

DONOR_1UX0A_PREFIX_SHA256 = "a260abb3de9907b916ea9f856006c71133743ca3fda3ac6e3e2e374df2666f5a"
CODE_FINGERPRINT_DOMAIN = b"vq-code-fp-v1\x00"
LOW_ROM_FINGERPRINT_DOMAIN = b"vq-low-fp-v1\x00"
VQ_BUILD_HEADER_MAGIC = b"VQBH"
VQ_BUILD_HEADER_VERSION = 1
_VQBH_MAX_SIZE = 4096
_ROM_ID_RE = re.compile(r"^1([A-Z0-9]{5})0{5}$")
_FEATURE_ORDER = ("map_switching", "launch_control", "rotational_idle", "live_tuning")

__all__ = [
    "CODE_FINGERPRINT_DOMAIN",
    "CODE_REGION_START",
    "DONOR_1UX0A_PREFIX_SHA256",
    "LOW_ROM_FINGERPRINT_DOMAIN",
    "LOW_ROM_IMMUTABLE_END",
    "VQ_BUILD_HEADER_MAGIC",
    "VQ_BUILD_HEADER_PREFIX_SIZE",
    "VQ_BUILD_HEADER_VERSION",
    "CodeFingerprintSpec",
    "CodeLayoutEntry",
    "IdentifyCatalog",
    "OverlayLayoutEntry",
    "RomClassification",
    "RomMatchKind",
    "SupersessionRule",
    "bootloader_sha256",
    "catalog_from_dicts",
    "classify_rom_image",
    "compute_code_fingerprint",
    "compute_low_rom_fingerprint",
    "encode_vq_build_header",
    "extract_embedded_rom_id",
    "has_real_bootloader",
    "has_valid_boot_header_flags",
    "is_synthetic_donor_prefix",
    "is_unqualified_1ux0e_image",
    "key32_5fe0",
    "parse_vq_build_header",
    "verify_boot_sum16",
]


def is_synthetic_donor_prefix(image: bytes | bytearray) -> bool:
    if len(image) < 0x820A or bytes(image[0x8204:0x820A]) == b"11PN5A":
        return False
    return hashlib.sha256(memoryview(image)[:0x8200]).hexdigest() == DONOR_1UX0A_PREFIX_SHA256


def is_unqualified_1ux0e_image(image: bytes | bytearray) -> bool:
    if len(image) < 0x8208 or bytes(image[0x8204:0x8208]) != b"16GG":
        return False
    return is_synthetic_donor_prefix(image) or bytes(image[0x6F00:0x6F05]) == b"1UX0A"


def extract_embedded_rom_id(image: bytes | bytearray) -> str | None:
    if len(image) < 0x821A:
        return None
    copy1 = bytes(image[0x8204:0x820F])
    if copy1 != bytes(image[0x820F:0x821A]):
        return None
    try:
        m = _ROM_ID_RE.fullmatch(copy1.decode("ascii"))
    except UnicodeDecodeError:
        return None
    return str(m.group(1)) if m is not None else None


def bootloader_sha256(image: bytes | bytearray, start: int = 0x0000, end: int = 0x6EFE) -> str:
    if start < 0 or end <= start or len(image) < end:
        raise IdentifyError(f"image too short for bootloader [{start:#x}..{end:#x})")
    return hashlib.sha256(memoryview(image)[start:end]).hexdigest()


def key32_5fe0(image: bytes | bytearray) -> int:
    if len(image) < 0x5FE4:
        raise IdentifyError(f"image too short for key32@0x5FE0: {len(image):#x}")
    return int.from_bytes(image[0x5FE0:0x5FE4], "big")


def has_real_bootloader(image: bytes | bytearray, start: int = 0x0000, end: int = 0x6EFE) -> bool:
    if start < 0 or end <= start or len(image) < end:
        return False
    region = bytes(image[start:end])
    return region != b"\xff" * (end - start) and region != b"\x00" * (end - start)


def verify_boot_sum16(image: bytes | bytearray) -> tuple[bool, int, int]:
    if len(image) < 0x6000:
        raise IdentifyError(f"image too short for boot_sum16@0x5FFE: {len(image):#x}")
    stored = int.from_bytes(image[0x5FFE:0x6000], "big")
    words = array("H")
    words.frombytes(memoryview(image)[:0x5FFE])
    if sys.byteorder != "big":
        words.byteswap()
    calc = int(sum(words)) & 0xFFFF
    return stored == calc, stored, calc


def has_valid_boot_header_flags(image: bytes | bytearray) -> bool:
    if len(image) <= 0x8080:
        return False
    r6 = image[0x8000] & (image[0x8080] | 0xF0)
    return r6 != 0xFF and r6 >= 0xF0


def _masked_low(image: bytes | bytearray, spec: CodeFingerprintSpec) -> bytearray:
    if len(image) != spec.flash_size:
        raise IdentifyError(f"image size {len(image):#x} != flash_size {spec.flash_size:#x}")
    low = bytearray(image[:LOW_ROM_IMMUTABLE_END])
    for s, e in spec.masked_ranges:
        if e <= LOW_ROM_IMMUTABLE_END:
            low[s:e] = b"\x00" * (e - s)
    return low


def compute_code_fingerprint(image: bytes | bytearray, spec: CodeFingerprintSpec) -> str:
    low = _masked_low(image, spec)
    code = bytearray(image[CODE_REGION_START : spec.flash_size])
    for s, e in spec.masked_ranges:
        if s >= CODE_REGION_START:
            code[s - CODE_REGION_START : e - CODE_REGION_START] = b"\x00" * (e - s)
    return hashlib.sha256(CODE_FINGERPRINT_DOMAIN + low + b"\x00" + code).hexdigest()


def compute_low_rom_fingerprint(image: bytes | bytearray, spec: CodeFingerprintSpec) -> str:
    return hashlib.sha256(LOW_ROM_FINGERPRINT_DOMAIN + _masked_low(image, spec)).hexdigest()


def encode_vq_build_header(
    code_layout_id: str,
    checksum_layout_id: str,
    *,
    features_mask: int = 0,
    patch_pack_version: str = "",
    extra: Mapping[str, Any] | None = None,
) -> bytes:
    clid, cslid = code_layout_id.strip(), checksum_layout_id.strip()
    if not clid or not cslid or type(features_mask) is not int or features_mask < 0:
        raise IdentifyError("invalid VQBH fields")
    body: dict[str, Any] = {
        "code_layout_id": clid,
        "checksum_layout_id": cslid,
        "features_mask": features_mask,
        "patch_pack_version": patch_pack_version.strip(),
    }
    if extra is not None:
        for k, v in extra.items():
            body.setdefault(str(k), v)
    payload = json.dumps(body, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode()
    sz = VQ_BUILD_HEADER_PREFIX_SIZE + len(payload)
    if sz > _VQBH_MAX_SIZE:
        raise IdentifyError(f"VQBH size {sz} exceeds {_VQBH_MAX_SIZE}")
    z = struct.pack(">4sHHI", VQ_BUILD_HEADER_MAGIC, VQ_BUILD_HEADER_VERSION, sz, 0)
    crc = zlib.crc32(z + payload) & 0xFFFFFFFF
    return struct.pack(">4sHHI", VQ_BUILD_HEADER_MAGIC, VQ_BUILD_HEADER_VERSION, sz, crc) + payload


def _validate_vqbh_body(body: object, anchor: int) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise IdentifyError(f"corrupt VQBH payload at {anchor:#x}")
    ctx = f"VQBH@{anchor:#x}"
    clid, cslid = _req_str(body, "code_layout_id", ctx), _req_str(body, "checksum_layout_id", ctx)
    fm, feats = body.get("features_mask"), body.get("features")
    if fm is not None and (type(fm) is not int or fm < 0):
        raise IdentifyError(f"{ctx}: invalid features_mask")
    if feats is not None and (
        not isinstance(feats, list) or any(not isinstance(f, str) or not f.strip() for f in feats)
    ):
        raise IdentifyError(f"{ctx}: invalid features")
    if "patch_pack_version" in body and not isinstance(body["patch_pack_version"], str):
        raise IdentifyError(f"{ctx}: invalid patch_pack_version")
    return {**body, "code_layout_id": clid, "checksum_layout_id": cslid}


def parse_vq_build_header(image: bytes | bytearray, anchor_addr: int) -> dict[str, Any] | None:
    a = anchor_addr
    if a < 0 or a + 4 > len(image) or bytes(image[a : a + 4]) != VQ_BUILD_HEADER_MAGIC:
        return None
    if a + VQ_BUILD_HEADER_PREFIX_SIZE > len(image):
        raise IdentifyError(f"corrupt VQBH at {a:#x}: truncated prefix")
    _, ver, sz, stored_crc = struct.unpack_from(">4sHHI", image, a)
    if ver != VQ_BUILD_HEADER_VERSION:
        raise IdentifyError(f"unsupported VQBH version {ver}")
    if not (VQ_BUILD_HEADER_PREFIX_SIZE < sz <= _VQBH_MAX_SIZE and a + sz <= len(image)):
        raise IdentifyError(f"corrupt VQBH size {sz}")
    raw = bytes(image[a : a + sz])
    if (zlib.crc32(raw[:8] + b"\x00\x00\x00\x00" + raw[12:]) & 0xFFFFFFFF) != stored_crc:
        raise IdentifyError(f"corrupt VQBH CRC32 at {a:#x}")
    try:
        body = json.loads(raw[12:].rstrip(b"\x00").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise IdentifyError(f"corrupt VQBH JSON at {a:#x}: {err}") from err
    return {
        **_validate_vqbh_body(body, a),
        "magic": "VQBH",
        "header_version": ver,
        "header_size": sz,
        "header_crc32": stored_crc,
        "anchor_addr": a,
    }


def _eval_clause(img: bytes, cl: Mapping[str, Any], secs: Mapping[str, Mapping[str, int]]) -> bool:
    if "section_id" in cl:
        sec = secs.get(str(cl["section_id"]))
        if sec is None:
            return False
        addr = int(sec["base"]) + int(cl["offset"])
    else:
        addr = int(cl["address"])
    if addr < 0:
        return False
    if "any_of" in cl:
        cands = (bytes.fromhex(str(h)) for h in cl["any_of"])
        return any(addr + len(e) <= len(img) and img[addr : addr + len(e)] == e for e in cands)
    exp = bytes.fromhex(str(cl["hex"]))
    return addr + len(exp) <= len(img) and img[addr : addr + len(exp)] == exp


def _detect_overlay_features(img: bytes, ov: OverlayLayoutEntry) -> tuple[str, ...]:
    p = ov.probes
    ordered = [k for k in _FEATURE_ORDER if k in p] + [
        k for k in sorted(p) if k not in _FEATURE_ORDER
    ]
    return tuple(
        f
        for f in ordered
        if (cs := p[f].get("all_of")) and all(_eval_clause(img, c, ov.sections) for c in cs)
    )


def _reject(
    reason: str, eid: str | None, extra: Mapping[str, Any] | None = None
) -> RomClassification:
    d: dict[str, Any] = {"reject_reason": reason}
    if eid is not None:
        d["embedded_rom_id"] = eid
    if extra is not None:
        d.update(extra)
    return RomClassification(
        "unsupported_code", embedded_rom_id=eid, reject_reason=reason, details=MappingProxyType(d)
    )


def _reject_unqualified(
    lay: CodeLayoutEntry, eid: str | None, extra: Mapping[str, Any] | None = None
) -> RomClassification:
    payload: dict[str, Any] = {"code_layout_id": lay.code_layout_id}
    if extra is not None:
        payload.update(extra)
    return _reject(lay.excluded_reason or "unqualified_code_layout", eid, payload)


def _patched_legacy(
    lay: CodeLayoutEntry,
    cat: IdentifyCatalog,
    eid: str | None,
    feats: tuple[str, ...],
    *,
    code_fp: str | None = None,
) -> RomClassification:
    ov = cat.overlay_layouts[lay.code_layout_id]
    if not lay.qualified:
        return _reject_unqualified(lay, eid)
    if eid is not None:
        if eid in cat.supersessions:
            return _reject(
                "embedded_rom_id_layout_conflict",
                eid,
                {"code_layout_id": lay.code_layout_id, "supersession_source": eid},
            )
        bound_lid = cat.rom_to_code_layout.get(eid)
        if bound_lid is not None and bound_lid != lay.code_layout_id:
            return _reject(
                "embedded_rom_id_layout_conflict",
                eid,
                {"code_layout_id": lay.code_layout_id, "embedded_code_layout_id": bound_lid},
            )
    if eid is not None and eid in lay.rom_checksum_layouts:
        cs_id, base = lay.rom_checksum_layouts[eid], eid
    elif eid is not None and eid in ov.checksum_layout_by_rom:
        cs_id, base = ov.checksum_layout_by_rom[eid], eid
    else:
        cs_id, base = lay.default_checksum_layout_id, lay.canonical_rom
    d: dict[str, Any] = {
        "patch_format": "legacy_vq_magic",
        "vq_build_header": None,
        "features": feats,
    }
    if code_fp is not None:
        d["code_fingerprint_sha256"] = code_fp
    else:
        d["low_rom_fingerprint_sha256"] = lay.low_rom_fingerprint_sha256
    return RomClassification(
        "patched",
        lay.code_layout_id,
        cs_id,
        base,
        embedded_rom_id=eid,
        code_fingerprint_sha256=code_fp,
        patch_format="legacy_vq_magic",
        detected_features=feats,
        details=MappingProxyType(d),
    )


def _check_vqbh_ids(
    lay: CodeLayoutEntry,
    cat: IdentifyCatalog,
    cslid: str,
    ids: tuple[str | None, str],
    ctx: Mapping[str, Any],
) -> RomClassification | None:
    eid, hb = ids
    clid = lay.code_layout_id
    checks = [
        *((eid, ctx) for _ in (0,) if eid is not None),
        *((hb, {**ctx, "base_xmlid": hb}) for _ in (0,) if hb),
    ]
    for rom_id, info in checks:
        if rom_id in cat.supersessions:
            return _reject("vqbh_supersession_conflict", eid, info)
        bound = cat.rom_to_code_layout.get(rom_id)
        if bound is not None and bound != clid:
            return _reject(
                "vqbh_embedded_rom_id_layout_mismatch",
                eid,
                {**info, "embedded_code_layout_id": bound},
            )
        if rom_id in lay.rom_checksum_layouts and cslid != lay.rom_checksum_layouts[rom_id]:
            return _reject(
                "vqbh_checksum_layout_mismatch",
                eid,
                {
                    **info,
                    "checksum_layout_id": cslid,
                    "expected_checksum_layout_id": lay.rom_checksum_layouts[rom_id],
                },
            )
    return None


def _validate_vqbh_target(
    raw: bytes,
    cat: IdentifyCatalog,
    parsed: Mapping[str, Any],
    eid: str | None,
    anchor: int,
) -> tuple[CodeLayoutEntry, OverlayLayoutEntry | None, str, str] | RomClassification:
    clid, cslid = str(parsed["code_layout_id"]), str(parsed["checksum_layout_id"])
    lay = cat.code_layouts.get(clid)
    ctx = {"anchor_addr": anchor, "code_layout_id": clid}
    if lay is None:
        return _reject("corrupt_vq_build_header", eid, ctx)
    if not lay.qualified:
        return _reject_unqualified(lay, eid, {"anchor_addr": anchor})
    ov = cat.overlay_layouts.get(clid)
    expected_anchor = (
        lay.header_anchor_addr
        if lay.header_anchor_addr is not None
        else (ov.header_anchor_addr if ov is not None else None)
    )
    if expected_anchor is not None and anchor != expected_anchor:
        return _reject(
            "vqbh_anchor_mismatch", eid, {**ctx, "expected_anchor_addr": expected_anchor}
        )
    if (
        lay.flash_size != len(raw)
        or cslid not in lay.checksum_layout_ids
        or compute_low_rom_fingerprint(raw, lay.fingerprint_spec) != lay.low_rom_fingerprint_sha256
    ):
        return _reject("corrupt_vq_build_header", eid, ctx)
    hb = str(parsed.get("base_xmlid") or "").strip().upper()
    err = _check_vqbh_ids(lay, cat, cslid, (eid, hb), ctx)
    if err is not None:
        return err
    return lay, ov, cslid, hb


def _classify_vqbh_at(
    raw: bytes, cat: IdentifyCatalog, eid: str | None, anchor: int
) -> tuple[RomClassification, bool]:
    try:
        parsed = parse_vq_build_header(raw, anchor)
    except IdentifyError as exc:
        return (
            _reject("corrupt_vq_build_header", eid, {"anchor_addr": anchor, "error": str(exc)}),
            False,
        )
    if parsed is None:
        return _reject("corrupt_vq_build_header", eid), False
    validated = _validate_vqbh_target(raw, cat, parsed, eid, anchor)
    if isinstance(validated, RomClassification):
        return validated, True
    lay, ov, cslid, hb = validated
    if eid is not None and eid in lay.rom_checksum_layouts:
        base = eid
    elif hb in lay.rom_checksum_layouts:
        base = hb
    else:
        base = lay.canonical_rom
    rf = parsed.get("features")
    if isinstance(rf, list) and rf:
        feats = tuple(str(f) for f in rf)
    elif ov is not None:
        feats = _detect_overlay_features(raw, ov)
    else:
        feats = ()
    hc = dict(parsed)
    d = {
        "patch_format": "vq_build_header",
        "vq_build_header": hc,
        "features": feats,
        "anchor_addr": anchor,
    }
    return (
        RomClassification(
            "patched",
            lay.code_layout_id,
            cslid,
            base,
            embedded_rom_id=eid,
            patch_format="vq_build_header",
            vq_build_header=MappingProxyType(hc),
            detected_features=feats,
            details=MappingProxyType(d),
        ),
        True,
    )


def _low_rom_matches(
    raw: bytes, lay: CodeLayoutEntry, cache: dict[tuple[tuple[int, int], ...], str]
) -> bool:
    lm = _merge_ranges(tuple((s, e) for s, e in lay.masked_ranges if e <= LOW_ROM_IMMUTABLE_END))
    if lm not in cache:
        cache[lm] = compute_low_rom_fingerprint(raw, CodeFingerprintSpec(len(raw), lm))
    return cache[lm] == lay.low_rom_fingerprint_sha256


def _collect_vqbh_anchors(
    raw: bytes, cat: IdentifyCatalog, extra: Sequence[int]
) -> tuple[set[int], set[int]]:
    explicit = set(cat.vqbh_anchors) | {int(a) for a in extra}
    all_anchors = set(explicit)
    compatible = set(explicit)
    low_cache: dict[tuple[tuple[int, int], ...], str] = {}
    for lay in cat.code_layouts.values():
        if lay.flash_size != len(raw):
            continue
        matched = _low_rom_matches(raw, lay, low_cache)
        ov = cat.overlay_layouts.get(lay.code_layout_id)
        for cand in (
            lay.header_anchor_addr,
            ov.header_anchor_addr if ov is not None and ov.flash_size == len(raw) else None,
        ):
            if cand is not None:
                all_anchors.add(cand)
                if matched:
                    compatible.add(cand)
    for ov in cat.overlay_layouts.values():
        if ov.flash_size == len(raw) and ov.header_anchor_addr is not None:
            all_anchors.add(ov.header_anchor_addr)
    return all_anchors, compatible


def _classify_vqbh(
    raw: bytes, cat: IdentifyCatalog, eid: str | None, extra: Sequence[int]
) -> RomClassification | None:
    all_anchors, compatible = _collect_vqbh_anchors(raw, cat, extra)
    valid_hits: list[RomClassification] = []
    rejected_hits: list[tuple[int, RomClassification, bool]] = []
    for anchor in sorted(a for a in all_anchors if 0 <= a <= len(raw) - 4):
        if raw[anchor : anchor + 4] != VQ_BUILD_HEADER_MAGIC:
            continue
        res, parsed_ok = _classify_vqbh_at(raw, cat, eid, anchor)
        if res.match_kind == "patched":
            valid_hits.append(res)
        else:
            rejected_hits.append((anchor, res, parsed_ok))

    if len(valid_hits) > 1:
        return _reject(
            "ambiguous_vq_build_header",
            eid,
            {"anchor_addrs": tuple(h.details["anchor_addr"] for h in valid_hits)},
        )
    if len(valid_hits) == 1:
        return valid_hits[0]
    for anc, res, _parsed_ok in rejected_hits:
        if anc in compatible:
            return res
    return next((res for _anc, res, ok in rejected_hits if ok), None)


def _classify_code_fp(
    raw: bytes, cat: IdentifyCatalog, eid: str | None
) -> RomClassification | None:
    grouped: dict[tuple[tuple[int, int], ...], dict[str, CodeLayoutEntry]] = {}
    for lay in cat.code_layouts.values():
        if lay.flash_size == len(raw):
            grouped.setdefault(_merge_ranges(lay.masked_ranges), {})[
                lay.code_fingerprint_sha256
            ] = lay
    for masks, by_fp in grouped.items():
        fp = compute_code_fingerprint(raw, CodeFingerprintSpec(len(raw), masks))
        lay = by_fp.get(fp)
        if lay is None:
            continue
        if not lay.qualified:
            return _reject_unqualified(lay, eid)
        ov = cat.overlay_layouts.get(lay.code_layout_id)
        if ov is not None and (feats := _detect_overlay_features(raw, ov)):
            return _patched_legacy(lay, cat, eid, feats, code_fp=fp)
        d: dict[str, Any] = {"code_fingerprint_sha256": fp, "embedded_rom_id": eid}
        if eid is not None and eid in lay.rom_checksum_layouts:
            kind: RomMatchKind = "known_stock"
            cs_id, base = lay.rom_checksum_layouts[eid], eid
        else:
            kind = "calibration_variant"
            cs_id, base = lay.default_checksum_layout_id, lay.canonical_rom
            d["canonical_rom"] = lay.canonical_rom
        dm = MappingProxyType(d)
        return RomClassification(kind, lay.code_layout_id, cs_id, base, eid, fp, details=dm)
    return None


def _classify_legacy_patched(
    raw: bytes, cat: IdentifyCatalog, eid: str | None
) -> RomClassification | None:
    low_cache: dict[tuple[tuple[int, int], ...], str] = {}
    hits: list[tuple[OverlayLayoutEntry, CodeLayoutEntry, tuple[str, ...]]] = []
    for lid, ov in sorted(cat.overlay_layouts.items()):
        lay = cat.code_layouts.get(lid)
        if lay is None or ov.flash_size != len(raw) or lay.flash_size != len(raw):
            continue
        if _low_rom_matches(raw, lay, low_cache) and (feats := _detect_overlay_features(raw, ov)):
            hits.append((ov, lay, feats))
    if len(hits) == 1:
        return _patched_legacy(hits[0][1], cat, eid, hits[0][2])
    if len(hits) > 1:
        return _reject(
            "ambiguous_patch_layout",
            eid,
            {"candidate_layouts": tuple(m[0].layout_id for m in hits)},
        )
    return None


def _check_superseded_bl(
    raw: bytes, rule: SupersessionRule
) -> tuple[str | None, int, str, dict[str, Any]]:
    if len(raw) != rule.flash_size:
        return "supersession_flash_size_mismatch", 0, "", {"expected_flash_size": rule.flash_size}
    if not rule.requires_full_write:
        return "supersession_missing_full_write_flag", 0, "", {}
    if not has_real_bootloader(raw, rule.bootloader_hash_start, rule.bootloader_hash_end):
        return "supersession_missing_bootloader", 0, "", {}
    k32 = key32_5fe0(raw)
    if k32 not in rule.required_key32:
        return "supersession_key32_mismatch", k32, "", {"key32": f"0x{k32:08X}"}
    bl = bootloader_sha256(raw, rule.bootloader_hash_start, rule.bootloader_hash_end)
    if bl not in rule.allowed_bootloader_sha256:
        return "supersession_bootloader_sha256_mismatch", k32, bl, {"bootloader_sha256": bl}
    return None, k32, bl, {}


def _resolve_superseded_target(
    raw: bytes, cat: IdentifyCatalog, rule: SupersessionRule, eid: str
) -> tuple[CodeLayoutEntry, str] | RomClassification:
    t_lid = cat.rom_to_code_layout.get(rule.target)
    t_lay = cat.code_layouts.get(t_lid) if t_lid is not None else None
    t_cs = t_lay.rom_checksum_layouts.get(rule.target) if t_lay is not None else None
    if t_lay is None or t_cs is None:
        return _reject("supersession_unknown_target", eid, {"target_rom_id": rule.target})
    if not t_lay.qualified:
        return _reject_unqualified(t_lay, eid)
    if rule.mcu.upper() == "SH7059" or any(s <= 0x5FFE < e for s, e in t_lay.masked_ranges):
        ok_b, st_b, ca_b = verify_boot_sum16(raw)
        if not ok_b:
            return _reject(
                "supersession_boot_sum16_mismatch",
                eid,
                {"boot_sum16_stored": f"0x{st_b:04X}", "boot_sum16_calculated": f"0x{ca_b:04X}"},
            )
    if not has_valid_boot_header_flags(raw):
        return _reject("supersession_invalid_boot_header_flags", eid)
    return t_lay, t_cs


def _classify_superseded(
    raw: bytes, cat: IdentifyCatalog, eid: str | None
) -> RomClassification | None:
    if eid is None or eid not in cat.supersessions:
        return None
    rule = cat.supersessions[eid]
    err, k32, bl, extra = _check_superseded_bl(raw, rule)
    if err is not None:
        return _reject(err, eid, extra)
    target = _resolve_superseded_target(raw, cat, rule, eid)
    if isinstance(target, RomClassification):
        return target
    t_lay, t_cs = target
    meta: dict[str, Any] = {
        "source_rom_id": eid,
        "target_rom_id": rule.target,
        "kind": rule.kind,
        "mcu": rule.mcu,
        "requires_full_write": True,
        "required_write_mode": "full",
        "flash_command": "34 82",
        "key32": f"0x{k32:08X}",
        "bootloader_sha256": bl,
        "trim_scope": rule.trim_scope,
        "tcm_pairing_note": rule.tcm_pairing_note,
    }
    warn = (
        f"Superseded ROM {eid} maps to {rule.target} ({t_lay.code_layout_id}); "
        "full flash write (34 82) is required."
    )
    frozen_meta = MappingProxyType(meta)
    return RomClassification(
        "superseded",
        t_lay.code_layout_id,
        t_cs,
        rule.target,
        embedded_rom_id=eid,
        requires_full_write=True,
        supersession=frozen_meta,
        warnings=(warn,),
        details=frozen_meta,
    )


def classify_rom_image(
    image: bytes | bytearray, catalog: IdentifyCatalog, *, vqbh_anchors: Sequence[int] = ()
) -> RomClassification:
    """Fail-closed ROM image classifier matching stock, variant, patched, and superseded images."""
    raw = bytes(image)
    eid = extract_embedded_rom_id(raw)
    if is_unqualified_1ux0e_image(raw):
        return _reject("unqualified_1ux0e_image", eid)
    if is_synthetic_donor_prefix(raw):
        return _reject("synthetic_donor_prefix", eid)
    if len(raw) not in {lay.flash_size for lay in catalog.code_layouts.values()}:
        return _reject("unsupported_flash_size", eid, {"flash_size": len(raw)})
    for res in (
        _classify_vqbh(raw, catalog, eid, vqbh_anchors),
        _classify_code_fp(raw, catalog, eid),
        _classify_legacy_patched(raw, catalog, eid),
        _classify_superseded(raw, catalog, eid),
    ):
        if res is not None:
            return res
    return _reject("unknown_code_fingerprint", eid)
