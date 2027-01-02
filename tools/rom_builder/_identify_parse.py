"""Layer-0 catalog dataclasses and strict parsers for ``tools.rom_builder.identify``.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/_identify_parse.py``. Contains
zero imports from ``tools.*``, ``romcore``, ``patches``, ``kb``, or third-party packages.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal

from .errors import IdentifyError

LOW_ROM_IMMUTABLE_END = 0x007000
CODE_REGION_START = 0x020000
VQ_BUILD_HEADER_PREFIX_SIZE = 12
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

RomMatchKind = Literal[
    "known_stock", "calibration_variant", "patched", "superseded", "unsupported_code"
]


def _empty_map() -> Mapping[str, Any]:
    return MappingProxyType({})


def _merge_ranges(ranges: Sequence[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    if not ranges:
        return ()
    ordered = sorted(ranges)
    merged: list[tuple[int, int]] = [ordered[0]]
    for s, e in ordered[1:]:
        ps, pe = merged[-1]
        if s <= pe:
            merged[-1] = (ps, max(pe, e))
        else:
            merged.append((s, e))
    return tuple(merged)


@dataclass(frozen=True)
class CodeFingerprintSpec:
    flash_size: int
    masked_ranges: tuple[tuple[int, int], ...] = ()

    def __post_init__(self) -> None:
        if type(self.flash_size) is not int or self.flash_size <= CODE_REGION_START:
            raise IdentifyError(f"invalid flash_size {self.flash_size!r}")
        cleaned: list[tuple[int, int]] = []
        for item in self.masked_ranges:
            if not isinstance(item, tuple) or len(item) != 2:
                raise IdentifyError(f"masked range must be (start, end), got {item!r}")
            s, e = item
            if type(s) is not int or type(e) is not int or s < 0 or e <= s:
                raise IdentifyError(f"invalid masked range ({s!r}, {e!r})")
            if not (
                e <= LOW_ROM_IMMUTABLE_END or (s >= CODE_REGION_START and e <= self.flash_size)
            ):
                raise IdentifyError(f"masked range [{s:#x}, {e:#x}) out of allowed bounds")
            cleaned.append((s, e))
        object.__setattr__(self, "masked_ranges", tuple(sorted(set(cleaned))))


@dataclass(frozen=True)
class CodeLayoutEntry:
    code_layout_id: str
    family: str
    canonical_rom: str
    mcu: str
    flash_size: int
    shard_file: str
    default_checksum_layout_id: str
    checksum_layout_ids: tuple[str, ...]
    rom_checksum_layouts: Mapping[str, str]
    masked_ranges: tuple[tuple[int, int], ...]
    code_fingerprint_sha256: str
    low_rom_fingerprint_sha256: str
    header_anchor_addr: int | None = None
    qualified: bool = True
    excluded_reason: str | None = None
    platform_family: str = ""
    engines: tuple[str, ...] = ()

    @property
    def fingerprint_spec(self) -> CodeFingerprintSpec:
        return CodeFingerprintSpec(self.flash_size, self.masked_ranges)


@dataclass(frozen=True)
class OverlayLayoutEntry:
    layout_id: str
    canonical_rom: str
    roms: tuple[str, ...]
    flash_size: int
    checksum_layout_id: str
    checksum_layout_by_rom: Mapping[str, str]
    sections: Mapping[str, Mapping[str, int]]
    probes: Mapping[str, Mapping[str, Any]]
    header_anchor_addr: int | None = None


@dataclass(frozen=True)
class SupersessionRule:
    source: str
    target: str
    mcu: str
    flash_size: int
    required_key32: tuple[int, ...]
    allowed_bootloader_sha256: tuple[str, ...]
    bootloader_hash_start: int = 0x0000
    bootloader_hash_end: int = 0x6EFE
    requires_full_write: bool = True
    kind: str = "factory-update"
    trim_scope: str = ""
    tcm_pairing_note: str = ""
    splice_offset: int = 0x008200
    evidence: str = ""


@dataclass(frozen=True)
class IdentifyCatalog:
    code_layouts: Mapping[str, CodeLayoutEntry]
    rom_to_code_layout: Mapping[str, str]
    supersessions: Mapping[str, SupersessionRule] = field(default_factory=_empty_map)
    overlay_layouts: Mapping[str, OverlayLayoutEntry] = field(default_factory=_empty_map)
    vqbh_anchors: tuple[int, ...] = ()


@dataclass(frozen=True)
class RomClassification:
    match_kind: RomMatchKind
    code_layout_id: str = ""
    checksum_layout_id: str = ""
    base_xmlid: str = ""
    embedded_rom_id: str | None = None
    code_fingerprint_sha256: str | None = None
    requires_full_write: bool = False
    patch_format: str | None = None
    vq_build_header: Mapping[str, Any] | None = None
    detected_features: tuple[str, ...] = ()
    supersession: Mapping[str, Any] | None = None
    reject_reason: str | None = None
    warnings: tuple[str, ...] = ()
    details: Mapping[str, Any] = field(default_factory=_empty_map)


def _req_str(m: Mapping[str, object], key: str, ctx: str) -> str:
    v = m.get(key)
    if not isinstance(v, str) or not v.strip():
        raise IdentifyError(f"{ctx}.{key} must be a non-empty string")
    return v.strip()


def _req_flash(m: Mapping[str, object], ctx: str) -> int:
    v = m.get("flash_size")
    if type(v) is not int or v <= CODE_REGION_START:
        raise IdentifyError(f"{ctx}.flash_size invalid: {v!r}")
    return v


def _req_sha256(m: Mapping[str, object], key: str, ctx: str) -> str:
    v = _req_str(m, key, ctx).lower()
    if _SHA256_RE.fullmatch(v) is None:
        raise IdentifyError(f"{ctx}.{key} must be 64-hex SHA-256")
    return v


def _req_seq(v: object, ctx: str, *, allow_empty: bool = False) -> Sequence[object]:
    if not isinstance(v, Sequence) or isinstance(v, (str, bytes)) or (not allow_empty and not v):
        raise IdentifyError(f"{ctx} must be a valid sequence")
    return v


def _opt_anchor(m: Mapping[str, object], flash_size: int, ctx: str) -> int | None:
    raw = m.get("header_anchor_addr")
    if raw is None:
        return None
    if type(raw) is not int or not (0 <= raw <= flash_size - VQ_BUILD_HEADER_PREFIX_SIZE):
        raise IdentifyError(f"{ctx}.header_anchor_addr invalid: {raw!r}")
    return raw


def _upper_str_map(raw: object, ctx: str, *, required: bool) -> Mapping[str, str]:
    if not isinstance(raw, Mapping):
        if required:
            raise IdentifyError(f"{ctx} must be a non-empty mapping")
        return MappingProxyType({})
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
            if required:
                raise IdentifyError(f"{ctx} invalid entry {k!r}")
            continue
        out[k.strip().upper()] = v.strip()
    if required and not out:
        raise IdentifyError(f"{ctx} must be a non-empty mapping")
    return MappingProxyType(out)


def _parse_code_layout(raw: object, idx: int) -> CodeLayoutEntry:
    ctx = f"code_layouts[{idx}]"
    if not isinstance(raw, Mapping):
        raise IdentifyError(f"{ctx} must be an object")
    fsz, dcs = _req_flash(raw, ctx), _req_str(raw, "default_checksum_layout_id", ctx)
    raw_cs = _req_seq(raw.get("checksum_layout_ids"), f"{ctx}.cs_ids")
    cs_ids = tuple(s.strip() for s in raw_cs if isinstance(s, str) and s.strip())
    if dcs not in cs_ids:
        raise IdentifyError(f"{ctx}.checksum_layout_ids must include {dcs!r}")
    rom_cs = _upper_str_map(raw.get("roms"), f"{ctx}.roms", required=True)
    pairs: list[tuple[int, int]] = []
    for item in _req_seq(raw.get("masked_ranges") or (), f"{ctx}.masks", allow_empty=True):
        p = _req_seq(item, f"{ctx}.masks[]")
        if len(p) != 2 or type(p[0]) is not int or type(p[1]) is not int:
            raise IdentifyError(f"{ctx}.masked_ranges entry must be [int, int]")
        pairs.append((p[0], p[1]))
    spec = CodeFingerprintSpec(fsz, tuple(pairs))
    clid, fam = _req_str(raw, "code_layout_id", ctx), _req_str(raw, "family", ctx)
    canon, mcu = _req_str(raw, "canonical_rom", ctx).upper(), _req_str(raw, "mcu", ctx)
    shard, cfp = _req_str(raw, "shard_file", ctx), _req_sha256(raw, "code_fingerprint_sha256", ctx)
    lfp, anc = _req_sha256(raw, "low_rom_fingerprint_sha256", ctx), _opt_anchor(raw, fsz, ctx)
    raw_qual = raw.get("qualified", True)
    if type(raw_qual) is not bool:
        raise IdentifyError(f"{ctx}.qualified must be a boolean")
    raw_reason = raw.get("excluded_reason")
    if raw_reason is not None and (not isinstance(raw_reason, str) or not raw_reason.strip()):
        raise IdentifyError(f"{ctx}.excluded_reason must be a non-empty string when present")
    reason = raw_reason.strip() if isinstance(raw_reason, str) else None
    raw_pf = raw.get("platform_family", "")
    if not isinstance(raw_pf, str):
        raise IdentifyError(f"{ctx}.platform_family must be a string when present")
    raw_engs = raw.get("engines")
    engines: tuple[str, ...] = ()
    if raw_engs is not None:
        eng_seq = _req_seq(raw_engs, f"{ctx}.engines", allow_empty=True)
        engines = tuple(item.strip() for item in eng_seq if isinstance(item, str) and item.strip())
    return CodeLayoutEntry(
        clid,
        fam,
        canon,
        mcu,
        fsz,
        shard,
        dcs,
        cs_ids,
        rom_cs,
        spec.masked_ranges,
        cfp,
        lfp,
        anc,
        raw_qual,
        reason,
        raw_pf.strip(),
        engines,
    )


def _parse_supersession(raw_source: str, raw: object) -> SupersessionRule:
    ctx = f"supersessions[{raw_source!r}]"
    if not isinstance(raw, Mapping):
        raise IdentifyError(f"{ctx} must be an object")
    bs, be = raw.get("bootloader_hash_start", 0), raw.get("bootloader_hash_end", 0x6EFE)
    rf = raw.get("requires_full_write", True)
    if type(bs) is not int or type(be) is not int or bs < 0 or be <= bs or type(rf) is not bool:
        raise IdentifyError(f"{ctx}: invalid bootloader bounds or requires_full_write")
    keys = tuple(_req_seq(raw.get("required_key32"), f"{ctx}.required_key32"))
    hashes = tuple(_req_seq(raw.get("allowed_bootloader_sha256"), f"{ctx}.allowed_bl"))
    if any(type(k) is not int or not (0 <= k <= 0xFFFFFFFF) for k in keys):
        raise IdentifyError(f"{ctx}.required_key32 invalid u32")
    if any(not isinstance(h, str) or _SHA256_RE.fullmatch(h.lower()) is None for h in hashes):
        raise IdentifyError(f"{ctx}.allowed_bootloader_sha256 invalid SHA-256")
    src = str(raw.get("source") or raw_source).strip().upper()
    tgt, mcu = _req_str(raw, "target", ctx).upper(), _req_str(raw, "mcu", ctx)
    fsz = _req_flash(raw, ctx)
    k_t = tuple(int(k) for k in keys if type(k) is int)
    h_t = tuple(str(h).lower() for h in hashes)
    kind = str(raw.get("kind") or "factory-update").strip()
    scope = str(raw.get("trim_scope") or "").strip()
    note = str(raw.get("tcm_pairing_note") or "").strip()
    raw_splice = raw.get("splice_offset", 0x008200)
    if type(raw_splice) is not int or not (0 < raw_splice < fsz):
        raise IdentifyError(f"{ctx}.splice_offset invalid ({raw_splice!r})")
    evidence = str(raw.get("evidence") or "").strip()
    return SupersessionRule(
        src, tgt, mcu, fsz, k_t, h_t, bs, be, rf, kind, scope, note, raw_splice, evidence
    )


def _parse_overlay(raw: object, idx: int) -> OverlayLayoutEntry:
    ctx = f"patch_overlays.layouts[{idx}]"
    if not isinstance(raw, Mapping):
        raise IdentifyError(f"{ctx} must be an object")
    raw_roms = _req_seq(raw.get("roms"), f"{ctx}.roms")
    roms = tuple(r.strip().upper() for r in raw_roms if isinstance(r, str) and r.strip())
    if not roms:
        raise IdentifyError(f"{ctx}.roms has no valid ROM IDs")
    fsz = _req_flash(raw, ctx)
    cs_map = _upper_str_map(raw.get("checksum_layout_by_rom"), f"{ctx}.cs_map", required=False)
    sections, probes = raw.get("sections"), raw.get("probes")
    if not isinstance(sections, Mapping) or not isinstance(probes, Mapping):
        raise IdentifyError(f"{ctx} requires 'sections' and 'probes'")
    f_sec: dict[str, Mapping[str, int]] = {}
    for k, v in sections.items():
        if isinstance(v, Mapping):
            f_sec[str(k)] = MappingProxyType({"base": int(v["base"]), "size": int(v["size"])})
    lid = _req_str(raw, "layout_id", ctx)
    canon = str(raw.get("canonical_rom") or roms[0]).strip().upper()
    cs_id, anc = str(raw.get("checksum_layout_id") or "").strip(), _opt_anchor(raw, fsz, ctx)
    s_m, p_m = MappingProxyType(f_sec), MappingProxyType(dict(probes))
    return OverlayLayoutEntry(lid, canon, roms, fsz, cs_id, cs_map, s_m, p_m, anc)


def _parse_opt_maps(
    sup_doc: Mapping[str, Any] | None, ov_doc: Mapping[str, Any] | None
) -> tuple[dict[str, SupersessionRule], dict[str, OverlayLayoutEntry]]:
    sups: dict[str, SupersessionRule] = {}
    if sup_doc is not None:
        if not isinstance(sup_doc, Mapping):
            raise IdentifyError("supersessions_doc must be a mapping")
        sub = sup_doc.get("supersessions")
        src = sub if isinstance(sub, Mapping) else sup_doc
        sups = {
            r.source: r
            for k, v in src.items()
            if isinstance(k, str)
            for r in (_parse_supersession(k, v),)
        }
    ovs: dict[str, OverlayLayoutEntry] = {}
    if ov_doc is not None:
        if not isinstance(ov_doc, Mapping):
            raise IdentifyError("patch_overlays_index must be a mapping")
        raw_ov = _req_seq(ov_doc.get("layouts") or (), "patch_overlays.layouts", allow_empty=True)
        ovs = {ov.layout_id: ov for i, r in enumerate(raw_ov) for ov in (_parse_overlay(r, i),)}
    return sups, ovs


def catalog_from_dicts(
    rom_defs_index: Mapping[str, Any],
    supersessions_doc: Mapping[str, Any] | None = None,
    patch_overlays_index: Mapping[str, Any] | None = None,
    *,
    vqbh_anchors: Sequence[int] = (),
) -> IdentifyCatalog:
    if not isinstance(rom_defs_index, Mapping):
        raise IdentifyError("rom_defs_index must be a mapping")
    layouts: dict[str, CodeLayoutEntry] = {}
    rom_to_lid: dict[str, str] = {}
    seen_fp: dict[tuple[int, tuple[tuple[int, int], ...]], dict[str, str]] = {}
    for i, raw in enumerate(_req_seq(rom_defs_index.get("code_layouts"), "code_layouts")):
        e = _parse_code_layout(raw, i)
        if e.code_layout_id in layouts:
            raise IdentifyError(f"duplicate code_layout_id {e.code_layout_id!r}")
        g = seen_fp.setdefault((e.flash_size, _merge_ranges(e.masked_ranges)), {})
        if e.code_fingerprint_sha256 in g:
            raise IdentifyError(f"duplicate code_fingerprint_sha256 for {e.code_layout_id!r}")
        g[e.code_fingerprint_sha256] = e.code_layout_id
        layouts[e.code_layout_id] = e
        for rname in e.rom_checksum_layouts:
            if rname in rom_to_lid:
                raise IdentifyError(f"duplicate ROM {rname!r} across code layouts")
            rom_to_lid[rname] = e.code_layout_id
    sups, ovs = _parse_opt_maps(supersessions_doc, patch_overlays_index)
    l_m, r_m = MappingProxyType(layouts), MappingProxyType(rom_to_lid)
    s_m, o_m = MappingProxyType(sups), MappingProxyType(ovs)
    return IdentifyCatalog(l_m, r_m, s_m, o_m, tuple(sorted({int(a) for a in vqbh_anchors})))
