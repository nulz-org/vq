"""Layer-0 compact binary VQ build-header (VQBH) codec, anchor policy, and rollback.

Compact binary ``VQBH v2`` codec with legacy JSON ``VQBH v1`` read compatibility,
per-layout ``header_anchor_addr`` policy, and fail-closed in-memory rollback.
Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/vqbh.py`` (stdlib-only).
"""

from __future__ import annotations

import json
import struct
import zlib
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from .allocator import MIN_PATCH_FLASH_ADDR, AddressInterval, coalesce_intervals
from .errors import AllocationError, IdentifyError, RollbackError

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

VQ_BUILD_HEADER_MAGIC = b"VQBH"
VQ_BUILD_HEADER_V1 = 1
VQ_BUILD_HEADER_VERSION = 2
VQ_BUILD_HEADER_PREFIX_SIZE = 12
VQ_BUILD_HEADER_MAX_SIZE = 4096
VQBH_SLOT_SIZE = 0x180  # 384 B reserved per-layout anchor slot

DEFAULT_SH7058_ANCHOR = 0x000FFE00
DEFAULT_SH7059_ANCHOR = 0x0017FE00
LAYOUT_ANCHOR_OVERRIDES: Mapping[str, int] = MappingProxyType(
    {"7mfk": 0x000E1A00, "jk78c": 0x000FF400}
)

# Canonical feature bitmask shared between VQBH and Feature Graph.
FEATURE_BIT_BY_ID: Mapping[str, int] = MappingProxyType(
    {
        "map_switching": 1 << 0,
        "launch_control": 1 << 1,
        "can_telemetry": 1 << 2,
        "rotational_idle": 1 << 3,
        "live_tuning": 1 << 4,
        "mspe": 1 << 5,
    }
)
FEATURE_ORDER: tuple[str, ...] = (
    "map_switching",
    "launch_control",
    "can_telemetry",
    "rotational_idle",
    "live_tuning",
)

SECTION_CODE_BY_ID: Mapping[str, int] = MappingProxyType(
    {
        "MS_SLOTS": 1,
        "MS_CFG": 2,
        "MS_PE": 3,
        "CAN_CFG": 4,
        "LT_CFG": 5,
        "LC_CFG": 6,
        "RI_CFG": 7,
        "MS_SLOTS_CVTC": 8,
        "MS_SLOTS_IGN_STATE": 9,
        "LT_SCALARS": 10,
        "LC_EFF": 11,
        "MS_SLOTS_ALT": 12,
    }
)
SECTION_ID_BY_CODE: Mapping[int, str] = MappingProxyType(
    {code: sid for sid, code in SECTION_CODE_BY_ID.items()}
)
_CUSTOM_SECTION_CODE = 0
_MAILBOX_ABSENT = 0xFF
_PREFIX_STRUCT = struct.Struct(">4sHHI")
_V2_FIXED_STRUCT = struct.Struct(">IIIBBHBBBB")
_WINDOW_STRUCT = struct.Struct(">II")

__all__ = [
    "DEFAULT_SH7058_ANCHOR",
    "DEFAULT_SH7059_ANCHOR",
    "FEATURE_BIT_BY_ID",
    "FEATURE_ORDER",
    "LAYOUT_ANCHOR_OVERRIDES",
    "SECTION_CODE_BY_ID",
    "SECTION_ID_BY_CODE",
    "VQBH_SLOT_SIZE",
    "VQ_BUILD_HEADER_MAGIC",
    "VQ_BUILD_HEADER_MAX_SIZE",
    "VQ_BUILD_HEADER_PREFIX_SIZE",
    "VQ_BUILD_HEADER_V1",
    "VQ_BUILD_HEADER_VERSION",
    "JournalEntry",
    "PreservedPatchState",
    "RollbackResult",
    "SectionEntry",
    "VqBuildHeader",
    "default_header_anchor_addr",
    "encode_vqbh",
    "extract_preserved_state",
    "features_from_mask",
    "mask_from_features",
    "parse_vqbh",
    "rollback_vqbh_image",
    "vqbh_to_dict",
]


@dataclass(frozen=True)
class SectionEntry:
    """One atomic data section stored in ``VQBH.sections``."""

    section_id: str
    flash_addr: int
    size: int

    def __post_init__(self) -> None:
        if not isinstance(self.section_id, str) or not self.section_id.strip():
            raise IdentifyError("SectionEntry.section_id must be non-empty")
        if type(self.flash_addr) is not int or self.flash_addr < MIN_PATCH_FLASH_ADDR:
            raise IdentifyError(f"section {self.section_id!r}: bad flash_addr {self.flash_addr!r}")
        if type(self.size) is not int or self.size <= 0:
            raise IdentifyError(f"section {self.section_id!r}: size must be positive")

    @property
    def end(self) -> int:
        return self.flash_addr + self.size


@dataclass(frozen=True)
class JournalEntry:
    """One out-of-window original-bytes journal entry (e.g. HCAN1 mailbox record)."""

    address: int
    original_bytes: bytes

    def __post_init__(self) -> None:
        if type(self.address) is not int or self.address < MIN_PATCH_FLASH_ADDR:
            raise IdentifyError(f"journal address {self.address!r} < {MIN_PATCH_FLASH_ADDR:#x}")
        raw = bytes(self.original_bytes)
        if not (1 <= len(raw) <= 255):
            raise IdentifyError(f"journal original_bytes length must be 1..255, got {len(raw)}")
        object.__setattr__(self, "original_bytes", raw)


@dataclass(frozen=True)
class VqBuildHeader:
    """Decoded VQ build-header payload."""

    code_layout_id: str
    checksum_layout_id: str
    features_mask: int
    patch_pack_version: str = ""
    base_xmlid: str = ""
    sections: tuple[SectionEntry, ...] = ()
    lt_pool_ram_base: int = 0
    lt_pool_size: int = 0
    tx_mailbox: int | None = None
    rx_mailbox: int | None = None
    base_can_id: int = 0
    flash_windows: tuple[AddressInterval, ...] = ()
    ram_windows: tuple[AddressInterval, ...] = ()
    write_journal: tuple[JournalEntry, ...] = ()
    header_version: int = VQ_BUILD_HEADER_VERSION
    header_size: int = 0
    header_crc32: int = 0
    anchor_addr: int | None = None

    @property
    def features(self) -> tuple[str, ...]:
        return features_from_mask(self.features_mask)

    @property
    def has_mspe(self) -> bool:
        return bool(self.features_mask & FEATURE_BIT_BY_ID["mspe"])

    @property
    def section_by_id(self) -> Mapping[str, SectionEntry]:
        return MappingProxyType({entry.section_id: entry for entry in self.sections})


@dataclass(frozen=True)
class PreservedPatchState:
    """User calibration slots and patch configs extracted from a VQBH image prior to rollback."""

    sections: Mapping[str, bytes]
    base_can_id: int
    features_mask: int


@dataclass(frozen=True)
class RollbackResult:
    """Result of fail-closed in-memory rollback of a VQBH-patched image."""

    data: bytes
    header: VqBuildHeader
    preserved: PreservedPatchState
    restored_hook_addresses: tuple[int, ...]
    reverted_journal_addresses: tuple[int, ...]
    erased_windows: tuple[AddressInterval, ...]


def default_header_anchor_addr(code_layout_id: str, flash_size: int) -> int:
    """Return the deterministic per-layout ``header_anchor_addr`` (>= 0x020000)."""
    lid = str(code_layout_id).strip().lower()
    if lid in LAYOUT_ANCHOR_OVERRIDES:
        return LAYOUT_ANCHOR_OVERRIDES[lid]
    if flash_size in (0x100000, 0x180000):
        return DEFAULT_SH7058_ANCHOR if flash_size == 0x100000 else DEFAULT_SH7059_ANCHOR
    if flash_size <= 0x020000 + VQBH_SLOT_SIZE:
        raise IdentifyError(f"unsupported flash_size {flash_size:#x} for VQBH anchor")
    return flash_size - 0x200


def mask_from_features(features: Sequence[str], *, has_mspe: bool = False) -> int:
    mask = 0
    for feat in features:
        bit = FEATURE_BIT_BY_ID.get(str(feat).strip())
        if bit is None:
            raise IdentifyError(f"unknown feature {feat!r} for VQBH features_mask")
        mask |= bit
    if has_mspe:
        mask |= FEATURE_BIT_BY_ID["mspe"]
    return mask


def features_from_mask(features_mask: int) -> tuple[str, ...]:
    return tuple(feat for feat in FEATURE_ORDER if features_mask & FEATURE_BIT_BY_ID[feat])


def _pack_ascii(text: str, name: str) -> bytes:
    raw = text.strip().encode("ascii")
    if len(raw) > 255:
        raise IdentifyError(f"VQBH string {name!r} exceeds 255 bytes")
    return bytes((len(raw),)) + raw


def _unpack_ascii(buf: bytes, pos: int, name: str) -> tuple[str, int]:
    if pos >= len(buf):
        raise IdentifyError(f"truncated VQBH string length for {name!r}")
    slen = buf[pos]
    end = pos + 1 + slen
    if end > len(buf):
        raise IdentifyError(f"truncated VQBH string body for {name!r}")
    try:
        return buf[pos + 1 : end].decode("ascii"), end
    except UnicodeDecodeError as err:
        raise IdentifyError(f"non-ASCII VQBH string for {name!r}") from err


def _validate_header_for_encode(header: VqBuildHeader) -> None:
    if not header.code_layout_id.strip() or not header.checksum_layout_id.strip():
        raise IdentifyError("VQBH requires non-empty code_layout_id and checksum_layout_id")
    if type(header.features_mask) is not int or not (0 <= header.features_mask <= 0xFFFFFFFF):
        raise IdentifyError(f"invalid VQBH features_mask {header.features_mask!r}")
    for name, mb in (("tx_mailbox", header.tx_mailbox), ("rx_mailbox", header.rx_mailbox)):
        if mb is not None and (type(mb) is not int or not (0 <= mb <= 31)):
            raise IdentifyError(f"invalid VQBH {name}: {mb!r}")
    if not (0 <= header.base_can_id <= 0x7FF):
        raise IdentifyError(f"invalid VQBH base_can_id {header.base_can_id:#x}")
    if (
        max(
            len(header.sections),
            len(header.flash_windows),
            len(header.ram_windows),
            len(header.write_journal),
        )
        > 255
    ):
        raise IdentifyError("VQBH table count exceeds 255")
    for win in header.flash_windows:
        if win.start < MIN_PATCH_FLASH_ADDR:
            raise IdentifyError(f"VQBH flash_window {win.start:#x}..{win.end:#x} below 0x8200")


def encode_vqbh(header: VqBuildHeader) -> bytes:
    """Encode a compact binary ``VQBH v2`` header with big-endian CRC-32."""
    _validate_header_for_encode(header)
    tx_b = _MAILBOX_ABSENT if header.tx_mailbox is None else header.tx_mailbox
    rx_b = _MAILBOX_ABSENT if header.rx_mailbox is None else header.rx_mailbox
    chunks: list[bytes] = [
        _V2_FIXED_STRUCT.pack(
            header.features_mask,
            header.lt_pool_ram_base,
            header.lt_pool_size,
            tx_b,
            rx_b,
            header.base_can_id,
            len(header.sections),
            len(header.flash_windows),
            len(header.ram_windows),
            len(header.write_journal),
        ),
        _pack_ascii(header.code_layout_id, "code_layout_id"),
        _pack_ascii(header.checksum_layout_id, "checksum_layout_id"),
        _pack_ascii(header.patch_pack_version, "patch_pack_version"),
        _pack_ascii(header.base_xmlid, "base_xmlid"),
    ]
    seen_sec: set[str] = set()
    for sec in header.sections:
        if sec.section_id in seen_sec:
            raise IdentifyError(f"duplicate VQBH section_id {sec.section_id!r}")
        seen_sec.add(sec.section_id)
        code = SECTION_CODE_BY_ID.get(sec.section_id)
        if code is not None:
            chunks.append(struct.pack(">BII", code, sec.flash_addr, sec.size))
        else:
            chunks.append(
                bytes((_CUSTOM_SECTION_CODE,))
                + _pack_ascii(sec.section_id, "section_id")
                + struct.pack(">II", sec.flash_addr, sec.size)
            )
    chunks.extend(_WINDOW_STRUCT.pack(win.start, win.end) for win in header.flash_windows)
    chunks.extend(_WINDOW_STRUCT.pack(win.start, win.end) for win in header.ram_windows)
    chunks.extend(
        struct.pack(">IB", entry.address, len(entry.original_bytes)) + entry.original_bytes
        for entry in header.write_journal
    )

    body = b"".join(chunks)
    total_size = VQ_BUILD_HEADER_PREFIX_SIZE + len(body)
    if total_size > VQ_BUILD_HEADER_MAX_SIZE:
        raise IdentifyError(f"VQBH size {total_size} exceeds {VQ_BUILD_HEADER_MAX_SIZE}")
    zero_hdr = _PREFIX_STRUCT.pack(VQ_BUILD_HEADER_MAGIC, VQ_BUILD_HEADER_VERSION, total_size, 0)
    crc = zlib.crc32(zero_hdr + body) & 0xFFFFFFFF
    return (
        _PREFIX_STRUCT.pack(VQ_BUILD_HEADER_MAGIC, VQ_BUILD_HEADER_VERSION, total_size, crc) + body
    )


def _decode_v2_sections(buf: bytes, pos: int, count: int) -> tuple[tuple[SectionEntry, ...], int]:
    sections: list[SectionEntry] = []
    seen: set[str] = set()
    for _ in range(count):
        if pos >= len(buf):
            raise IdentifyError("truncated VQBH v2 section entry")
        code = buf[pos]
        pos += 1
        if code == _CUSTOM_SECTION_CODE:
            sid, pos = _unpack_ascii(buf, pos, "section_id")
        else:
            sid = SECTION_ID_BY_CODE.get(code, "")
            if not sid:
                raise IdentifyError(f"unknown VQBH v2 section code {code}")
        if pos + 8 > len(buf):
            raise IdentifyError(f"truncated VQBH v2 section bounds for {sid!r}")
        addr, size = struct.unpack_from(">II", buf, pos)
        pos += 8
        if sid in seen:
            raise IdentifyError(f"duplicate VQBH v2 section {sid!r}")
        seen.add(sid)
        sections.append(SectionEntry(sid, addr, size))
    return tuple(sections), pos


def _decode_v2_windows(
    buf: bytes, pos: int, count: int, label: str
) -> tuple[tuple[AddressInterval, ...], int]:
    windows: list[AddressInterval] = []
    for idx in range(count):
        if pos + 8 > len(buf):
            raise IdentifyError(f"truncated VQBH v2 {label}[{idx}]")
        start, end = _WINDOW_STRUCT.unpack_from(buf, pos)
        pos += 8
        if end <= start:
            raise IdentifyError(f"VQBH v2 {label}[{idx}] [{start:#x}..{end:#x}) has end <= start")
        if label == "flash_windows" and start < MIN_PATCH_FLASH_ADDR:
            raise IdentifyError(
                f"VQBH v2 flash_window [{start:#x}..{end:#x}) below {MIN_PATCH_FLASH_ADDR:#x}"
            )
        windows.append(AddressInterval(start, end, f"{label}[{idx}]"))
    return tuple(windows), pos


def _decode_v2_journal(buf: bytes, pos: int, count: int) -> tuple[tuple[JournalEntry, ...], int]:
    entries: list[JournalEntry] = []
    for idx in range(count):
        if pos + 5 > len(buf):
            raise IdentifyError(f"truncated VQBH v2 write_journal[{idx}]")
        addr, orig_len = struct.unpack_from(">IB", buf, pos)
        pos += 5
        if orig_len == 0 or pos + orig_len > len(buf):
            raise IdentifyError(f"truncated VQBH v2 write_journal[{idx}] payload")
        entries.append(JournalEntry(addr, buf[pos : pos + orig_len]))
        pos += orig_len
    return tuple(entries), pos


def _decode_v2_body(
    body: bytes, *, header_size: int, crc32: int, anchor_addr: int
) -> VqBuildHeader:
    if len(body) < _V2_FIXED_STRUCT.size:
        raise IdentifyError(f"truncated VQBH v2 body at {anchor_addr:#x}")
    fmask, lt_base, lt_size, tx_b, rx_b, base_can_id, n_sec, n_fwin, n_rwin, n_jrn = (
        _V2_FIXED_STRUCT.unpack_from(body, 0)
    )
    pos = _V2_FIXED_STRUCT.size
    clid, pos = _unpack_ascii(body, pos, "code_layout_id")
    cslid, pos = _unpack_ascii(body, pos, "checksum_layout_id")
    ppv, pos = _unpack_ascii(body, pos, "patch_pack_version")
    bxml, pos = _unpack_ascii(body, pos, "base_xmlid")
    if not clid.strip() or not cslid.strip():
        raise IdentifyError(f"VQBH@{anchor_addr:#x}: empty layout ID")
    tx_mb = None if tx_b == _MAILBOX_ABSENT else tx_b
    rx_mb = None if rx_b == _MAILBOX_ABSENT else rx_b
    if (tx_mb is not None and tx_mb > 31) or (rx_mb is not None and rx_mb > 31):
        raise IdentifyError(f"VQBH@{anchor_addr:#x}: invalid mailbox ({tx_mb}, {rx_mb})")
    if not (0 <= base_can_id <= 0x7FF):
        raise IdentifyError(f"VQBH@{anchor_addr:#x}: invalid base_can_id {base_can_id:#x}")
    try:
        sections, pos = _decode_v2_sections(body, pos, n_sec)
        fwins, pos = _decode_v2_windows(body, pos, n_fwin, "flash_windows")
        rwins, pos = _decode_v2_windows(body, pos, n_rwin, "ram_windows")
        journal, pos = _decode_v2_journal(body, pos, n_jrn)
    except (AllocationError, ValueError) as err:
        raise IdentifyError(f"VQBH@{anchor_addr:#x}: {err}") from err
    trailing = body[pos:]
    if trailing and any(byte != 0 for byte in trailing):
        raise IdentifyError(f"VQBH@{anchor_addr:#x}: unexpected trailing bytes")
    return VqBuildHeader(
        clid,
        cslid,
        fmask,
        ppv,
        bxml,
        sections,
        lt_base,
        lt_size,
        tx_mb,
        rx_mb,
        base_can_id,
        fwins,
        rwins,
        journal,
        VQ_BUILD_HEADER_VERSION,
        header_size,
        crc32,
        anchor_addr,
    )


def _v1_int(loaded: Mapping[str, Any], key: str, anchor: int, hi: int = 0xFFFFFFFF) -> int:
    val = loaded.get(key)
    if val is None:
        return 0
    if type(val) is not int or not (0 <= val <= hi):
        raise IdentifyError(f"VQBH@{anchor:#x}: invalid {key}")
    return val


def _v1_mailbox(loaded: Mapping[str, Any], key: str, anchor: int) -> int | None:
    return None if loaded.get(key) is None else _v1_int(loaded, key, anchor, hi=31)


def _v1_sections(raw: object, anchor: int) -> tuple[SectionEntry, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, Mapping):
        raise IdentifyError(f"VQBH@{anchor:#x}: invalid sections")
    out: list[SectionEntry] = []
    for sid, sdata in raw.items():
        if not isinstance(sid, str) or not sid.strip() or not isinstance(sdata, Mapping):
            raise IdentifyError(f"VQBH@{anchor:#x}: invalid section {sid!r}")
        base, size = sdata.get("base"), sdata.get("size")
        if type(base) is not int or type(size) is not int:
            raise IdentifyError(f"VQBH@{anchor:#x}: invalid section bounds for {sid!r}")
        out.append(SectionEntry(sid, base, size))
    return tuple(out)


def _v1_windows(raw: object, label: str, anchor: int) -> tuple[AddressInterval, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise IdentifyError(f"VQBH@{anchor:#x}: invalid {label}")
    out: list[AddressInterval] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise IdentifyError(f"VQBH@{anchor:#x}: invalid {label}[{idx}]")
        start, end = item[0], item[1]
        if type(start) is not int or type(end) is not int or start < 0 or end <= start:
            raise IdentifyError(f"VQBH@{anchor:#x}: invalid {label}[{idx}]")
        if label == "flash_windows" and start < MIN_PATCH_FLASH_ADDR:
            raise IdentifyError(
                f"VQBH@{anchor:#x}: flash_window [{start:#x}..{end:#x}) "
                f"below {MIN_PATCH_FLASH_ADDR:#x}"
            )
        out.append(AddressInterval(start, end, f"{label}[{idx}]"))
    return tuple(out)


def _v1_journal(raw: object, anchor: int) -> tuple[JournalEntry, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise IdentifyError(f"VQBH@{anchor:#x}: invalid write_journal")
    out: list[JournalEntry] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise IdentifyError(f"VQBH@{anchor:#x}: invalid write_journal[{idx}]")
        addr, orig_hex = item.get("address"), item.get("original_hex")
        if type(addr) is not int or addr < MIN_PATCH_FLASH_ADDR or not isinstance(orig_hex, str):
            raise IdentifyError(f"VQBH@{anchor:#x}: invalid write_journal[{idx}]")
        try:
            orig_bytes = bytes.fromhex(orig_hex)
        except ValueError as err:
            raise IdentifyError(f"VQBH@{anchor:#x}: invalid hex in write_journal[{idx}]") from err
        if not (1 <= len(orig_bytes) <= 255):
            raise IdentifyError(f"VQBH@{anchor:#x}: invalid length in write_journal[{idx}]")
        out.append(JournalEntry(addr, orig_bytes))
    return tuple(out)


def _decode_v1_json(
    body: bytes, *, header_size: int, crc32: int, anchor_addr: int
) -> tuple[VqBuildHeader, dict[str, Any]]:
    try:
        loaded = json.loads(body.rstrip(b"\x00").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise IdentifyError(f"corrupt VQBH JSON at {anchor_addr:#x}: {err}") from err
    if not isinstance(loaded, dict):
        raise IdentifyError(f"corrupt VQBH payload at {anchor_addr:#x}")
    raw_clid, raw_cslid = loaded.get("code_layout_id"), loaded.get("checksum_layout_id")
    if not isinstance(raw_clid, str) or not isinstance(raw_cslid, str):
        raise IdentifyError(f"VQBH@{anchor_addr:#x}: invalid layout IDs")
    clid, cslid = raw_clid.strip(), raw_cslid.strip()
    if not clid or not cslid:
        raise IdentifyError(f"VQBH@{anchor_addr:#x}: missing layout IDs")
    fm = _v1_int(loaded, "features_mask", anchor_addr)
    feats = loaded.get("features")
    if feats is not None and (
        not isinstance(feats, list) or any(not isinstance(f, str) or not f.strip() for f in feats)
    ):
        raise IdentifyError(f"VQBH@{anchor_addr:#x}: invalid features")
    ppv, raw_xml = loaded.get("patch_pack_version", ""), loaded.get("base_xmlid", "")
    if not isinstance(ppv, str) or (raw_xml is not None and not isinstance(raw_xml, str)):
        raise IdentifyError(f"VQBH@{anchor_addr:#x}: invalid string metadata")
    try:
        hdr = VqBuildHeader(
            code_layout_id=clid,
            checksum_layout_id=cslid,
            features_mask=fm,
            patch_pack_version=ppv,
            base_xmlid=(raw_xml or "").strip().upper(),
            sections=_v1_sections(loaded.get("sections"), anchor_addr),
            lt_pool_ram_base=_v1_int(loaded, "lt_pool_ram_base", anchor_addr),
            lt_pool_size=_v1_int(loaded, "lt_pool_size", anchor_addr),
            tx_mailbox=_v1_mailbox(loaded, "tx_mailbox", anchor_addr),
            rx_mailbox=_v1_mailbox(loaded, "rx_mailbox", anchor_addr),
            base_can_id=_v1_int(loaded, "base_can_id", anchor_addr, hi=0x7FF),
            flash_windows=_v1_windows(loaded.get("flash_windows"), "flash_windows", anchor_addr),
            ram_windows=_v1_windows(loaded.get("ram_windows"), "ram_windows", anchor_addr),
            write_journal=_v1_journal(loaded.get("write_journal"), anchor_addr),
            header_version=VQ_BUILD_HEADER_V1,
            header_size=header_size,
            header_crc32=crc32,
            anchor_addr=anchor_addr,
        )
    except (AllocationError, ValueError) as err:
        raise IdentifyError(f"VQBH@{anchor_addr:#x}: {err}") from err
    return hdr, loaded


def vqbh_to_dict(
    header: VqBuildHeader, *, raw_v1_extra: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Convert a decoded ``VqBuildHeader`` into the canonical mapping representation."""
    out: dict[str, Any] = dict(raw_v1_extra) if raw_v1_extra is not None else {}
    out.update(
        {
            "magic": "VQBH",
            "header_version": header.header_version,
            "header_size": header.header_size,
            "header_crc32": header.header_crc32,
            "anchor_addr": header.anchor_addr,
            "code_layout_id": header.code_layout_id,
            "checksum_layout_id": header.checksum_layout_id,
            "features_mask": header.features_mask,
            "patch_pack_version": header.patch_pack_version,
            "base_xmlid": header.base_xmlid,
            "lt_pool_ram_base": header.lt_pool_ram_base,
            "lt_pool_size": header.lt_pool_size,
            "tx_mailbox": header.tx_mailbox,
            "rx_mailbox": header.rx_mailbox,
            "base_can_id": header.base_can_id,
            "sections": {
                sec.section_id: {"base": sec.flash_addr, "size": sec.size}
                for sec in header.sections
            },
            "flash_windows": [[win.start, win.end] for win in header.flash_windows],
            "ram_windows": [[win.start, win.end] for win in header.ram_windows],
            "write_journal": [
                {"address": entry.address, "original_hex": entry.original_bytes.hex()}
                for entry in header.write_journal
            ],
        }
    )
    if "features" not in out or header.header_version == VQ_BUILD_HEADER_VERSION:
        out["features"] = list(header.features)
    return out


def parse_vqbh(image: bytes | bytearray, anchor_addr: int) -> VqBuildHeader | None:
    """Parse and CRC32-verify ``VQBH`` (v2 or v1) at ``anchor_addr``; ``None`` if absent."""
    hdr, _raw = parse_vqbh_with_extra(image, anchor_addr)
    return hdr


def parse_vqbh_with_extra(
    image: bytes | bytearray, anchor_addr: int
) -> tuple[VqBuildHeader | None, dict[str, Any] | None]:
    """Parse ``VQBH`` and also return any v1 JSON extra fields for compatibility."""
    a = anchor_addr
    if a < 0 or a + 4 > len(image) or bytes(image[a : a + 4]) != VQ_BUILD_HEADER_MAGIC:
        return None, None
    if a + VQ_BUILD_HEADER_PREFIX_SIZE > len(image):
        raise IdentifyError(f"corrupt VQBH at {a:#x}: truncated prefix")
    _, ver, sz, stored_crc = _PREFIX_STRUCT.unpack_from(image, a)
    if ver not in (VQ_BUILD_HEADER_V1, VQ_BUILD_HEADER_VERSION):
        raise IdentifyError(f"unsupported VQBH version {ver}")
    if not (VQ_BUILD_HEADER_PREFIX_SIZE < sz <= VQ_BUILD_HEADER_MAX_SIZE and a + sz <= len(image)):
        raise IdentifyError(f"corrupt VQBH size {sz}")
    raw = bytes(image[a : a + sz])
    calc_crc = zlib.crc32(raw[:8] + b"\x00\x00\x00\x00" + raw[12:]) & 0xFFFFFFFF
    if calc_crc != stored_crc:
        raise IdentifyError(f"corrupt VQBH CRC32 at {a:#x}")
    body = raw[12:]
    if ver == VQ_BUILD_HEADER_VERSION:
        return _decode_v2_body(body, header_size=sz, crc32=stored_crc, anchor_addr=a), None
    hdr, loaded = _decode_v1_json(body, header_size=sz, crc32=stored_crc, anchor_addr=a)
    return hdr, loaded


def extract_preserved_state(image: bytes | bytearray, header: VqBuildHeader) -> PreservedPatchState:
    """Snapshot all atomic data sections declared in ``header`` before erasing windows."""
    raw = bytes(image)
    saved: dict[str, bytes] = {}
    for sec in header.sections:
        if sec.end > len(raw):
            raise RollbackError(f"VQBH section {sec.section_id!r} exceeds image {len(raw):#x}")
        saved[sec.section_id] = raw[sec.flash_addr : sec.end]
    return PreservedPatchState(MappingProxyType(saved), header.base_can_id, header.features_mask)


def _word_points_into_windows(
    word_bytes: bytes,
    flash_windows: Sequence[AddressInterval],
    ram_windows: Sequence[AddressInterval],
) -> bool:
    if len(word_bytes) != 4:
        return False
    val = int.from_bytes(word_bytes, "big")
    return any(w.contains_addr(val) for w in flash_windows) or any(
        w.contains_addr(val) for w in ram_windows
    )


def _restore_hooks_in_place(
    buf: bytearray,
    header: VqBuildHeader,
    hook_stock_by_address: Mapping[int, bytes],
    allowed_map: Mapping[int, frozenset[bytes]],
) -> tuple[int, ...]:
    restored_hooks: list[int] = []
    for addr in sorted(hook_stock_by_address):
        stock_bytes = bytes(hook_stock_by_address[addr])
        end = addr + len(stock_bytes)
        if addr < MIN_PATCH_FLASH_ADDR or end > len(buf):
            raise RollbackError(f"hook [{addr:#08x}..{end:#08x}) out of writable flash bounds")
        current = bytes(buf[addr:end])
        if current == stock_bytes:
            continue
        in_windows = _word_points_into_windows(current, header.flash_windows, header.ram_windows)
        if not in_windows and current not in allowed_map.get(addr, frozenset()):
            raise RollbackError(
                f"hook at {addr:#08x} holds unrecognized value {current.hex()} "
                f"(stock={stock_bytes.hex()}, outside VQBH flash/RAM windows)"
            )
        buf[addr:end] = stock_bytes
        restored_hooks.append(addr)
    return tuple(restored_hooks)


def _validate_journal_bounds(
    entries: Sequence[JournalEntry],
    table: tuple[int, int, int],
) -> None:
    t_start, t_end, stride = table
    if stride <= 0:
        raise RollbackError(f"invalid journal table stride {stride}")
    for entry in entries:
        if (
            len(entry.original_bytes) != stride
            or entry.address < t_start
            or entry.address + stride > t_end
            or (entry.address - t_start) % stride != 0
        ):
            raise RollbackError(
                f"VQBH write_journal {entry.address:#08x} ({len(entry.original_bytes)}B) "
                f"outside [{t_start:#08x}..{t_end:#08x}) stride {stride}"
            )


def _validate_rollback_bounds(
    header: VqBuildHeader,
    *,
    allowed_flash_intervals: Sequence[AddressInterval] | None,
    allowed_ram_bounds: tuple[int, int] | None,
    allowed_journal_table: tuple[int, int, int] | None,
) -> None:
    if allowed_flash_intervals is not None:
        allowed_flash = coalesce_intervals(allowed_flash_intervals)
        for fw in header.flash_windows:
            if not any(win.contains(fw) for win in allowed_flash):
                raise RollbackError(
                    f"VQBH flash_window [{fw.start:#08x}..{fw.end:#08x}) outside allowed flash"
                )
    if allowed_ram_bounds is not None:
        ram_lo, ram_hi = allowed_ram_bounds
        for rw in header.ram_windows:
            if rw.start < ram_lo or rw.end > ram_hi:
                raise RollbackError(
                    f"VQBH ram_window [{rw.start:#010x}..{rw.end:#010x}) "
                    f"outside RAM [{ram_lo:#010x}..{ram_hi:#010x})"
                )
    if allowed_journal_table is not None:
        _validate_journal_bounds(header.write_journal, allowed_journal_table)


def rollback_vqbh_image(  # noqa: PLR0913
    image: bytes | bytearray,
    *,
    anchor_addr: int,
    hook_stock_by_address: Mapping[int, bytes],
    allowed_non_window_hook_values: Mapping[int, frozenset[bytes]] | None = None,
    verify_code_fingerprint: Callable[[bytes], bool] | None = None,
    expected_code_layout_id: str | None = None,
    allowed_flash_intervals: Sequence[AddressInterval] | None = None,
    allowed_ram_bounds: tuple[int, int] | None = None,
    allowed_journal_table: tuple[int, int, int] | None = None,
) -> RollbackResult:
    """Fail-closed in-memory rollback of a ``VQBH``-patched image without stock ``.bin``.

    Verifies VQBH CRC32 and layout bounds, snapshots data sections, restores
    hooks strictly by address, reverts journaled bytes, erases occupied flash
    windows plus the VQBH slot back to ``0xFF``, and optionally checks the
    rolled-back code SHA-256 fingerprint.
    """
    raw = bytes(image)
    try:
        header = parse_vqbh(raw, anchor_addr)
    except IdentifyError as err:
        raise RollbackError(str(err)) from err
    if header is None:
        raise RollbackError(f"no VQBH build-header found at anchor {anchor_addr:#08x}")
    if expected_code_layout_id is not None and header.code_layout_id != expected_code_layout_id:
        raise RollbackError(
            f"VQBH code_layout_id {header.code_layout_id!r} != expected {expected_code_layout_id!r}"
        )
    _validate_rollback_bounds(
        header,
        allowed_flash_intervals=allowed_flash_intervals,
        allowed_ram_bounds=allowed_ram_bounds,
        allowed_journal_table=allowed_journal_table,
    )

    preserved = extract_preserved_state(raw, header)
    buf = bytearray(raw)
    restored_hooks = _restore_hooks_in_place(
        buf, header, hook_stock_by_address, allowed_non_window_hook_values or {}
    )

    reverted_journal: list[int] = []
    for entry in header.write_journal:
        end = entry.address + len(entry.original_bytes)
        if end > len(buf):
            raise RollbackError(f"journal entry [{entry.address:#08x}..{end:#08x}) exceeds image")
        buf[entry.address : end] = entry.original_bytes
        reverted_journal.append(entry.address)

    erased_list: list[AddressInterval] = [
        *header.flash_windows,
        AddressInterval(anchor_addr, anchor_addr + header.header_size, "vqbh"),
    ]
    for win in erased_list:
        if win.start < MIN_PATCH_FLASH_ADDR or win.end > len(buf):
            raise RollbackError(f"occupied flash window [{win.start:#08x}..{win.end:#08x}) invalid")
        buf[win.start : win.end] = b"\xff" * win.size
    rolled_back = bytes(buf)
    if verify_code_fingerprint is not None and not verify_code_fingerprint(rolled_back):
        raise RollbackError(f"rolled-back {header.code_layout_id!r} failed code_fingerprint check")
    return RollbackResult(
        rolled_back, header, preserved, restored_hooks, tuple(reverted_journal), tuple(erased_list)
    )
