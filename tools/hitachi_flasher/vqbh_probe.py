"""Layer-0 VQ build-header (VQBH) wire decoder, anchor table, and cal-window guard helpers.

Provides wire-compatible decoding for compact binary ``VQBH v2`` and legacy JSON
``VQBH v1`` headers produced by ``tools/rom_builder/vqbh.py`` with zero external
or cross-layer dependencies (stdlib + strictly relative imports only).
"""

from __future__ import annotations

import json
import struct
import zlib
from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from .crypto import CAL_END, LOW_ROM_END
from .protocol_types import FlashSafetyViolationError

if TYPE_CHECKING:
    from collections.abc import Sequence

VQ_BUILD_HEADER_MAGIC = b"VQBH"
VQ_BUILD_HEADER_V1 = 1
VQ_BUILD_HEADER_VERSION = 2
VQ_BUILD_HEADER_PREFIX_SIZE = 12
VQ_BUILD_HEADER_MAX_SIZE = 4096

SH7058_VQBH_ANCHOR_ADDRS: tuple[int, ...] = (0x000E1A00, 0x000FF400, 0x000FFE00)
SH7059_VQBH_ANCHOR_ADDRS: tuple[int, ...] = (0x0017FE00,)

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

SECTION_ID_BY_CODE: Mapping[int, str] = MappingProxyType(
    {
        1: "MS_SLOTS",
        2: "MS_CFG",
        3: "MS_PE",
        4: "CAN_CFG",
        5: "LT_CFG",
        6: "LC_CFG",
        7: "RI_CFG",
        8: "MS_SLOTS_CVTC",
        9: "MS_SLOTS_IGN_STATE",
        10: "LT_SCALARS",
        11: "LC_EFF",
        12: "MS_SLOTS_ALT",
    }
)

_CUSTOM_SECTION_CODE = 0
_MAILBOX_ABSENT = 0xFF
_PREFIX_STRUCT = struct.Struct(">4sHHI")
_V2_FIXED_STRUCT = struct.Struct(">IIIBBHBBBB")
_WINDOW_STRUCT = struct.Struct(">II")

__all__ = [
    "FEATURE_BIT_BY_ID",
    "FEATURE_ORDER",
    "SECTION_ID_BY_CODE",
    "SH7058_VQBH_ANCHOR_ADDRS",
    "SH7059_VQBH_ANCHOR_ADDRS",
    "VQ_BUILD_HEADER_MAGIC",
    "VQ_BUILD_HEADER_MAX_SIZE",
    "VQ_BUILD_HEADER_PREFIX_SIZE",
    "VQ_BUILD_HEADER_V1",
    "VQ_BUILD_HEADER_VERSION",
    "cal_region_patch_windows",
    "default_vqbh_anchors_for_size",
    "find_vqbh_in_image",
    "parse_vqbh_bytes",
]


def _features_from_mask(features_mask: int) -> list[str]:
    return [feat for feat in FEATURE_ORDER if features_mask & FEATURE_BIT_BY_ID[feat]]


def _unpack_ascii(buf: bytes, pos: int, name: str, anchor_addr: int) -> tuple[str, int]:
    if pos >= len(buf):
        raise FlashSafetyViolationError(
            f"VQBH@0x{anchor_addr:06X}: truncated string length for {name!r}"
        )
    slen = buf[pos]
    end = pos + 1 + slen
    if end > len(buf):
        raise FlashSafetyViolationError(
            f"VQBH@0x{anchor_addr:06X}: truncated string body for {name!r}"
        )
    try:
        return buf[pos + 1 : end].decode("ascii"), end
    except UnicodeDecodeError as err:
        raise FlashSafetyViolationError(
            f"VQBH@0x{anchor_addr:06X}: non-ASCII string for {name!r}"
        ) from err


def _decode_v2_sections(
    buf: bytes, pos: int, count: int, anchor_addr: int
) -> tuple[dict[str, dict[str, int]], int]:
    sections: dict[str, dict[str, int]] = {}
    for _ in range(count):
        if pos >= len(buf):
            raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: truncated v2 section entry")
        code = buf[pos]
        pos += 1
        if code == _CUSTOM_SECTION_CODE:
            sid, pos = _unpack_ascii(buf, pos, "section_id", anchor_addr)
            if not sid.strip():
                raise FlashSafetyViolationError(
                    f"VQBH@0x{anchor_addr:06X}: empty custom section_id"
                )
        else:
            sid = SECTION_ID_BY_CODE.get(code, "")
            if not sid:
                raise FlashSafetyViolationError(
                    f"VQBH@0x{anchor_addr:06X}: unknown v2 section code {code}"
                )
        if pos + 8 > len(buf):
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: truncated v2 section bounds for {sid!r}"
            )
        addr, size = struct.unpack_from(">II", buf, pos)
        pos += 8
        if addr < LOW_ROM_END or size <= 0:
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: invalid section {sid!r} (0x{addr:06X}, {size})"
            )
        if sid in sections:
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: duplicate v2 section {sid!r}"
            )
        sections[sid] = {"base": addr, "size": size}
    return sections, pos


def _decode_v2_windows(
    buf: bytes, pos: int, count: int, label: str, anchor_addr: int
) -> tuple[list[list[int]], int]:
    windows: list[list[int]] = []
    for idx in range(count):
        if pos + 8 > len(buf):
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: truncated v2 {label}[{idx}]"
            )
        start, end = _WINDOW_STRUCT.unpack_from(buf, pos)
        pos += 8
        if end <= start:
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: invalid v2 {label}[{idx}] [0x{start:06X}..0x{end:06X})"
            )
        if label == "flash_windows" and start < LOW_ROM_END:
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: flash_window [0x{start:06X}..0x{end:06X}) "
                f"starts below 0x{LOW_ROM_END:06X}"
            )
        windows.append([start, end])
    return windows, pos


def _decode_v2_journal(
    buf: bytes, pos: int, count: int, anchor_addr: int
) -> tuple[list[dict[str, Any]], int]:
    entries: list[dict[str, Any]] = []
    for idx in range(count):
        if pos + 5 > len(buf):
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: truncated v2 write_journal[{idx}]"
            )
        addr, orig_len = struct.unpack_from(">IB", buf, pos)
        pos += 5
        if addr < LOW_ROM_END or orig_len == 0 or pos + orig_len > len(buf):
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: invalid v2 write_journal[{idx}]"
            )
        orig = buf[pos : pos + orig_len]
        pos += orig_len
        entries.append({"address": addr, "original_hex": orig.hex()})
    return entries, pos


def _decode_v2_body(
    body: bytes, *, header_size: int, crc32: int, anchor_addr: int
) -> dict[str, Any]:
    if len(body) < _V2_FIXED_STRUCT.size:
        raise FlashSafetyViolationError(f"corrupt VQBH v2 at 0x{anchor_addr:06X}: truncated body")
    (
        fmask,
        lt_base,
        lt_size,
        tx_b,
        rx_b,
        base_can_id,
        n_sec,
        n_fwin,
        n_rwin,
        n_jrn,
    ) = _V2_FIXED_STRUCT.unpack_from(body, 0)
    pos = _V2_FIXED_STRUCT.size
    clid, pos = _unpack_ascii(body, pos, "code_layout_id", anchor_addr)
    cslid, pos = _unpack_ascii(body, pos, "checksum_layout_id", anchor_addr)
    ppv, pos = _unpack_ascii(body, pos, "patch_pack_version", anchor_addr)
    bxml, pos = _unpack_ascii(body, pos, "base_xmlid", anchor_addr)
    if not clid.strip() or not cslid.strip():
        raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: empty layout ID")
    tx_mb = None if tx_b == _MAILBOX_ABSENT else tx_b
    rx_mb = None if rx_b == _MAILBOX_ABSENT else rx_b
    for name, mb in (("tx_mailbox", tx_mb), ("rx_mailbox", rx_mb)):
        if mb is not None and mb > 31:
            raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid {name} {mb}")
    if not (0 <= base_can_id <= 0x7FF):
        raise FlashSafetyViolationError(
            f"VQBH@0x{anchor_addr:06X}: invalid base_can_id 0x{base_can_id:X}"
        )
    sections, pos = _decode_v2_sections(body, pos, n_sec, anchor_addr)
    fwins, pos = _decode_v2_windows(body, pos, n_fwin, "flash_windows", anchor_addr)
    rwins, pos = _decode_v2_windows(body, pos, n_rwin, "ram_windows", anchor_addr)
    journal, pos = _decode_v2_journal(body, pos, n_jrn, anchor_addr)
    trailing = body[pos:]
    if trailing and any(byte != 0 for byte in trailing):
        raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: unexpected trailing bytes")
    return {
        "magic": "VQBH",
        "header_version": VQ_BUILD_HEADER_VERSION,
        "header_size": header_size,
        "header_crc32": crc32,
        "anchor_addr": anchor_addr,
        "code_layout_id": clid,
        "checksum_layout_id": cslid,
        "features_mask": fmask,
        "features": _features_from_mask(fmask),
        "patch_pack_version": ppv,
        "base_xmlid": bxml,
        "lt_pool_ram_base": lt_base,
        "lt_pool_size": lt_size,
        "tx_mailbox": tx_mb,
        "rx_mailbox": rx_mb,
        "base_can_id": base_can_id,
        "sections": sections,
        "flash_windows": fwins,
        "ram_windows": rwins,
        "write_journal": journal,
    }


def _parse_v1_sections(raw_secs: object, anchor_addr: int) -> dict[str, dict[str, int]]:
    if raw_secs is None:
        return {}
    if not isinstance(raw_secs, Mapping):
        raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid sections mapping")
    sections: dict[str, dict[str, int]] = {}
    for sid, sdata in raw_secs.items():
        if not isinstance(sid, str) or not sid.strip() or not isinstance(sdata, Mapping):
            raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid section {sid!r}")
        base = sdata.get("base")
        size = sdata.get("size")
        if type(base) is not int or type(size) is not int or base < LOW_ROM_END or size <= 0:
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: invalid section bounds for {sid!r}"
            )
        sections[sid] = {"base": base, "size": size}
    return sections


def _parse_v1_windows(raw_wins: object, label: str, anchor_addr: int) -> list[list[int]]:
    if raw_wins is None:
        return []
    if not isinstance(raw_wins, (list, tuple)):
        raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid {label} sequence")
    out: list[list[int]] = []
    for idx, item in enumerate(raw_wins):
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid {label}[{idx}]")
        start, end = item[0], item[1]
        if type(start) is not int or type(end) is not int or start < 0 or end <= start:
            raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid {label}[{idx}]")
        if label == "flash_windows" and start < LOW_ROM_END:
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: flash_window [0x{start:06X}..0x{end:06X}) "
                f"starts below 0x{LOW_ROM_END:06X}"
            )
        out.append([start, end])
    return out


def _parse_v1_journal(raw_jrn: object, anchor_addr: int) -> list[dict[str, Any]]:
    if raw_jrn is None:
        return []
    if not isinstance(raw_jrn, (list, tuple)):
        raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid write_journal")
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_jrn):
        if not isinstance(item, Mapping):
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: invalid write_journal[{idx}]"
            )
        addr = item.get("address")
        orig_hex = item.get("original_hex")
        if type(addr) is not int or addr < LOW_ROM_END or not isinstance(orig_hex, str):
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: invalid write_journal[{idx}]"
            )
        try:
            raw_bytes = bytes.fromhex(orig_hex)
        except ValueError as err:
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: invalid hex in write_journal[{idx}]"
            ) from err
        if not (1 <= len(raw_bytes) <= 255):
            raise FlashSafetyViolationError(
                f"VQBH@0x{anchor_addr:06X}: invalid length in write_journal[{idx}]"
            )
        out.append({"address": addr, "original_hex": raw_bytes.hex()})
    return out


def _parse_v1_int_field(loaded: Mapping[str, Any], key: str, anchor_addr: int) -> int:
    val = loaded.get(key)
    if val is None:
        return 0
    if type(val) is not int or val < 0:
        raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid {key}")
    return val


def _parse_v1_mailbox(loaded: Mapping[str, Any], key: str, anchor_addr: int) -> int | None:
    val = loaded.get(key)
    if val is None:
        return None
    if type(val) is not int or not (0 <= val <= 31):
        raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid {key}")
    return val


def _decode_v1_json(
    body: bytes, *, header_size: int, crc32: int, anchor_addr: int
) -> dict[str, Any]:
    try:
        loaded = json.loads(body.rstrip(b"\x00").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise FlashSafetyViolationError(f"corrupt VQBH JSON at 0x{anchor_addr:06X}: {err}") from err
    if not isinstance(loaded, dict):
        raise FlashSafetyViolationError(f"corrupt VQBH payload at 0x{anchor_addr:06X}")
    clid = str(loaded.get("code_layout_id") or "").strip()
    cslid = str(loaded.get("checksum_layout_id") or "").strip()
    if not clid or not cslid:
        raise FlashSafetyViolationError(
            f"VQBH@0x{anchor_addr:06X}: missing code_layout_id or checksum_layout_id"
        )
    fm = loaded.get("features_mask", 0)
    if type(fm) is not int or fm < 0:
        raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid features_mask")
    feats = loaded.get("features")
    if feats is not None and (
        not isinstance(feats, list) or any(not isinstance(f, str) or not f.strip() for f in feats)
    ):
        raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid features")
    ppv = loaded.get("patch_pack_version", "")
    if not isinstance(ppv, str):
        raise FlashSafetyViolationError(f"VQBH@0x{anchor_addr:06X}: invalid patch_pack_version")
    base_can_id = _parse_v1_int_field(loaded, "base_can_id", anchor_addr)
    if base_can_id > 0x7FF:
        raise FlashSafetyViolationError(
            f"VQBH@0x{anchor_addr:06X}: invalid base_can_id 0x{base_can_id:X}"
        )
    out: dict[str, Any] = dict(loaded)
    out.update(
        {
            "magic": "VQBH",
            "header_version": VQ_BUILD_HEADER_V1,
            "header_size": header_size,
            "header_crc32": crc32,
            "anchor_addr": anchor_addr,
            "code_layout_id": clid,
            "checksum_layout_id": cslid,
            "features_mask": fm,
            "patch_pack_version": ppv,
            "base_xmlid": str(loaded.get("base_xmlid") or "").strip().upper(),
            "lt_pool_ram_base": _parse_v1_int_field(loaded, "lt_pool_ram_base", anchor_addr),
            "lt_pool_size": _parse_v1_int_field(loaded, "lt_pool_size", anchor_addr),
            "tx_mailbox": _parse_v1_mailbox(loaded, "tx_mailbox", anchor_addr),
            "rx_mailbox": _parse_v1_mailbox(loaded, "rx_mailbox", anchor_addr),
            "base_can_id": base_can_id,
            "sections": _parse_v1_sections(loaded.get("sections"), anchor_addr),
            "flash_windows": _parse_v1_windows(
                loaded.get("flash_windows"), "flash_windows", anchor_addr
            ),
            "ram_windows": _parse_v1_windows(loaded.get("ram_windows"), "ram_windows", anchor_addr),
            "write_journal": _parse_v1_journal(loaded.get("write_journal"), anchor_addr),
        }
    )
    if "features" not in out:
        out["features"] = _features_from_mask(fm)
    return out


def parse_vqbh_bytes(
    image: bytes | bytearray,
    anchor_addr: int,
    *,
    reported_anchor_addr: int | None = None,
) -> dict[str, Any] | None:
    """Parse and CRC32-verify a ``VQBH`` (v2 binary or v1 JSON) at ``anchor_addr``.

    Returns ``None`` when ``b'VQBH'`` is absent at ``anchor_addr``. Raises
    ``FlashSafetyViolationError`` on corrupt prefix, unsupported version, bad
    size, CRC-32 mismatch, or malformed payload.
    """
    a = anchor_addr
    if a < 0 or a + 4 > len(image) or bytes(image[a : a + 4]) != VQ_BUILD_HEADER_MAGIC:
        return None
    label_addr = a if reported_anchor_addr is None else reported_anchor_addr
    if a + VQ_BUILD_HEADER_PREFIX_SIZE > len(image):
        raise FlashSafetyViolationError(f"corrupt VQBH at 0x{label_addr:06X}: truncated prefix")
    _, ver, sz, stored_crc = _PREFIX_STRUCT.unpack_from(image, a)
    if ver not in (VQ_BUILD_HEADER_V1, VQ_BUILD_HEADER_VERSION):
        raise FlashSafetyViolationError(f"unsupported VQBH version {ver} at 0x{label_addr:06X}")
    if not (VQ_BUILD_HEADER_PREFIX_SIZE < sz <= VQ_BUILD_HEADER_MAX_SIZE and a + sz <= len(image)):
        raise FlashSafetyViolationError(f"corrupt VQBH size {sz} at 0x{label_addr:06X}")
    raw = bytes(image[a : a + sz])
    calc_crc = zlib.crc32(raw[:8] + b"\x00\x00\x00\x00" + raw[12:]) & 0xFFFFFFFF
    if calc_crc != stored_crc:
        raise FlashSafetyViolationError(f"corrupt VQBH CRC32 at 0x{label_addr:06X}")
    body = raw[VQ_BUILD_HEADER_PREFIX_SIZE:]
    if ver == VQ_BUILD_HEADER_VERSION:
        return _decode_v2_body(body, header_size=sz, crc32=stored_crc, anchor_addr=label_addr)
    return _decode_v1_json(body, header_size=sz, crc32=stored_crc, anchor_addr=label_addr)


def default_vqbh_anchors_for_size(rom_size: int) -> tuple[int, ...]:
    """Return deterministic default ``VQBH`` anchor addresses for ``rom_size``."""
    if rom_size == 0x100000:
        return SH7058_VQBH_ANCHOR_ADDRS
    if rom_size == 0x180000:
        return SH7059_VQBH_ANCHOR_ADDRS
    if rom_size > CAL_END + 0x200:
        return (rom_size - 0x200,)
    return ()


def find_vqbh_in_image(
    image: bytes | bytearray,
    *,
    anchors: Sequence[int] = (),
) -> tuple[int, dict[str, Any]] | None:
    """Locate and verify a ``VQBH`` header across deduplicated ``anchors`` + size defaults.

    Raises ``FlashSafetyViolationError`` if any candidate anchor begins with
    ``b'VQBH'`` but fails size, version, CRC-32, or payload validation.
    """
    candidates = tuple(dict.fromkeys((*anchors, *default_vqbh_anchors_for_size(len(image)))))
    for addr in candidates:
        parsed = parse_vqbh_bytes(image, addr)
        if parsed is not None:
            return addr, parsed
    return None


def cal_region_patch_windows(
    flash_windows: Sequence[tuple[int, int]],
) -> tuple[tuple[int, int], ...]:
    """Return flash patch windows intersecting ``[0x008200..0x020000)``.

    Raises ``FlashSafetyViolationError`` if any window starts below ``0x008200``
    or has ``end <= start``.
    """
    hits: list[tuple[int, int]] = []
    for window in flash_windows:
        if len(window) != 2:
            raise FlashSafetyViolationError(f"invalid patch flash window {window!r}")
        start, end = window[0], window[1]
        if type(start) is not int or type(end) is not int:
            raise FlashSafetyViolationError(
                f"patch flash window bounds must be integers, got ({start!r}, {end!r})"
            )
        if start < LOW_ROM_END:
            raise FlashSafetyViolationError(
                f"patch flash window [0x{start:06X}..0x{end:06X}) starts below immutable "
                f"low-ROM boundary 0x{LOW_ROM_END:06X}"
            )
        if end <= start:
            raise FlashSafetyViolationError(
                f"invalid patch flash window [0x{start:06X}..0x{end:06X}): end must exceed start"
            )
        if start < CAL_END:
            hits.append((start, end))
    return tuple(hits)
