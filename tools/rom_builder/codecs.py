"""Layer-0 stdlib-only binary codecs and Hitachi checksum engine for ROM building.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/codecs.py``.
Implements:
- ``CAN_CFG`` (v3, 16 B) base CAN ID read/rewrite with CRC-16 schema lock,
- ``LTCF v1`` (128 B) Live Tuning config decode/encode and window updates,
- ``lc_eff`` (82 B) Launch Control spark-efficiency table derivation from stock ROM,
- ``can_tables`` (0x1B0 B) dynamic pointer + bit-move table builder,
- Hitachi SH7058/SH7059 dual-SUM16 + runtime32 checksum verification & recalculation.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from array import array
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import pairwise
from typing import TYPE_CHECKING, Any

from .errors import BuildPlanError

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ._builder_types import BuildPlan

CAN_CFG_MAGIC = 0x4354
CAN_CFG_VERSION = 3
CAN_CFG_INTEGRITY = 0x54454C33
CAN_CFG_SIZE = 16
CAN_MAX_BASE_ID = 0x6F0
_CAN_CFG_STRUCT = struct.Struct(">H6BHHI")

BIT_MOVE_TABLE_OFFSET = 0x120

LTCF_MAGIC = b"LTCF"
LTCF_INTEGRITY = b"LT01"
LTCF_SIZE = 128
LTCF_PROTOCOL_VERSION = 1
LTCF_MAX_SLOTS = 16
LTCF_MAX_SCALAR_RECORDS = 16
LTCF_MAX_WINDOWS = 10
LTCF_CAP_MSCF_PRESENT = 0x0001
LTCF_CAP_VALID_MASK = 0x0007
_LTCF_HEAD_DECODE = struct.Struct(">4sBBBBHHII4s8s")
_LTCF_HEAD_ENCODE = struct.Struct(">4sBBBBHHII4s8x")
_LTCF_WIN_STRUCT = struct.Struct(">II")

LC_EFF_U_ONE = 1000
LC_EFF_TRIM_MAX = 40
LC_EFF_POINTS = 16
LC_EFF_SIZE = 82

HITACHI_LOW_ROM_IMMUTABLE_END = 0x007000
HITACHI_LOW_ROM_PROTECTED_END = 0x008200

__all__ = [
    "BIT_MOVE_TABLE_OFFSET",
    "CAN_CFG_INTEGRITY",
    "CAN_CFG_MAGIC",
    "CAN_CFG_SIZE",
    "CAN_CFG_VERSION",
    "CAN_MAX_BASE_ID",
    "HITACHI_LOW_ROM_IMMUTABLE_END",
    "HITACHI_LOW_ROM_PROTECTED_END",
    "LC_EFF_SIZE",
    "LTCF_CAP_MSCF_PRESENT",
    "LTCF_INTEGRITY",
    "LTCF_MAGIC",
    "LTCF_SIZE",
    "ChecksumDomainResult",
    "ChecksumVerificationResult",
    "LtcfConfig",
    "compute_lc_efficiency_table",
    "decode_ltcf_config",
    "encode_ltcf_config",
    "is_unrewritable_vector_sum16",
    "merge_overlapping_ltcf_windows",
    "read_can_cfg_base_id",
    "recalculate_hitachi_checksums",
    "resolve_ltcf_allowed_windows",
    "rewrite_can_cfg_base_id",
    "verify_hitachi_checksums",
    "verify_protected_checksum_domains",
    "write_can_tables_section",
]


def _decode_can_cfg_fields(
    raw: bytes | bytearray,
    *,
    expected_schema_crc16: int | None = None,
) -> tuple[int, int, int, int, int, int, int, int, int, int]:
    buf = bytes(raw)
    if len(buf) != CAN_CFG_SIZE:
        raise ValueError(f"CAN_CFG length must be {CAN_CFG_SIZE}, got {len(buf)}")
    fields = _CAN_CFG_STRUCT.unpack(buf)
    magic, ver, enabled, r0, r1, tick_div, r2, can_id, schema_crc, integrity = fields
    if magic != CAN_CFG_MAGIC:
        raise ValueError(f"invalid CAN_CFG magic {magic:#06x}")
    if ver != CAN_CFG_VERSION:
        raise ValueError(f"unsupported CAN_CFG version {ver}")
    if enabled not in (0, 1):
        raise ValueError(f"invalid CAN_CFG enabled flag {enabled}")
    if (r0, r1, r2) != (0, 0, 0):
        raise ValueError("CAN_CFG reserved bytes must be zero")
    if not (1 <= tick_div <= 0xFF):
        raise ValueError(f"invalid CAN_CFG tick_divisor {tick_div}")
    if not (1 <= can_id <= CAN_MAX_BASE_ID):
        raise ValueError(f"invalid CAN_CFG base CAN ID {can_id:#05x}")
    if expected_schema_crc16 is not None and schema_crc != expected_schema_crc16:
        raise ValueError(
            f"CAN_CFG schema_crc16 {schema_crc:#06x} != expected {expected_schema_crc16:#06x}"
        )
    if integrity != CAN_CFG_INTEGRITY:
        raise ValueError(f"invalid CAN_CFG integrity {integrity:#010x}")
    return (
        int(magic),
        int(ver),
        int(enabled),
        int(r0),
        int(r1),
        int(tick_div),
        int(r2),
        int(can_id),
        int(schema_crc),
        int(integrity),
    )


def read_can_cfg_base_id(
    raw: bytes | bytearray,
    *,
    expected_schema_crc16: int | None = None,
) -> int:
    """Decode validated ``CAN_CFG`` bytes and return its base CAN ID."""
    fields = _decode_can_cfg_fields(raw, expected_schema_crc16=expected_schema_crc16)
    return int(fields[7])


def rewrite_can_cfg_base_id(
    raw: bytes | bytearray,
    base_can_id: int,
    *,
    expected_schema_crc16: int | None = None,
) -> bytes:
    """Return validated ``CAN_CFG`` bytes with ``can_id`` updated."""
    if type(base_can_id) is not int or not (1 <= base_can_id <= CAN_MAX_BASE_ID):
        raise ValueError(f"invalid CAN_CFG base CAN ID {base_can_id!r}")
    magic, ver, enabled, r0, r1, tick_div, r2, _old_id, schema_crc, integrity = (
        _decode_can_cfg_fields(raw, expected_schema_crc16=expected_schema_crc16)
    )
    return _CAN_CFG_STRUCT.pack(
        magic, ver, enabled, r0, r1, tick_div, r2, base_can_id, schema_crc, integrity
    )


@dataclass(frozen=True)
class LtcfConfig:
    """Decoded 128-byte ``LTCF v1`` Live Tuning configuration record."""

    protocol_version: int
    max_slots: int
    scalar_count: int
    pool_size: int
    cap_flags: int
    build_fingerprint: int
    session_key: int
    allowed_windows: tuple[tuple[int, int], ...]


def merge_overlapping_ltcf_windows(
    windows: Sequence[tuple[int, int]],
) -> tuple[tuple[int, int], ...]:
    """Sort LTCF windows and merge/deduplicate strictly overlapping intervals.

    Adjacent windows from distinct sections (``start == prev_end``) remain
    separate to preserve section-level overlay parity, while overlapping or
    contained spans (e.g. ``MS_SLOTS*`` placed inside ``[0x008200..0x020000)``)
    are merged so ``_validate_ltcf_windows`` never rejects them.
    """
    ordered = sorted((int(lo), int(hi)) for lo, hi in windows if int(lo) < int(hi))
    if not ordered:
        return ()
    merged: list[tuple[int, int]] = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo < prev_hi:
            merged[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged.append((lo, hi))
    return tuple(merged)


def resolve_ltcf_allowed_windows(
    plan: BuildPlan,
    *,
    map_families: Sequence[Any] = (),
    base_windows: Sequence[tuple[int, int]] = ((HITACHI_LOW_ROM_PROTECTED_END, 0x00020000),),
) -> tuple[tuple[int, int], ...]:
    """Derive exact live-tunable ``LTCF.allowed_windows`` for a planned build."""
    windows: list[tuple[int, int]] = [(int(lo), int(hi)) for lo, hi in base_windows]
    if "map_switching" in plan.features:
        by_section: dict[str, list[tuple[int, int]]] = {}
        for fam in map_families:
            if str(fam.key).startswith("rev_limit_"):
                continue
            for copy_unit_key, copy_off in zip(fam.copy_unit_keys, fam.copy_offsets, strict=True):
                placed = plan.flash_plan.placements.get(copy_unit_key)
                if placed is None:
                    continue
                start = placed.start + int(copy_off)
                by_section.setdefault(str(fam.section_id), []).append(
                    (start, start + int(fam.byte_length))
                )
        if by_section:
            for sec_spans in by_section.values():
                sec_spans.sort()
                merged_sec: list[tuple[int, int]] = [sec_spans[0]]
                for lo, hi in sec_spans[1:]:
                    p_lo, p_hi = merged_sec[-1]
                    if lo <= p_hi:
                        merged_sec[-1] = (p_lo, max(p_hi, hi))
                    else:
                        merged_sec.append((lo, hi))
                windows.extend(merged_sec)
        else:
            windows.extend(
                (sec.flash_addr, sec.end)
                for sec in plan.sections
                if sec.section_id.startswith("MS_SLOTS")
            )
    return merge_overlapping_ltcf_windows(windows)


def _validate_ltcf_windows(windows: tuple[tuple[int, int], ...]) -> None:
    if not (1 <= len(windows) <= LTCF_MAX_WINDOWS):
        raise ValueError(f"invalid LTCF window count {len(windows)}")
    prev_end = 0
    for start, end in windows:
        if not (0 < start < end <= 0x01000000) or start < prev_end:
            raise ValueError(f"invalid or unsorted LTCF window [{start:#x}..{end:#x})")
        prev_end = end


def _validate_ltcf_config(cfg: LtcfConfig) -> None:
    if cfg.protocol_version != LTCF_PROTOCOL_VERSION:
        raise ValueError(f"unsupported LTCF protocol_version {cfg.protocol_version}")
    if not (1 <= cfg.max_slots <= LTCF_MAX_SLOTS):
        raise ValueError(f"invalid LTCF max_slots {cfg.max_slots}")
    if not (0 <= cfg.scalar_count <= LTCF_MAX_SCALAR_RECORDS):
        raise ValueError(f"invalid LTCF scalar_count {cfg.scalar_count}")
    if (cfg.cap_flags & ~LTCF_CAP_VALID_MASK) != 0:
        raise ValueError(f"invalid LTCF cap_flags {cfg.cap_flags:#06x}")
    if (cfg.cap_flags & LTCF_CAP_MSCF_PRESENT) and cfg.scalar_count > 7:
        raise ValueError(f"LTCF scalar_count {cfg.scalar_count} > 7 with MSCF present")
    if not (4 <= cfg.pool_size <= 0x8000) or cfg.pool_size % 4 != 0:
        raise ValueError(f"invalid LTCF pool_size {cfg.pool_size}")
    if not (1 <= cfg.build_fingerprint <= 0xFFFFFFFF):
        raise ValueError(f"invalid LTCF build_fingerprint {cfg.build_fingerprint:#x}")
    if not (1 <= cfg.session_key <= 0xFFFFFFFF):
        raise ValueError(f"invalid LTCF session_key {cfg.session_key:#x}")
    _validate_ltcf_windows(cfg.allowed_windows)


def decode_ltcf_config(raw: bytes | bytearray) -> LtcfConfig:
    """Decode and strictly validate a 128-byte ``LTCF v1`` configuration record."""
    buf = bytes(raw)
    if len(buf) != LTCF_SIZE:
        raise ValueError(f"LTCF length must be {LTCF_SIZE}, got {len(buf)}")
    magic, pver, max_slots, scount, wcount, psize, caps, fp, skey, integ, r0 = (
        _LTCF_HEAD_DECODE.unpack_from(buf, 0)
    )
    if magic != LTCF_MAGIC:
        raise ValueError(f"invalid LTCF magic {magic!r}")
    if integ != LTCF_INTEGRITY:
        raise ValueError(f"invalid LTCF integrity {integ!r}")
    if any(b != 0 for b in r0):
        raise ValueError("LTCF reserved header bytes must be zero")
    if any(b != 0 for b in buf[0x70:LTCF_SIZE]):
        raise ValueError("LTCF trailing reserved bytes must be zero")
    if not (1 <= wcount <= LTCF_MAX_WINDOWS):
        raise ValueError(f"invalid LTCF window_count {wcount}")
    windows: list[tuple[int, int]] = []
    for idx in range(LTCF_MAX_WINDOWS):
        start, end = _LTCF_WIN_STRUCT.unpack_from(buf, 0x20 + idx * 8)
        if idx < wcount:
            windows.append((start, end))
        elif (start, end) != (0, 0):
            raise ValueError(f"unused LTCF window slot {idx} must be zero")
    cfg = LtcfConfig(
        protocol_version=pver,
        max_slots=max_slots,
        scalar_count=scount,
        pool_size=psize,
        cap_flags=caps,
        build_fingerprint=fp,
        session_key=skey,
        allowed_windows=tuple(windows),
    )
    _validate_ltcf_config(cfg)
    return cfg


def encode_ltcf_config(cfg: LtcfConfig) -> bytes:
    """Validate and encode a 128-byte ``LTCF v1`` configuration record."""
    _validate_ltcf_config(cfg)
    out = bytearray(LTCF_SIZE)
    _LTCF_HEAD_ENCODE.pack_into(
        out,
        0,
        LTCF_MAGIC,
        cfg.protocol_version,
        cfg.max_slots,
        cfg.scalar_count,
        len(cfg.allowed_windows),
        cfg.pool_size,
        cfg.cap_flags,
        cfg.build_fingerprint,
        cfg.session_key,
        LTCF_INTEGRITY,
    )
    for idx, (start, end) in enumerate(cfg.allowed_windows):
        _LTCF_WIN_STRUCT.pack_into(out, 0x20 + idx * 8, start, end)
    return bytes(out)


def compute_lc_efficiency_table(
    image: bytes | bytearray,
    *,
    axis_addr: int,
    table_addr: int,
    points: int = LC_EFF_POINTS,
) -> bytes:
    """Derive the 82-byte Launch Control efficiency table ``E[0..40]`` from stock ROM bytes."""
    if points != LC_EFF_POINTS:
        raise ValueError(f"expected {LC_EFF_POINTS} curve points, got {points}")
    if axis_addr < 0 or axis_addr + points > len(image):
        raise ValueError(f"LC efficiency axis [{axis_addr:#x}..+{points}) out of bounds")
    if table_addr < 0 or table_addr + points > len(image):
        raise ValueError(f"LC efficiency values [{table_addr:#x}..+{points}) out of bounds")
    axis = tuple(int(b) for b in image[axis_addr : axis_addr + points])
    values = tuple(int(b) for b in image[table_addr : table_addr + points])
    if axis[0] != 0 or axis[-1] < LC_EFF_TRIM_MAX or not all(a < b for a, b in pairwise(axis)):
        raise ValueError("invalid stock spark-efficiency trim axis")
    result: list[int] = [LC_EFF_U_ONE]
    for trim in range(1, LC_EFF_TRIM_MAX + 1):
        interpolated: int | None = None
        for idx, (low, high) in enumerate(pairwise(axis)):
            if low <= trim <= high:
                val = values[idx] + (values[idx + 1] - values[idx]) * (trim - low) // (high - low)
                interpolated = (256 - val) * LC_EFF_U_ONE // 256
                break
        if interpolated is None or not (1 <= interpolated <= LC_EFF_U_ONE):
            raise ValueError(f"invalid LC efficiency interpolation at trim={trim}")
        result.append(interpolated)
    return struct.pack(">41H", *result)


def _telemetry_field_base(  # noqa: PLR0913
    field_item: Mapping[str, Any],
    manifest: Mapping[str, Any],
    target_sources: Mapping[str, int],
    *,
    can_cfg: int,
    can_state: int,
    ms_sel: int,
    lc_base: int,
    has_lc: bool,
    zero_ram: int,
) -> int:
    kind = str(field_item["kind"])
    name = str(field_item["name"])
    source = int(field_item["source"])
    if kind == "ecu_ram":
        return int(target_sources.get(name, zero_ram))
    if kind == "rom_configuration":
        return can_cfg + (source - int(manifest["configuration_address"]))
    if kind == "telemetry_state":
        return can_state + (source - int(manifest["state_address"]))
    runtime_map = {
        "active_map_index": ms_sel,
        "rolling_launch_phase": lc_base,
        "rolling_launch_abort_reason": lc_base + 1 if has_lc else zero_ram,
    }
    return runtime_map.get(name, zero_ram)


def write_can_tables_section(
    buf: bytearray,
    plan: BuildPlan,
    *,
    manifest: Mapping[str, Any],
    telemetry_sources: Mapping[str, int],
    bit_moves: Sequence[bytes],
) -> None:
    """Populate the ``can_tables`` pointer + bit-move table into ``buf``."""
    can_state = plan.ram_plan.addr("can_state")
    can_cfg = plan.flash_plan.addr("can_cfg")
    zero_ram = can_state + 0x1E
    has_ms = "map_switching" in plan.features
    has_lc = "launch_control" in plan.features
    ms_sel = plan.ram_plan.addr("ms_selector") if has_ms else zero_ram
    lc_base = plan.ram_plan.addr("lc_base_ram") if has_lc else zero_ram

    slot_addrs: dict[tuple[int, int], int] = {}
    for field_item in manifest["fields"]:
        base_addr = _telemetry_field_base(
            field_item,
            manifest,
            telemetry_sources,
            can_cfg=can_cfg,
            can_state=can_state,
            ms_sel=ms_sel,
            lc_base=lc_base,
            has_lc=has_lc,
            zero_ram=zero_ram,
        )
        frame_idx = int(field_item["frame"])
        offset = int(field_item["offset"])
        width = int(field_item["width"])
        for byte_idx in range(width):
            slot_addrs[(frame_idx, offset + byte_idx)] = base_addr + byte_idx

    placed = plan.flash_plan.placements["can_tables"]
    out = bytearray(b"\xff" * placed.size)
    off = 0
    for frame in manifest["frames"]:
        fr_idx = int(frame["frame"])
        for byte_off in range(8):
            out[off : off + 4] = slot_addrs[(fr_idx, byte_off)].to_bytes(4, "big")
            off += 4
    if off != BIT_MOVE_TABLE_OFFSET:
        raise BuildPlanError(f"can_tables pointer table ended at {off:#x}")
    for desc in bit_moves:
        if len(desc) != 4:
            raise BuildPlanError(f"invalid bit_move descriptor length {len(desc)}")
        out[off : off + 4] = desc
        off += 4
    out[off : off + 4] = b"\xff\xff\xff\xff"
    buf[placed.start : placed.end] = out


@dataclass(frozen=True)
class ChecksumDomainResult:
    """Verification outcome for one Hitachi sum16 or runtime32 checksum domain."""

    key: str
    kind: str
    valid: bool
    retained: bool
    expected: int | tuple[int, int]
    stored: int | tuple[int, int]


@dataclass(frozen=True)
class ChecksumVerificationResult:
    """Aggregate Hitachi SH7058/SH7059 checksum verification outcome."""

    valid: bool
    domains: tuple[ChecksumDomainResult, ...]
    prefix_mismatch: bool = False


def is_unrewritable_vector_sum16(domain: Mapping[str, Any]) -> bool:
    """Return True for SH7059 ``vector_sum16`` spanning the immutable/protected boundary."""
    return (
        str(domain["key"]) == "vector_sum16"
        and int(domain["field"]) < HITACHI_LOW_ROM_IMMUTABLE_END
        and int(domain["end"]) > HITACHI_LOW_ROM_IMMUTABLE_END
    )


def _compute_sum16(
    data: bytes | bytearray | memoryview,
    start: int,
    end: int,
    exclusions: Sequence[int],
) -> int:
    words = array("H")
    words.frombytes(memoryview(data)[start:end])
    if sys.byteorder != "big":
        words.byteswap()
    for ex in exclusions:
        if start <= ex < end:
            words[(ex - start) >> 1] = 0
    return sum(words) & 0xFFFF


def _compute_runtime32(
    data: bytes | bytearray | memoryview,
    start: int,
    end: int,
    exclusions: Sequence[int],
) -> tuple[int, int]:
    words = array("I")
    words.frombytes(memoryview(data)[start:end])
    if sys.byteorder != "big":
        words.byteswap()
    for ex in exclusions:
        if start <= ex < end:
            words[(ex - start) >> 2] = 0
    xor_val = 0
    sum_val = 0
    for w in words:
        xor_val ^= w
        sum_val = (sum_val + w) & 0xFFFFFFFF
    return xor_val, sum_val


def verify_protected_checksum_domains(
    image: bytes | bytearray,
    schema: Mapping[str, Any],
) -> tuple[ChecksumDomainResult, ...]:
    """Verify non-rewritable low-ROM checksum domains (``field < prefix_end``) not retained."""
    raw = memoryview(image)
    rom_size = int(schema["rom_size"])
    if len(raw) != rom_size:
        raise BuildPlanError(f"checksum verify length {len(raw):#x} != rom_size {rom_size:#x}")
    bsp = schema.get("build_stock_prefix")
    prefix_end = int(bsp["end"]) if isinstance(bsp, Mapping) else HITACHI_LOW_ROM_PROTECTED_END
    sum16_map = {str(d["key"]): d for d in schema["sum16"]}
    rt32_map = {str(d["key"]): d for d in schema["runtime32"]}
    results: list[ChecksumDomainResult] = []
    for key in schema["recalculation_order"]:
        dkey = str(key)
        if dkey in sum16_map:
            dom = sum16_map[dkey]
            if int(dom["field"]) >= prefix_end or is_unrewritable_vector_sum16(dom):
                continue
            stored = int.from_bytes(raw[int(dom["field"]) : int(dom["field"]) + 2], "big")
            expected = _compute_sum16(raw, int(dom["start"]), int(dom["end"]), dom["exclusions"])
            results.append(
                ChecksumDomainResult(
                    dkey,
                    "sum16",
                    valid=(stored == expected),
                    retained=False,
                    expected=expected,
                    stored=stored,
                )
            )
        else:
            dom = rt32_map[dkey]
            if int(dom["sum_field"]) >= prefix_end and int(dom["xor_field"]) >= prefix_end:
                continue
            sxor = int.from_bytes(raw[int(dom["xor_field"]) : int(dom["xor_field"]) + 4], "big")
            ssum = int.from_bytes(raw[int(dom["sum_field"]) : int(dom["sum_field"]) + 4], "big")
            exor, esum = _compute_runtime32(
                raw, int(dom["start"]), int(dom["end"]), dom["exclusions"]
            )
            results.append(
                ChecksumDomainResult(
                    dkey,
                    "runtime32",
                    valid=(sxor, ssum) == (exor, esum),
                    retained=False,
                    expected=(exor, esum),
                    stored=(sxor, ssum),
                )
            )
    return tuple(results)


def verify_hitachi_checksums(
    image: bytes | bytearray,
    schema: Mapping[str, Any],
    *,
    strict_stock_prefix: bool = False,
) -> ChecksumVerificationResult:
    """Verify all Hitachi SH7058/SH7059 sum16 and runtime32 domains against ``schema``."""
    raw = memoryview(image)
    rom_size = int(schema["rom_size"])
    if len(raw) != rom_size:
        raise BuildPlanError(f"checksum verify length {len(raw):#x} != rom_size {rom_size:#x}")

    bsp = schema.get("build_stock_prefix")
    prefix_mismatch = False
    retained_keys: set[str] = set()
    if strict_stock_prefix and isinstance(bsp, Mapping):
        pend = int(bsp["end"])
        expected_sha = str(bsp["sha256"]).lower()
        actual_sha = hashlib.sha256(raw[:pend]).hexdigest()
        if actual_sha != expected_sha:
            prefix_mismatch = True
        retained_keys.add(str(bsp["retained_sum16"]))

    sum16_map = {str(d["key"]): d for d in schema["sum16"]}
    rt32_map = {str(d["key"]): d for d in schema["runtime32"]}
    results: list[ChecksumDomainResult] = []
    all_valid = not prefix_mismatch

    for key in schema["recalculation_order"]:
        dkey = str(key)
        if dkey in sum16_map:
            dom = sum16_map[dkey]
            stored = int.from_bytes(raw[int(dom["field"]) : int(dom["field"]) + 2], "big")
            expected = _compute_sum16(raw, int(dom["start"]), int(dom["end"]), dom["exclusions"])
            retained = is_unrewritable_vector_sum16(dom) or dkey in retained_keys
            ok = stored == expected or retained
            if not ok:
                all_valid = False
            results.append(ChecksumDomainResult(dkey, "sum16", ok, retained, expected, stored))
        else:
            dom = rt32_map[dkey]
            sxor = int.from_bytes(raw[int(dom["xor_field"]) : int(dom["xor_field"]) + 4], "big")
            ssum = int.from_bytes(raw[int(dom["sum_field"]) : int(dom["sum_field"]) + 4], "big")
            exor, esum = _compute_runtime32(
                raw, int(dom["start"]), int(dom["end"]), dom["exclusions"]
            )
            ok = (sxor, ssum) == (exor, esum)
            if not ok:
                all_valid = False
            results.append(
                ChecksumDomainResult(
                    dkey,
                    "runtime32",
                    valid=ok,
                    retained=False,
                    expected=(exor, esum),
                    stored=(sxor, ssum),
                )
            )
    return ChecksumVerificationResult(all_valid, tuple(results), prefix_mismatch=prefix_mismatch)


def recalculate_hitachi_checksums(
    image: bytes | bytearray,
    schema: Mapping[str, Any],
    *,
    strict_stock_prefix: bool = False,
) -> bytes:
    """Recalculate Hitachi SH7058/SH7059 checksums, preserving low-ROM ``< prefix_end``."""
    buf = bytearray(image)
    rom_size = int(schema["rom_size"])
    if len(buf) != rom_size:
        raise BuildPlanError(f"checksum recalc length {len(buf):#x} != rom_size {rom_size:#x}")

    bsp = schema.get("build_stock_prefix")
    prefix_end = int(bsp["end"]) if isinstance(bsp, Mapping) else HITACHI_LOW_ROM_PROTECTED_END
    sum16_map = {str(d["key"]): d for d in schema["sum16"]}
    rt32_map = {str(d["key"]): d for d in schema["runtime32"]}

    for key in schema["recalculation_order"]:
        dkey = str(key)
        if dkey in sum16_map:
            dom = sum16_map[dkey]
            field = int(dom["field"])
            if field < prefix_end:
                continue
            val = _compute_sum16(buf, int(dom["start"]), int(dom["end"]), dom["exclusions"])
            buf[field : field + 2] = val.to_bytes(2, "big")
        else:
            dom = rt32_map[dkey]
            exor, esum = _compute_runtime32(
                buf, int(dom["start"]), int(dom["end"]), dom["exclusions"]
            )
            sum_f = int(dom["sum_field"])
            xor_f = int(dom["xor_field"])
            if sum_f >= prefix_end:
                buf[sum_f : sum_f + 4] = esum.to_bytes(4, "big")
            if xor_f >= prefix_end:
                buf[xor_f : xor_f + 4] = exor.to_bytes(4, "big")

    final = bytes(buf)
    report = verify_hitachi_checksums(final, schema, strict_stock_prefix=strict_stock_prefix)
    if not report.valid:
        failed = [d.key for d in report.domains if not d.valid]
        raise BuildPlanError(
            f"recalculated Hitachi checksums failed verification (failed={failed!r}, "
            f"prefix_mismatch={report.prefix_mismatch})"
        )
    return final
