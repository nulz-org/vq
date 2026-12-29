"""Bosch GS19 MPC555 (Nissan RE5R05A 5AT TCM) ROM checksum provider.

Self-contained module bundled into ``nulz.vq`` (no repository-internal imports).
Verifies and recalculates:
- Six 64-byte erase/commit sentinel pages (``0x00 * 64`` / ``0xFF * 64``).
- Eight 16-byte paired block descriptors across ``BB``, ``CBBB``, ``COBB``, and
  ``DAC`` (ASCII tag parity, peer pointers, ``0xFFFF`` pad, and CRC-16/XMODEM).
- Four full-block CRC-16/XMODEM footers (resident bootloader ``BB`` is verified
  read-only and never modified during recalculation).
- KWP2000 ``SID 0x31 0x01`` 16-bit byte sums (``sum16``) across all canonical
  Bosch MPC555 TCM verification spans.
"""

from __future__ import annotations

import binascii
import hashlib
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Protocol

from nulz_studio_sdk import (
    ChecksumDomainStatus,
    ChecksumError,
    ChecksumReport,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

MPC555_ROM_SIZE = 0x70000  # 448 KiB (0x000000..0x06FFFF)
MPC555_NON_BL_SIZE = 0x60000  # 384 KiB (0x010000..0x06FFFF)
MPC555_DAC_SIZE = 0x10000  # 64 KiB  (0x060000..0x06FFFF)
MPC555_BOOT_END = 0x10000
MPC555_CBBB_START = 0x010000
MPC555_COBB_START = 0x0107DC
MPC555_DAC_START = 0x060000
MPC555_DAC_PAYLOAD_START = 0x060080
MPC555_SRAM_START = 0x003F9800
MPC555_SRAM_SIZE = 0x6800  # 26 KiB (0x003F9800..0x003FFFFF)
MPC555_DESCRIPTOR_SIZE = 16
MPC555_SENTINEL_SIZE = 64
_DESCRIPTOR_PAD_EXPECTED = 0xFFFF
_ASCII_PRINTABLE_MIN = 0x20
_ASCII_PRINTABLE_MAX = 0x7E

Mpc555ImageKind = Literal["full_448k", "non_bl_384k", "dac_64k"]

_IMAGE_KIND_SPECS: Mapping[Mpc555ImageKind, tuple[int, int]] = {
    "full_448k": (0x000000, MPC555_ROM_SIZE),
    "non_bl_384k": (MPC555_CBBB_START, MPC555_NON_BL_SIZE),
    "dac_64k": (MPC555_DAC_START, MPC555_DAC_SIZE),
}
_SIZE_TO_IMAGE_KIND: Mapping[int, Mpc555ImageKind] = {
    MPC555_ROM_SIZE: "full_448k",
    MPC555_NON_BL_SIZE: "non_bl_384k",
    MPC555_DAC_SIZE: "dac_64k",
}


def crc16_xmodem(data: bytes | bytearray | memoryview, *, init: int = 0x0000) -> int:
    """Compute CRC-16/XMODEM (poly ``0x1021``, init ``0x0000``, MSB-first, xorout ``0x0000``)."""
    return binascii.crc_hqx(data, init & 0xFFFF) & 0xFFFF


@dataclass(frozen=True)
class BoschSentinelSpec:
    """64-byte flash erase/commit boundary sentinel."""

    key: str
    start: int
    fill_byte: int
    size: int = MPC555_SENTINEL_SIZE


@dataclass(frozen=True)
class BoschBlockSpec:
    """Paired Bosch GS19 MPC555 block descriptor pair and full-block CRC span."""

    key: str
    tag_prefix: bytes
    start_desc: int
    end_desc: int
    block_crc_start: int
    block_crc_field: int
    protected: bool = False
    ref_tag_addr: int | None = None


MPC555_COMMIT_SENTINELS: tuple[BoschSentinelSpec, ...] = (
    BoschSentinelSpec("cbbb_commit_zero", 0x010000, 0x00),
    BoschSentinelSpec("cbbb_commit_ff", 0x010040, 0xFF),
    BoschSentinelSpec("cobb_commit_zero", 0x05FF80, 0x00),
    BoschSentinelSpec("cobb_commit_ff", 0x05FFC0, 0xFF),
    BoschSentinelSpec("dac_commit_zero", 0x060000, 0x00),
    BoschSentinelSpec("dac_commit_ff", 0x060040, 0xFF),
)

MPC555_BLOCKS: tuple[BoschBlockSpec, ...] = (
    BoschBlockSpec(
        key="bb",
        tag_prefix=b"BB",
        start_desc=0x000108,
        end_desc=0x00FFEC,
        block_crc_start=0x000000,
        block_crc_field=0x00FFFC,
        protected=True,
        ref_tag_addr=None,
    ),
    BoschBlockSpec(
        key="cbbb",
        tag_prefix=b"CBBB",
        start_desc=0x010080,
        end_desc=0x0107C8,
        block_crc_start=0x010080,
        block_crc_field=0x0107D8,
        protected=False,
        ref_tag_addr=0x00FFE4,
    ),
    BoschBlockSpec(
        key="cobb",
        tag_prefix=b"COBB",
        start_desc=0x0107DC,
        end_desc=0x05FF6C,
        block_crc_start=0x0107DC,
        block_crc_field=0x05FF7C,
        protected=False,
        ref_tag_addr=0x0105B8,
    ),
    BoschBlockSpec(
        key="dac",
        tag_prefix=b"DAC",
        start_desc=0x060080,
        end_desc=0x06FFEC,
        block_crc_start=0x060080,
        block_crc_field=0x06FFFC,
        protected=False,
        ref_tag_addr=0x0105C0,
    ),
)

# Canonical KWP2000 SID 0x31 0x01 16-bit byte-sum spans: (start, end_inclusive).
MPC555_SUM16_SPANS: Mapping[str, tuple[int, int]] = {
    "bb_body": (0x000000, 0x00FFFB),
    "cbbb_body": (0x010080, 0x0107D7),
    "cbbb_with_tail": (0x010080, 0x0107DB),
    "cobb_body": (0x0107DC, 0x05FF7B),
    "cobb_with_tail": (0x0107DC, 0x05FF7F),
    "dac_crc_range": (0x060080, 0x06FFFB),
    "dac_payload": (0x060080, 0x06FFFF),
    "dac_full_64k": (0x060000, 0x06FFFF),
    "non_bootloader": (0x010000, 0x06FFFF),
}

if TYPE_CHECKING:

    class _BoschRomIdLike(Protocol):
        xmlid: str
        checksum_module: str | None
        memmodel: str
        file_size: int

    class _BoschRomDefLike(Protocol):
        rom_id: _BoschRomIdLike
        checksum_layout: object | None


def bosch_mpc555_sum16(
    image: bytes | bytearray,
    start: int,
    end_inclusive: int,
    *,
    base_address: int = 0,
) -> int:
    """Compute KWP2000 ``SID 0x31 0x01`` 16-bit byte sum over ``[start, end_inclusive]``."""
    rel_start = int(start) - int(base_address)
    rel_end = int(end_inclusive) - int(base_address)
    length = len(image)
    if rel_start < 0 or rel_end < rel_start or rel_end >= length:
        raise ChecksumError(
            f"sum16 span [0x{start:06X}, 0x{end_inclusive:06X}] out of bounds "
            f"for image of {length} bytes at base 0x{base_address:06X}"
        )
    return sum(image[rel_start : rel_end + 1]) & 0xFFFF


def detect_mpc555_image_kind(
    size: int,
    *,
    expected_kind: Mpc555ImageKind | None = None,
) -> tuple[Mpc555ImageKind, int]:
    """Resolve ``(image_kind, base_address)`` for 448 KiB / 384 KiB / 64 KiB TCM images."""
    if expected_kind is not None:
        if expected_kind not in _IMAGE_KIND_SPECS:
            raise ChecksumError(f"unsupported MPC555 image kind: {expected_kind!r}")
        base_addr, exp_size = _IMAGE_KIND_SPECS[expected_kind]
        if size != exp_size:
            raise ChecksumError(
                f"Bosch MPC555 {expected_kind} image size {size} != expected {exp_size} bytes"
            )
        return expected_kind, base_addr
    kind = _SIZE_TO_IMAGE_KIND.get(size)
    if kind is None:
        raise ChecksumError(
            f"Bosch MPC555 TCM image size {size} != supported sizes "
            f"({MPC555_ROM_SIZE}, {MPC555_NON_BL_SIZE}, {MPC555_DAC_SIZE} bytes)"
        )
    return kind, _IMAGE_KIND_SPECS[kind][0]


def bosch_mpc555_region_sums(
    image: bytes | bytearray,
    *,
    expected_kind: Mpc555ImageKind | None = None,
) -> dict[str, int]:
    """Compute all canonical KWP2000 ``SID 0x31 0x01`` 16-bit sums covered by ``image``."""
    kind, base_addr = detect_mpc555_image_kind(len(image), expected_kind=expected_kind)
    _ = kind
    end_addr = base_addr + len(image) - 1
    return {
        key: bosch_mpc555_sum16(image, start, end_inclusive, base_address=base_addr)
        for key, (start, end_inclusive) in MPC555_SUM16_SPANS.items()
        if start >= base_addr and end_inclusive <= end_addr
    }


def _is_printable_ascii(raw: bytes) -> bool:
    return bool(raw) and all(_ASCII_PRINTABLE_MIN <= byte <= _ASCII_PRINTABLE_MAX for byte in raw)


def _check_descriptor_pair_link(
    raw: bytes,
    block: BoschBlockSpec,
    *,
    base_address: int = 0,
) -> ChecksumDomainStatus:
    s_off = block.start_desc - base_address
    e_off = block.end_desc - base_address
    start_tag = raw[s_off : s_off + 8]
    end_tag = raw[e_off : e_off + 8]
    start_peer, start_pad = struct.unpack_from(">IH", raw, s_off + 8)
    end_peer, end_pad = struct.unpack_from(">IH", raw, e_off + 8)
    end_addr = base_address + len(raw)
    if block.ref_tag_addr is not None and base_address <= block.ref_tag_addr <= end_addr - 8:
        r_off = block.ref_tag_addr - base_address
        ref_ok = start_tag == raw[r_off : r_off + 8]
    else:
        ref_ok = True
    link_ok = (
        start_tag == end_tag
        and _is_printable_ascii(start_tag)
        and start_tag.startswith(block.tag_prefix)
        and ref_ok
        and start_peer == block.end_desc
        and end_peer == block.start_desc
        and start_pad == _DESCRIPTOR_PAD_EXPECTED
        and end_pad == _DESCRIPTOR_PAD_EXPECTED
    )
    return ChecksumDomainStatus(
        key=f"{block.key}_descriptor_link",
        kind="descriptor_link",
        field=block.start_desc,
        stored=1 if link_ok else 0,
        calculated=1,
    )


def _check_descriptor_crc(
    raw: bytes,
    key: str,
    offset: int,
    *,
    base_address: int = 0,
) -> ChecksumDomainStatus:
    rel = offset - base_address
    stored = struct.unpack_from(">H", raw, rel + 14)[0]
    calculated = crc16_xmodem(raw[rel : rel + 14])
    return ChecksumDomainStatus(
        key=key,
        kind="crc16_xmodem",
        field=offset + 14,
        stored=stored,
        calculated=calculated,
    )


def _check_block_crc(
    raw: bytes,
    block: BoschBlockSpec,
    *,
    base_address: int = 0,
) -> ChecksumDomainStatus:
    rel_start = block.block_crc_start - base_address
    rel_field = block.block_crc_field - base_address
    stored = struct.unpack_from(">H", raw, rel_field)[0]
    calculated = crc16_xmodem(raw[rel_start:rel_field])
    return ChecksumDomainStatus(
        key=f"{block.key}_block_crc",
        kind="block_crc16_xmodem",
        field=block.block_crc_field,
        stored=stored,
        calculated=calculated,
    )


def _check_sentinel(
    raw: bytes,
    spec: BoschSentinelSpec,
    *,
    base_address: int = 0,
) -> ChecksumDomainStatus:
    rel = spec.start - base_address
    chunk = raw[rel : rel + spec.size]
    matches = sum(1 for byte in chunk if byte == spec.fill_byte)
    return ChecksumDomainStatus(
        key=spec.key,
        kind="sentinel64",
        field=spec.start,
        stored=matches,
        calculated=spec.size,
    )


def _sentinels_in_scope(base_address: int, size: int) -> tuple[BoschSentinelSpec, ...]:
    end_addr = base_address + size
    return tuple(
        spec
        for spec in MPC555_COMMIT_SENTINELS
        if base_address <= spec.start and (spec.start + spec.size) <= end_addr
    )


def _blocks_in_scope(base_address: int, size: int) -> tuple[BoschBlockSpec, ...]:
    end_addr = base_address + size
    return tuple(
        block
        for block in MPC555_BLOCKS
        if base_address <= block.block_crc_start and (block.block_crc_field + 2) <= end_addr
    )


def _verify_scoped_domains(
    raw: bytes,
    *,
    base_address: int,
    layout_key: str,
) -> ChecksumReport:
    domains: list[ChecksumDomainStatus] = [
        _check_sentinel(raw, spec, base_address=base_address)
        for spec in _sentinels_in_scope(base_address, len(raw))
    ]
    for block in _blocks_in_scope(base_address, len(raw)):
        domains.append(_check_descriptor_pair_link(raw, block, base_address=base_address))
        domains.append(
            _check_descriptor_crc(
                raw, f"{block.key}_start", block.start_desc, base_address=base_address
            )
        )
        domains.append(
            _check_descriptor_crc(
                raw, f"{block.key}_end", block.end_desc, base_address=base_address
            )
        )
        domains.append(_check_block_crc(raw, block, base_address=base_address))
    return ChecksumReport(
        layout_key=layout_key,
        provider_id="bosch-mpc555",
        domains=tuple(domains),
    )


@dataclass(frozen=True)
class Mpc555ImageValidation:
    """Offline validation result for a 448 KiB, 384 KiB non-BL, or 64 KiB ``DAC14933`` image."""

    image_kind: Mpc555ImageKind | None
    base_address: int
    size: int
    sha256: str
    report: ChecksumReport
    sum16: Mapping[str, int]
    tags: Mapping[str, str]
    errors: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return self.image_kind is not None and self.report.valid and not self.errors


def validate_mpc555_image(
    image: bytes | bytearray,
    *,
    expected_kind: Mpc555ImageKind | None = None,
    layout_key: str = "bosch_mpc555_re5r05a",
) -> Mpc555ImageValidation:
    """Validate a 448 KiB full, 384 KiB non-BL, or 64 KiB ``DAC14933`` MPC555 TCM image."""
    raw = bytes(image)
    digest = hashlib.sha256(raw).hexdigest()
    try:
        kind, base_addr = detect_mpc555_image_kind(len(raw), expected_kind=expected_kind)
    except ChecksumError as exc:
        exp_size = (
            _IMAGE_KIND_SPECS[expected_kind][1] if expected_kind is not None else MPC555_ROM_SIZE
        )
        report = ChecksumReport(
            layout_key=layout_key,
            provider_id="bosch-mpc555",
            domains=(
                ChecksumDomainStatus(
                    key="image_size",
                    kind="size",
                    field=0,
                    stored=len(raw),
                    calculated=exp_size,
                ),
            ),
        )
        return Mpc555ImageValidation(
            image_kind=None,
            base_address=0,
            size=len(raw),
            sha256=digest,
            report=report,
            sum16={},
            tags={},
            errors=(str(exc),),
        )

    report = _verify_scoped_domains(raw, base_address=base_addr, layout_key=layout_key)
    sums = bosch_mpc555_region_sums(raw, expected_kind=kind)
    tags: dict[str, str] = {}
    for block in _blocks_in_scope(base_addr, len(raw)):
        rel = block.start_desc - base_addr
        tag_bytes = raw[rel : rel + 8]
        if _is_printable_ascii(tag_bytes):
            tags[block.key] = tag_bytes.decode("ascii")
    errors = tuple(
        f"{d.key} at 0x{d.field:06X}: stored=0x{d.stored:04X} != calculated=0x{d.calculated:04X}"
        for d in report.mismatches
    )
    return Mpc555ImageValidation(
        image_kind=kind,
        base_address=base_addr,
        size=len(raw),
        sha256=digest,
        report=report,
        sum16=sums,
        tags=tags,
        errors=errors,
    )


def _validate_recalculate_preconditions_scoped(
    raw: bytes,
    *,
    base_address: int,
    layout_key: str,
) -> None:
    for spec in _sentinels_in_scope(base_address, len(raw)):
        status = _check_sentinel(raw, spec, base_address=base_address)
        if not status.valid:
            raise ChecksumError(
                f"{layout_key}: commit sentinel {spec.key} at 0x{spec.start:06X} is corrupted "
                f"({status.stored}/{status.calculated} bytes match 0x{spec.fill_byte:02X})"
            )

    for block in _blocks_in_scope(base_address, len(raw)):
        link_status = _check_descriptor_pair_link(raw, block, base_address=base_address)
        if not link_status.valid:
            raise ChecksumError(
                f"{layout_key}: block descriptor pair {block.key} "
                f"(0x{block.start_desc:06X} <-> 0x{block.end_desc:06X}) failed tag/peer check"
            )
        if block.protected:
            checks = (
                _check_descriptor_crc(
                    raw, f"{block.key}_start", block.start_desc, base_address=base_address
                ),
                _check_descriptor_crc(
                    raw, f"{block.key}_end", block.end_desc, base_address=base_address
                ),
                _check_block_crc(raw, block, base_address=base_address),
            )
            for check in checks:
                if not check.valid:
                    raise ChecksumError(
                        f"{layout_key}: protected bootloader domain {check.key} is corrupted "
                        f"(stored=0x{check.stored:04X}, calculated=0x{check.calculated:04X})"
                    )


def recalculate_mpc555_image(
    image: bytes | bytearray,
    *,
    expected_kind: Mpc555ImageKind | None = None,
    layout_key: str = "bosch_mpc555_re5r05a",
) -> bytes:
    """Recalculate descriptor & full-block CRC-16s for 448 KiB, 384 KiB, or 64 KiB images.

    Protected bootloader ``BB020209`` (when present on 448 KiB images) is verified
    read-only and never modified.
    """
    kind, base_addr = detect_mpc555_image_kind(len(image), expected_kind=expected_kind)
    data = bytearray(image)
    _validate_recalculate_preconditions_scoped(
        bytes(data), base_address=base_addr, layout_key=layout_key
    )

    for block in _blocks_in_scope(base_addr, len(data)):
        if block.protected:
            continue
        for desc_addr in (block.start_desc, block.end_desc):
            rel = desc_addr - base_addr
            desc_crc = crc16_xmodem(memoryview(data)[rel : rel + 14])
            struct.pack_into(">H", data, rel + 14, desc_crc)
        rel_start = block.block_crc_start - base_addr
        rel_field = block.block_crc_field - base_addr
        block_crc = crc16_xmodem(memoryview(data)[rel_start:rel_field])
        struct.pack_into(">H", data, rel_field, block_crc)

    result = bytes(data)
    validation = validate_mpc555_image(result, expected_kind=kind, layout_key=layout_key)
    if not validation.ok:
        bad = ", ".join(
            f"{d.key}={d.stored:#x}/{d.calculated:#x}" for d in validation.report.mismatches
        )
        raise ChecksumError(
            f"recalculated {validation.report.layout_key} failed verification: {bad}"
        )
    return result


def verify_mpc555_image_checksums(
    image: bytes | bytearray,
    *,
    layout_key: str = "bosch_mpc555_re5r05a",
) -> ChecksumReport:
    """Verify commit sentinels, block descriptor links/CRCs, and full-block CRC-16/XMODEM."""
    raw = bytes(image)
    if len(raw) != MPC555_ROM_SIZE:
        return ChecksumReport(
            layout_key=layout_key,
            provider_id="bosch-mpc555",
            domains=(
                ChecksumDomainStatus(
                    key="image_size",
                    kind="size",
                    field=0,
                    stored=len(raw),
                    calculated=MPC555_ROM_SIZE,
                ),
            ),
        )
    return _verify_scoped_domains(raw, base_address=0, layout_key=layout_key)


class BoschMpc555ChecksumProvider:
    """Authoritative Bosch GS19 MPC555 (RE5R05A 5AT TCM) checksum provider."""

    provider_id = "bosch-mpc555"
    display_name = "Bosch GS19 MPC555 (RE5R05A 5AT TCM)"
    aliases: tuple[str, ...] = ("bosch-mpc555", "bosch-gs19", "mpc555", "bosch_mpc555")

    def can_handle(self, definition: _BoschRomDefLike) -> bool:
        if getattr(definition, "checksum_layout", None) is not None:
            return False
        rom_id = getattr(definition, "rom_id", None)
        if rom_id is None:
            return False
        mod = str(getattr(rom_id, "checksum_module", None) or "").strip().lower()
        if mod:
            return mod in self.aliases
        memmodel = str(getattr(rom_id, "memmodel", "") or "").strip().upper()
        file_size = int(getattr(rom_id, "file_size", 0) or 0)
        return memmodel == "MPC555" and file_size == MPC555_ROM_SIZE

    def _layout_key(self, definition: _BoschRomDefLike | None) -> str:
        rom_id = getattr(definition, "rom_id", None) if definition is not None else None
        xmlid = str(getattr(rom_id, "xmlid", "") or "").strip()
        return f"{xmlid}:{self.provider_id}" if xmlid else "bosch_mpc555_re5r05a"

    def verify(
        self,
        image: bytes | bytearray,
        definition: _BoschRomDefLike | None = None,
    ) -> ChecksumReport:
        return verify_mpc555_image_checksums(image, layout_key=self._layout_key(definition))

    def recalculate(
        self,
        image: bytes | bytearray,
        definition: _BoschRomDefLike | None = None,
    ) -> bytes:
        layout_key = self._layout_key(definition)
        if len(image) != MPC555_ROM_SIZE:
            raise ChecksumError(
                f"{layout_key}: expected {MPC555_ROM_SIZE} bytes, got {len(image)} bytes"
            )
        return recalculate_mpc555_image(image, expected_kind="full_448k", layout_key=layout_key)


__all__ = [
    "MPC555_BLOCKS",
    "MPC555_BOOT_END",
    "MPC555_CBBB_START",
    "MPC555_COBB_START",
    "MPC555_COMMIT_SENTINELS",
    "MPC555_DAC_PAYLOAD_START",
    "MPC555_DAC_SIZE",
    "MPC555_DAC_START",
    "MPC555_DESCRIPTOR_SIZE",
    "MPC555_NON_BL_SIZE",
    "MPC555_ROM_SIZE",
    "MPC555_SENTINEL_SIZE",
    "MPC555_SRAM_SIZE",
    "MPC555_SRAM_START",
    "MPC555_SUM16_SPANS",
    "BoschBlockSpec",
    "BoschMpc555ChecksumProvider",
    "BoschSentinelSpec",
    "Mpc555ImageKind",
    "Mpc555ImageValidation",
    "bosch_mpc555_region_sums",
    "bosch_mpc555_sum16",
    "crc16_xmodem",
    "detect_mpc555_image_kind",
    "recalculate_mpc555_image",
    "validate_mpc555_image",
    "verify_mpc555_image_checksums",
]
