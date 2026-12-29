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
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from nulz_studio_sdk import (
    ChecksumDomainStatus,
    ChecksumError,
    ChecksumReport,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

MPC555_ROM_SIZE = 0x70000  # 448 KiB
MPC555_BOOT_END = 0x10000
MPC555_DESCRIPTOR_SIZE = 16
MPC555_SENTINEL_SIZE = 64
_DESCRIPTOR_PAD_EXPECTED = 0xFFFF
_ASCII_PRINTABLE_MIN = 0x20
_ASCII_PRINTABLE_MAX = 0x7E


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


def bosch_mpc555_sum16(image: bytes | bytearray, start: int, end_inclusive: int) -> int:
    """Compute KWP2000 ``SID 0x31 0x01`` 16-bit byte sum over ``[start, end_inclusive]``."""
    length = len(image)
    if start < 0 or end_inclusive < start or end_inclusive >= length:
        raise ChecksumError(
            f"sum16 span [0x{start:06X}, 0x{end_inclusive:06X}] out of bounds "
            f"for image of {length} bytes"
        )
    return sum(image[start : end_inclusive + 1]) & 0xFFFF


def bosch_mpc555_region_sums(image: bytes | bytearray) -> dict[str, int]:
    """Compute all canonical KWP2000 ``SID 0x31 0x01`` 16-bit sums for a 448 KiB TCM image."""
    if len(image) != MPC555_ROM_SIZE:
        raise ChecksumError(
            f"Bosch MPC555 TCM image size {len(image)} != expected {MPC555_ROM_SIZE} bytes"
        )
    return {
        key: bosch_mpc555_sum16(image, start, end_inclusive)
        for key, (start, end_inclusive) in MPC555_SUM16_SPANS.items()
    }


def _is_printable_ascii(raw: bytes) -> bool:
    return bool(raw) and all(_ASCII_PRINTABLE_MIN <= byte <= _ASCII_PRINTABLE_MAX for byte in raw)


def _check_descriptor_pair_link(raw: bytes, block: BoschBlockSpec) -> ChecksumDomainStatus:
    start_tag = raw[block.start_desc : block.start_desc + 8]
    end_tag = raw[block.end_desc : block.end_desc + 8]
    start_peer, start_pad = struct.unpack_from(">IH", raw, block.start_desc + 8)
    end_peer, end_pad = struct.unpack_from(">IH", raw, block.end_desc + 8)
    ref_ok = (
        block.ref_tag_addr is None or start_tag == raw[block.ref_tag_addr : block.ref_tag_addr + 8]
    )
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


def _check_descriptor_crc(raw: bytes, key: str, offset: int) -> ChecksumDomainStatus:
    stored = struct.unpack_from(">H", raw, offset + 14)[0]
    calculated = crc16_xmodem(raw[offset : offset + 14])
    return ChecksumDomainStatus(
        key=key,
        kind="crc16_xmodem",
        field=offset + 14,
        stored=stored,
        calculated=calculated,
    )


def _check_block_crc(raw: bytes, block: BoschBlockSpec) -> ChecksumDomainStatus:
    stored = struct.unpack_from(">H", raw, block.block_crc_field)[0]
    calculated = crc16_xmodem(raw[block.block_crc_start : block.block_crc_field])
    return ChecksumDomainStatus(
        key=f"{block.key}_block_crc",
        kind="block_crc16_xmodem",
        field=block.block_crc_field,
        stored=stored,
        calculated=calculated,
    )


def _check_sentinel(raw: bytes, spec: BoschSentinelSpec) -> ChecksumDomainStatus:
    chunk = raw[spec.start : spec.start + spec.size]
    matches = sum(1 for byte in chunk if byte == spec.fill_byte)
    return ChecksumDomainStatus(
        key=spec.key,
        kind="sentinel64",
        field=spec.start,
        stored=matches,
        calculated=spec.size,
    )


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

    domains: list[ChecksumDomainStatus] = [
        _check_sentinel(raw, spec) for spec in MPC555_COMMIT_SENTINELS
    ]
    for block in MPC555_BLOCKS:
        domains.append(_check_descriptor_pair_link(raw, block))
        domains.append(_check_descriptor_crc(raw, f"{block.key}_start", block.start_desc))
        domains.append(_check_descriptor_crc(raw, f"{block.key}_end", block.end_desc))
        domains.append(_check_block_crc(raw, block))

    return ChecksumReport(
        layout_key=layout_key,
        provider_id="bosch-mpc555",
        domains=tuple(domains),
    )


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

    def _validate_recalculate_preconditions(self, raw: bytes, layout_key: str) -> None:
        for spec in MPC555_COMMIT_SENTINELS:
            status = _check_sentinel(raw, spec)
            if not status.valid:
                raise ChecksumError(
                    f"{layout_key}: commit sentinel {spec.key} at 0x{spec.start:06X} is corrupted "
                    f"({status.stored}/{status.calculated} bytes match 0x{spec.fill_byte:02X})"
                )

        for block in MPC555_BLOCKS:
            link_status = _check_descriptor_pair_link(raw, block)
            if not link_status.valid:
                raise ChecksumError(
                    f"{layout_key}: block descriptor pair {block.key} "
                    f"(0x{block.start_desc:06X} <-> 0x{block.end_desc:06X}) failed tag/peer check"
                )
            if block.protected:
                self._require_protected_block_valid(raw, block, layout_key)

    def _require_protected_block_valid(
        self, raw: bytes, block: BoschBlockSpec, layout_key: str
    ) -> None:
        checks = (
            _check_descriptor_crc(raw, f"{block.key}_start", block.start_desc),
            _check_descriptor_crc(raw, f"{block.key}_end", block.end_desc),
            _check_block_crc(raw, block),
        )
        for check in checks:
            if not check.valid:
                raise ChecksumError(
                    f"{layout_key}: protected bootloader domain {check.key} is corrupted "
                    f"(stored=0x{check.stored:04X}, calculated=0x{check.calculated:04X})"
                )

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

        data = bytearray(image)
        self._validate_recalculate_preconditions(bytes(data), layout_key)

        # Strict order: descriptor CRCs first (end descriptor is inside the full-block CRC span),
        # then full-block CRCs for CBBB, COBB, and DAC. Protected BB is untouched.
        for block in MPC555_BLOCKS:
            if block.protected:
                continue
            for desc_off in (block.start_desc, block.end_desc):
                desc_crc = crc16_xmodem(memoryview(data)[desc_off : desc_off + 14])
                struct.pack_into(">H", data, desc_off + 14, desc_crc)
            block_crc = crc16_xmodem(
                memoryview(data)[block.block_crc_start : block.block_crc_field]
            )
            struct.pack_into(">H", data, block.block_crc_field, block_crc)

        result = bytes(data)
        report = self.verify(result, definition)
        if not report.valid:
            bad = ", ".join(f"{d.key}={d.stored:#x}/{d.calculated:#x}" for d in report.mismatches)
            raise ChecksumError(f"recalculated {report.layout_key} failed verification: {bad}")
        return result


__all__ = [
    "MPC555_BLOCKS",
    "MPC555_BOOT_END",
    "MPC555_COMMIT_SENTINELS",
    "MPC555_DESCRIPTOR_SIZE",
    "MPC555_ROM_SIZE",
    "MPC555_SENTINEL_SIZE",
    "MPC555_SUM16_SPANS",
    "BoschBlockSpec",
    "BoschMpc555ChecksumProvider",
    "BoschSentinelSpec",
    "bosch_mpc555_region_sums",
    "bosch_mpc555_sum16",
    "crc16_xmodem",
    "verify_mpc555_image_checksums",
]
