"""RE5R05A Bosch MPC555 TCM K-Line wire codecs, batch packers, and diagnostic types."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from nulz_studio_sdk import DtcEntry, ProtocolError, decode_j2012_dtc

from .protocols_ncs import _clean_ascii
from .protocols_tcm_dids import (
    NISSAN_TCM_DIDS_BY_ID,
    TCM_NOMINAL_GEAR_RATIOS,
    TCM_SELECTOR_REVERSE,
    TcmDidSpec,
    TcmLidSpec,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

# MPC555 memory bounds enforced by 0x000147E8 (SID 0x2C / 0x23 / 0x3D).
TCM_MPC555_FLASH_WINDOW: tuple[int, int] = (0x000000, 0x06FFFF)
TCM_MPC555_SRAM_WINDOW: tuple[int, int] = (0x3F9800, 0x3FFFFF)

# Bosch SID 0x2C + SID 0x21 0xF0 dynamic LID limits (table @ 0x012244 / 0x01224C).
TCM_BOSCH_DYNAMIC_LID = 0xF0
TCM_BOSCH_DYNAMIC_MAX_SLICES = 20
TCM_BOSCH_DYNAMIC_MAX_BYTES = 62
TCM_BOSCH_DYNAMIC_MODE_MEM = 0x03
TCM_BOSCH_DYNAMIC_MODE_CLEAR = 0x04

# Nissan DDL2 SID 0xAC + SID 0x21 0x81..0x83 dynamic monitor list constants (0x00025DC4).
TCM_DDL2_MONITOR_LIDS: tuple[int, ...] = (0x81, 0x82, 0x83)
TCM_DDL2_MONITOR_CLEAR_LID = 0x81
TCM_DDL2_MONITOR_MAX_ENTRIES = 255
TCM_DDL2_MONITOR_MAX_BYTES = 62
TCM_DDL2_MONITOR_ENTRY_LID = 0x01
TCM_DDL2_MONITOR_ENTRY_DID = 0x02
TCM_DDL2_MONITOR_ENTRY_ADDR = 0x83


@dataclass(frozen=True)
class TcmDiagnosticCapabilities:
    """Live support-bitmap snapshot across ``SID 0x22`` (8 banks) and ``SID 0x21`` (5 banks)."""

    supported_dids: frozenset[int]
    supported_lids: frozenset[int]


@dataclass(frozen=True)
class TcmFreezeFrame:
    """Decoded RE5R05A TCM freeze-frame (``SID 0x12`` / ``0x1401..0x140A`` + ``0x1501``)."""

    dtc_code: str
    dtc_raw: int
    vehicle_speed_kmh: float
    input_speed_rpm: float
    engine_speed_rpm: float
    accel_pos_eighths: float
    gear_ratio: float
    atf_temp_1_c: float
    atf_temp_2_c: float
    tc_slip_rpm: float
    atf_pres_sw_raw: int
    atf_pres_sw_mask: int
    atf_pres_switches: Mapping[str, bool] = field(default_factory=dict)
    values: Mapping[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class TcmResetPreconditions:
    """Live ``31000-JK04C`` vehicle state governing hidden ``SID 0x14`` reset level selection."""

    selector_raw: int
    selector_label: str
    wot_pos: bool
    closed_throttle_pos: bool
    brake_sw: bool
    engine_speed_rpm: float
    vss_at_kmh: float
    vss_mtr_kmh: float
    vehicle_speed_kmh: float
    output_rev_rpm: float
    input_speed_rpm: float

    @property
    def in_reverse(self) -> bool:
        return self.selector_raw == TCM_SELECTOR_REVERSE

    @property
    def throttle_depressed(self) -> bool:
        return self.wot_pos or (not self.closed_throttle_pos)

    @property
    def is_koeo_stationary(self) -> bool:
        return (
            self.engine_speed_rpm == 0.0
            and self.vss_at_kmh == 0.0
            and self.vss_mtr_kmh == 0.0
            and self.vehicle_speed_kmh == 0.0
            and self.output_rev_rpm == 0.0
            and self.input_speed_rpm == 0.0
        )

    @property
    def effective_sid14_level(self) -> Literal[2, 11, 12]:
        """Exact level selected by ``0x00026200`` for this live vehicle state."""
        if self.in_reverse and self.throttle_depressed:
            return 12 if self.brake_sw else 11
        return 2

    def violations_for_reset_level(self, level: Literal[11, 12]) -> tuple[str, ...]:
        """Return unmet KOEO / selector / throttle / brake preconditions for Level 11 or 12."""
        issues: list[str] = []
        if self.engine_speed_rpm != 0.0:
            issues.append(f"engine must be OFF (KOEO, 0 RPM; got {self.engine_speed_rpm:.0f} RPM)")
        if (
            self.vss_at_kmh != 0.0
            or self.vss_mtr_kmh != 0.0
            or self.vehicle_speed_kmh != 0.0
            or self.output_rev_rpm != 0.0
            or self.input_speed_rpm != 0.0
        ):
            issues.append(
                "vehicle must be stationary (0 VSS / 0 shaft RPM; "
                f"got vss_at={self.vss_at_kmh:.0f}, vss_mtr={self.vss_mtr_kmh:.0f}, "
                f"vss={self.vehicle_speed_kmh:.0f}, out={self.output_rev_rpm:.0f}, "
                f"in={self.input_speed_rpm:.0f})"
            )
        if not self.in_reverse:
            issues.append(
                f"selector lever must be in R (0x8C); got {self.selector_label} "
                f"(0x{self.selector_raw:02X})"
            )
        if not self.throttle_depressed:
            issues.append("accelerator pedal must be depressed (W/O_THL_POS=1 or CLSD_THL_POS=0)")
        if level == 11 and self.brake_sw:
            issues.append(
                "brake pedal must be RELEASED (BRAKE_SW=0) for Level 11 adaptation reset "
                "(BRAKE_SW=1 would trigger Level 12 full factory init)"
            )
        if level == 12 and not self.brake_sw:
            issues.append(
                "brake pedal must be DEPRESSED (BRAKE_SW=1) for Level 12 full factory init "
                "(BRAKE_SW=0 would trigger Level 11 adaptation reset)"
            )
        return tuple(issues)


@dataclass(frozen=True)
class TcmResetResult:
    """Outcome of a verified Level 11 or Level 12 ``SID 0x14`` TCM NVM reset."""

    level: Literal[11, 12]
    preconditions: TcmResetPreconditions
    cleared_nvm_blocks: tuple[int, ...]
    message: str


def decode_tcm_ddl2_dtc_records(body: bytes) -> list[DtcEntry]:
    """Decode Nissan DDL2 ``SID 0xA2 0x00`` response body ``<count> [<hi> <lo> ...]``.

    Verified in ``0x00026014`` / ``0x00025400``: each fault is 2 big-endian bytes with
    no per-DTC status byte (length = ``count * 2 + 1``).
    """
    if not body:
        return []
    count = min(body[0], len(body[1:]) // 2)
    records = body[1:]
    out: list[DtcEntry] = []
    for idx in range(count):
        off = idx * 2
        raw16 = (records[off] << 8) | records[off + 1]
        if raw16 == 0:
            continue
        code = decode_j2012_dtc(raw16)
        if code is None:
            continue
        out.append(DtcEntry(code=code, raw_code=raw16, status="confirmed", status_byte=None))
    return out


def validate_tcm_memory_span(address: int, size: int) -> tuple[int, int]:
    """Validate an MPC555 memory span against ``0x000147E8`` Flash/SRAM bounds."""
    addr_i = int(address)
    size_i = int(size)
    if size_i <= 0 or size_i > TCM_BOSCH_DYNAMIC_MAX_BYTES:
        raise ProtocolError(
            f"TCM memory slice size {size_i} outside 1..{TCM_BOSCH_DYNAMIC_MAX_BYTES}"
        )
    end_i = addr_i + size_i - 1
    in_flash = TCM_MPC555_FLASH_WINDOW[0] <= addr_i and end_i <= TCM_MPC555_FLASH_WINDOW[1]
    in_sram = TCM_MPC555_SRAM_WINDOW[0] <= addr_i and end_i <= TCM_MPC555_SRAM_WINDOW[1]
    if not (in_flash or in_sram):
        raise ProtocolError(
            f"TCM memory span 0x{addr_i:06X}..0x{end_i:06X} outside allowed MPC555 "
            "Flash (0x000000..0x06FFFF) / SRAM (0x3F9800..0x3FFFFF) bounds"
        )
    return (addr_i, size_i)


def coalesce_tcm_ram_spans(
    spans: Sequence[tuple[int, int]],
) -> tuple[tuple[int, int], ...]:
    """Validate and coalesce contiguous ascending MPC555 spans for ``SID 0x2C``."""
    if not spans:
        raise ProtocolError("SID 0x2C requires at least one memory span")
    merged: list[tuple[int, int]] = []
    total = 0
    for raw_addr, raw_size in spans:
        addr, size = validate_tcm_memory_span(raw_addr, raw_size)
        total += size
        if total > TCM_BOSCH_DYNAMIC_MAX_BYTES:
            raise ProtocolError(
                f"SID 0x2C total byte count {total} exceeds {TCM_BOSCH_DYNAMIC_MAX_BYTES}"
            )
        if merged and merged[-1][0] + merged[-1][1] == addr:
            combined_size = merged[-1][1] + size
            validate_tcm_memory_span(merged[-1][0], combined_size)
            merged[-1] = (merged[-1][0], combined_size)
        else:
            merged.append((addr, size))
    if len(merged) > TCM_BOSCH_DYNAMIC_MAX_SLICES:
        raise ProtocolError(
            f"SID 0x2C slice count {len(merged)} exceeds {TCM_BOSCH_DYNAMIC_MAX_SLICES}"
        )
    return tuple(merged)


def build_tcm_0x2c_define_request(
    spans: Sequence[tuple[int, int]],
    *,
    lid: int = TCM_BOSCH_DYNAMIC_LID,
) -> bytes:
    """Build Bosch ``SID 0x2C`` mode-``0x03`` payload (without SID) using 3-byte addresses.

    Verified in ``0x0001EBD8`` / ``0x01224C`` / ``0x000143D8``:
    ``<lid> [03 <pos_1based> <size> <addr_hi> <addr_mid> <addr_lo>]...``
    (6 bytes per slice, max 20 slices, max 62 data bytes).
    """
    lid_b = int(lid) & 0xFF
    if lid_b != TCM_BOSCH_DYNAMIC_LID:
        raise ProtocolError(
            f"Bosch TCM SID 0x2C supports only LID 0x{TCM_BOSCH_DYNAMIC_LID:02X}, got 0x{lid_b:02X}"
        )
    if not spans:
        raise ProtocolError("SID 0x2C define requires at least one memory slice")
    if len(spans) > TCM_BOSCH_DYNAMIC_MAX_SLICES:
        raise ProtocolError(
            f"SID 0x2C slice count {len(spans)} exceeds {TCM_BOSCH_DYNAMIC_MAX_SLICES}"
        )
    req = bytearray((lid_b,))
    pos = 1
    total = 0
    for raw_addr, raw_size in spans:
        addr, size = validate_tcm_memory_span(raw_addr, raw_size)
        total += size
        if total > TCM_BOSCH_DYNAMIC_MAX_BYTES:
            raise ProtocolError(
                f"SID 0x2C total byte count {total} exceeds {TCM_BOSCH_DYNAMIC_MAX_BYTES}"
            )
        req.extend(
            (
                TCM_BOSCH_DYNAMIC_MODE_MEM,
                pos & 0xFF,
                size & 0xFF,
                (addr >> 16) & 0xFF,
                (addr >> 8) & 0xFF,
                addr & 0xFF,
            )
        )
        pos += size
    return bytes(req)


def build_tcm_0x2c_clear_request(*, lid: int = TCM_BOSCH_DYNAMIC_LID) -> bytes:
    """Build Bosch ``SID 0x2C`` clear payload ``<lid> 0x04`` (without SID)."""
    lid_b = int(lid) & 0xFF
    if lid_b != TCM_BOSCH_DYNAMIC_LID:
        raise ProtocolError(
            f"Bosch TCM SID 0x2C supports only LID 0x{TCM_BOSCH_DYNAMIC_LID:02X}, got 0x{lid_b:02X}"
        )
    return bytes((lid_b, TCM_BOSCH_DYNAMIC_MODE_CLEAR))


def _encode_0xac_entry(kind: str, ident: int) -> bytes:
    val = int(ident)
    if kind == "did":
        if not (0 <= val <= 0xFFFF):
            raise ProtocolError(f"SID 0xAC DID out of range: 0x{val:X}")
        return bytes((TCM_DDL2_MONITOR_ENTRY_DID, (val >> 8) & 0xFF, val & 0xFF))
    if kind == "lid":
        if not (0 <= val <= 0xFF):
            raise ProtocolError(f"SID 0xAC LID out of range: 0x{val:X}")
        return bytes((TCM_DDL2_MONITOR_ENTRY_LID, val & 0xFF))
    if kind == "addr":
        if not (0 <= val <= 0xFFFFFFFF):
            raise ProtocolError(f"SID 0xAC 32-bit address out of range: 0x{val:X}")
        return bytes((TCM_DDL2_MONITOR_ENTRY_ADDR,)) + struct.pack(">I", val)
    raise ProtocolError(f"unsupported SID 0xAC entry kind: {kind!r}")


def build_tcm_0xac_define_request(
    entries: Sequence[tuple[str, int]],
    *,
    lid: int = TCM_DDL2_MONITOR_CLEAR_LID,
) -> bytes:
    """Build Nissan DDL2 ``SID 0xAC`` monitor list payload (without SID)."""
    lid_b = int(lid) & 0xFF
    if lid_b not in TCM_DDL2_MONITOR_LIDS:
        raise ProtocolError(
            f"Nissan DDL2 SID 0xAC LID must be in (0x81, 0x82, 0x83), got 0x{lid_b:02X}"
        )
    if len(entries) > TCM_DDL2_MONITOR_MAX_ENTRIES:
        raise ProtocolError(
            f"Nissan DDL2 SID 0xAC entry count {len(entries)} exceeds "
            f"{TCM_DDL2_MONITOR_MAX_ENTRIES}"
        )
    req = bytearray((lid_b,))
    for kind, ident in entries:
        req.extend(_encode_0xac_entry(kind, ident))
    if len(req) > 254:
        raise ProtocolError(f"SID 0xAC request payload {len(req)} B exceeds KWP2000 254 B limit")
    return bytes(req)


def pack_0x2c_batches(
    unique_dids: Sequence[TcmDidSpec],
) -> tuple[tuple[tuple[tuple[int, int], ...], tuple[TcmDidSpec, ...]], ...]:
    """Partition unique DIDs into coalesced ``SID 0x2C`` batches (<=20 slices, <=62 B each)."""
    ordered = sorted(unique_dids, key=lambda sp: sp.ram_address)
    batches: list[tuple[tuple[tuple[int, int], ...], tuple[TcmDidSpec, ...]]] = []
    cur_specs: list[TcmDidSpec] = []
    for sp in ordered:
        trial_specs: list[TcmDidSpec] = [*cur_specs, sp]
        trial_spans = [(item.ram_address, item.length) for item in trial_specs]
        try:
            coalesce_tcm_ram_spans(trial_spans)
        except ProtocolError:
            if cur_specs:
                spans = coalesce_tcm_ram_spans(
                    [(item.ram_address, item.length) for item in cur_specs]
                )
                batches.append((spans, tuple(cur_specs)))
            cur_specs = [sp]
        else:
            cur_specs = trial_specs
    if cur_specs:
        spans = coalesce_tcm_ram_spans([(item.ram_address, item.length) for item in cur_specs])
        batches.append((spans, tuple(cur_specs)))
    return tuple(batches)


def pack_0xac_batches(
    unique_dids: Sequence[TcmDidSpec],
) -> tuple[tuple[TcmDidSpec, ...], ...]:
    """Partition unique DIDs into ``SID 0xAC`` + ``0x21 0x81`` batches (<=62 B response)."""
    batches: list[tuple[TcmDidSpec, ...]] = []
    cur: list[TcmDidSpec] = []
    cur_bytes = 0
    for sp in unique_dids:
        if cur and (cur_bytes + sp.wire_length > TCM_DDL2_MONITOR_MAX_BYTES or len(cur) >= 80):
            batches.append(tuple(cur))
            cur = [sp]
            cur_bytes = sp.wire_length
        else:
            cur.append(sp)
            cur_bytes += sp.wire_length
    if cur:
        batches.append(tuple(cur))
    return tuple(batches)


def unpack_0x2c_batch(
    raw: bytes,
    spans: Sequence[tuple[int, int]],
    specs: Sequence[TcmDidSpec],
) -> dict[int, bytes]:
    """Decode one ``SID 0x21 0xF0`` payload into ``{did: raw_bytes}``."""
    expected_len = sum(sz for _addr, sz in spans)
    if len(raw) < expected_len:
        raise ProtocolError(f"SID 0x21 0xF0 returned {len(raw)} B (expected {expected_len} B)")
    byte_by_addr: dict[int, int] = {}
    pos = 0
    for addr, sz in spans:
        for off in range(sz):
            byte_by_addr[addr + off] = raw[pos + off]
        pos += sz
    return {
        sp.did: bytes(byte_by_addr[sp.ram_address + i] for i in range(sp.length)) for sp in specs
    }


def unpack_0xac_batch(raw: bytes, specs: Sequence[TcmDidSpec]) -> dict[int, bytes]:
    """Decode one ``SID 0x21 0x81`` payload into ``{did: raw_bytes}``."""
    expected_len = sum(sp.wire_length for sp in specs)
    if len(raw) < expected_len:
        raise ProtocolError(f"SID 0x21 0x81 returned {len(raw)} B (expected {expected_len} B)")
    out: dict[int, bytes] = {}
    pos = 0
    for sp in specs:
        out[sp.did] = raw[pos : pos + sp.wire_length]
        pos += sp.wire_length
    return out


def resolve_ratio_reference(raw_by_did: Mapping[int, bytes]) -> float | None:
    """Resolve live reference gear ratio (``0x111C`` or gear ``0x130D``/``0x130B``)."""
    raw_111c = raw_by_did.get(0x111C)
    if raw_111c is not None and raw_111c:
        actual = NISSAN_TCM_DIDS_BY_ID[0x111C].decode(raw_111c)
        if actual > 0.1:
            return actual
    for gear_did in (0x130D, 0x130B):
        raw_gear = raw_by_did.get(gear_did)
        if raw_gear is not None and raw_gear:
            nom = TCM_NOMINAL_GEAR_RATIOS.get(raw_gear[0])
            if nom is not None:
                return nom
    return None


def _is_printable_ascii_payload(payload: bytes) -> bool:
    trimmed = payload.strip(b"\x00")
    return bool(trimmed) and all(0x20 <= b <= 0x7E for b in trimmed)


def format_sid1a_payload(sub: int, body: bytes, *, prefer_ascii: bool) -> tuple[str, bool]:
    """Decode one ``SID 0x1A`` response body into ``(formatted_text, is_ascii)``."""
    payload = body[1:] if (len(body) > 1 and body[0] == sub) else body
    if not payload:
        return ("", False)
    if sub == 0x9A and len(payload) == 1:
        return (str(payload[0]), False)
    if _is_printable_ascii_payload(payload):
        cleaned = _clean_ascii(payload)
        if cleaned and (prefer_ascii or len(cleaned) >= 4):
            return (cleaned, True)
    return (payload.hex(" ").upper(), False)


def _opt_int(options: Mapping[str, object], key: str, default: int) -> int:
    val = options.get(key, default)
    if isinstance(val, (int, float, str)) and not isinstance(val, bool):
        return int(val)
    return int(default)


def _opt_float(options: Mapping[str, object], key: str, default: float) -> float:
    val = options.get(key, default)
    if isinstance(val, (int, float, str)) and not isinstance(val, bool):
        return float(val)
    return float(default)


@dataclass(frozen=True)
class TcmSessionOptions:
    """Validated constructor options parsed for ``NissanTcmKlineProtocol.create_session``."""

    target_addr: int
    source_addr: int
    init_baudrate: int
    session_type: int
    fast_poll_mode: str
    dids: tuple[TcmDidSpec, ...]
    lids: tuple[TcmLidSpec, ...]
    timeout_s: float


def parse_tcm_session_options(options: Mapping[str, object]) -> TcmSessionOptions:
    """Extract typed ``NissanTcmKlineSession`` options from a generic provider mapping."""
    raw_dids = options.get("dids", ())
    dids: tuple[TcmDidSpec, ...] = (
        tuple(item for item in raw_dids if isinstance(item, TcmDidSpec))
        if isinstance(raw_dids, (tuple, list))
        else ()
    )
    raw_lids = options.get("lids", ())
    lids: tuple[TcmLidSpec, ...] = (
        tuple(item for item in raw_lids if isinstance(item, TcmLidSpec))
        if isinstance(raw_lids, (tuple, list))
        else ()
    )
    return TcmSessionOptions(
        target_addr=_opt_int(options, "target_addr", 0x18),
        source_addr=_opt_int(options, "source_addr", 0xF1),
        init_baudrate=_opt_int(options, "init_baudrate", 10_400),
        session_type=_opt_int(options, "session_type", 0x81),
        fast_poll_mode=str(options.get("fast_poll_mode", "auto")),
        dids=dids,
        lids=lids,
        timeout_s=_opt_float(options, "timeout_s", 1.5),
    )


__all__ = [
    "TCM_BOSCH_DYNAMIC_LID",
    "TCM_BOSCH_DYNAMIC_MAX_BYTES",
    "TCM_BOSCH_DYNAMIC_MAX_SLICES",
    "TCM_BOSCH_DYNAMIC_MODE_CLEAR",
    "TCM_BOSCH_DYNAMIC_MODE_MEM",
    "TCM_DDL2_MONITOR_CLEAR_LID",
    "TCM_DDL2_MONITOR_ENTRY_ADDR",
    "TCM_DDL2_MONITOR_ENTRY_DID",
    "TCM_DDL2_MONITOR_ENTRY_LID",
    "TCM_DDL2_MONITOR_LIDS",
    "TCM_DDL2_MONITOR_MAX_BYTES",
    "TCM_DDL2_MONITOR_MAX_ENTRIES",
    "TCM_MPC555_FLASH_WINDOW",
    "TCM_MPC555_SRAM_WINDOW",
    "TcmDiagnosticCapabilities",
    "TcmFreezeFrame",
    "TcmResetPreconditions",
    "TcmResetResult",
    "TcmSessionOptions",
    "build_tcm_0x2c_clear_request",
    "build_tcm_0x2c_define_request",
    "build_tcm_0xac_define_request",
    "coalesce_tcm_ram_spans",
    "decode_tcm_ddl2_dtc_records",
    "format_sid1a_payload",
    "pack_0x2c_batches",
    "pack_0xac_batches",
    "parse_tcm_session_options",
    "resolve_ratio_reference",
    "unpack_0x2c_batch",
    "unpack_0xac_batch",
    "validate_tcm_memory_span",
]
