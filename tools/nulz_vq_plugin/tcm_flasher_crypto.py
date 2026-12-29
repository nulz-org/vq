"""Silicon-verified Bosch GS19 MPC555 K-Line crypto, SecurityAccess, baud, and thermal math.

All algorithms, polynomials, bit positions, clock divisors, and AD22100 thermal
curves match verified ``31000-JK04C`` (``BB020209`` / ``COBB0202``) firmware
disassembly (``defs/analysis/tcm/JK04C.flashing.md``):

- QSMCM SCI1 baud-rate divisor & strict ``+/-1.9%`` tolerance check
  (``0x000039A8`` / ``0x000201D8`` / ``0x00001FD0`` / ``0x00000CD4``),
  forbidding ``57600`` (``0x04``) and ``115200`` (``0x05``) and encoding
  4-byte custom 24-bit ``0x06 + u24be`` selectors (``62500`` / ``100000`` /
  ``125000`` bps).
- Bootloader ``SID 0x27 0x09/0x0A`` Level 1 LFSR (``0x000044F8`` / ``0x00004524``,
  poly ``0x42145091``, ``35 + extra`` shifts).
- Bootloader ``SID 0x27 0x01/0x02`` Level 2 16-poly LFSR (``0x00004604`` /
  ``0x00004664``, table ``0x00A57C..0x00A5CB``).
- Application ``SID 0x27 0x81/0x82`` diagnostic key derivation (``0x00026A40``).
- ``SID 0x34`` Feistel cipher (``fmt=0x02/0x03``, ``0x00006390``, key ``0xB443F44C``).
- QADC64-B ``AN50`` AD22100 PCB temperature curve and bootloader cutoffs
  (``0x00006FDC`` / ``0x00003AD8`` / ``0x00009DFC``).
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

# ---------------------------------------------------------------------------
# QSMCM SCI1 baud-rate validation and selector encoding (20 MHz XTAL -> 1 MHz SCI)
# ---------------------------------------------------------------------------

MPC555_SCI_BASE_CLOCK_HZ = 1_000_000  # f_sys = 32 MHz / 32
MPC555_SCI_MAX_BRR = 0x1FFF  # 13-bit SCC1R0[SCBR]
MPC555_BAUD_TOLERANCE_NUM = 19  # u16 @0x00F97C = 19 / 1000 (+/-1.9%)
MPC555_BAUD_TOLERANCE_DEN = 1_000
MPC555_BAUD_CUSTOM_24BIT_ID = 0x06
MPC555_FORBIDDEN_BAUD_IDS: frozenset[int] = frozenset({0x04, 0x05})
MPC555_FORBIDDEN_BAUDRATES: frozenset[int] = frozenset({57_600, 115_200})

# Valid 1-byte KWP2000 SID 0x10 baud IDs accepted by JK04C within +/-1.9%.
MPC555_BAUD_IDS: dict[int, int] = {
    9_600: 0x01,
    19_200: 0x02,
    38_400: 0x03,
    100_800: 0x7F,
    124_800: 0x87,
}

# Exact 0.00%-error 4-byte custom 24-bit selectors (0x06 + u24be).
MPC555_BAUD_SELECTORS: Mapping[int, bytes] = {
    9_600: b"\x01",
    19_200: b"\x02",
    38_400: b"\x03",
    62_500: b"\x06\x00\xf4\x24",
    100_000: b"\x06\x01\x86\xa0",
    100_800: b"\x7f",
    124_800: b"\x87",
    125_000: b"\x06\x01\xe8\x48",
}

MPC555_READ_BAUD_OPTIONS: tuple[tuple[str, int], ...] = (
    ("10 400 bps (default, safest)", 10_400),
    ("38 400 bps (standard fast, +0.16%)", 38_400),
    ("62 500 bps (exact custom 0x06, 0.00%)", 62_500),
    ("100 000 bps (exact custom 0x06, 0.00%)", 100_000),
    ("125 000 bps (max exact custom 0x06, 0.00%)", 125_000),
)

# ---------------------------------------------------------------------------
# Bootloader & Application SID 0x27 constants
# ---------------------------------------------------------------------------

SEC27_L1_SEED_SUB = 0x09
SEC27_L1_KEY_SUB = 0x0A
SEC27_L1_BASE_SHIFTS = 0x23  # 35 shifts (0x00F775)
SEC27_L1_POLY = 0x42145091  # 0x00F776..0x00F779

SEC27_L2_SEED_SUB = 0x01
SEC27_L2_KEY_SUB = 0x02
SEC27_L2_POLY_BITS: tuple[int, ...] = (0, 1, 2, 9)  # 0x00A57C
SEC27_L2_SHIFT_BITS: tuple[int, ...] = (0, 15, 9, 1, 11, 2, 5)  # 0x00A581
SEC27_L2_SHIFT_BIAS = 0x1F  # 31..158 shifts
SEC27_L2_POLYS: tuple[int, ...] = (  # 0x00A58C..0x00A5CB
    0x14FA3579,
    0x27CD3964,
    0x1777FE32,
    0x9931AF12,
    0x75DB3A49,
    0x19294CAA,
    0xFF18CD76,
    0x0788236D,
    0x5A6F7CBB,
    0x7A992254,
    0xADFD5414,
    0x343CFBCB,
    0xC2F51639,
    0x6A6D5813,
    0x3729FF68,
    0x22A2C751,
)

SEC27_APP_SEED_SUB = 0x81
SEC27_APP_KEY_SUB = 0x82
SEC27_APP_STATIC_SEED = 0x20010809
SEC27_APP_DELTA_EVEN = 0x14  # (0x18 + 0xFC) & 0xFF
SEC27_APP_DELTA_ODD = 0x1C  # (0x18 - 0xFC) & 0xFF

# ---------------------------------------------------------------------------
# SID 0x34 Feistel 0xB443F44C constants (0x00006390)
# ---------------------------------------------------------------------------

FEISTEL_GS19_KEY = 0xB443F44C
FEISTEL_GS19_KEY_HI = (FEISTEL_GS19_KEY >> 16) & 0xFFFF  # 0xB443
FEISTEL_GS19_KEY_LO = FEISTEL_GS19_KEY & 0xFFFF  # 0xF44C

# ---------------------------------------------------------------------------
# QADC64-B AN50 AD22100 thermal thresholds (0x00006FDC / 0x00003AD8 / 0x00009DFC)
# ---------------------------------------------------------------------------

AN50_NRC22_RAW_THRESHOLD = 0x028A  # 650 -> 3176.9 mV ~= +80.1 degC (10 85 NRC 0x22)
AN50_WDG_RAW_THRESHOLD = 0x039F  # 927 -> 4530.8 mV ~= +140.3 degC (QSPI WDG reset)
AN50_VALID_MIN_MV = 100  # 0x00060324 lower ADC validity window
AN50_VALID_MAX_MV = 4901  # 0x00060324 upper ADC validity window
AN50_SRAM_PCB_TEMP_C_P40 = 0x003FA174  # u8 (degC + 40)
AN50_SRAM_PCB_TEMP_MV = 0x003FA27E  # u16be (0..5000 mV)


# ---------------------------------------------------------------------------
# Baud-rate divisor & selector helpers
# ---------------------------------------------------------------------------


def mpc555_sci_brr(baudrate: int) -> tuple[int, int, float]:
    """Compute ``(SC1BR, actual_baud, relative_error)`` matching ``0x00001FD0``."""
    baud = int(baudrate)
    if baud <= 0:
        raise ValueError(f"MPC555 K-Line baudrate must be positive, got {baud}")
    sc1br = ((baud >> 1) + MPC555_SCI_BASE_CLOCK_HZ) // baud
    if sc1br < 1 or sc1br > MPC555_SCI_MAX_BRR:
        raise ValueError(
            f"MPC555 K-Line baudrate {baud} bps produces out-of-range SC1BR={sc1br} "
            f"(allowed 1..{MPC555_SCI_MAX_BRR})"
        )
    actual = MPC555_SCI_BASE_CLOCK_HZ // sc1br
    rel_error = (actual - baud) / baud
    return sc1br, actual, rel_error


def validate_mpc555_baudrate(baudrate: int) -> tuple[int, int, float]:
    """Validate ``baudrate`` against MPC555 ``+/-1.9%`` tolerance before sending ``SID 0x10``.

    Explicitly rejects ``57600`` (``+2.12%``) and ``115200`` (``-3.55%``), which
    the JK04C bootloader and application reject with ``NRC 0x31``.
    """
    baud = int(baudrate)
    sc1br, actual, rel_error = mpc555_sci_brr(baud)
    if baud > 0xFFFFFF:
        raise ValueError(f"MPC555 K-Line baudrate {baud} bps exceeds 24-bit custom limit")
    if (
        baud in MPC555_FORBIDDEN_BAUDRATES
        or abs(actual - baud) * MPC555_BAUD_TOLERANCE_DEN > baud * MPC555_BAUD_TOLERANCE_NUM
    ):
        pct = rel_error * 100.0
        raise ValueError(
            f"MPC555 K-Line baudrate {baud} bps is rejected by +/-1.9% BRR check "
            f"(SC1BR={sc1br}, actual={actual} bps, error={pct:+.2f}%); "
            "use 10400, 38400, 62500, 100000, or 125000 bps"
        )
    return sc1br, actual, rel_error


def encode_mpc555_baud_selector(
    baudrate: int,
    *,
    prefer_custom_24bit: bool = True,
) -> bytes:
    """Encode a validated baud rate into a 1-byte or 4-byte ``0x06 + u24be`` selector."""
    baud = int(baudrate)
    validate_mpc555_baudrate(baud)
    if prefer_custom_24bit and baud in MPC555_BAUD_SELECTORS:
        return MPC555_BAUD_SELECTORS[baud]
    if baud in MPC555_BAUD_IDS:
        return bytes((MPC555_BAUD_IDS[baud],))
    return bytes((MPC555_BAUD_CUSTOM_24BIT_ID,)) + baud.to_bytes(3, "big")


def decode_mpc555_baud_selector(selector: bytes) -> int:
    """Decode a 1-byte or 4-byte ``SID 0x10`` baud selector identically to ``0x000039A8``."""
    raw = bytes(selector)
    if len(raw) == 4 and raw[0] == MPC555_BAUD_CUSTOM_24BIT_ID:
        return (raw[1] << 16) | (raw[2] << 8) | raw[3]
    if len(raw) != 1:
        return 0
    bid = raw[0]
    fixed = {1: 9_600, 2: 19_200, 3: 38_400, 4: 57_600, 5: 115_200}
    if bid in fixed:
        return fixed[bid]
    if bid == MPC555_BAUD_CUSTOM_24BIT_ID:
        return 0
    return (1 << (bid >> 5)) * ((bid & 0x1F) + 0x20) * 200


# ---------------------------------------------------------------------------
# SecurityAccess (SID 0x27) key derivation algorithms
# ---------------------------------------------------------------------------


def _as_seed_u32(seed: bytes | bytearray | int) -> int:
    if isinstance(seed, int) and not isinstance(seed, bool):
        if not (0 <= seed <= 0xFFFFFFFF):
            raise ValueError(f"32-bit seed out of range: {seed:#x}")
        return seed
    raw = bytes(seed)
    if len(raw) != 4:
        raise ValueError(f"SID 0x27 seed must be 4 bytes, got {len(raw)} B")
    return struct.unpack(">I", raw)[0]


def _galois_lfsr32(seed_u32: int, shifts: int, poly: int) -> int:
    val = seed_u32 & 0xFFFFFFFF
    poly32 = poly & 0xFFFFFFFF
    for _ in range(shifts):
        shifted = (val << 1) & 0xFFFFFFFF
        val = (shifted ^ poly32) if (val & 0x80000000) else shifted
    return val


def _extract_msb_bits(value: int, positions: tuple[int, ...]) -> int:
    out = 0
    for pos in positions:
        out = (out << 1) | ((value >> pos) & 1)
    return out


def derive_key_27_level1(seed: bytes | bytearray | int, *, extra: int = 0) -> bytes:
    """Bootloader Level 1 ``SID 0x27 0x09/0x0A`` key (``0x00004524``, poly ``0x42145091``)."""
    seed_u32 = _as_seed_u32(seed)
    shifts = min(0xFF, SEC27_L1_BASE_SHIFTS + (int(extra) & 0xFF))
    key = _galois_lfsr32(seed_u32, shifts, SEC27_L1_POLY)
    return struct.pack(">I", key)


def sec27_level2_params(seed: bytes | bytearray | int) -> tuple[int, int]:
    """Return ``(poly_idx, shifts)`` extracted by Bootloader Level 2 ``0x00004664``."""
    seed_u32 = _as_seed_u32(seed)
    idx = _extract_msb_bits(seed_u32, SEC27_L2_POLY_BITS)
    shifts = (_extract_msb_bits(seed_u32, SEC27_L2_SHIFT_BITS) + SEC27_L2_SHIFT_BIAS) & 0xFF
    return idx, shifts


def derive_key_27_level2(seed: bytes | bytearray | int) -> bytes:
    """Bootloader Level 2 ``SID 0x27 0x01/0x02`` key (``0x00004664``, 16-poly table)."""
    seed_u32 = _as_seed_u32(seed)
    idx, shifts = sec27_level2_params(seed_u32)
    key = _galois_lfsr32(seed_u32, shifts, SEC27_L2_POLYS[idx])
    return struct.pack(">I", key)


def _rol8(val: int, bits: int) -> int:
    v = val & 0xFF
    return ((v << bits) | (v >> (8 - bits))) & 0xFF


def _ror8(val: int, bits: int) -> int:
    v = val & 0xFF
    return ((v >> bits) | (v << (8 - bits))) & 0xFF


def derive_key_27_app_diag(seed: bytes | bytearray | int) -> bytes:
    """Application ``SID 0x27 0x81/0x82`` key (``0x00026A40``; static seed ``0x20010809``)."""
    raw = struct.pack(">I", _as_seed_u32(seed))
    k0 = (_ror8((~raw[0]) & 0xFF, 3) + SEC27_APP_DELTA_EVEN) & 0xFF
    k1 = (_rol8((~raw[1]) & 0xFF, 3) + SEC27_APP_DELTA_ODD) & 0xFF
    k2 = (_ror8((~raw[2]) & 0xFF, 3) + SEC27_APP_DELTA_EVEN) & 0xFF
    k3 = (_rol8((~raw[3]) & 0xFF, 3) + SEC27_APP_DELTA_ODD) & 0xFF
    return bytes((k0, k1, k2, k3))


# ---------------------------------------------------------------------------
# SID 0x34 Feistel 0xB443F44C (fmt=0x02 / 0x03, 0x00006390)
# ---------------------------------------------------------------------------


def _rol16(val: int, bits: int) -> int:
    v = val & 0xFFFF
    return ((v << bits) | (v >> (16 - bits))) & 0xFFFF


def feistel_decrypt_word(word: int, *, key: int = FEISTEL_GS19_KEY) -> int:
    """Decrypt one big-endian 32-bit word matching ``0x00006390``."""
    key_hi = (key >> 16) & 0xFFFF
    key_lo = key & 0xFFFF
    hi = (word >> 16) & 0xFFFF
    lo = word & 0xFFFF
    s0 = (lo + key_lo) & 0xFFFF
    t1 = (s0 + _rol16(s0, 1) - 1) & 0xFFFF
    u1 = (hi ^ t1 ^ _rol16(t1, 4)) & 0xFFFF
    s1 = (u1 + key_hi) & 0xFFFF
    t2 = (s1 + _rol16(s1, 2) - 1) & 0xFFFF
    i2 = (lo ^ t2) & 0xFFFF
    return (i2 << 16) | u1


def feistel_encrypt_word(word: int, *, key: int = FEISTEL_GS19_KEY) -> int:
    """Encrypt one big-endian 32-bit word (exact inverse of ``0x00006390``)."""
    key_hi = (key >> 16) & 0xFFFF
    key_lo = key & 0xFFFF
    i2 = (word >> 16) & 0xFFFF
    u1 = word & 0xFFFF
    s1 = (u1 + key_hi) & 0xFFFF
    t2 = (s1 + _rol16(s1, 2) - 1) & 0xFFFF
    lo = (i2 ^ t2) & 0xFFFF
    s0 = (lo + key_lo) & 0xFFFF
    t1 = (s0 + _rol16(s0, 1) - 1) & 0xFFFF
    hi = (u1 ^ t1 ^ _rol16(t1, 4)) & 0xFFFF
    return (hi << 16) | lo


def feistel_encrypt_bytes(data: bytes | bytearray, *, key: int = FEISTEL_GS19_KEY) -> bytes:
    """Encrypt 4-byte-aligned payload bytes for ``SID 0x34`` ``fmt=0x02``/``0x03``."""
    raw = bytes(data)
    if len(raw) % 4 != 0:
        raise ValueError(
            f"Bosch GS19 Feistel payload length {len(raw)} must be a multiple of 4 bytes"
        )
    out = bytearray(len(raw))
    for off in range(0, len(raw), 4):
        word = struct.unpack_from(">I", raw, off)[0]
        struct.pack_into(">I", out, off, feistel_encrypt_word(word, key=key))
    return bytes(out)


def feistel_decrypt_bytes(data: bytes | bytearray, *, key: int = FEISTEL_GS19_KEY) -> bytes:
    """Decrypt 4-byte-aligned payload bytes matching ``0x000063F0``."""
    raw = bytes(data)
    if len(raw) % 4 != 0:
        raise ValueError(
            f"Bosch GS19 Feistel payload length {len(raw)} must be a multiple of 4 bytes"
        )
    out = bytearray(len(raw))
    for off in range(0, len(raw), 4):
        word = struct.unpack_from(">I", raw, off)[0]
        struct.pack_into(">I", out, off, feistel_decrypt_word(word, key=key))
    return bytes(out)


# ---------------------------------------------------------------------------
# QADC64-B AN50 AD22100 thermal conversion helpers
# ---------------------------------------------------------------------------


def an50_mv_to_celsius(millivolts: float) -> float:
    """Convert AD22100 ``AN50`` voltage in mV to degrees Celsius."""
    return (float(millivolts) - 1375.0) * 10.0 / 225.0


def an50_raw_to_celsius(raw_10bit: int) -> float:
    """Convert 10-bit QADC64-B ``AN50`` code (``0..1023``) to degrees Celsius."""
    mv = float(int(raw_10bit)) * 5000.0 / 1023.0
    return an50_mv_to_celsius(mv)


def celsius_to_an50_raw(temp_c: float) -> int:
    """Convert degrees Celsius to rounded 10-bit QADC64-B ``AN50`` code."""
    mv = 1375.0 + float(temp_c) * 22.5
    raw = round(mv * 1023.0 / 5000.0)
    return max(0, min(1023, raw))


__all__ = [
    "AN50_NRC22_RAW_THRESHOLD",
    "AN50_SRAM_PCB_TEMP_C_P40",
    "AN50_SRAM_PCB_TEMP_MV",
    "AN50_VALID_MAX_MV",
    "AN50_VALID_MIN_MV",
    "AN50_WDG_RAW_THRESHOLD",
    "FEISTEL_GS19_KEY",
    "FEISTEL_GS19_KEY_HI",
    "FEISTEL_GS19_KEY_LO",
    "MPC555_BAUD_CUSTOM_24BIT_ID",
    "MPC555_BAUD_IDS",
    "MPC555_BAUD_SELECTORS",
    "MPC555_BAUD_TOLERANCE_DEN",
    "MPC555_BAUD_TOLERANCE_NUM",
    "MPC555_FORBIDDEN_BAUDRATES",
    "MPC555_FORBIDDEN_BAUD_IDS",
    "MPC555_READ_BAUD_OPTIONS",
    "MPC555_SCI_BASE_CLOCK_HZ",
    "MPC555_SCI_MAX_BRR",
    "SEC27_APP_DELTA_EVEN",
    "SEC27_APP_DELTA_ODD",
    "SEC27_APP_KEY_SUB",
    "SEC27_APP_SEED_SUB",
    "SEC27_APP_STATIC_SEED",
    "SEC27_L1_BASE_SHIFTS",
    "SEC27_L1_KEY_SUB",
    "SEC27_L1_POLY",
    "SEC27_L1_SEED_SUB",
    "SEC27_L2_KEY_SUB",
    "SEC27_L2_POLYS",
    "SEC27_L2_POLY_BITS",
    "SEC27_L2_SEED_SUB",
    "SEC27_L2_SHIFT_BIAS",
    "SEC27_L2_SHIFT_BITS",
    "an50_mv_to_celsius",
    "an50_raw_to_celsius",
    "celsius_to_an50_raw",
    "decode_mpc555_baud_selector",
    "derive_key_27_app_diag",
    "derive_key_27_level1",
    "derive_key_27_level2",
    "encode_mpc555_baud_selector",
    "feistel_decrypt_bytes",
    "feistel_decrypt_word",
    "feistel_encrypt_bytes",
    "feistel_encrypt_word",
    "mpc555_sci_brr",
    "sec27_level2_params",
    "validate_mpc555_baudrate",
]
