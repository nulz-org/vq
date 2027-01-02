"""Dual K-Line and CAN service-0x22 discovery and divergence analysis.

Discovers both the K-Line (6-family `0x11..0x16`) and CAN (4-family
`0x11, 0x12, 0x13, 0x15`) ReadDataByIdentifier (`SID 0x22`) publishers,
pointer tables, literal-pool references, calibration support bitmaps, and
K-Line vs CAN divergences directly from Hitachi SH7058 and SH7059 ECM ROMs.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from romcore import rom_homology

if TYPE_CHECKING:
    from collections.abc import Sequence

BusName = Literal["kline", "can"]

_ECM_SIZES = frozenset({rom_homology.SH7058_SIZE, rom_homology.SH7059_SIZE})
_CODE_START = 0x020000
_CAL_START = 0x008200
_CAL_END = 0x020000
_KLINE_FAMILY_SPECS: tuple[tuple[int, int, int, tuple[int, ...], bool], ...] = (
    (0x11, 4, 1, (0x00, 0x20, 0x40, 0x60), False),
    (0x12, 4, 2, (0x00, 0x20, 0x40), False),
    (0x13, 8, 2, (0x00,), True),
    (0x14, 4, 1, (0x00, 0x20), False),
    (0x15, 8, 2, (0x00,), True),
    (0x16, 4, 1, (0x00, 0x20), True),
)
_CAN_FAMILY_SPECS: tuple[tuple[int, int, int, bool], ...] = (
    (0x11, 4, 1, True),
    (0x12, 4, 2, True),
    (0x13, 8, 2, True),
    (0x15, 8, 2, True),
)
_VVEL_DYNAMIC_DIDS = (0x1231, 0x1232, 0x1233)
_DEFAULT_CONDITIONAL_DIDS = (0x1401, 0x1402)


class InventoryError(ValueError):
    pass


@dataclass(frozen=True)
class Family:
    high_byte: int
    table_start: int
    table_end: int
    stride: int
    default_width: int
    sequential_width_lows: tuple[int, ...]
    bounded_in_publisher: bool
    table_sha256: str

    @property
    def record_count(self) -> int:
        size = self.table_end - self.table_start
        if size <= 0 or size % self.stride:
            raise InventoryError(f"family 0x{self.high_byte:02X} has an invalid table extent")
        return size // self.stride


@dataclass(frozen=True)
class Entry:
    did: int
    width: int
    record_address: int
    sources: tuple[int, ...]
    source_layout: str
    bounded_in_publisher: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "did": f"0x{self.did:04X}",
            "width": self.width,
            "record_address": f"0x{self.record_address:08X}",
            "source_0": f"0x{self.sources[0]:08X}" if self.sources else "",
            "source_1": f"0x{self.sources[1]:08X}" if len(self.sources) > 1 else "",
            "source_layout": self.source_layout,
            "bounded_in_publisher": self.bounded_in_publisher,
        }


@dataclass(frozen=True)
class BitmapRecord:
    did: int
    record_address: int
    bitmap_address: int
    mask: int

    def supports(self, did: int) -> bool | None:
        if (did >> 8) != (self.did >> 8):
            return None
        delta = (did & 0xFF) - (self.did & 0xFF)
        if not 1 <= delta <= 32:
            return None
        return bool(self.mask & (1 << (32 - delta)))

    def as_dict(self) -> dict[str, object]:
        return {
            "did": f"0x{self.did:04X}",
            "record_address": f"0x{self.record_address:08X}",
            "bitmap_address": f"0x{self.bitmap_address:08X}",
            "mask": f"0x{self.mask:08X}",
        }


@dataclass(frozen=True)
class DiscoveredBus:
    bus: BusName
    publisher_start: int
    publisher_end: int
    publisher_sha256: str
    families: tuple[Family, ...]
    table_refs: tuple[tuple[int, tuple[int, ...]], ...]
    bitmaps: tuple[BitmapRecord, ...]
    dynamic_dids: tuple[int, ...]
    conditional_dids: tuple[int, ...]
    entries: tuple[Entry, ...]

    @property
    def family_by_high(self) -> dict[int, Family]:
        return {family.high_byte: family for family in self.families}

    @property
    def table_refs_by_high(self) -> dict[int, tuple[int, ...]]:
        return dict(self.table_refs)

    @property
    def bitmap_by_did(self) -> dict[int, BitmapRecord]:
        return {bitmap.did: bitmap for bitmap in self.bitmaps}

    @property
    def entry_by_did(self) -> dict[int, Entry]:
        return {entry.did: entry for entry in self.entries}

    def is_bitmap_supported(self, did: int) -> bool | None:
        high, low = did >> 8, did & 0xFF
        if low == 0:
            return None
        bitmap = self.bitmap_by_did.get((high << 8) | (((low - 1) // 0x20) * 0x20))
        return None if bitmap is None else bitmap.supports(did)

    def as_dict(self) -> dict[str, object]:
        refs_by_high = self.table_refs_by_high
        return {
            "bus": self.bus,
            "publisher_start": f"0x{self.publisher_start:08X}",
            "publisher_end": f"0x{self.publisher_end:08X}",
            "publisher_sha256": self.publisher_sha256,
            "dynamic_dids": [f"0x{did:04X}" for did in self.dynamic_dids],
            "conditional_dids": [f"0x{did:04X}" for did in self.conditional_dids],
            "families": [
                {
                    "high_byte": f"0x{fam.high_byte:02X}",
                    "table_start": f"0x{fam.table_start:08X}",
                    "table_end": f"0x{fam.table_end:08X}",
                    "stride": fam.stride,
                    "record_count": fam.record_count,
                    "default_width": fam.default_width,
                    "sequential_width_lows": [f"0x{low:02X}" for low in fam.sequential_width_lows],
                    "bounded_in_publisher": fam.bounded_in_publisher,
                    "table_sha256": fam.table_sha256,
                    "refs": [f"0x{ref:08X}" for ref in refs_by_high.get(fam.high_byte, ())],
                }
                for fam in self.families
            ],
            "bitmaps": [bm.as_dict() for bm in self.bitmaps],
            "entry_count": len(self.entries),
        }


@dataclass(frozen=True)
class Divergence:
    did: int
    kind: Literal["source_mismatch", "layout_mismatch", "kline_only", "can_only", "bitmap_mismatch"]
    kline_record_address: int | None
    can_record_address: int | None
    kline_sources: tuple[int, ...]
    can_sources: tuple[int, ...]
    kline_source_layout: str | None
    can_source_layout: str | None
    kline_bitmap_supported: bool | None
    can_bitmap_supported: bool | None

    def as_dict(self) -> dict[str, object]:
        return {
            "did": f"0x{self.did:04X}",
            "kind": self.kind,
            "kline_record_address": (
                f"0x{self.kline_record_address:08X}"
                if self.kline_record_address is not None
                else ""
            ),
            "can_record_address": (
                f"0x{self.can_record_address:08X}" if self.can_record_address is not None else ""
            ),
            "kline_sources": [f"0x{src:08X}" for src in self.kline_sources],
            "can_sources": [f"0x{src:08X}" for src in self.can_sources],
            "kline_source_layout": self.kline_source_layout or "",
            "can_source_layout": self.can_source_layout or "",
            "kline_bitmap_supported": self.kline_bitmap_supported,
            "can_bitmap_supported": self.can_bitmap_supported,
        }


@dataclass(frozen=True)
class DualInventory:
    rom: str
    layout_id: str | None
    mcu: str
    size: int
    sha256: str
    kline: DiscoveredBus
    can: DiscoveredBus
    source_divergences: tuple[Divergence, ...]
    presence_divergences: tuple[Divergence, ...]
    bitmap_divergences: tuple[Divergence, ...]

    def as_dict(self, *, include_entries: bool = True) -> dict[str, object]:
        kline_dict = self.kline.as_dict()
        can_dict = self.can.as_dict()
        if include_entries:
            kline_dict["entries"] = [entry.as_dict() for entry in self.kline.entries]
            can_dict["entries"] = [entry.as_dict() for entry in self.can.entries]
        return {
            "rom": self.rom,
            "layout_id": self.layout_id,
            "mcu": self.mcu,
            "size": self.size,
            "sha256": self.sha256,
            "kline": kline_dict,
            "can": can_dict,
            "source_divergences": [div.as_dict() for div in self.source_divergences],
            "presence_divergences": [div.as_dict() for div in self.presence_divergences],
            "bitmap_divergences": [div.as_dict() for div in self.bitmap_divergences],
        }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def kline_families(extents: tuple[tuple[int, int, str], ...]) -> tuple[Family, ...]:
    return tuple(
        Family(high, start, end, stride, width, lows, bounded, digest)
        for (high, stride, width, lows, bounded), (start, end, digest) in zip(
            _KLINE_FAMILY_SPECS, extents, strict=True
        )
    )


def _words(data: bytes, address: int, count: int) -> tuple[int, ...]:
    return tuple(int(word) for word in struct.unpack_from(">" + "I" * count, data, address))


def _record_entry(
    family: Family,
    low_byte: int,
    data: bytes,
    *,
    dynamic_dids: tuple[int, ...] = (0x120B,),
    conditional_dids: tuple[int, ...] = (),
) -> Entry | None:
    record_address = family.table_start + low_byte * family.stride
    pointers = _words(data, record_address, family.stride // 4)
    did = family.high_byte << 8 | low_byte

    if did in dynamic_dids:
        if pointers[0] != 0xFFFFFFFF:
            raise InventoryError(f"DID 0x{did:04X} no longer has its sentinel slot")
        return Entry(did, 2, record_address, (), "dynamic", family.bounded_in_publisher)

    if pointers[0] == 0xFFFFFFFF:
        return None
    if low_byte in family.sequential_width_lows:
        return Entry(
            did, 4, record_address, (pointers[0],), "sequential", family.bounded_in_publisher
        )
    if family.default_width == 1:
        source_layout = "conditional" if did in conditional_dids else "single"
        return Entry(
            did, 1, record_address, (pointers[0],), source_layout, family.bounded_in_publisher
        )
    if len(pointers) == 1:
        return Entry(
            did, 2, record_address, (pointers[0],), "sequential", family.bounded_in_publisher
        )
    if pointers[1] == 0xFFFFFFFF:
        raise InventoryError(f"DID 0x{did:04X} has no second byte source")
    return Entry(did, 2, record_address, pointers[:2], "paired", family.bounded_in_publisher)


def entries_for_families(
    data: bytes,
    families: tuple[Family, ...],
    *,
    dynamic_dids: tuple[int, ...] = (0x120B,),
    conditional_dids: tuple[int, ...] = (),
) -> tuple[Entry, ...]:
    return tuple(
        entry
        for family in families
        for low_byte in range(family.record_count)
        if (
            entry := _record_entry(
                family,
                low_byte,
                data,
                dynamic_dids=dynamic_dids,
                conditional_dids=conditional_dids,
            )
        )
        is not None
    )


def _find_u32_aligned(data: bytes, value: int) -> tuple[int, ...]:
    needle = struct.pack(">I", value)
    found: list[int] = []
    pos = 0
    while (idx := data.find(needle, pos)) != -1:
        if idx % 4 == 0:
            found.append(idx)
        pos = idx + 1
    return tuple(found)


def _find_pool_loaders(data: bytes, pool_addr: int) -> tuple[int, ...]:
    lo = max(0, pool_addr - 0x410)
    return tuple(
        pc
        for pc in range(lo, pool_addr, 2)
        if ((word := struct.unpack_from(">H", data, pc)[0]) & 0xF000) == 0xD000
        and ((pc + 4) & ~3) + (word & 0xFF) * 4 == pool_addr
    )


def _find_mov_l_values(data: bytes, start: int, end: int) -> tuple[int, ...]:
    values: set[int] = set()
    for pc in range(start, min(end, len(data) - 1), 2):
        word = struct.unpack_from(">H", data, pc)[0]
        if (word & 0xF000) == 0xD000:
            pool = ((pc + 4) & ~3) + (word & 0xFF) * 4
            if pool + 4 <= len(data):
                values.add(struct.unpack_from(">I", data, pool)[0])
    return tuple(sorted(values))


def _is_pointer_table_candidate(data: bytes, addr: int) -> bool:
    if addr % 4 != 0 or not (_CODE_START <= addr < len(data) - 0x40):
        return False
    p0 = struct.unpack_from(">I", data, addr)[0]
    if not (_CAL_START <= p0 < _CAL_END):
        return False
    ram_hits = 0
    for index in range(1, 16):
        word = struct.unpack_from(">I", data, addr + index * 4)[0]
        if word >= 0xFFFE0000:
            if word != 0xFFFFFFFF:
                ram_hits += 1
        elif not (0x008000 <= word < 0x040000):
            return False
    return ram_hits >= 1


def _has_aligned_opcode(window: bytes, opcode: bytes) -> bool:
    pos = 0
    while (idx := window.find(opcode, pos)) != -1:
        if idx % 2 == 0:
            return True
        pos = idx + 1
    return False


def _classify_dispatch_candidate(
    data: bytes, idx: int
) -> tuple[BusName, int, int, tuple[int, ...]] | None:
    try:
        fn_start = _scan_function_start(data, idx)
        fn_end = _scan_function_end(data, idx + 2)
    except InventoryError:
        return None
    if fn_end - fn_start > 0x1000:
        return None
    window = data[idx:fn_end]
    if not all(_has_aligned_opcode(window, op) for op in (b"\x88\x12", b"\x88\x13", b"\x88\x15")):
        return None
    has_14 = _has_aligned_opcode(window, b"\x88\x14")
    has_16 = _has_aligned_opcode(window, b"\x88\x16")
    candidates = tuple(
        addr
        for addr in _find_mov_l_values(data, idx, fn_end)
        if _is_pointer_table_candidate(data, addr)
    )
    if has_14 and has_16 and len(candidates) >= 6:
        return ("kline", fn_start, fn_end, candidates[:6])
    if not has_14 and len(candidates) >= 4:
        return ("can", fn_start, fn_end, candidates[:4])
    return None


def _discover_bus_dispatches(
    data: bytes,
) -> tuple[tuple[int, int, tuple[int, ...]], tuple[int, int, tuple[int, ...]]]:
    kline: tuple[int, int, tuple[int, ...]] | None = None
    can: tuple[int, int, tuple[int, ...]] | None = None
    pos, limit = _CODE_START, len(data) - 2
    while pos < limit and (kline is None or can is None):
        idx = data.find(b"\x88\x11", pos)
        if idx == -1:
            break
        if idx % 2 != 0:
            pos = idx + 1
            continue
        pos = idx + 2
        found = _classify_dispatch_candidate(data, idx)
        if found is None:
            continue
        bus, fn_start, fn_end, tables = found
        if bus == "kline" and kline is None:
            kline = (fn_start, fn_end, tables)
        elif bus == "can" and can is None:
            can = (fn_start, fn_end, tables)
    if kline is None:
        raise InventoryError("could not discover K-Line service-0x22 pointer tables")
    if can is None:
        raise InventoryError("could not discover CAN service-0x22 pointer tables")
    return kline, can


def _scan_function_start(data: bytes, pc: int) -> int:
    cur = pc
    while cur >= 2:
        if struct.unpack_from(">H", data, cur)[0] == 0x4F22:
            while cur >= 2 and (struct.unpack_from(">H", data, cur - 2)[0] & 0xFF0F) == 0x2F06:
                cur -= 2
            return cur
        cur -= 2
    raise InventoryError(f"could not locate function prologue before 0x{pc:08X}")


def _scan_function_end(data: bytes, start_after: int) -> int:
    cur, limit = start_after, len(data) - 2
    while cur < limit:
        if struct.unpack_from(">H", data, cur)[0] == 0x4F22:
            end = cur
            while (
                end >= start_after
                and (struct.unpack_from(">H", data, end - 2)[0] & 0xFF0F) == 0x2F06
            ):
                end -= 2
            return end
        cur += 2
    raise InventoryError(f"could not locate next function prologue after 0x{start_after:08X}")


def _extract_can_record_count(data: bytes, pub_end: int, load_pc: int) -> int:
    limit = min(pub_end - 2, load_pc + 0x30)
    for pc in range(load_pc, limit, 2):
        if struct.unpack_from(">H", data, pc)[0] != 0x88FF:
            continue
        for pc2 in range(pc + 2, min(pub_end - 2, pc + 16), 2):
            word = struct.unpack_from(">H", data, pc2)[0]
            if (word & 0xF000) == 0xE000:
                reg, imm = (word >> 8) & 0xF, word & 0xFF
                extu_op = 0x600C | (reg << 8) | (reg << 4)
                has_extu = any(
                    struct.unpack_from(">H", data, pc3)[0] == extu_op
                    for pc3 in range(pc2 + 2, min(pub_end - 2, pc2 + 12), 2)
                )
                bound = imm if has_extu else (imm - 256 if imm >= 128 else imm)
                if bound >= 0:
                    return bound + 1
                break
    raise InventoryError(f"could not extract CAN index bound near 0x{load_pc:08X}")


def _branch_tested_bitmap_lows(data: bytes, start: int, end: int) -> frozenset[int]:
    found = {0x00}
    for pc in range(start, end - 1, 2):
        word = struct.unpack_from(">H", data, pc)[0]
        if (word & 0xFF00) == 0x8800 and (word & 0xFF) in (0x20, 0x40, 0x60):
            found.add(word & 0xFF)
        elif (word & 0xF000) == 0xE000 and (word & 0xFF) in (0x80, 0xA0):
            reg, imm = (word >> 8) & 0xF, word & 0xFF
            extu_op = 0x600C | (reg << 8) | (reg << 4)
            has_extu = any(
                struct.unpack_from(">H", data, pc2)[0] == extu_op
                for pc2 in range(pc + 2, min(end - 1, pc + 12), 2)
            )
            has_cmpeq = any(
                ((op := struct.unpack_from(">H", data, pc2)[0]) & 0xF00F) == 0x3000
                and (((op >> 4) & 0xF) == reg or ((op >> 8) & 0xF) == reg)
                for pc2 in range(pc + 2, min(end - 1, pc + 16), 2)
            )
            if has_extu and has_cmpeq:
                found.add(imm)
    return frozenset(found)


def _sequential_bitmap_lows(
    data: bytes,
    table_start: int,
    table_end: int,
    stride: int,
    tested_lows: frozenset[int],
) -> tuple[int, ...]:
    count = (table_end - table_start) // stride
    return tuple(
        low
        for low in range(0, count, 0x20)
        if low in tested_lows
        and _CAL_START <= struct.unpack_from(">I", data, table_start + low * stride)[0] < _CAL_END
    )


def _extract_bitmaps(data: bytes, families: tuple[Family, ...]) -> tuple[BitmapRecord, ...]:
    return tuple(
        BitmapRecord(
            (family.high_byte << 8) | low,
            rec_addr := family.table_start + low * family.stride,
            bm_addr := struct.unpack_from(">I", data, rec_addr)[0],
            struct.unpack_from(">I", data, bm_addr)[0],
        )
        for family in families
        for low in family.sequential_width_lows
    )


def _can_extents(
    data: bytes,
    pub_end: int,
    table_starts: tuple[int, ...],
    load_pcs: Sequence[int],
) -> tuple[tuple[int, int], ...]:
    extents: list[tuple[int, int]] = []
    for index, ((high_byte, stride, _, _), start, lpc) in enumerate(
        zip(_CAN_FAMILY_SPECS, table_starts, load_pcs, strict=True)
    ):
        count = _extract_can_record_count(data, pub_end, lpc)
        end = start + count * stride
        if index + 1 < len(table_starts) and end > table_starts[index + 1]:
            nxt = table_starts[index + 1]
            raise InventoryError(
                f"CAN 0x{high_byte:02X} bound {count} overflows next table 0x{nxt:08X}"
            )
        extents.append((start, end))
    return tuple(extents)


def _build_discovered_bus(
    data: bytes,
    bus: BusName,
    pub_start: int,
    pub_end: int,
    table_starts: tuple[int, ...],
) -> DiscoveredBus:
    if bus == "kline":
        specs: tuple[tuple[int, int, int, bool], ...] = tuple(
            (hi, stride, width, bounded) for hi, stride, width, _, bounded in _KLINE_FAMILY_SPECS
        )
    else:
        specs = _CAN_FAMILY_SPECS

    refs_list: list[tuple[int, tuple[int, ...]]] = []
    load_pcs: list[int] = []
    for (high_byte, _, _, _), t_start in zip(specs, table_starts, strict=True):
        refs = _find_u32_aligned(data, t_start)
        in_pub = [ref for ref in refs if pub_start <= ref < pub_end]
        if not in_pub:
            raise InventoryError(
                f"{bus}: no in-publisher literal for 0x{high_byte:02X} table 0x{t_start:08X}"
            )
        loaders = [pc for pc in _find_pool_loaders(data, in_pub[0]) if pub_start <= pc < pub_end]
        if not loaders:
            raise InventoryError(f"{bus}: no mov.l loader found for literal 0x{in_pub[0]:08X}")
        refs_list.append((high_byte, refs))
        load_pcs.append(min(loaders))

    ordered = sorted((lpc, idx) for idx, lpc in enumerate(load_pcs))
    branch_spans = {
        fam_idx: (lpc, ordered[pos + 1][0] if pos + 1 < len(ordered) else pub_end)
        for pos, (lpc, fam_idx) in enumerate(ordered)
    }

    if bus == "kline":
        extents: tuple[tuple[int, int], ...] = (
            (table_starts[0], table_starts[1]),
            (table_starts[1], table_starts[2]),
            (table_starts[2], table_starts[3]),
            (table_starts[3], table_starts[4]),
            (table_starts[4], table_starts[5] - 4),
            (table_starts[5], table_starts[5] + 64 * 4),
        )
    else:
        extents = _can_extents(data, pub_end, table_starts, load_pcs)

    families = tuple(
        Family(
            high_byte,
            start,
            end,
            stride,
            width,
            _sequential_bitmap_lows(
                data, start, end, stride, _branch_tested_bitmap_lows(data, *branch_spans[idx])
            ),
            bounded,
            sha256_bytes(data[start:end]),
        )
        for idx, ((high_byte, stride, width, bounded), (start, end)) in enumerate(
            zip(specs, extents, strict=True)
        )
    )
    pub_bytes = data[pub_start:pub_end]
    dynamic_dids: tuple[int, ...] = (0x120B,)
    if bus == "can" and all(
        _has_aligned_opcode(pub_bytes, op) for op in (b"\x88\x31", b"\x88\x32", b"\x88\x33")
    ):
        dynamic_dids = (0x120B, *_VVEL_DYNAMIC_DIDS)
    conditional_dids = _DEFAULT_CONDITIONAL_DIDS if bus == "kline" else ()
    return DiscoveredBus(
        bus=bus,
        publisher_start=pub_start,
        publisher_end=pub_end,
        publisher_sha256=sha256_bytes(pub_bytes),
        families=families,
        table_refs=tuple(refs_list),
        bitmaps=_extract_bitmaps(data, families),
        dynamic_dids=dynamic_dids,
        conditional_dids=conditional_dids,
        entries=entries_for_families(
            data, families, dynamic_dids=dynamic_dids, conditional_dids=conditional_dids
        ),
    )


def _compare_buses(
    kline: DiscoveredBus,
    can: DiscoveredBus,
) -> tuple[tuple[Divergence, ...], tuple[Divergence, ...], tuple[Divergence, ...]]:
    k_entries, c_entries = kline.entry_by_did, can.entry_by_did
    bm_dids = set(kline.bitmap_by_did) | set(can.bitmap_by_did)
    source_divs: list[Divergence] = []
    presence_divs: list[Divergence] = []
    bitmap_divs: list[Divergence] = []

    for did in sorted(set(k_entries) | set(c_entries)):
        if did in bm_dids:
            continue
        ke, ce = k_entries.get(did), c_entries.get(did)
        k_sup, c_sup = kline.is_bitmap_supported(did), can.is_bitmap_supported(did)
        if ke is None and ce is not None:
            presence_divs.append(
                Divergence(
                    did,
                    "can_only",
                    None,
                    ce.record_address,
                    (),
                    ce.sources,
                    None,
                    ce.source_layout,
                    k_sup,
                    c_sup,
                )
            )
            continue
        if ce is None and ke is not None:
            presence_divs.append(
                Divergence(
                    did,
                    "kline_only",
                    ke.record_address,
                    None,
                    ke.sources,
                    (),
                    ke.source_layout,
                    None,
                    k_sup,
                    c_sup,
                )
            )
            continue
        if ke is None or ce is None:
            continue
        if ke.sources != ce.sources:
            source_divs.append(
                Divergence(
                    did,
                    "source_mismatch",
                    ke.record_address,
                    ce.record_address,
                    ke.sources,
                    ce.sources,
                    ke.source_layout,
                    ce.source_layout,
                    k_sup,
                    c_sup,
                )
            )
        elif ke.width != ce.width or ke.source_layout != ce.source_layout:
            source_divs.append(
                Divergence(
                    did,
                    "layout_mismatch",
                    ke.record_address,
                    ce.record_address,
                    ke.sources,
                    ce.sources,
                    ke.source_layout,
                    ce.source_layout,
                    k_sup,
                    c_sup,
                )
            )
        if k_sup is not None and c_sup is not None and k_sup != c_sup:
            bitmap_divs.append(
                Divergence(
                    did,
                    "bitmap_mismatch",
                    ke.record_address,
                    ce.record_address,
                    ke.sources,
                    ce.sources,
                    ke.source_layout,
                    ce.source_layout,
                    k_sup,
                    c_sup,
                )
            )
    return tuple(source_divs), tuple(presence_divs), tuple(bitmap_divs)


def discover_dual_inventory(
    data: bytes,
    *,
    rom: str = "<memory>",
    layout_id: str | None = None,
) -> DualInventory:
    """Discover both K-Line and CAN SID 0x22 publishers, tables, bitmaps, and divergences."""
    if len(data) not in _ECM_SIZES:
        raise InventoryError(f"{rom}: unsupported ECM ROM size 0x{len(data):X}")
    mcu = "SH7058" if len(data) == rom_homology.SH7058_SIZE else "SH7059"
    (k_start, k_end, k_starts), (c_start, c_end, c_starts) = _discover_bus_dispatches(data)
    kline = _build_discovered_bus(data, "kline", k_start, k_end, k_starts)
    can = _build_discovered_bus(data, "can", c_start, c_end, c_starts)
    source_divs, presence_divs, bitmap_divs = _compare_buses(kline, can)
    return DualInventory(
        rom=rom,
        layout_id=layout_id,
        mcu=mcu,
        size=len(data),
        sha256=sha256_bytes(data),
        kline=kline,
        can=can,
        source_divergences=source_divs,
        presence_divergences=presence_divs,
        bitmap_divergences=bitmap_divs,
    )
