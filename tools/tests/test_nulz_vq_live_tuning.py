"""Tests for 1ME3B Live Tuning ROM definitions and nulz.vq plugin multi-ROM support."""

from __future__ import annotations

import json
import struct
import types
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import nulz_studio_sdk as sdk
import pytest
from romcore import rom_defs_pack

if TYPE_CHECKING:
    from collections.abc import Mapping

from patches.live_tuning import live_tuning as lt_patch
from tools.nulz_vq_plugin import data_pack as plugin_dp
from tools.nulz_vq_plugin import live_tuning as plugin_lt
from tools.nulz_vq_plugin import live_tuning_types as plugin_lt_types
from tools.nulz_vq_plugin import rom_overlays
from tools.protocols import live_tuning_protocol as ltp
from tools.rom_builder import AddressInterval, SectionEntry, VqBuildHeader, encode_vqbh, vqbh

ROOT = Path(__file__).resolve().parents[2]
ROM_DEFS_PATH = ROOT / "defs" / "rom-defs"


# ---------------------------------------------------------------------------
# Lightweight RomSession test harness
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _FakeByteChange:
    offset: int
    before: bytes
    after: bytes


@dataclass(frozen=True)
class _FakeTransaction:
    changes: tuple[_FakeByteChange, ...]


@dataclass(frozen=True)
class _FakeTableDef:
    id: str
    name: str
    address: int
    byte_length: int
    element_width: int
    live_tuning: object
    mirrors: tuple[int, ...] = ()
    bit_mask: int | None = None
    endian: str = "big"
    x_axis: object = None
    y_axis: object = None
    switch_regions: tuple[tuple[int, int], ...] = ()
    bitwise_regions: tuple[tuple[int, int], ...] = ()
    bitwise_address_masks: tuple[tuple[int, int], ...] = ()

    @property
    def is_multi_segment_switch(self) -> bool:
        return bool(self.switch_regions)

    @property
    def is_multi_address_bitwise(self) -> bool:
        return len(self.bitwise_regions) > 1

    @property
    def all_addresses(self) -> tuple[int, ...]:
        return (self.address, *self.mirrors)


@dataclass(frozen=True)
class _FakeAxisDef:
    kind: str
    name: str
    address: int
    byte_length: int
    element_width: int
    live_tuning: object
    mirrors: tuple[int, ...] = ()

    @property
    def all_addresses(self) -> tuple[int, ...]:
        return (self.address, *self.mirrors)


@dataclass
class _FakeRomDef:
    rom_id: object
    live_tuning: object
    tables: list[_FakeTableDef]

    def table_by_id(self, table_id: str) -> _FakeTableDef | None:
        for tbl in self.tables:
            if tbl.id == table_id:
                return tbl
        return None


class _FakeRomSession:
    def __init__(self, definition: _FakeRomDef, image: bytes) -> None:
        self.definition = definition
        self.stock_bytes = bytes(image)
        self.working = bytearray(image)
        self._listeners: list[Any] = []

    def add_transaction_listener(self, listener) -> None:
        if listener not in self._listeners:
            self._listeners.append(listener)

    def remove_transaction_listener(self, listener) -> None:
        if listener in self._listeners:
            self._listeners.remove(listener)

    def checksum_offsets(self) -> frozenset[int]:
        return frozenset()

    def table(self, table_id: str) -> _FakeTableDef:
        found = self.definition.table_by_id(table_id)
        assert found is not None
        return found

    def write(self, offset: int, data: bytes) -> None:
        self.write_multi([(offset, data)])

    def write_multi(self, writes: list[tuple[int, bytes]], *, kind: str = "edit") -> None:
        changes = []
        for offset, data in writes:
            prev = bytes(self.working[offset : offset + len(data)])
            self.working[offset : offset + len(data)] = data
            if kind == "undo":
                changes.append(_FakeByteChange(offset, bytes(data), prev))
            else:
                changes.append(_FakeByteChange(offset, prev, bytes(data)))
        tx = _FakeTransaction(tuple(changes))
        for listener in tuple(self._listeners):
            listener(tx, kind)


class _ModelTransport:
    """In-memory LiveTuningTransportProvider backed by ``LiveTuningModel``."""

    def __init__(self, model: lt_patch.LiveTuningModel) -> None:
        self.model = model
        self.frames_sent = 0

    def _send(self, frame: bytes):
        self.frames_sent += 1
        resp = self.model.handle_frame(frame)
        op, status, data4, crc_ok = ltp.decode_response(resp)
        assert crc_ok
        return op, ltp.Status(status), data4

    def hello(self, page: int):
        _, status, data4 = self._send(ltp.build_hello(page))
        assert status == ltp.Status.OK
        if page == 0:
            return ltp.parse_hello_page0(data4)
        if page == 1:
            return ltp.parse_hello_page1(data4)
        return ltp.parse_hello_page2(data4)

    def unlock(self, key: int, mode: int = ltp.UNLOCK_MODE_UNLOCK) -> int:
        _, status, _ = self._send(ltp.build_unlock(key, mode))
        return int(status)

    def revert_all(self) -> int:
        _, status, _ = self._send(ltp.build_revert_all())
        return int(status)

    def map_slot(
        self,
        slot: int,
        rom_addr: int,
        pool_off: int,
        length: int,
        flags: int,
        initial_bytes: bytes | None = None,
    ) -> int:
        assert initial_bytes is None
        _, st, _ = self._send(ltp.build_map_prep(slot, rom_addr, flags | ltp.MAP_FLAG_COPY_FLASH))
        if st != ltp.Status.OK:
            return int(st)
        _, st, _ = self._send(ltp.build_map_commit(slot, pool_off, length))
        return int(st)

    def unmap_slot(self, slot: int) -> int:
        _, st, _ = self._send(ltp.build_unmap(slot))
        return int(st)

    def write_small(self, pool_off: int, data: bytes, seq: int) -> int:
        val = data[0] if len(data) == 1 else int.from_bytes(data, "big")
        _, st, _ = self._send(ltp.build_write_small(pool_off, val, width=len(data), seq=seq))
        return int(st)

    def write_staging(self, slot: int, pool_off: int, data: bytes) -> int:
        _, st, _ = self._send(
            ltp.build_stream_set(pool_off, len(data), mode=ltp.STREAM_MODE_STAGING)
        )
        if st != ltp.Status.OK:
            return int(st)
        crc = 0xFFFF
        for idx, pos in enumerate(range(0, len(data), 4)):
            chunk = data[pos : pos + 4]
            crc = ltp.crc16_ccitt_false_update(crc, chunk)
            _, st, _ = self._send(ltp.build_stream_data(idx & 0xFF, chunk))
            if st != ltp.Status.OK:
                return int(st)
        _, st, _ = self._send(
            ltp.build_stream_commit(crc, slot=slot, commit_mode=ltp.COMMIT_MODE_STAGING)
        )
        return int(st)

    def write_ping_pong(self, slot: int, new_pool_off: int, data: bytes) -> int:
        _, st, _ = self._send(
            ltp.build_stream_set(new_pool_off, len(data), mode=ltp.STREAM_MODE_INACTIVE_POOL)
        )
        if st != ltp.Status.OK:
            return int(st)
        crc = 0xFFFF
        for idx, pos in enumerate(range(0, len(data), 4)):
            chunk = data[pos : pos + 4]
            crc = ltp.crc16_ccitt_false_update(crc, chunk)
            _, st, _ = self._send(ltp.build_stream_data(idx & 0xFF, chunk))
            if st != ltp.Status.OK:
                return int(st)
        _, st, _ = self._send(
            ltp.build_stream_commit(crc, slot=slot, commit_mode=ltp.COMMIT_MODE_PING_PONG)
        )
        return int(st)

    def scalar_set(self, scalar_id: int, sub_off: int, data: bytes, seq: int) -> int:
        val = data[0] if len(data) == 1 else int.from_bytes(data, "big")
        _, st, _ = self._send(
            ltp.build_scalar_set(scalar_id, sub_off, val, width=len(data), seq=seq)
        )
        return int(st)

    def scalar_revert(self, scalar_id: int) -> int:
        _, st, _ = self._send(ltp.build_scalar_revert(scalar_id))
        return int(st)

    def read_bytes(self, region: int, offset: int, length: int) -> bytes:
        out = bytearray()
        pos = 0
        while pos < length:
            n = min(4, length - pos)
            _, st, data4 = self._send(ltp.build_read(region, offset + pos, n, seq=pos & 0xFF))
            assert st == ltp.Status.OK
            out.extend(ltp.parse_read_response(data4, n))
            pos += n
        return bytes(out)

    def discover_slots(self) -> list[tuple[int, int, int, int, int, int]]:
        raw = self.read_bytes(ltp.READ_REGION_REDIRECT_TABLE, 0, ltp.MAX_SLOTS * 12)
        active = []
        for slot in range(ltp.MAX_SLOTS):
            rom_addr, ram_addr = ltp.parse_redirect_entry(raw[slot * 8 : slot * 8 + 8])
            if rom_addr == 0:
                continue
            length, flags, gen = ltp.parse_redirect_meta(
                raw[ltp.MAX_SLOTS * 8 + slot * 4 : ltp.MAX_SLOTS * 8 + slot * 4 + 4]
            )
            active.append((slot, rom_addr, ram_addr, length, flags, gen))
        return active

    @staticmethod
    def default_session_key_for_fingerprint(fingerprint: int) -> int:
        return lt_patch.derive_session_key(fingerprint)


# ---------------------------------------------------------------------------
# ROM definitions metadata tests (JK08A, 1ME3B, JK00D)
# ---------------------------------------------------------------------------


def _synth_probe_image(
    layout_entry: Mapping[str, Any],
    features: tuple[str, ...],
) -> bytes:
    """Build a minimal ROM image satisfying the binary probes for ``features``."""
    image = bytearray(int(layout_entry["flash_size"]))
    sections = layout_entry["sections"]
    probes = layout_entry["probes"]
    for feat_id in features:
        for clause in probes[feat_id]["all_of"]:
            if "section_id" in clause:
                addr = int(sections[clause["section_id"]]["base"]) + int(clause["offset"])
            else:
                addr = int(clause["address"])
            raw = bytes.fromhex(clause["any_of"][0] if "any_of" in clause else clause["hex"])
            image[addr : addr + len(raw)] = raw
    return bytes(image)


def _table_live_meta_dict(meta: sdk.LiveTuningTableMeta | None) -> dict[str, Any]:
    if meta is None:
        return {"live_tunable": False, "mode": "flash_only"}
    out: dict[str, Any] = {"live_tunable": meta.live_tunable, "mode": meta.mode}
    if meta.axis_mono is not None:
        out["axis_mono"] = meta.axis_mono
    if meta.context_selector:
        out["context_selector"] = dict(meta.context_selector)
    if meta.protocol_meta:
        out["protocol_meta"] = dict(meta.protocol_meta)
    return out


def test_build_rom_defs_strictly_stock_and_overlays_emit_1me3b_and_jk08a_live_tuning_metadata():
    by_rom = rom_defs_pack.load_resolved_pack(ROM_DEFS_PATH)

    # Stock defs/rom-defs/ must omit all live_tuning metadata on every ROM, table, and axis.
    for rom_name in ("JK08A", "1ME3B", "JK00D"):
        entry = by_rom[rom_name]
        assert "live_tuning" not in entry
        for tbl in entry["tables"]:
            assert "live_tuning" not in tbl
            for ax_key in ("x_axis", "y_axis"):
                ax = tbl.get(ax_key)
                if ax is not None:
                    assert "live_tuning" not in ax

    provider = rom_overlays.VqRomDefinitionOverlayProvider()
    index_doc = provider._ensure_index()
    assert index_doc is not None
    layouts_by_id = {entry["layout_id"]: entry for entry in index_doc["layouts"]}

    jk_entry = rom_defs_pack.unfreeze(by_rom["JK08A"])
    jk_img = _synth_probe_image(layouts_by_id["7mfk"], ("map_switching", "live_tuning"))
    jk_res = provider.resolve_overlay(
        jk_img, types.SimpleNamespace(rom_id=types.SimpleNamespace(xmlid="JK08A"))
    )
    assert (
        jk_res is not None and jk_res.overlay is not None and jk_res.overlay.live_tuning is not None
    )
    assert jk_res.overlay.live_tuning.protocol_meta["config_addr"] == lt_patch.JK08A_CONFIG_ADDR
    assert jk_res.overlay.live_tuning.protocol_meta["pool_size"] == lt_patch.JK08A_POOL_SIZE

    me3b_entry = rom_defs_pack.unfreeze(by_rom["1ME3B"])
    me3b_img = _synth_probe_image(layouts_by_id["1me3b"], ("map_switching", "live_tuning"))
    me3b_res = provider.resolve_overlay(
        me3b_img, types.SimpleNamespace(rom_id=types.SimpleNamespace(xmlid="1ME3B"))
    )
    assert (
        me3b_res is not None
        and me3b_res.overlay is not None
        and me3b_res.overlay.live_tuning is not None
    )
    me3b_overlay = me3b_res.overlay
    meta = me3b_overlay.live_tuning
    assert meta is not None
    pm = meta.protocol_meta
    assert meta.protocol == "vq_ramtune_v1"
    assert list(meta.allowed_windows) == list(lt_patch.ME3B_ALLOWED_WINDOWS)
    assert "ram_overlay" in meta.capabilities
    assert "ms_limiter_shadow" in meta.capabilities
    assert pm["config_addr"] == lt_patch.ME3B_CONFIG_ADDR
    assert pm["pool_size"] == lt_patch.ME3B_POOL_SIZE == 16384
    assert pm["pool_base"] == lt_patch.ME3B_POOL_BASE == 0xFFFF1180
    assert pm["max_slots"] == 16
    assert pm["max_slot_length"] == 1024
    assert pm["staging_size"] == 64
    assert len(pm["direct_scalars"]) == 10
    assert [s["scalar_id"] for s in pm["direct_scalars"]] == list(range(10))
    assert pm["direct_scalars"][7]["name"] == "rev_limit_fuel_cut_caps"
    assert pm["direct_scalars"][8]["name"] == "rev_limit_throttle_cut"
    assert pm["direct_scalars"][9]["name"] == "rev_limit_fuel_cut_curves"

    by_addr = {
        tbl["address"]: tbl for tbl in me3b_entry["tables"] if tbl.get("address") is not None
    }

    # Dual MAF linked pair on 1ME3B.
    assert _table_live_meta_dict(me3b_overlay.table_live_tuning.get(by_addr[0x00015996]["id"])) == {
        "live_tunable": True,
        "mode": "ram_overlay",
        "protocol_meta": {
            "capability": "hooked_implicit_1d",
            "linked_addresses": [0x00015916],
        },
    }
    assert _table_live_meta_dict(me3b_overlay.table_live_tuning.get(by_addr[0x00015916]["id"])) == {
        "live_tunable": True,
        "mode": "ram_overlay",
        "protocol_meta": {
            "capability": "hooked_implicit_1d",
            "linked_addresses": [0x00015996],
        },
    }

    # All 3 VQ37 MSCF limiter families across 5 map slots -> 15 ms_limiter_shadow tables.
    limiters = [
        lt_meta
        for lt_meta in me3b_overlay.table_live_tuning.values()
        if lt_meta.protocol_meta.get("capability") == "ms_limiter_shadow"
    ]
    assert len(limiters) == 15
    for sid in (7, 8, 9):
        slots = sorted(
            lt_meta.context_selector["active_map_slot"]
            for lt_meta in limiters
            if lt_meta.protocol_meta["scalar_id"] == sid
        )
        assert slots == [0, 1, 2, 3, 4]

    # Direct scalars 0..2 present in 1ME3B live-tuning overlay.
    assert _table_live_meta_dict(me3b_overlay.table_live_tuning.get(by_addr[0x00009170]["id"])) == {
        "live_tunable": True,
        "mode": "direct_scalar",
        "protocol_meta": {"capability": "direct_scalar", "scalar_id": 0, "sub_off": 0},
    }
    assert _table_live_meta_dict(me3b_overlay.table_live_tuning.get(by_addr[0x00008965]["id"])) == {
        "live_tunable": True,
        "mode": "direct_scalar",
        "protocol_meta": {"capability": "direct_scalar", "scalar_id": 1, "sub_off": 0},
    }
    assert _table_live_meta_dict(me3b_overlay.table_live_tuning.get(by_addr[0x000094D4]["id"])) == {
        "live_tunable": True,
        "mode": "direct_scalar",
        "protocol_meta": {"capability": "direct_scalar", "scalar_id": 2, "sub_off": 0},
    }

    # Verified non-hooked / direct-indexed tables remain flash_only (not live_tunable).
    for flash_addr in (
        0x00011DFC,
        0x00014190,
        0x00015D54,
        0x00016AF6,
        0x00008538,
        0x0000FA7C,  # Requested Torque Conversion by QH0 (direct inverse search reads)
        0x00014832,  # Throttle Angle-to-Area Conversion (direct Flash reads)
    ):
        assert by_addr[flash_addr]["id"] not in me3b_overlay.table_live_tuning

    # Direct-read ETCS/DBW tables also downgrade their ROM axes to flash_only.
    for dbw_addr in (0x0000FA7C, 0x00014832):
        tid = by_addr[dbw_addr]["id"]
        assert (tid, "x") not in me3b_overlay.axis_live_tuning
        assert (tid, "y") not in me3b_overlay.axis_live_tuning

    # Ignition Engine Load X-axis (0x00013716) has a direct top-breakpoint clamp
    # at 0x0743B8 -> downgraded to flash_only even on live 2d_finisher ignition maps.
    ign_tables_1me3b = [
        tbl
        for tbl in me3b_entry["tables"]
        if (tbl.get("x_axis") or {}).get("address") == 0x00013716
    ]
    assert ign_tables_1me3b
    for tbl in ign_tables_1me3b:
        tid = tbl["id"]
        assert (tid, "x") not in me3b_overlay.axis_live_tuning
        tbl_lt = me3b_overlay.table_live_tuning.get(tid)
        if tbl_lt is not None and tbl_lt.protocol_meta.get("capability") == "2d_finisher":
            y_lt = me3b_overlay.axis_live_tuning[(tid, "y")]
            assert y_lt.mode == "ram_overlay"
            assert y_lt.protocol_meta["capability"] == "explicit_axis"

    # No flash_only table on 1ME3B may expose a live ROM axis.
    for tbl in me3b_entry["tables"]:
        tid = tbl["id"]
        if tid not in me3b_overlay.table_live_tuning:
            assert (tid, "x") not in me3b_overlay.axis_live_tuning
            assert (tid, "y") not in me3b_overlay.axis_live_tuning

    # Symmetric JK08A counterparts: direct-read ETCS/DBW tables & Ignition Load axis.
    jk_overlay = jk_res.overlay
    jk_by_addr = {
        tbl["address"]: tbl for tbl in jk_entry["tables"] if tbl.get("address") is not None
    }
    for jk_flash_addr in (0x0000E98E, 0x00013202):
        tid = jk_by_addr[jk_flash_addr]["id"]
        assert tid not in jk_overlay.table_live_tuning
        assert (tid, "x") not in jk_overlay.axis_live_tuning
        assert (tid, "y") not in jk_overlay.axis_live_tuning

    ign_tables_jk08a = [
        tbl for tbl in jk_entry["tables"] if (tbl.get("x_axis") or {}).get("address") == 0x00011EBE
    ]
    assert ign_tables_jk08a
    for tbl in ign_tables_jk08a:
        tid = tbl["id"]
        assert (tid, "x") not in jk_overlay.axis_live_tuning
        tbl_lt = jk_overlay.table_live_tuning.get(tid)
        if tbl_lt is not None and tbl_lt.protocol_meta.get("capability") == "2d_finisher":
            y_lt = jk_overlay.axis_live_tuning[(tid, "y")]
            assert y_lt.mode == "ram_overlay"
            assert y_lt.protocol_meta["capability"] == "explicit_axis"

    for tbl in jk_entry["tables"]:
        tid = tbl["id"]
        if tid not in jk_overlay.table_live_tuning:
            assert (tid, "x") not in jk_overlay.axis_live_tuning
            assert (tid, "y") not in jk_overlay.axis_live_tuning

    # Qualified SH7058 layout shards also emit modular live_tuning metadata,
    # while deferred 6gg0c remains absent from patch-pack shards.
    jk00d_shard = provider._load_patch_pack_shard("jk00d")
    assert "live_tuning" in jk00d_shard["overlay_descriptor"]
    assert "6gg0c" not in layouts_by_id


def test_vq_rom_defs_unifies_paired_dtc_switches_with_short_descriptions():
    by_rom = rom_defs_pack.load_resolved_pack(ROM_DEFS_PATH)

    legacy_dtc_switches = [
        tbl
        for tbl in by_rom["JK08A"]["tables"]
        if tbl["type"] == "Switch" and tbl["category"] == "Diagnostics / DTC"
    ]
    assert legacy_dtc_switches == []

    jk_dtcs = {
        tbl["name"]: tbl
        for tbl in by_rom["JK08A"]["tables"]
        if tbl["type"] == "BitwiseSwitch" and tbl["category"] == "Diagnostics / DTC"
    }
    assert len(jk_dtcs) == 15
    for tbl in jk_dtcs.values():
        assert tbl["storage_type"] == "uint8"
        assert tbl["size_x"] == 1 and tbl["size_y"] == 1
        assert "live_tuning" not in tbl
        assert len(tbl["bits"]) >= 1

    by_coord = {
        (bit["address"], bit["position"]): (tbl, bit)
        for tbl in jk_dtcs.values()
        for bit in tbl["bits"]
    }
    cool_tbl, p1217_bit = by_coord[(0x186C8 + 0x01, 0)]
    assert cool_tbl["name"] == "Cooling, Oil & Cold Start"
    assert (
        "P1217" in p1217_bit["name"] and "CAUTION: disables overheat fuel-cut" in p1217_bit["name"]
    )
    assert "WARNING:" in p1217_bit["description"]
    # Byte +0x05 (P0301..P0306) is excluded as untested; P0300 (+0x06 bit 7) is master.
    for pos in range(6):
        assert (0x186C8 + 0x05, pos) not in by_coord
    mis_tbl, p0300_bit = by_coord[(0x186C8 + 0x06, 7)]
    assert mis_tbl["name"] == "Misfire & Ignition"
    assert "P0301" in p0300_bit["description"] and "P0306" in p0300_bit["description"]
    cat_tbl1, p0420_bit = by_coord[(0x186C8 + 0x06, 6)]
    cat_tbl2, p0430_bit = by_coord[(0x186C8 + 0x06, 5)]
    assert cat_tbl1["name"] == "Catalyst & Rear O2 Sensors"
    assert cat_tbl2["name"] == "Catalyst & Rear O2 Sensors"
    assert (
        "P0420" in p0420_bit["name"] and "CAUTION: disables rear-O2 A/F trim" in p0420_bit["name"]
    )
    assert (
        "P0430" in p0430_bit["name"] and "CAUTION: disables rear-O2 A/F trim" in p0430_bit["name"]
    )

    # NATS P1610 lives in NATS / Immobilizer (+0x0D).
    nats_tbl = jk_dtcs["NATS / Immobilizer"]
    assert any(
        bit["address"] == 0x186C8 + 0x0D and bit["name"].startswith("P1610 - ")
        for bit in nats_tbl["bits"]
    )


# ---------------------------------------------------------------------------
# nulz_vq_plugin LiveTuningManager 1ME3B multi-ROM tests
# ---------------------------------------------------------------------------


def test_nulz_vq_plugin_1me3b_config_addr_dual_maf_and_vq37_limiters():

    assert "1ME3B" in plugin_lt.VQ_LIVE_TUNING_SUPPORTED_ECUS
    for removed in (
        "_POOL_BASE_BY_ROM",
        "_LTCF_CONFIG_ADDR_BY_ROM",
        "ME3B_POOL_BASE",
        "ME3B_LTCF_CONFIG_ADDR",
        "DEFAULT_POOL_BASE",
        "LTCF_CONFIG_ADDR",
    ):
        assert not hasattr(plugin_lt, removed)
        assert not hasattr(plugin_lt_types, removed)
        assert removed not in plugin_lt.__all__

    cfg = lt_patch.default_1me3b_config()
    image = bytearray(0x180000)
    image[lt_patch.ME3B_CONFIG_ADDR : lt_patch.ME3B_CONFIG_ADDR + lt_patch.CONFIG_SIZE] = (
        lt_patch.encode_config(cfg)
    )
    # Seed stock bytes for Dual MAF banks, direct scalar 0, and VQ37 limiters.
    image[0x00015996 : 0x00015996 + 128] = bytes(range(128))
    image[0x00015916 : 0x00015916 + 128] = bytes(range(128))
    struct.pack_into(">H", image, 0x00009170, 0x1A2B)
    struct.pack_into(">HH", image, 0x00009266, 0x1D00, 0x1D40)
    struct.pack_into(">H", image, 0x0000935E, 0x1C00)
    for i in range(16):
        struct.pack_into(">H", image, 0x000172B6 + i * 2, 0x1800 + i * 0x10)

    assert (
        plugin_lt._extract_rom_ltcf_fingerprint(image, config_addr=lt_patch.ME3B_CONFIG_ADDR)
        == cfg.build_fingerprint
    )

    rom_meta = sdk.LiveTuningRomMeta(
        protocol="vq_ramtune_v1",
        allowed_windows=cfg.allowed_windows,
        capabilities=frozenset(
            {"table_overlay", "axis_overlay", "direct_scalar", "context_scalar"}
        ),
        protocol_meta={
            "config_addr": lt_patch.ME3B_CONFIG_ADDR,
            "pool_size": cfg.pool_size,
            "pool_base": lt_patch.ME3B_POOL_BASE,
            "max_slots": cfg.max_slots,
            "max_slot_length": ltp.MAX_SLOT_LENGTH,
            "staging_size": ltp.STAGING_SIZE,
            "direct_scalars": [
                {
                    "scalar_id": s.scalar_id,
                    "name": s.name,
                    "rom_addr": s.rom_addr,
                    "shadow_off": s.shadow_off,
                    "width": s.width,
                    "total_bytes": s.total_bytes,
                    "allowed_sub_offs": list(s.allowed_sub_offs),
                    "reject_zero": s.reject_zero,
                    "requires_mscf": s.requires_mscf,
                }
                for s in lt_patch.ME3B_DIRECT_SCALARS
            ],
        },
    )

    tables = [
        _FakeTableDef(
            id="maf_b1",
            name="MAF Sensor Transfer - Bank 1",
            address=0x00015996,
            byte_length=128,
            element_width=2,
            live_tuning=sdk.LiveTuningTableMeta(
                live_tunable=True,
                mode="table_overlay",
                protocol_meta={
                    "capability": "hooked_implicit_1d",
                    "linked_addresses": [0x00015916],
                },
            ),
        ),
        _FakeTableDef(
            id="maf_b2",
            name="MAF Sensor Transfer - Bank 2",
            address=0x00015916,
            byte_length=128,
            element_width=2,
            live_tuning=sdk.LiveTuningTableMeta(
                live_tunable=True,
                mode="table_overlay",
                protocol_meta={
                    "capability": "hooked_implicit_1d",
                    "linked_addresses": [0x00015996],
                },
            ),
        ),
        _FakeTableDef(
            id="lim_caps_m1",
            name="Map 1 - Engine Speed Limit - Fuel Cut Caps",
            address=0x00009266,
            byte_length=4,
            element_width=2,
            live_tuning=sdk.LiveTuningTableMeta(
                live_tunable=True,
                mode="context_scalar",
                context_selector={"active_map_slot": 0},
                protocol_meta={
                    "capability": "ms_limiter_shadow",
                    "scalar_id": 7,
                    "sub_off": 0,
                },
            ),
        ),
        _FakeTableDef(
            id="lim_thr_m1",
            name="Map 1 - Engine Speed Limit - Throttle Request",
            address=0x0000935E,
            byte_length=2,
            element_width=2,
            live_tuning=sdk.LiveTuningTableMeta(
                live_tunable=True,
                mode="context_scalar",
                context_selector={"active_map_slot": 0},
                protocol_meta={
                    "capability": "ms_limiter_shadow",
                    "scalar_id": 8,
                    "sub_off": 0,
                },
            ),
        ),
        _FakeTableDef(
            id="lim_curves_m1",
            name="Map 1 - Engine Speed Limit - Fuel Cut Curves",
            address=0x000172B6,
            byte_length=32,
            element_width=2,
            live_tuning=sdk.LiveTuningTableMeta(
                live_tunable=True,
                mode="context_scalar",
                context_selector={"active_map_slot": 0},
                protocol_meta={
                    "capability": "ms_limiter_shadow",
                    "scalar_id": 9,
                    "sub_off": 0,
                },
            ),
        ),
        _FakeTableDef(
            id="gear_direct",
            name="Gear Transition Request - Recovery Decrement",
            address=0x00015D54,
            byte_length=16,
            element_width=2,
            live_tuning=sdk.LiveTuningTableMeta(live_tunable=False, mode="flash_only"),
        ),
    ]
    rom_def = _FakeRomDef(
        rom_id=types.SimpleNamespace(xmlid="1ME3B"),
        live_tuning=rom_meta,
        tables=tables,
    )
    provider = plugin_lt.VqLiveTuningProvider()
    assert provider.supports_rom(rom_def) is True

    model = lt_patch.LiveTuningModel(
        rom="1ME3B",
        config=cfg,
        rom_bytes=bytes(image),
        ms_fuel_cut_caps=tuple(bytes(image[0x00009266 : 0x00009266 + 4]) for _ in range(5)),
        ms_fuel_cut_curves=tuple(bytes(image[0x000172B6 : 0x000172B6 + 32]) for _ in range(5)),
        ms_throttle_values=(0x1C00,) * 5,
    )
    transport = _ModelTransport(model)
    session: Any = _FakeRomSession(rom_def, bytes(image))
    mgr = plugin_lt.VqLiveTuningManager(session, transport, initial_active_map_slot=0)

    # Arm extracts 1ME3B fingerprint from 0x00142300 and binds 16 KiB pool.
    status = mgr.arm()
    assert status.armed is True
    assert mgr.pool_size == 16384
    assert [r.label for r in status.resources] == ["Slots", "RAM Pool"]
    assert status.resources[1].total == 16384
    assert status.fingerprint_hex == f"0x{cfg.build_fingerprint:08X}"
    assert mgr.required_telemetry_semantics() == frozenset({"active_map_slot"})

    # Dual MAF Bank 1 edit maps BOTH Bank 1 and Bank 2 into the 16 KiB pool.
    session.write(0x00015996 + 4, struct.pack(">H", 0x2233))
    assert mgr.is_table_mapped("maf_b1")
    assert mgr.is_table_mapped("maf_b2")
    assert mgr.cell_state(0x00015996 + 4) == sdk.LiveSyncState.SYNCED

    # Edit all three VQ37 MSCF limiters (scalar_id 7, 8, and 9).
    session.write(0x00009266 + 2, struct.pack(">H", 0x1E20))
    session.write(0x0000935E, struct.pack(">H", 0x1C80))
    session.write(0x000172B6 + 30, struct.pack(">H", 0x1F10))
    assert model.ms_limiter_shadow[2:4] == struct.pack(">H", 0x1E20)
    assert model.ms_limiter_shadow[40:42] == struct.pack(">H", 0x1C80)
    assert model.ms_limiter_shadow[4 + 30 : 4 + 32] == struct.pack(">H", 0x1F10)
    assert mgr.cell_state(0x00009266 + 2) == sdk.LiveSyncState.SYNCED
    assert mgr.cell_state(0x0000935E) == sdk.LiveSyncState.SYNCED
    assert mgr.cell_state(0x000172B6 + 30) == sdk.LiveSyncState.SYNCED
    assert mgr.readback_verify_all() is True

    # Reconnect sync recovers Region 2 scalar_id 7, 8, and 9 alongside Dual MAF slots.
    recovered_status = mgr.reconnect_sync()
    assert recovered_status.active_allocation_count == 2
    assert mgr.ram_diverged is False
    assert mgr.cell_state(0x000172B6 + 30) == sdk.LiveSyncState.SYNCED

    # Vendor-neutral unmap_item unmaps Dual MAF pair atomically.
    first_item_id = recovered_status.allocations[0].item_id
    after_unmap = mgr.unmap_item(first_item_id)
    assert after_unmap.active_allocation_count == 0

    # Changing active Map Switching slot via vendor-neutral telemetry context clears SYNCED.
    mgr.on_telemetry_context({"active_map_slot": 1})
    assert mgr.active_map_slot == 1
    assert mgr.cell_state(0x00009266 + 2) == sdk.LiveSyncState.IDLE
    assert mgr.cell_state(0x0000935E) == sdk.LiveSyncState.IDLE
    assert mgr.cell_state(0x000172B6 + 30) == sdk.LiveSyncState.IDLE

    # Flash-only table edit stays calm/LOCAL ONLY: zero CAN frames, IDLE cells, no alarm.
    frames_before = transport.frames_sent
    session.write(0x00015D54, b"\x12\x34")
    assert transport.frames_sent == frames_before
    assert mgr.cell_state(0x00015D54) == sdk.LiveSyncState.IDLE
    assert mgr.ram_diverged is False
    assert mgr.last_error == ""

    # Unowned/unknown ROM address still fails closed -> FAILED + ram_diverged + last_error.
    frames_before = transport.frames_sent
    session.write(0x00015E00, b"\x99")
    assert transport.frames_sent == frames_before
    assert mgr.cell_state(0x00015E00) == sdk.LiveSyncState.FAILED
    assert mgr.ram_diverged is True
    assert "unknown ROM range" in mgr.last_error

    # Mismatched 1ME3B fingerprint in LTCF at 0x00142300 fails arm closed.
    bad_image = bytearray(image)
    struct.pack_into(">I", bad_image, lt_patch.ME3B_CONFIG_ADDR + 0x0C, 0xDEADBEEF)
    bad_session = _FakeRomSession(rom_def, bytes(bad_image))
    bad_mgr = plugin_lt.VqLiveTuningManager(bad_session, transport)
    with pytest.raises(sdk.LiveTuningError, match="build_fingerprint mismatch"):
        bad_mgr.arm()

    # Synthetic 1ME3B definition omitting pool_base/pool_size/config_addr resolves them
    # from VQBH v2 stamped in session.stock_bytes and falls back to 10 1ME3B scalar specs.
    vqbh_image = bytearray(image)
    me3b_anchor = vqbh.default_header_anchor_addr("1me3b", len(vqbh_image))
    me3b_hdr = encode_vqbh(
        VqBuildHeader(
            code_layout_id="1me3b",
            checksum_layout_id="sh7059_1me3b",
            features_mask=vqbh.mask_from_features(["map_switching", "live_tuning"], has_mspe=True),
            patch_pack_version="1",
            base_xmlid="1ME3B",
            sections=(SectionEntry("LT_CFG", lt_patch.ME3B_CONFIG_ADDR, lt_patch.CONFIG_SIZE),),
            lt_pool_ram_base=lt_patch.ME3B_POOL_BASE,
            lt_pool_size=cfg.pool_size,
            base_can_id=0x6F0,
            flash_windows=(AddressInterval(0x0013B400, 0x00142400, "upper"),),
            anchor_addr=me3b_anchor,
        )
    )
    vqbh_image[me3b_anchor : me3b_anchor + len(me3b_hdr)] = me3b_hdr
    synth_meta = sdk.LiveTuningRomMeta(
        protocol="vq_ramtune_v1",
        allowed_windows=cfg.allowed_windows,
        protocol_meta={
            "config_addr": 0,
            "pool_size": 0,
            "pool_base": 0,
            "max_slots": cfg.max_slots,
            "max_slot_length": ltp.MAX_SLOT_LENGTH,
            "staging_size": ltp.STAGING_SIZE,
            "direct_scalars": [],
        },
    )
    synth_def = _FakeRomDef(
        rom_id=types.SimpleNamespace(xmlid="1ME3B"),
        live_tuning=synth_meta,
        tables=[],
    )
    synth_session: Any = _FakeRomSession(synth_def, bytes(vqbh_image))
    synth_mgr = plugin_lt.VqLiveTuningManager(synth_session, transport)
    assert synth_mgr._pool_base == lt_patch.ME3B_POOL_BASE == 0xFFFF1180
    assert synth_mgr._pool_size == cfg.pool_size == 16384
    assert synth_mgr._config_addr() == lt_patch.ME3B_CONFIG_ADDR == 0x00142300
    assert len(synth_mgr._all_scalar_specs()) == 10
    assert synth_mgr._scalar_spec(0).rom_addr == 0x00009170
    assert synth_mgr._scalar_spec(9).name == "rev_limit_fuel_cut_curves"
    assert synth_mgr._scalar_spec(9).shadow_off == 0x04


def test_live_tuning_manager_resolves_relocated_vqbh_and_fails_closed_without_meta():
    reloc_pool_base = 0xFFFF607C
    reloc_pool_size = 3008
    reloc_lt_cfg = 0x000D5248
    cfg = lt_patch.default_jk08a_config()
    image = bytearray(0x100000)
    image[reloc_lt_cfg : reloc_lt_cfg + lt_patch.CONFIG_SIZE] = lt_patch.encode_config(cfg)
    anchor = vqbh.default_header_anchor_addr("7mfk", len(image))
    hdr_blob = encode_vqbh(
        VqBuildHeader(
            code_layout_id="7mfk",
            checksum_layout_id="sh7058_7mfkavn86",
            features_mask=vqbh.mask_from_features(["can_telemetry", "live_tuning"]),
            patch_pack_version="1",
            base_xmlid="JK08A",
            sections=(SectionEntry("LT_CFG", reloc_lt_cfg, lt_patch.CONFIG_SIZE),),
            lt_pool_ram_base=reloc_pool_base,
            lt_pool_size=reloc_pool_size,
            base_can_id=0x6F0,
            flash_windows=(AddressInterval(0x000D2108, 0x000D5300, "upper"),),
            anchor_addr=anchor,
        )
    )
    image[anchor : anchor + len(hdr_blob)] = hdr_blob

    empty_pm_meta = sdk.LiveTuningRomMeta(
        protocol="vq_ramtune_v1",
        allowed_windows=((0x8200, 0x20000),),
        capabilities=frozenset({"ram_overlay", "direct_scalar"}),
        protocol_meta={},
    )
    rom_def = _FakeRomDef(
        rom_id=types.SimpleNamespace(xmlid="JK08A"),
        live_tuning=empty_pm_meta,
        tables=[],
    )
    model = lt_patch.LiveTuningModel(rom="JK08A", config=cfg, rom_bytes=bytes(image))
    transport = _ModelTransport(model)

    # 1. Resolves relocated pool_base, pool_size, and config_addr from VQBH v2 alone.
    sess: Any = _FakeRomSession(rom_def, bytes(image))
    mgr = plugin_lt.VqLiveTuningManager(sess, transport)
    assert mgr._pool_base == reloc_pool_base
    assert mgr._pool_size == reloc_pool_size
    assert mgr._config_addr() == reloc_lt_cfg
    status = mgr.arm()
    assert status.armed is True
    assert status.fingerprint_hex == f"0x{cfg.build_fingerprint:08X}"
    assert mgr.pool_size == reloc_pool_size

    # 2. Corrupt VQBH in session.stock_bytes fails closed on construction.
    corrupt_img = bytearray(image)
    corrupt_img[anchor + len(hdr_blob) - 1] ^= 0xFF
    corrupt_sess: Any = _FakeRomSession(rom_def, bytes(corrupt_img))
    with pytest.raises(sdk.LiveTuningError, match="Corrupt VQBH"):
        plugin_lt.VqLiveTuningManager(corrupt_sess, transport)

    # 3. Missing both protocol_meta and VQBH fails closed on arm() for pool_base, pool_size,
    #    and config_addr.
    no_vqbh_img = bytearray(image)
    no_vqbh_img[anchor : anchor + vqbh.VQBH_SLOT_SIZE] = b"\xff" * vqbh.VQBH_SLOT_SIZE
    no_meta_sess: Any = _FakeRomSession(rom_def, bytes(no_vqbh_img))
    no_meta_mgr = plugin_lt.VqLiveTuningManager(no_meta_sess, transport)
    assert no_meta_mgr._pool_base == 0
    assert no_meta_mgr._pool_size == 0
    assert no_meta_mgr._config_addr() is None
    with pytest.raises(sdk.LiveTuningError, match="pool_base unavailable"):
        no_meta_mgr.arm()

    no_size_mgr = plugin_lt.VqLiveTuningManager(no_meta_sess, transport, pool_base=reloc_pool_base)
    with pytest.raises(sdk.LiveTuningError, match="pool_size unavailable"):
        no_size_mgr.arm()

    no_cfg_meta = sdk.LiveTuningRomMeta(
        protocol="vq_ramtune_v1",
        allowed_windows=((0x8200, 0x20000),),
        protocol_meta={"pool_base": reloc_pool_base, "pool_size": reloc_pool_size},
    )
    no_cfg_def = _FakeRomDef(
        rom_id=types.SimpleNamespace(xmlid="JK08A"),
        live_tuning=no_cfg_meta,
        tables=[],
    )
    no_cfg_sess: Any = _FakeRomSession(no_cfg_def, bytes(no_vqbh_img))
    no_cfg_mgr = plugin_lt.VqLiveTuningManager(no_cfg_sess, transport)
    with pytest.raises(sdk.LiveTuningError, match="config_addr unavailable"):
        no_cfg_mgr.arm()


def test_live_tuning_calm_flash_only_vs_strict_fail_closed_rejections():

    cfg = lt_patch.default_1me3b_config()
    image = bytearray(0x180000)
    image[lt_patch.ME3B_CONFIG_ADDR : lt_patch.ME3B_CONFIG_ADDR + lt_patch.CONFIG_SIZE] = (
        lt_patch.encode_config(cfg)
    )
    # Seed valid direct scalar 0 (non-zero), monotonic u16 axis, and MSCF limiters.
    struct.pack_into(">H", image, 0x00009170, 0x1A2B)
    for i in range(4):
        struct.pack_into(">H", image, 0x00013000 + i * 2, (i + 1) * 100)
    struct.pack_into(">HH", image, 0x00009266, 0x1D00, 0x1D40)
    struct.pack_into(">HH", image, 0x0013B4F4, 0x1D00, 0x1D40)

    rom_meta = sdk.LiveTuningRomMeta(
        protocol="vq_ramtune_v1",
        allowed_windows=cfg.allowed_windows,
        capabilities=frozenset(
            {"table_overlay", "axis_overlay", "direct_scalar", "context_scalar"}
        ),
        protocol_meta={
            "config_addr": lt_patch.ME3B_CONFIG_ADDR,
            "pool_size": cfg.pool_size,
            "pool_base": lt_patch.ME3B_POOL_BASE,
            "max_slots": cfg.max_slots,
            "max_slot_length": ltp.MAX_SLOT_LENGTH,
            "staging_size": ltp.STAGING_SIZE,
            "direct_scalars": [
                {
                    "scalar_id": s.scalar_id,
                    "name": s.name,
                    "rom_addr": s.rom_addr,
                    "shadow_off": s.shadow_off,
                    "width": s.width,
                    "total_bytes": s.total_bytes,
                    "allowed_sub_offs": list(s.allowed_sub_offs),
                    "reject_zero": s.reject_zero,
                    "requires_mscf": s.requires_mscf,
                }
                for s in lt_patch.ME3B_DIRECT_SCALARS
            ],
        },
    )

    mono_axis = _FakeAxisDef(
        kind="rom",
        name="Engine Speed [RPM]",
        address=0x00013000,
        byte_length=8,
        element_width=2,
        live_tuning=sdk.LiveTuningTableMeta(
            live_tunable=True,
            mode="axis_overlay",
            axis_mono="u16",
            protocol_meta={"capability": "explicit_axis"},
        ),
    )
    tables = [
        _FakeTableDef(
            id="flash_only_tbl",
            name="Throttle Angle-to-Area Conversion",
            address=0x00014832,
            byte_length=16,
            element_width=2,
            live_tuning=sdk.LiveTuningTableMeta(live_tunable=False, mode="flash_only"),
        ),
        _FakeTableDef(
            id="dtc_p0420",
            name="DTC P0420 - Catalyst System Efficiency Below Threshold Bank 1",
            address=0x0001942C,
            byte_length=14,
            element_width=1,
            live_tuning=sdk.LiveTuningTableMeta(live_tunable=False, mode="flash_only"),
            switch_regions=((0x0001942C, 12), (0x0001603A, 2)),
        ),
        _FakeTableDef(
            id="live_2d",
            name="Fuel Compensation - Main",
            address=0x0000A0F4,
            byte_length=16,
            element_width=1,
            live_tuning=sdk.LiveTuningTableMeta(
                live_tunable=True,
                mode="table_overlay",
                protocol_meta={"capability": "2d_finisher"},
            ),
            x_axis=mono_axis,
        ),
        _FakeTableDef(
            id="out_of_window_live",
            name="Out-of-Window Live Table",
            address=0x00005000,
            byte_length=8,
            element_width=1,
            live_tuning=sdk.LiveTuningTableMeta(
                live_tunable=True,
                mode="table_overlay",
                protocol_meta={"capability": "2d_finisher"},
            ),
        ),
        _FakeTableDef(
            id="k_value",
            name="Base Fuel Schedule K-Value",
            address=0x00009170,
            byte_length=2,
            element_width=2,
            live_tuning=sdk.LiveTuningTableMeta(
                live_tunable=True,
                mode="direct_scalar",
                protocol_meta={
                    "capability": "direct_scalar",
                    "scalar_id": 0,
                    "sub_off": 0,
                },
            ),
        ),
        _FakeTableDef(
            id="lim_m2",
            name="Map 2 - Engine Speed Limit - Fuel Cut Caps",
            address=0x0013B4F4,
            byte_length=4,
            element_width=2,
            live_tuning=sdk.LiveTuningTableMeta(
                live_tunable=True,
                mode="context_scalar",
                context_selector={"active_map_slot": 1},
                protocol_meta={
                    "capability": "ms_limiter_shadow",
                    "scalar_id": 7,
                    "sub_off": 0,
                },
            ),
        ),
    ]
    rom_def = _FakeRomDef(
        rom_id=types.SimpleNamespace(xmlid="1ME3B"),
        live_tuning=rom_meta,
        tables=tables,
    )

    def _new_armed_mgr():
        model = lt_patch.LiveTuningModel(
            rom="1ME3B",
            config=cfg,
            rom_bytes=bytes(image),
            ms_fuel_cut_caps=tuple(bytes(image[0x00009266 : 0x00009266 + 4]) for _ in range(5)),
            ms_fuel_cut_curves=tuple(bytes(32) for _ in range(5)),
            ms_throttle_values=(0x1C00,) * 5,
        )
        tp = _ModelTransport(model)
        sess: Any = _FakeRomSession(rom_def, bytes(image))
        mgr = plugin_lt.VqLiveTuningManager(sess, tp, initial_active_map_slot=0)
        mgr.arm()
        return sess, tp, mgr

    # 1. Calm LOCAL ONLY: single-region flash_only table AND multi-segment DTC switch.
    sess, tp, mgr = _new_armed_mgr()
    before = tp.frames_sent
    sess.write(0x00014832, b"\x01\x02")
    sess.write_multi([(0x0001942C, bytes(12)), (0x0001603A, b"\x00\x00")])
    assert tp.frames_sent == before
    assert mgr.cell_state(0x00014832) == sdk.LiveSyncState.IDLE
    assert mgr.cell_state(0x0001942C) == sdk.LiveSyncState.IDLE
    assert mgr.cell_state(0x0001603A) == sdk.LiveSyncState.IDLE
    assert mgr.ram_diverged is False
    assert mgr.last_error == ""

    # 2. Strict fail-closed: unowned/unknown address -> FAILED + ram_diverged + last_error.
    sess, tp, mgr = _new_armed_mgr()
    before = tp.frames_sent
    sess.write(0x00015000, b"\x77")
    assert tp.frames_sent == before
    assert mgr.cell_state(0x00015000) == sdk.LiveSyncState.FAILED
    assert mgr.ram_diverged is True
    assert mgr.last_error != ""

    # 3. Strict fail-closed: out-of-window address on a live-marked table.
    sess, tp, mgr = _new_armed_mgr()
    before = tp.frames_sent
    sess.write(0x00005000, b"\x55")
    assert tp.frames_sent == before
    assert mgr.cell_state(0x00005000) == sdk.LiveSyncState.FAILED
    assert mgr.ram_diverged is True
    assert "outside allowed ECU calibration windows" in mgr.last_error

    # 4. Strict fail-closed: non-monotonic axis edit.
    sess, tp, mgr = _new_armed_mgr()
    before = tp.frames_sent
    sess.write(0x00013002, struct.pack(">H", 50))  # 100, 50, 300, 400 -> non-monotonic!
    assert tp.frames_sent == before
    assert mgr.cell_state(0x00013002) == sdk.LiveSyncState.FAILED
    assert mgr.ram_diverged is True
    assert "non-monotonic" in mgr.last_error

    # 5. Strict fail-closed: zero-divisor direct scalar (scalar_id 0 written to 0).
    sess, tp, mgr = _new_armed_mgr()
    before = tp.frames_sent
    sess.write(0x00009170, struct.pack(">H", 0))
    assert tp.frames_sent == before
    assert mgr.cell_state(0x00009170) == sdk.LiveSyncState.FAILED
    assert mgr.ram_diverged is True
    assert "zero value" in mgr.last_error

    # 6. Strict fail-closed: non-active map_slot MSCF limiter (active=0, edited=1).
    sess, tp, mgr = _new_armed_mgr()
    before = tp.frames_sent
    sess.write(0x0013B4F4, struct.pack(">H", 0x1E00))
    assert tp.frames_sent == before
    assert mgr.cell_state(0x0013B4F4) == sdk.LiveSyncState.FAILED
    assert mgr.ram_diverged is True
    assert "active ECU map slot" in mgr.last_error


def _rom_entry_to_fake_def(
    rom_entry: Mapping[str, Any],
    *,
    overlay: sdk.RomDefinitionOverlay | None = None,
) -> _FakeRomDef:
    width_map = {"uint8": 1, "int8": 1, "uint16": 2, "int16": 2, "uint32": 4, "int32": 4}

    def _mk_meta(
        raw_meta: Mapping[str, Any] | sdk.LiveTuningTableMeta | None,
    ) -> sdk.LiveTuningTableMeta:
        if isinstance(raw_meta, sdk.LiveTuningTableMeta):
            return raw_meta
        if raw_meta is None:
            return sdk.LiveTuningTableMeta()
        return sdk.LiveTuningTableMeta(
            live_tunable=bool(raw_meta.get("live_tunable", False)),
            mode=str(raw_meta.get("mode") or "flash_only"),
            protocol_meta=dict(raw_meta.get("protocol_meta") or {}),
            context_selector=dict(raw_meta.get("context_selector") or {}),
        )

    def _mk_axis(
        raw_ax: Mapping[str, Any] | None,
        *,
        override_meta: sdk.LiveTuningTableMeta | None = None,
    ) -> _FakeAxisDef | None:
        if raw_ax is None or raw_ax.get("kind") != "rom" or raw_ax.get("address") is None:
            return None
        aw = width_map.get(str(raw_ax.get("storage_type")), 1)
        alen = int(raw_ax.get("length") or 1)
        return _FakeAxisDef(
            kind="rom",
            name=str(raw_ax.get("name") or ""),
            address=int(raw_ax["address"]),
            byte_length=aw * alen,
            element_width=aw,
            live_tuning=_mk_meta(
                override_meta if override_meta is not None else raw_ax.get("live_tuning")
            ),
            mirrors=tuple(int(m) for m in (raw_ax.get("mirrors") or ())),
        )

    tables: list[_FakeTableDef] = []
    for tbl in rom_entry["tables"]:
        tid = str(tbl["id"])
        ttype = tbl["type"]
        ew = width_map.get(str(tbl.get("storage_type")), 1)
        bitwise_regions: tuple[tuple[int, int], ...] = ()
        bitwise_address_masks: tuple[tuple[int, int], ...] = ()
        switch_regions: tuple[tuple[int, int], ...] = ()
        if ttype == "BitwiseSwitch":
            mask_by_addr: dict[int, int] = {}
            for bit in tbl.get("bits") or ():
                raw_baddr = bit.get("address")
                baddr = int(raw_baddr) if raw_baddr is not None else int(tbl["address"])
                pos = int(bit["position"])
                mask_by_addr[baddr] = mask_by_addr.get(baddr, 0) | (1 << pos)
            bitwise_address_masks = tuple(mask_by_addr.items())
            bitwise_regions = tuple((addr, ew) for addr in mask_by_addr)
            anchor = (
                int(tbl["address"]) if tbl.get("address") is not None else next(iter(mask_by_addr))
            )
            blen = len(bitwise_regions) * ew
        elif ttype == "Switch" and any(st.get("segments") for st in (tbl.get("states") or ())):
            segs = tbl["states"][0]["segments"]
            switch_regions = tuple(
                (int(s["address"]), len(bytes.fromhex(s["data_hex"]))) for s in segs
            )
            anchor = switch_regions[0][0]
            blen = sum(length for _a, length in switch_regions)
        else:
            anchor = int(tbl["address"])
            blen = ew * int(tbl.get("size_x", 1)) * int(tbl.get("size_y", 1))
        ov_tbl_meta = overlay.table_live_tuning.get(tid) if overlay is not None else None
        ov_x_meta = overlay.axis_live_tuning.get((tid, "x")) if overlay is not None else None
        ov_y_meta = overlay.axis_live_tuning.get((tid, "y")) if overlay is not None else None
        tables.append(
            _FakeTableDef(
                id=tid,
                name=overlay.table_renames.get(tid, str(tbl["name"]))
                if overlay is not None
                else str(tbl["name"]),
                address=anchor,
                byte_length=blen,
                element_width=ew,
                live_tuning=_mk_meta(
                    ov_tbl_meta if ov_tbl_meta is not None else tbl.get("live_tuning")
                ),
                mirrors=tuple(int(m) for m in (tbl.get("mirrors") or ())),
                bit_mask=tbl.get("bit_mask"),
                endian=str(tbl.get("endian") or "big"),
                x_axis=_mk_axis(tbl.get("x_axis"), override_meta=ov_x_meta),
                y_axis=_mk_axis(tbl.get("y_axis"), override_meta=ov_y_meta),
                switch_regions=switch_regions,
                bitwise_regions=bitwise_regions,
                bitwise_address_masks=bitwise_address_masks,
            )
        )
    if overlay is not None and overlay.live_tuning is not None:
        rom_lt: sdk.LiveTuningRomMeta | None = overlay.live_tuning
    else:
        raw_rom_lt = rom_entry.get("live_tuning")
        rom_lt = (
            sdk.LiveTuningRomMeta(
                protocol=str(raw_rom_lt["protocol"]),
                allowed_windows=tuple(
                    (int(lo), int(hi)) for lo, hi in (raw_rom_lt.get("allowed_windows") or ())
                ),
                capabilities=frozenset(raw_rom_lt.get("capabilities") or ()),
                protocol_meta=dict(raw_rom_lt.get("protocol_meta") or {}),
            )
            if raw_rom_lt
            else None
        )
    return _FakeRomDef(
        rom_id=types.SimpleNamespace(xmlid=rom_entry["rom_id"]["xmlid"]),
        live_tuning=rom_lt,
        tables=tables,
    )


@pytest.mark.parametrize("rom_id", ("JK08A", "6GC0B"))
def test_live_tuning_ownership_index_handles_multi_address_dtc_without_phantom_overlaps(
    rom_id: str,
) -> None:
    """Every BitwiseSwitch byte must be owned as 1-byte flash_only with disjoint bit masks."""
    by_rom = rom_defs_pack.load_resolved_pack(ROM_DEFS_PATH)
    rom_entry = by_rom[rom_id]
    rom_def = _rom_entry_to_fake_def(rom_entry)
    sess: Any = _FakeRomSession(rom_def, bytes(0x180000))
    provider: Any = types.SimpleNamespace()
    mgr = plugin_lt.VqLiveTuningManager(sess, provider)

    bw_tables = [tbl for tbl in rom_def.tables if tbl.bitwise_address_masks]
    dtc_tables = [tbl for tbl in bw_tables if tbl.is_multi_address_bitwise]
    assert len(dtc_tables) >= 13

    for tbl in bw_tables:
        tbl_any: Any = tbl
        assert mgr._table_spans(tbl_any) == list(tbl.bitwise_regions)
        assert mgr.is_table_mapped(tbl.id) is False
        for addr, mask in tbl.bitwise_address_masks:
            owner = mgr._find_owner(addr)
            assert owner is not None, f"{rom_id}: DTC byte 0x{addr:05X} ({tbl.name}) unowned"
            assert owner.capability == "flash_only"
            assert owner.rom_addr == addr
            assert owner.byte_length == 1
            bw_entries = mgr._bitwise_owners_by_addr[addr]
            assert any(reg.table_id == tbl.id and m == mask for reg, m in bw_entries)

    # Disjoint bit masks across all shared BitwiseSwitch bytes.
    for addr, bw_entries in mgr._bitwise_owners_by_addr.items():
        seen_mask = 0
        for _reg, mask in bw_entries:
            assert (seen_mask & mask) == 0, f"{rom_id}: overlapping bitwise mask at 0x{addr:05X}"
            seen_mask |= mask

    # Single-address Knock Sensors must NOT overwrite its neighbor on JK08A 0x186FB via prefer=True.
    if rom_id == "JK08A":
        fb_owners = [reg.table_name for reg, _m in mgr._bitwise_owners_by_addr[0x186FB]]
        assert "Knock Sensors" in fb_owners
        assert len(fb_owners) >= 2
        fb_owner = mgr._find_owner(0x186FB)
        assert fb_owner is not None
        assert fb_owner.table_name == fb_owners[0]

    # No DTC ownership region may exceed 1 byte or overlap a ROM axis (e.g. 6GC0B 0x1C346).
    dtc_ids = {tbl.id for tbl in bw_tables}
    for reg in mgr._sorted_regions:
        if reg.table_id in dtc_ids:
            assert reg.byte_length == 1
    if rom_id == "6GC0B":
        axis_owner = mgr._find_owner(0x1C346)
        assert axis_owner is not None
        assert axis_owner.table_id not in dtc_ids
        assert not any(
            reg.table_id in dtc_ids and reg.rom_addr <= 0x1C346 < reg.rom_addr + reg.byte_length
            for reg in mgr._sorted_regions
        )


def test_live_tuning_shared_dtc_byte_bit_level_rejection_and_recovery() -> None:
    """Shared DTC bytes must attribute rejections and FAILED state strictly by bit mask."""
    by_rom = rom_defs_pack.load_resolved_pack(ROM_DEFS_PATH)
    image = bytearray(0x100000)
    image[0x00009284:0x00009286] = struct.pack(">H", 0x1234)  # Direct scalar 0 (live)
    image[0x000186CE] = 0xFF
    image[0x000186FB] = 0xFF

    cfg = lt_patch.default_jk08a_config()
    image[lt_patch.JK08A_CONFIG_ADDR : lt_patch.JK08A_CONFIG_ADDR + lt_patch.CONFIG_SIZE] = (
        lt_patch.encode_config(cfg)
    )
    ov_res = rom_overlays.VqRomDefinitionOverlayProvider().resolve_overlay(
        bytes(image), types.SimpleNamespace(rom_id=types.SimpleNamespace(xmlid="JK08A"))
    )
    assert ov_res is not None and ov_res.overlay is not None
    rom_def = _rom_entry_to_fake_def(by_rom["JK08A"], overlay=ov_res.overlay)
    model = lt_patch.LiveTuningModel(rom="JK08A", config=cfg, rom_bytes=bytes(image))
    tp = _ModelTransport(model)
    sess: Any = _FakeRomSession(rom_def, bytes(image))
    mgr = plugin_lt.VqLiveTuningManager(sess, tp)
    mgr.arm()

    by_name = {tbl.name: tbl for tbl in rom_def.tables}
    catalyst = by_name["Catalyst & Rear O2 Sensors"]
    misfire = by_name["Misfire & Ignition"]
    knock = by_name["Knock Sensors"]

    cat_ce_mask = dict(catalyst.bitwise_address_masks)[0x186CE]
    mis_ce_mask = dict(misfire.bitwise_address_masks)[0x186CE]
    assert (cat_ce_mask & 0x40) != 0  # P0420 (bit 6)
    assert mis_ce_mask == 0x80  # P0300 (bit 7)
    assert (cat_ce_mask & mis_ce_mask) == 0
    p0420_bit = 0x40

    # 1. Mixed live + Misfire P0300 Undo (Revert All -> arm -> Undo):
    #    must name ONLY Misfire & Ignition and mark ONLY Misfire FAILED (Catalyst stays IDLE).
    before_frames = tp.frames_sent
    sess.write_multi(
        [
            (0x00009284, struct.pack(">H", 0x1250)),
            (0x000186CE, bytes([0xFF ^ mis_ce_mask])),
        ],
        kind="undo",
    )
    assert tp.frames_sent == before_frames
    assert "Misfire & Ignition" in mgr.last_error
    assert "Catalyst" not in mgr.last_error
    assert mgr.table_state(misfire.id) == sdk.LiveSyncState.FAILED
    assert mgr.table_state(catalyst.id) == sdk.LiveSyncState.IDLE
    assert mgr.ram_diverged is True

    # 2. Calmly toggling Catalyst P0420 on the SAME byte must keep Misfire FAILED and Catalyst IDLE.
    sess.write(0x000186CE, bytes([0xFF ^ mis_ce_mask ^ p0420_bit]))
    assert tp.frames_sent == before_frames
    assert mgr.table_state(misfire.id) == sdk.LiveSyncState.FAILED
    assert mgr.table_state(catalyst.id) == sdk.LiveSyncState.IDLE

    # 3. Reverting Misfire P0300 back to stock while Catalyst P0420 stays modified
    #    clears Misfire's FAILED state without error.
    sess.write(0x000186CE, bytes([0xFF ^ p0420_bit]))
    assert mgr.table_state(misfire.id) == sdk.LiveSyncState.IDLE
    assert mgr.table_state(catalyst.id) == sdk.LiveSyncState.IDLE
    # Revert the live scalar back to stock -> ram_diverged and last_error clear completely.
    sess.write(0x00009284, struct.pack(">H", 0x1234))
    assert mgr.ram_diverged is False
    assert mgr.last_error == ""

    # 4. Single-address Knock Sensors sharing 0x186FB with neighbor:
    #    editing Knock Sensors bit names Knock Sensors and leaves neighbor IDLE, and vice versa.
    knock_fb_mask = dict(knock.bitwise_address_masks)[0x186FB]
    fb_neighbor = next(
        tbl
        for tbl in rom_def.tables
        if tbl.id != knock.id and 0x186FB in dict(tbl.bitwise_address_masks)
    )
    neighbor_fb_mask = dict(fb_neighbor.bitwise_address_masks)[0x186FB]
    assert (knock_fb_mask & neighbor_fb_mask) == 0

    sess.write_multi(
        [
            (0x00009284, struct.pack(">H", 0x1260)),
            (0x000186FB, bytes([0xFF ^ knock_fb_mask])),
        ]
    )
    assert "Knock Sensors" in mgr.last_error
    assert fb_neighbor.name not in mgr.last_error
    assert mgr.table_state(knock.id) == sdk.LiveSyncState.FAILED
    assert mgr.table_state(fb_neighbor.id) == sdk.LiveSyncState.IDLE

    # Revert both and test neighbor bit on 0x186FB.
    sess.write_multi(
        [
            (0x00009284, struct.pack(">H", 0x1234)),
            (0x000186FB, bytes([0xFF])),
        ]
    )
    assert mgr.table_state(knock.id) == sdk.LiveSyncState.IDLE
    assert mgr.ram_diverged is False

    sess.write_multi(
        [
            (0x00009284, struct.pack(">H", 0x1270)),
            (0x000186FB, bytes([0xFF ^ neighbor_fb_mask])),
        ]
    )
    assert fb_neighbor.name in mgr.last_error
    assert "Knock Sensors" not in mgr.last_error
    assert mgr.table_state(fb_neighbor.id) == sdk.LiveSyncState.FAILED
    assert mgr.table_state(knock.id) == sdk.LiveSyncState.IDLE


def test_live_tuning_provider_forwards_data_pack_vqbh_anchors(tmp_path: Path) -> None:
    """live_tuning_types drops hardcoded anchor table and forwards data_pack anchors."""
    assert not hasattr(plugin_lt_types, "_VQBH_CANDIDATE_ANCHORS_BY_SIZE")
    anchor, pool, size, cfg_addr = 0x000F0000, 0xFFFF6200, 2048, 0x000D5400
    (tmp_path / "rom-defs").mkdir()
    idx = {
        "schema_version": 1,
        "pack_format": "sharded-v1",
        "shards": [{"file": "c.romdef.json", "roms": ["JK08A"]}],
        "code_layouts": [{"flash_size": 0x100000, "header_anchor_addr": anchor}],
    }
    (tmp_path / "rom-defs" / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    custom_pack = plugin_dp.load_data_pack(tmp_path)
    image = bytearray(0x100000)
    blob = encode_vqbh(
        VqBuildHeader(
            code_layout_id="custom1m",
            checksum_layout_id="sh7058_7mfkavn86",
            features_mask=vqbh.mask_from_features(["live_tuning"]),
            sections=(SectionEntry("LT_CFG", cfg_addr, lt_patch.CONFIG_SIZE),),
            lt_pool_ram_base=pool,
            lt_pool_size=size,
            anchor_addr=anchor,
        )
    )
    image[anchor : anchor + len(blob)] = blob
    rom_def = _FakeRomDef(
        rom_id=types.SimpleNamespace(xmlid="JK08A"),
        live_tuning=sdk.LiveTuningRomMeta(protocol="vq_ramtune_v1", protocol_meta={}),
        tables=[],
    )
    sess: Any = _FakeRomSession(rom_def, bytes(image))
    dummy: Any = types.SimpleNamespace()
    no_dp = plugin_lt.VqLiveTuningProvider().create_manager(sess, dummy, transport=dummy)
    assert (no_dp._pool_base, no_dp._pool_size, no_dp._config_addr()) == (0, 0, None)
    p_late = plugin_lt.VqLiveTuningProvider()
    p_late.set_data_pack(custom_pack)
    for provider in (plugin_lt.VqLiveTuningProvider(data_pack=custom_pack), p_late):
        mgr = provider.create_manager(sess, dummy, transport=dummy)
        assert (mgr._pool_base, mgr._pool_size, mgr._config_addr()) == (pool, size, cfg_addr)
