"""Fleet Live Tuning (LTCF v1) coverage across all 33 qualified layouts and plugin providers."""

from __future__ import annotations

import struct
import types
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import nulz_studio_sdk as sdk
import pytest
from romcore import layout_model, rom_defs_pack, rom_homology

from tools.nulz_vq_plugin import live_tuning as plugin_lt
from tools.nulz_vq_plugin.live_tuning_types import VQ_LIVE_TUNING_SUPPORTED_ECUS
from tools.nulz_vq_plugin.plugin import VqPlatformPlugin, create_plugin
from tools.protocols import live_tuning_protocol as ltp
from tools.rom_builder import identify, load_patch_pack_index
from tools.rom_builder.codecs import decode_ltcf_config

if TYPE_CHECKING:
    from collections.abc import Mapping

ROOT = Path(__file__).resolve().parents[2]
PATCH_PACK_DIR = ROOT / "defs" / "patch-pack"
ROM_DEFS_DIR = ROOT / "defs" / "rom-defs"
ZERO_TABLE_FREE_ICC_ROMS = frozenset({"1BF2A", "1CA5A", "1CJ1A", "1CJ1B"})

_WIDTH_BY_STORAGE: Mapping[str, int] = {
    "uint8": 1,
    "int8": 1,
    "uint16": 2,
    "int16": 2,
    "uint32": 4,
    "int32": 4,
}


@dataclass(frozen=True)
class _FleetAxisDef:
    kind: str
    name: str
    address: int
    byte_length: int
    element_width: int
    live_tuning: sdk.LiveTuningTableMeta
    mirrors: tuple[int, ...] = ()

    @property
    def all_addresses(self) -> tuple[int, ...]:
        return (self.address, *self.mirrors)


@dataclass(frozen=True)
class _FleetTableDef:
    id: str
    name: str
    address: int
    byte_length: int
    element_width: int
    live_tuning: sdk.LiveTuningTableMeta
    mirrors: tuple[int, ...] = ()
    bit_mask: int | None = None
    endian: str = "big"
    x_axis: _FleetAxisDef | None = None
    y_axis: _FleetAxisDef | None = None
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


@dataclass
class _FleetRomDef:
    rom_id: object
    live_tuning: sdk.LiveTuningRomMeta | None
    tables: list[_FleetTableDef]

    def table_by_id(self, table_id: str) -> _FleetTableDef | None:
        for tbl in self.tables:
            if tbl.id == table_id:
                return tbl
        return None


class _FleetRomSession:
    def __init__(self, definition: _FleetRomDef, image: bytes) -> None:
        self.definition = definition
        self.stock_bytes = bytes(image)
        self.working = bytearray(image)
        self._listeners: list[Any] = []

    def add_transaction_listener(self, listener: Any) -> None:
        if listener not in self._listeners:
            self._listeners.append(listener)

    def remove_transaction_listener(self, listener: Any) -> None:
        if listener in self._listeners:
            self._listeners.remove(listener)


class _SimulatedLtTransport:
    """Lightweight in-memory Live Tuning transport backed by a built ROM's LTCF record."""

    def __init__(self, rom_bytes: bytes, config_addr: int, rom_def: _FleetRomDef) -> None:
        cfg = decode_ltcf_config(rom_bytes[config_addr : config_addr + 128])
        self.cfg = cfg
        self.locked = True
        self.pool = bytearray(cfg.pool_size)
        self.scalar_shadow = bytearray(64)
        self.ms_limiter_shadow = bytearray(44)
        self.redirect_table = bytearray(ltp.MAX_SLOTS * 12)

        pm = rom_def.live_tuning.protocol_meta if rom_def.live_tuning is not None else {}
        direct_scalars = pm.get("direct_scalars") or ()

        # Seed scalar shadow from static scalar ROM addresses.
        for item in direct_scalars:
            if item.get("requires_mscf"):
                continue
            rom_addr = item.get("rom_addr")
            if rom_addr is None:
                continue
            shadow_off = int(item["shadow_off"])
            total_bytes = int(item.get("total_bytes") or item["width"])
            self.scalar_shadow[shadow_off : shadow_off + total_bytes] = rom_bytes[
                int(rom_addr) : int(rom_addr) + total_bytes
            ]

        # Seed Map 1 (slot 0) MSCF limiter shadow from the resolved ROM definition tables.
        map0_by_sid: dict[int, _FleetTableDef] = {}
        for tbl in rom_def.tables:
            meta = tbl.live_tuning
            if (meta.protocol_meta or {}).get("capability") != "ms_limiter_shadow":
                continue
            if (meta.context_selector or {}).get("active_map_slot") == 0:
                sid = meta.protocol_meta.get("scalar_id")
                if sid is not None:
                    map0_by_sid[int(sid)] = tbl

        for item in direct_scalars:
            if not item.get("requires_mscf"):
                continue
            sid = int(item["scalar_id"])
            tbl = map0_by_sid.get(sid)
            if tbl is None:
                continue
            base_sub = int((tbl.live_tuning.protocol_meta or {}).get("sub_off") or 0)
            shadow_off = int(item["shadow_off"])
            width = int(item["width"])
            for sub_off in item.get("allowed_sub_offs") or (0,):
                rel = int(sub_off) - base_sub
                buf_off = shadow_off + int(sub_off)
                if rel >= 0 and rel + width <= tbl.byte_length and buf_off + width <= 44:
                    self.ms_limiter_shadow[buf_off : buf_off + width] = rom_bytes[
                        tbl.address + rel : tbl.address + rel + width
                    ]

    def hello(self, page: int) -> ltp.HelloPage0 | ltp.HelloPage1 | ltp.HelloPage2:
        if page == 0:
            return ltp.HelloPage0(
                protocol_version=self.cfg.protocol_version,
                pool_size=self.cfg.pool_size,
                locked=self.locked,
                stream_active=False,
                resp_overrun=False,
                active_count=0,
            )
        if page == 1:
            return ltp.HelloPage1(build_fingerprint=self.cfg.build_fingerprint)
        return ltp.HelloPage2(
            max_slots=self.cfg.max_slots,
            scalar_count=self.cfg.scalar_count,
            cap_flags=self.cfg.cap_flags,
        )

    def unlock(self, key: int, mode: int = ltp.UNLOCK_MODE_UNLOCK) -> int:
        if key != self.cfg.session_key:
            return int(ltp.Status.ERR_ARG)
        self.locked = mode != ltp.UNLOCK_MODE_UNLOCK
        return int(ltp.Status.OK)

    def discover_slots(self) -> list[tuple[int, int, int, int, int, int]]:
        return []

    def read_bytes(self, region: int, offset: int, length: int) -> bytes:
        if region == ltp.READ_REGION_POOL:
            return bytes(self.pool[offset : offset + length])
        if region == ltp.READ_REGION_SCALARS:
            return bytes(self.scalar_shadow[offset : offset + length])
        if region == ltp.READ_REGION_MS_LIMITERS:
            return bytes(self.ms_limiter_shadow[offset : offset + length])
        if region == ltp.READ_REGION_REDIRECT_TABLE:
            return bytes(self.redirect_table[offset : offset + length])
        raise ValueError(f"unsupported region {region}")

    @staticmethod
    def default_session_key_for_fingerprint(fingerprint: int) -> int:
        return plugin_lt.default_session_key_for_fingerprint(fingerprint)


def _make_axis_def(
    raw_ax: Mapping[str, Any] | None,
    meta: sdk.LiveTuningTableMeta | None,
) -> _FleetAxisDef | None:
    if raw_ax is None or raw_ax.get("kind") != "rom" or raw_ax.get("address") is None:
        return None
    aw = _WIDTH_BY_STORAGE.get(str(raw_ax.get("storage_type")), 1)
    alen = int(raw_ax.get("length") or 1)
    return _FleetAxisDef(
        kind="rom",
        name=str(raw_ax.get("name") or ""),
        address=int(raw_ax["address"]),
        byte_length=aw * alen,
        element_width=aw,
        live_tuning=meta if meta is not None else sdk.LiveTuningTableMeta(),
        mirrors=tuple(int(m) for m in (raw_ax.get("mirrors") or ())),
    )


def _build_merged_rom_def(
    rom_entry: Mapping[str, Any],
    overlay: sdk.RomDefinitionOverlay | None,
) -> _FleetRomDef:
    tables: list[_FleetTableDef] = []
    for tbl in rom_entry["tables"]:
        tid = str(tbl["id"])
        ttype = str(tbl["type"])
        ew = _WIDTH_BY_STORAGE.get(str(tbl.get("storage_type")), 1)
        bw_regions: tuple[tuple[int, int], ...] = ()
        bw_masks: tuple[tuple[int, int], ...] = ()
        sw_regions: tuple[tuple[int, int], ...] = ()
        if ttype == "BitwiseSwitch":
            mask_by_addr: dict[int, int] = {}
            for bit in tbl.get("bits") or ():
                raw_baddr = bit.get("address")
                baddr = int(raw_baddr) if raw_baddr is not None else int(tbl["address"])
                mask_by_addr[baddr] = mask_by_addr.get(baddr, 0) | (1 << int(bit["position"]))
            bw_masks = tuple(mask_by_addr.items())
            bw_regions = tuple((addr, ew) for addr in mask_by_addr)
            anchor = (
                int(tbl["address"]) if tbl.get("address") is not None else next(iter(mask_by_addr))
            )
            blen = len(bw_regions) * ew
        elif ttype == "Switch" and any(st.get("segments") for st in (tbl.get("states") or ())):
            segs = tbl["states"][0]["segments"]
            sw_regions = tuple((int(s["address"]), len(bytes.fromhex(s["data_hex"]))) for s in segs)
            anchor = sw_regions[0][0]
            blen = sum(length for _addr, length in sw_regions)
        else:
            anchor = int(tbl["address"])
            blen = ew * int(tbl.get("size_x", 1)) * int(tbl.get("size_y", 1))

        tbl_lt = (
            overlay.table_live_tuning.get(tid) if overlay is not None else None
        ) or sdk.LiveTuningTableMeta()
        x_lt = overlay.axis_live_tuning.get((tid, "x")) if overlay is not None else None
        y_lt = overlay.axis_live_tuning.get((tid, "y")) if overlay is not None else None
        tables.append(
            _FleetTableDef(
                id=tid,
                name=(
                    overlay.table_renames.get(tid, str(tbl["name"]))
                    if overlay is not None
                    else str(tbl["name"])
                ),
                address=anchor,
                byte_length=blen,
                element_width=ew,
                live_tuning=tbl_lt,
                mirrors=tuple(int(m) for m in (tbl.get("mirrors") or ())),
                bit_mask=tbl.get("bit_mask"),
                endian=str(tbl.get("endian") or "big"),
                x_axis=_make_axis_def(tbl.get("x_axis"), x_lt),
                y_axis=_make_axis_def(tbl.get("y_axis"), y_lt),
                switch_regions=sw_regions,
                bitwise_regions=bw_regions,
                bitwise_address_masks=bw_masks,
            )
        )

    if overlay is not None:
        for added in overlay.added_tables:
            raw_tbl = added.definition if isinstance(added, sdk.OverlayTableSpec) else added
            tid = str(raw_tbl["id"])
            ew = _WIDTH_BY_STORAGE.get(str(raw_tbl.get("storage_type")), 1)
            anchor = int(raw_tbl["address"])
            blen = ew * int(raw_tbl.get("size_x", 1)) * int(raw_tbl.get("size_y", 1))
            tables.append(
                _FleetTableDef(
                    id=tid,
                    name=str(raw_tbl["name"]),
                    address=anchor,
                    byte_length=blen,
                    element_width=ew,
                    live_tuning=overlay.table_live_tuning.get(tid) or sdk.LiveTuningTableMeta(),
                    x_axis=_make_axis_def(
                        raw_tbl.get("x_axis"), overlay.axis_live_tuning.get((tid, "x"))
                    ),
                    y_axis=_make_axis_def(
                        raw_tbl.get("y_axis"), overlay.axis_live_tuning.get((tid, "y"))
                    ),
                )
            )

    return _FleetRomDef(
        rom_id=types.SimpleNamespace(xmlid=str(rom_entry["rom_id"]["xmlid"])),
        live_tuning=overlay.live_tuning if overlay is not None else None,
        tables=tables,
    )


@pytest.fixture(scope="module")
def vq_plugin() -> VqPlatformPlugin:
    return create_plugin()


@pytest.fixture(scope="module")
def rom_defs_by_rom() -> Mapping[str, Mapping[str, Any]]:
    return rom_defs_pack.load_resolved_pack(ROM_DEFS_DIR)


@pytest.fixture(scope="module")
def physical_sh7059_prefix() -> bytes:
    return bytes(rom_homology.load_image("1PN5B").data[:0x8200])


def test_vq_live_tuning_supported_ecus_exact_fleet_parity() -> None:
    """VQ_LIVE_TUNING_SUPPORTED_ECUS matches all 177 live-tunable ROMs across 33 layouts."""
    assert len(VQ_LIVE_TUNING_SUPPORTED_ECUS) == 177
    assert list(VQ_LIVE_TUNING_SUPPORTED_ECUS) == sorted(set(VQ_LIVE_TUNING_SUPPORTED_ECUS))

    idx = load_patch_pack_index(PATCH_PACK_DIR)
    assert len(idx["layouts"]) == 33
    all_patch_pack_roms = {
        str(rom).upper() for entry in idx["layouts"].values() for rom in entry["roms"]
    }
    assert len(all_patch_pack_roms) == 181
    assert set(VQ_LIVE_TUNING_SUPPORTED_ECUS) == all_patch_pack_roms - ZERO_TABLE_FREE_ICC_ROMS
    assert ZERO_TABLE_FREE_ICC_ROMS.isdisjoint(VQ_LIVE_TUNING_SUPPORTED_ECUS)

    model = layout_model.load_layout_model()
    deferred_6gg0c_roms = set(model.code_layout("6gg0c").roms)
    assert len(deferred_6gg0c_roms) == 6
    assert deferred_6gg0c_roms.isdisjoint(VQ_LIVE_TUNING_SUPPORTED_ECUS)


@pytest.mark.parametrize(
    ("rom_id", "expected_scalar_count"),
    [
        ("1ND0A", 10),
        ("JK78C", 10),
        ("1MY2A", 10),
        ("6GA0B", 10),
        ("1EK7A", 10),
        ("1BA0A", 9),
        ("JL20A", 9),
    ],
)
def test_overlay_and_live_tuning_manager_arm_across_representative_archetypes(
    vq_plugin: VqPlatformPlugin,
    rom_defs_by_rom: Mapping[str, Mapping[str, Any]],
    physical_sh7059_prefix: bytes,
    rom_id: str,
    expected_scalar_count: int,
) -> None:
    """Verify overlay resolution, ownership disjointness, Dual-MAF pairs, and arm() end-to-end."""
    raw = rom_homology.load_image(rom_id).data
    stock = (
        bytes(physical_sh7059_prefix + raw[0x8200:])
        if identify.is_synthetic_donor_prefix(raw)
        else raw
    )

    built = vq_plugin.rom_builder_provider.build(
        stock,
        sdk.RomBuilderRequest(selected_features=("map_switching", "live_tuning")),
    )
    assert built.checksum_report is not None and built.checksum_report.valid is True

    base_stub = types.SimpleNamespace(rom_id=types.SimpleNamespace(xmlid=rom_id))
    ov_res = vq_plugin.overlay_provider.resolve_overlay(built.rom_bytes, base_stub)
    assert ov_res is not None and ov_res.overlay is not None
    overlay = ov_res.overlay
    lt_meta = overlay.live_tuning
    assert lt_meta is not None
    assert lt_meta.protocol == "vq_ramtune_v1"

    pm = lt_meta.protocol_meta
    config_addr = int(pm["config_addr"])
    pool_base = int(pm["pool_base"])
    pool_size = int(pm["pool_size"])
    assert config_addr == built.manifest["sections"]["LT_CFG"]["base"]
    assert pool_base == built.manifest["lt_pool_ram_base"]
    assert pool_size == built.manifest["lt_pool_size"]
    assert pool_size >= 2176
    assert 0xFFFE8000 <= pool_base < 0xFFFFC000
    assert built.rom_bytes[config_addr : config_addr + 4] == b"LTCF"

    direct_scalars = pm["direct_scalars"]
    assert len(direct_scalars) == expected_scalar_count
    assert [int(s["scalar_id"]) for s in direct_scalars] == list(range(expected_scalar_count))

    # Dual-MAF linked pairs are symmetric and point to two distinct hooked_implicit_1d tables.
    rom_entry = rom_defs_by_rom[rom_id]
    addr_by_tid = {
        str(tbl["id"]): int(tbl["address"])
        for tbl in rom_entry["tables"]
        if tbl.get("address") is not None
    }
    linked_pairs = [
        (tid, meta)
        for tid, meta in overlay.table_live_tuning.items()
        if meta.protocol_meta.get("linked_addresses")
    ]
    assert len(linked_pairs) == 2
    (tid_a, meta_a), (tid_b, meta_b) = linked_pairs
    addr_a, addr_b = addr_by_tid[tid_a], addr_by_tid[tid_b]
    assert addr_a != addr_b
    assert meta_a.mode == "ram_overlay" and meta_b.mode == "ram_overlay"
    assert meta_a.protocol_meta["capability"] == "hooked_implicit_1d"
    assert meta_b.protocol_meta["capability"] == "hooked_implicit_1d"
    assert meta_a.protocol_meta["linked_addresses"] == [addr_b]
    assert meta_b.protocol_meta["linked_addresses"] == [addr_a]

    # Full merged ROM definition yields strictly non-overlapping table/axis ownership.
    rom_def = _build_merged_rom_def(rom_entry, overlay)
    assert vq_plugin.live_tuning_provider.supports_rom(rom_def) is True

    transport = _SimulatedLtTransport(built.rom_bytes, config_addr, rom_def)
    transport_arg: Any = transport
    session: Any = _FleetRomSession(rom_def, built.rom_bytes)
    dummy_ctrl: Any = types.SimpleNamespace()
    mgr = vq_plugin.live_tuning_provider.create_manager(
        session,
        dummy_ctrl,
        transport=transport_arg,
        initial_active_map_slot=0,
    )

    assert len(mgr._sorted_regions) > 0
    for prev, curr in zip(mgr._sorted_regions, mgr._sorted_regions[1:], strict=False):
        assert prev.rom_addr + prev.byte_length <= curr.rom_addr, (
            f"{rom_id}: overlapping ownership between {prev.table_id} "
            f"[{prev.rom_addr:#x}..{prev.rom_addr + prev.byte_length:#x}) and "
            f"{curr.table_id} [{curr.rom_addr:#x}..{curr.rom_addr + curr.byte_length:#x})"
        )
    for addr, entries in mgr._bitwise_owners_by_addr.items():
        seen_mask = 0
        for _reg, mask in entries:
            assert (seen_mask & mask) == 0, f"{rom_id}: overlapping bitwise mask at {addr:#x}"
            seen_mask |= mask

    # End-to-end arm() handshake verifies LTCF fingerprint, unlocks, and binds pool cleanly.
    status = mgr.arm()
    assert status.armed is True
    assert status.connected is True
    assert status.ram_diverged is False
    assert mgr.pool_size == pool_size == transport.cfg.pool_size
    assert status.resources[1].total == pool_size
    assert status.fingerprint_hex == f"0x{transport.cfg.build_fingerprint:08X}"

    # Fail-closed arm() rejection when local LTCF build_fingerprint disagrees with ECU.
    bad_img = bytearray(built.rom_bytes)
    struct.pack_into(">I", bad_img, config_addr + 0x0C, transport.cfg.build_fingerprint ^ 0x1234)
    bad_session: Any = _FleetRomSession(rom_def, bytes(bad_img))
    bad_mgr = vq_plugin.live_tuning_provider.create_manager(
        bad_session, dummy_ctrl, transport=transport_arg, initial_active_map_slot=0
    )
    with pytest.raises(sdk.LiveTuningError, match="build_fingerprint mismatch"):
        bad_mgr.arm()


@pytest.mark.parametrize("rom_id", ("1BF2A", "1CA5A", "1CJ1A", "1CJ1B"))
def test_four_icc_roms_fail_closed_in_plugin_providers(
    vq_plugin: VqPlatformPlugin,
    rom_defs_by_rom: Mapping[str, Mapping[str, Any]],
    rom_id: str,
) -> None:
    """Zero-table-free ICC ROMs fail closed for live_tuning across all plugin providers."""
    assert rom_id not in VQ_LIVE_TUNING_SUPPORTED_ECUS

    raw = rom_homology.load_image(rom_id).data
    builder_prov = vq_plugin.rom_builder_provider

    insp = builder_prov.inspect(raw)
    assert insp is not None and insp.supported is True
    lt_feat = insp.feature_by_id("live_tuning")
    ct_feat = insp.feature_by_id("can_telemetry")
    assert lt_feat is not None and lt_feat.available is False
    assert ct_feat is not None and ct_feat.available is True

    for features in (("live_tuning",), ("can_telemetry", "live_tuning")):
        req = sdk.RomBuilderRequest(selected_features=features)
        plan = builder_prov.plan(raw, req)
        assert plan.valid is False
        with pytest.raises(sdk.RomBuilderFeatureSelectionError):
            builder_prov.build(raw, req)

    stock_def = _build_merged_rom_def(rom_defs_by_rom[rom_id], overlay=None)
    assert vq_plugin.live_tuning_provider.supports_rom(stock_def) is False
    ov_res = vq_plugin.overlay_provider.resolve_overlay(raw, stock_def)
    assert ov_res is None or ov_res.overlay is None


def test_non_legacy_rom_never_falls_back_to_jk08a_hr_scalar_specs(
    vq_plugin: VqPlatformPlugin,
    rom_defs_by_rom: Mapping[str, Mapping[str, Any]],
) -> None:
    """Non-legacy layouts (e.g. 1ND0A) must never fall back to JK08A HR scalar descriptors."""
    raw = rom_homology.load_image("1ND0A").data
    built = vq_plugin.rom_builder_provider.build(
        raw, sdk.RomBuilderRequest(selected_features=("live_tuning",))
    )
    base_stub = types.SimpleNamespace(rom_id=types.SimpleNamespace(xmlid="1ND0A"))
    ov_res = vq_plugin.overlay_provider.resolve_overlay(built.rom_bytes, base_stub)
    assert ov_res is not None and ov_res.overlay is not None

    rom_def = _build_merged_rom_def(rom_defs_by_rom["1ND0A"], ov_res.overlay)
    assert rom_def.live_tuning is not None
    config_addr = int(rom_def.live_tuning.protocol_meta["config_addr"])
    session: Any = _FleetRomSession(rom_def, built.rom_bytes)
    dummy_tp: Any = _SimulatedLtTransport(built.rom_bytes, config_addr, rom_def)
    mgr = plugin_lt.VqLiveTuningManager(session, dummy_tp, initial_active_map_slot=0)

    # 1ND0A LT-only has direct_scalars 0..6 only; IDs 7/8/9 must return None (not JK08A HR specs).
    assert mgr._scalar_spec(0) is not None
    assert mgr._scalar_spec(7) is None
    assert mgr._scalar_spec(8) is None
    assert mgr._scalar_spec(9) is None
    assert mgr._is_mscf_scalar_id(7) is True
    assert mgr._is_mscf_scalar_id(8) is True

    # Even with empty direct_scalars metadata, 1ND0A must not inherit JK08A fallback scalars.
    empty_pm = dict(rom_def.live_tuning.protocol_meta)
    empty_pm["direct_scalars"] = []
    empty_lt = sdk.LiveTuningRomMeta(
        protocol=rom_def.live_tuning.protocol,
        protocol_meta=empty_pm,
    )
    empty_def = _FleetRomDef(rom_id=rom_def.rom_id, live_tuning=empty_lt, tables=rom_def.tables)
    empty_session: Any = _FleetRomSession(empty_def, built.rom_bytes)
    empty_mgr = plugin_lt.VqLiveTuningManager(empty_session, dummy_tp, initial_active_map_slot=0)
    assert empty_mgr._all_scalar_specs() == ()
    assert empty_mgr._scalar_spec(0) is None
