"""Contract and plugin-loader tests for 31000-JK04C TCM ROM definitions."""

from __future__ import annotations

import struct
import types
from pathlib import Path
from typing import Any

from romcore import rom as romkit
from romcore import rom_defs_pack

from tools.mapkit import calibrator_descriptions, editor_ranges, tcm_definitions
from tools.mapkit.tcm_jk04c_types import JK04C_WRITABLE_RANGES
from tools.nulz_vq_plugin import build_plugin_zip, data_pack
from tools.nulz_vq_plugin import plugin as plugin_mod
from tools.nulz_vq_plugin.checksums import BoschMpc555ChecksumProvider

ROOT = Path(__file__).resolve().parents[3]
DEFS = ROOT / "defs"


def test_jk04c_definition_pack_partitions_and_stock_binding() -> None:
    resolved = rom_defs_pack.load_resolved_pack(DEFS / "rom-defs")
    assert "JK04C" in resolved
    jk04c = resolved["JK04C"]

    rom_id = jk04c["rom_id"]
    assert rom_id["xmlid"] == "JK04C"
    assert rom_id["internal_id_address"] == 0x054EC8
    assert rom_id["internal_id_string"] == "JK04CRX2339"
    assert rom_id["memmodel"] == "MPC555"
    assert rom_id["endian"] == "big"
    assert rom_id["file_size"] == 0x70000
    assert rom_id["checksum_module"] == "bosch-mpc555"
    assert jk04c["checksum_layout"] is None

    # Internal ID string matches stock binary verbatim.
    stock = romkit.load("JK04C").data
    id_addr = rom_id["internal_id_address"]
    id_bytes = rom_id["internal_id_string"].encode("ascii")
    assert stock[id_addr : id_addr + len(id_bytes)] == id_bytes

    # Every table tags COBB0202 vs DAC14933 explicitly in category and calibrator description.
    tables = jk04c["tables"]
    types_seen = {t["type"] for t in tables}
    assert {"1D", "2D", "3D", "Switch"}.issubset(types_seen)

    cobb_count = 0
    dac_count = 0
    for tbl in tables:
        cat = tbl["category"]
        desc = tbl["description"]
        assert calibrator_descriptions.find_hygiene_violations(desc) == []
        if cat.startswith("TCM [COBB0202] / "):
            assert desc.startswith("[COBB0202]")
            cobb_count += 1
        elif cat.startswith("TCM [DAC14933] / "):
            assert desc.startswith("[DAC14933]")
            dac_count += 1
        else:
            raise AssertionError(f"missing partition tag on {tbl['name']!r}: {cat!r}")
    assert cobb_count > 50
    assert dac_count >= 15

    # Verify KB-aligned geometry on corrected const vectors and Switch storage types.
    by_name = {t["name"]: t for t in tables}
    manual_floors = by_name["TCM Manual-Range Steady Line-Pressure Floors"]
    assert manual_floors["type"] == "2D"
    assert manual_floors["size_x"] == 3
    ds_mode1 = by_name["TCM ASC DS TCC Mode-1 Sportiness Threshold"]
    assert ds_mode1["type"] == "2D"
    assert ds_mode1["size_x"] == 2

    # Every Switch storage_type byte length matches every state's data_hex and stock bytes.
    switches = [t for t in tables if t["type"] == "Switch"]
    assert len(switches) == 2
    for sw in switches:
        expected_len = editor_ranges.STORAGE_BYTES[sw["storage_type"]] * sw["size_x"] * sw["size_y"]
        for state in sw["states"]:
            assert len(bytes.fromhex(state["data_hex"])) == expected_len
        stock_state = bytes.fromhex(sw["states"][0]["data_hex"])
        assert stock[sw["address"] : sw["address"] + expected_len] == stock_state

    # Every writable table/axis/switch fits inside JK04C calibration spans (never bootloader/code).
    editor_ranges.require_json_coverage("JK04C", jk04c, JK04C_WRITABLE_RANGES)

    # Freshly generated entry matches tracked defs/rom-defs/jk04c.romdef.json byte-for-byte.
    doc = rom_defs_pack.load_pack_document(DEFS / "rom-defs")
    tracked_jk04c = next(r for r in doc["roms"] if r["rom_id"]["xmlid"] == "JK04C")
    assert tcm_definitions.build_jk04c_rom_entry() == tracked_jk04c

    # Exact-code sibling JK04D inherits JK04C's table set and validates against its own stock ROM.
    assert "JK04D" in resolved
    tracked_jk04d = next(r for r in doc["roms"] if r["rom_id"]["xmlid"] == "JK04D")
    assert tracked_jk04d.get("inherits_tables_from") == "JK04C"
    assert "tables" not in tracked_jk04d
    jk04d = resolved["JK04D"]
    assert jk04d["rom_id"]["xmlid"] == "JK04D"
    assert jk04d["rom_id"]["ecu_id"] == "31000-JK04D"
    assert jk04d["rom_id"]["internal_id_address"] == 0x054EC8
    assert jk04d["rom_id"]["internal_id_string"] == "JK04DRX2502"
    assert jk04d["rom_id"]["checksum_module"] == "bosch-mpc555"
    assert jk04d["tables"] == jk04c["tables"]
    jk04d_stock = romkit.load("JK04D").data
    assert jk04d_stock[0x054EC8 : 0x054EC8 + 11] == b"JK04DRX2502"
    built_jk04d = tcm_definitions.build_tcm_rom_entry("JK04D")
    assert built_jk04d["rom_id"] == tracked_jk04d["rom_id"]
    assert built_jk04d["tables"] == tracked_jk04c["tables"]
    editor_ranges.require_json_coverage("JK04D", built_jk04d, JK04C_WRITABLE_RANGES)


def test_jk04c_loads_through_data_pack_zip_and_plugin_checksum_roundtrip(tmp_path: Path) -> None:
    # 1. Repository data pack & packaged plugin ZIP both resolve JK04C cleanly.
    repo_pack = data_pack.load_data_pack(ROOT)
    repo_doc = repo_pack.load_rom_defs()
    assert repo_doc is not None
    repo_by_id = rom_defs_pack.resolve_pack_roms(repo_doc)
    assert "JK04C" in repo_by_id
    assert "JK04D" in repo_by_id

    summary = build_plugin_zip.build_plugin_archive(output_dir=tmp_path / "dist", repo_root=ROOT)
    assert summary.version == plugin_mod.VQ_PLUGIN_VERSION
    zip_pack = data_pack.load_data_pack_from_zip(summary.zip_path)
    zip_doc = zip_pack.load_rom_defs()
    assert zip_doc is not None
    zip_by_id = rom_defs_pack.resolve_pack_roms(zip_doc)
    assert zip_by_id["JK04C"] == repo_by_id["JK04C"]
    assert zip_by_id["JK04D"] == repo_by_id["JK04D"]

    # 2. VqPlatformPlugin registers BoschMpc555ChecksumProvider alongside Hitachi/Nissan providers.
    registered_checksums: list[Any] = []

    class _MinCtx:
        def __getattr__(self, _name: str) -> Any:
            return lambda *_args, **_kwargs: None

        def register_checksum(self, provider: Any) -> None:
            registered_checksums.append(provider)

    plugin = plugin_mod.create_plugin(data_pack=repo_pack)
    ctx: Any = _MinCtx()
    plugin.register_core(ctx)
    bosch = next(p for p in registered_checksums if isinstance(p, BoschMpc555ChecksumProvider))

    # 3. Simulate editor edit of a DAC14933 table + COBB0202 scalar + Bosch checksum recalculation.
    jk04c = zip_by_id["JK04C"]
    defn_stub = types.SimpleNamespace(
        rom_id=types.SimpleNamespace(**jk04c["rom_id"]),
        checksum_layout=jk04c["checksum_layout"],
    )
    assert bosch.can_handle(defn_stub) is True

    stock = romkit.load("JK04C").data
    assert bosch.verify(stock, defn_stub).valid is True

    # Toggle every Switch to its alternate state, then verify & recalculate Bosch checksums.
    for sw in (t for t in jk04c["tables"] if t["type"] == "Switch"):
        alt_bytes = bytes.fromhex(sw["states"][1]["data_hex"])
        sw_buf = bytearray(stock)
        sw_buf[sw["address"] : sw["address"] + len(alt_bytes)] = alt_bytes
        assert bosch.verify(sw_buf, defn_stub).valid is False
        sw_fixed = bosch.recalculate(sw_buf, defn_stub)
        assert sw_fixed[sw["address"] : sw["address"] + len(alt_bytes)] == alt_bytes
        assert bosch.verify(sw_fixed, defn_stub).valid is True

    by_name = {t["name"]: t for t in jk04c["tables"]}
    vss_tbl = by_name["TCM Output-Shaft to Vehicle Speed Conversion Factor"]
    pcb_tbl = by_name["TCM PCB Over-Temperature vs Battery Voltage Derating"]

    edited = bytearray(stock)
    orig_vss = struct.unpack_from(">H", edited, vss_tbl["address"])[0]
    assert orig_vss == 3129
    struct.pack_into(">H", edited, vss_tbl["address"], orig_vss + 1)
    orig_pcb0 = struct.unpack_from(">H", edited, pcb_tbl["address"])[0]
    struct.pack_into(">H", edited, pcb_tbl["address"], orig_pcb0 - 1)

    assert bosch.verify(edited, defn_stub).valid is False
    fixed = bosch.recalculate(edited, defn_stub)
    assert bosch.verify(fixed, defn_stub).valid is True
    assert fixed[:0x10000] == stock[:0x10000]

    # 4. Exact-code sibling JK04D also loads cleanly through the ZIP pack and checksum provider.
    jk04d = zip_by_id["JK04D"]
    jk04d_stub = types.SimpleNamespace(
        rom_id=types.SimpleNamespace(**jk04d["rom_id"]),
        checksum_layout=jk04d["checksum_layout"],
    )
    assert bosch.can_handle(jk04d_stub) is True
    jk04d_stock = romkit.load("JK04D").data
    assert bosch.verify(jk04d_stock, jk04d_stub).valid is True
