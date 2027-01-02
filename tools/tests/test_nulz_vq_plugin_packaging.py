"""Packaging and data-pack tests for split data/rom-defs/*.romdef.json in nulz-plugin-vq."""

from __future__ import annotations

import json
import struct
import sys
import tomllib
import zipfile
from pathlib import Path
from typing import Any

import pytest
from nulz_studio_sdk import verify_plugin_contract
from romcore import rom_defs_pack

from tools.mapkit import build_rom_defs
from tools.nulz_vq_plugin import build_plugin_zip, data_pack
from tools.nulz_vq_plugin.protocols import VqCanFrameDecoder
from tools.rom_builder import load_patch_pack, load_patch_pack_index, load_patch_pack_shard

ROOT = Path(__file__).resolve().parents[2]
DEFS = ROOT / "defs"


def _minimal_rom_entry(xmlid: str, tables=None, *, inherits: str | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "rom_id": {
            "xmlid": xmlid,
            "internal_id_address": 0x8205,
            "internal_id_string": xmlid,
            "file_size": 0x100000,
        },
        "checksum_layout": {"key": f"layout_{xmlid}"},
    }
    if tables is not None:
        entry["tables"] = tables
    if inherits is not None:
        entry["inherits_tables_from"] = inherits
    return entry


def test_plugin_zip_splits_rom_defs_and_data_pack_loads_zip_dir_and_legacy(tmp_path):
    summary = build_plugin_zip.build_plugin_archive(
        output_dir=tmp_path / "dist",
        repo_root=ROOT,
    )
    assert summary.file_count <= build_plugin_zip.MAX_ZIP_MEMBERS
    assert summary.uncompressed_bytes <= build_plugin_zip.MAX_ZIP_UNCOMPRESSED_BYTES

    tracked_doc = rom_defs_pack.load_pack_document(DEFS / "rom-defs")
    with zipfile.ZipFile(summary.zip_path, "r") as zf:
        names = set(zf.namelist())
        assert "hitachi_flasher/candlelight_isotp.py" not in names
        assert "hitachi_flasher/cli.py" not in names
        assert "hitachi_flasher/__main__.py" not in names
        assert "hitachi_flasher/_cli_commands.py" not in names
        assert "hitachi_flasher/_cli_transport.py" not in names
        assert "flashers_hitachi_verify.py" in names
        assert "data/vq-rom-defs.json" not in names
        assert "data/vq-dtc-catalog.json" in names
        assert "data/patch-pack.json" not in names
        assert "data/patch-pack/index.json" in names
        assert "data/patch-pack/7mfk.json" in names
        assert "data/patch-pack/1me3b.json" in names
        assert "data/patch-overlays/index.json" not in names
        assert "dtc_catalog.py" in names
        assert "data_pack_patch.py" in names
        assert "data_pack_sharded.py" in names
        assert "presets.py" in names
        assert "presets_tabs.py" in names
        assert "rom_overlays.py" in names
        assert "rom_resolver.py" in names
        assert "data/rom-defs/index.json" in names
        for proto_mod in ("__init__.py", "crc16.py", "live_tuning_protocol.py"):
            assert f"vq_protocols/{proto_mod}" in names
            assert (
                zf.read(f"vq_protocols/{proto_mod}")
                == (ROOT / "tools" / "protocols" / proto_mod).read_bytes()
            )
        assert "hitachi_flasher/vqbh_probe.py" in names
        assert (
            zf.read("hitachi_flasher/vqbh_probe.py")
            == (ROOT / "tools" / "hitachi_flasher" / "vqbh_probe.py").read_bytes()
        )
        for builder_mod in (
            "_builder_types.py",
            "allocator.py",
            "builder.py",
            "feature_graph.py",
            "patch_pack.py",
            "vqbh.py",
        ):
            assert f"vq_rom_builder/{builder_mod}" in names
        for builder_mod in build_plugin_zip.ROM_BUILDER_MODULES:
            assert f"vq_rom_builder/{builder_mod}" in names
            assert (
                zf.read(f"vq_rom_builder/{builder_mod}")
                == (ROOT / "tools" / "rom_builder" / builder_mod).read_bytes()
            )
        for unbundled in (
            "elf_parser.py",
            "asm_prep.py",
            "archetypes.py",
            "__main__.py",
            "_cli_common.py",
            "_cli_ops.py",
            "_cli_devkit.py",
        ):
            assert f"vq_rom_builder/{unbundled}" not in names
        romdef_members = sorted(
            n for n in names if n.startswith("data/rom-defs/") and n.endswith(".romdef.json")
        )
        assert "data/rom-defs/7mfk.romdef.json" in romdef_members
        assert "data/rom-defs/1nd.romdef.json" in romdef_members
        assert "data/rom-defs/jk04c.romdef.json" in romdef_members
        assert ("data/rom-defs/supersessions.romdef.json" in romdef_members) == bool(
            tracked_doc.get("supersessions")
        )
        pack_toml = tomllib.loads(zf.read("data/pack.toml").decode("utf-8"))
        assert pack_toml["pack"]["id"] == data_pack.VQ_DATA_PACK_ID
        assert pack_toml["pack"]["name"] == data_pack.VQ_DATA_PACK_NAME
        assert pack_toml["pack"]["rom_defs_name"] == data_pack.VQ_ROM_DEFS_NAME
        assert "plugin_id" not in pack_toml["pack"]
        assert "plugin_name" not in pack_toml["pack"]
        assert pack_toml["pack"]["version"] == summary.version
        assert pack_toml["pack"]["dtc_catalog"] == "vq-dtc-catalog.json"
        assert pack_toml["pack"]["rom_defs"] == "rom-defs"
        assert pack_toml["pack"]["patch_pack"] == "patch-pack"
        assert "patch_overlays" not in pack_toml["pack"]
        assert pack_toml["pack"]["assets"] == {
            "telemetry_schema": "can-telemetry-schema.json",
            "telemetry_def": "vq-telemetry-def.json",
            "watch_catalog": "can-telemetry-watch-catalog.json",
            "dtc_catalog": "vq-dtc-catalog.json",
            "patch_pack": "patch-pack",
        }

    # 1. Load directly from the sharded .zip archive via VqDataPack.
    zip_pack = data_pack.load_data_pack_from_zip(summary.zip_path)
    assert zip_pack.has_rom_defs is True
    assert zip_pack.has_patch_pack is True
    assert zip_pack.zip_patch_pack_index_member == "data/patch-pack/index.json"
    assert zip_pack.zip_patch_pack_member == ""
    tracked_patch_index = load_patch_pack_index(DEFS / "patch-pack")
    tracked_patch_7mfk = load_patch_pack_shard(
        DEFS / "patch-pack" / "7mfk.json",
        expected_layout_id="7mfk",
        index_doc=tracked_patch_index,
    )
    tracked_patch_pack = load_patch_pack(DEFS / "patch-pack")
    assert tracked_patch_index["pack_format"] == "patch-pack-sharded-v1"
    assert tracked_patch_pack["pack_format"] == "patch-pack-v1"
    assert zip_pack.load_patch_pack_index() == tracked_patch_index
    assert zip_pack.load_patch_pack_shard("7mfk") == tracked_patch_7mfk
    assert zip_pack.load_patch_pack() == tracked_patch_pack
    assert zip_pack.has_dtc_catalog is True
    assert zip_pack.load_dtc_catalog() is not None
    assert zip_pack.display_name == data_pack.VQ_DATA_PACK_NAME
    assert zip_pack.rom_defs_display_name == data_pack.VQ_ROM_DEFS_NAME
    assert zip_pack.rom_defs_source_path() == summary.zip_path.resolve()
    assert zip_pack.zip_rom_defs_member == ""
    assert zip_pack.zip_rom_defs_index_member == "data/rom-defs/index.json"
    assert len(zip_pack.zip_rom_defs_members) >= 20
    merged_from_zip = zip_pack.load_rom_defs()
    assert merged_from_zip is not None

    # 2. Extract data/ to disk and load via VqDataPack directory loader.
    extract_dir = tmp_path / "extracted"
    with zipfile.ZipFile(summary.zip_path, "r") as zf:
        zf.extractall(extract_dir)
    # Bundled hitachi_flasher and vq_protocols must import cleanly without repo tools.*.
    import subprocess
    import sys

    check_proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import pathlib, struct, sys; sys.path.insert(0, sys.argv[1]); "
                "import hitachi_flasher, hitachi_flasher.vqbh_probe, "
                "vq_protocols.crc16, vq_protocols.live_tuning_protocol, "
                "vq_rom_builder, vq_rom_builder._builder_types, vq_rom_builder.allocator, "
                "vq_rom_builder.builder, vq_rom_builder.checksums, vq_rom_builder.codecs, "
                "vq_rom_builder.errors, vq_rom_builder.feature_graph, vq_rom_builder.identify, "
                "vq_rom_builder.mailbox, vq_rom_builder._patch_pack_build_validate, "
                "vq_rom_builder._patch_pack_validate, vq_rom_builder._verify_compat, "
                "vq_rom_builder._verify_features, vq_rom_builder._vqbh_rollback, "
                "vq_rom_builder.patch_pack, vq_rom_builder.relocator, "
                "vq_rom_builder.spec_loader, vq_rom_builder.verify, vq_rom_builder.vqbh; "
                "import plugin; p = plugin.create_plugin(); "
                "jk = pathlib.Path(sys.argv[2]).read_bytes(); "
                "rep = p.hitachi_flasher.verify_target_image(jk, mode='full'); "
                "assert rep is not None and rep.ok is True and rep.rom_id == 'JK08A'; "
                "bad = bytearray(jk); "
                "idx = p.data_pack.load_patch_pack_index(); "
                "cs_id = idx['layouts']['7mfk']['checksum_layout_by_rom']['JK08A']; "
                "rt_off = int(idx['checksum_schemas'][cs_id]['runtime32'][0]['sum_field']); "
                "bad[rt_off] ^= 0xFF; "
                "d = hitachi_flasher.verify_dual_sum16(bad); "
                "struct.pack_into('>H', bad, 0x8200, d.cal_calculated)\n"
                "struct.pack_into('>H', bad, 0x20000, d.code_calculated)\n"
                "try:\n"
                "    p.hitachi_flasher.verify_target_image(bytes(bad), mode='full')\n"
                "except RuntimeError as exc:\n"
                "    assert type(exc).__name__ == 'FlashSafetyViolationError', type(exc)\n"
                "    assert 'checksum_domain_invalid' in str(exc), str(exc)\n"
                "else:\n"
                "    raise AssertionError('expected FlashSafetyViolationError')\n"
            ),
            str(extract_dir),
            str(next((ROOT / "rom-images").rglob("*JK08A*stock*.bin"))),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_proc.returncode == 0, check_proc.stderr
    for bad_src in (
        "from tools import rom_sources\n",
        "from romcore import rom\n",
        "from patches import build_rom\n",
        "from kb import repo\n",
        "from ..protocols import crc16\n",
    ):
        with pytest.raises(ValueError, match="bundled sample.py"):
            build_plugin_zip._require_self_contained_source("sample.py", bad_src)
    ok_src = (
        '"""Docstring mentioning:\nfrom tools.foo import bar\n"""\n'
        "from typing import TYPE_CHECKING\n"
        "if TYPE_CHECKING:\n"
        "    from tools.protocols import live_tuning_protocol\n"
        "from .crc16 import crc16_ccitt_false\n"
    )
    assert build_plugin_zip._require_self_contained_source("sample.py", ok_src) == ok_src.encode()
    dir_pack = data_pack.load_data_pack(extract_dir / "data")
    assert dir_pack.has_rom_defs is True
    assert dir_pack.has_patch_pack is True
    assert dir_pack.load_patch_pack_index() == tracked_patch_index
    assert dir_pack.load_patch_pack_shard("7mfk") == tracked_patch_7mfk
    assert dir_pack.load_patch_pack() == tracked_patch_pack
    assert dir_pack.has_dtc_catalog is True
    assert data_pack.load_data_pack(extract_dir).has_dtc_catalog is True
    assert dir_pack.display_name == data_pack.VQ_DATA_PACK_NAME
    assert dir_pack.rom_defs_display_name == data_pack.VQ_ROM_DEFS_NAME
    assert dir_pack.rom_defs_source_path() == (extract_dir / "data" / "rom-defs").resolve()
    merged_from_dir = dir_pack.load_rom_defs()
    assert merged_from_dir == merged_from_zip
    raw_dir_bytes = dir_pack.load_rom_defs_bytes()
    assert raw_dir_bytes is not None
    assert json.loads(raw_dir_bytes.decode("utf-8")) == merged_from_zip

    # 3. Compare resolved ROMs & supersessions against tracked defs/rom-defs.
    assert build_rom_defs.resolve_pack_roms(merged_from_zip) == build_rom_defs.resolve_pack_roms(
        tracked_doc
    )
    assert merged_from_zip["supersessions"] == tracked_doc["supersessions"]

    # 4. Non-empty supersessions emit data/rom-defs/supersessions.romdef.json and round-trip.
    synth_defs = tmp_path / "synth-rom-defs.json"
    synth_defs.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "generated_by": "test",
                "roms": [
                    _minimal_rom_entry("BASE1", tables=[]),
                    _minimal_rom_entry("SIB1", inherits="BASE1"),
                ],
                "supersessions": {"OLD1": {"source": "OLD1", "target": "BASE1"}},
            }
        ),
        encoding="utf-8",
    )
    split_entries = dict(build_plugin_zip._split_rom_defs(synth_defs, repo_root=tmp_path))
    assert set(split_entries) == {
        "data/rom-defs/base1.romdef.json",
        "data/rom-defs/supersessions.romdef.json",
    }
    sup_doc = json.loads(split_entries["data/rom-defs/supersessions.romdef.json"].decode("utf-8"))
    assert sup_doc["supersessions"] == {"OLD1": {"source": "OLD1", "target": "BASE1"}}

    # 5. Legacy single-file pack (both disk and zip) still loads cleanly.
    repo_pack = data_pack.load_data_pack(ROOT)
    assert repo_pack.has_rom_defs is True
    assert repo_pack.has_patch_pack is True
    assert repo_pack.load_patch_pack_index() == tracked_patch_index
    assert repo_pack.load_patch_pack_shard("7mfk") == tracked_patch_7mfk
    assert repo_pack.load_patch_pack() == tracked_patch_pack
    assert repo_pack.load_rom_defs() == tracked_doc

    legacy_zip = tmp_path / "legacy.zip"
    with zipfile.ZipFile(legacy_zip, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\nrom_defs = "vq-rom-defs.json"\n')
        zf.writestr(
            "data/vq-rom-defs.json",
            json.dumps({"schema_version": 1, "roms": [_minimal_rom_entry("TEST", tables=[])]}),
        )
    legacy_pack = data_pack.load_data_pack_from_zip(legacy_zip)
    assert legacy_pack.has_rom_defs is True
    assert legacy_pack.rom_defs_source_path() is None
    assert legacy_pack.zip_rom_defs_member == "data/vq-rom-defs.json"
    assert legacy_pack.zip_rom_defs_members == ()
    legacy_loaded = legacy_pack.load_rom_defs()
    assert legacy_loaded is not None
    assert legacy_loaded["roms"][0]["rom_id"]["xmlid"] == "TEST"

    # Studio-compatible single-file rom-defs.json inside a zip exposes its zip source path.
    std_zip = tmp_path / "std-rom-defs.zip"
    with zipfile.ZipFile(std_zip, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\nrom_defs = "rom-defs.json"\n')
        zf.writestr(
            "data/rom-defs.json",
            json.dumps({"schema_version": 1, "roms": [_minimal_rom_entry("STD1", tables=[])]}),
        )
    std_pack = data_pack.load_data_pack_from_zip(std_zip)
    assert std_pack.has_rom_defs is True
    assert std_pack.rom_defs_source_path() == std_zip.resolve()


def test_data_pack_resolves_pack_assets_section_without_top_level_keys(tmp_path: Path) -> None:
    """[pack.assets] declarations work in both ZIP and directory modes without top-level keys."""
    manifest_toml = (
        "[pack]\n"
        'id = "nulz.vq.assets-only"\n'
        'version = "1.7.0"\n'
        "[pack.assets]\n"
        'telemetry_schema = "custom-schema.json"\n'
        'telemetry_def = "custom-tdef.json"\n'
        'watch_catalog = "custom-watch.json"\n'
        'dtc_catalog = "custom-dtc.json"\n'
        'patch_pack = "custom-patch-pack"\n'
    )
    payloads = {
        "custom-schema.json": json.dumps({"schema_version": 1, "frames": []}),
        "custom-tdef.json": json.dumps({"frames": [], "derived": []}),
        "custom-watch.json": json.dumps({"signals": []}),
        "custom-dtc.json": json.dumps({"schema_version": 1, "targets": {"ecm": {"P0605": "ROM"}}}),
        "custom-patch-pack/index.json": (DEFS / "patch-pack" / "index.json").read_text(
            encoding="utf-8"
        ),
        "custom-patch-pack/7mfk.json": (DEFS / "patch-pack" / "7mfk.json").read_text(
            encoding="utf-8"
        ),
    }

    assets_dir = tmp_path / "assets-dir"
    assets_dir.mkdir()
    (assets_dir / "pack.toml").write_text(manifest_toml, encoding="utf-8")
    for fname, content in payloads.items():
        target = assets_dir / fname
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    expected_dtc = {"schema_version": 1, "targets": {"ecm": {"P0605": "ROM"}}}
    dir_pack = data_pack.load_data_pack(assets_dir)
    assert dir_pack.has_telemetry_schema is True
    assert dir_pack.has_telemetry_def is True
    assert dir_pack.has_watch_catalog is True
    assert dir_pack.has_dtc_catalog is True
    assert dir_pack.has_patch_pack is True
    assert dir_pack.load_patch_pack_index() is not None
    assert dir_pack.load_patch_pack_shard("7mfk") is not None
    assert dir_pack.load_dtc_catalog() == expected_dtc

    assets_zip = tmp_path / "assets-only.zip"
    with zipfile.ZipFile(assets_zip, "w") as zf:
        zf.writestr("data/pack.toml", manifest_toml)
        for fname, content in payloads.items():
            zf.writestr(f"data/{fname}", content)

    zpack = data_pack.load_data_pack_from_zip(assets_zip)
    assert zpack.has_telemetry_schema is True
    assert zpack.has_telemetry_def is True
    assert zpack.has_watch_catalog is True
    assert zpack.has_dtc_catalog is True
    assert zpack.has_patch_pack is True
    assert zpack.load_patch_pack_index() is not None
    assert zpack.load_patch_pack_shard("7mfk") is not None
    assert zpack.load_dtc_catalog() == expected_dtc


def test_data_pack_zip_handles_directory_entries_appledouble_and_path_traversal(tmp_path):
    # Directory entry "data/rom-defs/" and AppleDouble "._*" must not break or shadow split loading.
    zpath = tmp_path / "split_with_dir_entry.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\nrom_defs = "./rom-defs/"\n')
        zf.writestr("data/rom-defs/", b"")
        zf.writestr("data/rom-defs/._a.romdef.json", b"not json")
        zf.writestr("__MACOSX/data/rom-defs/a.romdef.json", b"not json")
        zf.writestr(
            "data/rom-defs/a.romdef.json",
            json.dumps({"schema_version": 1, "roms": [_minimal_rom_entry("A1", tables=[])]}),
        )
    pack = data_pack.load_data_pack_from_zip(zpath)
    assert pack.zip_rom_defs_member == ""
    assert pack.zip_rom_defs_members == ("data/rom-defs/a.romdef.json",)
    pack_loaded = pack.load_rom_defs()
    assert pack_loaded is not None
    assert pack_loaded["roms"][0]["rom_id"]["xmlid"] == "A1"

    # Path traversal in pack.toml rom_defs fails closed.
    bad_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\nrom_defs = "../escape"\n')
        zf.writestr("escape/a.romdef.json", json.dumps({"schema_version": 1, "roms": []}))
    with pytest.raises(ValueError, match="invalid relative data-pack path"):
        data_pack.load_data_pack_from_zip(bad_zip)


def test_data_pack_directory_skips_symlinks_and_appledouble_and_fails_closed_on_bad_docs(tmp_path):
    romdefs = tmp_path / "rom-defs"
    romdefs.mkdir()
    (romdefs / "a.romdef.json").write_text(
        json.dumps({"schema_version": 1, "roms": [_minimal_rom_entry("A1", tables=[])]}),
        encoding="utf-8",
    )
    (romdefs / "._a.romdef.json").write_text("garbage", encoding="utf-8")
    outside = tmp_path / "outside.romdef.json"
    outside.write_text(
        json.dumps({"schema_version": 1, "roms": [_minimal_rom_entry("OUT", tables=[])]}),
        encoding="utf-8",
    )
    (romdefs / "link.romdef.json").symlink_to(outside)

    pack = data_pack.load_data_pack(tmp_path)
    loaded = pack.load_rom_defs()
    assert loaded is not None
    assert [r["rom_id"]["xmlid"] for r in loaded["roms"]] == ["A1"]

    # Non-dict root fails closed.
    bad_root_dir = tmp_path / "bad-root"
    (bad_root_dir / "rom-defs").mkdir(parents=True)
    (bad_root_dir / "rom-defs" / "bad.romdef.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="root must be a JSON object"):
        data_pack.load_data_pack(bad_root_dir).load_rom_defs()

    # Wrong or boolean schema_version fails closed.
    for bad_ver in (True, 2, None):
        bad_ver_dir = tmp_path / f"bad-ver-{bad_ver}"
        (bad_ver_dir / "rom-defs").mkdir(parents=True)
        (bad_ver_dir / "rom-defs" / "a.romdef.json").write_text(
            json.dumps({"schema_version": bad_ver, "roms": []}),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="unsupported schema_version"):
            data_pack.load_data_pack(bad_ver_dir).load_rom_defs()

    # Duplicate normalized rom_id.xmlid across split files fails closed.
    dup_dir = tmp_path / "dup-xmlid"
    (dup_dir / "rom-defs").mkdir(parents=True)
    (dup_dir / "rom-defs" / "a.romdef.json").write_text(
        json.dumps({"schema_version": 1, "roms": [_minimal_rom_entry("JK08A", tables=[])]}),
        encoding="utf-8",
    )
    (dup_dir / "rom-defs" / "b.romdef.json").write_text(
        json.dumps({"schema_version": 1, "roms": [_minimal_rom_entry("jk08a", tables=[])]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate ROM definition"):
        data_pack.load_data_pack(dup_dir).load_rom_defs()

    # Non-sharded unrelated index.json must not hijack directory or ZIP loading.
    non_sharded_dir = tmp_path / "unrelated-index"
    (non_sharded_dir / "rom-defs").mkdir(parents=True)
    (non_sharded_dir / "rom-defs" / "index.json").write_text(
        json.dumps({"unrelated": True}), encoding="utf-8"
    )
    (non_sharded_dir / "rom-defs" / "a.romdef.json").write_text(
        json.dumps({"schema_version": 1, "roms": [_minimal_rom_entry("U1", tables=[])]}),
        encoding="utf-8",
    )
    loaded_u = data_pack.load_data_pack(non_sharded_dir).load_rom_defs()
    assert loaded_u is not None
    assert [r["rom_id"]["xmlid"] for r in loaded_u["roms"]] == ["U1"]

    non_sharded_zip = tmp_path / "unrelated-index.zip"
    with zipfile.ZipFile(non_sharded_zip, "w") as zf:
        zf.writestr("data/rom-defs/index.json", json.dumps({"unrelated": True}))
        zf.writestr(
            "data/rom-defs/a.romdef.json",
            json.dumps({"schema_version": 1, "roms": [_minimal_rom_entry("U2", tables=[])]}),
        )
    loaded_zu = data_pack.load_data_pack_from_zip(non_sharded_zip).load_rom_defs()
    assert loaded_zu is not None
    assert [r["rom_id"]["xmlid"] for r in loaded_zu["roms"]] == ["U2"]


def test_plugin_zip_passes_sdk_verify_plugin_contract(tmp_path: Path) -> None:
    """Built nulz-plugin-vq archive must pass API v1.6 verification and reject v1.5 hosts."""
    summary = build_plugin_zip.build_plugin_archive(
        output_dir=tmp_path / "dist",
        repo_root=ROOT,
    )
    compat_15 = verify_plugin_contract(summary.zip_path, api_version="1.5")
    assert compat_15.passed is False
    assert any(issue.code == "api_incompatible" for issue in compat_15.errors)

    report = verify_plugin_contract(summary.zip_path, api_version="1.6")
    assert report.passed is True, f"verify_plugin_contract failed: {report.issues}"
    assert report.plugin_id == "nulz.vq"
    assert report.errors == ()
    assert report.warnings == ()
    assert report.owned_capabilities["rom_overlay_provider"] == ("nulz.vq.patch_overlays",)
    assert report.owned_capabilities["rom_image_resolver"] == ("nulz.vq.rom_resolver",)
    assert report.owned_capabilities["rom_builder"] == ("nulz.vq.rom_builder",)
    assert not any(k == "PySide6" or k.startswith("PySide6.") for k in sys.modules)


def test_sharded_patch_pack_lazy_loading_tamper_detection_and_legacy_fallback(
    tmp_path: Path,
) -> None:
    """Sharded patch-pack loads lazily, fails closed on tampering/traversal, and keeps legacy."""
    from tools.rom_builder import RomBuilderError

    summary = build_plugin_zip.build_plugin_archive(output_dir=tmp_path / "dist", repo_root=ROOT)
    extract_dir = tmp_path / "extracted"
    with zipfile.ZipFile(summary.zip_path, "r") as zf:
        zf.extractall(extract_dir)

    # 1. Lazy shard loading on disk: removing an unrelated shard does not block 7mfk.
    pp_dir = extract_dir / "data" / "patch-pack"
    removed_bytes = (pp_dir / "1me3b.json").read_bytes()
    (pp_dir / "1me3b.json").unlink()
    dir_pack = data_pack.load_data_pack(extract_dir / "data")
    idx = dir_pack.load_patch_pack_index()
    assert idx is not None and idx["pack_format"] == "patch-pack-sharded-v1"
    shard_7 = dir_pack.load_patch_pack_shard("7mfk", index_doc=idx)
    assert shard_7 is not None and shard_7["layout_id"] == "7mfk"
    with pytest.raises(FileNotFoundError, match="1me3b.json"):
        dir_pack.load_patch_pack_shard("1me3b", index_doc=idx)
    with pytest.raises(RomBuilderError, match="1me3b.json"):
        dir_pack.load_patch_pack()

    # 2. Tampering a shard fails closed via shard_sha256 even on lazy single-shard load.
    (pp_dir / "1me3b.json").write_bytes(removed_bytes)
    tampered_7 = json.loads((pp_dir / "7mfk.json").read_text(encoding="utf-8"))
    tampered_7["hcan1_mailbox_table"]["mailbox_record_count"] += 1
    (pp_dir / "7mfk.json").write_text(json.dumps(tampered_7, indent=2), encoding="utf-8")
    with pytest.raises(RomBuilderError, match="shard_sha256 mismatch"):
        dir_pack.load_patch_pack_shard("7mfk")

    # 3. Corrupted data/patch-pack/index.json and path traversal fail closed in ZIP mode.
    bad_idx_zip = tmp_path / "bad-pp-idx.zip"
    with zipfile.ZipFile(bad_idx_zip, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\npatch_pack = "patch-pack"\n')
        zf.writestr("data/patch-pack/index.json", "{broken json")
    bad_zip_pack = data_pack.load_data_pack_from_zip(bad_idx_zip)
    assert bad_zip_pack.has_patch_pack is True
    with pytest.raises(RomBuilderError, match="invalid JSON"):
        bad_zip_pack.load_patch_pack_index()

    trav_zip = tmp_path / "trav-pp.zip"
    with zipfile.ZipFile(trav_zip, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\npatch_pack = "../escape"\n')
    with pytest.raises(ValueError, match="invalid relative data-pack path"):
        data_pack.load_data_pack_from_zip(trav_zip)

    # 4. Legacy monolithic patch-pack.json still loads cleanly from disk and ZIP.
    full_pack = load_patch_pack(DEFS / "patch-pack")
    legacy_raw = json.dumps(full_pack, separators=(",", ":"), sort_keys=True) + "\n"
    legacy_dir = tmp_path / "legacy-dir"
    legacy_dir.mkdir()
    (legacy_dir / "patch-pack.json").write_text(legacy_raw, encoding="utf-8")
    legacy_dp = data_pack.load_data_pack(legacy_dir)
    assert legacy_dp.has_patch_pack is True
    assert legacy_dp.load_patch_pack() == full_pack
    legacy_7 = legacy_dp.load_patch_pack_shard("7mfk")
    assert legacy_7 is not None and legacy_7["layout_id"] == "7mfk"

    legacy_zip = tmp_path / "legacy-pp.zip"
    with zipfile.ZipFile(legacy_zip, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\npatch_pack = "patch-pack.json"\n')
        zf.writestr("data/patch-pack.json", legacy_raw)
    legacy_zp = data_pack.load_data_pack_from_zip(legacy_zip)
    assert legacy_zp.has_patch_pack is True
    assert legacy_zp.zip_patch_pack_member == "data/patch-pack.json"
    assert legacy_zp.zip_patch_pack_index_member == ""
    assert legacy_zp.load_patch_pack() == full_pack
    assert legacy_zp.load_patch_pack_shard("7mfk") == legacy_7

    # 5. Manifest symlink & traversal on disk fail closed; explicit ZIP patch_pack is not hijacked.
    outside_pp = tmp_path / "outside-pp"
    outside_pp.mkdir()
    (outside_pp / "index.json").write_bytes((DEFS / "patch-pack" / "index.json").read_bytes())

    symlink_pkg = tmp_path / "symlink-pkg"
    symlink_pkg.mkdir()
    (symlink_pkg / "pack.toml").write_text(
        '[pack]\nid = "nulz.vq"\npatch_pack = "patch-pack"\n', encoding="utf-8"
    )
    (symlink_pkg / "patch-pack").symlink_to(outside_pp)
    sym_dp = data_pack.load_data_pack(symlink_pkg)
    assert sym_dp.has_patch_pack is True
    with pytest.raises(ValueError, match="must not be a symlink"):
        sym_dp.load_patch_pack_index()

    trav_pkg = tmp_path / "trav-pkg"
    trav_pkg.mkdir()
    (trav_pkg / "pack.toml").write_text(
        '[pack]\nid = "nulz.vq"\npatch_pack = "../outside-pp"\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="invalid relative data-pack path"):
        data_pack.load_data_pack(trav_pkg)

    explicit_zip = tmp_path / "explicit-over-default.zip"
    with zipfile.ZipFile(explicit_zip, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\npatch_pack = "patch-pack.json"\n')
        zf.writestr("data/patch-pack/index.json", "{should not be picked}")
        zf.writestr("data/patch-pack.json", legacy_raw)
    explicit_zp = data_pack.load_data_pack_from_zip(explicit_zip)
    assert explicit_zp.zip_patch_pack_index_member == ""
    assert explicit_zp.zip_patch_pack_member == "data/patch-pack.json"
    assert explicit_zp.load_patch_pack() == full_pack

    missing_explicit_zip = tmp_path / "missing-explicit.zip"
    with zipfile.ZipFile(missing_explicit_zip, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\npatch_pack = "nonexistent.json"\n')
        zf.writestr("data/patch-pack/index.json", "{should not be picked}")
    missing_explicit_zp = data_pack.load_data_pack_from_zip(missing_explicit_zip)
    assert missing_explicit_zp.has_patch_pack is False

    # Missing shard in ZIP load_patch_pack raises RomBuilderError (parity with disk).
    missing_shard_zip = tmp_path / "missing-shard.zip"
    with zipfile.ZipFile(missing_shard_zip, "w") as zf:
        zf.writestr("data/pack.toml", '[pack]\nid = "nulz.vq"\npatch_pack = "patch-pack"\n')
        zf.writestr("data/patch-pack/index.json", (DEFS / "patch-pack" / "index.json").read_bytes())
    missing_shard_zp = data_pack.load_data_pack_from_zip(missing_shard_zip)
    with pytest.raises(RomBuilderError, match="missing shard member"):
        missing_shard_zp.load_patch_pack()


def test_vq_can_frame_decoder_total_fuel_trim_zero_centered() -> None:
    """Nominal 0x6400 STFT/LTFT wire words must decode to 0.0% total_fuel_trim."""
    decoder = VqCanFrameDecoder()
    # Frame 6 (0x6F6): maf_b1, maf_b2, stft_b1_raw, stft_b2_raw
    # Frame 7 (0x6F7): iat, oil, batt, rl_reason, ltft_b1_raw, ltft_b2_raw
    out = decoder.decode_frame(0x6F6, struct.pack(">HHHH", 0, 0, 0x6400, 0x6400))
    assert out is not None
    assert out["stft_b1"] == pytest.approx(0.0, abs=1e-4)
    assert out["stft_b2"] == pytest.approx(0.0, abs=1e-4)

    out = decoder.decode_frame(0x6F7, struct.pack(">BBBBHH", 0x50, 0x50, 0xAA, 0, 0x6400, 0x6400))
    assert out is not None
    assert out["ltft_b1"] == pytest.approx(0.0, abs=1e-4)
    assert out["ltft_b2"] == pytest.approx(0.0, abs=1e-4)
    assert out["total_fuel_trim_b1_pct"] == pytest.approx(0.0, abs=1e-4)
    assert out["total_fuel_trim_b2_pct"] == pytest.approx(0.0, abs=1e-4)

    # Non-zero positive trims: +3.0% STFT1 + +2.796875% LTFT1 -> +5.796875%
    decoder.decode_frame(0x6F6, struct.pack(">HHHH", 0, 0, 0x6700, 0x6500))
    out2 = decoder.decode_frame(0x6F7, struct.pack(">BBBBHH", 0x50, 0x50, 0xAA, 0, 0x66CC, 0x65B3))
    assert out2 is not None
    assert out2["total_fuel_trim_b1_pct"] == pytest.approx(3.0 + (0x66CC / 256.0 - 100.0), abs=1e-4)
    assert out2["total_fuel_trim_b2_pct"] == pytest.approx(1.0 + (0x65B3 / 256.0 - 100.0), abs=1e-4)


def test_plugin_zip_default_dev_version_and_release_version_injection(tmp_path: Path) -> None:
    """Default build uses 0.0.0; --version stamps plugin.toml, pack.toml, and runtime version."""
    import subprocess

    dev_summary = build_plugin_zip.build_plugin_archive(
        output_dir=tmp_path / "dev",
        repo_root=ROOT,
    )
    assert dev_summary.version == "0.0.0"
    assert dev_summary.zip_path.name == "nulz-plugin-vq-v0.0.0.zip"
    dev_report = verify_plugin_contract(dev_summary.zip_path, api_version="1.6")
    assert dev_report.passed is True, dev_report.issues
    assert dev_report.manifest is not None
    assert dev_report.manifest.version == "0.0.0"
    assert dev_report.errors == ()
    assert dev_report.warnings == ()

    for raw_ver, expected_ver in (("1.24.0", "1.24.0"), ("v1.24.0-rc.1", "1.24.0-rc.1")):
        out_dir = tmp_path / f"rel-{expected_ver}"
        summary = build_plugin_zip.build_plugin_archive(
            output_dir=out_dir,
            repo_root=ROOT,
            version=raw_ver,
        )
        assert summary.version == expected_ver
        assert summary.zip_path.name == f"nulz-plugin-vq-v{expected_ver}.zip"
        with zipfile.ZipFile(summary.zip_path, "r") as zf:
            plugin_meta = tomllib.loads(zf.read("plugin.toml").decode("utf-8"))["plugin"]
            pack_meta = tomllib.loads(zf.read("data/pack.toml").decode("utf-8"))["pack"]
            assert plugin_meta["version"] == expected_ver
            assert pack_meta["version"] == expected_ver

        report = verify_plugin_contract(summary.zip_path, api_version="1.6")
        assert report.passed is True, report.issues
        assert report.manifest is not None
        assert report.manifest.version == expected_ver
        assert report.errors == ()
        assert report.warnings == ()

        # Verify runtime VQ_PLUGIN_VERSION when imported from BOTH the .zip and an extracted dir.
        extract_dir = tmp_path / f"ext-{expected_ver}"
        with zipfile.ZipFile(summary.zip_path, "r") as zf:
            zf.extractall(extract_dir)
        for import_root in (summary.zip_path, extract_dir):
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import sys; sys.path.insert(0, sys.argv[1]); "
                        "import plugin; p = plugin.create_plugin(); "
                        "rows, _ = p._protocol_info_rows(); "
                        "assert plugin.VQ_PLUGIN_VERSION == sys.argv[2], plugin.VQ_PLUGIN_VERSION; "
                        "assert p.manifest.version == sys.argv[2], p.manifest.version; "
                        "assert f'v{sys.argv[2]}' in dict(rows)['VQ Platform Plugin']"
                    ),
                    str(import_root),
                    expected_ver,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"{import_root}: {proc.stderr}"

    # CLI --version works identically.
    cli_out = tmp_path / "cli-out"
    assert build_plugin_zip.main(["--output", str(cli_out), "--version", "1.24.0"]) == 0
    assert (cli_out / "nulz-plugin-vq-v1.24.0.zip").is_file()

    # Invalid SemVer overrides fail closed.
    for bad in ("", "  ", "1.24", "not-semver", "1.24.0+build.1", "1.24.0-rc.01", "vv1.24.0"):
        with pytest.raises(ValueError, match="invalid SemVer"):
            build_plugin_zip.build_plugin_archive(
                output_dir=tmp_path / "bad",
                repo_root=ROOT,
                version=bad,
            )

    # Section-aware TOML stamping only rewrites [plugin].version and fails closed if missing.
    multi_section = (
        '[other]\nversion = "9.9.9"\n\n[plugin]\nid = "nulz.vq"\nversion = "0.0.0" # dev\n'
    )
    stamped = build_plugin_zip._stamp_plugin_toml_version(multi_section, "1.24.0")
    parsed_multi = tomllib.loads(stamped)
    assert parsed_multi["other"]["version"] == "9.9.9"
    assert parsed_multi["plugin"]["version"] == "1.24.0"
    assert "# dev" in stamped

    with pytest.raises(ValueError, match=r"missing \[plugin\]\.version"):
        build_plugin_zip._stamp_plugin_toml_version('[other]\nversion = "0.0.0"\n', "1.24.0")
