"""Tests for targeted single/multi-layout dev mode in ``tools/mapkit/build_patch_pack.py``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tools.mapkit import _patch_pack_overlays, build_patch_pack
from tools.rom_builder import (
    EXPECTED_CHECKSUM_SCHEMA_COUNT,
    PATCH_PACK_INDEX_FILENAME,
    extract_template_bundle,
    load_patch_pack,
    load_patch_pack_index,
)
from tools.rom_builder._patch_pack_validate import validate_shared_overlay_section

ROOT = Path(__file__).resolve().parents[3]
TRACKED_PATCH_PACK_DIR = ROOT / "defs" / "patch-pack"


def test_parse_layouts_arg_normalization_and_validation() -> None:
    assert build_patch_pack._parse_layouts_arg(None) is None
    assert build_patch_pack._parse_layouts_arg(["7mfk"]) == ("7mfk",)
    assert build_patch_pack._parse_layouts_arg(["7mfk,1me3b"]) == ("7mfk", "1me3b")
    assert build_patch_pack._parse_layouts_arg(["7mfk", "jk00d"]) == ("7mfk", "jk00d")
    assert build_patch_pack._parse_layouts_arg([" 7MFK , 1ME3B ", "jk00d,7mfk"]) == (
        "7mfk",
        "1me3b",
        "jk00d",
    )

    for bad in ([], [""], ["   "], ["7mfk,"], [",7mfk"], ["7mfk,,1me3b"], ["7mfk", " "]):
        with pytest.raises(ValueError):
            build_patch_pack._parse_layouts_arg(bad)


def test_targeted_single_layout_build_and_check(tmp_path: Path) -> None:
    out_dir = tmp_path / "pack-7mfk"
    rc = build_patch_pack.main(["--layouts", "7mfk", "--output", str(out_dir)])
    assert rc == 0

    produced = sorted(p.name for p in out_dir.iterdir())
    assert produced == ["7mfk.json", PATCH_PACK_INDEX_FILENAME]

    index_doc = load_patch_pack_index(out_dir)
    pack = load_patch_pack(out_dir)
    assert set(index_doc["layouts"]) == {"7mfk"}
    assert set(pack["layouts"]) == {"7mfk"}
    assert len(pack["checksum_schemas"]) == EXPECTED_CHECKSUM_SCHEMA_COUNT
    assert pack["deferred_layouts"] == {"6gg0c": "unqualified_1ux0e_image"}
    assert set(pack["overlay_descriptors"]["features"]) == {
        "map_switching",
        "launch_control",
        "can_telemetry",
        "rotational_idle",
        "live_tuning",
    }
    assert len(extract_template_bundle(pack).templates) >= 65

    # Targeted shard and index layout entry match the committed full pack identically.
    committed_shard = (TRACKED_PATCH_PACK_DIR / "7mfk.json").read_text(encoding="utf-8")
    assert (out_dir / "7mfk.json").read_text(encoding="utf-8") == committed_shard
    committed_index = load_patch_pack_index(TRACKED_PATCH_PACK_DIR)
    assert index_doc["layouts"]["7mfk"] == committed_index["layouts"]["7mfk"]

    # Targeted --check succeeds on the generated output directory.
    assert build_patch_pack.main(["--layouts", "7mfk", "--output", str(out_dir), "--check"]) == 0

    # render_patch_pack_files supports targeted layout_ids with identical bytes.
    rendered = build_patch_pack.render_patch_pack_files(ROOT, layout_ids=("7mfk",))
    assert set(rendered) == {PATCH_PACK_INDEX_FILENAME, "7mfk.json"}
    for name, payload in rendered.items():
        assert (out_dir / name).read_bytes() == payload


def test_targeted_multi_layout_comma_and_repeated_flags(tmp_path: Path) -> None:
    comma_dir = tmp_path / "pack-comma"
    assert build_patch_pack.main(["--layouts", "7mfk,1me3b", "--output", str(comma_dir)]) == 0
    assert sorted(p.name for p in comma_dir.iterdir()) == [
        "1me3b.json",
        "7mfk.json",
        PATCH_PACK_INDEX_FILENAME,
    ]
    comma_pack = load_patch_pack(comma_dir)
    assert set(comma_pack["layouts"]) == {"7mfk", "1me3b"}
    assert len(comma_pack["checksum_schemas"]) == EXPECTED_CHECKSUM_SCHEMA_COUNT
    assert "1me3b" in comma_pack["fused_live_tuning_callsites"]
    assert "7mfk" not in comma_pack["fused_live_tuning_callsites"]
    assert (
        build_patch_pack.main(["--layouts", "7mfk,1me3b", "--output", str(comma_dir), "--check"])
        == 0
    )

    repeated_dir = tmp_path / "pack-repeated"
    assert (
        build_patch_pack.main(
            ["--layouts", "7mfk", "--layouts", "jk00d", "--output", str(repeated_dir)]
        )
        == 0
    )
    assert sorted(p.name for p in repeated_dir.iterdir()) == [
        "7mfk.json",
        PATCH_PACK_INDEX_FILENAME,
        "jk00d.json",
    ]
    repeated_pack = load_patch_pack(repeated_dir)
    assert set(repeated_pack["layouts"]) == {"7mfk", "jk00d"}
    assert (
        build_patch_pack.main(
            ["--layouts", "7mfk", "--layouts", "jk00d", "--output", str(repeated_dir), "--check"]
        )
        == 0
    )


def test_targeted_refuses_tracked_default_and_explicit_output(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    before = {
        path.name: path.read_bytes()
        for path in sorted(TRACKED_PATCH_PACK_DIR.iterdir())
        if path.is_file()
    }

    def _forbid_build(*_args: object, **_kwargs: object) -> dict[str, Any]:
        raise AssertionError("build_patch_pack_doc must not run when targeting defs/patch-pack/")

    monkeypatch.setattr(build_patch_pack, "build_patch_pack_doc", _forbid_build)

    # Default --output (defs/patch-pack) is rejected.
    rc_default = build_patch_pack.main(["--layouts", "7mfk"])
    err_default = capsys.readouterr().err
    assert rc_default != 0
    assert "defs/patch-pack" in err_default or "patch-pack" in err_default

    # Explicit absolute --output pointing at defs/patch-pack is rejected.
    rc_abs = build_patch_pack.main(["--layouts", "7mfk", "--output", str(TRACKED_PATCH_PACK_DIR)])
    err_abs = capsys.readouterr().err
    assert rc_abs != 0
    assert "patch-pack" in err_abs

    # Explicit relative --output pointing at defs/patch-pack is rejected.
    monkeypatch.chdir(ROOT)
    rc_rel = build_patch_pack.main(["--layouts", "7mfk", "--output", "defs/patch-pack"])
    err_rel = capsys.readouterr().err
    assert rc_rel != 0
    assert "patch-pack" in err_rel

    # Nested subdirectories inside tracked defs/patch-pack/ are also rejected.
    nested_dir = TRACKED_PATCH_PACK_DIR / "sub"
    rc_sub_rel = build_patch_pack.main(["--layouts", "7mfk", "--output", "defs/patch-pack/sub"])
    err_sub_rel = capsys.readouterr().err
    assert rc_sub_rel == 2
    assert "patch-pack" in err_sub_rel
    assert not nested_dir.exists()

    rc_sub_abs = build_patch_pack.main(["--layouts", "7mfk", "--output", str(nested_dir)])
    err_sub_abs = capsys.readouterr().err
    assert rc_sub_abs == 2
    assert "patch-pack" in err_sub_abs
    assert not nested_dir.exists()

    after = {
        path.name: path.read_bytes()
        for path in sorted(TRACKED_PATCH_PACK_DIR.iterdir())
        if path.is_file()
    }
    assert after == before


def test_targeted_refuses_unknown_deferred_and_empty_layouts(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    unknown_dir = tmp_path / "unknown"
    assert build_patch_pack.main(["--layouts", "bogus_layout", "--output", str(unknown_dir)]) == 1
    assert "bogus_layout" in capsys.readouterr().err
    assert not unknown_dir.exists()

    deferred_dir = tmp_path / "deferred"
    assert build_patch_pack.main(["--layouts", "6gg0c", "--output", str(deferred_dir)]) == 1
    err_deferred = capsys.readouterr().err.lower()
    assert "6gg0c" in err_deferred
    assert "deferred" in err_deferred or "unqualified" in err_deferred
    assert not deferred_dir.exists()

    empty_dir = tmp_path / "empty"
    assert build_patch_pack.main(["--layouts", "", "--output", str(empty_dir)]) == 1
    assert capsys.readouterr().err
    assert not empty_dir.exists()

    trailing_comma_dir = tmp_path / "trailing-comma"
    assert build_patch_pack.main(["--layouts", "7mfk,", "--output", str(trailing_comma_dir)]) == 1
    assert capsys.readouterr().err
    assert not trailing_comma_dir.exists()

    with pytest.raises(ValueError, match="bogus_layout"):
        build_patch_pack.build_patch_pack_doc(ROOT, layout_ids=("bogus_layout",))

    with pytest.raises(ValueError, match=r"deferred|unqualified"):
        build_patch_pack.build_patch_pack_doc(ROOT, layout_ids=("6gg0c",))

    with pytest.raises(ValueError, match="at least one"):
        build_patch_pack.build_patch_pack_doc(ROOT, layout_ids=())

    # Synthetic qualified=False code_layouts index entry is also rejected cleanly.
    rom_defs_index = json.loads((ROOT / "defs" / "rom-defs" / "index.json").read_text("utf-8"))
    modified_code_layouts = [
        (
            {**entry, "qualified": False, "excluded_reason": "synthetic_unqualified"}
            if entry.get("code_layout_id") == "7mfk"
            else entry
        )
        for entry in rom_defs_index["code_layouts"]
    ]
    with pytest.raises(ValueError, match=r"deferred|unqualified"):
        build_patch_pack._build_layout_entries(
            ROOT,
            {**rom_defs_index, "code_layouts": modified_code_layouts},
            layout_ids=("7mfk",),
        )


def test_overlay_descriptors_targeted_and_can_cfg_fallback() -> None:
    single_ov = _patch_pack_overlays.build_overlay_descriptors(ROOT, layout_ids=("7MFK",))
    assert set(single_ov["layouts"]) == {"7mfk"}
    validate_shared_overlay_section(single_ov, label="targeted-7mfk")

    # Even when no selected layout emits CAN_CFG, CAN_CFG_SHARED_TABLES remain present
    # so Layer-0 patch-pack validation succeeds.
    fallback_ov = _patch_pack_overlays.build_overlay_descriptors(
        ROOT, layout_ids=("planned_without_can_cfg",)
    )
    assert fallback_ov["layouts"] == {}
    validate_shared_overlay_section(fallback_ov, label="targeted-fallback")
    shared_ids = {tbl["id"] for tbl in fallback_ov["shared_tables"]}
    expected_can_ids = {tbl["id"] for tbl in _patch_pack_overlays.CAN_CFG_SHARED_TABLES}
    assert expected_can_ids.issubset(shared_ids)
