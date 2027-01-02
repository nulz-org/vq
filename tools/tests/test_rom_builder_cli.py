"""Tests for ``python -m tools.rom_builder`` unified CLI and ``devkit`` workflow."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from romcore import rom_homology

from tools.mapkit import build_patch_pack
from tools.rom_builder import (
    load_patch_pack_index,
    recalculate_checksum_layout,
)
from tools.rom_builder.__main__ import main as cli_main

ROOT = Path(__file__).resolve().parents[2]
PATCH_PACK_DIR = ROOT / "defs" / "patch-pack"


@pytest.fixture(scope="module")
def pack_index() -> dict[str, Any]:
    return load_patch_pack_index(PATCH_PACK_DIR)


@pytest.fixture(scope="module")
def stock_images() -> dict[str, rom_homology.Image]:
    return rom_homology.load_images()


def _stamp_embedded_id(buf: bytearray, rom_id: str) -> None:
    stamp = f"1{rom_id.upper()}00000".encode("ascii")
    buf[0x008204:0x00820F] = stamp
    buf[0x00820F:0x00821A] = stamp


def _parse_sums(sums_path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        out[rel] = digest
    return out


# ---------------------------------------------------------------------------
# 1. inspect / plan / build / rollback / check
# ---------------------------------------------------------------------------


def test_cli_inspect_plan_build_check_rollback_roundtrip(
    tmp_path: Path,
    stock_images: dict[str, rom_homology.Image],
    pack_index: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Start from a calibrated stock image (1 byte edit in cal window) to verify
    # stockless rollback preserves user calibration byte-for-byte.
    cal_stock = bytearray(stock_images["JK08A"].data)
    cal_stock[0x009000] ^= 0x05
    cal_stock_bytes = recalculate_checksum_layout(
        cal_stock, "sh7058_7mfkavn86", pack_index["checksum_schemas"]
    )
    in_path = tmp_path / "jk08a-cal.bin"
    in_path.write_bytes(cal_stock_bytes)

    # 1. inspect (--json)
    assert cli_main(["inspect", str(in_path), "--json"]) == 0
    insp = json.loads(capsys.readouterr().out)
    assert insp["status"] == "stock"
    assert insp["rom_id"] == "JK08A"
    assert insp["code_layout_id"] == "7mfk"
    assert insp["checksums"]["valid"] is True

    # 2. plan (--json + text)
    assert (
        cli_main(
            [
                "plan",
                str(in_path),
                "--features",
                "map_switching,launch_control,can_telemetry,rotational_idle,live_tuning",
                "--json",
            ]
        )
        == 0
    )
    plan_doc = json.loads(capsys.readouterr().out)
    assert plan_doc["ok"] is True
    assert plan_doc["flash_budget"]["used_bytes"] > 0
    assert plan_doc["ram_budget"]["used_bytes"] > 0
    assert plan_doc["hcan1_mailboxes"]["tx_mailbox"] is not None

    # Plan conflict: unsupported feature on 1ME3B (launch_control) -> exit 1
    me3b_path = tmp_path / "1me3b-stock.bin"
    me3b_path.write_bytes(stock_images["1ME3B"].data)
    assert cli_main(["plan", str(me3b_path), "--features", "launch_control"]) == 1
    assert "CONFLICT" in capsys.readouterr().err

    # 3. build -> produces verified VQBH v2 ROM + JSON manifest
    built_path = tmp_path / "jk08a-5layer.bin"
    assert (
        cli_main(
            [
                "build",
                str(in_path),
                "--features",
                "ms,lc,ct,ri,lt",
                "-o",
                str(built_path),
            ]
        )
        == 0
    )
    build_out = capsys.readouterr().out
    assert "BUILD status=PASS" in build_out
    assert built_path.is_file()
    manifest_path = tmp_path / "jk08a-5layer.bin.manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["rom_id"] == "JK08A"
    assert manifest["code_layout_id"] == "7mfk"
    assert manifest["vqbh"]["header_version"] == 2
    assert manifest["sha256"] == hashlib.sha256(built_path.read_bytes()).hexdigest()
    assert (
        manifest["md5"] == hashlib.md5(built_path.read_bytes(), usedforsecurity=False).hexdigest()
    )
    assert manifest["write_mode"] == "full"

    # Refuse in-place overwrite
    assert cli_main(["build", str(in_path), "--features", "ms", "-o", str(in_path)]) == 1
    assert "overwrite" in capsys.readouterr().err

    # 4. check (PASS + reference auto/cal_only/full)
    assert cli_main(["check", str(built_path), "--reference", str(in_path), "--mode", "auto"]) == 0
    assert "write_mode=full" in capsys.readouterr().out

    assert (
        cli_main(["check", str(built_path), "--reference", str(in_path), "--mode", "cal_only"]) == 1
    )
    err_out = capsys.readouterr().err
    assert "cal_only_code_region_differs" in err_out

    # 5. rollback -> restores exact calibrated stock image byte-for-byte!
    rb_path = tmp_path / "jk08a-rolled-back.bin"
    assert cli_main(["rollback", str(built_path), "-o", str(rb_path)]) == 0
    assert "ROLLBACK status=PASS" in capsys.readouterr().out
    assert rb_path.read_bytes() == cal_stock_bytes

    # Rollback refuses non-VQBH image
    assert cli_main(["rollback", str(in_path), "-o", str(tmp_path / "bad-rb.bin")]) == 1
    assert "VQBH v2" in capsys.readouterr().err


def test_cli_build_superseded_with_target_base(
    tmp_path: Path,
    stock_images: dict[str, rom_homology.Image],
    pack_index: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    target_bytes = stock_images["1A44H"].data
    src_buf = bytearray(target_bytes)
    src_buf[:0x008200] = stock_images["1PN5B"].data[:0x008200]
    _stamp_embedded_id(src_buf, "1A33C")
    src_buf[0x040000] ^= 0x5A
    cs_id = pack_index["layouts"]["jl26b"]["checksum_layout_by_rom"]["1A44H"]
    src_bytes = recalculate_checksum_layout(src_buf, cs_id, pack_index["checksum_schemas"])

    src_path = tmp_path / "1A33C-ecu.bin"
    tgt_path = tmp_path / "1A44H-stock.bin"
    out_path = tmp_path / "1A33C-to-1A44H.bin"
    src_path.write_bytes(src_bytes)
    tgt_path.write_bytes(target_bytes)

    # Without --target-base -> refused
    assert (
        cli_main(["build", str(src_path), "--features", "map_switching", "-o", str(out_path)]) == 1
    )
    assert "--target-base" in capsys.readouterr().err
    assert not out_path.exists()

    # With valid --target-base -> splices 1PN5B low-ROM and builds verified VQBH v2 ROM
    assert (
        cli_main(
            [
                "build",
                str(src_path),
                "--target-base",
                str(tgt_path),
                "--features",
                "map_switching",
                "-o",
                str(out_path),
                "--json",
            ]
        )
        == 0
    )
    doc = json.loads(capsys.readouterr().out)
    assert doc["superseded_from"] == "1A33C"
    assert doc["rom_id"] == "1A44H"
    assert doc["verification"]["ok"] is True
    assert out_path.read_bytes()[:0x008200] == stock_images["1PN5B"].data[:0x008200]


def test_cli_with_targeted_patch_pack_directory(
    tmp_path: Path,
    stock_images: dict[str, rom_homology.Image],
    capsys: pytest.CaptureFixture[str],
) -> None:
    dev_pack = tmp_path / "dev-pack-7mfk"
    assert build_patch_pack.main(["--layouts", "7mfk", "--output", str(dev_pack)]) == 0
    capsys.readouterr()

    stock_path = tmp_path / "jk08a.bin"
    out_path = tmp_path / "jk08a-dev.bin"
    stock_path.write_bytes(stock_images["JK08A"].data)

    # Both --patch-pack before and after subcommand work
    assert (
        cli_main(
            [
                "--patch-pack",
                str(dev_pack),
                "build",
                str(stock_path),
                "--features",
                "map_switching",
                "-o",
                str(out_path),
            ]
        )
        == 0
    )
    assert "BUILD status=PASS" in capsys.readouterr().out
    assert cli_main(["check", str(out_path), "--patch-pack", str(dev_pack)]) == 0
    assert "CHECK status=PASS" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# 2. devkit init and devkit seal
# ---------------------------------------------------------------------------


def test_devkit_init_on_the_fly_and_seal(
    tmp_path: Path,
    stock_images: dict[str, rom_homology.Image],
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_path = tmp_path / "1JK08A-stock.bin"
    base_path.write_bytes(stock_images["JK08A"].data)
    session_path = tmp_path / "trip-session.json"
    session_path.write_text('{"name": "JK08A bench", "channels": ["rpm"]}\n', encoding="utf-8")
    doc_path = tmp_path / "GUIDE.md"
    doc_path.write_text("# Bench Guide\n", encoding="utf-8")
    extra_fw = tmp_path / "tcm-backup.bin"
    extra_fw.write_bytes(b"\x01\x02\x03\x04")

    kit_dir = tmp_path / "trip-kit"
    assert (
        cli_main(
            [
                "devkit",
                "init",
                str(kit_dir),
                "--base",
                str(base_path),
                "--features",
                "map_switching,can_telemetry",
                "--name",
                "jk08a-bench",
                "--rollback",
                str(base_path),
                "--session",
                str(session_path),
                "--slot",
                "can_traces",
                "--slot",
                "bench/run1",
                "--doc",
                str(doc_path),
                "--extra-firmware",
                str(extra_fw),
            ]
        )
        == 0
    )
    assert "DEVKIT_INIT status=PASS" in capsys.readouterr().out

    # Directory layout
    assert (kit_dir / "firmware" / "jk08a-bench.bin").is_file()
    assert (kit_dir / "firmware" / "jk08a-bench.manifest.json").is_file()
    assert (kit_dir / "firmware" / "1JK08A-stock.bin").is_file()
    assert (kit_dir / "firmware" / "tcm-backup.bin").is_file()
    assert (kit_dir / "dashboard" / "trip-session.json").is_file()
    assert (kit_dir / "GUIDE.md").is_file()
    assert (kit_dir / "outputs" / "logs").is_dir()
    assert (kit_dir / "outputs" / "screens").is_dir()
    assert (kit_dir / "outputs" / "can_traces").is_dir()
    assert (kit_dir / "outputs" / "bench" / "run1").is_dir()

    # Manifest contents
    manifest = json.loads(
        (kit_dir / "firmware" / "jk08a-bench.manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["rom_id"] == "JK08A"
    assert manifest["vqbh"]["header_version"] == 2
    assert manifest["features"] == ["map_switching", "can_telemetry"]
    assert manifest["write_mode"] == "full"
    assert (
        manifest["sha256"]
        == hashlib.sha256((kit_dir / "firmware" / "jk08a-bench.bin").read_bytes()).hexdigest()
    )
    assert (
        manifest["md5"]
        == hashlib.md5(
            (kit_dir / "firmware" / "jk08a-bench.bin").read_bytes(), usedforsecurity=False
        ).hexdigest()
    )

    # Initial SHA256SUMS.txt matches every sealed file
    sums_path = kit_dir / "SHA256SUMS.txt"
    sums = _parse_sums(sums_path)
    expected_keys = {
        "GUIDE.md",
        "dashboard/trip-session.json",
        "firmware/1JK08A-stock.bin",
        "firmware/jk08a-bench.bin",
        "firmware/jk08a-bench.manifest.json",
        "firmware/tcm-backup.bin",
    }
    assert set(sums) == expected_keys
    for rel, digest in sums.items():
        assert digest == hashlib.sha256((kit_dir / rel).read_bytes()).hexdigest()

    # Author checklists + populate outputs/ + drop .DS_Store, then run devkit seal
    (kit_dir / "CHECKLIST.md").write_text("- [ ] Verify VBAT\n", encoding="utf-8")
    (kit_dir / "POST_TRIP.md").write_text("- [ ] Save logs\n", encoding="utf-8")
    (kit_dir / ".DS_Store").write_bytes(b"macos-junk")
    (kit_dir / "firmware" / ".DS_Store").write_bytes(b"macos-junk")
    (kit_dir / "outputs" / "logs" / "pull1.mlg").write_bytes(b"log-payload")
    (kit_dir / "outputs" / "screens" / "dash.png").write_bytes(b"png-payload")

    assert cli_main(["devkit", "seal", str(kit_dir)]) == 0
    assert "DEVKIT_SEAL status=PASS" in capsys.readouterr().out
    sealed = _parse_sums(sums_path)
    assert set(sealed) == expected_keys | {"CHECKLIST.md", "POST_TRIP.md"}
    assert not any(k.startswith("outputs/") or k.endswith(".DS_Store") for k in sealed)


def test_devkit_init_prebuilt_and_fail_closed_guards(
    tmp_path: Path,
    stock_images: dict[str, rom_homology.Image],
    capsys: pytest.CaptureFixture[str],
) -> None:
    good_img = tmp_path / "1JK08A-stock.bin"
    good_img.write_bytes(stock_images["JK08A"].data)

    # Prebuilt --image succeeds
    kit_ok = tmp_path / "prebuilt-kit"
    assert cli_main(["devkit", "init", str(kit_ok), "--image", str(good_img)]) == 0
    capsys.readouterr()
    assert (kit_ok / "firmware" / "1JK08A-stock.bin").is_file()
    assert (kit_ok / "firmware" / "1JK08A-stock.manifest.json").is_file()

    # Invalid session JSON fails closed without creating directory
    bad_sess = tmp_path / "bad.json"
    bad_sess.write_text("{not json", encoding="utf-8")
    kit_bad_sess = tmp_path / "kit-bad-sess"
    assert (
        cli_main(
            [
                "devkit",
                "init",
                str(kit_bad_sess),
                "--image",
                str(good_img),
                "--session",
                str(bad_sess),
            ]
        )
        == 1
    )
    assert not kit_bad_sess.exists()

    # Path traversal in --slot fails closed
    kit_bad_slot = tmp_path / "kit-bad-slot"
    assert (
        cli_main(
            [
                "devkit",
                "init",
                str(kit_bad_slot),
                "--image",
                str(good_img),
                "--slot",
                "../escape",
            ]
        )
        == 1
    )
    assert not kit_bad_slot.exists()

    # Bad rollback image fails closed without creating directory
    bad_rb = tmp_path / "bad-rb.bin"
    bad_rb.write_bytes(b"\xff" * 0x100000)
    kit_bad_rb = tmp_path / "kit-bad-rb"
    assert (
        cli_main(
            [
                "devkit",
                "init",
                str(kit_bad_rb),
                "--image",
                str(good_img),
                "--rollback",
                str(bad_rb),
            ]
        )
        == 1
    )
    assert not kit_bad_rb.exists()

    # Symlink SHA256SUMS.txt in devkit seal is rejected without overwriting external target.
    victim = tmp_path / "victim.txt"
    victim.write_text("do-not-overwrite\n", encoding="utf-8")
    kit_sym_sums = tmp_path / "kit-sym-sums"
    assert cli_main(["devkit", "init", str(kit_sym_sums), "--image", str(good_img)]) == 0
    capsys.readouterr()
    (kit_sym_sums / "SHA256SUMS.txt").unlink()
    (kit_sym_sums / "SHA256SUMS.txt").symlink_to(victim)
    assert cli_main(["devkit", "seal", str(kit_sym_sums)]) == 1
    assert "symlink" in capsys.readouterr().err.lower()
    assert victim.read_text(encoding="utf-8") == "do-not-overwrite\n"

    # Symlink devkit root in devkit init fails closed without staging into external target.
    external_dir = tmp_path / "external-target"
    external_dir.mkdir()
    sym_root = tmp_path / "sym-kit"
    sym_root.symlink_to(external_dir)
    assert cli_main(["devkit", "init", str(sym_root), "--image", str(good_img)]) == 1
    assert "symlink" in capsys.readouterr().err.lower()
    assert list(external_dir.iterdir()) == []

    # Reserved root names (firmware, dashboard, outputs, .DS_Store, SHA256SUMS.txt) rejected.
    for reserved_name in ("firmware", "dashboard", "outputs", ".DS_Store", "SHA256SUMS.txt"):
        res_doc_dir = tmp_path / f"docsrc-{reserved_name}"
        res_doc_dir.mkdir()
        res_doc = res_doc_dir / reserved_name
        res_doc.write_text("reserved\n", encoding="utf-8")
        kit_res = tmp_path / f"kit-res-{reserved_name}"
        assert (
            cli_main(
                [
                    "devkit",
                    "init",
                    str(kit_res),
                    "--image",
                    str(good_img),
                    "--doc",
                    str(res_doc),
                ]
            )
            == 1
        )
        capsys.readouterr()
        assert not kit_res.exists()

    # Regular file passed as devkit directory returns clean CliError (exit 1), not OSError.
    not_a_dir = tmp_path / "regular-file"
    not_a_dir.write_text("file\n", encoding="utf-8")
    assert cli_main(["devkit", "init", str(not_a_dir), "--image", str(good_img), "--json"]) == 1
    err_doc = json.loads(capsys.readouterr().out)
    assert err_doc["ok"] is False
    assert "not a directory" in err_doc["error"].lower()


def test_python_module_entrypoint_subprocess(
    tmp_path: Path,
    stock_images: dict[str, rom_homology.Image],
) -> None:
    stock_path = tmp_path / "jk08a.bin"
    stock_path.write_bytes(stock_images["JK08A"].data)
    proc = subprocess.run(
        [sys.executable, "-m", "tools.rom_builder", "check", str(stock_path)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "CHECK status=PASS" in proc.stdout
