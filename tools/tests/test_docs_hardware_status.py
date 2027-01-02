"""Unit tests for the offline hardware-status documentation projection."""

from __future__ import annotations

from pathlib import Path

import pytest

from tools import docs_hardware_status

ROOT = Path(__file__).resolve().parents[2]

SYNTHETIC_FEATURES = """\
schema_version = 1

[[feature]]
key = "map_switching"
slug = "map-switching"
label = "Map switching"
kb_feature = "map_switching"

[[feature]]
key = "launch_control"
slug = "launch-control"
label = "Launch Control"
kb_feature = "rolling_launch"

[[feature]]
key = "rotational_idle"
slug = "rotational-idle"
label = "Rotational Idle"
kb_feature = "rotational_idle"
"""

SYNTHETIC_HARDWARE = """\
schema_version = 1
rom = "JK08A"

[map_switching.mscf_vehicle_2026_12_05]
target_ecu = "23710-JK08A"
recorded_on = "2026-12-05"
hardware_status = "pass"
result = "confirmed moving cycles; details follow"

[rolling_launch.v2_old_2026_11_03]
target_ecu = "23710-JK00D"
observed_on = "2026-11-03"
hardware_status = "functional_pass_with_open_boundaries"
hardware_scope = "neutral and road holds"

[launch_control.lccf_new_2026_12_27]
target_ecu = "23710-JK08A"
recorded_on = "2026-12-27"
hardware_status = "pass_stationary_cooldown"
result = "stationary cooldown passed"

[can_telemetry.v3_1me3b_bench_2027_01_02]
target_ecu = "23710-1ME3B"
mcu = "SH7059"
recorded_on = "2027-01-02"
stack = "MSCF v2 + CAN Telemetry v3"
vqbh_features = ["map_switching", "can_telemetry"]
hardware_status = "bench_pass"
result = "bench pass"

[can_flasher.bench_2026_12_19]
target_ecu = "23710-1ME3B"
mcu = "SH7059"
recorded_on = "2026-12-19"
tool = "tools.hitachi_flasher"
hardware_status = "pass"
result = "flash pass"

[map_switching.no_hw_status_note]
target_ecu = "23710-JK00D"
recorded_on = "2026-09-21"
result = "observation without hardware_status"
"""

SYNTHETIC_MATRIX = """\
# Matrix

<!-- features:begin -->
features body
<!-- features:end -->

<!-- hardware-status:begin -->
<!-- hardware-status:end -->

## Tail
"""


def _write_fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    hw = tmp_path / "hardware-results.toml"
    feat = tmp_path / "features.toml"
    matrix = tmp_path / "support-matrix.md"
    hw.write_text(SYNTHETIC_HARDWARE, encoding="utf-8")
    feat.write_text(SYNTHETIC_FEATURES, encoding="utf-8")
    matrix.write_text(SYNTHETIC_MATRIX, encoding="utf-8")
    return hw, feat, matrix


def test_real_repository_hardware_status_projection_is_current() -> None:
    assert docs_hardware_status.main(["--check"]) == 0


def test_real_repository_records_every_hardware_status_entry() -> None:
    _, records = docs_hardware_status.load_hardware_records()
    rendered = docs_hardware_status.render_section()
    assert "## Hardware verification status" in rendered
    assert "### Production firmware features" in rendered
    assert "### Recorded bench and vehicle runs" in rendered
    assert records
    for rec in records:
        assert f"`{rec.key}`" in rendered
        assert f"`{rec.hardware_status}`" in rendered


def test_generate_and_check_roundtrip_and_drift_detection(tmp_path: Path) -> None:
    hw, feat, matrix = _write_fixture(tmp_path)

    # Stale empty markers fail --check without modifying disk.
    before = matrix.read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="differs from its rendering"):
        docs_hardware_status.generate(hardware_results=hw, features=feat, matrix=matrix, check=True)
    assert matrix.read_text(encoding="utf-8") == before

    # Generate writes deterministically and leaves surrounding sections untouched.
    count = docs_hardware_status.generate(hardware_results=hw, features=feat, matrix=matrix)
    assert count == 5
    text = matrix.read_text(encoding="utf-8")
    assert "<!-- features:begin -->\nfeatures body\n<!-- features:end -->" in text
    assert "## Tail\n" in text
    # Direct, stack-inferred, donor-PCB disambiguation, and software_only fallback.
    assert (
        "| Map switching (`map_switching`) | `23710-1ME3B` | `bench_pass` (stack) | "
        "`2027-01-02` | `can_telemetry.v3_1me3b_bench_2027_01_02` |"
    ) in text
    assert (
        "| Map switching (`map_switching`) | `23710-JK08A` | `pass` | "
        "`2026-12-05` | `map_switching.mscf_vehicle_2026_12_05` |"
    ) in text
    assert (
        "| Launch Control (`launch_control`) | `23710-JK00D` (`JK08A` ROM) | "
        "`functional_pass_with_open_boundaries` | `2026-11-03` | "
        "`rolling_launch.v2_old_2026_11_03` |"
    ) in text
    assert "| Rotational Idle (`rotational_idle`) | - | `software_only` | - | - |" in text
    assert "map_switching.no_hw_status_note" not in text

    # Check mode passes when current and fails when mutated.
    assert (
        docs_hardware_status.main(
            [
                "--hardware-results",
                str(hw),
                "--features",
                str(feat),
                "--matrix",
                str(matrix),
                "--check",
            ]
        )
        == 0
    )
    matrix.write_text(text.replace("bench_pass", "stale_status", 1), encoding="utf-8")
    assert (
        docs_hardware_status.main(
            [
                "--hardware-results",
                str(hw),
                "--features",
                str(feat),
                "--matrix",
                str(matrix),
                "--check",
            ]
        )
        == 1
    )


def test_missing_markers_and_empty_status_fail_closed(tmp_path: Path) -> None:
    hw, feat, matrix = _write_fixture(tmp_path)
    matrix.write_text("# Matrix without markers\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing section marker"):
        docs_hardware_status.generate(hardware_results=hw, features=feat, matrix=matrix, check=True)

    matrix.write_text(
        "<!-- hardware-status:begin -->\n<!-- hardware-status:begin -->\n"
        "<!-- hardware-status:end -->\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate section marker"):
        docs_hardware_status.update_section(matrix, docs_hardware_status.SECTION, "\nbody\n")

    matrix.write_text(
        "<!-- hardware-status:begin -->\n<!-- hardware-status:end -->\n"
        "<!-- hardware-status:end -->\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate section marker"):
        docs_hardware_status.update_section(matrix, docs_hardware_status.SECTION, "\nbody\n")

    matrix.write_text(
        "<!-- hardware-status:end -->\n<!-- hardware-status:begin -->\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="appears before"):
        docs_hardware_status.update_section(matrix, docs_hardware_status.SECTION, "\nbody\n")

    hw.write_text(
        '[can_flasher.bad]\ntarget_ecu = "23710-1ME3B"\nhardware_status = "  "\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="empty hardware_status"):
        docs_hardware_status.load_hardware_records(hw)


def test_newer_stack_failure_overrides_older_pass_and_prose_alone_is_ignored(
    tmp_path: Path,
) -> None:
    hw = tmp_path / "hardware-results.toml"
    feat = tmp_path / "features.toml"
    feat.write_text(SYNTHETIC_FEATURES, encoding="utf-8")
    hw.write_text(
        """\
schema_version = 1
rom = "JK08A"

[can_telemetry.older_pass_2027_01_02]
target_ecu = "23710-1ME3B"
recorded_on = "2027-01-02"
stack = "MSCF v2 + Rotational Idle v2 + CAN Telemetry v3"
vqbh_features = ["map_switching", "can_telemetry"]
hardware_status = "bench_pass"
result = "older pass"

[can_telemetry.newer_fail_2027_01_05]
target_ecu = "23710-1ME3B"
recorded_on = "2027-01-05"
stack = "MSCF v2 + Rotational Idle v2 + CAN Telemetry v3"
vqbh_features = ["map_switching", "can_telemetry"]
hardware_status = "fail_regression"
result = "newer regression"
""",
        encoding="utf-8",
    )

    rendered = docs_hardware_status.render_section(hardware_results=hw, features=feat)
    # Newer stack failure overrides older bench_pass instead of being masked.
    assert (
        "| Map switching (`map_switching`) | `23710-1ME3B` | `fail_regression` (stack) | "
        "`2027-01-05` | `can_telemetry.newer_fail_2027_01_05` |"
    ) in rendered
    assert "`bench_pass` (stack)" not in rendered
    # Prose mentioning Rotational Idle without vqbh_features does not fabricate a stack entry.
    assert "| Rotational Idle (`rotational_idle`) | - | `software_only` | - | - |" in rendered


def test_first_top_level_clause_ignores_semicolons_inside_parentheses() -> None:
    text = "holds (14 standstill; 14 road); trailing details"
    assert docs_hardware_status._first_top_level_clause(text) == "holds (14 standstill; 14 road)"
