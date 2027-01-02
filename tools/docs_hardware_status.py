"""Render and verify `rom-images/support-matrix.md#hardware-status` offline.

Single-source owners:
- `patches/hardware-results.toml`: immutable bench and vehicle verification records.
- `patches/features.toml`: canonical production firmware feature order and labels.
"""

from __future__ import annotations

import argparse
import stat
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from tools import projection_check

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_HARDWARE_RESULTS = ROOT / "patches" / "hardware-results.toml"
DEFAULT_FEATURES = ROOT / "patches" / "features.toml"
DEFAULT_MATRIX = ROOT / "rom-images" / "support-matrix.md"
SECTION = "hardware-status"
GENERATE_COMMAND = "uv run python -m tools.docs_hardware_status"

_MAX_SUMMARY_CHARS = 140
_HISTORICAL_DONOR_PCB = "23710-JK00D"
_CANONICAL_DONOR_ROM = "JK08A"

_SUBSYSTEM_LABELS: Mapping[str, str] = {
    "can_flasher": "CAN flasher",
    "eep_kernel": "EEPROM RAM-kernel",
    "tcm_flasher": "TCM flasher",
    "immo": "Immobilizer",
    "sh7059_ram_test": "SH7059 RAM test",
    "throttle_rev_limiter": "Throttle rev limiter",
    "main_fuel_cut": "Main fuel cut",
    "knock_margin": "Knock margin",
}
_SUBSYSTEM_ORDER: tuple[str, ...] = (
    "can_flasher",
    "eep_kernel",
    "tcm_flasher",
    "immo",
    "sh7059_ram_test",
    "throttle_rev_limiter",
    "main_fuel_cut",
    "knock_margin",
)
_STACK_FEATURE_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("map_switching", ("mscf", "map switching")),
    ("launch_control", ("lccf", "launch control", "rolling launch")),
    ("can_telemetry", ("can telemetry v3", "can telemetry")),
    ("rotational_idle", ("ricf", "rotational idle")),
    ("live_tuning", ("ltcf", "live tuning")),
)


@dataclass(frozen=True)
class FeatureSpec:
    key: str
    kb_feature: str
    label: str


@dataclass(frozen=True)
class HardwareRecord:
    section: str
    name: str
    target_ecu: str
    source_rom: str
    mcu: str
    recorded_on: str
    hardware_status: str
    stack: str
    hardware_scope: str
    tool: str
    remediation: str
    result: str
    vqbh_features: tuple[str, ...]

    @property
    def key(self) -> str:
        return f"{self.section}.{self.name}"


def load_features(path: Path = DEFAULT_FEATURES) -> tuple[FeatureSpec, ...]:
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    entries = raw.get("feature")
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"{path}: expected non-empty [[feature]] list")
    specs: list[FeatureSpec] = []
    for index, item in enumerate(entries):
        if not isinstance(item, dict):
            raise TypeError(f"{path}: feature[{index}] must be a table")
        key = str(item.get("key") or "").strip()
        kb_feature = str(item.get("kb_feature") or key).strip()
        label = str(item.get("label") or key).strip()
        if not key or not label:
            raise ValueError(f"{path}: feature[{index}] requires key and label")
        specs.append(FeatureSpec(key=key, kb_feature=kb_feature, label=label))
    return tuple(specs)


def _as_str(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _as_str_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    items: list[str] = []
    for item in value:
        if isinstance(item, str):
            cleaned = item.strip()
            if cleaned:
                items.append(cleaned)
    return tuple(items)


def load_hardware_records(
    path: Path = DEFAULT_HARDWARE_RESULTS,
) -> tuple[str, tuple[HardwareRecord, ...]]:
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    default_rom = _as_str(raw.get("rom"))
    records: list[HardwareRecord] = []
    for section_name, section_val in raw.items():
        if not isinstance(section_val, dict):
            continue
        for rec_name, rec_val in section_val.items():
            if not isinstance(rec_val, dict) or "hardware_status" not in rec_val:
                continue
            status = _as_str(rec_val.get("hardware_status"))
            if not status:
                raise ValueError(f"{path}: {section_name}.{rec_name}: empty hardware_status")
            recorded_on = (
                _as_str(rec_val.get("recorded_on"))
                or _as_str(rec_val.get("tested_on"))
                or _as_str(rec_val.get("observed_on"))
            )
            stack = _as_str(rec_val.get("stack")) or _as_str(rec_val.get("built_image_stack"))
            records.append(
                HardwareRecord(
                    section=section_name,
                    name=rec_name,
                    target_ecu=_as_str(rec_val.get("target_ecu")),
                    source_rom=_as_str(rec_val.get("source_rom")),
                    mcu=_as_str(rec_val.get("mcu")),
                    recorded_on=recorded_on,
                    hardware_status=status,
                    stack=stack,
                    hardware_scope=_as_str(rec_val.get("hardware_scope")),
                    tool=_as_str(rec_val.get("tool")),
                    remediation=_as_str(rec_val.get("remediation")),
                    result=_as_str(rec_val.get("result")),
                    vqbh_features=_as_str_tuple(rec_val.get("vqbh_features")),
                )
            )
    return default_rom, tuple(records)


def _is_passing_status(status: str) -> bool:
    norm = status.strip().lower()
    return norm.startswith(("pass", "bench_pass", "functional_pass"))


def _stack_feature_keys(record: HardwareRecord) -> frozenset[str]:
    found: set[str] = set(record.vqbh_features)
    if record.stack:
        lower = record.stack.lower()
        for feature_key, markers in _STACK_FEATURE_MARKERS:
            if any(marker in lower for marker in markers):
                found.add(feature_key)
    return frozenset(found)


def _escaped(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def _truncate(text: str, limit: int = _MAX_SUMMARY_CHARS) -> str:
    cleaned = _escaped(text)
    if len(cleaned) <= limit:
        return cleaned
    clipped = cleaned[: limit - 3].rsplit(" ", 1)[0].rstrip(",;:")
    return f"{clipped}..."


def _format_target_ecu(record: HardwareRecord, default_rom: str) -> str:
    if not record.target_ecu:
        return "-"
    suffix = record.target_ecu.rsplit("-", 1)[-1].upper() if "-" in record.target_ecu else ""
    if record.source_rom and record.source_rom.upper() != suffix:
        return f"`{record.target_ecu}` (`{record.source_rom}` ROM)"
    if (
        record.target_ecu.upper() == _HISTORICAL_DONOR_PCB
        and default_rom.upper() == _CANONICAL_DONOR_ROM
    ):
        return f"`{record.target_ecu}` (`{default_rom}` ROM)"
    return f"`{record.target_ecu}`"


def _first_top_level_clause(text: str) -> str:
    depth = 0
    for idx, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == ";" and depth == 0:
            return text[:idx].strip()
    return text.strip()


def _record_summary(record: HardwareRecord) -> str:
    for candidate in (record.stack, record.hardware_scope, record.tool, record.remediation):
        if candidate:
            return _truncate(candidate)
    if record.result:
        return _truncate(_first_top_level_clause(record.result))
    return "-"


def _feature_section_map(features: Sequence[FeatureSpec]) -> dict[str, FeatureSpec]:
    mapping: dict[str, FeatureSpec] = {}
    for spec in features:
        mapping[spec.key] = spec
        mapping[spec.kb_feature] = spec
    return mapping


def _subsystem_label(section: str, feature_sections: Mapping[str, FeatureSpec]) -> str:
    if section in feature_sections:
        return feature_sections[section].label
    if section in _SUBSYSTEM_LABELS:
        return _SUBSYSTEM_LABELS[section]
    return section.replace("_", " ").capitalize()


def _subsystem_rank(
    section: str,
    features: Sequence[FeatureSpec],
    feature_sections: Mapping[str, FeatureSpec],
) -> tuple[int, str]:
    if section in feature_sections:
        feat_key = feature_sections[section].key
        for index, spec in enumerate(features):
            if spec.key == feat_key:
                return (0, f"{index:03d}")
    if section in _SUBSYSTEM_ORDER:
        return (1, f"{_SUBSYSTEM_ORDER.index(section):03d}")
    return (2, section)


def _latest_feature_rows(
    features: Sequence[FeatureSpec],
    records: Sequence[HardwareRecord],
    default_rom: str,
) -> list[str]:
    rows: list[str] = []
    for spec in features:
        direct_by_ecu: dict[str, HardwareRecord] = {}
        stack_by_ecu: dict[str, HardwareRecord] = {}
        for rec in records:
            if not rec.target_ecu:
                continue
            if rec.section in {spec.key, spec.kb_feature}:
                prev = direct_by_ecu.get(rec.target_ecu)
                if prev is None or (rec.recorded_on, rec.key) > (prev.recorded_on, prev.key):
                    direct_by_ecu[rec.target_ecu] = rec
            elif _is_passing_status(rec.hardware_status) and spec.key in _stack_feature_keys(rec):
                prev = stack_by_ecu.get(rec.target_ecu)
                if prev is None or (rec.recorded_on, rec.key) > (prev.recorded_on, prev.key):
                    stack_by_ecu[rec.target_ecu] = rec

        selected: list[tuple[HardwareRecord, bool]] = [
            (rec, False) for rec in direct_by_ecu.values()
        ]
        selected.extend(
            (rec, True) for ecu, rec in stack_by_ecu.items() if ecu not in direct_by_ecu
        )
        if not selected:
            rows.append(f"| {_escaped(spec.label)} (`{spec.key}`) | - | `software_only` | - | - |")
            continue

        selected.sort(key=lambda item: item[0].target_ecu)
        selected.sort(key=lambda item: item[0].recorded_on, reverse=True)
        for rec, via_stack in selected:
            status_cell = (
                f"`{rec.hardware_status}` (stack)" if via_stack else f"`{rec.hardware_status}`"
            )
            recorded_cell = f"`{rec.recorded_on}`" if rec.recorded_on else "-"
            rows.append(
                "| "
                + " | ".join(
                    (
                        f"{_escaped(spec.label)} (`{spec.key}`)",
                        _format_target_ecu(rec, default_rom),
                        status_cell,
                        recorded_cell,
                        f"`{rec.key}`",
                    )
                )
                + " |"
            )
    return rows


def render_section(
    *,
    hardware_results: Path = DEFAULT_HARDWARE_RESULTS,
    features: Path = DEFAULT_FEATURES,
) -> str:
    feature_specs = load_features(features)
    default_rom, records = load_hardware_records(hardware_results)
    feature_sections = _feature_section_map(feature_specs)

    ordered_records = sorted(records, key=lambda rec: rec.key)
    ordered_records.sort(key=lambda rec: rec.recorded_on, reverse=True)
    ordered_records.sort(
        key=lambda rec: _subsystem_rank(rec.section, feature_specs, feature_sections)
    )

    lines = [
        "",
        "",
        "## Hardware verification status",
        "",
        f"Generated by `{GENERATE_COMMAND}` from",
        "[`patches/hardware-results.toml`](../patches/hardware-results.toml) and",
        "[`patches/features.toml`](../patches/features.toml). Board-qualified",
        "outcomes are scoped to the exact recorded target ECU and image and are",
        "never inherited across layouts.",
        "",
        "### Production firmware features",
        "",
        "| Feature | Target ECU | Latest status | Recorded | Latest record |",
        "| --- | --- | --- | --- | --- |",
        *_latest_feature_rows(feature_specs, records, default_rom),
        "",
        "### Recorded bench and vehicle runs",
        "",
        "| Subsystem | Record | Target ECU | MCU | Status | Recorded | Stack / Scope |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for rec in ordered_records:
        cells = (
            _escaped(_subsystem_label(rec.section, feature_sections)),
            f"`{rec.key}`",
            _format_target_ecu(rec, default_rom),
            f"`{rec.mcu}`" if rec.mcu else "-",
            f"`{rec.hardware_status}`",
            f"`{rec.recorded_on}`" if rec.recorded_on else "-",
            _record_summary(rec),
        )
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")
    return "\n".join(lines) + "\n"


def update_section(path: Path, section: str, body: str) -> str:
    begin = f"<!-- {section}:begin -->"
    end = f"<!-- {section}:end -->"
    text = path.read_text(encoding="utf-8")
    start_idx = text.find(begin)
    if start_idx < 0:
        raise ValueError(f"{path}: missing section marker {begin!r}")
    start = start_idx + len(begin)
    finish = text.find(end, start)
    if finish < 0:
        raise ValueError(f"{path}: missing section marker {end!r}")
    return text[:start] + body + text[finish:]


def _write_bytes_atomic(path: Path, data: bytes) -> None:
    if path.is_file() and path.read_bytes() == data:
        return
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent,
            prefix=f".{path.name}.",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
        tmp_path.chmod(mode)
        tmp_path.replace(path)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def generate(
    *,
    hardware_results: Path = DEFAULT_HARDWARE_RESULTS,
    features: Path = DEFAULT_FEATURES,
    matrix: Path = DEFAULT_MATRIX,
    check: bool = False,
) -> int:
    body = render_section(hardware_results=hardware_results, features=features)
    expected = update_section(matrix, SECTION, body).encode("utf-8")
    if check:
        projection_check.compare(
            {matrix.name: expected},
            matrix.parent,
            (matrix.name,),
            regenerate=GENERATE_COMMAND,
        )
    else:
        _write_bytes_atomic(matrix, expected)
    _, records = load_hardware_records(hardware_results)
    return len(records)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hardware-results", type=Path, default=DEFAULT_HARDWARE_RESULTS)
    parser.add_argument("--features", type=Path, default=DEFAULT_FEATURES)
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    try:
        count = generate(
            hardware_results=args.hardware_results,
            features=args.features,
            matrix=args.matrix,
            check=args.check,
        )
    except (OSError, TypeError, ValueError, tomllib.TOMLDecodeError) as error:
        print(str(error), file=sys.stderr)
        return 1
    status = "status=PASS" if args.check else "generated"
    print(f"{status} target={args.matrix.as_posix()}#{SECTION} records={count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
