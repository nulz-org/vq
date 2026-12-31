"""Paired TRC-to-MLG alignment and value verification for legacy and studio MLG layouts."""

from __future__ import annotations

import math
import struct
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING, Any

from nulz_telemetry import TelemetryFrameDecoder

from tools.logs import mlg_bindings as bindings
from tools.logs import telemetry_def as stock_def
from tools.protocols import can_telemetry, can_telemetry_schema

if TYPE_CHECKING:
    from collections.abc import Mapping

    from tools.logs.mlg_bindings import TelemetryStreamTracker

EXAMPLE_LIMIT = 8
_REQUIRED_CHANNELS = frozenset({"date", "elapsed", "seq8", "protocol_version", "schema_crc16"})
_HOLD_LAST_ON_NONE_KEYS = frozenset(
    {
        "knock_margin_min_ch1",
        "knock_margin_min_ch2",
        "knock_margin_min_ch4",
        "knock_margin_min_ch6",
    }
)
# Stateful time-derivative channels accumulate tiny O(1e-7 s) differences from
# TRC 0.0001 ms offset formatting vs live host frame timestamps.
_APPROX_CHANNELS = frozenset({"longitudinal_g"})
_RECENT_WINDOW_SECONDS = 0.001


def _f32(value: float) -> float:
    return float(struct.unpack(">f", struct.pack(">f", value))[0])


def _same_value(left: float, right: float | None, *, approx: bool = False) -> bool:
    right = math.nan if right is None else right
    if math.isnan(left) and math.isnan(right):
        return True
    if math.isnan(left) or math.isnan(right):
        return False
    expected = _f32(right)
    if left == expected:
        return True
    return approx and math.isclose(left, expected, rel_tol=1e-4, abs_tol=1e-5)


def _time_matches(left: float, right: float) -> bool:
    return abs(left - right) <= max(0.00002, abs(right) * 2**-23)


def _f32_time_tol(seconds: float) -> float:
    return max(2e-6, abs(seconds) * 2**-23)


def _decode_watch_frame(
    payload: bytes,
    watch_session: can_telemetry.WatchSession,
    watch_cals: Mapping[str, can_telemetry.Calibration],
) -> dict[str, float]:
    if len(payload) != 8:
        return {}
    header = payload[0]
    group_index = (header >> 6) & 0x03
    generation = header & 0x3F
    if generation != (watch_session.generation & 0x3F) or group_index >= len(watch_session.groups):
        return {}
    out: dict[str, float] = {}
    pos = 1
    for slot in watch_session.groups[group_index]:
        raw = int.from_bytes(payload[pos : pos + slot.width], "big", signed=slot.signed)
        pos += slot.width
        cal = watch_cals.get(slot.name)
        out[f"watch:{slot.name}"] = float(raw if cal is None else cal.apply(raw))
    return out


class _SchemaFrameDecoder:
    """Fallback per-frame engineering decoder for non-default wire schemas."""

    def __init__(self, schema_path: Path, base_can_id: int) -> None:
        self._base_can_id = base_can_id
        self._schema = can_telemetry.load_schema(schema_path)
        self._cals = can_telemetry.calibrations(self._schema)
        self._fields_by_frame = self._schema["_fields_by_frame"]
        self._core_count = int(self._schema["core_frame_count"])

    def decode_frame(self, can_id: int, data: bytes, timestamp: float) -> dict[str, Any]:
        del timestamp
        offset = can_id - self._base_can_id
        if 0 <= offset < self._core_count and len(data) == 8:
            out: dict[str, Any] = {}
            for field in self._fields_by_frame[offset]:
                name = field["name"]
                off = int(field["offset"])
                width = int(field["width"])
                raw = int.from_bytes(data[off : off + width], "big", signed=bool(field["signed"]))
                cal = self._cals.get(name)
                key = can_telemetry.engineering_key(name)
                out[key] = float(raw if cal is None else cal.apply(raw))
            return out
        return stock_def.decode_stock_frame(can_id, data)


class _DefaultDefFrameDecoder:
    """Per-frame engineering decoder backed by the shared ``vq-telemetry-def.json``."""

    def __init__(self, base_can_id: int) -> None:
        self._base_can_id = base_can_id
        self._tdef = stock_def.load_vq_telemetry_def()
        self._decoder = TelemetryFrameDecoder(self._tdef)
        self._core_count = sum(1 for frame in self._tdef.frames if frame.group == "ecu_telemetry")

    def decode_frame(self, can_id: int, data: bytes, timestamp: float) -> dict[str, Any]:
        mapped_id = can_id
        offset = can_id - self._base_can_id
        if 0 <= offset < self._core_count:
            mapped_id = can_telemetry_schema.MAX_BASE_CAN_ID + offset
        decoded = self._decoder.decode_frame(
            mapped_id, data, is_extended_id=False, timestamp=timestamp
        )
        return dict(decoded) if decoded is not None else {}


class Pairing:
    """Join MLG events to raw snapshots or coalesced CAN frames on the shared clock."""

    def __init__(
        self,
        path: Path | str,
        start_epoch: float | None,
        schema_path: Path | str,
        *,
        watch_session: can_telemetry.WatchSession | None = None,
        can_id: int = can_telemetry_schema.MAX_BASE_CAN_ID,
    ) -> None:
        schema_file = Path(schema_path)
        all_bindings = bindings.build_bindings(schema_file, watch_session=watch_session)
        extra: dict[str, str] = {}
        for binding in all_bindings:
            if binding.source_kind == "watch":
                extra[binding.spec.name] = binding.source
                extra[binding.source] = binding.source
        self.log = bindings.read_mlg_recording(
            Path(path), extra_sources=extra, schema_path=schema_file
        )
        self.columns = self.log.columns
        missing = _REQUIRED_CHANNELS - self.columns.keys()
        if missing:
            raise ValueError(f"MLG lacks required channels: {', '.join(sorted(missing))}")
        self.times = self.columns["elapsed"]
        if any(not math.isfinite(t) or t < 0 for t in self.times) or any(
            b < a for a, b in pairwise(self.times)
        ):
            raise ValueError("MLG Elapsed must be finite, nonnegative and ordered")
        self.has_schema_verified = "schema_verified" in self.columns
        self.canonical_layout = self.log.canonical_layout
        self.engineering_columns = self.log.engineering_columns
        self.bindings = {
            b.source: b
            for b in all_bindings
            if b.source in self.columns and b.source_kind != "synthetic"
        }
        schema = can_telemetry.load_schema(schema_file)
        self._cals = can_telemetry.calibrations(schema)
        self._watch_session = watch_session
        self._watch_cals = (
            {} if watch_session is None else can_telemetry.watch_calibrations(watch_session)
        )
        self._can_id = can_id
        self._state_key_by_source = {
            source: (
                can_telemetry.engineering_key(source) if binding.source_kind == "raw" else source
            )
            for source, binding in self.bindings.items()
        }
        self._frame_decoder: _DefaultDefFrameDecoder | _SchemaFrameDecoder | None = None
        if self.canonical_layout:
            if schema_file.resolve() == bindings.DEFAULT_SCHEMA.resolve():
                self._frame_decoder = _DefaultDefFrameDecoder(can_id)
            else:
                self._frame_decoder = _SchemaFrameDecoder(schema_file, can_id)
        self._frame_state: dict[str, object] = {}
        self._recent_states: list[tuple[float, dict[str, object]]] = []
        self._last_frame_time: float | None = None
        self._frame_schema_verified = False

        self.start_epoch, self.index, self.previous = start_epoch, 0, None
        self.matched = self.time_matches = self.bridges = self.missing_mlg = self.missing_trc = 0
        self.value_mismatches = self.date_mismatches = self.bootstrap_records = (
            self.prefix_records
        ) = 0
        self.examples: list[dict[str, str | float | None]] = []
        self.bootstrapping = True
        self.bootstrap_missing: set[str] = set()

    def _example(self, **example: str | float | None) -> None:
        if len(self.examples) < EXAMPLE_LIMIT:
            self.examples.append(example)

    def _date_valid(self, index: int, time: float) -> bool:
        if self.start_epoch is None:
            return True
        date, tol = self.columns["date"][index], max(0.00002, abs(time) * 2**-23)
        return math.isfinite(date) and math.floor(
            self.start_epoch + time - tol
        ) <= date <= math.floor(self.start_epoch + time + tol)

    def _bridge(self, index: int) -> bool:
        prev = self.previous
        return (
            prev is not None
            and _time_matches(self.times[index], self.times[prev] + bindings.MAX_GAP_SECONDS)
            and all(
                _same_value(self.columns[n][index], self.columns[n][prev]) for n in self.bindings
            )
            and self._date_valid(index, self.times[index])
        )

    def _advance_to_time(self, time: float, *, synchronization_prefix: bool) -> bool:
        while self.index < self.log.record_count and (
            self.times[self.index] < time and not _time_matches(self.times[self.index], time)
        ):
            if synchronization_prefix and self.time_matches == 0 and self.prefix_records == 0:
                self.prefix_records += 1
            elif self._bridge(self.index):
                self.bridges += 1
                self.previous = self.index
            else:
                self.missing_trc += 1
                self._example(kind="mlg_without_snapshot", elapsed=self.times[self.index])
            self.index += 1
        return self.index < self.log.record_count and _time_matches(self.times[self.index], time)

    def _expected_value(
        self,
        tracker: TelemetryStreamTracker,
        name: str,
        binding: bindings.FieldBinding,
    ) -> float | None:
        if binding.source_kind == "attribute":
            value = tracker.attribute_value(name)
            return float(value) if isinstance(value, (int, float)) else None
        if binding.source_kind == "watch":
            slot = name.removeprefix("watch:")
            raw = tracker.watch_raw.get(slot)
            cal = self._watch_cals.get(slot) if name in self.engineering_columns else None
        else:
            raw = tracker.raw.get(name)
            cal = self._cals.get(name) if name in self.engineering_columns else None
        if raw is None:
            return None
        return float(raw if cal is None else cal.apply(raw))

    def _record_value_mismatch(
        self, elapsed: float, field_name: str, actual: float, expected: float | None
    ) -> None:
        self.value_mismatches += 1
        self._example(
            kind="value_mismatch",
            elapsed=elapsed,
            field=field_name,
            actual=actual if math.isfinite(actual) else None,
            expected=expected if expected is not None and math.isfinite(expected) else None,
        )

    def _finish_row_verification(
        self,
        index: int,
        row_t: float,
        missing: set[str],
        prev_errors: int,
        *,
        schema_verified: bool,
    ) -> None:
        if not self._date_valid(index, row_t):
            self.date_mismatches += 1
            self._example(kind="date_mismatch", elapsed=row_t)
        if missing:
            self.bootstrap_records += 1
        self.bootstrap_missing = missing
        if not missing and schema_verified:
            self.bootstrapping = False
        if not missing and prev_errors == self.value_mismatches + self.date_mismatches:
            self.matched += 1
        self.previous = index

    def snapshot(
        self, tracker: TelemetryStreamTracker, time: float, *, synchronization_prefix: bool = False
    ) -> None:
        if self.canonical_layout:
            if tracker.schema_verified:
                self._frame_schema_verified = True
            return
        if not self._advance_to_time(time, synchronization_prefix=synchronization_prefix):
            self.missing_mlg += 1
            self._example(kind="snapshot_without_mlg", elapsed=time)
            return
        index = self.index
        self.time_matches += 1
        prev_errors = self.value_mismatches + self.date_mismatches
        missing: set[str] = set()
        for name, binding in self.bindings.items():
            expected, actual = (
                self._expected_value(tracker, name, binding),
                self.columns[name][index],
            )
            if self.bootstrapping and (
                (expected is None and math.isfinite(actual))
                or (name == "schema_verified" and not tracker.schema_verified and actual == 1)
            ):
                missing.add(name)
            elif not _same_value(actual, expected):
                self._record_value_mismatch(time, name, actual, expected)
        self._finish_row_verification(
            index, time, missing, prev_errors, schema_verified=tracker.schema_verified
        )
        self.index = index + 1

    def _compare_coalesced_state(
        self, index: int, state: Mapping[str, object]
    ) -> tuple[list[tuple[str, float, float | None]], set[str]]:
        mismatches: list[tuple[str, float, float | None]] = []
        missing: set[str] = set()
        for source, binding in self.bindings.items():
            actual = self.columns[source][index]
            expected = self._coalesced_expected(source, binding, state)
            if self.bootstrapping and expected is None and math.isfinite(actual):
                missing.add(source)
            elif not _same_value(actual, expected, approx=source in _APPROX_CHANNELS):
                mismatches.append((source, actual, expected))
        return mismatches, missing

    def _coalesced_expected(
        self,
        source: str,
        binding: bindings.FieldBinding,
        state: Mapping[str, object],
    ) -> float | None:
        raw_expected = state.get(self._state_key_by_source[source])
        if raw_expected is None or not isinstance(raw_expected, (int, float, bool)):
            return None
        expected = (
            float(int(raw_expected)) if isinstance(raw_expected, bool) else float(raw_expected)
        )
        if (
            source not in self.engineering_columns
            and binding.source_kind == "raw"
            and (cal := self._cals.get(source)) is not None
            and cal.factor != 0.0
        ):
            return (expected - cal.offset) / cal.factor
        return expected

    def _resolve_coalesced_mismatches(
        self, index: int, row_t: float
    ) -> tuple[list[tuple[str, float, float | None]], set[str]]:
        mismatches, missing = self._compare_coalesced_state(index, self._frame_state)
        if not mismatches:
            return mismatches, missing
        bin_tol = _f32_time_tol(row_t) * 1.5
        for cand_t, cand_state in reversed(self._recent_states):
            if abs(cand_t - row_t) <= bin_tol:
                cand_mismatches, cand_missing = self._compare_coalesced_state(index, cand_state)
                if not cand_mismatches:
                    return cand_mismatches, cand_missing
        return mismatches, missing

    def _verify_coalesced_row(self, index: int) -> None:
        row_t = self.times[index]
        if self._bridge(index):
            self.bridges += 1
            self.previous = index
            return
        tol = max(0.00002, _f32_time_tol(row_t))
        if self._last_frame_time is None or abs(self._last_frame_time - row_t) > tol * 2.0:
            self.missing_trc += 1
            self._example(kind="mlg_without_snapshot", elapsed=row_t)
            return
        self.time_matches += 1
        prev_errors = self.value_mismatches + self.date_mismatches
        mismatches, missing = self._resolve_coalesced_mismatches(index, row_t)
        for field_name, actual, expected in mismatches:
            self._record_value_mismatch(row_t, field_name, actual, expected)
        self._finish_row_verification(
            index, row_t, missing, prev_errors, schema_verified=self._frame_schema_verified
        )

    def _apply_decoded_frame(
        self,
        decoded: Mapping[str, Any],
        time: float,
        expected_identity: tuple[int, int],
    ) -> None:
        for key, value in decoded.items():
            if value is None and key in _HOLD_LAST_ON_NONE_KEYS:
                continue
            self._frame_state[key] = value
        pv = self._frame_state.get("protocol_version")
        crc = self._frame_state.get("schema_crc16")
        if (
            isinstance(pv, (int, float))
            and isinstance(crc, (int, float))
            and (int(pv), int(crc)) == expected_identity
        ):
            self._frame_schema_verified = True
        self._recent_states.append((time, dict(self._frame_state)))
        cutoff = time - _RECENT_WINDOW_SECONDS
        while len(self._recent_states) > 1 and self._recent_states[0][0] < cutoff:
            self._recent_states.pop(0)

    def observe_frame(
        self,
        can_id: int,
        data: bytes,
        time: float,
        tracker: TelemetryStreamTracker,
    ) -> None:
        """Ingest one Rx CAN frame for frame-coalesced canonical studio MLG pairing."""
        if not self.canonical_layout or self._frame_decoder is None:
            return
        while self.index < self.log.record_count:
            row_t = self.times[self.index]
            if row_t + _f32_time_tol(row_t) < time:
                self._verify_coalesced_row(self.index)
                self.index += 1
            else:
                break
        if can_id == self._can_id + can_telemetry_schema.WATCH_FRAME_OFFSET:
            decoded: Mapping[str, Any] = (
                {}
                if self._watch_session is None
                else _decode_watch_frame(data, self._watch_session, self._watch_cals)
            )
        else:
            decoded = self._frame_decoder.decode_frame(can_id, data, time)
        if decoded:
            self._apply_decoded_frame(decoded, time, tracker.decoder.expected_identity)
        self._last_frame_time = time

    def finalize(self) -> None:
        """Verify trailing coalesced MLG rows aligned to the final TRC frame."""
        if not self.canonical_layout or self._last_frame_time is None:
            return
        while self.index < self.log.record_count:
            row_t = self.times[self.index]
            if row_t <= self._last_frame_time + _f32_time_tol(row_t):
                self._verify_coalesced_row(self.index)
                self.index += 1
            else:
                break

    def result(self) -> dict[str, Any]:
        self.missing_trc += self.log.record_count - self.index
        failed = any(
            (self.missing_mlg, self.missing_trc, self.value_mismatches, self.date_mismatches)
        )
        status = (
            "FAIL"
            if failed
            else (
                "PASS"
                if self.matched and self.start_epoch is not None and not self.bootstrap_missing
                else "INCOMPLETE"
            )
        )
        clock = (
            "TRC offset / 1000 = MLG Elapsed (frame-coalesced); no fitted offset"
            if self.canonical_layout
            else "TRC offset / 1000 = MLG Elapsed; no fitted offset"
        )
        return {
            "status": status,
            "clock": clock,
            "mlg_format": "canonical" if self.canonical_layout else "legacy",
            "schema_verified_source": (
                "column" if self.has_schema_verified else "derived_from_identity"
            ),
            "absolute_clock_available": self.start_epoch is not None,
            "records": self.log.record_count,
            "compared_channels": sorted(self.bindings),
            "matched_snapshots": self.matched,
            "time_matches": self.time_matches,
            "bridge_records": self.bridges,
            "synchronization_prefix_records": self.prefix_records,
            "bootstrap_records": self.bootstrap_records,
            "bootstrap_missing_channels": sorted(self.bootstrap_missing),
            "snapshots_without_mlg": self.missing_mlg,
            "mlg_without_snapshot": self.missing_trc,
            "value_mismatches": self.value_mismatches,
            "date_mismatches": self.date_mismatches,
            "examples": self.examples,
        }


__all__ = ["EXAMPLE_LIMIT", "Pairing", "_f32", "_same_value", "_time_matches"]
