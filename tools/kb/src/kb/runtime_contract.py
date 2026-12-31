"""Minimal runtime ``kb/`` binding contract and fleet growth budget accounting.

Defines the exact subset of ``kb/`` entity records (``fn``, ``ram``, ``tbl``,
``hook``, ``const``, ``reg``, ``did``) and ``kb/feature/runtime.toml`` metadata
(``free_rom_windows``, ``free_ram_windows``, ``hcan1_mailbox_table``, archetype
axes) required to bind a qualified ECM layout for patching without importing a
full 2,000-function census.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from kb import repo, vocab

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from pathlib import Path

RUNTIME_ENTITY_KINDS: tuple[str, ...] = ("fn", "ram", "tbl", "hook", "const", "reg", "did")

REQUIRED_RUNTIME_METADATA_KEYS: tuple[str, ...] = (
    "mcu",
    "cvtc_model",
    "ignition_coordinator",
    "interp_model",
    "telemetry_completion",
    "sh7059_ram_test_audited",
    "rom_size",
    "header_anchor_addr",
    "free_rom_windows",
    "free_ram_windows",
    "hcan1_mailbox_table",
)

# Canonical donor archetypes defining minimal required binding sets.
ARCHETYPE_DONOR_BY_AXES: Mapping[tuple[str, str], str] = {
    ("single_exhaust", "dual_octane"): "7mfk",
    ("dual_cvtc", "dual_octane"): "jk00c",
    ("vvel_intake", "vq37_gated_no_state"): "jk78c",
    ("vvel_intake", "vq37_gated_state"): "1nd",
    ("vvel_intake", "vq37_fused_state"): "1ek7a",
}

# Verified cascade donor root for every ECM layout in the 34-layout fleet.
ARCHETYPE_DONOR_BY_LAYOUT: Mapping[str, str] = {
    # 7 existing donor layouts
    "7mfk": "7mfk",
    "jk00c": "jk00c",
    "jk00d": "jk00c",
    "jk78c": "jk78c",
    "1nd": "1nd",
    "1me3b": "1me3b",
    "1ek7a": "1ek7a",
    # SH7059 fused VQ37VHR (1ek7a / 1me3b families)
    "1pn5a": "1ek7a",
    "3wj0c": "1ek7a",
    "6wa0b": "1ek7a",
    "6ga0b": "1ek7a",
    "6gc0b": "1ek7a",
    "6ge0c": "1ek7a",
    "6gg0c": "1ek7a",
    "ey00e": "1ek7a",
    "jl26b": "1ek7a",
    "1my2a": "1ek7a",
    "1bu4a": "1me3b",
    "1mh2a": "1me3b",
    "1ww3b": "1me3b",
    "1nk6a": "1me3b",
    # SH7058 VQ35HR dual_cvtc (jk00c family)
    "1nb0a": "jk00c",
    "1ba0a": "jk00c",
    "1bf0a": "jk00c",
    "1ca4a": "jk00c",
    "1cj1b": "jk00c",
    "1cj0c": "jk00c",
    # SH7058 VQ25HR single_exhaust (7mfk / facelift SH705828N)
    "jl20a": "7mfk",
    "1nh0c": "7mfk",
    "1nf2d": "7mfk",
    "1nh0d": "7mfk",
    "1mb6a": "7mfk",
    # SH7058 VQ37VHR tight (jk78c family)
    "jk75c": "jk78c",
    "jk71b": "jk78c",
}

DEFERRED_ECM_LAYOUTS: Mapping[str, str] = {
    "6gg0c": "unqualified_1ux0e_image",
}

_MINIMAL_FEATURES_DEFAULT: tuple[str, ...] = ("map_switching", "can_telemetry")
# Canonical 7mfk stores map families and hooks in its static layout manifests
# rather than repeating them in kb/feature/{map_switching,can_telemetry}.toml.
# Mirror single_exhaust requirements from jk00c (excluding dual-CVTC-only keys)
# so 7mfk-family contract audits and fleet growth reflect all mandatory bindings.
_SINGLE_EXHAUST_EXCLUDED_KEYS: Mapping[str, frozenset[str]] = {
    "family": frozenset({"intake_cvtc_target"}),
    "hook": frozenset({"exhaust_cvtc_target_lookup"}),
}
_TWO_POOL_SINGLE_EXHAUST_LAYOUTS: frozenset[str] = frozenset({"1nh0c", "1mb6a"})
_TAIL_CHAIN_EXCLUDED_REFS: frozenset[str] = frozenset({"hcan1_mb28_diag_tx_owner_state_byte/ram"})
_TAIL_CHAIN_NON_DUAL_CVTC_EXCLUDED_REFS: frozenset[str] = frozenset({"stock_isr_helper/fn"})


@dataclass(frozen=True)
class RuntimeBindingRequirement:
    """One required ``kb/`` meaning binding for a layout runtime feature."""

    feature: str
    section: str  # "family" | "hook" | "symbol" | "role"
    key: str
    meaning_ref: str  # "<name>/<kind>"

    @property
    def name(self) -> str:
        return self.meaning_ref.rsplit("/", 1)[0]

    @property
    def kind(self) -> str:
        return self.meaning_ref.rsplit("/", 1)[1]


@dataclass(frozen=True)
class RuntimeContractSpec:
    """Minimal ``kb/`` binding contract for one archetype donor and feature subset."""

    donor_layout: str
    features: tuple[str, ...]
    requirements: tuple[RuntimeBindingRequirement, ...]
    metadata_keys: tuple[str, ...] = REQUIRED_RUNTIME_METADATA_KEYS

    @property
    def unique_meanings(self) -> frozenset[str]:
        return frozenset(req.meaning_ref for req in self.requirements)

    def counts_by_kind(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for ref in sorted(self.unique_meanings):
            kind = ref.rsplit("/", 1)[1]
            counts[kind] = counts.get(kind, 0) + 1
        return counts


@dataclass(frozen=True)
class RuntimeContractAudit:
    """Read-only audit of one layout against its minimal runtime ``kb/`` contract."""

    layout_id: str
    donor_layout: str
    features: tuple[str, ...]
    has_runtime_metadata: bool
    missing_metadata_keys: tuple[str, ...]
    required_count: int
    bound_meanings: tuple[str, ...]
    missing_meanings: tuple[str, ...]
    missing_by_kind: Mapping[str, int]

    @property
    def complete(self) -> bool:
        return (
            self.has_runtime_metadata
            and not self.missing_metadata_keys
            and not self.missing_meanings
        )


@dataclass(frozen=True)
class FleetGrowthEstimate:
    """Projected ``kb/`` symbol growth across all remaining qualified ECM layouts."""

    existing_total_symbols: int
    donor_layouts: tuple[str, ...]
    remaining_qualified_layouts: tuple[str, ...]
    deferred_layouts: Mapping[str, str]
    new_runtime_bindings_needed: int
    full_census_functions_avoided: int
    per_layout_missing: Mapping[str, int]

    @property
    def growth_percent(self) -> float:
        if self.existing_total_symbols <= 0:
            return 0.0
        return (self.new_runtime_bindings_needed / self.existing_total_symbols) * 100.0


def _load_feature_targets(feature_slug: str, root: Path) -> dict[str, dict[str, Any]]:
    path = root / "kb" / "feature" / f"{feature_slug}.toml"
    if not path.is_file():
        return {}
    doc = tomllib.loads(path.read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for entry in doc.get("target") or ():
        lid = str(entry.get("layout") or "").strip()
        if lid:
            out[lid] = entry
    return out


def _is_meaning_ref(value: object) -> bool:
    if not isinstance(value, str) or "/" not in value:
        return False
    name, kind = value.rsplit("/", 1)
    return bool(name) and kind in vocab.MEANING_KINDS


def _collect_target_requirements(
    feat: str,
    target: Mapping[str, Any],
    seen: set[tuple[str, str, str, str]],
    reqs: list[RuntimeBindingRequirement],
    *,
    excluded_keys: Mapping[str, frozenset[str]] | None = None,
) -> None:
    excl = excluded_keys or {}

    def _add(section: str, key: str, ref: object) -> None:
        if key in excl.get(section, ()):
            return
        if not _is_meaning_ref(ref):
            return
        item = (feat, section, str(key), str(ref))
        if item not in seen:
            seen.add(item)
            reqs.append(RuntimeBindingRequirement(*item))

    for section, table_key in (("family", "families"), ("symbol", "symbols")):
        for key, ref in sorted((target.get(table_key) or {}).items()):
            _add(section, key, ref)
    for key, raw_role in sorted((target.get("roles") or {}).items()):
        ref = raw_role.get("symbol") if isinstance(raw_role, dict) else raw_role
        _add("role", key, ref)
    for key, hook_tbl in sorted((target.get("hooks") or {}).items()):
        if isinstance(hook_tbl, dict):
            _add("hook", key, hook_tbl.get("hook"))


def _collect_telemetry_sources(
    root: Path,
    seen: set[tuple[str, str, str, str]],
    reqs: list[RuntimeBindingRequirement],
) -> None:
    field_dir = root / "kb" / "field"
    if not field_dir.is_dir():
        return
    for fpath in sorted(field_dir.glob("*.toml")):
        src = tomllib.loads(fpath.read_text(encoding="utf-8")).get("source")
        if _is_meaning_ref(src):
            item = ("can_telemetry", "telemetry_source", fpath.stem, str(src))
            if item not in seen:
                seen.add(item)
                reqs.append(RuntimeBindingRequirement(*item))


def extract_donor_runtime_contract(
    donor_layout: str,
    *,
    root: Path = repo.ROOT,
    features: Iterable[str] = _MINIMAL_FEATURES_DEFAULT,
    include_telemetry_sources: bool = False,
) -> RuntimeContractSpec:
    """Extract the exact minimal ``kb/`` meaning set required to bind ``donor_layout``."""
    feat_tuple = tuple(features)
    reqs: list[RuntimeBindingRequirement] = []
    seen: set[tuple[str, str, str, str]] = set()
    for feat in feat_tuple:
        targets = _load_feature_targets(feat, root)
        target = targets.get(donor_layout)
        if target is None:
            continue
        _collect_target_requirements(feat, target, seen, reqs)
        if donor_layout == "7mfk" and feat in ("map_switching", "can_telemetry"):
            jk00c_target = targets.get("jk00c")
            if jk00c_target is not None:
                _collect_target_requirements(
                    feat,
                    jk00c_target,
                    seen,
                    reqs,
                    excluded_keys=_SINGLE_EXHAUST_EXCLUDED_KEYS,
                )
        if feat == "can_telemetry" and include_telemetry_sources:
            _collect_telemetry_sources(root, seen, reqs)
    return RuntimeContractSpec(
        donor_layout=donor_layout,
        features=feat_tuple,
        requirements=tuple(reqs),
    )


def _bound_layouts_for_meaning(meaning_ref: str, root: Path) -> set[str]:
    name, kind = meaning_ref.rsplit("/", 1)
    path = root / "kb" / kind / f"{name}.toml"
    if not path.is_file():
        return set()
    doc = tomllib.loads(path.read_text(encoding="utf-8"))
    out: set[str] = set()
    for sym in doc.get("symbol") or ():
        lid = sym.get("layout")
        if isinstance(lid, str) and lid:
            out.add(lid)
    for st in doc.get("status") or ():
        lid = st.get("layout")
        if isinstance(lid, str) and lid and st.get("status") == "absent":
            out.add(lid)
    return out


def _is_requirement_exempt_for_layout(
    layout_id: str,
    ref: str,
    rt_entry: Mapping[str, Any] | None,
    ct_entry: Mapping[str, Any] | None,
) -> bool:
    if rt_entry is None:
        return False
    if rt_entry.get("telemetry_completion") == "tail_chain":
        if ref in _TAIL_CHAIN_EXCLUDED_REFS:
            return True
        if (
            rt_entry.get("cvtc_model") != "dual_cvtc"
            and ref in _TAIL_CHAIN_NON_DUAL_CVTC_EXCLUDED_REFS
        ):
            return True
    if ref == "ignition_lookup_4e1c0_b/hook" and layout_id in _TWO_POOL_SINGLE_EXHAUST_LAYOUTS:
        return True
    if ref == "mailbox_record_address/tbl":
        hcan = rt_entry.get("hcan1_mailbox_table") or {}
        if (
            hcan.get("off_table_mb31_available") is True
            and ct_entry is not None
            and ct_entry.get("mailbox_index") == 31
            and "mailbox_record_address" not in (ct_entry.get("symbols") or {})
        ):
            return True
    return False


def _is_meaning_bound_for_layout(
    layout_id: str,
    ref: str,
    ct_entry: Mapping[str, Any] | None,
    root: Path,
) -> bool:
    if layout_id in _bound_layouts_for_meaning(ref, root):
        return True
    if ref == "mailbox_data/reg" and ct_entry is not None:
        role = (ct_entry.get("roles") or {}).get("mailbox_data")
        alt_ref = (
            role.get("symbol")
            if isinstance(role, dict)
            else (ct_entry.get("symbols") or {}).get("mailbox_data")
        )
        if (
            isinstance(alt_ref, str)
            and alt_ref.startswith("hcan1_mb")
            and alt_ref.endswith("_data/reg")
            and layout_id in _bound_layouts_for_meaning(alt_ref, root)
        ):
            return True
    return False


def audit_layout_runtime_contract(
    layout_id: str,
    *,
    donor_layout: str | None = None,
    root: Path = repo.ROOT,
    features: Iterable[str] = _MINIMAL_FEATURES_DEFAULT,
    include_telemetry_sources: bool = False,
) -> RuntimeContractAudit:
    """Audit ``layout_id`` offline against the minimal runtime ``kb/`` contract."""
    resolved_donor = donor_layout or ARCHETYPE_DONOR_BY_LAYOUT.get(layout_id)
    if resolved_donor is None:
        raise ValueError(f"no archetype donor registered for layout {layout_id!r}")

    spec = extract_donor_runtime_contract(
        resolved_donor,
        root=root,
        features=features,
        include_telemetry_sources=include_telemetry_sources,
    )
    runtime_targets = _load_feature_targets("runtime", root)
    rt_entry = runtime_targets.get(layout_id)
    has_rt = rt_entry is not None
    missing_meta_list = [
        key for key in REQUIRED_RUNTIME_METADATA_KEYS if rt_entry is None or key not in rt_entry
    ]
    feature_targets = {feat: _load_feature_targets(feat, root) for feat in spec.features}
    if rt_entry is not None:
        missing_meta_list.extend(
            f"feature:{feat}" for feat in spec.features if layout_id not in feature_targets[feat]
        )
    ct_entry = feature_targets.get("can_telemetry", {}).get(layout_id)

    bound: list[str] = []
    missing: list[str] = []
    missing_by_kind: dict[str, int] = {}
    effective_required = 0
    for ref in sorted(spec.unique_meanings):
        if _is_requirement_exempt_for_layout(layout_id, ref, rt_entry, ct_entry):
            continue
        effective_required += 1
        if _is_meaning_bound_for_layout(layout_id, ref, ct_entry, root):
            bound.append(ref)
        else:
            missing.append(ref)
            kind = ref.rsplit("/", 1)[1]
            missing_by_kind[kind] = missing_by_kind.get(kind, 0) + 1

    return RuntimeContractAudit(
        layout_id=layout_id,
        donor_layout=resolved_donor,
        features=spec.features,
        has_runtime_metadata=has_rt,
        missing_metadata_keys=tuple(missing_meta_list),
        required_count=effective_required,
        bound_meanings=tuple(bound),
        missing_meanings=tuple(missing),
        missing_by_kind=missing_by_kind,
    )


def _count_existing_kb_symbols(root: Path) -> int:
    total = 0
    for kind in vocab.MEANING_KINDS:
        kdir = root / "kb" / kind
        if not kdir.is_dir():
            continue
        for path in kdir.glob("*.toml"):
            doc = tomllib.loads(path.read_text(encoding="utf-8"))
            total += len(doc.get("symbol") or ())
    return total


def _count_l0_functions(layout_id: str, root: Path) -> int:
    funcs = root / repo.L0 / layout_id / "funcs.csv"
    if not funcs.is_file():
        return 0
    # Subtract 1 for CSV header.
    return max(0, sum(1 for _ in funcs.open("r", encoding="utf-8")) - 1)


def estimate_fleet_growth(
    *,
    root: Path = repo.ROOT,
    features: Iterable[str] = _MINIMAL_FEATURES_DEFAULT,
) -> FleetGrowthEstimate:
    """Measure minimal runtime ``kb/`` growth across all remaining qualified ECM layouts."""
    runtime_targets = _load_feature_targets("runtime", root)
    donor_layouts = tuple(sorted(runtime_targets))
    all_ecm = sorted(lay.id for lay in repo.layouts(root).values() if lay.module != "tcm")
    remaining = tuple(
        lid for lid in all_ecm if lid not in runtime_targets and lid not in DEFERRED_ECM_LAYOUTS
    )

    # Cache unique meanings per donor to avoid repeated TOML scans.
    donor_specs: dict[str, RuntimeContractSpec] = {}
    bound_cache: dict[str, set[str]] = {}
    per_layout_missing: dict[str, int] = {}
    total_missing = 0
    avoided_funcs = 0

    for lid in remaining:
        donor = ARCHETYPE_DONOR_BY_LAYOUT[lid]
        if donor not in donor_specs:
            donor_specs[donor] = extract_donor_runtime_contract(donor, root=root, features=features)
        spec = donor_specs[donor]
        missing_count = 0
        for ref in spec.unique_meanings:
            if ref not in bound_cache:
                bound_cache[ref] = _bound_layouts_for_meaning(ref, root)
            if lid not in bound_cache[ref]:
                missing_count += 1
        per_layout_missing[lid] = missing_count
        total_missing += missing_count
        avoided_funcs += _count_l0_functions(lid, root)

    return FleetGrowthEstimate(
        existing_total_symbols=_count_existing_kb_symbols(root),
        donor_layouts=donor_layouts,
        remaining_qualified_layouts=remaining,
        deferred_layouts=dict(DEFERRED_ECM_LAYOUTS),
        new_runtime_bindings_needed=total_missing,
        full_census_functions_avoided=avoided_funcs,
        per_layout_missing=per_layout_missing,
    )


__all__ = [
    "ARCHETYPE_DONOR_BY_AXES",
    "ARCHETYPE_DONOR_BY_LAYOUT",
    "DEFERRED_ECM_LAYOUTS",
    "REQUIRED_RUNTIME_METADATA_KEYS",
    "RUNTIME_ENTITY_KINDS",
    "FleetGrowthEstimate",
    "RuntimeBindingRequirement",
    "RuntimeContractAudit",
    "RuntimeContractSpec",
    "audit_layout_runtime_contract",
    "estimate_fleet_growth",
    "extract_donor_runtime_contract",
]
