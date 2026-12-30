"""Layer-0 Feature Graph, automatic ``NEXT_<HOOK>`` chaining, and cross-feature decoupling.

Validates arbitrary feature subsets against layout capabilities and feature
dependencies, chains shared hook points automatically via ``NEXT_<HOOK>``,
binds MSCF adapter target interpolators directly to ``lt_*`` (when
``live_tuning`` is enabled) or stock otherwise, and produces the sibling-feature
address/flag table (``0 = absent``) consumed by ``can-telemetry-ecu-control.s``,
``launch_control``, and ``rotational_idle``.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/feature_graph.py``. Contains
zero imports from ``tools.*``, ``romcore``, ``patches``, ``kb``, or third-party
packages.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from .errors import FeatureGraphError
from .vqbh import FEATURE_BIT_BY_ID, FEATURE_ORDER

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

# Shared hook points chained bottom-to-top in FEATURE_ORDER via NEXT_<HOOK>.
CHAIN_HOOK_POINTS: tuple[str, ...] = (
    "startup_initializer",
    "periodic_10ms",
    "selector_host",
    "feedback_serializer",
    "ignition_command",
    "tach_180",
    "tach_1f9",
)

NEXT_HOOK_SYMBOL_BY_POINT: Mapping[str, str] = MappingProxyType(
    {point: f"NEXT_{point.upper()}" for point in CHAIN_HOOK_POINTS}
)

# Canonical MSCF adapter target-interpolator symbols bound to lt_* when
# live_tuning is active or stock interpolators otherwise (eliminating
# post-patching of MSCF literal pools).
MSCF_ADAPTER_TARGET_SYMBOLS: tuple[str, ...] = (
    "MS_OVERRUN_TARGET_INTERP",
    "MS_FULL_DFCO_TARGET_INTERP",
    "MS_IGNITION_TARGET_INTERP",
    "MS_FUEL_COMP_TARGET_INTERP",
    "MS_CVTC_TARGET_INTERP",
    "MS_SECONDARY_CVTC_TARGET_INTERP",
    "MS_IDLE_IGNITION_TARGET_INTERP",
    "MS_IDLE_POOL_2_TARGET_INTERP",
    "MS_IGNITION_STATE_TARGET_INTERP",
)

__all__ = [
    "CHAIN_HOOK_POINTS",
    "FEATURE_BIT_BY_ID",
    "FEATURE_ORDER",
    "MSCF_ADAPTER_TARGET_SYMBOLS",
    "NEXT_HOOK_SYMBOL_BY_POINT",
    "ChainHookNode",
    "FeatureCapability",
    "ResolvedHookChain",
    "SiblingFeatureTable",
    "bind_mscf_adapter_targets",
    "build_sibling_feature_table",
    "resolve_feature_subset",
    "resolve_hook_chains",
]


@dataclass(frozen=True)
class FeatureCapability:
    """Per-layout availability and prerequisite contract for one feature."""

    feature_id: str
    supported: bool
    requires: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.feature_id not in FEATURE_ORDER:
            raise FeatureGraphError(f"unknown feature {self.feature_id!r}")
        for req in self.requires:
            if req not in FEATURE_ORDER:
                raise FeatureGraphError(
                    f"feature {self.feature_id!r} requires unknown feature {req!r}"
                )
            if req == self.feature_id:
                raise FeatureGraphError(f"feature {self.feature_id!r} cannot require itself")


@dataclass(frozen=True)
class ChainHookNode:
    """One feature's participation in a shared chain hook point."""

    hook_point: str
    feature_id: str
    entry_addr: int
    next_symbol: str = ""
    extra_hook_addresses: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if self.hook_point not in NEXT_HOOK_SYMBOL_BY_POINT:
            raise FeatureGraphError(f"unsupported chain hook point {self.hook_point!r}")
        if self.feature_id not in FEATURE_ORDER:
            raise FeatureGraphError(f"unknown feature {self.feature_id!r}")
        if type(self.entry_addr) is not int or self.entry_addr <= 0:
            raise FeatureGraphError(
                f"hook {self.hook_point!r} ({self.feature_id}): invalid entry {self.entry_addr!r}"
            )


@dataclass(frozen=True)
class ResolvedHookChain:
    """Resolved chain for one shared hook point.

    ``hook_addresses`` receives ``top_entry`` (4-byte big-endian word). Each
    participating feature receives its own ``NEXT_<HOOK>`` symbol binding
    pointing to the next lower active feature's entry (or ``stock_target`` for
    the bottom-most active feature).
    """

    hook_point: str
    hook_addresses: tuple[int, ...]
    stock_target: int
    top_entry: int
    active_features: tuple[str, ...]
    next_by_feature: Mapping[str, int]
    next_symbol_by_feature: Mapping[str, str]


@dataclass(frozen=True)
class SiblingFeatureTable:
    """Cross-feature address/flag table (``0 = absent``) for decoupled assembly."""

    active_features: frozenset[str]
    flags: Mapping[str, int]
    addresses: Mapping[str, int]

    def merged_symbols(self) -> dict[str, int]:
        out = dict(self.flags)
        out.update(self.addresses)
        return out


def _normalize_requested_features(requested: Sequence[str]) -> list[str]:
    if not requested:
        raise FeatureGraphError("at least one feature must be selected")
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in requested:
        fid = str(raw).strip().lower()
        if fid not in FEATURE_ORDER:
            raise FeatureGraphError(
                f"unknown feature {raw!r}; supported features: {', '.join(FEATURE_ORDER)}"
            )
        if fid not in seen:
            seen.add(fid)
            cleaned.append(fid)
    return cleaned


def _expand_feature_requires(
    initial: list[str],
    capabilities: Mapping[str, FeatureCapability],
) -> set[str]:
    selected = set(initial)
    queue = list(initial)
    while queue:
        cur = queue.pop()
        cap = capabilities.get(cur)
        if cap is None or not cap.supported:
            raise FeatureGraphError(f"feature {cur!r} is not supported on this layout")
        for req in cap.requires:
            if req not in selected:
                selected.add(req)
                queue.append(req)
    return selected


def resolve_feature_subset(
    requested: Sequence[str],
    capabilities: Mapping[str, FeatureCapability],
    *,
    auto_include_requires: bool = False,
) -> tuple[str, ...]:
    """Validate and topologically order ``requested`` features against ``capabilities``."""
    cleaned = _normalize_requested_features(requested)
    selected = (
        _expand_feature_requires(cleaned, capabilities) if auto_include_requires else set(cleaned)
    )
    for fid in sorted(selected):
        cap = capabilities.get(fid)
        if cap is None or not cap.supported:
            raise FeatureGraphError(f"feature {fid!r} is not supported on this layout")
        missing = [req for req in cap.requires if req not in selected]
        if missing:
            raise FeatureGraphError(f"feature {fid!r} requires {', '.join(missing)} on this layout")
    return tuple(fid for fid in FEATURE_ORDER if fid in selected)


def _resolve_single_chain(
    point: str,
    nodes: list[ChainHookNode],
    *,
    hook_addresses: tuple[int, ...],
    stock_target: int,
    rank: Mapping[str, int],
) -> ResolvedHookChain:
    seen_f: set[str] = set()
    for node in nodes:
        if node.feature_id in seen_f:
            raise FeatureGraphError(
                f"duplicate hook chain participant {node.feature_id!r} for {point!r}"
            )
        seen_f.add(node.feature_id)

    ordered = sorted(nodes, key=lambda n: rank[n.feature_id])
    next_by_feature: dict[str, int] = {}
    next_sym_by_feature: dict[str, str] = {}
    extra_addrs: list[int] = list(hook_addresses)
    prev_entry = stock_target
    default_sym = NEXT_HOOK_SYMBOL_BY_POINT[point]
    for node in ordered:
        next_by_feature[node.feature_id] = prev_entry
        next_sym_by_feature[node.feature_id] = node.next_symbol or default_sym
        for addr in node.extra_hook_addresses:
            if addr not in extra_addrs:
                extra_addrs.append(addr)
        prev_entry = node.entry_addr

    return ResolvedHookChain(
        hook_point=point,
        hook_addresses=tuple(extra_addrs),
        stock_target=stock_target,
        top_entry=ordered[-1].entry_addr,
        active_features=tuple(node.feature_id for node in ordered),
        next_by_feature=MappingProxyType(next_by_feature),
        next_symbol_by_feature=MappingProxyType(next_sym_by_feature),
    )


def resolve_hook_chains(
    active_features: Sequence[str],
    *,
    hook_addresses_by_point: Mapping[str, tuple[int, ...]],
    stock_target_by_point: Mapping[str, int],
    participants: Sequence[ChainHookNode],
) -> Mapping[str, ResolvedHookChain]:
    """Resolve ``NEXT_<HOOK>`` bindings and top-of-chain hook targets automatically.

    Features chain in canonical ``FEATURE_ORDER`` from bottom (lowest index,
    calling stock) to top (highest index, installed at the ROM hook address).
    """
    active_set = frozenset(active_features)
    rank = {fid: idx for idx, fid in enumerate(FEATURE_ORDER)}
    by_point: dict[str, list[ChainHookNode]] = {}
    for node in participants:
        if node.feature_id in active_set:
            by_point.setdefault(node.hook_point, []).append(node)

    resolved: dict[str, ResolvedHookChain] = {}
    for point in CHAIN_HOOK_POINTS:
        nodes = by_point.get(point, [])
        if not nodes:
            continue
        if point not in hook_addresses_by_point or point not in stock_target_by_point:
            raise FeatureGraphError(
                f"chain hook point {point!r} is missing hook address or stock target"
            )
        resolved[point] = _resolve_single_chain(
            point,
            nodes,
            hook_addresses=hook_addresses_by_point[point],
            stock_target=stock_target_by_point[point],
            rank=rank,
        )
    return MappingProxyType(resolved)


def bind_mscf_adapter_targets(
    stock_targets: Mapping[str, int],
    *,
    live_tuning_enabled: bool,
    live_tuning_targets: Mapping[str, int] = MappingProxyType({}),
) -> dict[str, int]:
    """Bind MSCF adapter target interpolator symbols directly to ``lt_*`` or stock.

    Eliminates post-patching of MSCF literal pools by ``live_tuning``: when
    ``live_tuning_enabled`` is True, any target interpolator with an entry in
    ``live_tuning_targets`` resolves directly to the ``lt_*`` hook entry during
    template relocation; otherwise it resolves to the stock interpolator.
    """
    bound: dict[str, int] = {}
    for sym_name, stock_addr in stock_targets.items():
        if live_tuning_enabled and sym_name in live_tuning_targets:
            target = live_tuning_targets[sym_name]
            if type(target) is not int or target <= 0:
                raise FeatureGraphError(f"invalid live_tuning target for {sym_name!r}: {target!r}")
            bound[sym_name] = target
        else:
            bound[sym_name] = stock_addr
    return bound


def build_sibling_feature_table(  # noqa: PLR0913
    active_features: Sequence[str],
    *,
    ms_symbols: Mapping[str, int] = MappingProxyType({}),
    lc_symbols: Mapping[str, int] = MappingProxyType({}),
    can_symbols: Mapping[str, int] = MappingProxyType({}),
    ri_symbols: Mapping[str, int] = MappingProxyType({}),
    lt_symbols: Mapping[str, int] = MappingProxyType({}),
) -> SiblingFeatureTable:
    """Build the ``0 = absent`` sibling-feature address and flag table.

    Used by ``can-telemetry-ecu-control.s``, ``launch_control``, and
    ``rotational_idle`` so every cross-feature reference resolves to ``0``
    whenever the sibling feature is omitted from the build.
    """
    active = frozenset(active_features)
    has_ms = "map_switching" in active
    has_lc = "launch_control" in active
    has_ct = "can_telemetry" in active
    has_ri = "rotational_idle" in active
    has_lt = "live_tuning" in active

    flags = {
        "SIBLING_HAS_MAP_SWITCHING": 1 if has_ms else 0,
        "SIBLING_HAS_LAUNCH_CONTROL": 1 if has_lc else 0,
        "SIBLING_HAS_CAN_TELEMETRY": 1 if has_ct else 0,
        "SIBLING_HAS_ROTATIONAL_IDLE": 1 if has_ri else 0,
        "SIBLING_HAS_LIVE_TUNING": 1 if has_lt else 0,
    }

    def _pick(mapping: Mapping[str, int], key: str, *, present: bool) -> int:
        if not present:
            return 0
        return int(mapping.get(key, 0))

    addresses: dict[str, int] = {
        # Map Switching sibling addresses (0 = absent)
        "SIBLING_MS_SELECTOR_STATE": _pick(ms_symbols, "MS_SELECTOR_STATE", present=has_ms),
        "SIBLING_MS_LIMITER_COMMIT": _pick(ms_symbols, "MS_LIMITER_COMMIT_ORG", present=has_ms),
        "SIBLING_CF_ROM_BASE": _pick(ms_symbols, "CF_ROM_BASE", present=has_ms),
        "SIBLING_CF_RAM_BASE": _pick(ms_symbols, "CF_RAM_BASE", present=has_ms),
        "SIBLING_CF_VALIDATE": _pick(ms_symbols, "CF_VALIDATE_CFG", present=has_ms),
        "SIBLING_CF_ACCEL": _pick(ms_symbols, "CF_ACCEL_PRESSED", present=has_ms),
        "SIBLING_CF_STAT": _pick(ms_symbols, "CF_STATIONARY_LIVE", present=has_ms),
        # Launch Control sibling addresses (0 = absent)
        "SIBLING_LC_CFG": _pick(lc_symbols, "LC_CFG_ADDR", present=has_lc),
        "SIBLING_LC_VALIDATOR": _pick(lc_symbols, "LC_VALIDATOR_ORG", present=has_lc),
        "SIBLING_LC_STATE": _pick(lc_symbols, "LC_BASE_RAM", present=has_lc),
        "SIBLING_LC_LIVE_ADJ": _pick(lc_symbols, "LC_ADJ_RAM", present=has_lc),
        # CAN Telemetry sibling addresses (0 = absent)
        "SIBLING_CAN_CFG": _pick(can_symbols, "CAN_CONFIG_ADDR", present=has_ct),
        "SIBLING_CAN_STATE": _pick(can_symbols, "CAN_STATE_RAM", present=has_ct),
        "SIBLING_CAN_TELEM_STATUS": _pick(can_symbols, "CAN_TELEMETRY_STATUS", present=has_ct),
        "SIBLING_CAN_TX_ACTIVE": _pick(can_symbols, "CAN_TX_ACTIVE", present=has_ct),
        "SIBLING_CAN_CRC16": _pick(can_symbols, "CAN_CRC16_ORG", present=has_ct),
        # Rotational Idle sibling addresses (0 = absent)
        "SIBLING_RI_CFG": _pick(ri_symbols, "RI_CFG_ADDR", present=has_ri),
        "SIBLING_RI_STATE": _pick(ri_symbols, "RI_STATE_RAM", present=has_ri),
        "SIBLING_RI_CAN_CMD": _pick(ri_symbols, "RI_CAN_CMD_RAM", present=has_ri),
        # Live Tuning sibling addresses (0 = absent)
        "SIBLING_LT_CFG": _pick(lt_symbols, "LT_CFG_ADDR", present=has_lt),
        "SIBLING_LT_STATE": _pick(lt_symbols, "LT_STATE_RAM", present=has_lt),
        # CAN ECU control aliases bound directly to sibling addresses (0 = absent)
        "CAN_ECU_MS_LIMITER_COMMIT": _pick(ms_symbols, "MS_LIMITER_COMMIT_ORG", present=has_ms),
        "CAN_ECU_CF_ROM_BASE": _pick(ms_symbols, "CF_ROM_BASE", present=has_ms),
        "CAN_ECU_CF_RAM_BASE": _pick(ms_symbols, "CF_RAM_BASE", present=has_ms),
        "CAN_ECU_CF_VALIDATE": _pick(ms_symbols, "CF_VALIDATE_CFG", present=has_ms),
        "CAN_ECU_CF_ACCEL": _pick(ms_symbols, "CF_ACCEL_PRESSED", present=has_ms),
        "CAN_ECU_CF_STAT": _pick(ms_symbols, "CF_STATIONARY_LIVE", present=has_ms),
        "CAN_ECU_MS_SELECTOR_STATE": _pick(ms_symbols, "MS_SELECTOR_STATE", present=has_ms),
        "CAN_ECU_LC_CFG": _pick(lc_symbols, "LC_CFG_ADDR", present=has_lc),
        "CAN_ECU_LC_VALIDATOR": _pick(lc_symbols, "LC_VALIDATOR_ORG", present=has_lc),
        "CAN_ECU_LC_STATE": _pick(lc_symbols, "LC_BASE_RAM", present=has_lc),
        "CAN_ECU_LC_LIVE_ADJ": _pick(lc_symbols, "LC_ADJ_RAM", present=has_lc),
        "CAN_ECU_RI_CFG": _pick(ri_symbols, "RI_CFG_ADDR", present=has_ri),
        "CAN_ECU_RI_CAN_CMD": _pick(ri_symbols, "RI_CAN_CMD_RAM", present=has_ri),
    }
    return SiblingFeatureTable(
        active_features=active,
        flags=MappingProxyType(flags),
        addresses=MappingProxyType(addresses),
    )
