"""Semi-automated L0 runtime extractor CLI for onboarding ECM layouts to ``kb/``.

Subcommands:
- ``contract``: inspect minimal runtime ``kb/`` binding contract and fleet growth budget
- ``extract``: transfer runtime bindings from a verified donor to a target layout
- ``chain``: inspect or dry-run a verified cascade donor transfer chain
- ``verify-donor``: verify 0-false-positive reproduction against an existing donor layout
- ``flash-windows``: strict free-flash discovery inside ``[0x008200..flash_end)``
- ``ram-audit``: RAM-window audit with hidden-buffer exclusions and SH7059 ``0xA0/01`` check
- ``mailbox``: HCAN1 mailbox table discovery across 30/36/37-record drivers and ICC fallback
- ``callsites``: grouped fused ``live_tuning`` call-site extraction (``exp2d``/``exp1d``/``r4``)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from kb import runtime_contract
from tools._l0_extractor_callsites import extract_fused_live_tuning_callsites
from tools._l0_extractor_chains import (
    CASCADE_DONOR_CHAINS,
    DONOR_REPRODUCTION_PAIRS,
    cascade_path_to,
    transfer_runtime_bindings,
    transfer_runtime_bindings_cascade,
    verify_donor_reproduction,
)
from tools._l0_extractor_windows import (
    audit_ram_windows,
    discover_free_flash_windows,
    discover_hcan1_mailbox_table,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

ROOT = Path(__file__).resolve().parents[1]


def _emit(payload: Any, *, as_json: bool) -> None:  # noqa: ANN401
    if as_json:
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(str(payload) + "\n")


def _cmd_contract(args: argparse.Namespace) -> int:
    if args.layout:
        audit = runtime_contract.audit_layout_runtime_contract(
            args.layout, donor_layout=args.donor, root=ROOT
        )
        payload = {
            "layout_id": audit.layout_id,
            "donor_layout": audit.donor_layout,
            "features": list(audit.features),
            "has_runtime_metadata": audit.has_runtime_metadata,
            "missing_metadata_keys": list(audit.missing_metadata_keys),
            "required_count": audit.required_count,
            "bound_count": len(audit.bound_meanings),
            "missing_count": len(audit.missing_meanings),
            "missing_by_kind": dict(audit.missing_by_kind),
            "complete": audit.complete,
        }
        _emit(payload if args.json else json.dumps(payload, indent=2), as_json=args.json)
        return 0
    est = runtime_contract.estimate_fleet_growth(root=ROOT)
    payload = {
        "existing_total_symbols": est.existing_total_symbols,
        "donor_layouts": list(est.donor_layouts),
        "remaining_qualified_layouts": list(est.remaining_qualified_layouts),
        "deferred_layouts": dict(est.deferred_layouts),
        "new_runtime_bindings_needed": est.new_runtime_bindings_needed,
        "growth_percent": round(est.growth_percent, 2),
        "full_census_functions_avoided": est.full_census_functions_avoided,
        "per_layout_missing": dict(est.per_layout_missing),
    }
    _emit(payload if args.json else json.dumps(payload, indent=2), as_json=args.json)
    return 0


def _cmd_extract(args: argparse.Namespace) -> int:
    hops_summary: list[dict[str, Any]] = []
    if args.donor:
        chain = (args.donor, args.target)
        report = transfer_runtime_bindings(args.donor, args.target, root=ROOT)
    else:
        chain = cascade_path_to(args.target)
        if len(chain) < 2:
            raise ValueError(
                f"target layout {args.target!r} is already a root donor; pass --donor explicitly"
            )
        cascade = transfer_runtime_bindings_cascade(chain, root=ROOT)
        report = cascade.final_report
        hops_summary = [
            {
                "donor_layout": hop.donor_layout,
                "target_layout": hop.target_layout,
                "matched_function_count": hop.matched_function_count,
                "transferred_count": len(hop.transferred),
                "unresolved_count": len(hop.unresolved),
            }
            for hop in cascade.hops
        ]
    payload: dict[str, Any] = {
        "chain": list(chain),
        "donor_layout": report.donor_layout,
        "target_layout": report.target_layout,
        "matched_function_count": report.matched_function_count,
        "transferred_count": len(report.transferred),
        "unresolved_count": len(report.unresolved),
        "transferred": [
            {
                "meaning": item.meaning_ref,
                "donor_address": f"0x{item.donor_address:08X}",
                "target_address": f"0x{item.target_address:08X}",
                "method": item.method,
                "supporting_sites": item.supporting_sites,
            }
            for item in report.transferred
        ],
        "unresolved": [
            {
                "meaning": item.meaning_ref,
                "donor_address": f"0x{item.donor_address:08X}",
                "reason": item.reason,
                "candidates": [f"0x{c:08X}" for c in item.candidates],
            }
            for item in report.unresolved
        ],
    }
    if hops_summary:
        payload["hops"] = hops_summary
    _emit(payload if args.json else json.dumps(payload, indent=2), as_json=args.json)
    return 0


def _cmd_chain(args: argparse.Namespace) -> int:
    if args.target in CASCADE_DONOR_CHAINS:
        chain = CASCADE_DONOR_CHAINS[args.target]
    else:
        chain = cascade_path_to(args.target)
    payload: dict[str, Any] = {"target": args.target, "chain": list(chain)}
    if args.dry_run and len(chain) >= 2:
        cascade = transfer_runtime_bindings_cascade(chain, root=ROOT)
        payload["hops"] = [
            {
                "donor_layout": hop.donor_layout,
                "target_layout": hop.target_layout,
                "matched_function_count": hop.matched_function_count,
                "transferred_count": len(hop.transferred),
                "unresolved_count": len(hop.unresolved),
            }
            for hop in cascade.hops
        ]
    _emit(payload if args.json else " -> ".join(chain), as_json=args.json)
    return 0


def _cmd_verify_donor(args: argparse.Namespace) -> int:
    pairs = ((args.donor, args.target),) if args.donor and args.target else DONOR_REPRODUCTION_PAIRS
    results = [verify_donor_reproduction(d, t, root=ROOT) for d, t in pairs]
    payload = [
        {
            "donor_layout": res.donor_layout,
            "target_donor_layout": res.target_donor_layout,
            "total_contract_meanings": res.total_contract_meanings,
            "reproduced_exact": res.reproduced_exact,
            "false_positives": [
                {"meaning": m, "predicted": f"0x{p:08X}", "expected": f"0x{e:08X}"}
                for m, p, e in res.false_positives
            ],
            "unresolved_count": res.unresolved_count,
            "passed": res.passed,
        }
        for res in results
    ]
    _emit(payload if args.json else json.dumps(payload, indent=2), as_json=args.json)
    return 0 if all(res.passed for res in results) else 1


def _cmd_flash_windows(args: argparse.Namespace) -> int:
    rep = discover_free_flash_windows(args.layout, root=ROOT)
    payload = {
        "layout_id": rep.layout_id,
        "canonical_rom": rep.canonical_rom,
        "flash_size": rep.flash_size,
        "windows": [
            {
                "name": w.name,
                "start": f"0x{w.start:08X}",
                "end": f"0x{w.end:08X}",
                "size": w.size,
                "in_cal_region": w.in_cal_region,
                "is_tail": w.is_tail,
                "exclusions": [[f"0x{a:08X}", f"0x{b:08X}"] for a, b in w.exclusions],
            }
            for w in rep.windows
        ],
        "excluded_stock_references": [f"0x{a:08X}" for a in rep.excluded_stock_references],
    }
    _emit(payload if args.json else json.dumps(payload, indent=2), as_json=args.json)
    return 0


def _cmd_ram_audit(args: argparse.Namespace) -> int:
    rep = audit_ram_windows(args.layout, root=ROOT)
    payload = {
        "layout_id": rep.layout_id,
        "canonical_rom": rep.canonical_rom,
        "mcu": rep.mcu,
        "ram_start": f"0x{rep.ram_start:08X}",
        "ram_usable_end": f"0x{rep.ram_usable_end:08X}",
        "nmi_verified": rep.nmi_verified,
        "service_a001_group": rep.service_a001.codegen_group if rep.service_a001 else None,
        "mandatory_exclusions": [
            {"start": f"0x{e.start:08X}", "end": f"0x{e.end:08X}", "reason": e.reason}
            for e in rep.mandatory_exclusions
        ],
        "windows": [
            {"name": w.name, "start": f"0x{w.start:08X}", "end": f"0x{w.end:08X}", "size": w.size}
            for w in rep.windows
        ],
    }
    _emit(payload if args.json else json.dumps(payload, indent=2), as_json=args.json)
    return 0


def _cmd_mailbox(args: argparse.Namespace) -> int:
    mb = discover_hcan1_mailbox_table(args.layout)
    payload = {
        "layout_id": mb.layout_id,
        "canonical_rom": mb.canonical_rom,
        "driver_generation": mb.driver_generation,
        "mailbox_table_start": f"0x{mb.spec.mailbox_table_start:08X}",
        "mailbox_record_count": mb.spec.mailbox_record_count,
        "valid_tx_types": [f"0x{t:02X}" for t in mb.spec.valid_tx_types],
        "off_table_mb31_available": mb.spec.off_table_mb31_available,
        "normal_roms": list(mb.normal_roms),
        "zero_table_free_icc_roms": list(mb.zero_table_free_icc_roms),
    }
    _emit(payload if args.json else json.dumps(payload, indent=2), as_json=args.json)
    return 0


def _cmd_callsites(args: argparse.Namespace) -> int:
    tbl = extract_fused_live_tuning_callsites(args.layout, root=ROOT)
    payload = {
        "layout_id": tbl.layout_id,
        "canonical_rom": tbl.canonical_rom,
        "is_fused": tbl.is_fused,
        "group_count": len(tbl.groups),
        "total_sites": tbl.total_sites,
        "counts_by_abi": tbl.counts_by_abi(),
        "groups": [
            {
                "interpolator": f"0x{g.interpolator:08X}",
                "abi_class": g.abi_class,
                "sites": [f"0x{s:08X}" for s in g.sites],
            }
            for g in tbl.groups
        ],
    }
    _emit(payload if args.json else json.dumps(payload, indent=2), as_json=args.json)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_contract = sub.add_parser(
        "contract", help="Audit minimal runtime kb/ contract or fleet budget"
    )
    p_contract.add_argument("--layout", help="Audit a specific layout")
    p_contract.add_argument("--donor", help="Override archetype donor layout")
    p_contract.add_argument("--json", action="store_true")
    p_contract.set_defaults(handler=_cmd_contract)

    p_extract = sub.add_parser("extract", help="Transfer runtime bindings from donor to target")
    p_extract.add_argument("--target", required=True)
    p_extract.add_argument("--donor")
    p_extract.add_argument("--json", action="store_true")
    p_extract.set_defaults(handler=_cmd_extract)

    p_chain = sub.add_parser(
        "chain", help="Inspect or dry-run a verified cascade donor chain for a layout/chain"
    )
    p_chain.add_argument("target")
    p_chain.add_argument(
        "--dry-run", action="store_true", help="Execute multi-hop cascade transfer"
    )
    p_chain.add_argument("--json", action="store_true")
    p_chain.set_defaults(handler=_cmd_chain)

    p_verify = sub.add_parser("verify-donor", help="Verify 0-FP reproduction on donor layouts")
    p_verify.add_argument("--donor")
    p_verify.add_argument("--target")
    p_verify.add_argument("--json", action="store_true")
    p_verify.set_defaults(handler=_cmd_verify_donor)

    p_flash = sub.add_parser("flash-windows", help="Strict free-flash discovery in [0x8200..end)")
    p_flash.add_argument("layout")
    p_flash.add_argument("--json", action="store_true")
    p_flash.set_defaults(handler=_cmd_flash_windows)

    p_ram = sub.add_parser("ram-audit", help="RAM-window audit with hidden-buffer exclusions")
    p_ram.add_argument("layout")
    p_ram.add_argument("--json", action="store_true")
    p_ram.set_defaults(handler=_cmd_ram_audit)

    p_mb = sub.add_parser("mailbox", help="HCAN1 mailbox table discovery and ICC audit")
    p_mb.add_argument("layout")
    p_mb.add_argument("--json", action="store_true")
    p_mb.set_defaults(handler=_cmd_mailbox)

    p_cs = sub.add_parser("callsites", help="Grouped fused live_tuning call-site extraction")
    p_cs.add_argument("layout")
    p_cs.add_argument("--json", action="store_true")
    p_cs.set_defaults(handler=_cmd_callsites)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
