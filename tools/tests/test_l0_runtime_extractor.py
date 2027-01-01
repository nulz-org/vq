"""Tests for minimal runtime ``kb/`` contract and semi-automated L0 extractor CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from kb import runtime_contract
from patches import rom_address_profiles
from tools import l0_runtime_extractor
from tools._l0_extractor_callsites import extract_fused_live_tuning_callsites
from tools._l0_extractor_chains import (
    CASCADE_DONOR_CHAINS,
    cascade_path_to,
    transfer_runtime_bindings,
    transfer_runtime_bindings_cascade,
    verify_donor_reproduction,
)
from tools._l0_extractor_windows import (
    GEN_D_HIDDEN_ARRAY_EXCLUSION,
    GEN_D_HIDDEN_COPY_BUFFER_EXCLUSION,
    SH7058_DEBUG_RAM_MONITOR,
    _is_sh2e_pointer_usage,
    audit_ram_windows,
    discover_free_flash_windows,
    discover_hcan1_mailbox_table,
)

ROOT = Path(__file__).resolve().parents[2]


def test_minimal_runtime_kb_contract_and_fleet_growth_budget():
    est = runtime_contract.estimate_fleet_growth(root=ROOT)
    assert len(est.donor_layouts) == 33
    assert len(est.remaining_qualified_layouts) == 0
    assert est.deferred_layouts == {"6gg0c": "unqualified_1ux0e_image"}
    assert "6gg0c" not in est.remaining_qualified_layouts
    # All 33 qualified layouts are now donors (0% remaining KB growth).
    assert est.growth_percent == 0.0
    assert est.full_census_functions_avoided == 0

    # 7mfk minimal single_exhaust contract includes all 12 map families, 19 map hooks,
    # and 7 can hooks (not just its sparse kb/feature/*.toml symbol subset).
    c7 = runtime_contract.extract_donor_runtime_contract("7mfk", root=ROOT)
    assert len(c7.unique_meanings) >= 90
    assert sum(1 for r in c7.requirements if r.section == "family") == 12
    assert (
        sum(1 for r in c7.requirements if r.feature == "map_switching" and r.section == "hook")
        == 19
    )
    assert (
        sum(1 for r in c7.requirements if r.feature == "can_telemetry" and r.section == "hook") == 7
    )
    assert est.per_layout_missing == {}

    for donor in (
        "jk00c",
        "jk78c",
        "jk75c",
        "jk71b",
        "1nd",
        "1me3b",
        "1ek7a",
        "1nb0a",
        "1ba0a",
        "1bf0a",
        "1ca4a",
        "1cj1b",
        "1cj0c",
        "1nh0c",
        "1nf2d",
        "1nh0d",
        "1mb6a",
        "1pn5a",
        "jl20a",
        "ey00e",
        "jl26b",
        "3wj0c",
        "6wa0b",
        "1bu4a",
        "1ww3b",
        "1mh2a",
        "1nk6a",
        "1my2a",
        "6ga0b",
        "6gc0b",
        "6ge0c",
    ):
        audit = runtime_contract.audit_layout_runtime_contract(donor, root=ROOT)
        assert audit.complete is True
        assert audit.missing_meanings == ()
        assert audit.missing_metadata_keys == ()
        assert audit.donor_layout == runtime_contract.ARCHETYPE_DONOR_BY_LAYOUT[donor]
    audit_7mfk = runtime_contract.audit_layout_runtime_contract("7mfk", root=ROOT)
    assert audit_7mfk.has_runtime_metadata is True
    assert audit_7mfk.missing_metadata_keys == ()
    assert len(audit_7mfk.bound_meanings) >= 80


def test_runtime_contract_audit_detects_dropped_feature_target(tmp_path: Path) -> None:
    import shutil
    import tomllib

    from kb import store

    shutil.copytree(ROOT / "kb", tmp_path / "kb")
    ct_path = tmp_path / "kb" / "feature" / "can_telemetry.toml"
    doc = tomllib.loads(ct_path.read_text(encoding="utf-8"))
    doc["target"] = [t for t in doc["target"] if t.get("layout") != "1nh0c"]
    ct_path.write_text(store.render("feature", doc), encoding="utf-8")

    audit = runtime_contract.audit_layout_runtime_contract("1nh0c", root=tmp_path)
    assert audit.donor_layout == "7mfk"
    assert audit.complete is False
    assert "feature:can_telemetry" in audit.missing_metadata_keys


def test_audit_layout_runtime_contract_is_not_self_referential(tmp_path: Path):
    """Removing a required feature hook from a supported Wave 1.2 layout must fail audit."""
    import shutil

    import tomlkit

    kb_dst = tmp_path / "kb"
    shutil.copytree(ROOT / "kb" / "feature", kb_dst / "feature")
    for kind in runtime_contract.RUNTIME_ENTITY_KINDS:
        src_dir = ROOT / "kb" / kind
        if src_dir.is_dir():
            (kb_dst / kind).symlink_to(src_dir)

    ms_path = kb_dst / "feature" / "map_switching.toml"
    doc = tomlkit.parse(ms_path.read_text(encoding="utf-8"))
    for target in doc["target"]:
        if target.get("layout") == "jl20a":
            del target["hooks"]["selector_host_call"]
            break
    ms_path.write_text(tomlkit.dumps(doc), encoding="utf-8")

    audit = runtime_contract.audit_layout_runtime_contract("jl20a", root=tmp_path)
    assert audit.donor_layout == "7mfk"
    assert audit.complete is False
    assert "selector_host_call/hook" in audit.missing_meanings


def test_verified_cascade_donor_chains():
    assert CASCADE_DONOR_CHAINS["sh7059_gen_d"] == (
        "1ek7a",
        "1pn5a",
        "3wj0c",
        "6wa0b",
        "6ga0b",
        "6gc0b",
        "6ge0c",
    )
    assert CASCADE_DONOR_CHAINS["sh7059_early_fused"] == (
        "1ek7a",
        "1pn5a",
        "ey00e",
        "jl26b",
        "1my2a",
    )
    assert CASCADE_DONOR_CHAINS["sh7059_me3b"] == ("1me3b", "1ww3b", "1nk6a")
    assert CASCADE_DONOR_CHAINS["sh7058_vq35hr"] == (
        "jk00c",
        "1nb0a",
        "1ba0a",
        "1bf0a",
        "1ca4a",
        "1cj1b",
        "1cj0c",
    )
    assert CASCADE_DONOR_CHAINS["sh7058_facelift_nh"] == (
        "7mfk",
        "jl20a",
        "1nh0c",
        "1nf2d",
        "1nh0d",
    )
    assert CASCADE_DONOR_CHAINS["sh7058_facelift_mb"] == ("7mfk", "jl20a", "1nh0c", "1mb6a")
    assert CASCADE_DONOR_CHAINS["sh7058_vq37_tight"] == ("jk78c", "jk75c", "jk71b")

    assert cascade_path_to("6ge0c") == CASCADE_DONOR_CHAINS["sh7059_gen_d"]
    assert cascade_path_to("ey00e") == ("1ek7a", "1pn5a", "ey00e")
    assert cascade_path_to("1nh0c") == ("7mfk", "jl20a", "1nh0c")
    assert cascade_path_to("1cj0c") == CASCADE_DONOR_CHAINS["sh7058_vq35hr"]
    assert cascade_path_to("jk71b") == ("jk78c", "jk75c", "jk71b")

    # Direct transfer from an unbound layout must fail closed.
    with pytest.raises(ValueError, match="empty runtime contract"):
        transfer_runtime_bindings("6gg0c", "jk71b", root=ROOT)

    # Multi-hop cascade transfer from root kb/ donor 1ek7a -> 1pn5a -> 3wj0c succeeds.
    cas = transfer_runtime_bindings_cascade(cascade_path_to("3wj0c"), root=ROOT)
    assert cas.chain == ("1ek7a", "1pn5a", "3wj0c")
    assert len(cas.hops) == 2
    assert len(cas.hops[0].transferred) >= 70
    assert len(cas.final_report.transferred) >= 65


def test_extractor_reproduces_donor_bindings_with_zero_false_positives():
    res_8mfk = verify_donor_reproduction("jk00c", "jk00d", root=ROOT)
    assert res_8mfk.passed is True
    assert res_8mfk.false_positives == ()
    assert res_8mfk.reproduced_exact >= 80

    res_vq37 = verify_donor_reproduction("1me3b", "1ek7a", root=ROOT)
    assert res_vq37.passed is True
    assert res_vq37.false_positives == ()
    assert res_vq37.reproduced_exact >= 60


def test_free_flash_discovery_and_ram_audit_mandatory_exclusions():
    # Strict free-flash discovery stays inside [0x008200..flash_end) and excludes stock refs.
    for lid in ("7mfk", "jk78c", "3wj0c", "1nh0c"):
        rep = discover_free_flash_windows(lid, root=ROOT)
        assert rep.windows
        for w in rep.windows:
            assert 0x008200 <= w.start < w.end < rep.flash_size

    # SH7058 RAM audit MUST exclude 0xFFFF013C..0xFFFF0800 debug RAM monitor.
    for sh7058_lid in ("7mfk", "jk78c", "1nh0c"):
        ra = audit_ram_windows(sh7058_lid, root=ROOT)
        assert ra.mcu == "SH7058"
        ex_ranges = {(e.start, e.end) for e in ra.mandatory_exclusions}
        assert (SH7058_DEBUG_RAM_MONITOR[0], SH7058_DEBUG_RAM_MONITOR[1]) in ex_ranges
        for w in ra.windows:
            assert not (w.start < 0xFFFF0800 and w.end > 0xFFFF013C)
    # 1NH0C yields verified primary 0xFFFF6300..0xFFFF7000 (3,328 B).
    ra_nh = audit_ram_windows("1nh0c", root=ROOT)
    assert any(w.start == 0xFFFF6300 and w.end == 0xFFFF7000 for w in ra_nh.windows)

    # Late Gen D SH7059 RAM audit MUST exclude 18x116 array + 2048 B copy buffer
    # and verify Service 0xA0/01 + NMI handler (106 B on 3wj0c, 110 B on 6ge0c).
    for gen_d_lid, expected_grp, expected_nmi in (
        ("3wj0c", "gen_d_r2", 106),
        ("6wa0b", "gen_d_6wa0b", 106),
        ("6ge0c", "gen_d_r7", 110),
    ):
        ra_d = audit_ram_windows(gen_d_lid, root=ROOT)
        assert ra_d.mcu == "SH7059"
        assert ra_d.nmi_verified is True
        assert ra_d.service_a001 is not None
        assert ra_d.service_a001.codegen_group == expected_grp
        assert ra_d.service_a001.nmi.size_bytes == expected_nmi
        ex_ranges = {(e.start, e.end) for e in ra_d.mandatory_exclusions}
        assert (GEN_D_HIDDEN_ARRAY_EXCLUSION[0], GEN_D_HIDDEN_ARRAY_EXCLUSION[1]) in ex_ranges
        assert (
            GEN_D_HIDDEN_COPY_BUFFER_EXCLUSION[0],
            GEN_D_HIDDEN_COPY_BUFFER_EXCLUSION[1],
        ) in ex_ranges
        for w in ra_d.windows:
            assert not (w.start < 0xFFFED300 and w.end > 0xFFFEC400)
            assert not (w.start < 0xFFFEEFC0 and w.end > 0xFFFEE200)
            assert not (w.start < 0xFFFEFD00 and w.end > 0xFFFEFC00)


def test_hcan1_discovery_and_1me3b_fused_callsite_exact_reproduction():
    for lid in ("7mfk", "1me3b", "3wj0c", "1nh0c", "1bf0a", "1ca4a", "1cj1b"):
        mb = discover_hcan1_mailbox_table(lid)
        assert mb.spec.mailbox_table_start >= 0x8200
    assert discover_hcan1_mailbox_table("1bf0a").zero_table_free_icc_roms == ("1BF2A",)
    assert discover_hcan1_mailbox_table("1ca4a").zero_table_free_icc_roms == ("1CA5A", "1CJ1A")
    assert discover_hcan1_mailbox_table("1cj1b").zero_table_free_icc_roms == ("1CJ1B",)

    ms_1me3b = {h.address for h in rom_address_profiles.profile_for_layout("1me3b").map_hooks}
    table = extract_fused_live_tuning_callsites("1me3b", root=ROOT, exclude_addresses=ms_1me3b)
    assert table.is_fused is True
    assert len(table.groups) == 39
    assert table.total_sites == 619
    assert table.counts_by_abi() == {"exp2d": 138, "exp1d": 313, "r4": 168}

    # Non-1me3b fused SH7059 layouts also locate both floor functions (39 groups total).
    for other_fused in ("1ek7a", "3wj0c", "6ge0c"):
        other_tbl = extract_fused_live_tuning_callsites(other_fused, root=ROOT)
        assert other_tbl.is_fused is True
        assert len(other_tbl.groups) == 39
        assert other_tbl.total_sites > 650


@pytest.mark.parametrize(
    "argv",
    (
        ["contract", "--layout", "7mfk", "--json"],
        ["chain", "6ge0c", "--json"],
        ["mailbox", "3wj0c", "--json"],
    ),
)
def test_l0_extractor_cli_subcommands(argv: list[str], capsys: pytest.CaptureFixture[str]):
    rc = l0_runtime_extractor.main(argv)
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert isinstance(parsed, dict)


def test_l0_extractor_module_invocable():
    proc = subprocess.run(
        [sys.executable, "-m", "tools.l0_runtime_extractor", "chain", "jk71b", "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["chain"] == ["jk78c", "jk75c", "jk71b"]


def test_sh2e_pointer_usage_stops_at_unconditional_branch_and_catches_loop_bounds():
    from array import array

    # Negative signed constant loaded into r0, followed by bra + nop, then unrelated
    # mov.b @r0, r1 after the branch target: must NOT be flagged as a pointer deref.
    const_before_bra = array("H", [0xD002, 0xA002, 0x0009, 0x6100])
    assert _is_sh2e_pointer_usage(const_before_bra, 0, 0, len(const_before_bra)) is False

    # Dereference placed directly in the bra delay slot MUST be caught.
    deref_in_delay_slot = array("H", [0xD002, 0xA002, 0x6100, 0x0009])
    assert _is_sh2e_pointer_usage(deref_in_delay_slot, 0, 0, len(deref_in_delay_slot)) is True

    # Forward bra landing on an indexed store mov.w r6, @(r0, r7) (0x0765) MUST be caught.
    bra_to_indexed_store = array("H", [0xD704, 0xA001, 0x0009, 0x0009, 0x0765, 0x000B, 0x0009])
    assert _is_sh2e_pointer_usage(bra_to_indexed_store, 0, 7, len(bra_to_indexed_store)) is True

    # Unsigned cmp/hs r6, r2 (0x3262) as a zero-fill end bound MUST be caught.
    bound_cmp_hs = array("H", [0xD604, 0x3262, 0x8904, 0x0009])
    assert _is_sh2e_pointer_usage(bound_cmp_hs, 0, 6, len(bound_cmp_hs)) is True

    # 1ek7a zero-fill loop at 0x02EB3C clears through 0xFFFF2003 via cmp/hs against 0xFFFF2001,
    # so 0xFFFF2000..0xFFFF20FF must be excluded and the audited window must start at 0xFFFF2100.
    ra_1ek7a = audit_ram_windows("1ek7a", root=ROOT)
    assert any(w.start == 0xFFFF2100 and w.end == 0xFFFF7000 for w in ra_1ek7a.windows)
    assert not any(w.start < 0xFFFF2100 < w.end or w.start == 0xFFFF2000 for w in ra_1ek7a.windows)

    # jk71b 0x02EFFC loads r7=0xFFFF57F2 and jumps via bra 0x02F03C to mov.w r6, @(r0, r7);
    # following bra MUST exclude 0xFFFF5700..0xFFFF5800 from audited free RAM.
    ra_jk71b = audit_ram_windows("jk71b", root=ROOT)
    assert not any(w.start < 0xFFFF5800 and w.end > 0xFFFF5700 for w in ra_jk71b.windows)


def test_extractor_fails_closed_on_wrong_sh7059_coherent_snapshot_donor():
    """Poisoning donor coherent_snapshot/call to the event feeder must fail closed."""
    poisoned = transfer_runtime_bindings(
        "1me3b",
        "1ek7a",
        root=ROOT,
        donor_addrs_override={
            "coherent_snapshot/fn": 0x00020D04,
            "coherent_snapshot_call/hook": 0x00032B50,
        },
    )
    transferred = poisoned.transferred_by_ref
    assert "coherent_snapshot/fn" not in transferred
    assert "coherent_snapshot_call/hook" not in transferred
    unresolved_by_ref = {u.meaning_ref: u for u in poisoned.unresolved}
    assert unresolved_by_ref["coherent_snapshot/fn"].reason == "failed_coherent_snapshot_invariant"
    assert (
        unresolved_by_ref["coherent_snapshot_call/hook"].reason
        == "failed_coherent_snapshot_callsite_invariant"
    )

    # Clean 1me3b -> 1ek7a transfer reproduces the verified 10.24 ms hook and target.
    clean = transfer_runtime_bindings("1me3b", "1ek7a", root=ROOT).transferred_by_ref
    assert clean["coherent_snapshot/fn"].target_address == 0x00021274
    assert clean["coherent_snapshot_call/hook"].target_address == 0x0002F1DC
