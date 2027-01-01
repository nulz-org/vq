"""Contract tests for per-target SH-2E .equ symbol headers and symbolic .s templates."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from romcore import rom_homology

from patches import registry, rom_address_profiles, runtime_targets, target_symbols
from patches.map_switching import map_switching_assembly, map_switching_layout
from tools.rom_builder import mailbox

ROOT = Path(__file__).resolve().parents[3]

VERIFIER_SPEC = importlib.util.spec_from_file_location(
    "verify_map_switching_sym", ROOT / "tools/sh_elf_run/verify_map_switching.py"
)
assert VERIFIER_SPEC is not None and VERIFIER_SPEC.loader is not None
VERIFIER = importlib.util.module_from_spec(VERIFIER_SPEC)
sys.modules["verify_map_switching_sym"] = VERIFIER
VERIFIER_SPEC.loader.exec_module(VERIFIER)

SHARED_TEMPLATES = (
    "map-switching-adapter-helper.s",
    "map-switching-adapters.s",
    "map-switching-vq37-adapters.s",
    "map-switching-full-dfco-adapter.s",
    "map-switching-idle-ignition-adapter.s",
    "map-switching-secondary-cvtc-adapter.s",
    "map-switching-ignition-state-adapter.s",
    "map-switching-limiter-commit.s",
    "map-switching-vq37-limiter-commit.s",
    "map-switching-feedback-wrapper.s",
    "map-switching-selector-host.s",
    "map-switching-feedback-engine.s",
    "map-switching-startup-wrapper.s",
    "map-switching-cruise-free.s",
    "map-switching-cruise-free-feedback.s",
    "map-switching-cruise-free-menu.s",
    "map-switching-eeprom.s",
    "can-telemetry-wrappers.s",
    "can-telemetry-capture.s",
    "can-telemetry-completion.s",
    "can-telemetry-control.s",
    "can-telemetry-ecu-control.s",
    "launch-control-wrappers.s",
    "launch-control-ignition-adapter.s",
    "launch-control-speed-controller.s",
    "launch-control-feedback.s",
    "launch-control-spark-cut.s",
    "launch-control-spark-events.s",
    "launch-control-rpm.s",
    "launch-control-actuation.s",
    "launch-control-live-adjust.s",
    "launch-control-validator.s",
    "launch-control-engine.s",
    "launch-control-state-check.s",
    "launch-control-tach.s",
    "rotational-idle-isc-freeze.s",
    "rotational-idle-wrappers.s",
    "rotational-idle-ignition-feedback.s",
    "rotational-idle-injector-cut.s",
    "rotational-idle-engine.s",
    "live-tuning-hooks.s",
    "live-tuning-fused-hooks.s",
    "live-tuning-wrappers.s",
    "live-tuning-protocol.s",
)


def test_target_symbols_loads_without_kb_or_site_packages():
    probe = (
        "import sys\n"
        "class NoKnowledgeImports:\n"
        "    def find_spec(self, fullname, path=None, target=None):\n"
        "        if fullname == 'kb' or fullname.startswith('kb.'):\n"
        "            raise AssertionError('target_symbols imports ' + fullname)\n"
        "sys.meta_path.insert(0, NoKnowledgeImports())\n"
        "sys.path[:0] = sys.argv[1:]\n"
        "from patches import target_symbols\n"
        "for rom in target_symbols.SUPPORTED_ROMS:\n"
        "    hdr = target_symbols.render_equ_header(rom, feature='map_switching')\n"
        "    assert '.equ MS_SELECTOR_STATE,' in hdr\n"
        "assert '.equ CAN_TXPR,' in target_symbols.render_equ_header('JK08A')\n"
    )
    res = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            probe,
            str(ROOT),
            str(ROOT / "tools/romcore/src"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize("layout_id", target_symbols.SUPPORTED_LAYOUTS)
def test_render_equ_header_cli_and_determinism(layout_id, tmp_path):
    profile = rom_address_profiles.profile_for_layout(layout_id)
    out = tmp_path / f"{layout_id}.inc"
    if profile.capabilities.can_telemetry and not profile.is_canonical_7mfk:
        with pytest.raises(ValueError, match="mailbox_allocation"):
            target_symbols.main(["--rom", layout_id, "--output", str(out)])
        rc = target_symbols.main(
            ["--rom", layout_id, "--feature", "map_switching", "--output", str(out)]
        )
        assert rc == 0
        text = out.read_text(encoding="utf-8")
        assert text == target_symbols.render_equ_header(layout_id, feature="map_switching")
        assert f"for target {layout_id}." in text
        assert ".equ MS_SELECTOR_STATE," in text
        assert ".equ EE_VBAT_MIN_IMM," in text

        stock = rom_homology.load_images()[profile.canonical_rom]
        full_out = tmp_path / f"{layout_id}-full.inc"
        rc_full = target_symbols.main(
            ["--rom", layout_id, "--image", str(stock.path), "--output", str(full_out)]
        )
        assert rc_full == 0
        full_text = full_out.read_text(encoding="utf-8")
        assert full_text == target_symbols.render_equ_header(layout_id, image=stock.data)
        assert ".equ CAN_TXPR," in full_text
        return

    rc = target_symbols.main(["--rom", layout_id, "--output", str(out)])
    assert rc == 0
    text = out.read_text(encoding="utf-8")
    assert text == target_symbols.render_equ_header(layout_id)
    assert f"for target {layout_id}." in text
    assert ".equ MS_SELECTOR_STATE," in text
    assert ".equ EE_VBAT_MIN_IMM," in text


def test_expand_includes_and_preprocess_handle_equ_and_conditionals():
    source = (
        ".equ BASE, 0x000D2300\n"
        ".equ MASK, 0x20\n"
        ".equ NEG_IMM, -0x76\n"
        ".equ POS_OFF, 0x04\n"
        ".equ USE_WORD, 1\n"
        ".org BASE + 0x20\n"
        "entry:\n"
        ".if USE_WORD\n"
        "mov.w @r1,r0\n"
        ".else\n"
        "mov.b @r1,r0\n"
        ".endif\n"
        "tst MASK,r0\n"
        "tst R0,R0\n"
        "add -POS_OFF,r1\n"
        "mov #NEG_IMM,r3\n"
        ".long BASE + 0x40\n"
    )
    parsed = map_switching_assembly.parse_source_text(source, "symbolic.s", 0x000D2300, 0x000D2340)
    assert parsed.labels == {"entry": 0x000D2320}
    assert [(s.kind, s.text) for s in parsed.statements] == [
        ("instruction", "mov.w @r1,r0"),
        ("instruction", "tst 0x20,r0"),
        ("instruction", "tst R0,R0"),
        ("instruction", "add -0x4,r1"),
        ("instruction", "mov #-0x76,r3"),
        ("long", "0x000D2340"),
    ]
    gnu = VERIFIER.preprocess_gnu_source(source)
    assert ".equ BASE, 0x000D2300" in gnu
    assert ".if USE_WORD" in gnu
    assert "tst #MASK,r0" in gnu
    assert "tst R0,R0" in gnu
    assert "tst #R0,R0" not in gnu
    assert "add #-POS_OFF,r1" in gnu
    assert "mov #NEG_IMM,r3" in gnu
    assert ".org BASE + 0x20" in gnu


def test_expand_includes_rejects_duplicate_else():
    bad = ".equ F, 1\n.if F\nnop\n.else\nnop\n.else\nnop\n.endif\n"
    with pytest.raises(ValueError, match="duplicate .else"):
        map_switching_assembly.expand_includes(bad, "dup.s")


def test_every_emitted_symbol_is_used_by_a_shared_template():
    used_tokens: set[str] = set()
    for desc in registry.FEATURES:
        for path in sorted((ROOT / desc.directory).glob("*.s")):
            text = path.read_text(encoding="utf-8")
            for line in text.splitlines():
                code = line.split("//", 1)[0].split(";", 1)[0]
                used_tokens.update(re.findall(r"\b[A-Z][A-Z0-9_]*\b", code))
    # Standard HCAN1 bank-register bundles and builder-consumed compatibility aliases.
    regs = mailbox.bank_registers(26)
    builder_bundle_keys = (
        set(mailbox.can_telemetry_symbols_for_registers(regs, regs))
        | set(mailbox.live_tuning_symbols_for_registers(regs, regs))
        | {
            "CAN_STARTUP_STOCK",
            "MS_CVTC_STOCK_WRAPPER",
            "MS_FUEL_COMP_STOCK_WRAPPER",
            "MS_IDLE_IGNITION_STOCK_WRAPPER",
            "MS_IDLE_POOL_2_STOCK_WRAPPER",
            "MS_IGNITION_STATE_STOCK_LOOKUP",
            "MS_IGNITION_STOCK_WRAPPER",
            "MS_OVERRUN_STOCK_WRAPPER",
            "MS_SECONDARY_CVTC_STOCK_WRAPPER",
            "RI_CAN_CMD_RAM",
            "SIBLING_HAS_CAN_TELEMETRY",
        }
    )
    images = rom_homology.load_images()
    emitted: set[str] = set()
    for rom in target_symbols.SUPPORTED_ROMS:
        emitted.update(target_symbols.symbols_for_rom(rom, image=images[rom].data))
    unused = sorted(emitted - used_tokens - builder_bundle_keys)
    assert unused == [], f"unused symbols emitted by target_symbols.py: {unused}"

    # Non-canonical can_telemetry layouts fail closed without explicit mailbox allocation
    # unless scoped to map_switching.
    with pytest.raises(ValueError, match="mailbox_allocation"):
        target_symbols.symbols_for_layout("1bf0a")
    with pytest.raises(ValueError, match="mailbox_allocation"):
        target_symbols.symbols_for_rom("1BF0A")
    ms_only = target_symbols.symbols_for_layout("1bf0a", feature="map_switching")
    assert "MS_SELECTOR_HOST_ORG" in ms_only
    assert "CAN_TXPR" not in ms_only


def test_layout_first_symbols_and_dynamic_dual_bank_allocation():
    assert set(target_symbols.SUPPORTED_LAYOUTS) == set(rom_address_profiles.load_layout_registry())
    assert target_symbols.symbols_for_layout("7mfk") == target_symbols.symbols_for_rom("JK08A")
    assert target_symbols.render_equ_header("7mfk").startswith(
        "// Auto-generated SH-2E .equ symbol header for target 7mfk.\n"
    )
    assert target_symbols.render_equ_header("1ek7a", feature="map_switching").startswith(
        "// Auto-generated SH-2E .equ symbol header for target 1ek7a.\n"
    )
    assert target_symbols.render_equ_header("1EK7A", feature="map_switching").startswith(
        "// Auto-generated SH-2E .equ symbol header for target 1EK7A.\n"
    )
    # 7mfk and 1me3b emit LT_* HCAN1 bank-register symbols; layouts without live tuning do not.
    assert "LT_TXPR" in target_symbols.symbols_for_layout("7mfk")
    assert "LT_TXPR" in target_symbols.symbols_for_layout("1me3b", feature="live_tuning")
    assert "LT_TXPR" not in target_symbols.symbols_for_layout("1nd", feature="map_switching")

    # JU66B uses Bank 0 TX=MB15 + Bank 1 RX=MB31 when allocated dynamically from its stock ROM.
    stock = rom_homology.load_images()["JU66B"].data
    ju_profile = rom_address_profiles.profile_for_rom("JU66B")
    assert ju_profile.capabilities.can_telemetry is True
    alloc = mailbox.allocate_mailboxes(
        stock,
        ju_profile.hcan1_mailbox_table,
        require_table_tx=True,
    )
    ju_syms = target_symbols.symbols_for_profile(ju_profile, mailbox_allocation=alloc)
    assert ju_syms["CAN_TXPR"] == 0xFFFFD822
    assert ju_syms["CAN_MAILBOX_MASK"] == 0x8000
    assert ju_syms["CAN_CTRL_RXPR"] == 0xFFFFD840
    assert ju_syms["CAN_CTRL_MAILBOX_MASK"] == 0x8000
    assert "LT_TXPR" not in target_symbols.symbols_for_rom("JU66B", image=stock)


def test_relocated_can_telemetry_profile_symbols_and_tail_chain_parsing():
    base_profile = rom_address_profiles.profile_for_rom("JK00C")
    rom_offset = base_profile.injected_rom.start - map_switching_layout.load_layout().free_rom.start
    fake_can_hooks = tuple(
        rom_address_profiles.HookBinding(
            key=key,
            address=0x00010000 + idx * 4,
            stock=0x00020000 + idx * 4,
            base=0x00030000 + idx * 4,
            replacement=0x00040000 + idx * 4,
        )
        for idx, key in enumerate(sorted(rom_address_profiles.CAN_HOOK_KEYS))
    )
    fake_can_symbols = tuple(
        (
            key,
            26
            if key == "mailbox_index"
            else 0x0400
            if key == "mailbox_mask"
            else 0xFFFF1000 + idx * 4,
        )
        for idx, key in enumerate(
            sorted(rom_address_profiles.CAN_SYMBOL_KEYS_BY_VARIANT["dual-cvtc"])
        )
    )
    synthetic = replace(
        base_profile,
        capabilities=replace(base_profile.capabilities, can_telemetry=True),
        can_hooks=fake_can_hooks,
        can_symbols=fake_can_symbols,
    )
    with pytest.raises(ValueError, match="mailbox_allocation"):
        target_symbols.symbols_for_profile(synthetic)
    jk00c_stock = rom_homology.load_images()["JK00C"].data
    jk00c_alloc = mailbox.allocate_mailboxes(
        jk00c_stock,
        base_profile.hcan1_mailbox_table,
        require_table_tx=True,
    )
    syms = target_symbols.symbols_for_profile(synthetic, mailbox_allocation=jk00c_alloc)
    assert syms["CAN_COMPLETION_TAIL_CHAIN"] == 1
    assert syms["CAN_KNOCK_COUNT"] == synthetic.can_symbol_by_key["knock_count"]
    assert syms["CAN_KNOCK_MASK"] == synthetic.can_symbol_by_key["knock_mask"]
    assert syms["CAN_MARGIN_SELECTOR"] == synthetic.can_symbol_by_key["knock_selector_config"]
    assert syms["CAN_MARGIN_CH_ALT"] == synthetic.can_symbol_by_key["knock_channel_alternate"]
    assert syms["CAN_MARGIN_CH_PRI"] == synthetic.can_symbol_by_key["knock_channel_primary"]
    assert syms["CAN_MARGIN_METRIC"] == synthetic.can_symbol_by_key["knock_metric_base"]
    assert syms["CAN_MARGIN_THRESHOLD"] == synthetic.can_symbol_by_key["knock_threshold_base"]
    assert syms["CAN_STOCK_SLE1_ISR"] == synthetic.can_hook_by_key["hcan1_sle1_vector"].base
    assert "CAN_STOCK_ACTIVITY_STATE" not in syms
    assert "CAN_STOCK_MB28_COMPLETE" not in syms

    # Verify completion template parses cleanly with CAN_COMPLETION_TAIL_CHAIN=1
    completion_src = runtime_targets.resolve_patch_source("can-telemetry-completion.s").read_text(
        encoding="utf-8"
    )
    parsed = map_switching_assembly.parse_source_text(
        completion_src,
        "can-telemetry-completion.s",
        0x000D4800 + rom_offset,
        0x000D4C00 + rom_offset,
        symbols=syms,
    )
    assert "telemetry_stock_sle1_isr" in parsed.labels
    assert "telemetry_isr_restore" not in parsed.labels


@pytest.mark.parametrize("filename", SHARED_TEMPLATES)
def test_shared_templates_are_symbolic_and_clarify_coordinate_ownership(filename):
    text = runtime_targets.resolve_patch_source(filename).read_text(encoding="utf-8")
    header = "\n".join(text.splitlines()[:6])
    assert "for exact JK08A" not in header, f"{filename}: misleading exact JK08A header"
    assert "target_symbols.py" in header, f"{filename}: missing target_symbols.py header note"
    assert not re.search(r"^\.org\s+0x[0-9A-Fa-f]+", text, re.MULTILINE), (
        f"{filename}: contains hardcoded numeric .org directive"
    )
