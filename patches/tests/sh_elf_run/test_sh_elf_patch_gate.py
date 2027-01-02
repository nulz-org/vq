"""Patch-only orchestration, dependency boundaries and literal-consumer fixtures."""

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from patches import rom_address_profiles, runtime_targets
from patches.core import assembly as core_assembly
from tools import sh_elf_run as sh_elf_run_pkg
from tools.sh_elf_run import (
    execution_report,
    verify_ignition_consumers,
    verify_live_tuning_1me3b,
    verify_map_switching,
    verify_simulator_irq,
)

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def driver():
    return verify_map_switching


@pytest.fixture
def consumers():
    return verify_ignition_consumers


@pytest.fixture
def pipeline(driver, monkeypatch, tmp_path):
    events = []
    monkeypatch.setattr(driver, "require_toolchain_version", lambda: ("simulator", "gcc"))
    monkeypatch.setattr(driver, "verify_simulator_memory", lambda: None)
    monkeypatch.setattr(driver, "verify_simulator_irq", lambda: None)
    monkeypatch.setattr(driver, "verify_eep_kernel", lambda verbose=False: None)
    monkeypatch.setattr(
        driver.map_switching, "load_layout", lambda: SimpleNamespace(assembly_units=())
    )
    monkeypatch.setattr(driver.map_switching, "validate_assembly_sources", lambda layout: {})
    monkeypatch.setattr(driver, "assemble_all_units", lambda *args, **kwargs: {})
    audit = SimpleNamespace(
        instructions=3,
        delayed_transfers=5,
        pc_relative_references=7,
        direct_branches=11,
        indirect_transfers=13,
    )
    monkeypatch.setattr(driver.map_switching, "validate_instruction_semantics", lambda *args: audit)
    monkeypatch.setattr(
        driver, "require_composition", lambda *args: SimpleNamespace(sha256="composition", data=b"")
    )
    monkeypatch.setattr(
        driver, "verify_fuel_cut_consumer_binding", lambda *args: events.append("fuel_cut_binding")
    )
    monkeypatch.setattr(
        driver,
        "verify_throttle_scalar_consumer_binding",
        lambda *args: events.append("throttle_scalar_binding"),
    )
    monkeypatch.setattr(
        driver,
        "verify_throttle_cluster_binding",
        lambda *args: events.append("throttle_cluster_binding"),
    )
    monkeypatch.setattr(driver, "build_dynamic_fixture", lambda *args, **kwargs: (b"", 0, 0, ()))
    monkeypatch.setattr(
        driver, "build_and_run_dynamic_harness", lambda *args, **kwargs: "CONTROLLED_MAP_PASS"
    )
    monkeypatch.setattr(driver, "verify_delay_slot_incident", lambda *args: "controlled signal")
    temporary = driver.tempfile.TemporaryDirectory
    monkeypatch.setattr(
        driver.tempfile, "TemporaryDirectory", lambda **kwargs: temporary(dir=tmp_path, **kwargs)
    )

    stub_results = {
        "verify_runtime_targets": [{"dynamic_cases": 31}],
        "verify_rotational_idle": {"instruction_count": 1268, "covered_instructions": 1252},
        "verify_live_tuning": {
            "instruction_count": 480,
            "covered_instructions": 480,
            "entries": 27,
            "covered_entries": 27,
            "cases": 40,
        },
        "verify_live_tuning_1me3b": {
            "instruction_count": 2134,
            "covered_instructions": 2129,
            "entries": 51,
            "covered_entries": 51,
            "cases": 22453,
        },
        "verify_launch_control": {"instruction_count": 2163, "covered_instructions": 2163},
        "verify_decoupled_archetypes": {"ri_standalone": 86, "lc_standalone": 10},
        "verify_live_tuning_fleet": {
            "layouts": 32,
            "elves": 64,
            "deep_elves": 10,
            "smoke_elves": 54,
            "checks": 5000,
        },
    }

    def invoke(name, **kwargs):
        events.append(name)
        return stub_results.get(
            name, {"audit": SimpleNamespace(instructions=1245), "dynamic_cases": 19}
        )

    for name in (
        "verify_launch_control",
        "verify_can_telemetry",
        "verify_rotational_idle",
        "verify_live_tuning",
        "verify_live_tuning_1me3b",
        "verify_decoupled_archetypes",
        "verify_live_tuning_fleet",
        "verify_runtime_targets",
    ):
        stub = SimpleNamespace(verify=lambda name=name, **kw: invoke(name, **kw))
        monkeypatch.setitem(sys.modules, f"tools.sh_elf_run.{name}", stub)
        monkeypatch.setattr(sh_elf_run_pkg, name, stub, raising=False)
    return driver, events


def test_default_gate_runs_each_patch_stage_without_stock_or_receipt_modules(pipeline, capsys):
    driver, events = pipeline
    driver.verify()
    report = capsys.readouterr().out
    assert [
        (row["start"]["kind"], row["start"]["name"])
        for row in execution_report.read(report, require_complete=True)
    ] == [
        ("pipeline", "toolchain"),
        ("pipeline", "simulator_memory"),
        ("pipeline", "simulator_irq"),
        ("pipeline", "eep_kernel"),
        ("pipeline", "reconstruction_fixture"),
        ("pipeline", "map_switching"),
        ("pipeline", "delay_slot_probe"),
        ("pipeline", "launch_control"),
        ("pipeline", "can_telemetry"),
        ("pipeline", "rotational_idle"),
        ("pipeline", "live_tuning"),
        ("pipeline", "relocated_runtime_targets"),
        ("pipeline", "live_tuning_1me3b"),
        ("pipeline", "decoupled_archetypes"),
        ("pipeline", "live_tuning_fleet"),
    ]
    assert events == [
        "fuel_cut_binding",
        "throttle_scalar_binding",
        "throttle_cluster_binding",
        "verify_launch_control",
        "verify_can_telemetry",
        "verify_rotational_idle",
        "verify_live_tuning",
        "verify_runtime_targets",
        "verify_live_tuning_1me3b",
        "verify_decoupled_archetypes",
        "verify_live_tuning_fleet",
    ]
    assert "VQ_SH_ELF_VERIFY status=PASS scope=full " in report and "stock_code_" not in report
    assert "live_tuning_instructions=480 live_tuning_covered=480" in report
    assert "live_tuning_1me3b_instructions=2134 live_tuning_1me3b_covered=2129" in report
    assert "live_tuning_fleet_elves=64 live_tuning_fleet_checks=5000" in report


def _stages(report):
    return [row["start"]["name"] for row in execution_report.read(report, require_complete=True)]


def test_exact_rom_scope_runs_the_native_stages_only(pipeline, capsys):
    driver, events = pipeline
    assert driver.main(["--rom", "JK03B"]) == 0
    report = capsys.readouterr().out
    assert _stages(report) == [
        "toolchain",
        "simulator_memory",
        "simulator_irq",
        "eep_kernel",
        "reconstruction_fixture",
        "map_switching",
        "delay_slot_probe",
        "launch_control",
        "can_telemetry",
        "rotational_idle",
        "live_tuning",
        "decoupled_archetypes",
        "live_tuning_fleet",
    ]
    assert "verify_runtime_targets" not in events
    assert "VQ_SH_ELF_VERIFY status=PASS scope=rom:JK03B " in report
    assert "live_tuning_instructions=480 live_tuning_covered=480" in report
    assert "runtime_targets=" not in report


def test_failed_launch_control_prevents_telemetry_and_target_execution(
    pipeline, monkeypatch, capsys
):
    driver, events = pipeline

    def fail(**kwargs):
        raise driver.VerificationError("controlled launch control failure")

    monkeypatch.setattr(sys.modules["tools.sh_elf_run.verify_launch_control"], "verify", fail)
    assert driver.main([]) == 1
    assert not {
        "verify_can_telemetry",
        "verify_rotational_idle",
        "verify_live_tuning",
        "verify_runtime_targets",
        "verify_live_tuning_1me3b",
        "verify_live_tuning_fleet",
    } & set(events)
    rows = execution_report.read(capsys.readouterr().out)
    assert rows[-1]["start"]["name"] == "launch_control"
    assert rows[-1]["finish"] is not None
    assert rows[-1]["finish"]["status"] == "failed"


def test_relocated_rom_scope_runs_its_target_only(pipeline, monkeypatch, capsys):
    driver, events = pipeline
    requested = []

    def runtime(**kwargs):
        requested.append(kwargs["roms"])
        return [{"dynamic_cases": 31}]

    monkeypatch.setattr(sys.modules["tools.sh_elf_run.verify_runtime_targets"], "verify", runtime)
    assert driver.main(["--rom", "JK00D"]) == 0
    report = capsys.readouterr().out
    assert _stages(report) == [
        "toolchain",
        "simulator_memory",
        "simulator_irq",
        "eep_kernel",
        "delay_slot_probe",
        "relocated_runtime_targets",
        "live_tuning_fleet",
    ]
    assert events == ["verify_live_tuning_fleet"] and requested == [("JK00D",)]
    assert "VQ_SH_ELF_VERIFY status=PASS scope=rom:JK00D " in report
    assert "runtime_targets=1 runtime_target_cases=31" in report
    assert "live_tuning_1me3b_" not in report
    assert "composition_sha256=" not in report


def test_1me3b_rom_scope_runs_runtime_target_and_live_tuning_1me3b(pipeline, monkeypatch, capsys):
    driver, events = pipeline
    requested = []

    def runtime(**kwargs):
        requested.append(kwargs["roms"])
        return [{"dynamic_cases": 31}]

    monkeypatch.setattr(sys.modules["tools.sh_elf_run.verify_runtime_targets"], "verify", runtime)
    assert driver.main(["--rom", "1ME3B"]) == 0
    report = capsys.readouterr().out
    assert _stages(report) == [
        "toolchain",
        "simulator_memory",
        "simulator_irq",
        "eep_kernel",
        "delay_slot_probe",
        "relocated_runtime_targets",
        "live_tuning_1me3b",
        "decoupled_archetypes",
        "live_tuning_fleet",
    ]
    assert events == [
        "verify_live_tuning_1me3b",
        "verify_decoupled_archetypes",
        "verify_live_tuning_fleet",
    ] and requested == [("1ME3B",)]
    assert "VQ_SH_ELF_VERIFY status=PASS scope=rom:1ME3B " in report
    assert "runtime_targets=1 runtime_target_cases=31" in report
    assert "live_tuning_1me3b_instructions=2134 live_tuning_1me3b_covered=2129" in report
    assert "composition_sha256=" not in report


def test_unknown_rom_scope_is_refused_before_execution(pipeline, monkeypatch):
    driver, events = pipeline
    with pytest.raises(driver.VerificationError, match="unsupported ROM"):
        driver.verify(rom="JK99Z")
    monkeypatch.setattr(
        driver, "verify", lambda **kwargs: pytest.fail("an unknown ROM executes no gate")
    )
    with pytest.raises(SystemExit) as error:
        driver.main(["--rom", "JK99Z"])
    assert error.value.code == 2
    assert events == []


def test_simulator_memory_wrapper_preserves_the_probe_failure(driver, monkeypatch):
    def fail():
        raise RuntimeError("controlled memory probe failure")

    stub = SimpleNamespace(verify=fail)
    monkeypatch.setitem(sys.modules, "tools.sh_elf_run.verify_simulator_memory", stub)
    monkeypatch.setattr(sh_elf_run_pkg, "verify_simulator_memory", stub, raising=False)
    with pytest.raises(driver.VerificationError, match="simulator memory gate failed") as error:
        driver.verify_simulator_memory()
    assert isinstance(error.value.__cause__, RuntimeError)


def test_failed_simulator_memory_probe_prevents_patch_execution(pipeline, monkeypatch, capsys):
    driver, events = pipeline

    def fail():
        raise driver.VerificationError("controlled simulator memory failure")

    monkeypatch.setattr(driver, "verify_simulator_memory", fail)
    assert driver.main([]) == 1
    assert events == []
    report = capsys.readouterr().out
    assert "VQ_SH_ELF_VERIFY status=PASS" not in report
    rows = execution_report.read(report)
    assert rows[-1]["start"]["name"] == "simulator_memory"
    assert rows[-1]["finish"] is not None
    assert rows[-1]["finish"]["status"] == "failed"


def test_irq_probe_environment_is_disabled_by_default(driver, monkeypatch):
    import os

    simulator = verify_simulator_irq
    for name in simulator.VARIABLES:
        monkeypatch.setenv(name, "inherited request")
    child = simulator.environment()
    assert not (set(simulator.VARIABLES) & child.keys())
    assert all(os.environ[name] == "inherited request" for name in simulator.VARIABLES)
    requested = simulator.environment(
        {"PC": "1234", "COUNT": 3, "LEVEL": 8, "VECTOR": 80, "REPORT": "irq.report"}
    )
    assert {name: requested[name] for name in simulator.VARIABLES} == {
        "VQ_SH_IRQ_PC": "1234",
        "VQ_SH_IRQ_COUNT": "3",
        "VQ_SH_IRQ_LEVEL": "8",
        "VQ_SH_IRQ_VECTOR": "80",
        "VQ_SH_IRQ_REPORT": "irq.report",
    }


def test_irq_wrapper_preserves_the_original_probe_failure(driver, monkeypatch):
    def fail():
        raise RuntimeError("controlled IRQ probe failure")

    stub = SimpleNamespace(verify=fail)
    monkeypatch.setitem(sys.modules, "tools.sh_elf_run.verify_simulator_irq", stub)
    monkeypatch.setattr(sh_elf_run_pkg, "verify_simulator_irq", stub, raising=False)
    with pytest.raises(driver.VerificationError, match="simulator IRQ gate failed") as error:
        driver.verify_simulator_irq()
    assert isinstance(error.value.__cause__, RuntimeError)


def test_failed_irq_probe_prevents_patch_execution(pipeline, monkeypatch, capsys):
    driver, events = pipeline

    def fail():
        raise driver.VerificationError("controlled IRQ failure")

    monkeypatch.setattr(driver, "verify_simulator_irq", fail)
    assert driver.main([]) == 1
    assert not events
    report = capsys.readouterr().out
    assert "VQ_SH_ELF_VERIFY status=PASS" not in report
    rows = execution_report.read(report)
    assert rows[-1]["start"]["name"] == "simulator_irq"
    assert rows[-1]["finish"] is not None
    assert rows[-1]["finish"]["status"] == "failed"


def test_failed_fuel_cut_binding_prevents_execution(pipeline, monkeypatch, capsys):
    driver, events = pipeline

    def fail(*args):
        raise driver.VerificationError("controlled fuel-cut byte mismatch")

    monkeypatch.setattr(driver, "verify_fuel_cut_consumer_binding", fail)
    assert driver.main([]) == 1
    assert events == []
    assert "VQ_SH_ELF_VERIFY status=PASS" not in capsys.readouterr().out


def test_failed_throttle_scalar_binding_prevents_execution(pipeline, monkeypatch, capsys):
    driver, events = pipeline

    def fail(*args):
        raise driver.VerificationError("controlled throttle scalar byte mismatch")

    monkeypatch.setattr(driver, "verify_throttle_scalar_consumer_binding", fail)
    assert driver.main([]) == 1
    assert events == ["fuel_cut_binding"]
    assert "VQ_SH_ELF_VERIFY status=PASS" not in capsys.readouterr().out


@pytest.mark.parametrize(
    "stage",
    (
        "verify_launch_control",
        "verify_can_telemetry",
        "verify_rotational_idle",
        "verify_live_tuning",
        "verify_runtime_targets",
        "verify_live_tuning_1me3b",
        "verify_live_tuning_fleet",
    ),
)
def test_any_failed_patch_stage_prevents_the_gate_pass(pipeline, stage, monkeypatch, capsys):
    driver, _ = pipeline

    def fail(**kwargs):
        raise ValueError("controlled execution failure")

    monkeypatch.setattr(sys.modules[f"tools.sh_elf_run.{stage}"], "verify", fail)
    assert driver.main([]) == 1
    assert "VQ_SH_ELF_VERIFY status=PASS" not in capsys.readouterr().out


@pytest.mark.parametrize(
    "option",
    (
        "--can-copy-witness",
        "--sid22-witness",
        "--native-test-witness",
        "--can-copy-early",
        "--coherent-copy-early",
        "--injection-copy-early",
    ),
)
def test_patch_entrypoint_rejects_stock_proof_modes(driver, monkeypatch, option):
    monkeypatch.setattr(
        driver, "verify", lambda **kwargs: pytest.fail("a removed mode executes no gate")
    )
    with pytest.raises(SystemExit) as error:
        driver.main([option])
    assert error.value.code == 2


@pytest.mark.parametrize("load_targets", (False, True))
def test_patch_gate_import_and_profile_loading_need_no_knowledge_package(load_targets):
    script = f"""
import importlib.abc,sys
sys.path[:0]=[{str(ROOT)!r},{str(ROOT / "tools/romcore/src")!r}]
class NoKnowledge(importlib.abc.MetaPathFinder):
 def find_spec(self,fullname,path=None,target=None):
  if fullname=='kb' or fullname.startswith('kb.'):
   raise AssertionError('patch gate imports '+fullname)
sys.meta_path.insert(0,NoKnowledge())
from tools.sh_elf_run import (
 docker_lifecycle,
 verify_can_telemetry,
 verify_ignition_consumers,
 verify_launch_control,
 verify_live_tuning,
 verify_live_tuning_1me3b,
 verify_live_tuning_fleet,
 verify_map_switching,
 verify_runtime_targets,
)
if {load_targets!r}:
 targets=verify_runtime_targets.runtime_targets
 bundle=targets.load_template_bundle()
 for rom in targets.SUPPORTED_ROMS:
  target=targets.load_runtime_target(rom)
  assert target.rom==rom and bundle.templates
assert not any(name=='kb' or name.startswith('kb.') for name in sys.modules)
assert 'verify_stock_code' not in sys.modules
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.fixture
def small_fixture(consumers):
    image = bytes(range(64))
    baseline = bytearray(image)
    baseline[24:28] = bytes.fromhex("12345678")
    declared = {
        "code": ((8, 12),),
        "pools": (24,),
        "source": consumers.SOURCES[1],
        "stock_lookups": (consumers.contract.STATE_LOOKUP, consumers.contract.LOOKUP),
        "windows": [{"end": 12, "literal": 24, "adapter": 0x12345678}],
    }
    return declared, image, bytes(baseline)


def test_consumer_fixture_retains_instructions_and_real_composed_literal(consumers, small_fixture):
    declared, image, baseline = small_fixture
    fixture = consumers.prepare_fixture(declared, image, baseline, {40: bytes.fromhex("000b0009")})
    assert fixture[8:12] == image[8:12]
    assert fixture[24:28] == baseline[24:28]
    assert fixture[12:20] == consumers.RETURN_BOUNDARY
    assert fixture[:8] == image[:8] and fixture[28:40] == image[28:40]


@pytest.mark.parametrize(
    "fault",
    (
        "instruction",
        "literal",
        "short-image",
        "return-overlap",
        "stub-code",
        "stub-pool",
        "stub-outside",
        "stock-reference",
        "stub-stock-reference",
    ),
)
def test_consumer_fixture_refuses_a_changed_operand_or_overlapping_stub(
    consumers, small_fixture, fault
):
    declared, image, baseline = small_fixture
    baseline = bytearray(baseline)
    stubs = {40: b"\x00\x0b\x00\x09"}
    if fault == "instruction":
        baseline[8] ^= 1
    elif fault == "literal":
        baseline[24] ^= 1
    elif fault == "short-image":
        baseline = baseline[:16]
    elif fault == "return-overlap":
        declared["code"] = ((8, 12), (16, 18))
    elif fault == "stub-code":
        stubs = {8: stubs[40]}
    elif fault == "stub-pool":
        stubs = {24: stubs[40]}
    elif fault == "stub-outside":
        stubs = {64: stubs[40]}
    elif fault == "stock-reference":
        declared["stock_spans"] = ((32, 36),)
        baseline[32] ^= 1
    else:
        declared["stock_spans"] = ((40, 44),)
    with pytest.raises(ValueError):
        consumers.prepare_fixture(declared, image, baseline, stubs)


@pytest.mark.parametrize("fault", (None, "instruction", "pool", "truncated"))
def test_independent_consumer_reconstruction_checks_each_code_and_pool_span(
    consumers, small_fixture, tmp_path, monkeypatch, fault
):
    declared, image, _ = small_fixture
    raw = bytearray(image[8:28])
    if fault == "instruction":
        raw[0] ^= 1
    elif fault == "pool":
        raw[16] ^= 1
    elif fault == "truncated":
        raw = raw[:2]

    def command(args, **kwargs):
        if args[0] == consumers.base.OBJCOPY:
            Path(args[-1]).write_bytes(raw)

    monkeypatch.setattr(consumers.base, "run_command", command)
    if fault is None:
        consumers.require_reconstruction(declared, image, tmp_path, tmp_path / "source.s")
    else:
        with pytest.raises(ValueError, match="reconstruction differs"):
            consumers.require_reconstruction(declared, image, tmp_path, tmp_path / "source.s")


@pytest.mark.parametrize("value", ("", "0", "121", "-1", "true"))
def test_consumer_execution_refuses_an_unbounded_or_unknown_timeout(consumers, monkeypatch, value):
    monkeypatch.setenv("VQ_SH_ELF_STOCK_TIMEOUT_SECONDS", value)
    with pytest.raises(ValueError):
        consumers.execution_timeout()


@pytest.mark.parametrize("value", ("120", "240"))
def test_consumer_execution_preserves_the_supported_timeout_contract(consumers, monkeypatch, value):
    monkeypatch.setenv("VQ_SH_ELF_STOCK_TIMEOUT_SECONDS", value)
    assert consumers.execution_timeout() == int(value)


@pytest.fixture
def consumer_process(consumers, small_fixture, monkeypatch, tmp_path):
    declared, image, baseline = small_fixture
    image_end = max(consumers.contract.LOOKUP, consumers.contract.STATE_LOOKUP) + 64
    image, baseline = image.ljust(image_end, b"\0"), baseline.ljust(image_end, b"\0")
    source_dir = tmp_path / "sources"
    source_dir.mkdir()
    for name in consumers.SOURCES:
        (source_dir / name).write_bytes(name.encode())
    monkeypatch.setattr(consumers, "TOOL_DIR", source_dir)
    monkeypatch.setattr(consumers, "declaration", lambda target: declared)
    monkeypatch.setattr(consumers, "render_header", lambda value: "controlled input header\n")
    monkeypatch.setattr(consumers, "require_reconstruction", lambda *args: None)
    monkeypatch.setattr(consumers, "assemble_callee", lambda *args: bytes.fromhex("000b0009"))
    monkeypatch.setattr(consumers, "require_separate_storage", lambda *args: None)
    state = SimpleNamespace(fault=None, commands=[])
    marker = (
        f"VQ_SH_ELF_IGNITION_LITERAL_CONSUMERS status=PASS "
        f"cases={len(declared['windows']) * len(consumers.SELECTORS) * len(consumers.INPUTS)} "
        f"windows={len(declared['windows'])}"
    )

    def command(args, **kwargs):
        state.commands.append(args)
        if args[0] == consumers.base.GCC:
            assert "-DVQ_PATCH_GATE=1" in args
            Path(args[args.index("-o") + 1]).write_bytes(b"controlled executable")
        if args[0] != consumers.base.RUN:
            return SimpleNamespace(stdout="")
        if state.fault == "gnu-failure":
            raise consumers.base.VerificationError("controlled simulator failure")
        if state.fault == "fixture":
            (Path(args[-1]).parent / "fixture.bin").write_bytes(b"changed fixture")
        elif state.fault == "executable":
            Path(args[-1]).write_bytes(b"changed executable")
        elif state.fault == "source":
            (source_dir / consumers.SOURCES[0]).write_bytes(b"changed source")
        elif state.fault == "consumed-source":
            (Path(args[-1]).parent / "consumed" / consumers.SOURCES[0]).write_bytes(
                b"changed private source"
            )
        stdout = marker + "\n"
        if state.fault == "missing-marker":
            stdout = ""
        elif state.fault == "duplicate-marker":
            stdout += stdout
        elif state.fault == "raw-evidence-stream":
            stdout = "raw observation\n" + stdout
        return SimpleNamespace(stdout=stdout)

    monkeypatch.setattr(consumers.base, "run_command", command)
    target = SimpleNamespace(stock_image=SimpleNamespace(data=image))
    return state, target, baseline, tmp_path, marker


def test_consumer_process_requires_a_complete_patch_only_terminal(consumers, consumer_process):
    state, target, baseline, directory, marker = consumer_process
    assert consumers.verify(target, baseline, directory) == marker
    assert any(args[0] == consumers.base.RUN for args in state.commands)


@pytest.mark.parametrize(
    "fault",
    (
        "gnu-failure",
        "fixture",
        "executable",
        "source",
        "consumed-source",
        "missing-marker",
        "duplicate-marker",
        "raw-evidence-stream",
    ),
)
def test_consumer_process_refuses_failed_or_changed_execution(consumers, consumer_process, fault):
    state, target, baseline, directory, _ = consumer_process
    state.fault = fault
    with pytest.raises((ValueError, consumers.base.VerificationError)):
        consumers.verify(target, baseline, directory)


@pytest.fixture
def lt_1me3b():
    return verify_live_tuning_1me3b


@pytest.mark.parametrize(
    ("name", "asm"),
    (
        (
            "uppercase-label-direct",
            "mov.l @(HCAN_TXACK1,pc),r1\nmov.l r0,@r1\n.align 4\nHCAN_TXACK1:\n.long 0xFFFFD830\n",
        ),
        (
            "register-copy-base",
            (
                "mov.l @(hcan_mb26,pc),r1\nmov r1,r2\nmov.l r0,@r2\n"
                ".align 4\nhcan_mb26:\n.long 0xFFFFDC40\n"
            ),
        ),
        (
            "pre-decrement-store",
            "mov.l @(hcan_mb22,pc),r1\nmov.l r0,@-r1\n.align 4\nhcan_mb22:\n.long 0xFFFFDBC4\n",
        ),
        (
            "displaced-load",
            "mov.l @(HCAN_REG,pc),r1\nmov.l @(0x4,r1),r0\n.align 4\nHCAN_REG:\n.long 0xFFFFD800\n",
        ),
        (
            "displaced-store-end-of-range",
            "mov.l @(hcan_top,pc),r1\nmov.l r0,@(0x4,r1)\n.align 4\nhcan_top:\n.long 0xFFFFDDF8\n",
        ),
    ),
)
def test_require_no_hcan_reg_movl_rejects_prohibited_32bit_accesses(lt_1me3b, name, asm):
    parsed = core_assembly.parse_source_text(asm, f"{name}.s", 0x001405A0, 0x00140600)
    with pytest.raises(lt_1me3b.VerificationError, match="prohibited 32-bit mov.l"):
        lt_1me3b.require_no_hcan_reg_movl({"unit": parsed})


def test_require_no_hcan_reg_movl_allows_16bit_and_overwritten_base(lt_1me3b):
    asm = (
        "mov.l @(HCAN_TXACK1,pc),r1\n"
        "mov.w @(0x8,r1),r0\n"
        "mov.l r1,@-r15\n"
        "mov r3,r1\n"
        "mov.l r0,@r1\n"
        "mov.l @(RAM_ADDR,pc),r2\n"
        "mov.l r0,@r2\n"
        ".align 4\n"
        "HCAN_TXACK1:\n"
        ".long 0xFFFFD830\n"
        "RAM_ADDR:\n"
        ".long 0xFFFF1000\n"
    )
    parsed = core_assembly.parse_source_text(asm, "valid.s", 0x001405A0, 0x00140600)
    lt_1me3b.require_no_hcan_reg_movl({"unit": parsed})


def test_expected_post_unmask_pc_handles_linear_bra_and_rejects_unsupported(lt_1me3b):
    parse = core_assembly.parse_source_text

    linear = parse("ldc r8,sr\nmov.l @r15+,r8\nrts\nnop\n", "linear.s", 0x00140600, 0x00140620)
    assert lt_1me3b._expected_post_unmask_pc(linear, 0x00140600) == 0x00140604

    bra_unit = parse(
        "ldc r3,sr\nbra target_lbl\nnop\nnop\ntarget_lbl:\nrts\nnop\n",
        "bra.s",
        0x00140600,
        0x00140620,
    )
    assert lt_1me3b._expected_post_unmask_pc(bra_unit, 0x00140600) == bra_unit.labels["target_lbl"]

    rts_unit = parse("ldc r3,sr\nrts\nnop\n", "rts.s", 0x00140600, 0x00140620)
    with pytest.raises(lt_1me3b.VerificationError, match="unsupported delayed transfer"):
        lt_1me3b._expected_post_unmask_pc(rts_unit, 0x00140600)

    missing_unit = parse("ldc r3,sr\n", "missing.s", 0x00140600, 0x00140620)
    with pytest.raises(lt_1me3b.VerificationError, match="missing instruction"):
        lt_1me3b._expected_post_unmask_pc(missing_unit, 0x00140600)


def test_assert_unstubbed_regions_intact_protects_owned_rom_and_startup_pools(lt_1me3b):
    layout = SimpleNamespace(owned_rom=SimpleNamespace(start=0x00140000, end=0x00142800))
    composed = bytes(0x00143000)
    lt_1me3b._assert_unstubbed_regions_intact(composed, composed, layout)

    protected_names = {name for name, _, _ in lt_1me3b.PROTECTED_UNSTUBBED_RANGES}
    assert {"stock_cold_pool", "stock_warm_pool"} <= protected_names

    for addr, expected_msg in (
        (0x00140000, "owned_rom"),
        (0x0002E18C, "stock_cold_pool"),
        (0x0002E098, "stock_warm_pool"),
        (0x000288B4, "stock_fused_interp"),
    ):
        mutated = bytearray(composed)
        mutated[addr] ^= 0xFF
        with pytest.raises(lt_1me3b.VerificationError, match=expected_msg):
            lt_1me3b._assert_unstubbed_regions_intact(bytes(mutated), composed, layout)


def test_verify_branch_outcomes_enforces_both_outcomes_and_exact_allowlist(lt_1me3b):
    st_a = SimpleNamespace(text="bt target_a")
    st_b = SimpleNamespace(text="bf target_b")
    branches = {
        0x140010: ("hooks", st_a, 0x140020),
        0x140548: ("wrappers", st_b, 0x140550),
    }
    allow = {"hooks": {}, "wrappers": {0x140548: ("fallthrough", "defensive guard")}}

    cov = lt_1me3b._verify_branch_outcomes(
        ("hooks", "wrappers"),
        branches,
        {0x140010: {"taken", "fallthrough"}, 0x140548: {"fallthrough"}},
        allowed_single_outcome=allow,
    )
    assert cov == {"hooks": (1, 1), "wrappers": (0, 1)}

    with pytest.raises(lt_1me3b.VerificationError, match="hooks 0x00140010"):
        lt_1me3b._verify_branch_outcomes(
            ("hooks", "wrappers"),
            branches,
            {0x140010: {"taken"}, 0x140548: {"fallthrough"}},
            allowed_single_outcome=allow,
        )

    with pytest.raises(lt_1me3b.VerificationError, match="stale single-outcome"):
        lt_1me3b._verify_branch_outcomes(
            ("hooks", "wrappers"),
            branches,
            {0x140010: {"taken", "fallthrough"}, 0x140548: {"taken", "fallthrough"}},
            allowed_single_outcome={"hooks": {0x140099: ("taken", "stale")}, "wrappers": {}},
        )


EXPECTED_MAP_HARNESS_COUNTS = {
    (): (132, 91, 12),
    ("ARCH_CVTC_DUAL",): (140, 99, 13),
    ("ARCH_CVTC_VVEL_INTAKE", "ARCH_IGN_GATED"): (168, 107, 13),
    ("ARCH_CVTC_VVEL_INTAKE", "ARCH_IGN_STATE", "ARCH_IGN_GATED"): (197, 136, 14),
    ("ARCH_CVTC_VVEL_INTAKE", "ARCH_IGN_STATE"): (195, 134, 14),
}


@pytest.mark.parametrize("layout_id", runtime_targets.NON_CANONICAL_LAYOUTS)
def test_orthogonal_map_harness_archetypes_and_headers_emit_arch_macros_only(layout_id, tmp_path):
    from tools.sh_elf_run import (
        _harness_bindings,
        verify_runtime_targets,
        verify_sh7059_ram_test,
    )

    profile = rom_address_profiles.profile_for_layout(layout_id)
    exp_defines: list[str] = []
    if profile.has_dual_cvtc:
        exp_defines.append("ARCH_CVTC_DUAL")
    elif profile.is_vq37:
        exp_defines.append("ARCH_CVTC_VVEL_INTAKE")
    if profile.has_ignition_state_surfaces:
        exp_defines.append("ARCH_IGN_STATE")
    if profile.has_gated_ignition:
        exp_defines.append("ARCH_IGN_GATED")

    defines, marker = verify_runtime_targets._map_harness_archetype(profile)
    assert defines == tuple(exp_defines)
    exp_cases, exp_adapters, exp_entries = EXPECTED_MAP_HARNESS_COUNTS[defines]
    assert f"cases={exp_cases} " in marker
    assert f"adapters={exp_adapters} " in marker
    assert marker.endswith(f" entries={exp_entries}")
    target = runtime_targets.load_layout_target(layout_id)
    header_name = _harness_bindings.write_map_bindings_header(target, tmp_path)
    header_text = (tmp_path / header_name).read_text(encoding="utf-8")
    assert "#define TARGET_" not in header_text
    assert "#ifndef TARGET_" not in header_text
    for macro in exp_defines:
        assert f"#define {macro} 1" in header_text
    assert "#define ARCH_ADAPTER_FAMILIES_INIT" in header_text
    assert "#define ARCH_PASS_THROUGHS_INIT" in header_text
    assert "#define ARCH_THROTTLE_SLOTS_INIT" in header_text
    if profile.is_sh7059:
        assert layout_id in verify_sh7059_ram_test.SPECS_BY_LAYOUT
    if profile.has_fused_ignition:
        assert layout_id in verify_ignition_consumers.STOCK_SOURCES_BY_LAYOUT


def test_two_tier_policy_deduplicates_siblings_and_selects_exemplar_tiers():
    from tools.sh_elf_run import _verify_map_switching_harness, verify_runtime_targets

    assert set(verify_runtime_targets.DEEP_GATE_LAYOUTS) == {
        "7mfk",
        "jk00d",
        "1nh0c",
        "jk78c",
        "1nd",
        "1me3b",
        "6ge0c",
    }
    for lid in ("7mfk", "jk00d", "1nh0c", "jk78c", "1nd", "1me3b", "6ge0c"):
        assert verify_runtime_targets.tier_for_layout(lid) == "deep"
    for lid in ("jk00c", "1ek7a", "1pn5a", "6ga0b"):
        assert verify_runtime_targets.tier_for_layout(lid) == "smoke"

    # Default full scope runs 1 canonical ROM per non-canonical code_layout_id (no sibling dupes).
    full_scope = _verify_map_switching_harness.resolve_gate_scope()
    expected_canonical = tuple(
        rom_address_profiles.profile_for_layout(lid).canonical_rom
        for lid in runtime_targets.NON_CANONICAL_LAYOUTS
    )
    assert full_scope.scope_label == "full"
    assert full_scope.native is True
    assert full_scope.relocated_roms == expected_canonical
    assert "1ND3B" not in full_scope.relocated_roms
    assert "JU66B" not in full_scope.relocated_roms

    # Layout-scoped resolutions.
    only_7mfk = _verify_map_switching_harness.resolve_gate_scope(layouts=("7mfk",))
    assert only_7mfk.scope_label == "layouts:7mfk"
    assert only_7mfk.native is True
    assert only_7mfk.relocated_roms == ()

    only_1ek7a = _verify_map_switching_harness.resolve_gate_scope(layouts=("1ek7a",))
    assert only_1ek7a.scope_label == "layouts:1ek7a"
    assert only_1ek7a.native is False
    assert only_1ek7a.relocated_roms == ("1EK7A",)

    only_1me3b = _verify_map_switching_harness.resolve_gate_scope(layouts=("1me3b",))
    assert only_1me3b.scope_label == "layouts:1me3b"
    assert only_1me3b.native is False
    assert only_1me3b.relocated_roms == ("1ME3B",)


def test_layouts_and_tier_cli_flags_scope_pipeline_stages(pipeline, monkeypatch, capsys):
    driver, events = pipeline
    calls = []
    fleet_calls = []

    def runtime(**kwargs):
        calls.append((kwargs["roms"], kwargs.get("tier")))
        return [{"dynamic_cases": 17}]

    def fleet(**kwargs):
        fleet_calls.append((kwargs.get("layouts"), kwargs.get("tier")))
        return {"layouts": 1, "elves": 2, "deep_elves": 2, "smoke_elves": 0, "checks": 120}

    monkeypatch.setattr(sys.modules["tools.sh_elf_run.verify_runtime_targets"], "verify", runtime)
    monkeypatch.setattr(sys.modules["tools.sh_elf_run.verify_live_tuning_fleet"], "verify", fleet)

    # 1. --layouts 1ek7a skips 7mfk stages and live_tuning_1me3b.
    assert driver.main(["--layouts", "1ek7a"]) == 0
    report = capsys.readouterr().out
    assert _stages(report) == [
        "toolchain",
        "simulator_memory",
        "simulator_irq",
        "eep_kernel",
        "delay_slot_probe",
        "relocated_runtime_targets",
        "live_tuning_fleet",
    ]
    assert calls[-1] == (("1EK7A",), "auto")
    assert fleet_calls[-1] == (("1ek7a",), "auto")
    assert "VQ_SH_ELF_VERIFY status=PASS scope=layouts:1ek7a " in report

    # 2. --layouts 7mfk skips relocated_runtime_targets and live_tuning_1me3b.
    events.clear()
    assert driver.main(["--layouts", "7mfk"]) == 0
    report_7mfk = capsys.readouterr().out
    assert "relocated_runtime_targets" not in _stages(report_7mfk)
    assert "live_tuning_1me3b" not in _stages(report_7mfk)
    assert "live_tuning_fleet" in _stages(report_7mfk)
    assert fleet_calls[-1] == (("7mfk",), "auto")
    assert "VQ_SH_ELF_VERIFY status=PASS scope=layouts:7mfk " in report_7mfk

    # 3. --layouts 1me3b --tier smoke skips standalone live_tuning_1me3b.
    events.clear()
    assert driver.main(["--layouts", "1me3b", "--tier", "smoke"]) == 0
    report_smoke = capsys.readouterr().out
    assert "relocated_runtime_targets" in _stages(report_smoke)
    assert "live_tuning_1me3b" not in _stages(report_smoke)
    assert "live_tuning_fleet" in _stages(report_smoke)
    assert calls[-1] == (("1ME3B",), "smoke")
    assert fleet_calls[-1] == (("1me3b",), "smoke")

    # 4. --layouts 1me3b --tier deep runs standalone live_tuning_1me3b.
    events.clear()
    assert driver.main(["--layouts", "1me3b", "--tier", "deep"]) == 0
    report_deep = capsys.readouterr().out
    assert "live_tuning_1me3b" in _stages(report_deep)
    assert "live_tuning_fleet" in _stages(report_deep)
    assert calls[-1] == (("1ME3B",), "deep")
    assert fleet_calls[-1] == (("1me3b",), "deep")

    # 5. Single --rom deep gate qualification defaults to deep under auto,
    # while explicit --tier smoke still overrides it.
    events.clear()
    assert driver.main(["--rom", "1EK7A"]) == 0
    assert calls[-1] == (("1EK7A",), "deep")
    assert fleet_calls[-1] == (("1ek7a",), "deep")

    events.clear()
    assert driver.main(["--rom", "1EK7A", "--tier", "smoke"]) == 0
    assert calls[-1] == (("1EK7A",), "smoke")
    assert fleet_calls[-1] == (("1ek7a",), "smoke")

    # 6. Mutually exclusive --rom + --layouts and unknown layout fail closed.
    with pytest.raises(SystemExit) as err_both:
        driver.main(["--rom", "1EK7A", "--layouts", "1ek7a"])
    assert err_both.value.code == 2
    assert driver.main(["--layouts", "unknown_layout"]) == 1
    assert "VQ_SH_ELF_VERIFY status=FAIL" in capsys.readouterr().err


def test_smoke_tier_skips_negative_sweeps_and_runs_static_sh7059_and_ignition_checks(
    monkeypatch,
):
    from tools.sh_elf_run import verify_runtime_targets, verify_sh7059_ram_test

    target = runtime_targets.load_layout_target("1ek7a")
    recorded = {}

    monkeypatch.setattr(
        verify_runtime_targets,
        "_assemble_stage",
        lambda req: dict(req.tracked),
    )
    monkeypatch.setattr(
        verify_runtime_targets.map_switching,
        "validate_instruction_semantics",
        lambda *args, **kwargs: SimpleNamespace(instructions=2230),
    )

    def _fake_compose_and_lock(t, _map_b, _can_b):
        can_data = bytearray(t.stock_image.data)
        if t.telemetry_layout is not None:
            can_hook = t.telemetry_layout.hook_by_key["coherent_snapshot_call"]
            main_entry = t.telemetry_layout.code_region_by_key["main_wrapper"].entry
            can_data[can_hook.address : can_hook.address + 4] = main_entry.to_bytes(4, "big")
        return (
            SimpleNamespace(data=bytes(t.stock_image.data), sha256="deadbeef"),
            SimpleNamespace(data=bytes(can_data), sha256="deadbeef"),
        )

    monkeypatch.setattr(verify_runtime_targets, "_compose_and_lock", _fake_compose_and_lock)
    monkeypatch.setattr(
        verify_runtime_targets,
        "_build_dynamic_fixture",
        lambda *args, **kwargs: (bytes(target.stock_image.data), 60, 0, 5624, 14),
    )
    monkeypatch.setattr(
        verify_runtime_targets,
        "_build_p3_map_fixture",
        lambda *args, **kwargs: (bytes(target.stock_image.data), 0, 0),
    )

    def _fake_harnesses(*args, run_negatives=True, **kwargs):
        recorded["run_negatives"] = run_negatives
        return ("VQ_SH_ELF_MAP_SWITCHING status=PASS cases=403",)

    monkeypatch.setattr(verify_runtime_targets, "_run_harnesses", _fake_harnesses)
    monkeypatch.setattr(
        verify_ignition_consumers,
        "declaration",
        lambda t: (
            recorded.update(ign_static=True)
            or {"windows": [1, 2, 3], "source": "stock_1ek7a_ignition_consumers.s"}
        ),
    )
    monkeypatch.setattr(
        verify_ignition_consumers,
        "require_reconstruction",
        lambda declared, image, directory, source: recorded.update(
            ign_reconstruct=source.name == declared["source"]
        ),
    )
    monkeypatch.setattr(
        verify_ignition_consumers,
        "verify",
        lambda *args, **kwargs: recorded.update(ign_dynamic=True) or "PASS",
    )
    monkeypatch.setattr(
        verify_sh7059_ram_test,
        "verify_static",
        lambda *args, **kwargs: recorded.update(ram_static=True) or "STATIC_PASS",
    )
    monkeypatch.setattr(
        verify_sh7059_ram_test,
        "verify",
        lambda *args, **kwargs: recorded.update(ram_dynamic=True) or "DYNAMIC_PASS",
    )

    smoke_res = verify_runtime_targets.verify_target("1EK7A", emit=False, tier="auto")
    assert smoke_res["tier"] == "smoke"
    assert smoke_res["layout_id"] == "1ek7a"
    assert recorded == {
        "run_negatives": False,
        "ign_static": True,
        "ign_reconstruct": True,
        "ram_static": True,
    }

    recorded.clear()
    deep_res = verify_runtime_targets.verify_target("1EK7A", emit=False, tier="deep")
    assert deep_res["tier"] == "deep"
    assert recorded == {"run_negatives": True, "ign_dynamic": True, "ram_dynamic": True}


def test_sh7059_ram_test_verify_static_passes_and_rejects_corrupted_witness():
    from tools.sh_elf_run import verify_runtime_targets, verify_sh7059_ram_test

    target = runtime_targets.load_layout_target("1ek7a")
    composed = bytes(target.stock_image.data)
    marker = verify_sh7059_ram_test.verify_static(target, composed, composed)
    assert "VQ_SH_ELF_SH7059_RAM_TEST_STATIC status=PASS" in marker
    assert "layout=1ek7a" in marker
    assert "group=1me3b_baseline" in marker

    # Corrupting the Service 0xA0/01 witness opcode fails static verification.
    spec = verify_sh7059_ram_test.SPECS_BY_LAYOUT["1ek7a"]
    damaged = bytearray(composed)
    damaged[spec["chcr0_pc"]] ^= 0xFF
    with pytest.raises(verify_runtime_targets.VerificationError, match="alters stock 0xA0/01"):
        verify_sh7059_ram_test.verify_static(target, bytes(damaged), bytes(damaged))


def test_sh7059_ram_test_parameterized_codegen_groups_and_nmi_handlers():
    """Verify all 4 SH7059 Service 0xA0/01 codegen groups and 106 B / 110 B NMI handlers."""
    from romcore import rom_homology
    from romcore.layout_model import load_layout_model

    from tools.sh_elf_run import verify_runtime_targets, verify_sh7059_ram_test

    model = load_layout_model()
    images = rom_homology.load_images()
    expected_groups = {
        "1nd": ("1me3b_baseline", 106, 40, 0x4D0E),
        "1me3b": ("1me3b_baseline", 106, 40, 0x4D0E),
        "1ek7a": ("1me3b_baseline", 106, 40, 0x4D0E),
        "3wj0c": ("gen_d_r2", 106, 40, 0x4D0E),
        "6ga0b": ("gen_d_r2", 106, 40, 0x4D0E),
        "6gc0b": ("gen_d_r2", 106, 40, 0x4D0E),
        "6wa0b": ("gen_d_6wa0b", 106, 40, 0x410E),
        "6ge0c": ("gen_d_r7", 110, 44, 0x420E),
        "6gg0c": ("gen_d_r7", 110, 44, 0x420E),
    }
    for layout_id, (exp_grp, exp_nmi_size, exp_frame, exp_unmask) in expected_groups.items():
        rom = model.by_code_layout[layout_id].canonical_rom
        data = images[rom].data
        located = verify_sh7059_ram_test.locate_service_a001_witnesses(
            data, layout_id=layout_id, rom=rom
        )
        assert located.codegen_group == exp_grp
        assert located.nmi.size_bytes == exp_nmi_size
        assert located.nmi.stack_frame_bytes == exp_frame
        assert located.nmi.zero_ecu_ram is True
        actual_unmask = int.from_bytes(data[located.unmask_pc : located.unmask_pc + 2], "big")
        assert actual_unmask == exp_unmask
        if layout_id in verify_sh7059_ram_test.SPECS_BY_LAYOUT:
            spec = verify_sh7059_ram_test.SPECS_BY_LAYOUT[layout_id]
            assert located.mode_cmp_pc == spec["mode_cmp_pc"]
            assert located.chcr0_pc == spec["chcr0_pc"]
            assert located.unmask_pc == spec["unmask_pc"]
            assert located.cursor_store_pc == spec["cursor_store_pc"]
            assert located.cursor_store_word == spec["cursor_store_word"]

    # Corrupting NMI handler must fail closed.
    bad_6ge0c = bytearray(images["6GE0C"].data)
    nmi_addr = int.from_bytes(bad_6ge0c[0x20030:0x20034], "big")
    bad_6ge0c[nmi_addr + 4] ^= 0xFF
    with pytest.raises(verify_runtime_targets.VerificationError, match="unrecognized SH7059 NMI"):
        verify_sh7059_ram_test.verify_nmi_handler(bytes(bad_6ge0c), rom="6GE0C")


def test_ignition_consumers_bra_bridge_resolution_and_fail_closed():
    """Verify 6GE0C bra+nop return-boundary bridge detection and fail-closed guards."""
    target = runtime_targets.load_layout_target("6ge0c")
    image = bytes(target.stock_image.data)
    declared = verify_ignition_consumers.declaration(target)

    ref_win = next(w for w in declared["windows"] if w["load"] == 0x811D4)
    assert ref_win["end"] == 0x811DA
    assert ref_win["return_boundary_at"] == 0x811EC
    assert (0x811DA, 0x811DE) in declared["code"]

    window_ends = {w["end"] for w in declared["windows"]}
    assert verify_ignition_consumers._bra_bridge_target(image, 0x811DA, window_ends) == 0x811EC

    # 1. Non-nop delay slot in the bra bridge must fail closed (no bridge -> overlap error).
    non_nop = bytearray(image)
    non_nop[0x811DC:0x811DE] = (0x677D).to_bytes(2, "big")
    assert (
        verify_ignition_consumers._bra_bridge_target(bytes(non_nop), 0x811DA, window_ends) is None
    )
    bad_windows = [dict(w) for w in declared["windows"]]
    bad_code = verify_ignition_consumers._resolve_return_boundaries(
        bad_windows, set(declared["pools"]), set(declared["stock_spans"]), bytes(non_nop)
    )
    bad_ref = next(w for w in bad_windows if w["load"] == 0x811D4)
    assert bad_ref["return_boundary_at"] == 0x811DA
    assert (0x811DA, 0x811DE) not in bad_code
    with pytest.raises(ValueError, match="overlaps"):
        verify_ignition_consumers.prepare_fixture(
            {**declared, "windows": bad_windows, "code": bad_code},
            bytes(non_nop),
            bytes(non_nop),
            {},
        )

    # 2. Branch targeting an address outside window_ends (0xA006 -> 0x811EA) must fail closed.
    bad_target = bytearray(image)
    bad_target[0x811DA:0x811DC] = (0xA006).to_bytes(2, "big")
    assert (
        verify_ignition_consumers._bra_bridge_target(bytes(bad_target), 0x811DA, window_ends)
        is None
    )
    bad_windows2 = [dict(w) for w in declared["windows"]]
    bad_code2 = verify_ignition_consumers._resolve_return_boundaries(
        bad_windows2, set(declared["pools"]), set(declared["stock_spans"]), bytes(bad_target)
    )
    with pytest.raises(ValueError, match="overlaps"):
        verify_ignition_consumers.prepare_fixture(
            {**declared, "windows": bad_windows2, "code": bad_code2},
            bytes(bad_target),
            bytes(bad_target),
            {},
        )
