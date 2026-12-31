"""Dynamic GDB 16.3 SH-2E execution gate for decoupled & cross-mode archetype builds.

Executes unmodified Layer-0 ``build_rom()`` images under ``sh-elf-run`` with
``VQ_SH_HIGH_RAM_BASE=0x01000000`` for four non-canonical archetype combinations:
1. ``7mfk`` standalone Rotational Idle (``SIBLING_HAS_MAP_SWITCHING=0``,
   ``SIBLING_HAS_LAUNCH_CONTROL=0``), proving ``observed_valid_frame_since_reset``
   via ``ri_rx_dispatch_wrapper`` and safe misfire-latch release without LC.
2. ``7mfk`` standalone Launch Control (``SIBLING_HAS_MAP_SWITCHING=0``).
3. ``7mfk`` standalone Live Tuning (``LT_STANDALONE_CAN=1, LT_HAS_EARLY_RAM_INIT=0``)
   with custom ``base_can_id=0x6A0``.
4. ``1me3b`` layered CAN Telemetry + Live Tuning (``LT_STANDALONE_CAN=0``,
   ``LT_HAS_EARLY_RAM_INIT=1``, ``LT_VQ37_LIMITERS=1``) with custom ``base_can_id=0x6B0``.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

from patches import (
    launch_control,
    layout_build_spec,
    rom_address_profiles,
    rotational_idle,
    runtime_targets,
)
from tools.rom_builder import BuildRequest
from tools.rom_builder import build_rom as layer0_build_rom
from tools.sh_elf_run import verify_map_switching as base_verifier
from tools.sh_elf_run.elf_storage_layout import ELFStorageError, require_separate_storage

if TYPE_CHECKING:
    from collections.abc import Mapping

__all__ = [
    "HARNESS_SOURCE",
    "VerificationError",
    "verify",
]

TOOL_DIR = Path(__file__).resolve().parent
HARNESS_SOURCE = TOOL_DIR / "decoupled_archetypes_harness.c"
INVOKE_SOURCE = TOOL_DIR / "invoke.s"
STUB_LOG_ADDR = 0x0100FE00


class VerificationError(RuntimeError):
    """Raised when a decoupled archetype execution check fails."""


def _assemble_stub(address: int, body: str, build_dir: Path, name: str) -> bytes:
    src_path = build_dir / f"{name}.s"
    obj_path = build_dir / f"{name}.o"
    raw_path = build_dir / f"{name}.bin"
    pad = address & 3
    prefix = ".section .text\n" + (".word 0x0009\n" if pad == 2 else "")
    src_path.write_text(prefix + body + "\n", encoding="utf-8")
    base_verifier.run_command(
        [
            base_verifier.AS,
            "--big",
            "--isa=sh2e",
            "--fatal-warnings",
            "-o",
            str(obj_path),
            str(src_path),
        ]
    )
    base_verifier.run_command(
        [base_verifier.OBJCOPY, "-O", "binary", "-j", ".text", str(obj_path), str(raw_path)]
    )
    return raw_path.read_bytes()[pad:]


def _counter_stub(slot_addr: int, *, return_val: int | None = None) -> str:
    ret_line = f"mov #{return_val}, r0\n" if return_val is not None else ""
    return f"""
        mov.l 1f, r1
        mov.l @r1, r0
        add #1, r0
        mov.l r0, @r1
        {ret_line}rts
        nop
        .align 4
    1:  .long {slot_addr:#x}
    """


@dataclass(frozen=True)
class _CaseSpec:
    name: str
    macro: str
    fixture: bytearray
    stubs: Mapping[int, str]
    defines: Mapping[str, int]


def _run_case_elf(case: _CaseSpec, build_dir: Path, *, verbose: bool) -> int:
    case_dir = build_dir / case.name
    case_dir.mkdir(parents=True, exist_ok=True)
    for addr, body in case.stubs.items():
        code = _assemble_stub(addr, body, case_dir, f"stub_{addr:08x}")
        case.fixture[addr : addr + len(code)] = code

    header_lines = [f'#define DECOUPLED_CASE_NAME "{case.name}"']
    header_lines.extend(f"#define {key} 0x{val:08X}U" for key, val in sorted(case.defines.items()))
    (case_dir / "decoupled_case.h").write_text("\n".join(header_lines) + "\n", encoding="utf-8")

    fixture_path = case_dir / f"{case.name}.sim-fixture"
    rom_obj = case_dir / f"{case.name}-rom.o"
    fixture_path.write_bytes(bytes(case.fixture))
    base_verifier.run_command(
        [
            base_verifier.OBJCOPY,
            "-I",
            "binary",
            "-O",
            "elf32-sh",
            "-B",
            "sh",
            "--rename-section",
            ".data=.rom,alloc,load,code,data,contents",
            str(fixture_path),
            str(rom_obj),
        ]
    )
    invoke_obj = case_dir / "invoke.o"
    base_verifier.run_command(
        [
            base_verifier.AS,
            "--big",
            "--isa=sh2e",
            "--fatal-warnings",
            "-o",
            str(invoke_obj),
            str(INVOKE_SOURCE),
        ]
    )
    driver_base = max(base_verifier.DRIVER_TEXT_BASE, len(case.fixture) + 0x10000)
    elf_path = case_dir / f"{case.name}.elf"
    base_verifier.run_command(
        [
            base_verifier.GCC,
            "-m2e",
            "-mb",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-D{case.macro}",
            f"-I{case_dir}",
            f"-Wl,-Ttext-segment={driver_base:#x}",
            "-Wl,--section-start=.rom=0",
            "-o",
            str(elf_path),
            str(HARNESS_SOURCE),
            str(invoke_obj),
            str(rom_obj),
        ],
        timeout=120,
    )
    try:
        require_separate_storage(elf_path, ((base_verifier.TEST_RAM_BASE, 65536),))
    except (ELFStorageError, OSError) as error:
        raise VerificationError(f"{case.name} ELF storage: {error}") from error

    env = {k: v for k, v in os.environ.items() if not k.startswith("VQ_SH_")}
    env["VQ_SH_HIGH_RAM_BASE"] = f"{base_verifier.TEST_RAM_BASE:#x}"
    proc = subprocess.run(  # noqa: S603
        [base_verifier.RUN, f"--memory-region={base_verifier.TEST_RAM_BASE:#x},64k", str(elf_path)],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )
    output = proc.stdout + proc.stderr
    if proc.returncode != 0:
        raise VerificationError(f"{case.name}: sh-elf-run exited {proc.returncode}:\n{output}")
    match = re.search(
        rf"^VQ_SH_ELF_DECOUPLED status=PASS case={re.escape(case.name)} checks=([1-9][0-9]*)$",
        output,
        re.MULTILINE,
    )
    if not match:
        raise VerificationError(f"{case.name}: missing PASS marker:\n{output}")
    checks = int(match.group(1))
    if verbose:
        print(output.strip())
    return checks


def _verify_ri_standalone(build_dir: Path, *, verbose: bool) -> int:
    target = runtime_targets.load_runtime_target("JK08A")
    spec = layout_build_spec.build_layout_spec("JK08A")
    bundle = layout_build_spec.load_default_bundle()
    ri_cfg = rotational_idle.Calibration(enabled_maps=0x01).to_bytes()
    built = layer0_build_rom(
        target.stock_image.data,
        spec,
        bundle,
        BuildRequest(features=("rotational_idle",), configs={"RI_CFG": ri_cfg}),
    )
    syms = built.plan.symbols_by_feature["rotational_idle"]
    stubs = {
        syms["NEXT_STARTUP_INITIALIZER"]: _counter_stub(STUB_LOG_ADDR + 0x00),
        syms["RI_STOCK_RX_DISPATCH"]: _counter_stub(STUB_LOG_ADDR + 0x04),
        syms["RI_INJ_STOCK_CALLEE"]: _counter_stub(STUB_LOG_ADDR + 0x08),
    }
    defines = {
        "STUB_LOG_ADDR": STUB_LOG_ADDR,
        "STUB_STARTUP_ADDR": STUB_LOG_ADDR + 0x00,
        "STUB_RX_DISPATCH_ADDR": STUB_LOG_ADDR + 0x04,
        "STUB_INJ_CALLEE_ADDR": STUB_LOG_ADDR + 0x08,
        "RI_STATE_RAM_ADDR": syms["RI_STATE_RAM"],
        "RI_STARTUP_ENTRY": syms["RI_STARTUP_WRAPPER_ORG"],
        "RI_RX_DISPATCH_ENTRY": syms["RI_RX_DISPATCH_WRAPPER_ORG"],
        "RI_ENGINE_ENTRY": syms["RI_ENGINE_ORG"],
        "RI_INJECTOR_ENTRY": syms["RI_INJECTOR_HOOK_ORG"],
        "RI_PORT_STATE_ADDR": syms["RI_PORT_STATE"],
        "RI_PORT_READY_MASK_VAL": syms["RI_PORT_READY_MASK"],
        "RI_HCAN1_STATE_ADDR": syms["RI_HCAN1_STATE"],
        "RI_HCAN1_INIT_MASK_VAL": syms["RI_HCAN1_INIT_MASK"],
        "RI_PN_BYTE_ADDR": syms["RI_PN_BYTE"],
        "RI_TCM_TARGET_GEAR_ADDR": syms["RI_TCM_TARGET_GEAR"],
        "RI_TCM_CURRENT_GEAR_ADDR": syms["RI_TCM_CURRENT_GEAR"],
        "RI_RPM_WORD_ADDR": syms["RI_RPM_WORD"],
        "RI_APP1_ADDR_VAL": syms["RI_APP1_ADDR"],
        "RI_APP2_ADDR_VAL": syms["RI_APP2_ADDR"],
        "RI_BRAKE_BYTE_ADDR": syms["RI_BRAKE_BYTE"],
        "RI_ASCD_STATUS_ADDR": syms["RI_ASCD_STATUS"],
        "RI_BUTTON_STATE_ADDR": syms["RI_BUTTON_STATE"],
        "RI_APC_MODE_ADDR": syms["RI_APC_MODE"],
        "RI_RX_STATE_ADDR_VAL": syms["RI_RX_STATE_ADDR"],
        "RI_RX_NEW_FRAME_MASK_VAL": syms["RI_RX_NEW_FRAME_MASK"],
        "RI_RX_RAW_SPEED_ADDR": syms["RI_RX_RAW_SPEED"],
        "RI_MISFIRE_LATCH_ADDR": syms["RI_MISFIRE_LATCH"],
        "RI_INJ_PENDING_MASK_ADDR": syms["RI_INJ_PENDING_MASK"],
    }
    return _run_case_elf(
        _CaseSpec("ri_standalone", "CASE_RI_STANDALONE", bytearray(built.data), stubs, defines),
        build_dir,
        verbose=verbose,
    )


def _verify_lc_standalone(build_dir: Path, *, verbose: bool) -> int:
    target = runtime_targets.load_runtime_target("JK08A")
    spec = layout_build_spec.build_layout_spec("JK08A")
    bundle = layout_build_spec.load_default_bundle()
    slots = (
        launch_control.Slot(
            stationary_rpm_native=288,
            stationary_soft_width_native=20,
            rolling_ki=4,
            stationary_trim=30,
            rolling_trim=25,
            floor_command=120,
        ),
        launch_control.Slot(),
        launch_control.Slot(),
        launch_control.Slot(),
        launch_control.Slot(),
    )
    lc_cfg = launch_control.Calibration(
        stationary_enable_mask=0x01,
        rolling_enable_mask=0x01,
        slots=slots,
    ).to_bytes()
    built = layer0_build_rom(
        target.stock_image.data,
        spec,
        bundle,
        BuildRequest(features=("launch_control",), configs={"LC_CFG": lc_cfg}),
    )
    syms = built.plan.symbols_by_feature["launch_control"]
    stubs = {
        syms["NEXT_STARTUP_INITIALIZER"]: _counter_stub(STUB_LOG_ADDR + 0x00),
        syms["NEXT_FEEDBACK_SERIALIZER"]: _counter_stub(STUB_LOG_ADDR + 0x04),
        syms["NEXT_TACH_180"]: _counter_stub(STUB_LOG_ADDR + 0x08),
    }
    defines = {
        "STUB_LOG_ADDR": STUB_LOG_ADDR,
        "STUB_STARTUP_ADDR": STUB_LOG_ADDR + 0x00,
        "STUB_FEEDBACK_ADDR": STUB_LOG_ADDR + 0x04,
        "STUB_TACH_180_ADDR": STUB_LOG_ADDR + 0x08,
        "LC_BASE_RAM_ADDR": syms["LC_BASE_RAM"],
        "LC_EXT_RAM_ADDR": syms["LC_EXT_RAM"],
        "LC_ADJ_RAM_ADDR": syms["LC_ADJ_RAM"],
        "LC_STARTUP_ENTRY": syms["LC_STARTUP_WRAPPER_ORG"],
        "LC_ENGINE_ENTRY": syms["LC_ENGINE_ORG"],
        "LC_LIVE_ADJUST_ENTRY": syms["LC_LIVE_ADJUST_ORG"],
        "LC_FEEDBACK_ENTRY": syms["LC_FEEDBACK_ARBITER_ORG"],
        "LC_TACH_180_ENTRY": syms["LC_TACH_180_ORG"],
        "LC_PORT_STATE_ADDR": syms["LC_PORT_STATE"],
        "LC_PORT_READY_MASK_VAL": syms["LC_PORT_READY_MASK"],
        "LC_HCAN1_STATE_ADDR": syms["LC_HCAN1_STATE"],
        "LC_HCAN1_INIT_MASK_VAL": syms["LC_HCAN1_INIT_MASK"],
        "LC_VEHICLE_SPEED_ADDR": syms["LC_VEHICLE_SPEED"],
        "LC_RX_RAW_SPEED_ADDR": syms["LC_RX_RAW_SPEED"],
        "LC_RX_SPEED_AGE_ADDR": syms["LC_RX_SPEED_AGE"],
        "LC_BUTTON_STATE_ADDR": syms["LC_BUTTON_STATE"],
        "LC_ASCD_STATUS_ADDR": syms["LC_ASCD_STATUS"],
        "LC_BRAKE_BYTE_ADDR": syms["LC_BRAKE_BYTE"],
        "LC_BRAKE_MASK_VAL": syms["LC_BRAKE_MASK"],
        "LC_PEDAL_ADDR_VAL": syms["LC_PEDAL_ADDR"],
        "LC_RPM_ADDR_VAL": syms["LC_RPM_ADDR"],
        "LC_COOLANT_INDEX_ADDR": syms["LC_COOLANT_INDEX"],
        "LC_APC_MODE_ADDR": syms["LC_APC_MODE"],
        "LC_CRANK_SYNC_ADDR": syms["LC_CRANK_SYNC_STATE"],
        "LC_SYNC_READY_MASK_VAL": syms["LC_SYNC_READY_MASK"],
        "LC_IGN_OUTPUT_ADDR": syms["LC_IGN_OUTPUT_STATE"],
        "LC_IGN_OUTPUT_MASK_VAL": syms["LC_IGN_OUTPUT_MASK"],
        "LC_DWELL_VETO_ADDR": syms["LC_DWELL_VETO_FLAG"],
    }
    return _run_case_elf(
        _CaseSpec("lc_standalone", "CASE_LC_STANDALONE", bytearray(built.data), stubs, defines),
        build_dir,
        verbose=verbose,
    )


def _verify_lt_7mfk_standalone(build_dir: Path, *, verbose: bool) -> int:
    target = runtime_targets.load_runtime_target("JK08A")
    spec = layout_build_spec.build_layout_spec("JK08A")
    bundle = layout_build_spec.load_default_bundle()
    built = layer0_build_rom(
        target.stock_image.data,
        spec,
        bundle,
        BuildRequest(features=("live_tuning",), base_can_id=0x6A0),
    )
    syms = built.plan.symbols_by_feature["live_tuning"]
    wrap_org = syms["LT_WRAPPERS_ORG"]
    stubs = {
        syms["NEXT_STARTUP_INITIALIZER"]: _counter_stub(STUB_LOG_ADDR + 0x00),
        syms["LT_HCAN1_INIT_STOCK"]: _counter_stub(STUB_LOG_ADDR + 0x04),
        syms["LT_MAIN_STOCK"]: _counter_stub(STUB_LOG_ADDR + 0x08),
        syms["LT_STOCK_SLE1_ISR"]: _counter_stub(STUB_LOG_ADDR + 0x0C),
    }
    defines = {
        "STUB_LOG_ADDR": STUB_LOG_ADDR,
        "STUB_STARTUP_ADDR": STUB_LOG_ADDR + 0x00,
        "STUB_HCAN_INIT_ADDR": STUB_LOG_ADDR + 0x04,
        "STUB_MAIN_ADDR": STUB_LOG_ADDR + 0x08,
        "STUB_SLE1_ADDR": STUB_LOG_ADDR + 0x0C,
        "LT_STATE_RAM_ADDR": syms["LT_STATE_RAM"],
        "LT_STARTUP_ENTRY": wrap_org + 0x00,
        "LT_HCAN_INIT_ENTRY": wrap_org + 0xA0,
        "LT_MAIN_ENTRY": wrap_org + 0x180,
        "LT_SLE1_ENTRY": wrap_org + 0x300,
        "LT_RX_MAILBOX_ADDR": syms["LT_RX_MAILBOX"],
        "LT_TX_MAILBOX_ADDR": syms["LT_TX_MAILBOX"],
        "LT_RXPR_ADDR": syms["LT_RXPR"],
        "LT_TXPR_ADDR": syms["LT_TXPR"],
        "LT_TXACK_ADDR": syms["LT_TXACK"],
        "LT_TX_MBIMR_ADDR": syms["LT_TX_MBIMR"],
        "LT_RX_MASK_VAL": syms["LT_RX_MASK"],
        "LT_TX_MASK_VAL": syms["LT_TX_MASK"],
        "LT_CTRL0_RX_VAL": syms["LT_CTRL0_RX"],
        "LT_CTRL0_TX_VAL": syms["LT_CTRL0_TX"],
    }
    return _run_case_elf(
        _CaseSpec(
            "lt_7mfk_standalone", "CASE_LT_7MFK_STANDALONE", bytearray(built.data), stubs, defines
        ),
        build_dir,
        verbose=verbose,
    )


def _verify_lt_1me3b_layered(build_dir: Path, *, verbose: bool) -> int:
    target = runtime_targets.load_runtime_target("1ME3B")
    prof = rom_address_profiles.profile_for_rom("1ME3B")
    prof_ct = replace(prof, capabilities=replace(prof.capabilities, can_telemetry=True))
    spec = layout_build_spec.build_layout_spec("1ME3B", profile=prof_ct)
    bundle = layout_build_spec.load_default_bundle()
    built = layer0_build_rom(
        target.stock_image.data,
        spec,
        bundle,
        BuildRequest(features=("can_telemetry", "live_tuning"), base_can_id=0x6B0),
    )
    syms = built.plan.symbols_by_feature["live_tuning"]
    wrap_org = syms["LT_WRAPPERS_ORG"]
    stubs = {
        syms["NEXT_STARTUP_INITIALIZER"]: _counter_stub(STUB_LOG_ADDR + 0x00),
        syms["LT_EARLY_RAM_INIT_STOCK"]: _counter_stub(STUB_LOG_ADDR + 0x04),
        syms["LT_WARM_RAM_INIT_STOCK"]: _counter_stub(STUB_LOG_ADDR + 0x08),
        syms["LT_MAIN_STOCK"]: _counter_stub(STUB_LOG_ADDR + 0x0C),
        syms["LT_STOCK_SLE1_ISR"]: _counter_stub(STUB_LOG_ADDR + 0x10),
        syms["CAN_CONTROL_POLL_ORG"]: _counter_stub(STUB_LOG_ADDR + 0x14),
        syms["CAN_CAPTURE_ORG"]: _counter_stub(STUB_LOG_ADDR + 0x18),
        syms["CAN_COMPLETION_ORG"]: _counter_stub(STUB_LOG_ADDR + 0x1C),
    }
    defines = {
        "STUB_LOG_ADDR": STUB_LOG_ADDR,
        "STUB_STARTUP_ADDR": STUB_LOG_ADDR + 0x00,
        "STUB_EARLY_ADDR": STUB_LOG_ADDR + 0x04,
        "STUB_WARM_ADDR": STUB_LOG_ADDR + 0x08,
        "STUB_MAIN_ADDR": STUB_LOG_ADDR + 0x0C,
        "STUB_SLE1_ADDR": STUB_LOG_ADDR + 0x10,
        "STUB_CAN_POLL_ADDR": STUB_LOG_ADDR + 0x14,
        "STUB_CAN_CAPTURE_ADDR": STUB_LOG_ADDR + 0x18,
        "STUB_CAN_COMPLETION_ADDR": STUB_LOG_ADDR + 0x1C,
        "LT_STATE_RAM_ADDR": syms["LT_STATE_RAM"],
        "CAN_TX_ACTIVE_ADDR": syms["CAN_TX_ACTIVE"],
        "LT_STARTUP_ENTRY": wrap_org + 0x00,
        "LT_EARLY_ENTRY": wrap_org + 0x10,
        "LT_WARM_ENTRY": wrap_org + 0x20,
        "LT_MAIN_ENTRY": wrap_org + 0x80,
        "LT_SLE1_ENTRY": wrap_org + 0x1C0,
        "LT_RX_MAILBOX_ADDR": syms["LT_RX_MAILBOX"],
        "LT_TX_MAILBOX_ADDR": syms["LT_TX_MAILBOX"],
        "LT_RXPR_ADDR": syms["LT_RXPR"],
        "LT_TXPR_ADDR": syms["LT_TXPR"],
        "LT_TXACK_ADDR": syms["LT_TXACK"],
        "LT_RX_MASK_VAL": syms["LT_RX_MASK"],
        "LT_TX_MASK_VAL": syms["LT_TX_MASK"],
        "LT_LAYERED_TX_CTRL0_VAL": (0x6B0 + 0x0E) << 4,
    }
    return _run_case_elf(
        _CaseSpec(
            "lt_1me3b_layered", "CASE_LT_1ME3B_LAYERED", bytearray(built.data), stubs, defines
        ),
        build_dir,
        verbose=verbose,
    )


def verify(
    *,
    include_7mfk: bool = True,
    include_1me3b: bool = True,
    verbose: bool = False,
) -> dict[str, int]:
    """Run GDB 16.3 SH-2E execution proofs for decoupled and cross-mode archetype builds."""
    results: dict[str, int] = {}
    with tempfile.TemporaryDirectory(prefix="vq-decoupled-archetypes-") as directory:
        build_dir = Path(directory)
        if include_7mfk:
            results["ri_standalone"] = _verify_ri_standalone(build_dir, verbose=verbose)
            results["lc_standalone"] = _verify_lc_standalone(build_dir, verbose=verbose)
            results["lt_7mfk_standalone"] = _verify_lt_7mfk_standalone(build_dir, verbose=verbose)
        if include_1me3b:
            results["lt_1me3b_layered"] = _verify_lt_1me3b_layered(build_dir, verbose=verbose)
    return results
