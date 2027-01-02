"""Dynamic GDB 16.3 SH-2E execution gate for all 32 live-tunable LTCF v1 layouts.

Runs unmodified Layer-0 ``build_rom()`` images under ``sh-elf-run`` with flat
64 KiB ``VQ_SH_HIGH_RAM_BASE=0x01000000`` across:
- Deep Gate (5 archetypes x 2 modes = 10 ELFs): ``1nd``, ``jk78c``, ``1my2a``,
  ``1ek7a``, ``1ba0a``.
- Layout Smoke Gate (27 remaining live-tunable layouts x 2 modes = 54 ELFs):
  standalone ``LT`` + layered ``CT+LT``, plus fail-closed verification of
  unsupported ICC-only layout ``1cj1b`` (``FeatureGraphError`` +
  ``MailboxAllocationError``).
"""

from __future__ import annotations

import argparse
import os
import re
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from patches import layout_build_spec, live_tuning, rom_address_profiles, runtime_targets
from tools.protocols.live_tuning_protocol import CAP_MSCF_PRESENT
from tools.rom_builder import BuildRequest, FeatureGraphError, MailboxAllocationError, mailbox
from tools.rom_builder import build_rom as layer0_build_rom
from tools.sh_elf_run import verify_map_switching as base_verifier
from tools.sh_elf_run.elf_storage_layout import ELFStorageError, require_separate_storage

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

__all__ = [
    "DEEP_ARCHETYPE_LAYOUTS",
    "HARNESS_SOURCE",
    "HELPERS_SOURCE",
    "VerificationError",
    "main",
    "tier_for_layout",
    "verify",
]

TOOL_DIR = Path(__file__).resolve().parent
HARNESS_SOURCE = TOOL_DIR / "live_tuning_fleet_harness.c"
HELPERS_SOURCE = TOOL_DIR / "lt_fleet_helpers.s"
STUB_LOG_ADDR = 0x0100FE00
RTS_NOP_BYTES = b"\x00\x0b\x00\x09"
IMP2D_INLINE_BYTES = bytes.fromhex(
    "655c666c450946094509460945014601e008071a205e346c001a471a340c000b6040"
)
_PASS_RE = re.compile(
    r"^VQ_SH_ELF_LT_FLEET status=PASS case=(\S+) checks=([1-9][0-9]*)$", re.MULTILINE
)
_COUNTER_ASM = (
    "mov.l 1f, r1\nmov.l @r1, r0\nadd #1, r0\nmov.l r0, @r1\nrts\nnop\n.balign 4\n1: .long {:#x}"
)
_R4CAP_ASM = "mov.l 1f, r1\nmov.l r4, @r1\nmov r4, r0\nrts\nnop\n.balign 4\n1: .long {:#x}"
_AS_FLAGS = ("--big", "--isa=sh2e", "--fatal-warnings")
_GCC_FLAGS = ("-m2e", "-mb", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror")
_MS_CT_LT = ("map_switching", "can_telemetry", "live_tuning")
_MS_LT = ("map_switching", "live_tuning")
_CT_LT = ("can_telemetry", "live_tuning")
_LT_ONLY = ("live_tuning",)

DEEP_ARCHETYPE_MODES: Mapping[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "1nd": (("ms_ct_lt", _MS_CT_LT), ("lt", _LT_ONLY)),
    "jk78c": (("ms_lt", _MS_LT), ("ct_lt", _CT_LT)),
    "1my2a": (("ct_lt", _CT_LT), ("lt", _LT_ONLY)),
    "1ek7a": (("lt", _LT_ONLY), ("ms_ct_lt", _MS_CT_LT)),
    "1ba0a": (("ms_ct_lt", _MS_CT_LT), ("lt", _LT_ONLY)),
}
DEEP_ARCHETYPE_LAYOUTS: frozenset[str] = frozenset(DEEP_ARCHETYPE_MODES)

_POOL_PROBE_SPECS: Mapping[str, tuple[tuple[str, str, str], ...]] = {
    "1ek7a": (
        ("fuel_compensation_lookup_runtime", "MS_FUEL_COMP_BASE", "MS_FUEL_COMP_PTRS"),
        ("ignition_lookup_1", "MS_IGNITION_PRIMARY_BASE", "MS_IGNITION_PRIMARY_PTRS"),
        ("overrun_cut_lookup", "MS_OVERRUN_CUT_BASE", "MS_OVERRUN_CUT_PTRS"),
        ("idle_ignition_lookup_pool_1", "MS_COLD_IDLE_IGNITION_BASE", "MS_COLD_IDLE_IGNITION_PTRS"),
    ),
    "1ba0a": (
        ("overrun_cut_lookup", "MS_OVERRUN_CUT_BASE", "MS_OVERRUN_CUT_PTRS"),
        ("idle_ignition_lookup", "MS_COLD_IDLE_IGNITION_BASE", "MS_COLD_IDLE_IGNITION_PTRS"),
    ),
}
_LT_DIRECT_SYMS: Mapping[str, str] = {
    **{f"{s}_ADDR": s for s in ("LT_STATE_RAM", "LT_POOL_RAM", "LT_IRR1", "LT_RXPR")},
    **{f"{s}_ADDR": s for s in ("LT_TXPR", "LT_TXACK", "LT_RX_MAILBOX", "LT_TX_MAILBOX")},
    "LT_HAS_EARLY_RAM_INIT": "LT_HAS_EARLY_RAM_INIT",
    "LT_VQ37_LIMITERS": "LT_VQ37_LIMITERS",
    "LT_SCALAR_SHADOW_ADDR": "LT_SCALAR_SHADOW_RAM",
    "LT_REDIR_TABLE_ADDR": "LT_REDIR_TABLE_RAM",
    "LT_REDIR_META_ADDR": "LT_REDIR_META_RAM",
    "LT_CLEAR_LONGS_VAL": "LT_CLEAR_LONGS",
    "LT_RX_MASK_VAL": "LT_RX_MASK",
    "LT_TX_MASK_VAL": "LT_TX_MASK",
}
_MS_LIMITER_SYMS: Mapping[int, Mapping[str, str]] = {
    1: {
        "MS_VQ37_CAPS_SHADOW_ADDR": "MS_VQ37_FUEL_CAP_SHADOW",
        "MS_VQ37_CURVES_SHADOW_ADDR": "MS_VQ37_FUEL_CURVE_SHADOW",
        "MS_VQ37_THR_SHADOW_ADDR": "MS_VQ37_THROTTLE_SELECTED_SHADOW",
        "MS_VQ37_CAPS_PTRS_ADDR": "MS_VQ37_FUEL_CAP_PTRS",
        "MS_VQ37_CURVES_PTRS_ADDR": "MS_VQ37_FUEL_CURVE_PTRS",
        "MS_VQ37_THR_PTRS_ADDR": "MS_THROTTLE_PTRS",
    },
    0: {
        "MS_HR_FUEL_SHADOW_ADDR": "MS_FUEL_CUT_SHADOW",
        "MS_HR_THR_SHADOW_ADDR": "MS_THROTTLE_SELECTED_SHADOW",
        "MS_HR_THR_MIRROR_ADDR": "MS_THROTTLE_RUNTIME_SCALAR",
        "MS_HR_FUEL_PTRS_ADDR": "MS_FUEL_CUT_PTRS",
        "MS_HR_THR_PTRS_ADDR": "MS_THROTTLE_PTRS",
    },
}


class VerificationError(RuntimeError):
    """Raised when a Live Tuning fleet execution check fails."""


@dataclass(frozen=True)
class _FleetJob:
    layout_id: str
    mode: str
    features: tuple[str, ...]
    deep: bool


@dataclass(frozen=True)
class _BuiltCase:
    job: _FleetJob
    case_name: str
    profile: rom_address_profiles.AddressProfile
    spec: layout_build_spec.LayoutBuildSpec
    ext: live_tuning.ExtractedLiveTuning
    stock_rom: bytes
    built_data: bytes
    lt_syms: Mapping[str, int]
    ms_syms: Mapping[str, int] | None
    cfg: live_tuning.LiveTuningConfig


def tier_for_layout(layout_id: str) -> Literal["deep", "smoke"]:
    """Return ``deep`` for the 5 representative LT archetypes and ``smoke`` otherwise."""
    return "deep" if layout_id.lower() in DEEP_ARCHETYPE_LAYOUTS else "smoke"


@cache
def _cached_bundle() -> layout_build_spec.TemplateBundle:
    return layout_build_spec.load_default_bundle()


def _u(fmt: str, data: bytes | bytearray, addr: int) -> int:
    return int(struct.unpack_from(fmt, data, addr)[0])


def _require(condition: bool, message: str) -> None:  # noqa: FBT001
    if not condition:
        raise VerificationError(message)


def _assemble_stub_blob(pad: int, body: str, build_dir: Path, name: str) -> bytes:
    src, obj, raw = build_dir / f"{name}.s", build_dir / f"{name}.o", build_dir / f"{name}.bin"
    prefix = ".section .text\n" + (".word 0x0009\n" if pad == 2 else "")
    src.write_text(prefix + body + "\n", encoding="utf-8")
    base_verifier.run_command([base_verifier.AS, *_AS_FLAGS, "-o", str(obj), str(src)])
    base_verifier.run_command(
        [base_verifier.OBJCOPY, "-O", "binary", "-j", ".text", str(obj), str(raw)]
    )
    return raw.read_bytes()[pad:]


def _build_stub_cache(build_dir: Path) -> dict[tuple[str, int, int], bytes]:
    cache_dir = build_dir / "_stubs"
    cache_dir.mkdir(parents=True, exist_ok=True)
    return {
        (kind, pad, slot): _assemble_stub_blob(
            pad, tmpl.format(STUB_LOG_ADDR + slot * 4), cache_dir, f"{kind}_{pad}_{slot}"
        )
        for pad in (0, 2)
        for slot in range(12)
        for kind, tmpl in ((("counter", _COUNTER_ASM) if slot < 8 else ("r4cap", _R4CAP_ASM)),)
    }


def _verify_1cj1b_fail_closed() -> None:
    """Assert zero-table-free ICC-only layout 1cj1b fails closed at spec and mailbox layers."""
    target = runtime_targets.load_layout_target("1cj1b")
    spec = layout_build_spec.build_layout_spec("1CJ1B")
    _require(
        not spec.capabilities["live_tuning"].supported,
        "1cj1b spec unexpectedly enables live_tuning",
    )
    bundle = _cached_bundle()
    for feats in (_LT_ONLY, _CT_LT):
        try:
            layer0_build_rom(target.stock_image.data, spec, bundle, BuildRequest(features=feats))
        except FeatureGraphError:
            pass
        else:
            raise VerificationError(f"stock 1CJ1B unexpectedly built for {feats}")
    if spec.hcan1_mailbox_table is None:
        raise VerificationError("1CJ1B spec lacks hcan1_mailbox_table")
    try:
        mailbox.allocate_mailboxes(
            target.stock_image.data,
            spec.hcan1_mailbox_table,
            allow_off_table_mb31_mb0_fallback=True,
            for_live_tuning=True,
        )
    except MailboxAllocationError:
        pass
    else:
        raise VerificationError("stock 1CJ1B unexpectedly allocated a live_tuning mailbox")


def _find_s1_m1_windows(
    rom: bytes, ext: live_tuning.ExtractedLiveTuning, lt_shadow_ram: int
) -> list[tuple[int, int]]:
    """Return ``(loader_entry_pc, return_boundary_pc)`` for every ``s1-1`` hook."""
    windows: list[tuple[int, int]] = []
    for hook in ext.scalar_hooks:
        if "_m1_" not in hook.key:
            continue
        _require(_u(">I", rom, hook.address) == lt_shadow_ram + 1, f"{ext.layout_id}: s1-1 pool")
        loaders = [
            (pc, (w >> 8) & 0xF)
            for pc in range(max(0x20000, hook.address - 1024), hook.address, 2)
            for w in (_u(">H", rom, pc),)
            if (w & 0xF000) == 0xD000 and ((pc & ~3) + 4 + ((w & 0xFF) << 2)) == hook.address
        ]
        _require(len(loaders) == 1, f"{ext.layout_id}: s1-1 loaders={loaders}")
        lpc, reg = loaders[0]
        read_op = 0x8401 | (reg << 4)
        ret_pc = next(
            (
                s + 2
                for s in range(lpc + 2, min(hook.address, lpc + 32), 2)
                if _u(">H", rom, s) == read_op
            ),
            None,
        )
        if ret_pc is None or ret_pc + 4 > hook.address:
            raise VerificationError(f"{ext.layout_id}: s1-1 mov.b @(1,r{reg}),r0 missing @{lpc:#x}")
        windows.append((lpc, ret_pc))
    return windows


def _install_non_overlapping(
    fixture: bytearray,
    patches: Sequence[tuple[int, bytes, str]],
    protected: Sequence[tuple[int, int, str]],
) -> None:
    placed: list[tuple[int, int, str]] = []
    for addr, code, name in patches:
        end = addr + len(code)
        for p_start, p_end, p_name in protected:
            _require(not (addr < p_end and p_start < end), f"{name} overlaps protected {p_name}")
        for o_start, o_end, o_name in placed:
            _require(not (addr < o_end and o_start < end), f"{name} overlaps {o_name}")
        fixture[addr:end] = code
        placed.append((addr, end, name))


def _verify_startup_and_hook_pools(case: _BuiltCase) -> None:
    tag, data, lt, st = case.case_name, case.built_data, case.lt_syms, case.ext.startup
    worg, horg = lt["LT_WRAPPERS_ORG"], lt["LT_HOOKS_ORG"]
    has_ms = "map_switching" in case.job.features

    _require(bool(case.cfg.cap_flags & CAP_MSCF_PRESENT) == has_ms, f"{tag}: CAP_MSCF_PRESENT")
    _require(lt["LT_CLEAR_LONGS"] * 4 == 0x180 + case.cfg.pool_size, f"{tag}: LT_CLEAR_LONGS")
    _require(_u(">I", data, st.cold_hook) == worg, f"{tag}: cold_hook != LT_WRAPPERS_ORG")
    if st.warm_hook is not None:
        _require(_u(">I", data, st.warm_hook) == worg, f"{tag}: warm_hook != LT_WRAPPERS_ORG")
    exp_ec = worg + 0x10 if st.has_early_ram_init else st.early_cold_stock
    exp_ew = worg + 0x20 if st.has_early_ram_init else st.early_warm_stock
    _require(_u(">I", data, st.early_cold_hook) == exp_ec, f"{tag}: early_cold_hook")
    _require(_u(">I", data, st.early_warm_hook) == exp_ew, f"{tag}: early_warm_hook")
    if case.ext.has_imp2d_inline:
        imp = lt["LT_HOOK_R4_4"]
        _require(data[imp : imp + len(IMP2D_INLINE_BYTES)] == IMP2D_INLINE_BYTES, f"{tag}: imp2d")
        imp_pools = [s.address for s in case.ext.hook_sites if s.hook_offset == 0x270]
        _require(
            len(imp_pools) == 1 and _u(">I", data, imp_pools[0]) == horg + 0x270, f"{tag}: imp"
        )

    noms = [s for s in case.ext.hook_sites if s.only_when_feature_absent == "map_switching"]
    if not has_ms:
        for s in noms:
            _require(
                _u(">I", data, s.address) == horg + s.hook_offset, f"{tag}: noms {s.address:#x}"
            )
    elif case.job.layout_id in _POOL_PROBE_SPECS and case.ms_syms is not None:
        for s in noms:
            val = _u(">I", data, s.address)
            _require(val not in (s.stock, horg + s.hook_offset), f"{tag}: ms pool {s.address:#x}")
        for sym_name, (_u_key, off) in case.ext.mscf_lt_target_offsets.items():
            _require(case.ms_syms[sym_name] == horg + off, f"{tag}: {sym_name}")


def _prepare_pool_probes(
    case: _BuiltCase,
) -> tuple[list[tuple[int, int, int, int]], list[tuple[int, int, str]]]:
    specs = _POOL_PROBE_SPECS.get(case.job.layout_id)
    if not case.job.deep or specs is None:
        return [], []
    if case.ms_syms is None:
        ref = layer0_build_rom(
            case.stock_rom, case.spec, _cached_bundle(), BuildRequest(features=_MS_CT_LT)
        )
        ref_ms, ref_data = ref.plan.symbols_by_feature["map_switching"], ref.data
    else:
        ref_ms, ref_data = case.ms_syms, case.built_data
    mhooks = case.profile.map_hook_by_key
    rows: list[tuple[int, int, int, int]] = []
    reqs: list[tuple[int, int, str]] = []
    for idx, (hkey, bsym, psym) in enumerate(specs):
        mh = mhooks[hkey]
        slot = 8 + idx
        slot1 = _u(">I", ref_data, ref_ms[psym] + 4) if case.ms_syms is not None else 0
        rows.append((mh.address, ref_ms[bsym], STUB_LOG_ADDR + slot * 4, slot1))
        reqs.append((mh.stock, slot, f"r4cap_{hkey}"))
    return rows, reqs


def _render_case_header(
    case: _BuiltCase,
    s1_windows: Sequence[tuple[int, int]],
    probe_rows: Sequence[tuple[int, int, int, int]],
) -> str:
    lt, cfg, scalars = case.lt_syms, case.cfg, case.ext.static_scalars
    standalone = "can_telemetry" not in case.job.features
    has_ms = "map_switching" in case.job.features
    worg = lt["LT_WRAPPERS_ORG"]
    w0_s, w0_e = cfg.allowed_windows[0]
    defs: dict[str, int] = {macro: lt[sym] for macro, sym in _LT_DIRECT_SYMS.items()}
    defs.update(
        LT_DEEP_MODE=int(case.job.deep),
        LT_STANDALONE_CAN=int(standalone),
        LT_HAS_MSCF=int(has_ms),
        LT_HAS_IMP2D_INLINE=int(case.job.deep and case.ext.has_imp2d_inline),
        LT_S1_M1_COUNT=len(s1_windows),
        LT_POOL_PROBE_COUNT=len(probe_rows),
        STUB_LOG_ADDR=STUB_LOG_ADDR,
        STUB_STARTUP_ADDR=STUB_LOG_ADDR + 0x00,
        STUB_MAIN_ADDR=STUB_LOG_ADDR + 0x04,
        STUB_SLE1_ADDR=STUB_LOG_ADDR + 0x08,
        LT_POOL_SIZE_VAL=cfg.pool_size,
        LT_CAP_FLAGS_VAL=cfg.cap_flags,
        LT_BUILD_FP_VAL=cfg.build_fingerprint,
        LT_SESSION_KEY_VAL=cfg.session_key,
        LT_WIN0_START=w0_s,
        LT_WIN0_END=w0_e,
        LT_MAP_TEST_ROM_A=w0_s + 0x100,
        LT_MAP_TEST_ROM_B=w0_s + 0x200,
        LT_STARTUP_ENTRY=worg,
        LT_MAIN_ENTRY=worg + (0x180 if standalone else 0x80),
        LT_SLE1_ENTRY=worg + (0x300 if standalone else 0x1C0),
        LT_EXPECTED_TX_CTRL0_VAL=lt["LT_CTRL0_TX"] if standalone else ((0x6F0 + 0x0E) << 4),
    )
    for idx in range(3):
        defs[f"LT_SCALAR{idx}_ROM_ADDR"] = scalars[idx].rom_addr or 0
        defs[f"LT_SCALAR{idx}_OFF"] = scalars[idx].shadow_off
    if lt["LT_HAS_EARLY_RAM_INIT"]:
        defs.update(
            LT_EARLY_ENTRY=worg + 0x10,
            LT_WARM_ENTRY=worg + 0x20,
            STUB_EARLY_ADDR=STUB_LOG_ADDR + 0x0C,
            STUB_WARM_ADDR=STUB_LOG_ADDR + 0x10,
        )
    if standalone:
        defs.update(
            LT_HCAN_INIT_ENTRY=worg + 0xA0,
            STUB_HCAN_INIT_ADDR=STUB_LOG_ADDR + 0x14,
            LT_TX_MBIMR_ADDR=lt["LT_TX_MBIMR"],
            LT_CTRL0_RX_VAL=lt["LT_CTRL0_RX"],
            LT_CTRL0_TX_VAL=lt["LT_CTRL0_TX"],
        )
    else:
        defs.update(
            CAN_TX_ACTIVE_ADDR=lt["CAN_TX_ACTIVE"],
            STUB_CAN_POLL_ADDR=STUB_LOG_ADDR + 0x14,
            STUB_CAN_CAPTURE_ADDR=STUB_LOG_ADDR + 0x18,
            STUB_CAN_COMPLETION_ADDR=STUB_LOG_ADDR + 0x1C,
        )
    if has_ms and case.ms_syms is not None:
        defs["MS_SELECTOR_STATE_ADDR"] = lt["SIBLING_MS_SELECTOR_STATE"]
        defs.update((m, lt[s]) for m, s in _MS_LIMITER_SYMS[lt["LT_VQ37_LIMITERS"]].items())
    if case.job.deep and case.ext.has_imp2d_inline:
        defs["LT_IMP2D_HOOK_ENTRY"] = lt["LT_HOOKS_ORG"] + 0x270
    if len(s1_windows) >= 2:
        defs.update(LT_S1_M1_WIN0_ENTRY=s1_windows[0][0], LT_S1_M1_WIN1_ENTRY=s1_windows[1][0])

    lines = [f'#define LT_CASE_NAME "{case.case_name}"']
    lines.extend(f"#define {key} 0x{val:08X}U" for key, val in sorted(defs.items()))
    if probe_rows:
        items = ", ".join(
            f"{{0x{p:08X}U, 0x{t:08X}U, 0x{c:08X}U, 0x{m:08X}U}}" for p, t, c, m in probe_rows
        )
        lines.append(f"#define LT_POOL_PROBES_INIT {{ {items} }}")
    return "\n".join(lines) + "\n"


def _patch_fixture(
    case: _BuiltCase,
    stub_cache: Mapping[tuple[str, int, int], bytes],
    s1_windows: Sequence[tuple[int, int]],
    r4cap_reqs: Sequence[tuple[int, int, str]],
) -> bytes:
    lt = case.lt_syms
    cnt_keys: list[tuple[str, int]] = [
        ("NEXT_STARTUP_INITIALIZER", 0),
        ("LT_MAIN_STOCK", 1),
        ("LT_STOCK_SLE1_ISR", 2),
    ]
    if lt["LT_HAS_EARLY_RAM_INIT"]:
        cnt_keys.extend((("LT_EARLY_RAM_INIT_STOCK", 3), ("LT_WARM_RAM_INIT_STOCK", 4)))
    if "can_telemetry" not in case.job.features:
        cnt_keys.append(("LT_HCAN1_INIT_STOCK", 5))
    else:
        cnt_keys.extend(
            (("CAN_CONTROL_POLL_ORG", 5), ("CAN_CAPTURE_ORG", 6), ("CAN_COMPLETION_ORG", 7))
        )
    patches: list[tuple[int, bytes, str]] = (
        [(lt[key], stub_cache[("counter", lt[key] & 3, slot)], key) for key, slot in cnt_keys]
        + [(addr, stub_cache[("r4cap", addr & 3, slot)], lbl) for addr, slot, lbl in r4cap_reqs]
        + [(ret_pc, RTS_NOP_BYTES, f"s1_ret_{i}") for i, (_, ret_pc) in enumerate(s1_windows)]
    )
    protected: list[tuple[int, int, str]] = [
        (entry_pc, ret_pc, f"s1_code_{i}") for i, (entry_pc, ret_pc) in enumerate(s1_windows)
    ] + [(h.address, h.address + 4, h.key) for h in case.ext.scalar_hooks if "_m1_" in h.key]
    if case.ext.has_imp2d_inline:
        imp = lt["LT_HOOK_R4_4"]
        protected.append((imp, imp + len(IMP2D_INLINE_BYTES), "imp2d_inline"))

    fixture = bytearray(case.built_data)
    _install_non_overlapping(fixture, patches, protected)
    return bytes(fixture)


def _compile_and_exec(
    case_name: str, fixture: bytes, header_text: str, helpers_obj: Path, build_dir: Path
) -> tuple[str, int, str]:
    case_dir = build_dir / case_name
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "lt_fleet_case.h").write_text(header_text, encoding="utf-8")
    rom_obj = base_verifier.build_rom_object(fixture, case_dir)
    driver_base = max(base_verifier.DRIVER_TEXT_BASE, len(fixture) + 0x10000)
    elf_path = case_dir / f"{case_name}.elf"
    link_flags = (
        f"-I{case_dir}",
        f"-Wl,-Ttext-segment={driver_base:#x}",
        "-Wl,--section-start=.rom=0",
    )
    sources = (str(HARNESS_SOURCE), str(helpers_obj), str(rom_obj))
    gcc_cmd = [base_verifier.GCC, *_GCC_FLAGS, *link_flags, "-o", str(elf_path), *sources]
    base_verifier.run_command(gcc_cmd, timeout=120)
    try:
        require_separate_storage(elf_path, ((base_verifier.TEST_RAM_BASE, 65536),))
    except (ELFStorageError, OSError) as error:
        raise VerificationError(f"{case_name} ELF storage: {error}") from error

    env = {k: v for k, v in os.environ.items() if not k.startswith("VQ_SH_")}
    env["VQ_SH_HIGH_RAM_BASE"] = f"{base_verifier.TEST_RAM_BASE:#x}"
    mem_arg = f"--memory-region={base_verifier.TEST_RAM_BASE:#x},64k"
    proc = subprocess.run(  # noqa: S603
        [base_verifier.RUN, mem_arg, str(elf_path)],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )
    output = (proc.stdout + proc.stderr).strip()
    _require(proc.returncode == 0, f"{case_name}: sh-elf-run exited {proc.returncode}:\n{output}")
    match = _PASS_RE.search(output)
    if match is None or match.group(1) != case_name:
        raise VerificationError(f"{case_name}: missing PASS:\n{output}")
    return case_name, int(match.group(2)), output


def _run_fleet_job(
    args: tuple[_FleetJob, Path, Path, Mapping[tuple[str, int, int], bytes]],
) -> tuple[str, int, str]:
    job, helpers_obj, build_dir, stub_cache = args
    profile = rom_address_profiles.profile_for_layout(job.layout_id)
    target = runtime_targets.load_layout_target(job.layout_id)
    ext = live_tuning.extract_live_tuning_layout(job.layout_id)
    spec = layout_build_spec.build_layout_spec(profile.canonical_rom)
    stock = target.stock_image.data
    built = layer0_build_rom(stock, spec, _cached_bundle(), BuildRequest(features=job.features))
    lt_syms = built.plan.symbols_by_feature["live_tuning"]
    cfg_addr = lt_syms["LT_CFG_ADDR"]
    cfg = live_tuning.decode_config(built.data[cfg_addr : cfg_addr + live_tuning.CONFIG_SIZE])
    case = _BuiltCase(
        job,
        f"{job.layout_id}_{job.mode}",
        profile,
        spec,
        ext,
        stock,
        built.data,
        lt_syms,
        built.plan.symbols_by_feature.get("map_switching"),
        cfg,
    )
    _verify_startup_and_hook_pools(case)
    s1_windows = _find_s1_m1_windows(case.built_data, ext, lt_syms["LT_SCALAR_SHADOW_RAM"])
    probe_rows, r4cap_reqs = _prepare_pool_probes(case)
    fixture = _patch_fixture(case, stub_cache, s1_windows, r4cap_reqs)
    header_text = _render_case_header(case, s1_windows, probe_rows)
    return _compile_and_exec(case.case_name, fixture, header_text, helpers_obj, build_dir)


def _plan_jobs(
    layouts: Sequence[str] | None,
    tier: Literal["auto", "deep", "smoke"],
) -> tuple[tuple[str, ...], list[_FleetJob], bool]:
    if layouts is None:
        selected = tuple(
            lid
            for lid in runtime_targets.SUPPORTED_LAYOUTS
            if layout_build_spec.build_layout_spec(lid).capabilities["live_tuning"].supported
        )
        check_1cj1b = True
    else:
        tokens = {p.strip().lower() for tok in layouts for p in tok.split(",") if p.strip()}
        requested = tuple(sorted(tokens))
        unknown = [lid for lid in requested if lid not in runtime_targets.SUPPORTED_LAYOUTS]
        _require(not unknown, f"unsupported layout(s): {', '.join(unknown)}")
        _require(bool(requested), "at least one layout_id is required")
        check_1cj1b = "1cj1b" in requested
        selected = tuple(
            lid
            for lid in requested
            if layout_build_spec.build_layout_spec(lid).capabilities["live_tuning"].supported
        )

    jobs: list[_FleetJob] = []
    for lid in selected:
        effective = tier_for_layout(lid) if tier == "auto" else tier
        if effective == "deep":
            modes = DEEP_ARCHETYPE_MODES.get(lid, (("ms_ct_lt", _MS_CT_LT), ("lt", _LT_ONLY)))
            jobs.extend(_FleetJob(lid, mode, feats, deep=True) for mode, feats in modes)
        else:
            jobs.append(_FleetJob(lid, "lt", _LT_ONLY, deep=False))
            jobs.append(_FleetJob(lid, "ct_lt", _CT_LT, deep=False))
    return selected, jobs, check_1cj1b


def verify(
    *,
    layouts: Sequence[str] | None = None,
    tier: Literal["auto", "deep", "smoke"] = "auto",
    verbose: bool = False,
    check_toolchain: bool = False,
) -> dict[str, int]:
    """Execute the 32-layout Live Tuning (LTCF v1) SH-2E firmware gate."""
    if check_toolchain:
        base_verifier.require_toolchain_version()
    selected, jobs, check_1cj1b = _plan_jobs(layouts, tier)
    if check_1cj1b:
        _verify_1cj1b_fail_closed()

    results: list[tuple[str, int, str]] = []
    if jobs:
        with tempfile.TemporaryDirectory(prefix="vq-lt-fleet-") as directory:
            build_dir = Path(directory)
            helpers_obj = build_dir / "lt_fleet_helpers.o"
            base_verifier.run_command(
                [base_verifier.AS, *_AS_FLAGS, "-o", str(helpers_obj), str(HELPERS_SOURCE)]
            )
            stub_cache = _build_stub_cache(build_dir)
            worker_args = [(job, helpers_obj, build_dir, stub_cache) for job in jobs]
            workers = min(8, max(1, os.cpu_count() or 1), len(worker_args))
            if workers <= 1:
                results = [_run_fleet_job(item) for item in worker_args]
            else:
                with ProcessPoolExecutor(max_workers=workers) as pool:
                    results = list(pool.map(_run_fleet_job, worker_args))

    total_checks = sum(checks for _, checks, _ in results)
    if verbose:
        for _, _, output in results:
            print(output, flush=True)

    deep_elves = sum(1 for job in jobs if job.deep)
    smoke_elves = len(jobs) - deep_elves
    print(
        f"VQ_SH_ELF_LIVE_TUNING_FLEET status=PASS layouts={len(selected)} "
        f"elves={len(jobs)} deep={deep_elves} smoke={smoke_elves} checks={total_checks}",
        flush=True,
    )
    return {
        "layouts": len(selected),
        "elves": len(jobs),
        "deep_elves": deep_elves,
        "smoke_elves": smoke_elves,
        "checks": total_checks,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--layouts", help="comma-separated code_layout_id list")
    parser.add_argument("--tier", choices=("auto", "deep", "smoke"), default="auto")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    layouts = (args.layouts,) if args.layouts else None
    try:
        verify(layouts=layouts, tier=args.tier, verbose=args.verbose, check_toolchain=True)
    except (OSError, ValueError, VerificationError) as error:
        print(f"VQ_SH_ELF_LIVE_TUNING_FLEET status=FAIL error={error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
