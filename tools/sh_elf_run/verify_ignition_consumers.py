"""Execute redirected ignition lookup consumers against the composed patch image."""

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from patches import ignition_literal_consumers as contract
from patches import rom_address_profiles, runtime_targets
from tools.sh_elf_run import verify_map_switching as base
from tools.sh_elf_run.elf_storage_layout import require_separate_storage

TOOL_DIR = Path(__file__).resolve().parent
HEADER = "ignition-consumer-cases.h"
SOURCES = (
    "harness-ignition-consumers.c",
    "stock_1me3b_ignition_consumers.s",
    "stock_ignition_consumer_invoke.s",
    "ignition_consumer_callee.s",
)
STOCK_SOURCES_BY_LAYOUT = {
    "1me3b": SOURCES[1],
    "1bu4a": "stock_1bu4a_ignition_consumers.s",
    "1ww3b": "stock_1ww3b_ignition_consumers.s",
    "1mh2a": "stock_1mh2a_ignition_consumers.s",
    "1nk6a": "stock_1nk6a_ignition_consumers.s",
    "1ek7a": "stock_1ek7a_ignition_consumers.s",
    "1pn5a": "stock_1pn5a_ignition_consumers.s",
    "ey00e": "stock_ey00e_ignition_consumers.s",
    "jl26b": "stock_jl26b_ignition_consumers.s",
    "1my2a": "stock_1my2a_ignition_consumers.s",
    "3wj0c": "stock_3wj0c_ignition_consumers.s",
    "6ga0b": "stock_6ga0b_ignition_consumers.s",
    "6gc0b": "stock_6gc0b_ignition_consumers.s",
    "6wa0b": "stock_6wa0b_ignition_consumers.s",
    "6ge0c": "stock_6ge0c_ignition_consumers.s",
}
SELECTORS = (0, 1, 2, 3, 4, 5, 255)
INPUTS = (
    (0x00000000, 0x00000000, 0x000000FF, 0x000),
    (0x000000FF, 0x0000FFFF, 0x00000000, 0x001),
    (0x12345680, 0xFFFF8000, 0x0000007F, 0x0F0),
    (0xFFFFFF7F, 0xFFFF0001, 0x00000080, 0x0F1),
    (0x89ABCDEF, 0x80000000, 0x12345678, 0x300),
    (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x3F1),
)
FAMILIES = (
    "ignition_surface_hot",
    "ignition_surface_cold",
    "ignition_surface_state_3",
    "ignition_surface_state_4",
    "ignition_surface_state_5",
    "ignition_surface_state_6_7",
)
RETURN_BOUNDARY = bytes.fromhex("57f6472a000b0009")


def _bra_bridge_target(image: bytes, end: int, window_ends: set[int]) -> int | None:
    if end + 4 > len(image):
        return None
    bra_word = int.from_bytes(image[end : end + 2], "big")
    nop_word = int.from_bytes(image[end + 2 : end + 4], "big")
    if (bra_word & 0xF000) != 0xA000 or nop_word != 0x0009:
        return None
    disp = bra_word & 0x0FFF
    if disp >= 0x800:
        disp -= 0x1000
    target_end = end + 4 + disp * 2
    return target_end if target_end in window_ends and target_end != end else None


def _resolve_return_boundaries(
    windows: list[dict[str, Any]],
    pools: set[int],
    stock_spans: set[tuple[int, int]],
    image: bytes,
) -> tuple[tuple[int, int], ...]:
    protected_base = [
        *((window["entry"], window["end"]) for window in windows),
        *((at, at + 4) for at in pools),
        *stock_spans,
    ]
    window_ends = {window["end"] for window in windows}
    bridge_spans: list[tuple[int, int]] = []
    for window in windows:
        end = window["end"]
        boundary_end = end + len(RETURN_BOUNDARY)
        collides = boundary_end > len(image) or any(
            end < right and left < boundary_end for left, right in protected_base
        )
        target_end = _bra_bridge_target(image, end, window_ends) if collides else None
        if target_end is not None:
            window["return_boundary_at"] = target_end
            bridge_spans.append((end, end + 4))
        else:
            window["return_boundary_at"] = end
    return tuple(sorted([*((window["entry"], window["end"]) for window in windows), *bridge_spans]))


def declaration(target: runtime_targets.RuntimeTarget) -> dict[str, Any]:
    layout_id = target.layout_id
    binding = contract.binding_for_layout(layout_id)
    if target.map_layout.variant != binding.variant:
        raise ValueError(f"{target.rom}: the ignition consumer gate requires the exact map variant")
    profile = rom_address_profiles.profile_for_layout(layout_id)
    code = target.map_layout.code_region_by_key
    adapter = code["ignition_adapter"].entry
    state_adapter = code["ignition_state_adapter"].entry
    contract.require_hooks(profile, adapter)
    contract.require_state_hooks(profile, state_adapter)
    image = bytes(target.stock_image.data)
    contract.require_consumers(image, rom=layout_id)
    contract.paired_state_loads(image, binding.state_bases, binding.state_literals, rom=layout_id)
    families: list[dict[str, Any]] = []
    for key in FAMILIES:
        family = target.map_layout.family_by_key[key]
        families.append(
            {
                "canonical": family.canonical_address,
                "pointers": family.pointer_table,
                "slots": family.all_slot_addresses,
            }
        )
    by_address = {family["canonical"]: index for index, family in enumerate(families)}
    if len(by_address) != len(FAMILIES) or any(len(family["slots"]) != 5 for family in families):
        raise ValueError("the ignition consumers need distinct complete slot families")
    windows: list[dict[str, Any]] = []
    pools: set[int] = set()
    stock_spans: set[tuple[int, int]] = set()
    rows = (
        (binding.consumers, binding.axes, binding.lookup, adapter),
        (binding.state_consumers, binding.state_axes, binding.state_lookup, state_adapter),
        (binding.reference_consumers, binding.reference_axes, binding.state_lookup, state_adapter),
    )
    for callers, (axis6, axis5), stock, entry in rows:
        reference = callers is binding.reference_consumers
        for row in callers:
            operands = (row.literal, row.table_pool, row.first_axis_pool, row.second_axis_pool)
            if reference and row.table in by_address:
                raise ValueError("the ignition reference surface aliases a slot family")
            if reference and row.literal not in binding.state_literals:
                stock_spans.add((row.start, row.end))
                stock_spans.update((at, at + 4) for at in operands)
                continue
            windows.append(
                {
                    "entry": row.start,
                    "load": row.load,
                    "call": row.call,
                    "end": row.end,
                    "literal": row.literal,
                    "table": row.table,
                    "axis6": axis6,
                    "axis5": axis5,
                    "stock": stock,
                    "adapter": entry,
                    "target_register": row.register,
                    "family": len(families) if reference else by_address[row.table],
                    "overwrites_fifth": int(row.stack_store is not None),
                    "r7_base_reg": row.r7_base_reg,
                    "r7_sign_extend": int(
                        row.delay_slot in (0x67C1, 0x67E1) or row.r7_load_word is not None
                    ),
                }
            )
            pools.update(operands)
    windows.sort(key=lambda window: window["entry"])
    code_spans = _resolve_return_boundaries(windows, pools, stock_spans, image)
    return {
        "windows": windows,
        "families": families,
        "selector": target.map_layout.ram.selector.start,
        "stack_r7_displacement": binding.stack_r7_displacement,
        "source": STOCK_SOURCES_BY_LAYOUT[layout_id],
        "stock_lookups": (binding.state_lookup, binding.lookup),
        "code": code_spans,
        "pools": tuple(sorted(pools)),
        "stock_spans": tuple(sorted(stock_spans)),
    }


def render_header(declared: Mapping[str, Any]) -> str:
    rows = [
        "/* Input bindings for the composed ignition lookup consumers. */",
        f"#define C5_SELECTOR_ADDRESS 0x{declared['selector']:08x}U",
        f"#define C5_STACK_R7_DISPLACEMENT 0x{declared['stack_r7_displacement']:02x}U",
        "static const struct c5_family c5_families[] = {",
    ]
    for family in declared["families"]:
        slots = ",".join(f"0x{value:08x}U" for value in family["slots"])
        rows.append(
            f"    {{0x{family['canonical']:08x}U,0x{family['pointers']:08x}U,{{{slots}}}}},"
        )
    rows.extend(("};", "static const struct c5_window c5_windows[] = {"))
    fields = (
        "entry",
        "load",
        "call",
        "literal",
        "table",
        "axis6",
        "axis5",
        "stock",
        "adapter",
        "target_register",
        "family",
        "overwrites_fifth",
        "r7_base_reg",
        "r7_sign_extend",
    )
    defaults = {"r7_base_reg": 12, "r7_sign_extend": 0}
    rows.extend(
        "    {" + ",".join(f"0x{window.get(key, defaults.get(key, 0)):x}U" for key in fields) + "},"
        for window in declared["windows"]
    )
    rows.extend(("};", ""))
    return "\n".join(rows)


def require_reconstruction(
    declared: Mapping[str, Any],
    image: bytes,
    directory: Path,
    source: Path,
) -> None:
    """Independently assemble every executed stock call window and its pools."""
    spans = (*declared["code"], *((at, at + 4) for at in declared["pools"]))
    origin = min(start for start, end in spans) & ~3
    stem = directory / "ignition-consumers"
    base.run_command(
        [base.AS, "--big", "--isa=sh2e", "--fatal-warnings", "-o", stem.with_suffix(".o"), source]
    )
    base.run_command(
        [
            base.LD,
            "-EB",
            f"-Ttext={origin:#x}",
            f"--entry={declared['code'][0][0]:#x}",
            "-o",
            stem.with_suffix(".elf"),
            stem.with_suffix(".o"),
        ]
    )
    base.run_command(
        [
            base.OBJCOPY,
            "-O",
            "binary",
            "--only-section=.text",
            stem.with_suffix(".elf"),
            stem.with_suffix(".raw"),
        ]
    )
    raw = stem.with_suffix(".raw").read_bytes()
    for start, end in spans:
        if (
            start < origin
            or end > len(image)
            or raw[start - origin : end - origin] != image[start:end]
        ):
            raise ValueError(f"ignition consumer reconstruction differs at {start:#x}..{end:#x}")


def assemble_callee(source: Path, address: int, directory: Path) -> bytes:
    stem = directory / f"callee-{address:08x}"
    base.run_command(
        [
            base.AS,
            "--big",
            "--isa=sh2e",
            "--fatal-warnings",
            "--defsym",
            f"STOCK_LOOKUP_ENTRY={address}",
            "-o",
            stem.with_suffix(".o"),
            source,
        ]
    )
    base.run_command(
        [
            base.LD,
            "-EB",
            f"-Ttext={address:#x}",
            "--entry=ignition_consumer_callee",
            "-o",
            stem.with_suffix(".elf"),
            stem.with_suffix(".o"),
        ]
    )
    base.run_command(
        [
            base.OBJCOPY,
            "-O",
            "binary",
            "--only-section=.text",
            stem.with_suffix(".elf"),
            stem.with_suffix(".raw"),
        ]
    )
    return stem.with_suffix(".raw").read_bytes()


def _verify_fixture_invariants(
    declared: Mapping[str, Any],
    image: bytes,
    fixture: bytearray,
) -> None:
    for start, end in declared["code"]:
        if fixture[start:end] != image[start:end]:
            raise ValueError("the ignition fixture changes a consumer instruction under test")
    for start, end in declared.get("stock_spans", ()):
        if fixture[start:end] != image[start:end]:
            raise ValueError(
                "the ignition fixture changes the unhooked reference consumer or its pool"
            )
    for window in declared["windows"]:
        at = window["literal"]
        if fixture[at : at + 4] != window["adapter"].to_bytes(4, "big"):
            raise ValueError(
                "the ignition consumer does not use its actual composed adapter literal"
            )


def prepare_fixture(
    declared: Mapping[str, Any],
    image: bytes,
    baseline: bytes,
    callee_stubs: Mapping[int, bytes],
) -> bytes:
    fixture = bytearray(baseline)
    code = declared["code"]
    pools = tuple((at, at + 4) for at in declared["pools"])
    stock_spans = declared.get("stock_spans", ())
    protected = (*code, *pools, *stock_spans)
    for window in declared["windows"]:
        start = window.get("return_boundary_at", window["end"])
        end = start + len(RETURN_BOUNDARY)
        if end > len(fixture) or any(start < right and left < end for left, right in protected):
            raise ValueError(
                "an ignition return boundary overlaps instructions or operands under test"
            )
        fixture[start:end] = RETURN_BOUNDARY
    for address, data in callee_stubs.items():
        end = address + len(data)
        if (
            address < 0
            or end > len(fixture)
            or any(address < right and left < end for left, right in protected)
        ):
            raise ValueError(
                "an unchanged lookup stub overlaps instructions or operands under test"
            )
        fixture[address:end] = data
    _verify_fixture_invariants(declared, image, fixture)
    return bytes(fixture)


def execution_timeout() -> int:
    name = "VQ_SH_ELF_STOCK_TIMEOUT_SECONDS"
    value = os.environ.get(name, "120")
    if value not in ("120", "240"):
        raise ValueError(f"{name} must be 120 or 240")
    return int(value)


def verify(
    target: runtime_targets.RuntimeTarget,
    baseline_fixture: bytes,
    directory: Path | str,
) -> str:
    """Run all declared consumers with their independent C state assertions."""
    directory = Path(directory) / "ignition-literal-consumers"
    directory.mkdir()
    private = directory / "consumed"
    private.mkdir()
    declared = declaration(target)
    image = bytes(target.stock_image.data)
    source = declared["source"]
    sources = (SOURCES[0], source, *SOURCES[2:])
    consumed = {name: (TOOL_DIR / name).read_bytes() for name in sources}
    consumed[HEADER] = render_header(declared).encode()
    for name, data in consumed.items():
        (private / name).write_bytes(data)
    require_reconstruction(declared, image, directory, private / source)
    stubs = {
        address: assemble_callee(private / SOURCES[3], address, directory)
        for address in declared["stock_lookups"]
    }
    fixture = prepare_fixture(declared, image, baseline_fixture, stubs)
    observer = directory / "invoke.o"
    base.run_command(
        [base.AS, "--big", "--isa=sh2e", "--fatal-warnings", "-o", observer, private / SOURCES[2]]
    )
    fixture_path, rom_object = directory / "fixture.bin", directory / "fixture.o"
    fixture_path.write_bytes(fixture)
    base.run_command(
        [
            base.OBJCOPY,
            "-I",
            "binary",
            "-O",
            "elf32-sh",
            "-B",
            "sh",
            "--rename-section",
            ".data=.rom,alloc,load,code,data,contents",
            fixture_path,
            rom_object,
        ]
    )
    elf = directory / "harness.elf"
    base.run_command(
        [
            base.GCC,
            "-m2e",
            "-mb",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-DVQ_PATCH_GATE=1",
            "-I",
            private,
            f"-Wl,-Ttext-segment={max(base.DRIVER_TEXT_BASE, len(fixture) + 0x10000):#x}",
            "-Wl,--section-start=.rom=0",
            "-o",
            elf,
            private / SOURCES[0],
            observer,
            rom_object,
        ],
        timeout=120,
    )
    require_separate_storage(elf, ((0x01000000, 0x20000),))
    executable = elf.read_bytes()
    result = base.run_command(
        [base.RUN, "--memory-region=0x01000000,128k", elf], timeout=execution_timeout()
    )
    if elf.read_bytes() != executable or fixture_path.read_bytes() != fixture:
        raise ValueError("the ignition consumer ELF or fixture changes during execution")
    for name, data in consumed.items():
        if (private / name).read_bytes() != data or (
            name != HEADER and (TOOL_DIR / name).read_bytes() != data
        ):
            raise ValueError("an ignition consumer source changes during execution")
    count = len(declared["windows"]) * len(SELECTORS) * len(INPUTS)
    marker = (
        f"VQ_SH_ELF_IGNITION_LITERAL_CONSUMERS status=PASS "
        f"cases={count} windows={len(declared['windows'])}"
    )
    if result.stdout.splitlines() != [marker]:
        raise ValueError("the ignition consumer gate lacks its unique complete terminal marker")
    return marker
