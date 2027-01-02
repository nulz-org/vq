"""Instruction-level flash-window literal exclusion audit for ``build_patch_pack``."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from romcore import layout_model, rom_homology

from tools._l0_extractor_windows import discover_free_flash_windows
from tools.rom_builder import (
    MIN_PATCH_FLASH_ADDR,
    AddressInterval,
    MemoryWindow,
    carve_intervals,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class SafeFlashLiteralProof:
    """Instruction-level proof that an aligned 32-bit stock literal is a pure constant."""

    layout_id: str
    value: int
    load_sites: tuple[int, ...]
    proof: str


# Machine-verified pure arithmetic/comparison stock literals allowed inside
# declared free_rom_windows where canonical layouts place runtime sections
# across those addresses. Every entry is checked against all member ROMs in
# check_declared_flash_window_literal_exclusions().
PROVEN_SAFE_FLASH_LITERAL_ALLOWLIST: Mapping[tuple[str, int], SafeFlashLiteralProof] = (
    MappingProxyType(
        {
            ("1me3b", 0x0013FFEC): SafeFlashLiteralProof(
                layout_id="1me3b",
                value=0x0013FFEC,
                load_sites=(0x001118CC,),
                proof=(
                    "Pool 0x00111B10 loaded by mov.l @(0x111B10), r5 -> cmp/hi r5, r6: "
                    "unsigned saturation ceiling 65535*20 = 1310700 before /20; never "
                    "dereferenced (canonical eeprom_persistence writes across 0x0013FFEC)."
                ),
            ),
            ("1me3b", 0x00140104): SafeFlashLiteralProof(
                layout_id="1me3b",
                value=0x00140104,
                load_sites=(0x00116D4A,),
                proof=(
                    "Pool 0x00116D68 loaded by mov.l @(0x116D68), r1 -> cmp/eq r0, r1: "
                    "CPU self-test expected sum 1310980; never dereferenced (canonical "
                    "lt_exp2d_2b878 writes across 0x00140104)."
                ),
            ),
            ("jk71b", 0x0001E30C): SafeFlashLiteralProof(
                layout_id="jk71b",
                value=0x0001E30C,
                load_sites=(0x000D8752, 0x000D885E),
                proof=(
                    "Pool 0x000D893C loaded by mov.l @(0x0D893C), r6 -> cmp/hi r6, r5: "
                    "unsigned upper range clamp 123660 paired with 0x0000E30D (58125); "
                    "never dereferenced (canonical MS slot writes across 0x0001E30C)."
                ),
            ),
            ("jk75c", 0x0001E30C): SafeFlashLiteralProof(
                layout_id="jk75c",
                value=0x0001E30C,
                load_sites=(0x000D92A2, 0x000D93AE),
                proof=(
                    "Pool 0x000D948C loaded by mov.l @(0x0D948C), r6 -> cmp/hi r6, r5: "
                    "unsigned upper range clamp 123660 paired with 0x0000E30D (58125); "
                    "never dereferenced (canonical MS slot spans 0x0001E30C)."
                ),
            ),
        }
    )
)


def _find_movl_load_sites_for_literal(rom_data: bytes, value: int) -> tuple[list[int], set[int]]:
    """Return ``(aligned_pool_addrs, movl_load_sites)`` for 32-bit ``value`` in ``rom_data``."""
    needle = struct.pack(">I", value)
    pool_addrs = [
        off for off in range(0, len(rom_data) - 3, 4) if rom_data[off : off + 4] == needle
    ]
    sites: set[int] = set()
    for pool in pool_addrs:
        lo = max(0, pool - 1028) & ~1
        for pc in range(lo, min(len(rom_data) - 2, pool), 2):
            word = struct.unpack_from(">H", rom_data, pc)[0]
            if (word & 0xF000) == 0xD000:
                ea = (pc & ~3) + 4 + (word & 0xFF) * 4
                if ea == pool:
                    sites.add(pc)
    return pool_addrs, sites


def _verify_safe_literal_proof_against_roms(
    proof: SafeFlashLiteralProof,
    rom_ids: Sequence[str],
    all_images: Mapping[str, rom_homology.Image],
) -> list[str]:
    failures: list[str] = []
    expected_sites = set(proof.load_sites)
    for rom_id in rom_ids:
        data = all_images[rom_id].data
        pool_addrs, found_sites = _find_movl_load_sites_for_literal(data, proof.value)
        if not pool_addrs:
            failures.append(
                f"allowlist[{proof.layout_id!r}, {proof.value:#08x}]: value not found in {rom_id}"
            )
            continue
        if found_sites != expected_sites:
            failures.append(
                f"allowlist[{proof.layout_id!r}, {proof.value:#08x}] on {rom_id}: "
                f"declared load_sites {[hex(s) for s in sorted(expected_sites)]} != "
                f"actual mov.l sites {[hex(s) for s in sorted(found_sites)]}"
            )
    return failures


def _validate_safe_literal_allowlist(
    allowlist: Mapping[tuple[str, int], SafeFlashLiteralProof],
) -> list[str]:
    failures: list[str] = []
    for key, item in sorted(allowlist.items()):
        if key != (item.layout_id, item.value):
            failures.append(
                f"allowlist[{key!r}]: key disagrees with proof ({item.layout_id!r}, "
                f"{item.value:#08x})"
            )
        if item.value < MIN_PATCH_FLASH_ADDR or item.value % 4 != 0:
            failures.append(
                f"allowlist[{key!r}]: literal value {item.value:#08x} must be 4-byte aligned "
                f">= {MIN_PATCH_FLASH_ADDR:#08x}"
            )
        if not item.load_sites or any(site <= 0 or site % 2 != 0 for site in item.load_sites):
            failures.append(f"allowlist[{key!r}]: load_sites must list valid instruction addresses")
        if not item.proof.strip():
            failures.append(f"allowlist[{key!r}]: instruction-level proof text must be non-empty")
    return failures


def _parse_declared_flash_windows(
    raw_windows: Sequence[Mapping[str, Any]],
) -> tuple[MemoryWindow, ...]:
    windows: list[MemoryWindow] = []
    for item in raw_windows:
        name = str(item["name"])
        exclusions = tuple(
            AddressInterval(int(lo), int(hi), f"{name}.exc[{idx}]")
            for idx, (lo, hi) in enumerate(item.get("exclusions") or ())
        )
        windows.append(
            MemoryWindow(
                name=name,
                start=int(item["start"]),
                end=int(item["end"]),
                verified=bool(item.get("verified", True)),
                is_tail=bool(item.get("is_tail", False)),
                exclusions=exclusions,
            )
        )
    return tuple(windows)


def check_declared_flash_window_literal_exclusions(
    layouts: Mapping[str, Mapping[str, Any]],
    *,
    root: Path = ROOT,
    images: Mapping[str, rom_homology.Image] | None = None,
    allowlist: Mapping[
        tuple[str, int], SafeFlashLiteralProof
    ] = PROVEN_SAFE_FLASH_LITERAL_ALLOWLIST,
) -> list[str]:
    """Fail closed if any declared ``free_rom_window`` contains an uncovered 32-bit stock hit."""
    failures = _validate_safe_literal_allowlist(allowlist)
    if failures:
        return failures
    all_images = rom_homology.load_images() if images is None else images
    model = layout_model.load_layout_model()
    for lid in sorted(layouts):
        lay = layouts[lid]
        flash_size = int(lay["flash_size"])
        windows = _parse_declared_flash_windows(lay["free_rom_windows"])
        carved = carve_intervals(
            windows,
            space="flash",
            flash_size=flash_size,
            allow_tail_windows=True,
        )
        rep = discover_free_flash_windows(
            lid,
            root=root,
            boundary_margin=0,
            images=all_images,
        )
        member_roms = model.by_code_layout[lid].roms
        verified_allow_keys: set[tuple[str, int]] = set()
        for ref in rep.excluded_stock_references:
            if ref % 4 != 0 or ref < MIN_PATCH_FLASH_ADDR or ref >= flash_size:
                continue
            ref_slot = AddressInterval(ref, min(flash_size, ref + 4), "stock_literal")
            for win_name, iv in carved:
                if not iv.overlaps(ref_slot):
                    continue
                proof = allowlist.get((lid, ref))
                if proof is None:
                    failures.append(
                        f"layout {lid!r} free_rom_window {win_name!r} "
                        f"[{iv.start:#08x}..{iv.end:#08x}) contains uncovered aligned 32-bit "
                        f"stock literal hit {ref:#08x}..{ref + 4:#08x}; exclude it in "
                        "kb/feature/runtime.toml or document an instruction-level proof"
                    )
                elif (lid, ref) not in verified_allow_keys:
                    verified_allow_keys.add((lid, ref))
                    failures.extend(
                        _verify_safe_literal_proof_against_roms(proof, member_roms, all_images)
                    )
                break
    return failures


__all__ = [
    "PROVEN_SAFE_FLASH_LITERAL_ALLOWLIST",
    "SafeFlashLiteralProof",
    "check_declared_flash_window_literal_exclusions",
]
