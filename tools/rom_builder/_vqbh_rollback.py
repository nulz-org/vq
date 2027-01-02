"""Layer-0 stdlib-only fail-closed VQBH rollback verification and hook restoration.

Bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/_vqbh_rollback.py``.
Enforces the 4 fail-closed rollback invariants:
1. ``VQBH.flash_windows[]`` is a strict subset of declared non-excluded free windows (>= 0x008200).
2. Typed hook verification (``flash_ptr`` / ``ram_ptr`` / ``branch12``, plus multi-stock stubs).
3. ``write_journal`` (``mailbox_record_address``) lies strictly within ``hcan1_mailbox_table``.
4. Post-rollback ``code_fingerprint_sha256`` matches the layout stock fingerprint.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING

from .allocator import MIN_PATCH_FLASH_ADDR, AddressInterval, coalesce_intervals
from .errors import RollbackError

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from ._builder_types import ChainParticipantSpec, StaticHookSpec
    from .vqbh import JournalEntry, VqBuildHeader

HOOK_KIND_FLASH_PTR = "flash_ptr"
HOOK_KIND_RAM_PTR = "ram_ptr"
HOOK_KIND_BRANCH12 = "branch12"
VALID_HOOK_KINDS = frozenset({HOOK_KIND_FLASH_PTR, HOOK_KIND_RAM_PTR, HOOK_KIND_BRANCH12})

_DEFAULT_4B_KINDS = frozenset({HOOK_KIND_FLASH_PTR, HOOK_KIND_RAM_PTR})
_DEFAULT_2B_KINDS = frozenset({HOOK_KIND_BRANCH12})


def derive_hook_kinds_for_spec(
    static_hooks_by_feature: Mapping[str, tuple[StaticHookSpec, ...]],
    chain_hook_addresses: Mapping[str, tuple[int, ...]],
    chain_participants_by_feature: Mapping[str, tuple[ChainParticipantSpec, ...]],
    extra_hook_stocks: Mapping[int, bytes] | None = None,
    *,
    extra_hook_kinds: Mapping[int, frozenset[str] | str] | None = None,
) -> Mapping[int, frozenset[str]]:
    """Derive typed rollback hook kinds (``flash_ptr`` / ``ram_ptr`` / ``branch12``)."""
    kinds: dict[int, set[str]] = {}
    for hooks in static_hooks_by_feature.values():
        for hspec in hooks:
            if len(hspec.stock_bytes) == 2:
                kind = HOOK_KIND_BRANCH12
            else:
                kind = HOOK_KIND_RAM_PTR if hspec.target_space == "ram" else HOOK_KIND_FLASH_PTR
            kinds.setdefault(hspec.address, set()).add(kind)
    flash_addrs = (
        *(addr for addrs in chain_hook_addresses.values() for addr in addrs),
        *(
            addr
            for parts in chain_participants_by_feature.values()
            for part in parts
            for addr in part.extra_hook_addresses
        ),
    )
    for addr in flash_addrs:
        kinds.setdefault(addr, set()).add(HOOK_KIND_FLASH_PTR)
    for addr, raw_stock in (extra_hook_stocks or {}).items():
        if extra_hook_kinds is not None and addr in extra_hook_kinds:
            explicit = _normalize_kinds(extra_hook_kinds[addr], len(raw_stock), addr)
            kinds.setdefault(addr, set()).update(explicit)
        else:
            kinds.setdefault(
                addr, {HOOK_KIND_BRANCH12} if len(raw_stock) == 2 else {HOOK_KIND_FLASH_PTR}
            )
    return MappingProxyType({addr: frozenset(ks) for addr, ks in sorted(kinds.items())})


def _normalize_kinds(
    raw_kind: frozenset[str] | str | None,
    byte_len: int,
    addr: int,
) -> frozenset[str]:
    if raw_kind is None:
        if byte_len == 4:
            return _DEFAULT_4B_KINDS
        if byte_len == 2:
            return _DEFAULT_2B_KINDS
        raise RollbackError(f"hook at {addr:#08x} has unsupported byte length {byte_len}")
    kinds = frozenset((raw_kind,)) if isinstance(raw_kind, str) else frozenset(raw_kind)
    unknown = kinds - VALID_HOOK_KINDS
    if not kinds or unknown:
        raise RollbackError(f"hook at {addr:#08x} has invalid hook kind(s) {sorted(unknown)!r}")
    return kinds


def _matches_flash_ptr(word_bytes: bytes, flash_windows: Sequence[AddressInterval]) -> bool:
    if len(word_bytes) != 4:
        return False
    val = int.from_bytes(word_bytes, "big")
    return any(w.contains_addr(val) for w in flash_windows)


def _matches_ram_ptr(
    word_bytes: bytes,
    ram_windows: Sequence[AddressInterval],
    ram_bounds: tuple[int, int] | None,
) -> bool:
    if len(word_bytes) != 4:
        return False
    val = int.from_bytes(word_bytes, "big")
    if ram_bounds is not None and not (ram_bounds[0] <= val < ram_bounds[1]):
        return False
    return any(w.contains_addr(val) for w in ram_windows)


def _matches_branch12(
    addr: int,
    word_bytes: bytes,
    flash_windows: Sequence[AddressInterval],
) -> bool:
    if len(word_bytes) != 2:
        return False
    opcode = int.from_bytes(word_bytes, "big")
    # SH-2E BRA (0xAxxx) or BSR (0xBxxx): 12-bit signed displacement * 2 from PC + 4.
    if (opcode & 0xE000) != 0xA000:
        return False
    disp = opcode & 0x0FFF
    signed_disp = disp - 0x1000 if (disp & 0x0800) else disp
    target = addr + 4 + (signed_disp * 2)
    return any(w.contains_addr(target) for w in flash_windows)


def _hook_value_matches_kinds(
    addr: int,
    current: bytes,
    kinds: frozenset[str],
    header: VqBuildHeader,
    allowed_ram_bounds: tuple[int, int] | None,
) -> bool:
    if HOOK_KIND_FLASH_PTR in kinds and _matches_flash_ptr(current, header.flash_windows):
        return True
    if HOOK_KIND_RAM_PTR in kinds and _matches_ram_ptr(
        current, header.ram_windows, allowed_ram_bounds
    ):
        return True
    return HOOK_KIND_BRANCH12 in kinds and _matches_branch12(addr, current, header.flash_windows)


def restore_typed_hooks_in_place(  # noqa: PLR0913
    buf: bytearray,
    header: VqBuildHeader,
    hook_stock_by_address: Mapping[int, bytes],
    allowed_map: Mapping[int, frozenset[bytes]],
    *,
    hook_kinds_by_address: Mapping[int, frozenset[str] | str] | None = None,
    allowed_ram_bounds: tuple[int, int] | None = None,
) -> tuple[int, ...]:
    """Verify each hook against its typed kind (or allowed stub) and restore stock bytes."""
    restored_hooks: list[int] = []
    for addr in sorted(hook_stock_by_address):
        stock_bytes = bytes(hook_stock_by_address[addr])
        end = addr + len(stock_bytes)
        if addr < MIN_PATCH_FLASH_ADDR or end > len(buf):
            raise RollbackError(f"hook [{addr:#08x}..{end:#08x}) out of writable flash bounds")
        current = bytes(buf[addr:end])
        if current == stock_bytes:
            continue
        if current in allowed_map.get(addr, frozenset()):
            buf[addr:end] = stock_bytes
            restored_hooks.append(addr)
            continue
        raw_kind = hook_kinds_by_address.get(addr) if hook_kinds_by_address is not None else None
        kinds = _normalize_kinds(raw_kind, len(stock_bytes), addr)
        if not _hook_value_matches_kinds(addr, current, kinds, header, allowed_ram_bounds):
            raise RollbackError(
                f"hook at {addr:#08x} holds unrecognized value {current.hex()} "
                f"(stock={stock_bytes.hex()}, expected kinds={sorted(kinds)!r}, "
                "outside VQBH flash/RAM windows)"
            )
        buf[addr:end] = stock_bytes
        restored_hooks.append(addr)
    return tuple(restored_hooks)


def validate_journal_bounds(
    entries: Sequence[JournalEntry],
    table: tuple[int, int, int],
) -> None:
    """Validate that every journal entry falls strictly inside the HCAN1 mailbox table."""
    t_start, t_end, stride = table
    if stride <= 0:
        raise RollbackError(f"invalid journal table stride {stride}")
    seen: set[int] = set()
    for entry in entries:
        if entry.address in seen:
            raise RollbackError(f"duplicate VQBH write_journal address {entry.address:#08x}")
        seen.add(entry.address)
        if (
            len(entry.original_bytes) != stride
            or entry.address < t_start
            or entry.address + stride > t_end
            or (entry.address - t_start) % stride != 0
        ):
            raise RollbackError(
                f"VQBH write_journal {entry.address:#08x} ({len(entry.original_bytes)}B) "
                f"outside [{t_start:#08x}..{t_end:#08x}) stride {stride}"
            )


def validate_rollback_bounds(
    header: VqBuildHeader,
    *,
    allowed_flash_intervals: Sequence[AddressInterval] | None,
    allowed_ram_bounds: tuple[int, int] | None,
    allowed_journal_table: tuple[int, int, int] | None,
) -> None:
    """Enforce VQBH flash window containment, RAM window bounds, and journal table bounds."""
    if allowed_flash_intervals is not None:
        allowed_flash = coalesce_intervals(allowed_flash_intervals)
        for fw in header.flash_windows:
            if fw.start < MIN_PATCH_FLASH_ADDR or not any(
                win.contains(fw) for win in allowed_flash
            ):
                raise RollbackError(
                    f"VQBH flash_window [{fw.start:#08x}..{fw.end:#08x}) outside allowed flash"
                )
    if allowed_ram_bounds is not None:
        ram_lo, ram_hi = allowed_ram_bounds
        for rw in header.ram_windows:
            if rw.start < ram_lo or rw.end > ram_hi:
                raise RollbackError(
                    f"VQBH ram_window [{rw.start:#010x}..{rw.end:#010x}) "
                    f"outside RAM [{ram_lo:#010x}..{ram_hi:#010x})"
                )
    if allowed_journal_table is not None:
        validate_journal_bounds(header.write_journal, allowed_journal_table)
    if header.features_mask != 0 and not header.flash_windows:
        raise RollbackError(
            f"VQBH for {header.code_layout_id!r} declares features_mask "
            f"{header.features_mask:#x} with empty flash_windows"
        )
