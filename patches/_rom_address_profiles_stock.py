"""Stock-image anchor verification for layout-first ROM address profiles."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from patches._rom_address_profiles_schema import AddressProfileError
from patches._rom_address_profiles_structure import _map_family_sources
from patches.map_switching import map_switching_layout
from tools.rom_builder import allocator, mailbox, vqbh

if TYPE_CHECKING:
    from collections.abc import Sequence

    from patches._rom_address_profiles_schema import AddressProfile, EepromPersistenceProfile

COHERENT_SNAPSHOT_PROLOGUE_BYTES = 40
COHERENT_SNAPSHOT_SHC_SEQUENCE: tuple[int, ...] = (
    0x4F22,
    0x4F13,
    0x401E,
    0x0002,
    0xCBF0,
    0x400E,
)
COHERENT_SNAPSHOT_CALL_OFFSET_MIN = 770
COHERENT_SNAPSHOT_CALL_OFFSET_MAX = 900
_CALLER_TST_BIT2 = 0xC804
_CALLER_AND_CLEAR_BIT5 = 0xC9DF
_CALLER_PRE_BYTES = 20
_CALLER_POST_BYTES = 12


def _has_subsequence(words: Sequence[int], pattern: Sequence[int]) -> bool:
    it = iter(words)
    return all(target in it for target in pattern)


def _has_sh7058_legacy_snapshot_prologue(words: Sequence[int]) -> bool:
    """Match the pre-facelift SH7058 interrupt-mask prologue (sts.l pr -> ldc r2,sr)."""
    for reg_x in range(16):
        pattern = (
            0x4F22,
            0x0202,
            0xE0F0 | (reg_x << 8),
            0x600C | (reg_x << 8) | (reg_x << 4),
            0x220B | (reg_x << 4),
            0x420E,
        )
        if _has_subsequence(words, pattern):
            return True
    return False


def _sh2_clobbers_register(word: int, reg: int) -> bool:
    """Return True if SH-2E instruction ``word`` writes or invalidates ``reg``."""
    hi = (word >> 12) & 0xF
    rn = (word >> 8) & 0xF
    rm = (word >> 4) & 0xF
    lo = word & 0xF
    if reg < 8 and (hi == 0xB or (word & 0xF0FF) == 0x400B or (word & 0xF0FF) == 0x0003):
        return True
    if reg == 0 and (
        (word & 0xFE00) == 0x8400
        or (word & 0xFC00) == 0xC400
        or (word & 0xFF00) in (0xC900, 0xCA00, 0xCB00)
    ):
        return True
    if rm == reg and (
        (hi == 0x6 and lo in (0x4, 0x5, 0x6))
        or (hi == 0xF and lo == 0x9)
        or (hi in (0x0, 0x4) and lo == 0xF)
    ):
        return True
    if rn != reg:
        return False
    return (
        hi in (0x5, 0x6, 0x7, 0x9, 0xD, 0xE)
        or (hi == 0x0 and (lo in (0x2, 0xA, 0xC, 0xD, 0xE, 0xF) or (word & 0xFF) == 0x29))
        or (hi == 0x2 and lo in (0x4, 0x5, 0x6, 0x9, 0xA, 0xB, 0xD))
        or (hi == 0x3 and lo not in (0x0, 0x2, 0x3, 0x5, 0x6, 0x7, 0xD))
        or (
            hi == 0x4
            and (
                lo in (0x0, 0x2, 0x3, 0x4, 0x6, 0x7, 0x8, 0x9, 0xF)
                or (lo in (0x1, 0x5) and rm != 0x1)
            )
        )
        or (hi == 0xF and lo == 0xB)
    )


def validate_coherent_snapshot_target(
    image: bytes | bytearray | memoryview,
    target_addr: int,
    *,
    is_sh7059: bool,
    context: str = "coherent_snapshot",
) -> None:
    """Require the 10.24 ms interrupt-masking snapshot prologue in the first 40 bytes."""
    if (
        target_addr < 0
        or target_addr % 2
        or target_addr + COHERENT_SNAPSHOT_PROLOGUE_BYTES > len(image)
    ):
        raise AddressProfileError(
            f"{context}: coherent_snapshot target {target_addr:#010x} is misaligned or "
            "out of bounds"
        )
    words = struct.unpack_from(">20H", image, target_addr)
    if _has_subsequence(words, COHERENT_SNAPSHOT_SHC_SEQUENCE):
        return
    if not is_sh7059 and _has_sh7058_legacy_snapshot_prologue(words):
        return
    expected_hex = " -> ".join(f"{w:04x}" for w in COHERENT_SNAPSHOT_SHC_SEQUENCE)
    raise AddressProfileError(
        f"{context}: target {target_addr:#010x} fails coherent_snapshot prologue invariant "
        f"(first {COHERENT_SNAPSHOT_PROLOGUE_BYTES} B must contain {expected_hex})"
    )


def _has_main_loop_caller_pattern(
    image: bytes | bytearray | memoryview,
    call_addr: int,
) -> bool:
    """Return True if a mov.l loader of ``call_addr`` feeds ``c804 ... jsr @rN ... c9df``."""
    lo = max(0, call_addr - 1024)
    for ins in range(lo, call_addr, 2):
        word = struct.unpack_from(">H", image, ins)[0]
        if (word & 0xF000) != 0xD000:
            continue
        if ((ins & ~3) + 4 + (word & 0xFF) * 4) != call_addr:
            continue
        reg = (word >> 8) & 0xF
        jsr_opcode = 0x400B | (reg << 8)
        for jsr_addr in range(ins + 2, call_addr, 2):
            cur = struct.unpack_from(">H", image, jsr_addr)[0]
            if cur == jsr_opcode:
                pre_lo = max(0, jsr_addr - _CALLER_PRE_BYTES)
                pre = struct.unpack_from(f">{(jsr_addr - pre_lo) // 2}H", image, pre_lo)
                post_hi = min(len(image), jsr_addr + _CALLER_POST_BYTES)
                post_cnt = (post_hi - (jsr_addr + 2)) // 2
                post = struct.unpack_from(f">{post_cnt}H", image, jsr_addr + 2)
                if _CALLER_TST_BIT2 in pre and _CALLER_AND_CLEAR_BIT5 in post:
                    return True
            if cur in (0x000B, 0x002B) or (cur & 0xF0FF) == 0x402B:
                break
            if _sh2_clobbers_register(cur, reg):
                break
    return False


def validate_coherent_snapshot_callsite(  # noqa: PLR0913
    image: bytes | bytearray | memoryview,
    call_addr: int,
    target_addr: int,
    startup_initializer_addr: int,
    *,
    is_sh7059: bool,
    context: str = "coherent_snapshot_call",
) -> None:
    """Fail-closed validation of the 10.24 ms main-loop coherent_snapshot call-site."""
    if call_addr < 0 or call_addr % 4 or call_addr + 4 > len(image):
        raise AddressProfileError(
            f"{context}: literal pool {call_addr:#010x} is misaligned or out of bounds"
        )
    actual_target = struct.unpack_from(">I", image, call_addr)[0]
    if actual_target != target_addr:
        raise AddressProfileError(
            f"{context}: literal pool {call_addr:#010x} holds {actual_target:#010x}, "
            f"expected {target_addr:#010x}"
        )
    validate_coherent_snapshot_target(
        image,
        target_addr,
        is_sh7059=is_sh7059,
        context=context,
    )
    delta = call_addr - startup_initializer_addr
    if not (COHERENT_SNAPSHOT_CALL_OFFSET_MIN <= delta <= COHERENT_SNAPSHOT_CALL_OFFSET_MAX):
        raise AddressProfileError(
            f"{context}: call-site {call_addr:#010x} is {delta:+d} B from startup_initializer "
            f"{startup_initializer_addr:#010x}, outside expected "
            f"+{COHERENT_SNAPSHOT_CALL_OFFSET_MIN}..+{COHERENT_SNAPSHOT_CALL_OFFSET_MAX} B"
        )
    if not _has_main_loop_caller_pattern(image, call_addr):
        raise AddressProfileError(
            f"{context}: call-site {call_addr:#010x} lacks main-loop caller pattern "
            "c804 ... jsr @rN ... c9df"
        )


def _read_u32(image: bytes, address: int, context: str) -> int:
    if address % 2 or address + 4 > len(image):
        raise AddressProfileError(f"{context}: invalid 32-bit stock address")
    return int.from_bytes(image[address : address + 4], "big")


def _branch_displacement(word: int) -> int | None:
    if word & 0xE000 == 0xA000:
        displacement = word & 0x0FFF
        return displacement - 0x1000 if displacement & 0x0800 else displacement
    if word & 0xF900 == 0x8900:
        displacement = word & 0x00FF
        return displacement - 0x0100 if displacement & 0x0080 else displacement
    return None


def _validate_unreferenced_routine(profile: AddressProfile, data: bytes) -> None:
    """Preserve the bounded scan attached to the legacy region identifier.

    The scan rejects aligned pointer values into the region and encoded
    direct branches to its entry. It establishes neither instruction
    boundaries nor absence of interior or computed control-flow entries.
    Lookup-literal coverage has no exemption based on this scan.
    """
    routine = profile.ignition_unreferenced_routine
    if routine is None:
        return
    occupied = data[: profile.free_rom.start]
    high = routine.start >> 16
    if (routine.end - 1) >> 16 != high:
        raise AddressProfileError(f"{profile.rom}: unreferenced routine crosses a 64 KiB boundary")
    prefix = high.to_bytes(2, "big")
    position = occupied.find(prefix)
    while position != -1:
        value = int.from_bytes(occupied[position : position + 4], "big")
        if position % 2 == 0 and routine.start <= value < routine.end:
            raise AddressProfileError(
                f"{profile.rom}: stock word at {position:#x} points into the "
                "unreferenced ignition routine"
            )
        position = occupied.find(prefix, position + 1)
    for address in range(max(0, routine.start - 0x1004), routine.end + 0x1000, 2):
        if routine.start <= address < routine.end:
            continue
        displacement = _branch_displacement(int.from_bytes(occupied[address : address + 2], "big"))
        if displacement is not None and address + 4 + displacement * 2 == routine.start:
            raise AddressProfileError(
                f"{profile.rom}: branch at {address:#x} enters the unreferenced ignition routine"
            )


def _validate_dual_octane_ignition_pools(profile: AddressProfile, data: bytes) -> None:
    if profile.ignition_coordinator != "dual_octane":
        return
    ign_fn = profile.map_symbol_by_key.get("ignition_lookup")
    if ign_fn is None:
        return
    needle = ign_fn.to_bytes(4, "big")
    search_space = data[: profile.free_rom.start]
    actual_pools: set[int] = set()
    pos = search_space.find(needle)
    while pos != -1:
        if pos % 4 == 0:
            actual_pools.add(pos)
        pos = search_space.find(needle, pos + 1)
    declared_pools = {
        hook.address for hook in profile.map_hooks if hook.key.startswith("ignition_lookup_")
    }
    if actual_pools != declared_pools:
        raise AddressProfileError(
            f"{profile.rom}: ignition_lookup literal pools "
            f"{sorted(hex(a) for a in actual_pools)} != declared hooks "
            f"{sorted(hex(a) for a in declared_pools)}"
        )


def _validate_stock_hooks_and_dids(profile: AddressProfile, data: bytes) -> None:
    hooks = profile.map_hooks + profile.rolling_hooks + profile.can_hooks
    checked: dict[int, int] = {}
    for hook in hooks:
        actual = _read_u32(data, hook.address, f"{profile.rom}.{hook.key}")
        if actual != hook.stock:
            raise AddressProfileError(
                f"{profile.rom}.{hook.key}: stock is {actual:#010x}, expected {hook.stock:#010x}"
            )
        previous = checked.setdefault(hook.address, hook.stock)
        if previous != hook.stock:
            raise AddressProfileError(f"{profile.rom}: conflicting stock hook at {hook.address:#x}")

    for item in profile.rolling_diagnostics:
        actual = _read_u32(data, item.pointer_address, f"{profile.rom}.{item.key}")
        if actual != 0xFFFFFFFF:
            raise AddressProfileError(f"{profile.rom}.{item.key}: diagnostic pointer is occupied")

    _validate_dual_octane_ignition_pools(profile, data)


def _validate_allocated_tx_mailbox(
    profile: AddressProfile, data: bytes
) -> mailbox.MailboxAllocation:
    try:
        scan = mailbox.scan_mailbox_table(data, profile.hcan1_mailbox_table)
        use_icc_fallback = not scan.table_free_mailboxes
        alloc = mailbox.allocate_mailboxes(
            data,
            profile.hcan1_mailbox_table,
            require_table_tx=not use_icc_fallback,
            allow_off_table_mb31_mb0_fallback=use_icc_fallback,
        )
    except mailbox.MailboxAllocationError as error:
        raise AddressProfileError(f"{profile.rom}: HCAN1 mailbox table invalid: {error}") from error
    if alloc.tx_record_address is not None:
        alloc_tx_stock = _read_u32(
            data, alloc.tx_record_address, f"{profile.rom}.allocated_tx_record"
        )
        if alloc_tx_stock not in mailbox.STOCK_INACTIVE_RECORDS:
            raise AddressProfileError(
                f"{profile.rom}.allocated_tx_record: stock is {alloc_tx_stock:#010x}, "
                f"expected one of {sorted(f'{v:#010x}' for v in mailbox.STOCK_INACTIVE_RECORDS)}"
            )
    elif not (alloc.uses_off_table_mb31_tx and alloc.uses_off_table_mb0_rx):
        raise AddressProfileError(f"{profile.rom}: allocated TX mailbox has no ROM table record")
    return alloc


def _validate_stock_can_anchors(profile: AddressProfile, data: bytes) -> None:
    alloc = _validate_allocated_tx_mailbox(profile, data)

    can = profile.can_symbol_by_key
    if not can:
        return
    for key in ("feedback_config_record", "occupied_mailbox_record"):
        address = can[f"{key}_address"]
        expected = can[f"{key}_value"] if key == "feedback_config_record" else can[f"{key}_stock"]
        actual = _read_u32(data, address, f"{profile.rom}.{key}")
        if actual != expected:
            raise AddressProfileError(
                f"{profile.rom}.{key}: stock is {actual:#010x}, expected {expected:#010x}"
            )

    canonical_mb_addr = can.get("mailbox_record_address")
    if canonical_mb_addr is None:
        if profile.rom == profile.canonical_rom and not (
            alloc.uses_off_table_mb31_tx and alloc.uses_off_table_mb0_rx
        ):
            raise AddressProfileError(
                f"{profile.rom}.mailbox_record: off-table profile requires MB31 TX / MB0 RX"
            )
    elif profile.rom == profile.canonical_rom or alloc.tx_record_address == canonical_mb_addr:
        actual_mb = _read_u32(data, canonical_mb_addr, f"{profile.rom}.mailbox_record")
        expected_mb = can["mailbox_record_stock"]
        if actual_mb != expected_mb:
            raise AddressProfileError(
                f"{profile.rom}.mailbox_record: stock is {actual_mb:#010x}, "
                f"expected {expected_mb:#010x}"
            )

    actual_payload_base = _read_u32(
        data,
        can["feedback_payload_base_literal"],
        f"{profile.rom}.feedback_payload_base",
    )
    if actual_payload_base != can["feedback_payload_base"]:
        raise AddressProfileError(
            f"{profile.rom}.feedback_payload_base: stock is "
            f"{actual_payload_base:#010x}, expected "
            f"{can['feedback_payload_base']:#010x}"
        )

    _validate_stock_coherent_snapshot(profile, data)


def _validate_stock_coherent_snapshot(profile: AddressProfile, data: bytes) -> None:
    snapshot_hook = profile.can_hook_by_key.get("coherent_snapshot_call")
    if snapshot_hook is None:
        return
    snapshot_sym = profile.can_symbol_by_key.get("coherent_snapshot")
    if snapshot_sym != snapshot_hook.stock:
        sym_desc = f"{snapshot_sym:#010x}" if snapshot_sym is not None else "None"
        raise AddressProfileError(
            f"{profile.rom}.coherent_snapshot: symbol {sym_desc} disagrees with "
            f"coherent_snapshot_call stock {snapshot_hook.stock:#010x}"
        )
    startup_hook = profile.map_hook_by_key.get("startup_initializer")
    if startup_hook is None:
        raise AddressProfileError(
            f"{profile.rom}: missing startup_initializer hook for coherent_snapshot check"
        )
    validate_coherent_snapshot_callsite(
        data,
        snapshot_hook.address,
        snapshot_hook.stock,
        startup_hook.address,
        is_sh7059=profile.is_sh7059,
        context=f"{profile.rom}.coherent_snapshot_call",
    )


def _validate_stock_cruise_free(profile: AddressProfile, data: bytes) -> None:
    if profile.cruise_free is None:
        return
    cf_span = profile.cruise_free.rom
    cf_bytes = data[cf_span.start : cf_span.end]
    if cf_bytes != bytes([0xFF]) * cf_span.size:
        first = next(i for i, v in enumerate(cf_bytes) if v != 0xFF)
        raise AddressProfileError(
            f"{profile.rom}: cruise_free ROM is occupied at {cf_span.start + first:#x}"
        )
    symbols = profile.map_symbol_by_key
    word_keys = ["rpm_fine_address", "app1_address", "app2_address"]
    if profile.cf_rpm_coarse_16bit:
        word_keys.append("rpm_coarse_address")
    for key in word_keys:
        if symbols[key] % 2:
            raise AddressProfileError(
                f"{profile.rom}.{key}: word-accessed RAM address "
                f"{symbols[key]:#x} is not 2-byte aligned"
            )


def _validate_stock_eeprom_cold_boot(
    profile: AddressProfile,
    ee: EepromPersistenceProfile,
    data: bytes,
) -> None:
    if ee.startup_cold_return_pc == ee.startup_warm_return_pc:
        raise AddressProfileError(
            f"{profile.rom}: startup_cold_return_pc must differ from startup_warm_return_pc"
        )
    if ee.startup_cold_return_pc == 0 and profile.is_canonical_7mfk:
        return
    cold_call = ee.startup_cold_return_pc - 4
    if cold_call < 0 or cold_call + 4 > len(data) or cold_call % 2:
        raise AddressProfileError(
            f"{profile.rom}: invalid startup_cold_return_pc {ee.startup_cold_return_pc:#x}"
        )
    bsr_word = int.from_bytes(data[cold_call : cold_call + 2], "big")
    slot_word = int.from_bytes(data[cold_call + 2 : cold_call + 4], "big")
    if (bsr_word & 0xF000) != 0xB000 or slot_word != 0x0009:
        raise AddressProfileError(
            f"{profile.rom}: startup_cold_return_pc - 4 ({cold_call:#x}) "
            "is not a BSR/NOP cold-boot callsite"
        )
    disp = bsr_word & 0x0FFF
    if disp & 0x0800:
        disp -= 0x1000
    tramp = cold_call + 4 + disp * 2
    if tramp < 0 or tramp + 6 > len(data):
        raise AddressProfileError(f"{profile.rom}: cold-boot trampoline {tramp:#x} is outside ROM")
    t0 = int.from_bytes(data[tramp : tramp + 2], "big")
    t1 = int.from_bytes(data[tramp + 2 : tramp + 4], "big")
    t2 = int.from_bytes(data[tramp + 4 : tramp + 6], "big")
    if (t0 & 0xFF00) != 0xD200 or t1 != 0x422B or t2 != 0x0009:
        raise AddressProfileError(
            f"{profile.rom}: cold-boot trampoline at {tramp:#x} "
            "is not mov.l @(disp,pc),r2; jmp @r2; nop"
        )
    pool_addr = (tramp & ~3) + 4 + (t0 & 0xFF) * 4
    startup_hook = profile.map_hook_by_key["startup_initializer"]
    if pool_addr != startup_hook.address:
        raise AddressProfileError(
            f"{profile.rom}: cold-boot trampoline pool {pool_addr:#x} "
            f"differs from startup_initializer hook {startup_hook.address:#x}"
        )


def _validate_stock_eeprom(profile: AddressProfile, data: bytes) -> None:
    ee = profile.eeprom_persistence
    if ee is None:
        return
    ee_span = ee.rom
    ee_bytes = data[ee_span.start : ee_span.end]
    if ee_bytes != bytes([0xFF]) * ee_span.size:
        first = next(i for i, v in enumerate(ee_bytes) if v != 0xFF)
        raise AddressProfileError(
            f"{profile.rom}: eeprom_persistence ROM is occupied at {ee_span.start + first:#x}"
        )
    symbols = profile.map_symbol_by_key
    for sym_key, expected_word in (
        ("stock_sci2_acquire", ee.acquire_entry_word),
        ("stock_sci2_release", ee.release_entry_word),
    ):
        addr = symbols[sym_key]
        actual_word = int.from_bytes(data[addr : addr + 2], "big")
        if actual_word != expected_word:
            raise AddressProfileError(
                f"{profile.rom}.{sym_key}: entry word is {actual_word:#06x}, "
                f"expected {expected_word:#06x}"
            )
    _validate_stock_eeprom_cold_boot(profile, ee, data)


def _validate_stock_erased_regions(profile: AddressProfile, data: bytes) -> None:
    free = data[profile.free_rom.start : profile.free_rom.end]
    if free != bytes([0xFF]) * profile.free_rom.size:
        first = next(index for index, value in enumerate(free) if value != 0xFF)
        raise AddressProfileError(
            f"{profile.rom}: audited free ROM is occupied at {profile.free_rom.start + first:#x}"
        )
    if profile.injected_can_rom is not None:
        can_span = profile.injected_can_rom
        can_bytes = data[can_span.start : can_span.end]
        if can_bytes != bytes([0xFF]) * can_span.size:
            first = next(index for index, value in enumerate(can_bytes) if value != 0xFF)
            raise AddressProfileError(
                f"{profile.rom}: injected_can_rom is occupied at {can_span.start + first:#x}"
            )
    try:
        carved_rom = allocator.carve_intervals(
            profile.free_rom_windows,
            space="flash",
            flash_size=profile.rom_size,
        )
    except allocator.AllocationError as error:
        raise AddressProfileError(f"{profile.rom}: invalid free_rom_windows: {error}") from error
    for window_name, interval in carved_rom:
        chunk = data[interval.start : interval.end]
        if chunk != bytes([0xFF]) * interval.size:
            first = next(index for index, value in enumerate(chunk) if value != 0xFF)
            raise AddressProfileError(
                f"{profile.rom}: verified free_rom_window {window_name!r} is occupied at "
                f"{interval.start + first:#x}"
            )
    anchor_end = profile.header_anchor_addr + vqbh.VQBH_SLOT_SIZE
    anchor_bytes = data[profile.header_anchor_addr : anchor_end]
    if anchor_bytes != bytes([0xFF]) * vqbh.VQBH_SLOT_SIZE:
        first = next(index for index, value in enumerate(anchor_bytes) if value != 0xFF)
        raise AddressProfileError(
            f"{profile.rom}: VQBH anchor slot is occupied at "
            f"{profile.header_anchor_addr + first:#x}"
        )


def validate_stock_profile(
    profile: AddressProfile, image: bytes | bytearray | memoryview
) -> AddressProfile:
    """Bind a profile to its exact stock image and verify every stock anchor."""
    data = bytes(image)
    if len(data) != profile.rom_size:
        raise AddressProfileError(
            f"{profile.rom}: image has {len(data)} bytes, expected {profile.rom_size}"
        )
    _validate_stock_erased_regions(profile, data)

    _validate_stock_hooks_and_dids(profile, data)
    _validate_stock_can_anchors(profile, data)

    canonical = map_switching_layout.load_layout().family_by_key
    for key, source_key in _map_family_sources(profile).items():
        address = profile.map_family_by_key[key]
        size = canonical[source_key].byte_length
        if data[address : address + size] == bytes([0xFF]) * size:
            raise AddressProfileError(f"{profile.rom}.{key}: stock map is erased")
    if profile.ignition_unreferenced_routine is not None:
        _validate_unreferenced_routine(profile, data)
    _validate_stock_cruise_free(profile, data)
    _validate_stock_eeprom(profile, data)
    return profile
