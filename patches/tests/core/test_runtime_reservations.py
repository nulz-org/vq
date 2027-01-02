"""Cross-feature RAM disjointness, Flash floor, and N-window allocation tests."""

from __future__ import annotations

import itertools
from dataclasses import replace

import pytest

from patches import _build_rom_types, launch_control, registry, rom_address_profiles
from patches.can_telemetry import can_telemetry_layout
from patches.live_tuning import live_tuning_layout
from tools.rom_builder import allocator, vqbh


def test_canonical_7mfk_feature_active_ram_spans_are_disjoint_and_within_free_windows():
    active = _build_rom_types.validate_canonical_runtime_allocations()
    by_feature: dict[str, list[tuple[int, int]]] = {}
    for interval in active:
        owner = interval.label.split(".", 1)[0]
        by_feature.setdefault(owner, []).append((interval.start, interval.end))

    assert set(by_feature) == set(registry.FEATURE_KEYS)
    assert sorted(by_feature["map_switching"]) == [
        (0xFFFF5D00, 0xFFFF5D3C),
        (0xFFFF6000, 0xFFFF6060),
    ]
    assert sorted(by_feature["launch_control"]) == [
        (0xFFFF5D40, 0xFFFF5D6C),
        (0xFFFF6100, 0xFFFF6120),
        (0xFFFF6120, 0xFFFF6140),
    ]
    assert sorted(by_feature["can_telemetry"]) == [(0xFFFF5E00, 0xFFFF5FA0)]
    assert sorted(by_feature["rotational_idle"]) == [(0xFFFF6200, 0xFFFF6240)]
    assert sorted(by_feature["live_tuning"]) == [(0xFFFF6280, 0xFFFF6FC0)]

    # Verify all active RAM spans pack cleanly into 7mfk free_ram_windows via Layer-0 allocator.
    prof = rom_address_profiles.profile_for_layout("7mfk")
    groups = tuple(
        allocator.AtomicGroup(
            key=interval.label,
            units=(allocator.AllocationUnit(key=interval.label, size=interval.size, align=1),),
            align=1,
            fixed_base=interval.start,
        )
        for interval in active
    )
    plan = allocator.pack_groups(groups, prof.free_ram_windows, space="ram")
    assert len(plan.placements) == len(active)


def test_overlapping_feature_active_ram_is_rejected():
    layouts = {desc.key: desc.load_layout() for desc in registry.FEATURES}
    can_lay = layouts["can_telemetry"]
    assert isinstance(can_lay, can_telemetry_layout.Layout)
    overlapping_can = replace(
        can_lay,
        ram=replace(
            can_lay.ram,
            active=replace(can_lay.ram.active, start=0xFFFF5D60),
        ),
    )
    layouts["can_telemetry"] = overlapping_can
    with pytest.raises(_build_rom_types.BuildError, match="active RAM: .* overlaps"):
        _build_rom_types.validate_canonical_runtime_allocations(feature_layouts=layouts)


def test_active_and_future_ram_cannot_overlap():
    layouts = {desc.key: desc.load_layout() for desc in registry.FEATURES}
    lt_lay = layouts["live_tuning"]
    assert isinstance(lt_lay, live_tuning_layout.Layout)
    overlapping_lt = replace(
        lt_lay,
        ram=replace(
            lt_lay.ram,
            future=replace(lt_lay.ram.future, start=0xFFFF6FB0),
        ),
    )
    layouts["live_tuning"] = overlapping_lt
    with pytest.raises(_build_rom_types.BuildError, match="all RAM: .* overlaps"):
        _build_rom_types.validate_canonical_runtime_allocations(feature_layouts=layouts)


def test_ram_span_outside_7mfk_free_ram_windows_is_rejected():
    prof = rom_address_profiles.profile_for_layout("7mfk")
    narrowed_profile = replace(
        prof,
        free_ram_windows=(allocator.MemoryWindow("primary", 0xFFFF5D00, 0xFFFF6F00, True, False),),
    )
    with pytest.raises(_build_rom_types.BuildError, match="lies outside 7mfk free_ram_windows"):
        _build_rom_types.validate_canonical_runtime_allocations(profile=narrowed_profile)


def test_flash_window_below_0x008200_is_rejected():
    prof = rom_address_profiles.profile_for_layout("7mfk")
    bad_profile = replace(
        prof,
        free_rom_windows=(allocator.MemoryWindow("boot", 0x00008000, 0x000E1C2A, True, False),),
    )
    with pytest.raises(_build_rom_types.BuildError, match="below minimum CAN-flashable address"):
        _build_rom_types.validate_canonical_runtime_allocations(profile=bad_profile)


def test_rom_write_below_0x008200_is_rejected():
    layouts = {desc.key: desc.load_layout() for desc in registry.FEATURES}
    can_lay = layouts["can_telemetry"]
    assert isinstance(can_lay, can_telemetry_layout.Layout)
    bad_can = replace(can_lay, mailbox_record_address=0x000081FC)
    layouts["can_telemetry"] = bad_can
    with pytest.raises(_build_rom_types.BuildError, match="below minimum CAN-flashable address"):
        _build_rom_types.validate_canonical_runtime_allocations(feature_layouts=layouts)


def test_future_rom_reserve_cannot_overlap_active_write_or_checksum_or_vqbh_anchor(monkeypatch):
    layouts = {desc.key: desc.load_layout() for desc in registry.FEATURES}
    lt_lay = layouts["live_tuning"]
    assert isinstance(lt_lay, live_tuning_layout.Layout)
    overlapping_write = replace(
        lt_lay,
        reserved_rom=replace(lt_lay.reserved_rom, start=0x000DBF80, end=0x000DC400),
    )
    with pytest.raises(_build_rom_types.BuildError, match="ROM reserve overlaps active write"):
        _build_rom_types.validate_canonical_runtime_allocations(
            feature_layouts={**layouts, "live_tuning": overlapping_write}
        )

    prof = rom_address_profiles.profile_for_layout("7mfk")
    overlapping_anchor = replace(
        lt_lay,
        reserved_rom=replace(
            lt_lay.reserved_rom,
            start=prof.header_anchor_addr,
            end=prof.header_anchor_addr + 0x100,
        ),
    )
    with pytest.raises(_build_rom_types.BuildError, match="ROM reserve overlaps VQBH anchor slot"):
        _build_rom_types.validate_canonical_runtime_allocations(
            feature_layouts={**layouts, "live_tuning": overlapping_anchor}
        )

    can_lay = layouts["can_telemetry"]
    assert isinstance(can_lay, can_telemetry_layout.Layout)
    monkeypatch.setattr(
        _build_rom_types.canonical_checksums,
        "checksum_byte_offsets",
        lambda: (can_lay.reserved_rom.start,),
    )
    with pytest.raises(_build_rom_types.BuildError, match="ROM reserve overlaps a checksum"):
        _build_rom_types.validate_canonical_runtime_allocations()


def test_all_layout_profiles_satisfy_n_window_and_anchor_invariants():
    layouts = rom_address_profiles.load_layout_registry()
    for layout_id, profile in layouts.items():
        carved_rom = allocator.carve_intervals(
            profile.free_rom_windows,
            space="flash",
            flash_size=profile.rom_size,
        )
        carved_ram = allocator.carve_intervals(profile.free_ram_windows, space="ram")
        assert carved_rom, f"{layout_id}: empty carved Flash windows"
        assert carved_ram, f"{layout_id}: empty carved RAM windows"
        for _wname, iv in carved_rom:
            assert iv.start >= allocator.MIN_PATCH_FLASH_ADDR
            assert iv.end <= profile.rom_size
        anchor_slot = allocator.AddressInterval(
            profile.header_anchor_addr,
            profile.header_anchor_addr + vqbh.VQBH_SLOT_SIZE,
            "anchor",
        )
        assert any(iv.contains(anchor_slot) for _wname, iv in carved_rom), (
            f"{layout_id}: header_anchor_addr outside carved verified Flash windows"
        )

    # No artificial contiguous seams in Flash or RAM across all 33 layouts.
    for layout_id, profile in layouts.items():
        rom_sorted = sorted(profile.free_rom_windows, key=lambda w: w.start)
        for left, right in itertools.pairwise(rom_sorted):
            assert left.end < right.start, (
                f"{layout_id}: contiguous Flash seam between {left.name!r} and {right.name!r}"
            )
        ram_sorted = sorted(profile.free_ram_windows, key=lambda w: w.start)
        for left, right in itertools.pairwise(ram_sorted):
            assert left.end < right.start, (
                f"{layout_id}: contiguous RAM seam between {left.name!r} and {right.name!r}"
            )

    jk78c = layouts["jk78c"]
    jk78c_carved = allocator.carve_intervals(
        jk78c.free_rom_windows, space="flash", flash_size=jk78c.rom_size
    )
    assert [(name, iv.start, iv.end) for name, iv in jk78c_carved] == [
        ("cal_envelope", 0x0001CAAC, 0x0001E30C),
        ("cal_envelope", 0x0001E310, 0x0001FE00),
        ("verified_tail", 0x000FEC00, 0x000FFF80),
    ]
    assert [(w.name, w.start, w.end) for w in layouts["1me3b"].free_ram_windows] == [
        ("primary", 0xFFFF0C00, 0xFFFF7000),
    ]
    assert layouts["1me3b"].free_ram == rom_address_profiles.AddressRange(0xFFFF0C00, 0xFFFF7000)
    assert [
        (w.name, w.start, w.end, [(e.start, e.end) for e in w.exclusions])
        for w in layouts["1me3b"].free_rom_windows
    ] == [
        ("primary", 0x00139DC4, 0x0017FF80, []),
    ]
    assert [(w.name, w.start, w.end) for w in layouts["1ek7a"].free_ram_windows] == [
        ("primary", 0xFFFF2100, 0xFFFF7000),
    ]
    assert [(w.name, w.start, w.end) for w in layouts["1ek7a"].free_rom_windows] == [
        ("primary", 0x0015B6B0, 0x0017FF80),
    ]
    assert [(w.name, w.start, w.end) for w in layouts["1nd"].free_ram_windows] == [
        ("primary", 0xFFFF0C00, 0xFFFF7000),
    ]
    for hr_lid in ("jk00c", "jk00d"):
        assert [(w.name, w.start, w.end) for w in layouts[hr_lid].free_ram_windows] == [
            ("primary", 0xFFFF6000, 0xFFFF7000),
            ("secondary", 0xFFFF0C00, 0xFFFF1000),
        ]
    assert [(w.name, w.start, w.end) for w in layouts["jk78c"].free_ram_windows] == [
        ("primary", 0xFFFF0C00, 0xFFFF1000),
        ("upper", 0xFFFF6600, 0xFFFF7000),
    ]
    assert [w.name for w in layouts["jk00c"].free_rom_windows] == ["primary"]
    assert [w.name for w in layouts["7mfk"].free_ram_windows] == ["primary", "secondary"]
    assert launch_control.load_layout().payloads_ready
