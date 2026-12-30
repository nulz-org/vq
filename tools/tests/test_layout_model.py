"""Tests for the many-to-many ECM code_layout_id / checksum_layout_id model."""

from __future__ import annotations

import pytest
from romcore import layout_model, rom_checksums
from romcore import rom as romkit


def test_layout_model_separates_34_code_layouts_and_36_checksum_layouts() -> None:
    model = layout_model.load_layout_model()
    assert len(model.by_code_layout) == 34
    assert len(model.code_layouts_by_checksum_layout) == 36
    assert len(model.by_rom) == 187

    # 1 code_layout_id -> N checksum_layout_id clusters
    assert model.checksum_layouts_by_code_layout["1my2a"] == ("sh7059_1my2a", "sh7059_1my3a")
    assert model.checksum_layouts_by_code_layout["1pn5a"] == (
        "sh7059_1pn5a",
        "sh7059_1pn5b",
        "sh7059_1pp9a",
    )
    assert model.checksum_layouts_by_code_layout["1ww3b"] == (
        "sh7059_1ww3b",
        "sh7059_3ev2a",
        "sh7059_3ev3a",
    )

    # M code_layout_id -> 1 checksum_layout_id clusters
    assert model.code_layouts_by_checksum_layout["sh7058_1cj0c"] == ("1cj0c", "1cj1b")
    assert model.code_layouts_by_checksum_layout["sh7058_1nh0c"] == ("1mb6a", "1nh0c")
    assert model.code_layouts_by_checksum_layout["sh7058_1nh0d"] == ("1nf2d", "1nh0d")

    # Near-code split family sh7058_8mfk maps to distinct code and checksum layouts.
    assert model.binding_for_rom("JK00C").code_layout_id == "jk00c"
    assert model.binding_for_rom("JK00C").checksum_layout_id == "sh7058_8mfk_jk00c"
    assert model.binding_for_rom("JK00D").code_layout_id == "jk00d"
    assert model.binding_for_rom("JK00D").checksum_layout_id == "sh7058_8mfk_jk00d"

    # Low-ROM stamp mask extracted declaratively from homology exact_ranges for 1ca4a.
    assert model.code_layout("1ca4a").low_rom_stamp_masks == ((0x0C00, 0x0D04),)
    assert model.code_layout("7mfk").low_rom_stamp_masks == ()


@pytest.mark.slow
def test_prefix_free_romcore_checksums_succeed_on_all_187_stock_roms() -> None:
    model = layout_model.load_layout_model()
    for rom_name, binding in sorted(model.by_rom.items()):
        stock = romkit.load(rom_name).data
        # Both exact per-ROM checksum_layout_id and layout-default checksum_layout_id work!
        exact_layout = rom_checksums.layout_by_key(binding.checksum_layout_id, for_build=True)
        default_layout = rom_checksums.layout_by_key(
            model.code_layout(binding.code_layout_id).default_checksum_layout_id,
            for_build=True,
        )
        assert rom_checksums.verify(stock, exact_layout).valid, rom_name
        assert rom_checksums.verify(stock, default_layout).valid, rom_name

        edited = bytearray(stock)
        edited[0x9000] ^= 0x11
        recalculated = rom_checksums.recalculate(edited, default_layout)
        assert recalculated[:0x8200] == stock[:0x8200]
        assert rom_checksums.verify(recalculated, default_layout).valid, rom_name
