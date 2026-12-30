"""Reject stock HCAN1 and diagnostic ID collisions before image output (v3)."""

from dataclasses import replace

import pytest
from romcore import rom_checksums

from patches import build_rom, runtime_targets
from patches.can_telemetry import can_telemetry, can_telemetry_compose
from patches.core import stock_can_bus


def build(target, can_id, *, enabled=True):
    profile = replace(
        build_rom.builtin_profile(target.family),
        telemetry=can_telemetry.Configuration(enabled=enabled, can_id=can_id),
    )
    return build_rom.build_image(target.stock_image.data, rom=target.rom, profile=profile)


@pytest.fixture(scope="module")
def jk08a_target():
    return runtime_targets.load_runtime_target("JK08A")


@pytest.mark.parametrize(
    "role,can_id,mailbox",
    (("frame2", 0x180, 7), ("frame9", 0x177, 8), ("control", 0x171, 8)),
)
def test_builder_rejects_stock_transmit_id(jk08a_target, role, can_id, mailbox):
    with pytest.raises(build_rom.BuildError) as caught:
        build(jk08a_target, can_id)
    assert f"telemetry {role} CAN ID" in str(caught.value)
    assert f"stock HCAN1 mailbox {mailbox} (TX," in str(caught.value)


def test_highest_permitted_base_id_builds(jk08a_target):
    result = build(jk08a_target, 0x6F0)
    assert result.profile.telemetry.can_id == 0x6F0
    assert result.profile.telemetry.control_can_id == 0x6FF
    assert rom_checksums.verify(result.data, jk08a_target.checksum_layout).valid
    assert jk08a_target.telemetry_layout.control_mailbox == 31


@pytest.mark.parametrize("can_id", (0x6F1, 0x700))
def test_builder_rejects_base_ids_above_0x6f0(jk08a_target, can_id):
    with pytest.raises(build_rom.BuildError):
        build(jk08a_target, can_id)


@pytest.mark.parametrize(
    "role,offset,identifier,mailbox,direction",
    (
        ("frame0", 0, 0x245, 16, "RX"),
        ("frame9", 9, 0x245, 16, "RX"),
        ("response", 0x0E, 0x6E2, 3, "TX"),
        ("control", 0x0F, 0x551, 4, "TX"),
    ),
)
def test_receive_and_tx_records_reject_all_v3_ids(
    jk08a_target, role, offset, identifier, mailbox, direction
):
    with pytest.raises(build_rom.BuildError) as caught:
        build(jk08a_target, identifier - offset)
    assert f"telemetry {role} CAN ID {identifier:#05x}" in str(caught.value)
    assert f"stock HCAN1 mailbox {mailbox} ({direction}," in str(caught.value)


@pytest.mark.parametrize(
    "role,offset,identifier",
    (
        ("frame0", 0, 0x60D),
        ("frame9", 9, 0x6C2),
        ("response", 0x0E, 0x60D),
        ("control", 0x0F, 0x6C2),
        ("frame0", 0, 0x421),
        ("frame5", 5, 0x25A),
        ("frame0", 0, 0x25A),
        ("frame0", 0, 0x292),
        ("control", 0x0F, 0x544),
    ),
)
def test_builder_rejects_non_ecm_stock_bus_can_ids(jk08a_target, role, offset, identifier):
    with pytest.raises(build_rom.BuildError) as caught:
        build(jk08a_target, identifier - offset)
    assert f"telemetry {role} CAN ID {identifier:#05x}" in str(caught.value)
    assert "known stock vehicle CAN bus ID" in str(caught.value)


def test_stock_bus_registry_stays_disjoint_and_below_diagnostic_range(tmp_path):
    stock_ids = stock_can_bus.known_stock_bus_can_ids()
    assert {
        0x002,
        0x251,
        0x253,
        0x25A,
        0x25B,
        0x25C,
        0x25D,
        0x25E,
        0x25F,
        0x292,
        0x29E,
        0x2A5,
        0x2D1,
        0x421,
        0x544,
        0x60D,
        0x611,
        0x6C2,
        0x6E2,
    }.issubset(stock_ids)
    assert 0x6F2 not in stock_ids
    assert all(0x000 <= cid < 0x6F0 for cid in stock_ids)

    dup = tmp_path / "dup.toml"
    dup.write_text(
        "[stock_bus]\nobserved_non_decoded_can_ids = [0x180]\n"
        "[[stock_frames]]\nid = 'f'\ncan_id = 0x180\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicates"):
        stock_can_bus.known_stock_bus_can_ids(dup)

    dup_reserved = tmp_path / "dup_reserved.toml"
    dup_reserved.write_text(
        "[stock_bus]\nobserved_non_decoded_can_ids = [0x60D]\nreserved_module_can_ids = [0x60D]\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicates"):
        stock_can_bus.known_stock_bus_can_ids(dup_reserved)


@pytest.mark.slow
def test_inactive_ids_are_image_local_within_an_exact_code_family():
    result = build(runtime_targets.load_runtime_target("JK00A"), 0x220)
    assert result.profile.telemetry.can_id == 0x220
    with pytest.raises(build_rom.BuildError, match="stock HCAN1 mailbox 1"):
        build(runtime_targets.load_runtime_target("JK08A"), 0x239)


@pytest.mark.parametrize("can_id", (0x177, 0x171))
def test_disabled_startup_does_not_allow_a_later_collision(jk08a_target, can_id):
    with pytest.raises(build_rom.BuildError, match="stock HCAN1 mailbox 8"):
        build(jk08a_target, can_id, enabled=False)


@pytest.fixture(scope="module")
def canonical_base():
    return can_telemetry_compose.build_base_composition()


@pytest.mark.parametrize("can_id", (0x177, 0x171))
@pytest.mark.parametrize("encoded", (False, True))
def test_composition_checks_model_and_encoded_configuration(canonical_base, can_id, encoded):
    configuration = can_telemetry.Configuration(can_id=can_id)
    if encoded:
        configuration = configuration.to_bytes()
    with pytest.raises(ValueError, match="stock HCAN1 mailbox 8"):
        can_telemetry_compose.compose(base=canonical_base, configuration=configuration)


def test_unreviewed_layout_and_record_type_fail_closed(jk08a_target):
    layout = jk08a_target.telemetry_layout
    # Unreviewed ROM size fails closed when no explicit mailbox_table_spec is supplied.
    with pytest.raises(ValueError, match="format has not been reviewed"):
        can_telemetry_compose._validated_configuration(
            None,
            layout=replace(layout, rom="UNREVIEWED"),
            base=jk08a_target.stock_image.data[:0x80000],
        )
    source = bytearray(jk08a_target.stock_image.data)
    source[layout.mailbox_record_address - 25 * 4] = 0xA3
    with pytest.raises(ValueError, match="unreviewed stock HCAN1 record type"):
        can_telemetry_compose._validated_configuration(None, layout=layout, base=bytes(source))


def test_control_mailbox_inactivity_and_aliasing_fail_closed(jk08a_target):
    layout = jk08a_target.telemetry_layout
    # Point control_mailbox at an occupied in-table stock mailbox (MB16 RX 0x245).
    with pytest.raises(ValueError, match="control RX mailbox 16"):
        can_telemetry_compose._validated_configuration(
            None,
            layout=replace(layout, control_mailbox=16),
            base=jk08a_target.stock_image.data,
        )
    # Occupied TX mailbox record also fails closed.
    dirty_tx = bytearray(jk08a_target.stock_image.data)
    dirty_tx[layout.mailbox_record_address : layout.mailbox_record_address + 4] = (
        b"\x03\x08\x20\x00"
    )
    with pytest.raises(ValueError, match="TX mailbox 26"):
        can_telemetry_compose._validated_configuration(None, layout=layout, base=bytes(dirty_tx))
