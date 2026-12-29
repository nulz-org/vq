"""Registry bindings and execution image pins stay aligned with machine owners."""

import subprocess

import pytest

from tools import single_source


def test_new_non_ignored_registry_files_are_listed_before_staging(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, capture_output=True)
    manifests = tmp_path / "tools" / "romviz" / "roms"
    manifests.mkdir(parents=True)
    (manifests / "JK08A.toml").write_text('rom = "JK08A"\n')
    (manifests / "UNTRACKED.toml").write_text('rom = "UNTRACKED"\n')
    (manifests / "IGNORED.toml").write_text('rom = "IGNORED"\n')
    (tmp_path / ".gitignore").write_text("IGNORED.toml\n")
    subprocess.run(
        ["git", "-C", str(tmp_path), "add", "tools/romviz/roms/JK08A.toml", ".gitignore"],
        check=True,
        capture_output=True,
    )
    monkeypatch.setattr(single_source, "ROOT", tmp_path)
    assert list(single_source._tracked_under("tools/romviz/roms", ".toml")) == [
        "tools/romviz/roms/JK08A.toml",
        "tools/romviz/roms/UNTRACKED.toml",
    ]


def _drift(monkeypatch, path, old, new):
    read = single_source._text

    def drifted(name):
        text = read(name)
        if name == path:
            assert old in text, f"{path} no longer carries {old!r}"
            return text.replace(old, new)
        return text

    monkeypatch.setattr(single_source, "_text", drifted)


@pytest.mark.parametrize("expected", [None, [], ["["], [".*"]])
def test_benchmark_content_contracts_are_required_by_the_source_gate(monkeypatch, expected):
    read = single_source._toml
    config = read(single_source.KB_BENCH)
    config["question"][-1]["expect"] = expected
    monkeypatch.setattr(
        single_source,
        "_toml",
        lambda path: config if path == single_source.KB_BENCH else read(path),
    )
    with pytest.raises(single_source.SourceError, match="question .*: expect"):
        single_source.check_kb_questions()


@pytest.mark.parametrize("needs", ["ghidra", ["docker"], ["ghidra", "ghidra"]])
def test_benchmark_needs_name_known_capabilities_in_the_source_gate(monkeypatch, needs):
    read = single_source._toml
    config = read(single_source.KB_BENCH)
    config["question"][-1]["needs"] = needs
    monkeypatch.setattr(
        single_source,
        "_toml",
        lambda path: config if path == single_source.KB_BENCH else read(path),
    )
    with pytest.raises(single_source.SourceError, match="question .*: needs"):
        single_source.check_kb_questions()


@pytest.mark.parametrize(
    "check, path, old, new",
    [
        (
            single_source.check_execution_image,
            "tools/sh_elf_run/run.sh",
            "vq-sh-elf-run:16.3",
            "vq-sh-elf-run:15.2",
        ),
        (
            single_source.check_execution_image,
            "tools/sh_elf_run/generate-targets.sh",
            "vq-sh-elf-run:16.3",
            "vq-sh-elf-run:15.2",
        ),
        (
            single_source.check_shared_constants,
            "tools/kb/src/kb/l0.py",
            "~/tools/ghidra-projects",
            "~/other/ghidra-projects",
        ),
        (
            single_source.check_shared_constants,
            "tools/ghidra/decompile.py",
            "~/tools/ghidra-projects",
            "~/other/ghidra-projects",
        ),
        (
            single_source.check_shared_constants,
            "tools/protocols/can_telemetry_schema.py",
            "MAX_BASE_CAN_ID = 0x6F0",
            "MAX_BASE_CAN_ID = 0x6F2",
        ),
        (
            single_source.check_shared_constants,
            "tools/protocols/live_tuning_protocol.py",
            "MAX_BASE_CAN_ID = 0x6F0",
            "MAX_BASE_CAN_ID = 0x7F0",
        ),
        (
            single_source.check_shared_constants,
            "tools/nulz_vq_plugin/stream_state.py",
            "VQ_DEFAULT_CAN_ID = 0x6F0",
            "VQ_DEFAULT_CAN_ID = 0x6E0",
        ),
        (
            single_source.check_stock_can_bus,
            "defs/telemetry/nissan-stock-can.toml",
            "  0x60D,\n",
            "  0x60D,\n  0x60D,\n",
        ),
        (
            single_source.check_rom_registries,
            "defs/rom-identities.toml",
            "[rom.JK08A]",
            "[rom.JK09A]\n[rom.JK08A]",
        ),
    ],
)
def test_a_copy_that_leaves_its_owner_fails(monkeypatch, check, path, old, new):
    _drift(monkeypatch, path, old, new)
    with pytest.raises(single_source.SourceError) as error:
        check()
    assert path in str(error.value) or "unregistered" in str(error.value)


def test_default_telemetry_can_id_is_decoupled_from_protocol_max_ceiling(monkeypatch):
    read = single_source._text

    def lower_default(path):
        text = read(path)
        if path == single_source.TELEMETRY_PROFILE:
            return text.replace("candidate_can_id = 0x6F0", "candidate_can_id = 0x6E0", 1)
        if path == "tools/nulz_vq_plugin/stream_state.py":
            return text.replace("VQ_DEFAULT_CAN_ID = 0x6F0", "VQ_DEFAULT_CAN_ID = 0x6E0", 1)
        return text

    monkeypatch.setattr(single_source, "_text", lower_default)
    single_source.check_shared_constants()

    def invalid_default(path):
        text = read(path)
        if path == single_source.TELEMETRY_PROFILE:
            return text.replace("candidate_can_id = 0x6F0", "candidate_can_id = 0x6F1", 1)
        return text

    monkeypatch.setattr(single_source, "_text", invalid_default)
    with pytest.raises(single_source.SourceError, match="outside 0x001..0x6F0"):
        single_source.check_shared_constants()


def test_machine_checks_do_not_read_markdown(monkeypatch):
    read = single_source._text

    def machine_input(path):
        assert not str(path).endswith(".md"), "documentation is not a machine input"
        return read(path)

    monkeypatch.setattr(single_source, "_text", machine_input)
    assert single_source.main(["--check"]) == 0


def test_parked_rom_requires_no_atlas_manifest_or_family(monkeypatch):
    read = single_source._text
    parked_row = (
        "23710-PK01A/1PK01A-20260101-stock.bin,PK01A,parked,"
        + "0" * 64
        + ',"synthetic parked stock"\n'
    )

    def with_parked(path):
        text = read(path)
        if path == single_source.IMAGE_REGISTRY:
            return text + parked_row
        return text

    monkeypatch.setattr(single_source, "_text", with_parked)
    assert "PK01A" not in single_source.registered_labels()
    assert "PK01A" in single_source.registered_labels(include_parked=True)
    assert single_source.check_rom_registries() == len(single_source.registered_labels())


@pytest.mark.parametrize(
    ("supersede_toml", "pattern"),
    [
        (
            (
                "schema_version = 1\n"
                "[supersede.JK00A]\n"
                'target = "JK08A"\n'
                'mcu = "SH7058"\n'
                "flash_size = 0x100000\n"
                "required_key32 = [0xca908466]\n"
                'allowed_bootloader_sha256 = ["' + "a" * 64 + '"]\n'
                'trim_scope = "test"\n'
                'evidence = "test"\n'
            ),
            "collide with rom-images/homology.toml",
        ),
        (
            (
                "schema_version = 1\n"
                "[supersede.JK08A]\n"
                'target = "JK00D"\n'
                'mcu = "SH7058"\n'
                "flash_size = 0x100000\n"
                "required_key32 = [0xca908466]\n"
                'allowed_bootloader_sha256 = ["' + "a" * 64 + '"]\n'
                'trim_scope = "test"\n'
                'evidence = "test"\n'
            ),
            "collide with rom-images/homology.toml",
        ),
        (
            (
                "schema_version = 1\n"
                "[supersede.EY00C]\n"
                'target = "NOPE1"\n'
                'mcu = "SH7059"\n'
                "flash_size = 0x180000\n"
                "required_key32 = [0xf8f6b875]\n"
                'allowed_bootloader_sha256 = ["' + "a" * 64 + '"]\n'
                'trim_scope = "test"\n'
                'evidence = "test"\n'
            ),
            "is not an active image",
        ),
        (
            (
                "schema_version = 1\n"
                "[supersede.V100A]\n"
                'target = "V200B"\n'
                'mcu = "SH7058"\n'
                "flash_size = 0x100000\n"
                "required_key32 = [0xca908466]\n"
                'allowed_bootloader_sha256 = ["' + "a" * 64 + '"]\n'
                'trim_scope = "test"\n'
                'evidence = "test"\n'
                "[supersede.V200B]\n"
                'target = "JK08A"\n'
                'mcu = "SH7058"\n'
                "flash_size = 0x100000\n"
                "required_key32 = [0xca908466]\n"
                'allowed_bootloader_sha256 = ["' + "a" * 64 + '"]\n'
                'trim_scope = "test"\n'
                'evidence = "test"\n'
            ),
            "multi-hop or cyclic",
        ),
    ],
)
def test_supersession_registry_drift_fails_single_source(monkeypatch, supersede_toml, pattern):
    read = single_source._text

    def drifted(path):
        if path == single_source.SUPERSESSION_REGISTRY:
            return supersede_toml
        return read(path)

    monkeypatch.setattr(single_source, "_text", drifted)
    with pytest.raises(single_source.SourceError, match=pattern):
        single_source.check_rom_registries()


def test_tcm_registry_drift_fails_single_source(monkeypatch):
    # 1. Missing sibling in TCM_REGISTERED_TARGETS fails against [family.mpc555_jk04c].
    monkeypatch.setattr(single_source.tcm_definitions, "TCM_REGISTERED_TARGETS", ("JK04C",))
    with pytest.raises(single_source.SourceError, match="declares members"):
        single_source.check_rom_registries()
    monkeypatch.undo()

    # 2. Missing internal_id_string in software_ids fails.
    monkeypatch.setattr(
        single_source.tcm_definitions,
        "registered_target_internal_ids",
        lambda: {"JK04C": "JK04CRX2339", "JK04D": "JK04DRX9999"},
    )
    with pytest.raises(single_source.SourceError, match="absent from .* software_ids"):
        single_source.check_rom_registries()
    monkeypatch.undo()

    # 3. Drifted _VERIFIED_JK04C_SRAM_IDS in protocols_tcm_services.py fails via AST check.
    read = single_source._text

    def drifted_services(path):
        if path == single_source.TCM_SERVICES_FILE:
            return read(path).replace('("JK04D", "RX2502"),', "")
        return read(path)

    monkeypatch.setattr(single_source, "_text", drifted_services)
    with pytest.raises(single_source.SourceError, match="_VERIFIED_JK04C_SRAM_IDS"):
        single_source.check_rom_registries()
    monkeypatch.undo()

    # 4. JK04C_WRITABLE_RANGES overlapping exact_ranges fails.
    monkeypatch.setattr(
        single_source.tcm_jk04c_types,
        "JK04C_WRITABLE_RANGES",
        ((0x04EE98, 0x059380),),
    )
    with pytest.raises(single_source.SourceError, match="overlaps .* exact_ranges"):
        single_source.check_rom_registries()
    monkeypatch.undo()

    # 5. JK04C_WRITABLE_RANGES extending outside calibration_region fails.
    monkeypatch.setattr(
        single_source.tcm_jk04c_types,
        "JK04C_WRITABLE_RANGES",
        ((0x060090, 0x070004),),
    )
    with pytest.raises(single_source.SourceError, match="falls outside .* calibration_region"):
        single_source.check_rom_registries()
