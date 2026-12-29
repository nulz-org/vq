"""Bounded comment-preserving onboarding contracts without stock execution."""

import tomllib

import pytest
from kb.repo import KbError

from kb import cli, family, repo

SOURCE = """schema_version = 1
# Keep the analysis comment.
[analysis]
window_size = 64 # Keep this inline comment.

[family.existing]
kind = "distinct-code"
members = ["OLD"] # Keep the members comment.
canonical = "OLD"
mcu = "SH7058"
flash_size = 0x100000
software_ids = ["OLDID"]
same_address_inheritance = false
layouts = { old = "OLD" }
evidence = "Original evidence."

[[relationship]]
left_family = "existing"
right_family = "other"
evidence = "Retained relation."
"""
METADATA = {
    "kind": "distinct-code",
    "mcu": "SH7059",
    "flash_size": 0x180000,
    "software_ids": ["NEWID"],
}


def prepare(operation="new", family_id="new_family", image="NEW", layout="new"):
    return family.prepared(
        SOURCE,
        operation,
        family_id=family_id,
        image=image,
        layout=layout,
        evidence="Exact source report digest.",
        metadata=METADATA,
    )


def test_new_family_preserves_unrelated_content_and_starts_with_its_own_layout():
    text = prepare()
    document = tomllib.loads(text)
    assert document["family"]["existing"] == tomllib.loads(SOURCE)["family"]["existing"]
    assert document["relationship"] == tomllib.loads(SOURCE)["relationship"]
    assert "# Keep the analysis comment." in text
    assert "window_size = 64 # Keep this inline comment." in text
    assert 'members = ["OLD"] # Keep the members comment.' in text
    assert document["family"]["new_family"]["layouts"] == {"new": "NEW"}
    assert not document["family"]["new_family"]["same_address_inheritance"]


def test_adding_a_noninheriting_image_keeps_existing_evidence_and_comments():
    text = prepare("add", family_id="existing")
    row = tomllib.loads(text)["family"]["existing"]
    assert row["members"] == ["OLD", "NEW"]
    assert row["layouts"] == {"old": "OLD", "new": "NEW"}
    assert row["evidence"] == "Original evidence. Exact source report digest."
    assert "# Keep the members comment." in text


@pytest.mark.parametrize(
    "arguments",
    [
        {"image": "OLD"},
        {"layout": "old"},
        {"layout": "fn"},
        {"layout": "INVALID"},
        {"operation": "new", "family_id": "existing"},
        {"operation": "add", "family_id": "missing"},
        {"operation": "add", "family_id": "existing", "layout": None},
    ],
)
def test_conflicting_identity_and_missing_layouts_refuse(arguments):
    with pytest.raises(KbError):
        prepare(**arguments)


def test_exact_code_addition_retains_one_layout():
    source = SOURCE.replace("same_address_inheritance = false", "same_address_inheritance = true")
    text = family.prepared(
        source,
        "add",
        family_id="existing",
        image="NEW",
        layout=None,
        evidence="Independent exact-code evidence.",
    )
    row = tomllib.loads(text)["family"]["existing"]
    assert row["layouts"] == {"old": "OLD"}
    with pytest.raises(KbError):
        family.prepared(
            source,
            "add",
            family_id="existing",
            image="NEW",
            layout="new",
            evidence="Independent exact-code evidence.",
        )


def test_layout_overlay_is_read_without_changing_the_primary_registry(tmp_path):
    path = tmp_path / repo.HOMOLOGY
    path.parent.mkdir(parents=True)
    path.write_text(SOURCE)
    original = path.read_bytes()
    layouts = repo.layouts(tmp_path, {repo.HOMOLOGY: prepare()})
    assert set(layouts) == {"old", "new"}
    assert layouts["new"].image == "NEW"
    assert layouts["new"].module == "ecm"
    assert path.read_bytes() == original


def test_family_new_accepts_tcm_module_and_propagates_to_layout():
    parser = cli.build_parser()
    args = parser.parse_args(
        [
            "family",
            "new",
            "mpc555_tcm",
            "--image",
            "TCM1",
            "--layout",
            "tcm1",
            "--draft",
            "--mcu",
            "MPC555",
            "--module",
            "tcm",
            "--flash-size",
            "0x70000",
            "--software-id",
            "TCMID",
        ]
    )
    assert args.module == "tcm"
    text = family.prepared(
        SOURCE,
        "new",
        family_id="mpc555_tcm",
        image="TCM1",
        layout="tcm1",
        evidence="Exact TCM image.",
        metadata={
            "kind": "distinct-code",
            "module": "tcm",
            "mcu": "MPC555",
            "flash_size": 0x70000,
            "software_ids": ["TCMID"],
        },
    )
    document = tomllib.loads(text)
    assert document["family"]["mpc555_tcm"]["module"] == "tcm"


def test_family_parser_has_explicit_stock_identity_and_dry_run():
    args = cli.build_parser().parse_args(
        [
            "family",
            "new",
            "new_family",
            "--image",
            "NEW",
            "--layout",
            "new",
            "--census",
            "defs/registries/OLD-NEW.census-correspondence.csv",
            "--mcu",
            "SH7059",
            "--flash-size",
            "0x180000",
            "--software-id",
            "NEWID",
            "--dry-run",
        ]
    )
    assert args.dry_run and args.flash_size == 0x180000


def test_family_new_exact_code_normalizes_single_and_multi_calibration_region(tmp_path, capsys):
    import hashlib

    rom_dir = tmp_path / "rom-images"
    rom_dir.mkdir(parents=True)
    header = "label,path,sha256,stage\n"

    def write_catalog(entries: tuple[tuple[str, bytes], ...]) -> None:
        rows = [header]
        for label, sw_id in entries:
            blob = sw_id + b"\x00" * (0x1000 - len(sw_id))
            name = f"1{label}-20260101-stock.bin"
            (rom_dir / name).write_bytes(blob)
            rows.append(f"{label},{name},{hashlib.sha256(blob).hexdigest()},active\n")
        (tmp_path / repo.CATALOG).write_text("".join(rows), encoding="utf-8")

    (tmp_path / repo.HOMOLOGY).write_text(
        SOURCE.replace('mcu = "SH7058"', 'mcu = "MPC555"')
        .replace("flash_size = 0x100000", "flash_size = 0x1000")
        .replace(
            '[[relationship]]\nleft_family = "existing"\nright_family = "other"\n'
            'evidence = "Retained relation."\n',
            "",
        ),
        encoding="utf-8",
    )

    # Single --calibration-region normalizes to a TOML string (single-span compatibility).
    write_catalog((("OLD", b"OLDID"), ("S1", b"S1ID")))
    parser = cli.build_parser()
    single_args = parser.parse_args(
        [
            "family",
            "new",
            "single_cal",
            "--image",
            "S1",
            "--layout",
            "s1",
            "--draft",
            "--kind",
            "exact-code",
            "--mcu",
            "MPC555",
            "--flash-size",
            "0x1000",
            "--software-id",
            "S1ID",
            "--calibration-region",
            "0x000200:0x000400",
            "--exact-range",
            "0x000400:0x001000",
        ]
    )
    assert single_args.handler(single_args, root=tmp_path) == 0
    single_doc = tomllib.loads(capsys.readouterr().out)
    assert single_doc["family"]["single_cal"]["calibration_region"] == "0x000200:0x000400"

    # Repeated --calibration-region flags emit a multi-span list[str] (MPC555 TCM layout).
    write_catalog((("OLD", b"OLDID"), ("M1", b"M1ID")))
    multi_args = parser.parse_args(
        [
            "family",
            "new",
            "multi_cal",
            "--image",
            "M1",
            "--layout",
            "m1",
            "--draft",
            "--kind",
            "exact-code",
            "--mcu",
            "MPC555",
            "--module",
            "tcm",
            "--flash-size",
            "0x1000",
            "--software-id",
            "M1ID",
            "--calibration-region",
            "0x000400:0x000800",
            "--calibration-region",
            "0x000c00:0x001000",
            "--exact-range",
            "0x000000:0x000400",
            "--exact-range",
            "0x000800:0x000c00",
        ]
    )
    assert multi_args.handler(multi_args, root=tmp_path) == 0
    multi_doc = tomllib.loads(capsys.readouterr().out)
    assert multi_doc["family"]["multi_cal"]["calibration_region"] == [
        "0x000400:0x000800",
        "0x000c00:0x001000",
    ]
