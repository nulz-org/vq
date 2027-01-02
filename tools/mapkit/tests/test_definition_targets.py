import csv
import tempfile
import tomllib
import unittest
from pathlib import Path

from tools.mapkit import definition_targets

ROOT = Path(__file__).resolve().parents[3]
DEFS = ROOT / "defs"


def _load_expected_roms():
    identities = tomllib.loads((DEFS / "rom-identities.toml").read_text(encoding="utf-8"))
    homology = tomllib.loads((ROOT / "rom-images" / "homology.toml").read_text(encoding="utf-8"))
    ecm_members = {
        rom
        for family in homology["family"].values()
        if family.get("module", "ecm") == "ecm"
        for rom in family.get("members", ())
    }
    with (ROOT / "rom-images" / "roms.csv").open(newline="", encoding="utf-8") as handle:
        active = {
            row["rom"].strip()
            for row in csv.DictReader(handle)
            if row.get("rom", "").strip()
            and row.get("stage", "").strip() == "active"
            and row["rom"].strip() in ecm_members
        }
    canonical_family = set(homology["family"]["sh7058_7mfkavn86"]["members"])
    roms = tuple(identities["rom"])
    relocated = frozenset(rom for rom in roms if rom not in canonical_family)
    return roms, active, relocated


ROMS, ACTIVE_FLASH_ROMS, PROJECTED_ROMS = _load_expected_roms()


class DefinitionTargetsTest(unittest.TestCase):
    def test_registered_targets_have_deterministic_family_order(self):
        self.assertEqual(definition_targets.registered_targets(), ROMS)
        self.assertEqual(set(ROMS), ACTIVE_FLASH_ROMS)
        self.assertEqual(definition_targets.registered_sources(), ("JK08A",))

    def test_all_registered_targets_bind_to_their_stock_identity(self):
        for rom in ROMS:
            with self.subTest(rom=rom):
                target = definition_targets.load_target(rom)
                self.assertEqual(target.rom, rom)
                self.assertEqual(target.source, "JK08A")
                self.assertEqual(target.image.rom, rom)
                self.assertEqual(
                    target.definition_projection is not None,
                    rom in PROJECTED_ROMS,
                )
                address = target.romid["internalidaddress"]
                internal_id = target.romid["internalidstring"]
                assert isinstance(address, int)
                assert isinstance(internal_id, str)
                identity = internal_id.encode("ascii")
                self.assertEqual(
                    target.image.data[address : address + len(identity)],
                    identity,
                )

    def test_target_presentation_is_materialized_without_source_copies(self):
        with (DEFS / "JK08A.overrides.toml").open("rb") as source:
            canonical = tomllib.load(source)
        target = definition_targets.load_target("JK00A")
        materialized = definition_targets.materialize_overrides(target, canonical)

        self.assertNotIn("xmlid", canonical["rom"])
        self.assertEqual(materialized["rom"]["xmlid"], "JK00A")
        self.assertEqual(materialized["rom"]["submodel"], "VQ35HR")
        self.assertIn(
            "Exact JK00A only",
            materialized["switch"][0]["description"],
        )
        self.assertIn(
            "defs/analysis/calibration/JK08A.notes.md",
            materialized["rom"]["comment"]["text"],
        )
        self.assertNotIn(
            definition_targets.TARGET_ROM_TOKEN,
            materialized["switch"][0]["description"],
        )
        self.assertEqual(
            materialized["rom"]["comment"]["text"],
            canonical["rom"]["comment"]["text"],
        )

    def test_unregistered_identity_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identities.toml"
            field_values = {
                "transmission_gears": '"5AT"',
                "drivetrain": '"2WD"',
                "cruise": '"ASCD"',
            }
            lines: list[str] = []
            for field in definition_targets.ROMID_FIELDS:
                if field in definition_targets.ROMID_INT_FIELDS:
                    lines.append(f"{field} = 1")
                elif field in definition_targets.ROMID_BOOL_FIELDS:
                    lines.append(f"{field} = true")
                else:
                    raw_val = field_values.get(field, '"value"')
                    lines.append(f"{field} = {raw_val}")
            path.write_text(
                f"schema_version = {definition_targets.SCHEMA_VERSION}\n\n"
                "[rom.UNKNOWN]\n" + "\n".join(lines) + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                definition_targets.DefinitionTargetError,
                "no editor identity",
            ):
                definition_targets.load_target("JK08A", path)

    def test_invalid_enriched_identity_fields_are_rejected(self):
        base_rows = {
            "xmlid": '"BAD01"',
            "internalidaddress": "0x8205",
            "internalidstring": '"BAD01"',
            "ecuid": '"1BAD01"',
            "caseid": '"CASE01"',
            "make": '"Nissan"',
            "model": '"Skyline V36"',
            "submodel": '"VQ35HR"',
            "market": '"JDM"',
            "transmission": '"5AT"',
            "transmission_gears": '"5AT"',
            "drivetrain": '"2WD"',
            "cruise": '"None"',
            "vdc": "true",
            "memmodel": '"SH7058"',
            "endian": '"big"',
            "filesize": "0x100000",
        }
        invalid_cases = [
            ("transmission_gears", '"4AT"', "unsupported transmission_gears"),
            ("drivetrain", '"AWD"', "unsupported drivetrain"),
            ("cruise", '"Adaptive"', "unsupported cruise"),
            ("vdc", '"true"', "vdc must be a boolean"),
            ("asl", "1", "asl must be a boolean"),
            ("syncrev", '"false"', "syncrev must be a boolean"),
            ("trim", '""', "trim must be non-empty text"),
            ("years", '""', "years must be non-empty text"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            for idx, (field, bad_val, pattern) in enumerate(invalid_cases):
                with self.subTest(field=field):
                    rows = dict(base_rows)
                    rows[field] = bad_val
                    path = Path(directory) / f"bad_{idx}.toml"
                    path.write_text(
                        f"schema_version = {definition_targets.SCHEMA_VERSION}\n\n"
                        "[rom.BAD01]\n" + "\n".join(f"{k} = {v}" for k, v in rows.items()) + "\n",
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(definition_targets.DefinitionTargetError, pattern):
                        definition_targets.load_identities(path)


if __name__ == "__main__":
    unittest.main()
