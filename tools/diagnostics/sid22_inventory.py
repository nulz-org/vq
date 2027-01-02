"""Inventory exact K-Line and CAN service-0x22 publication tables.

The output is deliberately semantic-free.  It records only behavior established
by exact ROM images and their K-Line and CAN publishers: declared DIDs,
response widths, calibration support bitmaps, byte sources, and K-Line vs CAN
divergences across Hitachi SH7058 and SH7059 ECM layouts.
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

from romcore import rom_homology

if TYPE_CHECKING:
    from tools.diagnostics import _sid22_discovery as _disc
else:
    try:
        from tools.diagnostics import _sid22_discovery as _disc
    except ModuleNotFoundError:  # standalone spec_from_file_location (e.g. kb.adapters.dids)
        _spec = importlib.util.spec_from_file_location(
            "_kb_sid22_discovery", Path(__file__).with_name("_sid22_discovery.py")
        )
        if _spec is None or _spec.loader is None:
            raise
        _disc = importlib.util.module_from_spec(_spec)
        sys.modules[_spec.name] = _disc
        try:
            _spec.loader.exec_module(_disc)
        finally:
            sys.modules.pop(_spec.name, None)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ROM = ROOT / "rom-images" / "23710-JK08A" / "1JK08A-20260726-stock.bin"
ROM_SHA256 = "ab60f18793fb121e4f55f626246117a6c69d9a900c0307ab1f4fc5f6ac718b23"
ROM_SIZE = 0x100000
PUBLISHER_ADDRESS = 0x0003235C
PUBLISHER_BODY_RANGES = (
    (0x0003235C, 0x00032474),
    (0x00032484, 0x00032578),
    (0x000325A8, 0x0003270E),
    (0x00032712, 0x00032834),
    (0x00032864, 0x000328B8),
)
# The contiguous backing includes every body range and PC-relative pool.
PUBLISHER_SIZE = 0x000328C0 - PUBLISHER_ADDRESS
PUBLISHER_SHA256 = "21589cdc96127a922d7f81f9305f49779718749aede97d8cbc915c5101598986"

BitmapRecord = _disc.BitmapRecord
BusName = _disc.BusName
DiscoveredBus = _disc.DiscoveredBus
Divergence = _disc.Divergence
DualInventory = _disc.DualInventory
Entry = _disc.Entry
Family = _disc.Family
InventoryError = _disc.InventoryError
discover_dual_inventory = _disc.discover_dual_inventory
_ECM_MCUS = frozenset({"SH7058", "SH7059"})
_DEFAULT_CONDITIONAL_DIDS = (0x1401, 0x1402)


@dataclass(frozen=True)
class InventoryLayout:
    rom: str
    path: Path
    size: int
    sha256: str
    publisher_start: int
    publisher_end: int
    publisher_sha256: str
    families: tuple[_disc.Family, ...]
    conditional_dids: tuple[int, ...] = ()


FAMILIES = _disc.kline_families(
    (
        (0x0226AC, 0x02289C, "62b8faefae6c8fe0215d39182f4dc1b8a3e89ff543c32a827dc2f824997a46ab"),
        (0x02289C, 0x0229E0, "a34f7cacef6d860458d79e2b37dbe2408420f3278ee94169f50b492f3424e7bc"),
        (0x0229E0, 0x022A88, "f1cb955cc44ac3df8636351958968cf73d132f6189c73ed0af82e085af44b8de"),
        (0x022A88, 0x022B0C, "828101e79d7a14734a198fa0686383948f3dd088b4ebf5e84a500dee9f9aaf1c"),
        (0x022B0C, 0x022BAC, "9e3a0279c73e0dc9e22ba65c254abacb75e8de09f473358bf47d8be58be8c393"),
        (0x022BB0, 0x022CB0, "4d488d917abab28e4271484b0f0a2ab81462e090e0889268330f380953b3c696"),
    )
)
JK08A = InventoryLayout(
    "JK08A",
    DEFAULT_ROM,
    ROM_SIZE,
    ROM_SHA256,
    PUBLISHER_ADDRESS,
    PUBLISHER_ADDRESS + PUBLISHER_SIZE,
    PUBLISHER_SHA256,
    FAMILIES,
    conditional_dids=_DEFAULT_CONDITIONAL_DIDS,
)
JK00A = replace(
    JK08A,
    rom="JK00A",
    path=ROOT / "rom-images" / "23710-JK00A" / "1JK00A-20260804-stock.bin",
    sha256="ed0941de8435d9c61ac093a293757b93ad81bd413270a348c44a8fb6b78b6118",
)
JK03A = replace(
    JK08A,
    rom="JK03A",
    path=ROOT / "rom-images" / "23710-JK03A" / "1JK03A-20260715-stock.bin",
    sha256="f78929547c08dc5ecde256fb3a6f6f3ef6daa9010e1531b3eac99fd9509225b4",
)
JK03B = replace(
    JK08A,
    rom="JK03B",
    path=ROOT / "rom-images" / "23710-JK03B" / "1JK03B-20260804-stock.bin",
    sha256="a9aa7a337375b7c9419b0970c32674e98f12ea4215c079898190c5c771a96f1a",
)
VQ37_1EK7A = InventoryLayout(
    "1EK7A",
    ROOT / "rom-images" / "23710-1EK7A" / "11EK7A-20261122-stock.bin",
    0x180000,
    "b66734ed04238b150d44fc3b1307f99e65b5eebf24bd14110a46ac27adeef5e6",
    0x0003BF98,
    0x0003C57C,
    "71a021b7cff17d6e9b81ff6b5df5f01db538c11ddacd43b873874b9aad897662",
    _disc.kline_families(
        (
            (
                0x022B78,
                0x022D78,
                "bcab2f6f3e87dfb691d2e862c0859aff4b4336b0fb9ebbec0914752d765e2d9e",
            ),
            (
                0x022D78,
                0x022EF4,
                "eecf692e5c9f5d5efed3dcfc983d0bc568951746babadc8ff708db803521b049",
            ),
            (
                0x022EF4,
                0x022F9C,
                "e0107e3f0142326a5ac1dc2837740bc18539cb92695a396bbf7cdb67b6165b98",
            ),
            (
                0x022F9C,
                0x023020,
                "24c50f3b65bc10c062edaa2cd4056a47ace8340892d14a6f0b305a3bd42f6c8c",
            ),
            (
                0x023020,
                0x0230E0,
                "03a0adb613e5963b46e572f56bbe96861f4a15d42219e345ed89d07ed41c3391",
            ),
            (
                0x0230E4,
                0x0231E4,
                "194e29775d7567d7120cbd3c243855debf79f357658c1dd21e2daaa261ac0164",
            ),
        )
    ),
    conditional_dids=_DEFAULT_CONDITIONAL_DIDS,
)
VQ37_1ME3B = InventoryLayout(
    "1ME3B",
    ROOT / "rom-images" / "23710-1ME3B" / "11ME3B-20260825-stock.bin",
    0x180000,
    "f905b78901b4ca96002a31c2fca8f1cd00dee57b02bea1921a341caa6db2a6f3",
    0x0003B008,
    0x0003B5EC,
    "7761b0b2ba31714d3ee5479d96e324cd7850508528fe54c7de1245705139d087",
    _disc.kline_families(
        (
            (
                0x022AE4,
                0x022CE4,
                "807df3b54a2df9183f705bb1e03bd466de41ed05ac57722385663b9c2735f525",
            ),
            (
                0x022CE4,
                0x022E60,
                "12f147db0c11810d5cf47714180057c88f2ba7f0fef24caeeb57a2423a3ccfd7",
            ),
            (
                0x022E60,
                0x022F08,
                "1bc55f12f5832847a1a9be9cd8c622a7d6448ed3826e1ddfc47aa6973c4c1ae8",
            ),
            (
                0x022F08,
                0x022F8C,
                "d6c89237c0efaaf5d0f50ef14cee73a9f60fc68a56ad6ffb759c9a05359143c4",
            ),
            (
                0x022F8C,
                0x02304C,
                "2e10bf3d0fb50ec9080010439459ead24931c54ca8e914e96f079eca1d43900d",
            ),
            (
                0x023050,
                0x023150,
                "d3e10c4d230b0bc146c5fdc936b66f21ab7349ae86a130bbc40c248b60f14dd4",
            ),
        )
    ),
    conditional_dids=_DEFAULT_CONDITIONAL_DIDS,
)
VQ37_1ND0A = InventoryLayout(
    "1ND0A",
    ROOT / "rom-images" / "23710-1ND0A" / "11ND0A-20260715-stock.bin",
    0x180000,
    "650d3d3d5f1fdefdb310820a990d6e1a49baa1e072e51ee0019c0b69fd6da978",
    0x00037FF8,
    0x000385DC,
    "86ae4dc751fb2b43736c70df09466fe55b30dda24c5b7af173281afeb721761b",
    _disc.kline_families(
        (
            (
                0x022A70,
                0x022C70,
                "c8babc7fad1962fdf68844e6973ea1a6837f260ebbffbacab0882711023f253b",
            ),
            (
                0x022C70,
                0x022DEC,
                "2b9f8a671c37df345e8b8d536b7386764780a90c7986ea7513bfd978295573b9",
            ),
            (
                0x022DEC,
                0x022E94,
                "79f168e8d1930cfd3cfc89e789bb045ca88c63ea4692fa4c62e67793d7cc10ab",
            ),
            (
                0x022E94,
                0x022F18,
                "fa1adf8352ced1b5500817609e15d42b92f0680898ce593a59689ad7840fcdcb",
            ),
            (
                0x022F18,
                0x022FD8,
                "8eef2fd8625f1e5ed6d41cf45963492d44e231869951298e3b7b8665a7e0ca3e",
            ),
            (
                0x022FDC,
                0x0230DC,
                "26946ca726f33c0d42ae3f5b6e27e0a12149a1e71c368626619695ddcea94453",
            ),
        )
    ),
    conditional_dids=_DEFAULT_CONDITIONAL_DIDS,
)
VQ37_1ND3B = replace(
    VQ37_1ND0A,
    rom="1ND3B",
    path=ROOT / "rom-images" / "23710-1ND3B" / "11ND3B-20260715-stock.bin",
    sha256="0e428cff9e601db74b380ae2e05d3c4ec0ff31313eb7d70aa3badd49a232ec7e",
)
SH7058_JK00C = InventoryLayout(
    "JK00C",
    ROOT / "rom-images" / "23710-JK00C" / "1JK00C-20260803-stock.bin",
    0x100000,
    "b287ef26373cd6d06a0b9f206648e9b8890a2a5b6cde982bb9d918d77eb69289",
    0x00032F9C,
    0x00033500,
    "708e0b46e798019760d8971baa8fbf2b08ebe4a1f8843a49d238c2b02bfeeb29",
    _disc.kline_families(
        (
            (
                0x022738,
                0x022938,
                "dbcf8012d318274eee74a3687facc90b2745041e509b0a1c0e3d67092d6fc6dd",
            ),
            (
                0x022938,
                0x022AB4,
                "37d9ee17fa3c79974827908c93b79122104059ee5b75df5438862aaf43ec6617",
            ),
            (
                0x022AB4,
                0x022B5C,
                "c1cd4988fea1d69859f7d9595e062f00f0416bc082727d5c5c042401b944639c",
            ),
            (
                0x022B5C,
                0x022BE0,
                "8e9260b320a21308018dec4ada1a6b2a540fb42a5cf72242b9b853133d849823",
            ),
            (
                0x022BE0,
                0x022CA0,
                "82d6e82daba276f29327154721283bcde8967ed43ad26eec112961be04d43685",
            ),
            (
                0x022CA4,
                0x022DA4,
                "36f126b86d0dce4834ae752562f5039d483dd68bf50d8b7fe2515eca66fea1ca",
            ),
        )
    ),
    conditional_dids=_DEFAULT_CONDITIONAL_DIDS,
)
SH7058_JK00D = replace(
    SH7058_JK00C,
    rom="JK00D",
    path=ROOT / "rom-images" / "23710-JK00D" / "1JK00D-20260726-stock.bin",
    sha256="e2d7a374b4f7cb42d1963e7aeea424f2147ef01afd231f31b599d83f87f315d3",
    publisher_sha256="08723ba831d1f9d6625c3898bb677e9950aeb0a25ce3e0e0817c4f5b45d0164e",
    families=tuple(
        replace(family, table_sha256=digest)
        for family, digest in zip(
            SH7058_JK00C.families,
            (
                "25aa0499e9d6087f63823dcd28b9106d269cd1aef2cc7d390f1720de03ef7d98",
                "2260185adcd7e7f1899220149e45d248b2b02ee5fca3f86a7e5a0ad6eb2f4a4c",
                "7d47d82d49605838388e2e41ead2e6987cee213edfa337e4f60663aed8153a12",
                "91b33cec248f8f6a57da16d27dbaf3080f5af1d14e8e62979249c4f107d12ad1",
                "a7234a9677c26ec0aa04c202fecac537d496d7429dc05fb2f198a97d42b0dbc2",
                "e46d4dfeedd566016b085dc3752ee226d6106a9a9f08ec874f65456e8ce02d15",
            ),
            strict=True,
        )
    ),
)
SH7058_JK78C = InventoryLayout(
    "JK78C",
    ROOT / "rom-images" / "23710-JK78C" / "1JK78C-20260715-stock.bin",
    0x100000,
    "86387d1de1daa8bf5f98e071eb899be462b7a466cb43f88a96e4dc8b87892b8d",
    0x00035B80,
    0x000360E4,
    "aa08ebd04b01076650fe0b10d5a4d831b7d134349b83072d170993433b879d88",
    _disc.kline_families(
        (
            (
                0x022718,
                0x022918,
                "cc5304bd0bcd6094585b6336b6f36656215bc18ef7897f03914ed9a827ca3290",
            ),
            (
                0x022918,
                0x022A94,
                "6cb36f13e53e2822167a46d81292fd673a91f76c89028c5548f0ef77eb3735dd",
            ),
            (
                0x022A94,
                0x022B3C,
                "d0bce5fc392adf2e61f498db00a441003cb94f3b7f80057baa3abf696c01189f",
            ),
            (
                0x022B3C,
                0x022BC0,
                "e95ecc07d3697278a167db3cce5a325faa1e3e89cf56a64c590441c18f097bfd",
            ),
            (
                0x022BC0,
                0x022C80,
                "4a58254d9715e87a54e796002de412ecc9cfcee63b3dc6cb46b9325c191b4c39",
            ),
            (
                0x022C84,
                0x022D84,
                "51a423a289d8e79c05a6990b696cd4af7777965c42e136973f8c39d0b44b3211",
            ),
        )
    ),
    conditional_dids=_DEFAULT_CONDITIONAL_DIDS,
)
LAYOUTS = {
    layout.rom: layout
    for layout in (
        JK08A,
        JK00A,
        JK03A,
        JK03B,
        VQ37_1EK7A,
        VQ37_1ME3B,
        VQ37_1ND0A,
        VQ37_1ND3B,
        SH7058_JK00C,
        SH7058_JK00D,
        SH7058_JK78C,
    )
}


def load_exact_rom(path: Path | None = None, *, layout: InventoryLayout = JK08A) -> bytes:
    path = layout.path if path is None else Path(path)
    try:
        data = path.read_bytes()
    except OSError as error:
        raise InventoryError(f"ROM image not found: {path}") from error
    if len(data) != layout.size:
        raise InventoryError(f"{path}: expected {layout.size} bytes, found {len(data)}")
    digest = _disc.sha256_bytes(data)
    if digest != layout.sha256:
        raise InventoryError(
            f"{path}: expected {layout.rom} SHA-256 {layout.sha256}, found {digest}"
        )
    publisher = data[layout.publisher_start : layout.publisher_end]
    if _disc.sha256_bytes(publisher) != layout.publisher_sha256:
        raise InventoryError(f"service-0x22 publisher bytes do not match {layout.rom}")
    for family in layout.families:
        table = data[family.table_start : family.table_end]
        if _disc.sha256_bytes(table) != family.table_sha256:
            raise InventoryError(
                f"family 0x{family.high_byte:02X} table bytes do not match {layout.rom}"
            )
    return data


def build_inventory(data: bytes, *, layout: InventoryLayout = JK08A) -> tuple[_disc.Entry, ...]:
    if len(data) != layout.size:
        raise InventoryError(f"expected {layout.size} ROM bytes, found {len(data)}")
    return _disc.entries_for_families(
        data,
        layout.families,
        dynamic_dids=(0x120B,),
        conditional_dids=layout.conditional_dids,
    )


def read_inventory(
    path: Path | None = None, *, layout: InventoryLayout = JK08A
) -> tuple[_disc.Entry, ...]:
    return build_inventory(load_exact_rom(path, layout=layout), layout=layout)


def _rom_paths_by_label() -> dict[str, tuple[str, Path]]:
    registry = ROOT / "rom-images" / "roms.csv"
    with registry.open(encoding="utf-8", newline="") as handle:
        return {
            row["rom"].upper(): (row["rom"], ROOT / "rom-images" / row["path"])
            for row in csv.DictReader(handle)
        }


def list_ecm_layouts() -> tuple[tuple[str, str, str, Path], ...]:
    """Return sorted ``(layout_id, canonical_rom, mcu, path)`` for all SH7058/SH7059 layouts."""
    _, families, _ = rom_homology.load_homology()
    paths = _rom_paths_by_label()
    rows = [
        (str(lid), paths[str(rom_name).upper()][0], mcu, paths[str(rom_name).upper()][1])
        for fam in families.values()
        if (mcu := str(fam.get("mcu", ""))) in _ECM_MCUS
        and isinstance(fam_layouts := fam.get("layouts"), dict)
        for lid, rom_name in fam_layouts.items()
        if str(rom_name).upper() in paths
    ]
    rows.sort(key=lambda item: item[0])
    return tuple(rows)


def _layout_for_member(fam_layouts: dict[str, object], rom_upper: str) -> str | None:
    if len(fam_layouts) == 1:
        return next(iter(fam_layouts))
    for lid, cand_rom in fam_layouts.items():
        if str(cand_rom).upper() == rom_upper:
            return str(lid)
    return None


def resolve_ecm_rom(selector: str) -> tuple[str, str | None, Path]:
    """Resolve a layout ID (e.g. ``7mfk``) or ROM label (e.g. ``JK08A``) to its stock image."""
    key = selector.strip()
    if not key:
        raise InventoryError("empty layout/ROM selector")
    _, families, _ = rom_homology.load_homology()
    paths = _rom_paths_by_label()
    upper, lower = key.upper(), key.lower()
    for fam in families.values():
        mcu = str(fam.get("mcu", ""))
        fam_layouts = fam.get("layouts")
        if not isinstance(fam_layouts, dict):
            continue
        if lower in fam_layouts:
            if mcu not in _ECM_MCUS:
                raise InventoryError(f"layout {key!r} is {mcu}, not SH7058/SH7059")
            rom_name, path = paths[str(fam_layouts[lower]).upper()]
            return rom_name, lower, path
        members = fam.get("members")
        if isinstance(members, list) and upper in {str(m).upper() for m in members}:
            if mcu not in _ECM_MCUS:
                raise InventoryError(f"ROM {key!r} is {mcu}, not SH7058/SH7059")
            rom_name, path = paths[upper]
            return rom_name, _layout_for_member(fam_layouts, upper), path
    raise InventoryError(f"unknown SH7058/SH7059 layout or ROM: {selector!r}")


def _read_rom_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as error:
        raise InventoryError(f"ROM image not found: {path}") from error


def read_dual_inventory(
    selector: str | None = None,
    *,
    rom_path: Path | None = None,
) -> _disc.DualInventory:
    """Load a stock ROM by layout ID, ROM label, or explicit path and run dual-bus discovery."""
    if selector is None and rom_path is not None:
        path = Path(rom_path)
        return discover_dual_inventory(_read_rom_bytes(path), rom=path.stem, layout_id=None)

    resolved_selector = JK08A.rom if selector is None else selector
    rom_name, layout_id, default_path = resolve_ecm_rom(resolved_selector)
    target_path = Path(rom_path) if rom_path is not None else default_path
    locked = LAYOUTS.get(rom_name)
    data = (
        load_exact_rom(target_path, layout=locked)
        if locked is not None
        else _read_rom_bytes(target_path)
    )
    return discover_dual_inventory(data, rom=rom_name, layout_id=layout_id)


_DIVERGENCE_CSV_FIELDS = (
    "rom",
    "layout_id",
    "did",
    "kind",
    "kline_record_address",
    "can_record_address",
    "kline_sources",
    "can_sources",
    "kline_bitmap_supported",
    "can_bitmap_supported",
)
_ALL_ENTRIES_CSV_FIELDS = (
    "layout_id",
    "rom",
    "bus",
    "did",
    "width",
    "record_address",
    "source_0",
    "source_1",
    "source_layout",
    "bounded_in_publisher",
)


def _write_csv_rows(
    rows: list[dict[str, object]], *, fieldnames: tuple[str, ...] | None = None
) -> None:
    fields = fieldnames if fieldnames is not None else (tuple(rows[0]) if rows else ())
    if not fields:
        return
    writer = csv.DictWriter(sys.stdout, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)


def _write_json(payload: object) -> None:
    json.dump(payload, sys.stdout, indent=2)
    sys.stdout.write("\n")


def _divergence_csv_rows(dual: _disc.DualInventory) -> list[dict[str, object]]:
    return [
        {
            "rom": dual.rom,
            "layout_id": dual.layout_id or "",
            "did": f"0x{div.did:04X}",
            "kind": div.kind,
            "kline_record_address": (
                f"0x{div.kline_record_address:08X}" if div.kline_record_address is not None else ""
            ),
            "can_record_address": (
                f"0x{div.can_record_address:08X}" if div.can_record_address is not None else ""
            ),
            "kline_sources": ";".join(f"0x{s:08X}" for s in div.kline_sources),
            "can_sources": ";".join(f"0x{s:08X}" for s in div.can_sources),
            "kline_bitmap_supported": (
                "" if div.kline_bitmap_supported is None else str(div.kline_bitmap_supported)
            ),
            "can_bitmap_supported": (
                "" if div.can_bitmap_supported is None else str(div.can_bitmap_supported)
            ),
        }
        for div in (*dual.source_divergences, *dual.presence_divergences, *dual.bitmap_divergences)
    ]


def _dual_summary_row(dual: _disc.DualInventory) -> dict[str, object]:
    k12, c12 = dual.kline.family_by_high[0x12], dual.can.family_by_high[0x12]
    k12_bm, c12_bm = dual.kline.bitmap_by_did[0x1200], dual.can.bitmap_by_did[0x1200]
    return {
        "layout_id": dual.layout_id or "",
        "rom": dual.rom,
        "mcu": dual.mcu,
        "kline_publisher": f"0x{dual.kline.publisher_start:08X}",
        "kline_12_table": f"0x{k12.table_start:08X}",
        "kline_12_bitmap": f"0x{k12_bm.bitmap_address:08X}",
        "kline_12_mask": f"0x{k12_bm.mask:08X}",
        "can_publisher": f"0x{dual.can.publisher_start:08X}",
        "can_12_table": f"0x{c12.table_start:08X}",
        "can_12_bitmap": f"0x{c12_bm.bitmap_address:08X}",
        "can_12_mask": f"0x{c12_bm.mask:08X}",
        "source_divergences": len(dual.source_divergences),
        "presence_divergences": len(dual.presence_divergences),
        "bitmap_divergences": len(dual.bitmap_divergences),
    }


def _emit_all(duals: list[_disc.DualInventory], *, bus: str, divergences: bool, fmt: str) -> None:
    if divergences:
        if fmt == "json":
            _write_json(
                [
                    {
                        "layout_id": d.layout_id,
                        "rom": d.rom,
                        "source_divergences": [x.as_dict() for x in d.source_divergences],
                        "presence_divergences": [x.as_dict() for x in d.presence_divergences],
                        "bitmap_divergences": [x.as_dict() for x in d.bitmap_divergences],
                    }
                    for d in duals
                ]
            )
        else:
            _write_csv_rows(
                [row for d in duals for row in _divergence_csv_rows(d)],
                fieldnames=_DIVERGENCE_CSV_FIELDS,
            )
        return
    if bus == "both":
        if fmt == "json":
            _write_json([d.as_dict(include_entries=False) for d in duals])
        else:
            _write_csv_rows([_dual_summary_row(d) for d in duals])
        return
    rows: list[dict[str, object]] = [
        {"layout_id": d.layout_id or "", "rom": d.rom, "bus": bus, **entry.as_dict()}
        for d in duals
        for entry in (d.kline.entries if bus == "kline" else d.can.entries)
    ]
    if fmt == "json":
        _write_json(rows)
    else:
        _write_csv_rows(rows, fieldnames=_ALL_ENTRIES_CSV_FIELDS)


def _emit_single(dual: _disc.DualInventory, *, bus: str, divergences: bool, fmt: str) -> None:
    if divergences:
        if fmt == "json":
            _write_json(
                {
                    "rom": dual.rom,
                    "layout_id": dual.layout_id,
                    "source_divergences": [x.as_dict() for x in dual.source_divergences],
                    "presence_divergences": [x.as_dict() for x in dual.presence_divergences],
                    "bitmap_divergences": [x.as_dict() for x in dual.bitmap_divergences],
                }
            )
        else:
            _write_csv_rows(_divergence_csv_rows(dual), fieldnames=_DIVERGENCE_CSV_FIELDS)
        return
    if bus == "both":
        if fmt == "json":
            _write_json(dual.as_dict(include_entries=True))
        else:
            _write_csv_rows([_dual_summary_row(dual)])
        return
    entries = dual.kline.entries if bus == "kline" else dual.can.entries
    if fmt == "json":
        _write_json([entry.as_dict() for entry in entries])
    else:
        _write_csv_rows([entry.as_dict() for entry in entries])


def _load_cli_targets(args: argparse.Namespace) -> list[_disc.DualInventory] | _disc.DualInventory:
    if args.layout is not None and args.layout.lower() == "all":
        if args.rom is not None:
            raise InventoryError("--rom cannot be combined with --layout all")
        return [read_dual_inventory(lid) for lid, _, _, _ in list_ecm_layouts()]
    return read_dual_inventory(args.layout, rom_path=args.rom)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inventory exact K-Line and CAN service-0x22 response sources"
    )
    parser.add_argument(
        "--layout",
        default=None,
        help="Registered SH7058/SH7059 ROM label, layout ID, or 'all' (default: JK08A)",
    )
    parser.add_argument("--rom", type=Path, help="Explicit ROM image path")
    parser.add_argument("--bus", choices=("kline", "can", "both"), default="kline")
    parser.add_argument(
        "--divergences",
        action="store_true",
        help="Report K-Line vs CAN source, presence, and bitmap divergences",
    )
    parser.add_argument("--format", choices=("csv", "json"), default="csv")
    args = parser.parse_args(argv)
    try:
        loaded = _load_cli_targets(args)
    except InventoryError as error:
        parser.error(str(error))
    if isinstance(loaded, list):
        _emit_all(loaded, bus=args.bus, divergences=args.divergences, fmt=args.format)
    else:
        _emit_single(loaded, bus=args.bus, divergences=args.divergences, fmt=args.format)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
