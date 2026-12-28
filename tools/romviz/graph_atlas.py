"""Layout-specific architecture views read from the current kb graph.

An address belongs to an actual symbol of the selected layout and image.
A missing binding remains unavailable; no other image supplies it.
The address-map layers retain their stock-image and source-file gates; a
layout without ledgers also takes its function, table and axis annotations
from these bindings and the census geometry of its image.
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any

from kb import api as kb_api
from tools.romviz.graph_atlas_layout import (
    ANNOTATION_KINDS,
    EDITOR_FIELDS,
    LINK_RULES,
    NODE_KINDS,
    NON_VVEL_LAYOUTS,
    PREFIXES,
    LayoutArchitecture,
    identifier,
    node_title,
    readable_name,
    text,
)

__all__ = [
    "ANNOTATION_KINDS",
    "CLUSTER_MIN_FUNCTIONS",
    "COVERAGE_STATES",
    "EDITOR_FIELDS",
    "LEVEL_LETTERS",
    "LINK_RULES",
    "NODE_KINDS",
    "NON_VVEL_LAYOUTS",
    "PREFIXES",
    "KbError",
    "Knowledge",
    "LayoutArchitecture",
    "identifier",
    "node_title",
    "readable_name",
    "snapshot",
    "text",
]

KbError = kb_api.KbError

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from pathlib import Path

# The coverage letter of a bound symbol by its level; B is a symbol without one.
LEVEL_LETTERS = {"silicon": "S", "code": "C", "candidate": "D", "pattern": "P"}
COVERAGE_STATES = {
    "S": "silicon",
    "C": "code",
    "D": "candidate",
    "P": "pattern",
    "B": "bound",
    "A": "absent",
    "U": "unresolved",
    "R": "stale unresolved",
    ".": "no record",
}
CLUSTER_MIN_FUNCTIONS = 20


class Knowledge:
    """One consistent graph snapshot shared by all ROMs in an atlas build."""

    def __init__(self, rows: Mapping[str, Any]) -> None:
        self.fingerprint: str = rows.get("fingerprint", "")
        self.layouts: dict[str, dict[str, Any]] = {
            item["key"]: item for item in rows.get("layouts", [])
        }
        self.images: dict[str, str] = {
            item["image"]: item["layout"] for item in rows.get("images", [])
        }
        self.meanings: dict[str, dict[str, Any]] = {
            item["key"]: item for item in rows.get("meanings", [])
        }
        self.entities: dict[str, dict[str, Any]] = {
            item["key"]: item for item in rows.get("entities", [])
        }
        self.symbols: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        self.symbols_by_layout: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
        self.symbol_keys: dict[str, tuple[str, dict[str, Any]]] = {}
        self.statuses: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.analogs: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.refs: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        self.steps: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.step_refs: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        self.links: list[dict[str, Any]] = rows.get("links", [])
        self.links_by_layout: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.axis_links: dict[str, list[str]] = defaultdict(list)
        self.calls: list[dict[str, Any]] = rows.get("calls", [])
        self.calls_by_layout: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.accesses: list[dict[str, Any]] = rows.get("accesses", [])
        self.accesses_by_layout: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.census: dict[tuple[str, str, int], dict[str, Any]] = {}
        self._census_images: set[str] = set()
        self.census_uses: dict[tuple[str, str, int], frozenset[int]] = {}
        self._census_layout: dict[tuple[str, str, int], dict[str, Any]] = {}
        self._census_uses_layout: dict[tuple[str, str, int], frozenset[int]] = {}
        self._meaning_binding_meta: dict[
            str, tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]
        ] = {}
        self._binding_base: dict[tuple[str, str, bool], dict[str, Any]] = {}
        self._restricted_images_by_layout: dict[str, list[list[str]]] = defaultdict(list)
        self._image_groups: dict[tuple[str, str], tuple[str, ...]] = {}
        self._annotations_by_group: dict[
            tuple[str, tuple[str, ...], str], list[dict[str, Any]]
        ] = {}
        self._index_symbols_and_statuses(rows)
        self._index_refs_and_links(rows)
        self._index_graph_edges()
        self._index_census(rows)
        self.carriers: dict[str, dict[int, dict[str, Any]]] = rows.get("carriers", {})
        self.clusters: dict[tuple[str, str], dict[str, Any]] = rows.get("clusters", {})
        self.diagnostic_bindings: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in rows.get("diagnostic_bindings", []):
            rom_key = row.get("rom")
            if rom_key:
                self.diagnostic_bindings[str(rom_key)].append(dict(row))
        self.models: dict[tuple[str, tuple[str, ...]], LayoutArchitecture] = {}

    def _index_symbols_and_statuses(self, rows: Mapping[str, Any]) -> None:
        for row in rows.get("symbols", []):
            symbol = row["props"]
            self.symbols[row["meaning"]][symbol["layout"]] = symbol
            self.symbol_keys[symbol["key"]] = (row["meaning"], symbol)
        for meaning in sorted(self.symbols):
            for layout, symbol in self.symbols[meaning].items():
                self.symbols_by_layout[layout].append((meaning, symbol))
                if symbol.get("images"):
                    self._restricted_images_by_layout[layout].append(symbol["images"])
        for row in rows.get("statuses", []):
            status = {"layout": row["layout"], **row["props"]}
            current = self.layouts.get(row["layout"], {}).get("l0", "")[:16]
            if status.get("state") == "unresolved" and current and status.get("l0") != current:
                status["stale"] = True
            self.statuses[row["meaning"]].append(status)
        for row in rows.get("analogs", []):
            self.analogs[row["from"]].append({"to": row["to"], **row["props"]})
            self.analogs[row["to"]].append({"to": row["from"], **row["props"]})

    def _index_refs_and_links(self, rows: Mapping[str, Any]) -> None:
        for row in rows.get("entity_refs", []):
            self.refs[row["from"]][row["kind"]].append(row["to"])
        for groups in self.refs.values():
            for targets in groups.values():
                targets.sort()
        for row in rows.get("steps", []):
            self.steps[row["chain"]].append(row)
        for row in sorted(
            rows.get("step_refs", []),
            key=lambda row: (row.get("order") or 0, row["from"], row["kind"], row["to"]),
        ):
            self.step_refs[row["from"]][row["kind"]].append(row["to"])
        for row in self.links:
            if row["kind"] == "AXIS":
                self.axis_links[row["from"]].append(row["to"])
                self.axis_links[row["to"]].append(row["from"])

    def _index_graph_edges(self) -> None:
        symbol_keys = self.symbol_keys
        for row in self.links:
            src = symbol_keys.get(row["from"])
            dst = symbol_keys.get(row["to"])
            if src is not None and dst is not None and src[1]["layout"] == dst[1]["layout"]:
                self.links_by_layout[src[1]["layout"]].append(row)
        for row in self.calls:
            self.calls_by_layout[row["layout"]].append(row)
        for row in self.accesses:
            src = symbol_keys.get(row["source"])
            dst = symbol_keys.get(row["target"])
            if src is not None and dst is not None and src[1]["layout"] == dst[1]["layout"]:
                self.accesses_by_layout[src[1]["layout"]].append(row)

    def _index_census(self, rows: Mapping[str, Any]) -> None:
        # Census geometry of each image, keyed by (image, kind, address), with
        # deterministic layout-level fallback from one census-bearing image per
        # layout for exact-code siblings whose census nodes are omitted.
        for row in rows.get("census_maps", []):
            addr = int(row["address"], 16)
            self._census_images.add(row["image"])
            self.census[(row["image"], "tbl", addr)] = {
                "cols": row["width"] or 1,
                "rows": row.get("height") or 1,
                "storage": row["storage"],
            }
        for row in rows.get("census_axes", []):
            addr = int(row["address"], 16)
            self._census_images.add(row["image"])
            self.census[(row["image"], "axis", addr)] = {
                "points": row["count"] or 1,
                "storage": row["storage"],
            }
        uses_raw: dict[tuple[str, str, int], set[int]] = defaultdict(set)
        for row in rows.get("census_axis_uses", []):
            table, axis = int(row["map"], 16), int(row["address"], 16)
            self._census_images.add(row["image"])
            uses_raw[(row["image"], "tbl", table)].add(axis)
            uses_raw[(row["image"], "axis", axis)].add(table)
        self.census_uses = {key: frozenset(values) for key, values in uses_raw.items()}
        layout_source: dict[str, str] = {}
        for image in sorted(self._census_images):
            layout = self.images.get(image)
            if layout is not None and layout not in layout_source:
                layout_source[layout] = image
        self._census_layout = {
            (layout, kind, addr): entry
            for (image, kind, addr), entry in self.census.items()
            for layout in (self.images.get(image),)
            if layout is not None and layout_source.get(layout) == image
        }
        self._census_uses_layout = {
            (layout, kind, addr): values
            for (image, kind, addr), values in self.census_uses.items()
            for layout in (self.images.get(image),)
            if layout is not None and layout_source.get(layout) == image
        }

    def census_entry(self, image: str, kind: str, address: int) -> dict[str, Any] | None:
        if image in self._census_images:
            return self.census.get((image, kind, address))
        layout = self.images.get(image)
        if layout is None:
            return None
        return self._census_layout.get((layout, kind, address))

    def census_related(self, image: str, kind: str, address: int) -> frozenset[int]:
        if image in self._census_images:
            return self.census_uses.get((image, kind, address), frozenset())
        layout = self.images.get(image)
        if layout is None:
            return frozenset()
        return self._census_uses_layout.get((layout, kind, address), frozenset())

    def _binding_shared(
        self, meaning: str
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        cached = self._meaning_binding_meta.get(meaning)
        if cached is not None:
            return cached
        facts = self.meanings[meaning]
        symbols = [
            {
                "layout": key,
                "address": f"{item['address']:08x}",
                "name": item.get("name"),
                "ref": f"{item['name']}/{facts['kind']}/{key}-{item['address']:08x}",
                "level": item.get("level", facts.get("level")),
                "images": item.get("images", []),
            }
            for key, item in sorted(self.symbols[meaning].items())
        ]
        statuses = sorted(self.statuses[meaning], key=lambda item: item["layout"])
        analogs = [
            {**item, "name": self.meanings[item["to"]]["name"]}
            for item in sorted(self.analogs[meaning], key=lambda item: item["to"])
        ]
        cached = (symbols, statuses, analogs)
        self._meaning_binding_meta[meaning] = cached
        return cached

    def binding(self, meaning: str, layout: str, image: str | None = None) -> dict[str, Any]:
        candidate = self.symbols[meaning].get(layout)
        images = candidate.get("images", []) if candidate is not None else []
        excluded = bool(images) and image is not None and image not in images
        base_key = (meaning, layout, excluded)
        base = self._binding_base.get(base_key)
        if base is None:
            facts = self.meanings[meaning]
            symbol = None if excluded else candidate
            symbols, statuses, analogs = self._binding_shared(meaning)
            base = {
                "meaning": meaning,
                "name": facts["name"],
                "home": facts.get("home"),
                "former": sorted(
                    set(facts.get("former", []))
                    | set(symbol.get("former", []) if symbol is not None else [])
                ),
                "layout": layout,
                "symbol": symbol["key"] if symbol is not None else None,
                "image": None,
                "images": images,
                "availability": (
                    "image-excluded" if excluded else "bound" if symbol is not None else "missing"
                ),
                "reference": (f"{symbol['name']}/{facts['kind']}/{layout}-{symbol['address']:08x}")
                if symbol is not None
                else None,
                "symbols": symbols,
                "statuses": statuses,
                "analogs": analogs,
            }
            self._binding_base[base_key] = base
        return {**base, "image": image}

    def address_annotations(self, layout: str, image: str) -> list[dict[str, Any]]:
        """Function, table and axis symbols applicable to one image, in address order."""
        group = self.image_group(layout, image)
        cache_key = (layout, group, "" if group else image)
        cached = self._annotations_by_group.get(cache_key)
        if cached is not None:
            return cached
        found: list[dict[str, Any]] = []
        for meaning, symbol in self.symbols_by_layout.get(layout, ()):
            if symbol["kind"] not in ANNOTATION_KINDS:
                continue
            images = symbol.get("images", [])
            if images and image not in images:
                continue
            facts = self.meanings[meaning]
            reference = f"{symbol['name']}/{facts['kind']}/{layout}-{symbol['address']:08x}"
            found.append(
                {
                    "kind": symbol["kind"],
                    "address": symbol["address"],
                    "meaning": meaning,
                    "name": facts["name"],
                    "reference": reference,
                    "props": {**facts, **symbol},
                    "own": frozenset(symbol),
                    "summaryLayout": layout if "summary" in symbol else facts.get("home"),
                    "noteLayout": layout if "note" in symbol else facts.get("home"),
                    # A table links to its axes and an axis to the tables it serves.
                    "related": sorted(
                        {
                            self.symbol_keys[key][1]["address"]
                            for key in self.axis_links.get(symbol["key"], [])
                            if self._applies(key, layout, image)
                        }
                    ),
                }
            )
        ordered = sorted(found, key=lambda item: (item["address"], item["kind"], item["meaning"]))
        self._annotations_by_group[cache_key] = ordered
        return ordered

    def _applies(self, key: str, layout: str, image: str) -> bool:
        _meaning, symbol = self.symbol_keys[key]
        if symbol["layout"] != layout:
            return False
        images = symbol.get("images", [])
        return not images or image in images

    def coverage(self, layouts: Iterable[str]) -> dict[str, Any]:
        """The meanings of each block and the state of each on every layout.

        A state is one letter per layout: the level of a bound symbol, or the
        status of the meaning there (COVERAGE_STATES). A symbol restricted to
        images lists them, and a status note is kept with its layout.
        """
        layout_list = list(layouts)
        blocks: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for meaning, facts in sorted(self.meanings.items()):
            if not facts.get("block"):
                continue
            symbols = self.symbols[meaning]
            statuses = {item["layout"]: item for item in self.statuses[meaning]}
            states: list[str] = []
            images: dict[str, list[str]] = {}
            notes: dict[str, str] = {}
            for layout in layout_list:
                symbol = symbols.get(layout)
                status = statuses.get(layout)
                if symbol is not None:
                    states.append(LEVEL_LETTERS.get(symbol.get("level", facts.get("level")), "B"))
                    if symbol.get("images"):
                        images[layout] = sorted(symbol["images"])
                elif status is None:
                    states.append(".")
                else:
                    states.append(
                        "A"
                        if status.get("state") == "absent"
                        else "R"
                        if status.get("stale")
                        else "U"
                    )
                    if status.get("note"):
                        notes[layout] = text(status["note"])
            home = symbols.get(facts.get("home")) or next(iter(symbols.values()), {})
            entry: dict[str, Any] = {
                "meaning": meaning,
                "title": node_title(facts, home, meaning),
                "states": "".join(states),
            }
            if images:
                entry["images"] = images
            if notes:
                entry["notes"] = notes
            blocks[identifier(facts["block"])].append(entry)
        return {"layouts": layout_list, "states": COVERAGE_STATES, "blocks": dict(blocks)}

    def image_group(self, layout: str, image: str) -> tuple[str, ...]:
        """The images of a layout that every image-restricted symbol treats as it treats one."""
        cache_key = (layout, image)
        cached = self._image_groups.get(cache_key)
        if cached is not None:
            return cached
        restricted = self._restricted_images_by_layout.get(layout, ())

        def applicability(key: str) -> tuple[bool, ...]:
            return tuple(key in images for images in restricted)

        own = applicability(image)
        group = tuple(
            sorted(
                key
                for key, home in self.images.items()
                if home == layout and applicability(key) == own
            )
        )
        for member in group:
            self._image_groups[(layout, member)] = group
        self._image_groups[cache_key] = group
        return group

    def model(self, layout: str, image: str | None = None) -> LayoutArchitecture:
        """The view of an image, shared by the images that keep the same symbols."""
        if image is not None and self.images.get(image) != layout:
            raise ValueError(f"{image} belongs to {self.images.get(image)}, not to {layout}")
        key = (layout, self.image_group(layout, image) if bool(image) else ())
        if key not in self.models:
            self.models[key] = LayoutArchitecture(self, layout, key[1])
        return self.models[key]


def snapshot(root: Path = kb_api.ROOT) -> Knowledge:
    """Read through the primary graph under an isolated shared read session."""
    return Knowledge(kb_api.atlas_snapshot(root))
