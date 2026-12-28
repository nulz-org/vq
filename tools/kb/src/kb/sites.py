"""Reproduction of the `site:` evidence of the ledgers from L0.

A `site:<a>` token of a ledger row reproduces from L0 when L0 and its image
connect the site to the row:

- `reference`: an L0 reference at the site, that is a Ghidra reference, a
  pool literal, a literal pair, or an argument of a census call, names the
  row's subject, an address within the subject's table, or an address the row
  names;
- `body`: the site is an instruction of a function whose entry is the subject
  or an address the row names;
- `pointer`: the image holds, at the site, a 32-bit address that is the
  subject or an address the row names;
- `linked`: the site is an instruction of a function that L0 links to the
  subject: its body references the subject or an address within its table,
  or a census call with such an argument runs through it as the calling
  function, the wrapper, or the kernel.

The addresses a row names are the eight-digit hexadecimal addresses of its
structured columns and evidence tokens; the prose columns do not name them.

`check` is the `sites` check of `kb check`: a `site:` token of a row of a
function ledger that is an instruction of an L0 function lies in the body of
a function related to the row, or references the row's function.

Pure bundle extraction lives in `kb._sites_extract`; this module owns the
public facade, cache keys, and LRU/disk caches so cache-wrapper, ledger, or
`kb.repo` edits do not invalidate `*.bodies.pickle` or `*.sites.pickle`.
"""

from __future__ import annotations

import collections.abc
import re
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Generic, ParamSpec, TypeVar, cast, overload

from kb import derive, l0, l0_store, repo
from kb._sites_extract import (  # noqa: F401
    CALL_TRANSFERS,
    CENSUS_ADDRESSES,
    CENSUS_KINDS,
    CENSUS_OPERANDS,
    DELAYED_TRANSFERS,
    FORWARDED,
    _add_l0_ref,
    _Bundle,
    _collect_census_refs,
    _collect_literal_pairs,
    _collect_pool_loads,
    _compact_sets,
    _rows,
    build_bundle,
    census_operands,
    delay_slot,
    forwards_in_slot,
)
from kb._sites_ledger import (  # noqa: F401
    CALLS,
    KINDS,
    LEDGERS,
    NO_FALL_THROUGH,
    Site,
    calls,
    check,
    classify,
    extent,
    inputs,
    ledger_sites,
    linked,
    related,
    row_footprint,
    runs_into,
    share,
    summary,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

CACHE = repo.STATE / "cache" / "match"
PACKAGE = Path(__file__).resolve().parent
BODIES_FORMAT = "v3"
SITES_FORMAT = "v5"
BODIES_SOURCES_SH2 = (
    "_l0_store_ranges.py",
    "_sh2_disasm.py",
)
BODIES_SOURCES_PPC = ("_l0_store_ranges.py",)
BODIES_SOURCES = BODIES_SOURCES_SH2
SOURCES_SH2 = (
    "_sites_extract.py",
    "_derive_pairs.py",
    "sh2.py",
    "_sh2_disasm.py",
    "_l0_store_ranges.py",
    "_l0_store_refs.py",
)
SOURCES_PPC = (
    "_sites_extract.py",
    "ppc.py",
    "_l0_store_ranges.py",
    "_l0_store_refs.py",
)
SOURCES = (*SOURCES_SH2, "ppc.py")

SITE_RE = re.compile(r"\bsite:([0-9a-f]{8})\b")
ADDRESS_RE = re.compile(r"(?<![0-9A-Za-z_])([0-9a-f]{8})(?![0-9A-Za-z_])")
STORAGE_BYTES = {
    "uint8": 1,
    "int8": 1,
    "uint16": 2,
    "int16": 2,
    "uint32": 4,
    "int32": 4,
    "float": 4,
}

_P = ParamSpec("_P")
_R = TypeVar("_R")
_T = TypeVar("_T")


class _BundleCache(Generic[_P, _R]):
    """Callable cache facade exposing `cache_clear` and `cache_info`."""

    def __init__(
        self,
        fn: Callable[_P, _R],
        clear: Callable[[], None],
        info: Callable[[], Any],
    ) -> None:
        self._fn = fn
        self.__doc__ = fn.__doc__
        self.cache_clear = clear
        self.cache_info = info

    def __call__(self, *args: _P.args, **kwargs: _P.kwargs) -> _R:
        return self._fn(*args, **kwargs)


_DEFAULT_DEPS = (derive.literal_pairs, repo.layout, repo.images, l0.census)


class _IntSetMap(collections.abc.Mapping[int, set[int]]):
    """Read-only mapping backed by GC-untracked ints/tuples, yielding sets on lookup."""

    __slots__ = ("_data",)

    def __init__(self, data: dict[int, int | tuple[int, ...]]) -> None:
        self._data = data

    def __getitem__(self, key: int) -> set[int]:
        val = self._data.get(key)
        if val is None:
            return set()
        return {val} if isinstance(val, int) else set(val)

    @overload
    def get(self, key: object, /) -> set[int] | None: ...

    @overload
    def get(self, key: object, default: _T, /) -> set[int] | _T: ...

    def get(self, key: object, default: Any = None, /) -> Any:
        if not isinstance(key, int):
            return default
        val = self._data.get(key)
        if val is None:
            return default
        return {val} if isinstance(val, int) else set(val)

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __iter__(self) -> Iterator[int]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


def _bodies_cache_key(layout_id: str, root: Path) -> str:
    from kb import fingerprint  # noqa: PLC0415

    body = repo.L0 / layout_id / "function_ranges.csv"
    hashes = fingerprint.Hashes(root)
    layout = repo.layout(layout_id, root)
    image = repo.images(root)[layout.image]
    mcu = str(getattr(layout, "mcu", "SH7058"))
    image_rel = image.path.relative_to(root).as_posix()
    sources = BODIES_SOURCES_PPC if mcu == "MPC555" else BODIES_SOURCES_SH2
    pairs = [
        (body.as_posix(), hashes.of(body.as_posix())),
        (image_rel, hashes.of(image_rel)),
        ("image", image.sha256),
        ("mcu", mcu),
    ]
    pairs.extend((name, fingerprint.blob((PACKAGE / name).read_bytes())) for name in sources)
    hashes.save()
    return str(fingerprint.digest([*pairs, ("sites_bodies", BODIES_FORMAT)]))


def _sites_cache_key(layout: repo.Layout, root: Path) -> str:
    from kb import fingerprint  # noqa: PLC0415

    plan = l0.census(layout.id, root)
    base = repo.L0 / layout.id
    image = repo.images(root)[layout.image]
    mcu = str(getattr(layout, "mcu", "SH7058"))
    paths = (
        image.path.relative_to(root),
        *((Path(plan.interp),) if plan.interp else ()),
        base / "function_ranges.csv",
        base / "function_references.csv",
        *(base / l0.Census.file(kernel) for kernel in plan.kernels),
    )
    hashes = fingerprint.Hashes(root)
    pairs = [(path.as_posix(), hashes.of(path.as_posix())) for path in paths]
    pairs.extend((("image", image.sha256), ("mcu", mcu)))
    if mcu == "MPC555":
        pairs.append(("mpc555", derive.mpc_config_key(layout.id, root)))
        sources = SOURCES_PPC
    else:
        sources = SOURCES_SH2
    pairs.extend((name, fingerprint.blob((PACKAGE / name).read_bytes())) for name in sources)
    hashes.save()
    return str(fingerprint.digest([*pairs, ("sites_bundle", SITES_FORMAT)]))


def _build_bundle(layout_id: str, root: Path) -> _Bundle:
    layout = repo.layout(layout_id, root)
    if not repo.has_l0(layout):
        return {}, {}, ()
    base = root / repo.L0 / layout_id
    data = derive.image_bytes(layout, root)
    found_bodies = bodies(layout_id, root)
    owned = owners(layout_id, root)
    is_ppc = getattr(layout, "mcu", "SH7058") == "MPC555"
    pairs = derive.literal_pairs(layout_id, root)
    return build_bundle(
        layout_id,
        root,
        base=base,
        data=data,
        found_bodies=found_bodies,
        owned_raw=owned._data,  # noqa: SLF001
        pairs=pairs,
        is_ppc=is_ppc,
        iter_refs_fn=l0_store.iter_references,
    )


@lru_cache(maxsize=6)
def _bundle(layout_id: str, root: Path | str = repo.ROOT) -> _Bundle:
    root_path = Path(root)
    layout = repo.layout(layout_id, root_path)
    if not repo.has_l0(layout):
        return {}, {}, ()
    current_deps = (
        getattr(derive, "literal_pairs", None),
        getattr(repo, "layout", None),
        getattr(repo, "images", None),
        getattr(l0, "census", None),
    )
    if current_deps != _DEFAULT_DEPS:
        return _build_bundle(layout_id, root_path)
    key = _sites_cache_key(layout, root_path)
    path = root_path / CACHE / f"{layout_id}.sites.pickle"
    from kb import lock  # noqa: PLC0415

    cached = repo.load_cache(path, key)
    if cached is not None:
        return cast("_Bundle", cached)
    with lock.cache_lock(path):
        cached = repo.load_cache(path, key)
        if cached is not None:
            return cast("_Bundle", cached)
        found = _build_bundle(layout_id, root_path)
        repo.save_cache(path, key, found)
        return found


@lru_cache(maxsize=12)
def _references(layout_id: str, root: Path | str, effective: bool) -> _IntSetMap:  # noqa: FBT001
    refs_all, refs_eff, _ = _bundle(layout_id, root)
    return _IntSetMap(refs_eff if effective else refs_all)


def _references_fn(
    layout_id: str,
    root: Path | str = repo.ROOT,
    effective: bool = False,  # noqa: FBT001, FBT002
) -> _IntSetMap:
    """{instruction or pool address: addresses L0 references there}.

    A literal-pair access references the address it accesses, its literal,
    and the pool slot of the literal. With `effective`, it references only the
    address it accesses; the load before it produces the literal. A Ghidra
    reference on a delay slot that derives a register from registers stays
    only when no site at a lower address of the body names the same address:
    an instruction outside such slots or a census operand of a call. The
    effective view leaves such a reference to that site.
    """
    return _references(layout_id, root, effective)


def _clear_references() -> None:
    _references.cache_clear()
    _bundle.cache_clear()


references = _BundleCache(_references_fn, _clear_references, _references.cache_info)


@lru_cache(maxsize=6)
def _referenced(layout_id: str, root: Path | str) -> frozenset[int]:
    return frozenset(address for found in references(layout_id, root).values() for address in found)


def _referenced_fn(layout_id: str, root: Path | str = repo.ROOT) -> frozenset[int]:
    """Every address that an L0 reference of the layout names."""
    return _referenced(layout_id, root)


def _clear_referenced() -> None:
    _referenced.cache_clear()
    _bundle.cache_clear()


referenced = _BundleCache(_referenced_fn, _clear_referenced, _referenced.cache_info)


@lru_cache(maxsize=6)
def _bodies(layout_id: str, root: Path | str) -> dict[int, tuple[int, ...]]:
    root_path = Path(root)
    if not repo.has_l0(repo.layout(layout_id, root_path)):
        return {}
    base = root_path / repo.L0 / layout_id
    disk = (
        getattr(repo, "layout", None) is _DEFAULT_DEPS[1]
        and getattr(repo, "images", None) is _DEFAULT_DEPS[2]
        and (base / "function_ranges.csv").is_file()
    )
    if disk:
        key = _bodies_cache_key(layout_id, root_path)
        path = root_path / CACHE / f"{layout_id}.bodies.pickle"
        from kb import lock  # noqa: PLC0415

        cached = repo.load_cache(path, key)
        if cached is not None:
            return cast("dict[int, tuple[int, ...]]", cached)
        with lock.cache_lock(path):
            cached = repo.load_cache(path, key)
            if cached is not None:
                return cast("dict[int, tuple[int, ...]]", cached)
            found = {
                func: tuple(addrs) for func, addrs in derive.bodies(layout_id, root_path).items()
            }
            repo.save_cache(path, key, found)
            return found
    return {func: tuple(addrs) for func, addrs in derive.bodies(layout_id, root_path).items()}


def _bodies_fn(layout_id: str, root: Path | str = repo.ROOT) -> dict[int, tuple[int, ...]]:
    """{function entry: sorted instruction addresses of its body}."""
    return _bodies(layout_id, root)


def _clear_bodies() -> None:
    _bodies.cache_clear()
    _bundle.cache_clear()


bodies = _BundleCache(_bodies_fn, _clear_bodies, _bodies.cache_info)


@lru_cache(maxsize=6)
def _owners(layout_id: str, root: Path | str) -> _IntSetMap:
    found: dict[int, int | tuple[int, ...]] = {}
    for func, addresses in bodies(layout_id, root).items():
        for address in addresses:
            existing = found.get(address)
            if existing is None:
                found[address] = func
            elif isinstance(existing, int):
                if existing != func:
                    found[address] = (existing, func) if existing < func else (func, existing)
            elif func not in existing:
                found[address] = tuple(sorted((*existing, func)))
    return _IntSetMap(found)


def _owners_fn(layout_id: str, root: Path | str = repo.ROOT) -> _IntSetMap:
    """{instruction address: entries of the functions whose body holds it}."""
    return _owners(layout_id, root)


def _clear_owners() -> None:
    _owners.cache_clear()
    _bundle.cache_clear()


owners = _BundleCache(_owners_fn, _clear_owners, _owners.cache_info)


@lru_cache(maxsize=6)
def _linkers(layout_id: str, root: Path | str) -> tuple[tuple[int, int], ...]:
    _, _, found = _bundle(layout_id, root)
    return found


def _linkers_fn(layout_id: str, root: Path | str = repo.ROOT) -> tuple[tuple[int, int], ...]:
    """Sorted (address, function) pairs: the functions that reach an address,
    by a reference in their body or as the path of a census call."""
    return _linkers(layout_id, root)


def _clear_linkers() -> None:
    _linkers.cache_clear()
    _bundle.cache_clear()


linkers = _BundleCache(_linkers_fn, _clear_linkers, _linkers.cache_info)
