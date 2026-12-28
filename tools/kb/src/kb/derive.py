"""Relations the compiler derives from L0 (tools/kb/SPEC.md, section 8.5).

Literal pairing propagates register values through the control flow of each
function body: a register holds a pool literal at an instruction when every
path from the function entry reaches it with that literal, copied or offset by
immediates. An access through such a register yields the accessed address,
the literal, its pool address, and the base register, and `stc gbr,Rn` with
such a literal in GBR yields the address that it takes into the register.

Pure SH-2E extraction lives in `kb._derive_pairs`; this module owns the public
facade, input digests, and LRU/disk caches so non-semantic cache-wrapper or
`kb.repo` edits do not invalidate `*.pairs.pickle`.
"""

from __future__ import annotations

import csv
from functools import _CacheInfo, lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, cast

from kb import l0_store, lock, ppc, repo
from kb._derive_pairs import Pair, function_pairs

if TYPE_CHECKING:
    from collections.abc import Iterator

    from kb.repo import Layout

__all__ = [
    "CACHE",
    "PACKAGE",
    "PAIRS_FORMAT",
    "PAIRS_SOURCES_PPC",
    "PAIRS_SOURCES_SH2",
    "SOURCES",
    "UNKNOWN",
    "Pair",
    "bodies",
    "function_pairs",
    "image_bytes",
    "literal_pairs",
    "mpc_config_key",
    "read_rows",
]

UNKNOWN = None
CACHE = repo.STATE / "cache" / "match"
PACKAGE = Path(__file__).resolve().parent
PAIRS_FORMAT = "v3"
PAIRS_SOURCES_SH2 = (
    "_derive_pairs.py",
    "sh2.py",
    "_sh2_disasm.py",
    "_l0_store_ranges.py",
)
PAIRS_SOURCES_PPC = (
    "ppc.py",
    "_l0_store_ranges.py",
)
SOURCES = (*PAIRS_SOURCES_SH2, "ppc.py")


def read_rows(path: Path) -> Iterator[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            yield {str(key): str(value) for key, value in row.items()}


def bodies(
    layout_id: str,
    root: Path = repo.ROOT,
    *,
    image_data: bytes | None = None,
) -> dict[int, tuple[int, ...]]:
    """{function entry: sorted instruction addresses} from L0."""
    return l0_store.bodies(layout_id, root, image_data=image_data)


def image_bytes(layout: Layout, root: Path = repo.ROOT) -> bytes:
    image = repo.images(root)[layout.image]
    data = image.path.read_bytes()
    if repo.sha256_file(image.path) != image.sha256:
        raise repo.KbError(f"{image.path}: digest differs from the image catalog")
    return data


def _word(data: bytes, address: int) -> int:
    return (data[address] << 8) | data[address + 1]


def _long(data: bytes, address: int) -> int:
    return int.from_bytes(data[address : address + 4], "big")


def mpc_config_key(layout_id: str, root: Path) -> str:
    cfg = ppc.layout_config(layout_id, root)
    return f"{cfg.boot_end:x}:{cfg.boot_r13:x}:{cfg.boot_r2:x}:{cfg.app_r13:x}:{cfg.app_r2:x}"


_DEFAULT_FUNCTION_PAIRS = function_pairs


def _compute_pairs(layout_id: str, root: Path, digest: str) -> tuple[Pair, ...]:
    layout = repo.layout(layout_id, root)
    data = image_bytes(layout, root)
    is_mpc555 = getattr(layout, "mcu", "SH7058") == "MPC555"
    mpc_cfg = ppc.layout_config(layout_id, root) if is_mpc555 else None
    pairs: list[Pair] = []
    for func, addresses in bodies(layout_id, root, image_data=data).items():
        if mpc_cfg is not None:
            pairs.extend(ppc.function_pairs(func, addresses, data, mpc_cfg))
        else:
            pairs.extend(function_pairs(func, addresses, data))
    if _pair_digest(layout_id, root) != digest:
        raise repo.KbError("literal-pair inputs change during derivation", code=3)
    return tuple(sorted(pairs))


@lru_cache(maxsize=6)
def _literal_pairs(layout_id: str, root: Path, digest: str) -> tuple[Pair, ...]:
    """Every literal pair of a layout, sorted."""
    disk = globals().get("function_pairs") is _DEFAULT_FUNCTION_PAIRS
    cache_path = root / CACHE / f"{layout_id}.pairs.pickle"
    if disk:
        cached = repo.load_cache(cache_path, digest)
        if cached is not None:
            return cast("tuple[Pair, ...]", cached)
        with lock.cache_lock(cache_path):
            cached = repo.load_cache(cache_path, digest)
            if cached is not None:
                return cast("tuple[Pair, ...]", cached)
            result = _compute_pairs(layout_id, root, digest)
            repo.save_cache(cache_path, digest, result)
            return result
    return _compute_pairs(layout_id, root, digest)


def _pair_digest(layout_id: str, root: Path) -> str:
    """Bind the exact dependencies of literal-pair derivation."""
    from kb import fingerprint  # noqa: PLC0415

    layout = repo.layout(layout_id, root)
    image = repo.images(root)[layout.image]
    mcu = str(getattr(layout, "mcu", "SH7058"))
    body_file = repo.L0 / layout_id / "function_ranges.csv"
    image_rel = image.path.relative_to(root)
    hashes = fingerprint.Hashes(root)
    pairs = [
        (body_file.as_posix(), hashes.of(body_file.as_posix())),
        (image_rel.as_posix(), hashes.of(image_rel.as_posix())),
        ("image", image.sha256),
        ("mcu", mcu),
    ]
    if mcu == "MPC555":
        pairs.append(("mpc555", mpc_config_key(layout_id, root)))
        sources = PAIRS_SOURCES_PPC
    else:
        sources = PAIRS_SOURCES_SH2
    pairs.extend((name, fingerprint.blob((PACKAGE / name).read_bytes())) for name in sources)
    pairs.append(("pairs_format", PAIRS_FORMAT))
    digest = fingerprint.digest(pairs)
    hashes.save()
    return digest


class _CachedLiteralPairs:
    """Reuse pairs only for the exact L0, image and producer inputs."""

    def __call__(self, layout_id: str, root: Path | str = repo.ROOT) -> tuple[Pair, ...]:
        resolved = Path(root).resolve()
        return _literal_pairs(layout_id, resolved, _pair_digest(layout_id, resolved))

    def cache_clear(self) -> None:
        _literal_pairs.cache_clear()

    def cache_info(self) -> _CacheInfo:
        return _literal_pairs.cache_info()


literal_pairs = _CachedLiteralPairs()
