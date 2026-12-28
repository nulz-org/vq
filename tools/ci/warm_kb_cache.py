"""Warm per-layout `.kb/cache/match/` caches across all L0-backed layouts in parallel.

Intended for CI cold-cache warming (`kb-cache` job in `.github/workflows/verify.yml`)
and local pre-warming after extraction changes so downstream graph checks and
parallel pytest workers all hit an already-populated cache without duplicating
full-fleet rebuilds.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import gc
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING

from kb import compile as kb_compile
from kb import derive, fingerprint, l0, l0graph, match, reconciliation, repo, sites

if TYPE_CHECKING:
    from collections.abc import Sequence

ROOT = Path(__file__).resolve().parents[2]


def _target_layouts(root: Path, requested: Sequence[str] | None = None) -> list[str]:
    known = repo.layouts(root)
    if requested is not None:
        unknown = [lid for lid in requested if lid not in known]
        if unknown:
            raise repo.KbError(f"unknown layout(s): {', '.join(unknown)}", code=2)
        return [lid for lid in requested if repo.has_l0(known[lid])]
    return [lid for lid, layout in sorted(known.items()) if repo.has_l0(layout)]


def _prewarm_file_hashes(root: Path, layout_ids: Sequence[str]) -> None:
    """Populate `.kb/cache/hashes.json` once before spawning parallel workers."""
    hashes = fingerprint.Hashes(root)
    catalog = repo.images(root)
    for lid in layout_ids:
        layout = repo.layout(lid, root)
        image = catalog[layout.image]
        hashes.of(image.path.relative_to(root).as_posix())
        plan = l0.census(lid, root)
        if plan.interp:
            hashes.of(Path(plan.interp).as_posix())
        base = repo.L0 / lid
        for name in (
            "function_ranges.csv",
            "function_references.csv",
            "function_signatures.csv",
            l0.MANIFEST,
            *(l0.Census.file(kernel) for kernel in plan.kernels),
        ):
            hashes.of((base / name).as_posix())
    hashes.save()


def _warm_layout(
    layout_id: str,
    root: Path,
    *,
    include_reconcile: bool = True,
) -> tuple[str, float]:
    """Warm every `.kb/cache/match/<layout>.*.pickle` entry for one layout."""
    started = time.monotonic()
    layout = repo.layout(layout_id, root)
    if not repo.has_l0(layout):
        return layout_id, 0.0

    sites.bodies(layout_id, root)
    derive.literal_pairs(layout_id, root)
    sites.references(layout_id, root)
    l0graph.access_sites(layout_id, root)

    plan = l0.census(layout_id, root)
    if layout.mcu != "MPC555" and plan.interp:
        match.code(layout_id, root)

    if include_reconcile:
        spaces_by_mcu = kb_compile.spaces(repo.config(root))
        spaces = tuple(sorted(spaces_by_mcu[layout.mcu].items()))
        source_digest = str(match.l0_digest(layout_id, root))
        reconciliation.accesses(layout, spaces, root, source_digest)

    # Release in-process LRU caches so long-lived worker RSS stays bounded.
    match.reset_indexes()
    derive.literal_pairs.cache_clear()
    l0graph.access_sites.cache_clear()
    reconciliation.accesses.cache_clear()
    gc.collect()
    return layout_id, time.monotonic() - started


def warm(
    root: Path = ROOT,
    *,
    layouts: Sequence[str] | None = None,
    jobs: int | None = None,
    include_reconcile: bool = True,
) -> list[tuple[str, float]]:
    """Warm `.kb/cache/match/` for the selected L0-backed layouts."""
    resolved = root.resolve()
    targets = _target_layouts(resolved, layouts)
    if not targets:
        return []

    _prewarm_file_hashes(resolved, targets)
    worker_count = min(len(targets), max(1, jobs if jobs is not None else (os.cpu_count() or 1)))
    if worker_count == 1:
        return [_warm_layout(lid, resolved, include_reconcile=include_reconcile) for lid in targets]

    with concurrent.futures.ProcessPoolExecutor(max_workers=worker_count) as pool:
        futures = {
            pool.submit(_warm_layout, lid, resolved, include_reconcile=include_reconcile): lid
            for lid in targets
        }
        results = [future.result() for future in concurrent.futures.as_completed(futures)]
    results.sort(key=lambda item: item[0])
    return results


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root directory")
    parser.add_argument(
        "--jobs",
        type=int,
        default=None,
        help="Parallel worker processes (default: CPU count)",
    )
    parser.add_argument(
        "--layout",
        action="append",
        dest="layouts",
        help="Warm only the named layout(s); repeatable",
    )
    parser.add_argument(
        "--no-reconcile",
        action="store_true",
        help="Skip warming *.reconcile.pickle entries",
    )
    args = parser.parse_args(argv)
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be >= 1")

    started = time.monotonic()
    results = warm(
        args.root,
        layouts=args.layouts,
        jobs=args.jobs,
        include_reconcile=not args.no_reconcile,
    )
    elapsed = time.monotonic() - started
    slowest = sorted(results, key=lambda item: item[1], reverse=True)[:5]
    top_str = ", ".join(f"{lid}={dur:.1f}s" for lid, dur in slowest)
    print(
        f"warm-kb-cache: {len(results)} layout(s) in {elapsed:.1f}s"
        + (f" (slowest: {top_str})" if top_str else ""),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
