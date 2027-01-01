"""Patch tests run independently of optional stock-code evidence plugins.

``--rom ROM`` deselects each parametrized case whose parameters name another
supported ROM, its family, or its layout; cases that name no ROM still run.
"""

import gc
import sys

import pytest
from romcore import rom as romkit

from patches import calibration_ranges, rom_address_profiles, runtime_targets


@pytest.fixture(scope="module", autouse=True)
def release_module_caches():
    """Keep xdist workers from retaining ROM targets, images, or L0/KB caches across modules."""
    yield
    runtime_targets._load_layout_target_cached.cache_clear()
    calibration_ranges._load_cached.cache_clear()
    romkit._read_verified_image.cache_clear()
    kb_match = sys.modules.get("kb.match")
    if kb_match is not None:
        kb_match.reset_indexes()
    kb_compile = sys.modules.get("kb.compile")
    if kb_compile is not None:
        kb_compile.cached.cache_clear()
    kb_derive = sys.modules.get("kb.derive")
    if kb_derive is not None:
        kb_derive.literal_pairs.cache_clear()
    kb_l0graph = sys.modules.get("kb.l0graph")
    if kb_l0graph is not None:
        kb_l0graph.access_sites.cache_clear()
    kb_sites = sys.modules.get("kb.sites")
    if kb_sites is not None:
        kb_sites.calls.cache_clear()
        kb_sites.runs_into.cache_clear()
    gc.collect()


def pytest_addoption(parser):
    parser.addoption(
        "--rom",
        choices=runtime_targets.SUPPORTED_ROMS,
        help="deselect parametrized cases that name another ROM, family, or layout",
    )


def rom_names():
    """Return the casefolded names of every supported ROM by ROM: the ROM,
    its family, and its code layout."""
    names = {}
    for layout_id, profile in rom_address_profiles.load_layout_registry().items():
        for rom in profile.roms:
            names[rom] = frozenset(name.casefold() for name in (rom, profile.family, layout_id))
    return names


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, (tuple, list, set, frozenset)):
        for item in value:
            yield from _strings(item)


def pytest_collection_modifyitems(config, items):
    rom = config.getoption("--rom")
    if rom is None:
        return
    names = rom_names()
    allowed = names[rom]
    foreign = frozenset().union(*names.values()) - allowed
    selected, deselected = [], []
    for item in items:
        params = getattr(getattr(item, "callspec", None), "params", {})
        named = {value.casefold() for value in _strings(params)}
        (deselected if named & foreign else selected).append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = selected
