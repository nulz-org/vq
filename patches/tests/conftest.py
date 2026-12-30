"""Patch tests run independently of optional stock-code evidence plugins.

``--rom ROM`` deselects each parametrized case whose parameters name another
supported ROM, its family, or its layout; cases that name no ROM still run.
"""

from patches import rom_address_profiles, runtime_targets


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
