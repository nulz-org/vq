"""Stdlib-only layout-targeted Firmware gate routing for ``tools.ci.route_verify``."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping
    from pathlib import Path

    _DiffHandler = Callable[[Path, str, str, "_LayoutIndex"], frozenset[str] | None]

_ECM_ROM_DIR_RE = re.compile(r"^rom-images/23710-([A-Z0-9]+)/")
_TCM_ROM_DIR_RE = re.compile(r"^rom-images/31000-([A-Z0-9]+)/")

# Files that define or test deep-only dynamic checks (ignition consumer
# execution and SH7059 Service 0xA0/01 RAM-test execution). Edits to any of
# these force ``firmware_tier=deep`` so non-exemplar layouts such as ``1ek7a``
# still execute their dynamic specifications in CI.
_DEEP_TIER_PATHS: frozenset[str] = frozenset(
    {
        "patches/ignition_literal_consumers.py",
        "patches/_ignition_literal_consumers_6ge0c.py",
        "tools/sh_elf_run/verify_ignition_consumers.py",
        "tools/sh_elf_run/harness-ignition-consumers.c",
        "tools/sh_elf_run/stock_ignition_consumer_invoke.s",
        "tools/sh_elf_run/ignition_consumer_callee.s",
        "tools/sh_elf_run/stock_1me3b_ignition_consumers.s",
        "tools/sh_elf_run/stock_1ek7a_ignition_consumers.s",
        "tools/sh_elf_run/stock_1pn5a_ignition_consumers.s",
        "tools/sh_elf_run/stock_ey00e_ignition_consumers.s",
        "tools/sh_elf_run/stock_jl26b_ignition_consumers.s",
        "tools/sh_elf_run/stock_3wj0c_ignition_consumers.s",
        "tools/sh_elf_run/stock_6wa0b_ignition_consumers.s",
        "tools/sh_elf_run/stock_1bu4a_ignition_consumers.s",
        "tools/sh_elf_run/stock_1ww3b_ignition_consumers.s",
        "tools/sh_elf_run/stock_1mh2a_ignition_consumers.s",
        "tools/sh_elf_run/stock_1nk6a_ignition_consumers.s",
        "tools/sh_elf_run/stock_1my2a_ignition_consumers.s",
        "tools/sh_elf_run/stock_6ga0b_ignition_consumers.s",
        "tools/sh_elf_run/stock_6gc0b_ignition_consumers.s",
        "tools/sh_elf_run/stock_6ge0c_ignition_consumers.s",
        "tools/sh_elf_run/verify_sh7059_ram_test.py",
        "tools/sh_elf_run/_sh7059_ram_test_specs.py",
        "tools/sh_elf_run/_sh7059_ram_test_witnesses.py",
        "tools/sh_elf_run/harness-sh7059-ram-test.c",
        "tools/sh_elf_run/sh7059_ram_test_irq.s",
    }
)

_LAYOUT_EXACT_PATHS: Mapping[str, frozenset[str]] = {
    "patches/launch_control/launch-control-payloads.toml": frozenset({"7mfk"}),
    "patches/rotational_idle/rotational-idle-payloads.toml": frozenset({"7mfk"}),
    "patches/live_tuning/live-tuning-payloads.toml": frozenset({"7mfk"}),
    "patches/live_tuning/live-tuning-1me3b-layout.toml": frozenset({"1me3b"}),
    "patches/live_tuning/live-tuning-1me3b-payloads.toml": frozenset({"1me3b"}),
    "patches/_ignition_literal_consumers_6ge0c.py": frozenset({"6ge0c"}),
    "tools/sh_elf_run/verify_launch_control.py": frozenset({"7mfk"}),
    "tools/sh_elf_run/launch_control_harness.c": frozenset({"7mfk"}),
    "tools/sh_elf_run/verify_rotational_idle.py": frozenset({"7mfk"}),
    "tools/sh_elf_run/rotational_idle_harness.c": frozenset({"7mfk"}),
    "tools/sh_elf_run/verify_live_tuning.py": frozenset({"7mfk"}),
    "tools/sh_elf_run/_verify_live_tuning_fixture.py": frozenset({"7mfk"}),
    "tools/sh_elf_run/live_tuning_harness.c": frozenset({"7mfk"}),
    "tools/sh_elf_run/map_switching_fuel_cut_consumer.s": frozenset({"7mfk"}),
    "tools/sh_elf_run/map_switching_throttle_cluster.s": frozenset({"7mfk"}),
    "tools/sh_elf_run/map_switching_throttle_scalar_consumer.s": frozenset({"7mfk"}),
    "tools/sh_elf_run/verify_live_tuning_1me3b.py": frozenset({"1me3b"}),
    "tools/sh_elf_run/_verify_live_tuning_1me3b_asm.py": frozenset({"1me3b"}),
    "tools/sh_elf_run/_verify_live_tuning_1me3b_checks.py": frozenset({"1me3b"}),
    "tools/sh_elf_run/live_tuning_1me3b_harness.c": frozenset({"1me3b"}),
    "tools/sh_elf_run/stock_1me3b_ignition_consumers.s": frozenset({"1me3b"}),
    "tools/sh_elf_run/stock_1ek7a_ignition_consumers.s": frozenset({"1ek7a"}),
    "tools/sh_elf_run/stock_1pn5a_ignition_consumers.s": frozenset({"1pn5a"}),
    "tools/sh_elf_run/stock_ey00e_ignition_consumers.s": frozenset({"ey00e"}),
    "tools/sh_elf_run/stock_jl26b_ignition_consumers.s": frozenset({"jl26b"}),
    "tools/sh_elf_run/stock_3wj0c_ignition_consumers.s": frozenset({"3wj0c"}),
    "tools/sh_elf_run/stock_6wa0b_ignition_consumers.s": frozenset({"6wa0b"}),
    "tools/sh_elf_run/stock_1bu4a_ignition_consumers.s": frozenset({"1bu4a"}),
    "tools/sh_elf_run/stock_1ww3b_ignition_consumers.s": frozenset({"1ww3b"}),
    "tools/sh_elf_run/stock_1mh2a_ignition_consumers.s": frozenset({"1mh2a"}),
    "tools/sh_elf_run/stock_1nk6a_ignition_consumers.s": frozenset({"1nk6a"}),
    "tools/sh_elf_run/stock_1my2a_ignition_consumers.s": frozenset({"1my2a"}),
    "tools/sh_elf_run/stock_6ga0b_ignition_consumers.s": frozenset({"6ga0b"}),
    "tools/sh_elf_run/stock_6gc0b_ignition_consumers.s": frozenset({"6gc0b"}),
    "tools/sh_elf_run/stock_6ge0c_ignition_consumers.s": frozenset({"6ge0c"}),
}


@dataclass(frozen=True)
class _LayoutIndex:
    profiles_doc: Mapping[str, object]
    registered: frozenset[str]
    rom_to_layout: Mapping[str, str]


def requires_deep_firmware_tier(paths: Iterable[str]) -> bool:
    """Return True when any changed path modifies a deep-only dynamic firmware check."""
    return any(path in _DEEP_TIER_PATHS for path in paths)


def _git_show_text(root: Path, rev: str, rel_path: str) -> str | None:
    if not rev:
        return None
    git_bin = shutil.which("git") or "git"
    result = subprocess.run(  # noqa: S603
        [git_bin, "show", f"{rev}:{rel_path}"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    return result.stdout


@lru_cache(maxsize=16)
def _parse_toml_bytes(raw: bytes) -> Mapping[str, object] | None:
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None


def _load_toml_at_rev(
    root: Path,
    rel_path: str,
    *,
    rev: str = "",
    required: bool = False,
) -> Mapping[str, object] | None:
    if rev:
        text = _git_show_text(root, rev, rel_path)
        if text is None:
            return None if required else {}
        return _parse_toml_bytes(text.encode("utf-8"))
    path = root / rel_path
    try:
        raw = path.read_bytes()
    except OSError:
        return None if required else {}
    return _parse_toml_bytes(raw)


def _roms_from_homology_doc(doc: Mapping[str, object]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    families = doc.get("family")
    if not isinstance(families, dict):
        return mapping
    for fam in families.values():
        if not isinstance(fam, dict) or not str(fam.get("mcu", "")).upper().startswith("SH"):
            continue
        layouts = fam.get("layouts")
        if not isinstance(layouts, dict) or not layouts:
            continue
        if len(layouts) == 1:
            lid = str(next(iter(layouts)))
            for rom in fam.get("members", ()):
                mapping[str(rom).upper()] = lid
        else:
            for lid, rom in layouts.items():
                mapping[str(rom).upper()] = str(lid)
    return mapping


def _roms_from_profiles_doc(doc: Mapping[str, object]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    layouts = doc.get("layout")
    if not isinstance(layouts, dict):
        return mapping
    for lid, entry in layouts.items():
        if isinstance(entry, dict):
            for rom in entry.get("roms", ()):
                mapping[str(rom).upper()] = str(lid)
    return mapping


def _load_layout_index(root: Path, *, rev: str = "") -> _LayoutIndex | None:
    profiles_doc = _load_toml_at_rev(
        root, "patches/rom-address-profiles.toml", rev=rev, required=bool(rev)
    )
    if profiles_doc is None:
        return None
    homology_doc = _load_toml_at_rev(root, "rom-images/homology.toml", rev=rev, required=False)
    if homology_doc is None:
        return None
    layouts = profiles_doc.get("layout")
    registered = (
        frozenset(str(lid) for lid in layouts) if isinstance(layouts, dict) else frozenset()
    )
    rom_map = _roms_from_homology_doc(homology_doc)
    rom_map.update(_roms_from_profiles_doc(profiles_doc))
    return _LayoutIndex(profiles_doc=profiles_doc, registered=registered, rom_to_layout=rom_map)


def registered_layouts(root: Path, *, rev: str = "") -> frozenset[str]:
    """Return every registered ``code_layout_id`` from ``patches/rom-address-profiles.toml``."""
    index = _load_layout_index(root, rev=rev)
    return index.registered if index is not None else frozenset()


def _capability_layouts(index: _LayoutIndex, capability: str) -> frozenset[str]:
    layouts = index.profiles_doc.get("layout")
    if not isinstance(layouts, dict):
        return frozenset()
    matched: set[str] = set()
    for lid, entry in layouts.items():
        if not isinstance(entry, dict):
            continue
        caps = entry.get("capabilities")
        if isinstance(caps, dict) and caps.get(capability):
            matched.add(str(lid))
    return frozenset(matched)


def _load_git_toml_pair(
    root: Path,
    base: str,
    head: str,
    rel_path: str,
) -> tuple[Mapping[str, object], Mapping[str, object]] | None:
    base_txt = _git_show_text(root, base, rel_path)
    head_txt = _git_show_text(root, head, rel_path)
    if base_txt is None or head_txt is None:
        return None
    try:
        base_doc: Mapping[str, object] = tomllib.loads(base_txt)
        head_doc: Mapping[str, object] = tomllib.loads(head_txt)
    except tomllib.TOMLDecodeError:
        return None
    return base_doc, head_doc


def _load_git_json_pair(
    root: Path,
    base: str,
    head: str,
    rel_path: str,
) -> tuple[Mapping[str, object], Mapping[str, object]] | None:
    base_txt = _git_show_text(root, base, rel_path)
    head_txt = _git_show_text(root, head, rel_path)
    if base_txt is None or head_txt is None:
        return None
    try:
        base_doc = json.loads(base_txt)
        head_doc = json.loads(head_txt)
    except json.JSONDecodeError:
        return None
    if not isinstance(base_doc, dict) or not isinstance(head_doc, dict):
        return None
    return {str(k): v for k, v in base_doc.items()}, {str(k): v for k, v in head_doc.items()}


def _non_section_keys_equal(
    base_doc: Mapping[str, object],
    head_doc: Mapping[str, object],
    section_keys: frozenset[str],
) -> bool:
    other_keys = (set(base_doc) | set(head_doc)) - section_keys
    return all(base_doc.get(key) == head_doc.get(key) for key in other_keys)


def _diff_address_profiles(
    root: Path,
    base: str,
    head: str,
    _index: _LayoutIndex,
) -> frozenset[str] | None:
    pair = _load_git_toml_pair(root, base, head, "patches/rom-address-profiles.toml")
    if pair is None:
        return None
    base_doc, head_doc = pair
    if not _non_section_keys_equal(base_doc, head_doc, frozenset({"layout"})):
        return None
    base_layouts = base_doc.get("layout")
    head_layouts = head_doc.get("layout")
    if not isinstance(base_layouts, dict) or not isinstance(head_layouts, dict):
        return None
    if any(lid not in head_layouts for lid in base_layouts):
        return None
    return frozenset(
        str(lid)
        for lid in set(base_layouts) | set(head_layouts)
        if base_layouts.get(lid) != head_layouts.get(lid)
    )


def _changed_dict_keys(
    base_doc: Mapping[str, object],
    head_doc: Mapping[str, object],
    section: str,
) -> set[str] | None:
    base_sec = base_doc.get(section, {})
    head_sec = head_doc.get(section, {})
    if not isinstance(base_sec, dict) or not isinstance(head_sec, dict):
        return None
    return {
        str(key) for key in set(base_sec) | set(head_sec) if base_sec.get(key) != head_sec.get(key)
    }


def _diff_runtime_bindings(
    root: Path,
    base: str,
    head: str,
    _index: _LayoutIndex,
) -> frozenset[str] | None:
    pair = _load_git_toml_pair(root, base, head, "patches/runtime-bindings.toml")
    if pair is None:
        return None
    base_doc, head_doc = pair
    scoped = frozenset({"images", "map_hook_keys", "layouts"})
    if not _non_section_keys_equal(base_doc, head_doc, scoped):
        return None
    canonical = str(head_doc.get("canonical_layout") or base_doc.get("canonical_layout") or "7mfk")
    layout_keys = _changed_dict_keys(base_doc, head_doc, "layouts")
    base_layouts = base_doc.get("layouts", {})
    head_layouts = head_doc.get("layouts", {})
    if (
        layout_keys is None
        or not isinstance(base_layouts, dict)
        or not isinstance(head_layouts, dict)
        or canonical in layout_keys
        or any(key not in head_layouts for key in base_layouts)
    ):
        return None
    hook_keys = _changed_dict_keys(base_doc, head_doc, "map_hook_keys")
    changed_imgs = _changed_dict_keys(base_doc, head_doc, "images")
    base_imgs = base_doc.get("images", {})
    head_imgs = head_doc.get("images", {})
    if (
        hook_keys is None
        or changed_imgs is None
        or not isinstance(base_imgs, dict)
        or not isinstance(head_imgs, dict)
    ):
        return None
    changed: set[str] = set(layout_keys) | set(hook_keys)
    for rom in changed_imgs:
        for val in (base_imgs.get(rom), head_imgs.get(rom)):
            if isinstance(val, str) and val:
                changed.add(val)
    return frozenset(changed)


def _roms_to_layouts(index: _LayoutIndex, roms: Iterable[str]) -> frozenset[str] | None:
    layouts: set[str] = set()
    for rom in roms:
        lid = index.rom_to_layout.get(rom.upper())
        if lid is None:
            return None
        layouts.add(lid)
    return frozenset(layouts)


def _diff_vq37_fuel_cut(
    root: Path,
    base: str,
    head: str,
    index: _LayoutIndex,
) -> frozenset[str] | None:
    pair = _load_git_toml_pair(root, base, head, "defs/registries/vq37-native-fuel-cut.toml")
    if pair is None:
        return None
    base_doc, head_doc = pair
    if not _non_section_keys_equal(base_doc, head_doc, frozenset({"target"})):
        return None
    base_targets = base_doc.get("target")
    head_targets = head_doc.get("target")
    if not isinstance(base_targets, dict) or not isinstance(head_targets, dict):
        return None
    changed_roms = {
        str(rom).upper()
        for rom in set(base_targets) | set(head_targets)
        if base_targets.get(rom) != head_targets.get(rom)
    }
    for targets in (base_targets, head_targets):
        for rom, entry in targets.items():
            if not isinstance(entry, dict):
                continue
            parent = entry.get("inherits")
            if isinstance(parent, str) and parent.upper() in changed_roms:
                changed_roms.add(str(rom).upper())
    return _roms_to_layouts(index, changed_roms)


def _entry_roms(entry: object) -> set[str]:
    if not isinstance(entry, dict):
        return set()
    raw_roms = entry.get("roms")
    return {str(rom).upper() for rom in raw_roms} if isinstance(raw_roms, list) else set()


def _diff_checksum_layouts(
    root: Path,
    base: str,
    head: str,
    index: _LayoutIndex,
) -> frozenset[str] | None:
    pair = _load_git_toml_pair(root, base, head, "patches/checksum-layouts.toml")
    if pair is None:
        return None
    base_doc, head_doc = pair
    if not _non_section_keys_equal(base_doc, head_doc, frozenset({"layout"})):
        return None
    base_layouts = base_doc.get("layout")
    head_layouts = head_doc.get("layout")
    if not isinstance(base_layouts, dict) or not isinstance(head_layouts, dict):
        return None
    changed_roms: set[str] = set()
    for cs_id in set(base_layouts) | set(head_layouts):
        if base_layouts.get(cs_id) == head_layouts.get(cs_id):
            continue
        roms = _entry_roms(base_layouts.get(cs_id)) | _entry_roms(head_layouts.get(cs_id))
        if not roms:
            return None
        changed_roms.update(roms)
    return _roms_to_layouts(index, changed_roms)


def _profile_field_layouts(
    index: _LayoutIndex,
    field: str,
    value: str,
    *,
    negate: bool = False,
) -> frozenset[str] | None:
    layouts = index.profiles_doc.get("layout")
    if not isinstance(layouts, dict):
        return None
    matched: set[str] = set()
    for lid, entry in layouts.items():
        if not isinstance(entry, dict) or field not in entry:
            continue
        actual = str(entry[field])
        if (actual != value) if negate else (actual == value):
            matched.add(str(lid))
    return frozenset(matched) or None


def _template_id_layouts(index: _LayoutIndex, template_id: str) -> frozenset[str] | None:
    if template_id.startswith("launch_control:"):
        return _capability_layouts(index, "rolling_launch") or None
    if template_id.startswith("live_tuning:live-tuning-fused-hooks"):
        return _profile_field_layouts(index, "interp_model", "fused")
    if template_id.startswith("live_tuning:live-tuning-hooks"):
        return _profile_field_layouts(index, "interp_model", "split")
    if template_id.startswith("live_tuning:live-tuning-protocol"):
        if "LT_VQ37_LIMITERS=1" in template_id:
            return _profile_field_layouts(index, "cvtc_model", "vq37")
        if "LT_VQ37_LIMITERS=0" in template_id:
            return _profile_field_layouts(index, "cvtc_model", "vq37", negate=True)
    return None


def _index_templates(raw: object) -> dict[str, object] | None:
    if isinstance(raw, dict):
        return {str(k): v for k, v in raw.items()}
    if isinstance(raw, list):
        out: dict[str, object] = {}
        for item in raw:
            if not isinstance(item, dict) or "template_id" not in item:
                return None
            out[str(item["template_id"])] = item
        return out
    return None


def _diff_archetype_templates(
    root: Path,
    base: str,
    head: str,
    index: _LayoutIndex,
) -> frozenset[str] | None:
    pair = _load_git_json_pair(root, base, head, "patches/archetype-templates.json")
    if pair is None:
        return None
    base_doc, head_doc = pair
    if not _non_section_keys_equal(base_doc, head_doc, frozenset({"templates"})):
        return None
    base_templates = _index_templates(base_doc.get("templates"))
    head_templates = _index_templates(head_doc.get("templates"))
    if base_templates is None or head_templates is None:
        return None
    layouts: set[str] = set()
    for tid in set(base_templates) | set(head_templates):
        if base_templates.get(tid) == head_templates.get(tid):
            continue
        scoped = _template_id_layouts(index, tid)
        if scoped is None:
            return None
        layouts.update(scoped)
    return frozenset(layouts)


_DIFF_HANDLERS: Mapping[str, _DiffHandler] = {
    "patches/rom-address-profiles.toml": _diff_address_profiles,
    "patches/runtime-bindings.toml": _diff_runtime_bindings,
    "defs/registries/vq37-native-fuel-cut.toml": _diff_vq37_fuel_cut,
    "patches/checksum-layouts.toml": _diff_checksum_layouts,
    "patches/archetype-templates.json": _diff_archetype_templates,
}


def _layouts_for_rom_path(path: str, index: _LayoutIndex) -> frozenset[str] | None:
    if _TCM_ROM_DIR_RE.match(path) is not None:
        return frozenset()
    ecm_match = _ECM_ROM_DIR_RE.match(path)
    if ecm_match is None:
        return None
    lid = index.rom_to_layout.get(ecm_match.group(1).upper())
    return frozenset({lid}) if lid is not None else None


_INTERP_MODEL_PATHS: Mapping[str, str] = {
    "patches/live_tuning/live-tuning-fused-hooks.s": "fused",
    "patches/live_tuning/live-tuning-hooks.s": "split",
}


def _layouts_for_single_path(
    path: str,
    *,
    root: Path,
    base: str,
    head: str,
    index: _LayoutIndex,
) -> frozenset[str] | None:
    if path in _LAYOUT_EXACT_PATHS:
        return _LAYOUT_EXACT_PATHS[path]
    if path in _INTERP_MODEL_PATHS:
        return _profile_field_layouts(index, "interp_model", _INTERP_MODEL_PATHS[path])
    if path.startswith("patches/launch_control/") and path.endswith(".s"):
        return _capability_layouts(index, "rolling_launch") or None
    if path.startswith("rom-images/"):
        return _layouts_for_rom_path(path, index)
    handler = _DIFF_HANDLERS.get(path)
    if handler is not None and base and head:
        return handler(root, base, head, index)
    return None


def _can_scope_path(path: str, *, has_diff: bool) -> bool:
    return (
        path in _LAYOUT_EXACT_PATHS
        or path in _INTERP_MODEL_PATHS
        or (path.startswith("patches/launch_control/") and path.endswith(".s"))
        or path.startswith("rom-images/")
        or (has_diff and path in _DIFF_HANDLERS)
    )


def resolve_firmware_layouts(
    firmware_paths: Iterable[str],
    *,
    root: Path,
    base: str = "",
    head: str = "",
) -> tuple[bool, tuple[str, ...]]:
    """Return ``(run_firmware, targeted_layouts)`` for paths that matched firmware rules.

    ``targeted_layouts == ()`` when ``run_firmware`` is ``True`` means every
    registered layout must run (``firmware_layouts=all``).
    """
    paths = list(firmware_paths)
    if not paths:
        return False, ()
    has_diff = bool(base and head)
    index = (
        None
        if any(not _can_scope_path(path, has_diff=has_diff) for path in paths)
        else _load_layout_index(root, rev=head)
    )
    if index is None or not index.registered:
        return True, ()

    affected: set[str] = set()
    for path in paths:
        scoped = _layouts_for_single_path(path, root=root, base=base, head=head, index=index)
        if scoped is None:
            return True, ()
        affected.update(scoped)

    targeted = affected & index.registered
    if not targeted:
        return False, ()
    if targeted == index.registered:
        return True, ()
    return True, tuple(sorted(targeted))
