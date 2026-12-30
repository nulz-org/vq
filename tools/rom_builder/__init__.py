"""Layer-0 stdlib-only SH-2E relocatable patch engine.

Runtime relocation core bundled into ``nulz-plugin-vq`` as ``vq_rom_builder/``.
Contains zero runtime imports from ``romcore``, ``patches``, ``kb``, or ``tools``.
Build-time ELF extraction (``elf_parser``) and relocatable assembly preparation
(``asm_prep``) live alongside as unbundled submodules.
"""

from __future__ import annotations

from .errors import (
    ElfExtractError,
    RelocationError,
    RomBuilderError,
    TemplateError,
)
from .relocator import (
    MAX_TEMPLATE_BUNDLE_BYTES,
    TEMPLATE_BUNDLE_SCHEMA_VERSION,
    Relocation,
    RelocationKind,
    TemplateBundle,
    UnitTemplate,
    bundle_from_dict,
    bundle_to_dict,
    dumps_bundle,
    load_bundle,
    loads_bundle,
    relocate_template,
    save_bundle,
)

__all__ = [
    "MAX_TEMPLATE_BUNDLE_BYTES",
    "TEMPLATE_BUNDLE_SCHEMA_VERSION",
    "ElfExtractError",
    "Relocation",
    "RelocationError",
    "RelocationKind",
    "RomBuilderError",
    "TemplateBundle",
    "TemplateError",
    "UnitTemplate",
    "bundle_from_dict",
    "bundle_to_dict",
    "dumps_bundle",
    "load_bundle",
    "loads_bundle",
    "relocate_template",
    "save_bundle",
]
