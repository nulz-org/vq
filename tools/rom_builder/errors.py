"""Exceptions for the Layer-0 SH-2E relocatable patch engine."""

from __future__ import annotations

__all__ = [
    "ElfExtractError",
    "RelocationError",
    "RomBuilderError",
    "TemplateError",
]


class RomBuilderError(ValueError):
    """Base error for Layer-0 relocatable ROM builder operations."""


class ElfExtractError(RomBuilderError):
    """Raised when an SH-2E ELF relocatable object cannot be extracted safely."""


class RelocationError(RomBuilderError):
    """Raised when a relocation fails alignment, range, opcode, or symbol checks."""


class TemplateError(RomBuilderError):
    """Raised when an archetype template bundle or lookup is invalid."""
