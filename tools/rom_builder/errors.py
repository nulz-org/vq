"""Exceptions for the Layer-0 SH-2E relocatable patch engine."""

from __future__ import annotations

__all__ = [
    "ElfExtractError",
    "IdentifyError",
    "MailboxAllocationError",
    "RelocationError",
    "RomBuilderError",
    "TemplateError",
]


class RomBuilderError(ValueError):
    """Base error for Layer-0 relocatable ROM builder operations."""


class ElfExtractError(RomBuilderError):
    """Raised when an SH-2E ELF relocatable object cannot be extracted safely."""


class IdentifyError(RomBuilderError):
    """Raised when a ROM identification catalog or fingerprint specification is invalid."""


class MailboxAllocationError(RomBuilderError):
    """Raised when HCAN1 mailbox scanning or TX/RX allocation cannot proceed safely."""


class RelocationError(RomBuilderError):
    """Raised when a relocation fails alignment, range, opcode, or symbol checks."""


class TemplateError(RomBuilderError):
    """Raised when an archetype template bundle or lookup is invalid."""
