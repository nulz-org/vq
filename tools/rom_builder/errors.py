"""Exceptions for the Layer-0 SH-2E relocatable patch engine."""

from __future__ import annotations

__all__ = [
    "AllocationError",
    "BuildPlanError",
    "ElfExtractError",
    "FeatureGraphError",
    "IdentifyError",
    "MailboxAllocationError",
    "NonErasedFlashError",
    "RelocationError",
    "RollbackError",
    "RomBuilderError",
    "TemplateError",
]


class RomBuilderError(ValueError):
    """Base error for Layer-0 relocatable ROM builder operations."""


class AllocationError(RomBuilderError):
    """Raised when N-window Flash/RAM validation or atomic group packing fails."""


class NonErasedFlashError(AllocationError):
    """Raised when a target Flash placement overlaps non-0xFF bytes."""


class BuildPlanError(RomBuilderError):
    """Raised when a Layer-0 ROM build plan or execution cannot satisfy invariants."""


class ElfExtractError(RomBuilderError):
    """Raised when an SH-2E ELF relocatable object cannot be extracted safely."""


class FeatureGraphError(RomBuilderError):
    """Raised when feature selection, dependencies, or hook chaining fails validation."""


class IdentifyError(RomBuilderError):
    """Raised when a ROM identification catalog or fingerprint specification is invalid."""


class MailboxAllocationError(RomBuilderError):
    """Raised when HCAN1 mailbox scanning or TX/RX allocation cannot proceed safely."""


class RelocationError(RomBuilderError):
    """Raised when a relocation fails alignment, range, opcode, or symbol checks."""


class RollbackError(RomBuilderError):
    """Raised when VQ build-header rollback cannot prove clean restoration to stock."""


class TemplateError(RomBuilderError):
    """Raised when an archetype template bundle or lookup is invalid."""
