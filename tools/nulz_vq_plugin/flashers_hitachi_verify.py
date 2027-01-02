"""Offline ``verify_rom_image`` preflight bridge and lazy cache for ``HitachiCanFlashProvider``.

Bundled at the root of ``nulz-plugin-vq``. Resolves ``vq_rom_builder.verify``
cleanly in zip, directory, or repository mode with zero static ``tools.*``
imports so the plugin archive remains strictly self-contained.
"""

from __future__ import annotations

import importlib
import logging
import threading
from typing import TYPE_CHECKING, Any, NoReturn

from .flashers_hitachi_support import HITACHI_CAL_START, _import_hitachi_flasher
from .rom_resolver import _import_rom_identify

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from pathlib import Path
    from types import ModuleType

    from .data_pack import VqDataPack

_LOG = logging.getLogger(__name__)
_VERIFY_MODES = frozenset({"auto", "cal_only", "full", "recovery"})


def _import_rom_verify() -> ModuleType:
    """Resolve bundled ``vq_rom_builder.verify`` cleanly in zip, dir, or repo mode."""
    pkg = __package__ if (__package__ is not None and __package__) else ""
    if pkg:
        if pkg.startswith("tools."):
            candidates: tuple[str, ...] = (
                f"{pkg}.vq_rom_builder.verify",
                "tools.rom_builder.verify",
                "vq_rom_builder.verify",
            )
        else:
            candidates = (
                f"{pkg}.vq_rom_builder.verify",
                "vq_rom_builder.verify",
                "tools.rom_builder.verify",
            )
    else:
        candidates = ("vq_rom_builder.verify", "tools.rom_builder.verify")
    for mod_name in candidates:
        try:
            return importlib.import_module(mod_name)
        except ImportError:
            continue
    raise RuntimeError(
        "vq_rom_builder.verify module is not bundled or installed; "
        "rebuild the nulz.vq plugin archive"
    )


class HitachiVerifyContext:
    """Thread-safe lazy cache of ``VqDataPack`` indices and shards for ROM preflight."""

    def __init__(self, data_pack: VqDataPack | None = None) -> None:
        self._lock = threading.RLock()
        self._data_pack: VqDataPack | None = data_pack
        self._vqbh_anchors_cache: dict[int, tuple[int, ...]] = {}
        self._patch_pack_index_loaded: bool = False
        self._patch_pack_index: dict[str, Any] | None = None
        self._supersessions_loaded: bool = False
        self._supersessions: dict[str, Any] | None = None
        self._rom_defs_index_loaded: bool = False
        self._rom_defs_index: dict[str, Any] | None = None
        self._verify_catalog_loaded: bool = False
        self._verify_catalog: Any = None
        self._shards_cache: dict[str, dict[str, Any] | None] = {}

    @property
    def data_pack(self) -> VqDataPack | None:
        with self._lock:
            return self._data_pack

    def set_data_pack(self, data_pack: VqDataPack | None) -> None:
        with self._lock:
            self._data_pack = data_pack
            self._vqbh_anchors_cache.clear()
            self._patch_pack_index_loaded = False
            self._patch_pack_index = None
            self._supersessions_loaded = False
            self._supersessions = None
            self._rom_defs_index_loaded = False
            self._rom_defs_index = None
            self._verify_catalog_loaded = False
            self._verify_catalog = None
            self._shards_cache.clear()

    def get_patch_pack_index(self) -> dict[str, Any] | None:
        with self._lock:
            if self._data_pack is None:
                return None
            if not self._patch_pack_index_loaded:
                self._patch_pack_index = self._data_pack.load_patch_pack_index()
                self._patch_pack_index_loaded = True
            return self._patch_pack_index

    def get_supersessions(self) -> dict[str, Any] | None:
        with self._lock:
            if self._data_pack is None:
                return None
            if not self._supersessions_loaded:
                self._supersessions = self._data_pack.load_supersessions()
                self._supersessions_loaded = True
            return self._supersessions

    def get_rom_defs_index(self) -> dict[str, Any] | None:
        with self._lock:
            if self._data_pack is None:
                return None
            if not self._rom_defs_index_loaded:
                self._rom_defs_index = self._data_pack.load_rom_defs_index()
                self._rom_defs_index_loaded = True
            return self._rom_defs_index

    def vqbh_anchors_for_size(self, size: int) -> tuple[int, ...]:
        with self._lock:
            if self._data_pack is None:
                return ()
            cached = self._vqbh_anchors_cache.get(size)
            if cached is None:
                cached = self._data_pack.vqbh_anchors_for_size(size) or ()
                self._vqbh_anchors_cache[size] = cached
            return cached

    def load_shard(self, layout_id: str) -> Mapping[str, Any] | None:
        with self._lock:
            if self._data_pack is None:
                return None
            if layout_id in self._shards_cache:
                return self._shards_cache[layout_id]
            index_doc = self.get_patch_pack_index()
            if index_doc is None:
                return None
            try:
                loaded = self._data_pack.load_patch_pack_shard(layout_id, index_doc=index_doc)
            except FileNotFoundError:
                loaded = None
            self._shards_cache[layout_id] = loaded
            return loaded

    def get_verify_catalog(self) -> Any:  # noqa: ANN401
        with self._lock:
            index_doc = self.get_patch_pack_index()
            if index_doc is None:
                return None
            if not self._verify_catalog_loaded:
                verify_mod: Any = _import_rom_verify()
                self._verify_catalog = verify_mod.catalog_from_patch_pack(
                    index_doc,
                    supersessions_doc=self.get_supersessions(),
                    rom_defs_index=self.get_rom_defs_index(),
                )
                self._verify_catalog_loaded = True
            return self._verify_catalog


def _filter_preflight_errors(
    report: Any,  # noqa: ANN401
    *,
    mode: str,
    allow_donor_finding: bool,
) -> list[Any]:
    is_unknown_rom = (
        report.status == "unsupported"
        and report.classification is not None
        and report.classification.reject_reason == "unknown_code_fingerprint"
    )
    blocking: list[Any] = []
    for finding in report.errors:
        code = str(finding.code)
        if code == "unknown_code_fingerprint" and is_unknown_rom:
            _LOG.debug(
                "ROM image not in VQ patch-pack catalog (%s); hardware preflight and "
                "dual-SUM16 checks apply",
                report.rom_id or "unknown",
            )
            continue
        if (
            code == "checksum_domain_invalid"
            and is_unknown_rom
            and finding.details.get("domain") == "boot_sum16"
        ):
            _LOG.warning(
                "Ignoring boot_sum16 mismatch on unregistered ROM image (%s); "
                "34 81/82 never modifies low-ROM < 0x8200",
                report.rom_id or "unknown",
            )
            continue
        if code == "synthetic_donor_prefix" and allow_donor_finding:
            continue
        if code == "reference_layout_mismatch" and mode in ("full", "auto"):
            _LOG.warning("Cross-layout full flash detected: %s", finding.message)
            continue
        blocking.append(finding)
    return blocking


def _raise_flash_safety_error(message: str, *, hf_mod: ModuleType | None = None) -> NoReturn:
    mod: Any = hf_mod if hf_mod is not None else _import_hitachi_flasher()
    raise mod.FlashSafetyViolationError(message)


def verify_hitachi_target_image(  # noqa: PLR0913
    image: bytes | bytearray,
    *,
    patch_pack: Path | str | Mapping[str, Any] | None,
    shard_loader: Callable[[str], Mapping[str, Any] | None] | None = None,
    supersessions_doc: Mapping[str, Any] | None = None,
    rom_defs_index: Mapping[str, Any] | None = None,
    catalog: Any = None,  # noqa: ANN401
    reference_image: bytes | bytearray | None = None,
    mode: str = "full",
    allow_deferred_donor_reference: bool = False,
    hf_mod: ModuleType | None = None,
) -> Any:  # noqa: ANN401
    """Run ``verify_rom_image`` preflight and raise ``FlashSafetyViolationError`` on failure."""
    if mode not in _VERIFY_MODES:
        raise ValueError(f"unsupported flash verify mode {mode!r}")
    if patch_pack is None:
        return None

    raw = bytes(image)
    ref_bytes = bytes(reference_image) if reference_image is not None else None
    verify_mod: Any = _import_rom_verify()
    ident_mod: Any = _import_rom_identify()
    donor_target = bool(ident_mod.is_synthetic_donor_prefix(raw))
    unqualified_1ux0e = bool(ident_mod.is_unqualified_1ux0e_image(raw))
    ref_is_donor = bool(ref_bytes is not None and ident_mod.is_synthetic_donor_prefix(ref_bytes))
    donor_deferred = (
        donor_target
        and not unqualified_1ux0e
        and mode != "recovery"
        and ref_bytes is None
        and allow_deferred_donor_reference
    )

    candidate = raw
    if (
        ref_bytes is not None
        and donor_target
        and not unqualified_1ux0e
        and mode != "recovery"
        and not ref_is_donor
        and len(ref_bytes) == len(raw)
    ):
        if not ident_mod.has_valid_boot_header_flags(raw):
            _raise_flash_safety_error(
                "ROM verification failed (invalid_boot_header_flags): "
                "low-ROM boot header flags at 0x8000/0x8080 are invalid",
                hf_mod=hf_mod,
            )
        candidate = ref_bytes[:HITACHI_CAL_START] + raw[HITACHI_CAL_START:]

    verify_mode = "full" if mode == "recovery" else mode
    verify_ref = None if mode == "recovery" else ref_bytes
    try:
        report = verify_mod.verify_rom_image(
            candidate,
            patch_pack=patch_pack,
            reference_image=verify_ref,
            mode=verify_mode,
            shard_loader=shard_loader,
            supersessions_doc=supersessions_doc,
            rom_defs_index=rom_defs_index,
            catalog=catalog,
        )
    except Exception as exc:  # noqa: BLE001
        _raise_flash_safety_error(f"ROM verification failed: {exc}", hf_mod=hf_mod)

    blocking = _filter_preflight_errors(
        report,
        mode=mode,
        allow_donor_finding=donor_deferred,
    )
    if blocking:
        detail = "; ".join(f"[{f.code}] {f.message}" for f in blocking)
        _raise_flash_safety_error(
            f"ROM verification failed ({report.summary()}): {detail}",
            hf_mod=hf_mod,
        )
    return report


def make_hitachi_target_validator(  # noqa: PLR0913
    *,
    verify_ctx: HitachiVerifyContext | None = None,
    patch_pack: Path | str | Mapping[str, Any] | None = None,
    supersessions_doc: Mapping[str, Any] | None = None,
    rom_defs_index: Mapping[str, Any] | None = None,
    reference_image: bytes | bytearray | None = None,
    mode: str = "full",
    allow_deferred_donor_reference: bool = False,
) -> Callable[[bytes], None] | None:
    """Build a memoized ``ChecksumValidator`` backed by ``verify_rom_image``."""
    if patch_pack is None and (verify_ctx is None or verify_ctx.get_patch_pack_index() is None):
        return None
    ref_bytes = bytes(reference_image) if reference_image is not None else None
    verified_raw: list[bytes | None] = [None]

    def _validate(raw: bytes) -> None:
        if verified_raw[0] == raw:
            return
        if patch_pack is not None:
            verify_hitachi_target_image(
                raw,
                patch_pack=patch_pack,
                supersessions_doc=supersessions_doc,
                rom_defs_index=rom_defs_index,
                reference_image=ref_bytes,
                mode=mode,
                allow_deferred_donor_reference=allow_deferred_donor_reference,
            )
        elif verify_ctx is not None:
            index_doc = verify_ctx.get_patch_pack_index()
            verify_hitachi_target_image(
                raw,
                patch_pack=index_doc,
                shard_loader=verify_ctx.load_shard,
                supersessions_doc=verify_ctx.get_supersessions(),
                rom_defs_index=verify_ctx.get_rom_defs_index(),
                catalog=verify_ctx.get_verify_catalog(),
                reference_image=ref_bytes,
                mode=mode,
                allow_deferred_donor_reference=allow_deferred_donor_reference,
            )
        verified_raw[0] = raw

    return _validate


__all__ = [
    "HitachiVerifyContext",
    "make_hitachi_target_validator",
    "verify_hitachi_target_image",
]
