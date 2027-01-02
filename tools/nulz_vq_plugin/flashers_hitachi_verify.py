"""Offline ``verify_rom_image`` preflight bridge and lazy cache for ``HitachiCanFlashProvider``.

Bundled at the root of ``nulz-plugin-vq``. Resolves ``vq_rom_builder.verify``
cleanly in zip, directory, or repository mode with zero static ``tools.*``
imports so the plugin archive remains strictly self-contained.
"""

from __future__ import annotations

import contextlib
import importlib
import json
import logging
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

from .data_pack_patch import load_patch_pack_index_from_disk_or_zip
from .flashers_hitachi_support import HITACHI_CAL_START, _import_hitachi_flasher
from .rom_resolver import _import_rom_identify

if TYPE_CHECKING:
    from collections.abc import Callable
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
    spliced_donor: bool,
) -> list[Any]:
    is_unknown_rom = (
        report.status == "unsupported"
        and report.classification is not None
        and report.classification.reject_reason == "unknown_code_fingerprint"
    )
    blocking: list[Any] = []
    for finding in report.errors:
        code = str(finding.code)
        if code == "unknown_code_fingerprint" and is_unknown_rom and not spliced_donor:
            _LOG.debug(
                "ROM image not in VQ patch-pack catalog (%s); hardware preflight and "
                "dual-SUM16 checks apply",
                report.rom_id or "unknown",
            )
            continue
        if (
            code == "checksum_domain_invalid"
            and is_unknown_rom
            and not spliced_donor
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
        if code == "reference_layout_mismatch" and mode in ("full", "auto") and not spliced_donor:
            _LOG.warning("Cross-layout full flash detected: %s", finding.message)
            continue
        blocking.append(finding)
    return blocking


def _raise_flash_safety_error(message: str, *, hf_mod: ModuleType | None = None) -> NoReturn:
    mod: Any = hf_mod if hf_mod is not None else _import_hitachi_flasher()
    raise mod.FlashSafetyViolationError(message)


def _resolve_donor_check_catalog(
    patch_pack: Path | str | Mapping[str, Any],
    *,
    catalog: Any,  # noqa: ANN401
    supersessions_doc: Mapping[str, Any] | None,
    rom_defs_index: Mapping[str, Any] | None,
    verify_mod: Any,  # noqa: ANN401
) -> Any:  # noqa: ANN401
    if catalog is not None:
        return catalog
    if isinstance(patch_pack, Mapping):
        return verify_mod.catalog_from_patch_pack(
            patch_pack,
            supersessions_doc=supersessions_doc,
            rom_defs_index=rom_defs_index,
        )
    target = Path(patch_pack)
    idx_doc = load_patch_pack_index_from_disk_or_zip(
        disk_path=target,
        zip_archive=None,
        zip_index_member="",
        zip_member="",
    )
    if idx_doc is None:
        return None
    sup = supersessions_doc
    if sup is None:
        base_dir = target if target.is_dir() else target.parent
        sup_path = base_dir.parent / "rom-defs" / "supersessions.romdef.json"
        if not sup_path.is_symlink() and sup_path.is_file():
            with contextlib.suppress(OSError, UnicodeDecodeError, json.JSONDecodeError):
                parsed = json.loads(sup_path.read_text(encoding="utf-8"))
                if isinstance(parsed, Mapping):
                    sup = parsed
    return verify_mod.catalog_from_patch_pack(
        idx_doc,
        supersessions_doc=sup,
        rom_defs_index=rom_defs_index,
    )


def _infer_donor_target_layout(
    raw: bytes,
    eff_cat: Any,  # noqa: ANN401
    ident_mod: Any,  # noqa: ANN401
) -> tuple[str | None, str | None]:
    raw_eid = ident_mod.extract_embedded_rom_id(raw)
    target_eid: str | None = str(raw_eid) if isinstance(raw_eid, str) and raw_eid else None
    target_lid = eff_cat.rom_to_code_layout.get(target_eid) if target_eid is not None else None
    if target_lid is not None:
        return target_eid, str(target_lid)
    anchors = {
        lay.header_anchor_addr
        for lay in eff_cat.code_layouts.values()
        if lay.flash_size == len(raw) and lay.header_anchor_addr is not None
    }
    for anc in sorted(a for a in anchors if 0 <= a <= len(raw) - 4):
        if raw[anc : anc + 4] != ident_mod.VQ_BUILD_HEADER_MAGIC:
            continue
        with contextlib.suppress(Exception):
            parsed = ident_mod.parse_vq_build_header(raw, anc)
            if isinstance(parsed, Mapping) and parsed.get("code_layout_id"):
                return target_eid, str(parsed["code_layout_id"])
    return target_eid, None


def _check_donor_splice_layout_compat(  # noqa: PLR0913
    raw: bytes,
    ref_bytes: bytes,
    *,
    patch_pack: Path | str | Mapping[str, Any],
    supersessions_doc: Mapping[str, Any] | None,
    rom_defs_index: Mapping[str, Any] | None,
    catalog: Any,  # noqa: ANN401
    ident_mod: Any,  # noqa: ANN401
    verify_mod: Any,  # noqa: ANN401
    hf_mod: ModuleType | None,
) -> None:
    try:
        eff_cat = _resolve_donor_check_catalog(
            patch_pack,
            catalog=catalog,
            supersessions_doc=supersessions_doc,
            rom_defs_index=rom_defs_index,
            verify_mod=verify_mod,
        )
    except Exception as exc:  # noqa: BLE001
        _raise_flash_safety_error(f"ROM verification failed: {exc}", hf_mod=hf_mod)
    if eff_cat is None:
        return
    ref_cls = ident_mod.classify_rom_image(ref_bytes, eff_cat)
    target_eid, target_lid = _infer_donor_target_layout(raw, eff_cat, ident_mod)
    if ref_cls.code_layout_id and bool(target_lid) and target_lid != ref_cls.code_layout_id:
        _raise_flash_safety_error(
            "ROM verification failed ([reference_layout_mismatch]): "
            f"synthetic donor-prefix target {target_eid or 'unknown'!r} "
            f"(layout {target_lid!r}) does not match reference layout "
            f"{ref_cls.code_layout_id!r}; cross-layout flashing of synthetic donor "
            "(.dat) images is forbidden",
            hf_mod=hf_mod,
        )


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
    spliced_donor = False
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
        _check_donor_splice_layout_compat(
            raw,
            ref_bytes,
            patch_pack=patch_pack,
            supersessions_doc=supersessions_doc,
            rom_defs_index=rom_defs_index,
            catalog=catalog,
            ident_mod=ident_mod,
            verify_mod=verify_mod,
            hf_mod=hf_mod,
        )
        candidate = ref_bytes[:HITACHI_CAL_START] + raw[HITACHI_CAL_START:]
        spliced_donor = True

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
        spliced_donor=spliced_donor,
    )
    if blocking:
        parts = [f"[{f.code}] {f.message}" for f in blocking]
        if (
            spliced_donor
            and report.status == "unsupported"
            and report.classification is not None
            and report.classification.reject_reason == "unknown_code_fingerprint"
            and not any(str(f.code) == "reference_layout_mismatch" for f in blocking)
        ):
            parts.insert(
                0,
                "[reference_layout_mismatch] spliced synthetic donor-prefix image could not "
                "be classified against the reference low-ROM layout",
            )
        detail = "; ".join(parts)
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
