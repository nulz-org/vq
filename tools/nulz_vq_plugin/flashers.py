"""Hitachi SH7058/SH7059 Native CAN and Nissan RE5R05A MPC555 TCM FlashProviders.

Built purely against ``nulz_studio_sdk`` and the bundled ``hitachi_flasher`` package
with zero dependencies on repository-internal dashboard modules.
"""

from __future__ import annotations

import hashlib
import threading
import time
import weakref
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import (
    FlashCapabilities,
    FlashEcuIdentity,
    FlashResult,
    FlashWriteConstraints,
    IsoTpRequestClient,
    ProtocolError,
    RomImageResolution,
    TransportConfig,
    TransportConnection,
)

from .flashers_hitachi_constraints import (
    build_hitachi_flash_identity,
    evaluate_hitachi_write_constraints,
    legacy_cal_patch_windows_for_images,
    legacy_code_probe_addrs_for_image,
    validate_hitachi_write_blocks,
)
from .flashers_hitachi_support import (
    _AUTO_BLOCK_SIZE,
    _AUTO_CAL_BLOCK_INDICES,
    _EXPLICIT_CAL_BLOCK_INDICES,
    HITACHI_CAL_START,
    HITACHI_CAN_PROVIDER_ID,
    HITACHI_CODE_START,
    HITACHI_ECU_PART_PREFIXES,
    HITACHI_EEP_SIZE,
    SH705X_BLOCK_SIZE,
    SH7058_ERASE_BLOCKS,
    SH7058_ROM_SIZE,
    SH7059_ERASE_BLOCKS,
    SH7059_ROM_SIZE,
    HitachiCanPluginConfig,
    HitachiWritePlan,
    _flash_error_result,
    _HitachiEepromChecksumMixin,
    _import_hitachi_flasher,
    _NulzFlasherBridgeHandler,
    _NulzIsoTpAdapter,
    _wrap_voltage_reader,
    ensure_hitachi_flasher_log_bridge,
    validate_sm2_hardware_isotp,
)
from .flashers_tcm import (
    _AT_IK2_TIMING_SET_PDU,
    MPC555_APP_START,
    MPC555_BAUD_IDS,
    MPC555_BAUD_SELECTORS,
    MPC555_BLOCK_DESCRIPTOR_OFFSETS,
    MPC555_BLOCK_SIZE,
    MPC555_BOOT_SIZE,
    MPC555_CAL_START,
    MPC555_DEFAULT_READ_CHUNK,
    MPC555_ERASE_BLOCKS,
    MPC555_MAX_READ_CHUNK,
    MPC555_READ_BAUD_OPTIONS,
    MPC555_ROM_SIZE,
    NISSAN_TCM_MPC555_PROVIDER_ID,
    NissanTcmFlashProvider,
    NissanTcmMpc555Config,
    _extract_ascii_tag,
    _parse_sid1a_text,
    _read_mpc555_chunk,
    crc16_xmodem,
    verify_mpc555_image_checksums,
)
from .kwp2000_kline import (
    KWP_BAUD_CUSTOM_24BIT_ID,
    KWP_INIT_BAUDRATE,
    KWP_NRC_RESPONSE_PENDING,
    KWP_SESSION_DEFAULT,
    KWP_SESSION_PROGRAMMING,
    KWP_SID_ACCESS_TIMING,
    KWP_SID_ECU_RESET,
    KWP_SID_NEGATIVE_RESPONSE,
    KWP_SID_READ_ECU_ID,
    KWP_SID_READ_MEM_BY_ADDR,
    KWP_SID_REQUEST_DOWNLOAD,
    KWP_SID_REQUEST_ROUTINE_RESULTS,
    KWP_SID_REQUEST_TRANSFER_EXIT,
    KWP_SID_SECURITY_ACCESS,
    KWP_SID_START_COMM,
    KWP_SID_START_ROUTINE_BY_LOCAL_ID,
    KWP_SID_START_SESSION,
    KWP_SID_STOP_COMM,
    KWP_SID_TESTER_PRESENT,
    KWP_SID_TRANSFER_DATA,
    KWP_TCM_TARGET_ADDR,
    KWP_TESTER_SOURCE_ADDR,
    Kwp2000KlineClient,
    KwpFrame,
    _decode_kwp2000_frame,
    _encode_kwp2000_frame,
    _kwp_checksum,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Iterable
    from types import ModuleType

    from .data_pack import VqDataPack


class HitachiCanFlashProvider(_HitachiEepromChecksumMixin):
    """``FlashProvider`` wrapping ``hitachi_flasher`` for SH7058/SH7059 CAN ECUs."""

    provider_id = HITACHI_CAN_PROVIDER_ID
    display_name = "Hitachi SH7058/SH7059 Native CAN Flasher"
    supported_ecus = (
        "Hitachi SH7058 CAN (1 MB)",
        "Hitachi SH7059 CAN (1.5 MB)",
    )

    def __init__(
        self,
        config: HitachiCanPluginConfig | None = None,
        *,
        data_pack: VqDataPack | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._lock = threading.RLock()
        self.config = config if config is not None else HitachiCanPluginConfig()
        self._data_pack: VqDataPack | None = data_pack
        self._vqbh_anchors_cache: dict[int, tuple[int, ...]] = {}
        self._patch_pack_index_loaded: bool = False
        self._patch_pack_index: dict[str, Any] | None = None
        self._clock = clock
        self._sleep = sleep
        self._last_read: tuple[weakref.ReferenceType[Any], bytes] | None = None
        self._primed_baseline: tuple[weakref.ReferenceType[Any], bytes] | None = None
        self._active_flasher: Any = None
        self._last_battery_voltage: float | None = None
        self._last_raw_identity: Any = None
        self._last_ecu_identity: FlashEcuIdentity | None = None
        self._ignored_raw_identity: Any = None

    def set_data_pack(self, data_pack: VqDataPack) -> None:
        with self._lock:
            self._data_pack = data_pack
            self._vqbh_anchors_cache.clear()
            self._patch_pack_index_loaded = False
            self._patch_pack_index = None

    def _get_patch_pack_index(self) -> dict[str, Any] | None:
        with self._lock:
            if self._data_pack is None:
                return None
            if not self._patch_pack_index_loaded:
                self._patch_pack_index = self._data_pack.load_patch_pack_index()
                self._patch_pack_index_loaded = True
            return self._patch_pack_index

    def _vqbh_anchors_for_image(self, image: bytes | bytearray) -> tuple[int, ...]:
        size = len(image)
        with self._lock:
            if self._data_pack is None:
                return ()
            cached = self._vqbh_anchors_cache.get(size)
            if cached is None:
                cached = self._data_pack.vqbh_anchors_for_size(size) or ()
                self._vqbh_anchors_cache[size] = cached
            return cached

    def _legacy_probe_addrs_for_image(self, image: bytes | bytearray) -> tuple[int, ...]:
        return legacy_code_probe_addrs_for_image(
            image, patch_pack_index=self._get_patch_pack_index()
        )

    def prepare_write_plan(
        self,
        image: bytes | bytearray,
        *,
        reference_image: bytes | bytearray | None = None,
    ) -> HitachiWritePlan:
        """Resolve VQBH anchors, legacy code probes, and cal patch windows for ``image``."""
        return HitachiWritePlan(
            vqbh_anchors=self._vqbh_anchors_for_image(image),
            legacy_probe_addrs=self._legacy_probe_addrs_for_image(image),
            patch_windows=legacy_cal_patch_windows_for_images(
                image, reference_image, patch_pack_index=self._get_patch_pack_index()
            ),
        )

    def evaluate_write_constraints(
        self,
        image: bytes,
        *,
        reference_image: bytes | None = None,
        resolution: RomImageResolution | None = None,
        rom_definition: Any = None,  # noqa: ANN401
    ) -> FlashWriteConstraints:
        """Evaluate fail-closed write constraints for target and optional ECU reference."""
        return evaluate_hitachi_write_constraints(
            bytes(image),
            reference_image=bytes(reference_image) if reference_image is not None else None,
            resolution=resolution,
            rom_definition=rom_definition,
            vqbh_anchors=self._vqbh_anchors_for_image(image),
            patch_pack_index=self._get_patch_pack_index(),
            hf_mod=_import_hitachi_flasher(),
        )

    @property
    def last_battery_voltage(self) -> float | None:
        """Return the most recent ECU/adapter battery voltage observed by this provider."""
        active = self._active_flasher
        if active is not None:
            v = getattr(active, "last_battery_voltage_v", None)
            if isinstance(v, (int, float)):
                self._last_battery_voltage = float(v)
        return self._last_battery_voltage

    def _to_flash_identity(self, ident: object) -> FlashEcuIdentity:
        return build_hitachi_flash_identity(ident, mcu_mode=self._mcu_mode())

    def _sync_last_identity(
        self, flasher: object, *, ignored_raw: object = None
    ) -> FlashEcuIdentity | None:
        raw = getattr(flasher, "last_identity", None)
        if raw is not None and raw is not ignored_raw and raw is not self._last_raw_identity:
            self._last_raw_identity = raw
            self._last_ecu_identity = self._to_flash_identity(raw)
        return self._last_ecu_identity

    @property
    def last_ecu_identity(self) -> FlashEcuIdentity | None:
        """Return the most recent ECU identity observed by this provider without bus I/O."""
        active = self._active_flasher
        if active is not None:
            return self._sync_last_identity(active, ignored_raw=self._ignored_raw_identity)
        return self._last_ecu_identity

    def _mcu_mode(self) -> str:
        val = self.config.mcu.strip().upper()
        if val in ("SH7058", "SH7059"):
            return val
        return "AUTO"

    def capabilities(self) -> FlashCapabilities:
        mode = self._mcu_mode()
        if mode == "SH7058":
            erase_blocks, expected_sizes, block_size = (
                SH7058_ERASE_BLOCKS,
                (SH7058_ROM_SIZE,),
                SH705X_BLOCK_SIZE,
            )
        elif mode == "SH7059":
            erase_blocks, expected_sizes, block_size = (
                SH7059_ERASE_BLOCKS,
                (SH7059_ROM_SIZE,),
                SH705X_BLOCK_SIZE,
            )
        else:
            erase_blocks, expected_sizes, block_size = (
                (),
                (SH7058_ROM_SIZE, SH7059_ROM_SIZE),
                _AUTO_BLOCK_SIZE,
            )
        return FlashCapabilities(
            supports_read=True,
            supports_verify=True,
            supports_write=True,
            supports_block_write=True,
            supports_recovery=True,
            write_hardware_qualified=bool(self.config.hardware_qualified),
            read_only_default=False,
            supported_transports=("python-can", "gs_usb", "sm2", "j2534"),
            expected_rom_sizes=expected_sizes,
            block_size=block_size,
            erase_blocks=erase_blocks,
            protected_prefix_bytes=HITACHI_CAL_START,
            protected_region_label="Hitachi SH7058/SH7059 Bootloader (0x0000..0x81FF)",
            cal_region_range=(HITACHI_CAL_START, HITACHI_CODE_START),
            ecu_part_prefixes=HITACHI_ECU_PART_PREFIXES,
            self_verifying_write=True,
            supports_eeprom=True,
            eeprom_size=HITACHI_EEP_SIZE,
            eeprom_description="4 KB ST M95320 Serial EEPROM (10 FA RAM-kernel)",
            supports_reboot=True,
            notes=(
                "Native Hitachi CAN protocol (10 FA fast RAM-kernel ROM/EEPROM read + "
                "10 FB / 0x23 fallback, 10 85 / 34 81-82 write & low-ROM recovery)."
                if self.config.hardware_qualified
                else (
                    "Native Hitachi CAN protocol (read-only by default; "
                    "hardware qualification required for live write)."
                )
            ),
        )

    def _flasher_config(self, hf: ModuleType) -> object:
        hf_mod: Any = hf
        return (
            self.config.flasher
            if self.config.flasher is not None
            else hf_mod.HitachiFlasherConfig()
        )

    def _build_flasher(
        self, connection: object, hf: ModuleType, *, operation: str | None = None
    ) -> object:
        hf_mod: Any = hf
        if isinstance(connection, hf_mod.HitachiCanFlasher):
            return connection
        validate_sm2_hardware_isotp(connection, operation=operation)
        voltage_reader: Callable[[], float | None] | None = None
        if isinstance(connection, hf_mod.PduTransport):
            transport = connection
        elif isinstance(connection, IsoTpRequestClient):
            transport = _NulzIsoTpAdapter(connection, hf)
            voltage_reader = _wrap_voltage_reader(
                getattr(getattr(connection, "connection", None), "read_battery_voltage", None)
            )
        elif isinstance(connection, TransportConnection):
            client = IsoTpRequestClient(
                connection,
                tx_id=int(self.config.tx_id),
                rx_id=int(self.config.rx_id),
                clock=self._clock,
                sleep=self._sleep,
            )
            transport = _NulzIsoTpAdapter(client, hf)
            voltage_reader = _wrap_voltage_reader(getattr(connection, "read_battery_voltage", None))
        elif isinstance(connection, hf_mod.RawCanBus):
            transport = hf_mod.IsoTpTransport(
                connection,
                tx_id=int(self.config.tx_id),
                rx_id=int(self.config.rx_id),
                clock=self._clock,
                sleep=self._sleep,
            )
        else:
            raise ProtocolError(
                f"Hitachi CAN flasher requires TransportConnection, IsoTpRequestClient, "
                f"PduTransport, or RawCanBus, got {type(connection).__name__}"
            )
        return hf_mod.HitachiCanFlasher(
            transport,
            config=self._flasher_config(hf),
            clock=self._clock,
            sleep=self._sleep,
            voltage_reader=voltage_reader,
        )

    @contextmanager
    def _open_flasher(
        self, connection: object, *, operation: str | None = None
    ) -> Generator[tuple[Any, Any], None, None]:
        ensure_hitachi_flasher_log_bridge()
        hf = _import_hitachi_flasher()
        hf_mod: Any = hf
        flasher = self._build_flasher(connection, hf, operation=operation)
        prior_flasher_ident = getattr(flasher, "last_identity", None)
        self._active_flasher = flasher
        self._ignored_raw_identity = prior_flasher_ident
        try:
            yield flasher, hf_mod
        finally:
            v = getattr(flasher, "last_battery_voltage_v", None)
            if isinstance(v, (int, float)):
                self._last_battery_voltage = float(v)
            self._sync_last_identity(flasher, ignored_raw=prior_flasher_ident)
            self._active_flasher = None
            self._ignored_raw_identity = None

    open_flasher = _open_flasher

    @staticmethod
    def _wrap_progress(
        on_progress: Callable[[int, int], None] | None,
        *,
        skip_erase_polls: bool = False,
    ) -> Callable[[int, int, str], None] | None:
        if on_progress is None:
            return None

        def _cb(done: int, total: int, _msg: str) -> None:
            if skip_erase_polls and done == 0 and total <= 1:
                return
            on_progress(done, total)

        return _cb

    @staticmethod
    def _compose_progress_cb(
        on_progress: Callable[[int, int], None] | None,
        on_status: Callable[[int, int, str], None] | None,
    ) -> Callable[[int, int, str], None] | None:
        if on_progress is None and on_status is None:
            return None

        def _cb(done: int, total: int, msg: str) -> None:
            if on_status is not None:
                on_status(done, total, msg)
            if on_progress is not None:
                on_progress(done, total)

        return _cb

    def identify_ecu(self, connection: object) -> FlashEcuIdentity:
        with self._open_flasher(connection, operation="identify") as (flasher, _hf):
            ident = flasher.identify()
        if ident is self._last_raw_identity and self._last_ecu_identity is not None:
            return self._last_ecu_identity
        result = self._to_flash_identity(ident)
        self._last_raw_identity = ident
        self._last_ecu_identity = result
        return result

    def preferred_transport_config(self, transport_id: str, channel: str) -> TransportConfig | None:
        tid = transport_id.strip().lower()
        ch = channel.strip()
        if tid == "sm2":
            return TransportConfig(
                provider_id="sm2",
                channel=ch,
                interface="iso15765",
                protocol="iso15765",
                bitrate=500_000,
                listen_only=False,
                options={
                    "isotp_tx_id": int(self.config.tx_id),
                    "isotp_rx_id": int(self.config.rx_id),
                },
            )
        return None

    def _set_last_read(self, connection: object, data: bytes | None) -> None:
        if data is None:
            self._last_read = None
            return
        try:
            self._last_read = (weakref.ref(connection), bytes(data))
        except TypeError:
            self._last_read = None

    @staticmethod
    def _matching_cached(
        slot: tuple[weakref.ReferenceType[Any], bytes] | None,
        connection: object,
        image_len: int,
    ) -> bytes | None:
        if slot is None:
            return None
        conn_ref, data = slot
        if conn_ref() is connection and len(data) == image_len:
            return data
        return None

    def read_rom(
        self,
        connection: object,
        *,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> bytes:
        with self._open_flasher(connection, operation="read") as (flasher, _hf):
            data = bytes(flasher.read_rom(on_progress=self._wrap_progress(on_progress)))
        self._set_last_read(connection, data)
        self._primed_baseline = None
        return data

    def _matching_reference(self, connection: object, image_len: int) -> bytes | None:
        return self._matching_cached(self._last_read, connection, image_len)

    def _matching_primed_baseline(self, connection: object, image_len: int) -> bytes | None:
        return self._matching_cached(self._primed_baseline, connection, image_len)

    def prime_reference(self, connection: object, reference_image: bytes | bytearray) -> None:
        try:
            self._primed_baseline = (weakref.ref(connection), bytes(reference_image))
        except TypeError:
            self._primed_baseline = None

    @staticmethod
    def _extract_live_key32(rep: object, flasher: object) -> int | None:
        post_ident = getattr(rep, "post_reset_identity", None)
        if post_ident is not None:
            key32 = getattr(post_ident, "key32_5fe0", None)
            if isinstance(key32, int):
                return key32
        last_ident = getattr(flasher, "last_identity", None)
        if last_ident is not None:
            key32 = getattr(last_ident, "key32_5fe0", None)
            if isinstance(key32, int):
                return key32
        return None

    @staticmethod
    def _effective_post_write_reference(
        image: bytes,
        *,
        ref: bytes | None,
        live_key32: int | None,
        hf_mod: ModuleType,
        wrote_full: bool,
    ) -> bytes | None:
        if len(image) <= HITACHI_CAL_START:
            return None
        extract_fn = hf_mod.extract_rom_security_params
        img_key32 = extract_fn(image)[0]
        if ref is not None and len(ref) == len(image):
            ref_key32 = extract_fn(ref)[0]
            if live_key32 is None or ref_key32 == live_key32:
                return ref[:HITACHI_CAL_START] + image[HITACHI_CAL_START:]
            return None
        if not wrote_full:
            return None
        if live_key32 is not None and live_key32 != img_key32:
            return None
        return image

    def verify_rom(
        self,
        connection: object,
        image: bytes,
        *,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> FlashResult:
        if not image:
            return FlashResult(ok=False, detail="Hitachi CAN ROM verify rejected: image is empty.")
        img = bytes(image)
        ecu_bytes = self.read_rom(connection, on_progress=on_progress)
        ecu_sha = hashlib.sha256(ecu_bytes).hexdigest()
        img_sha = hashlib.sha256(img).hexdigest()
        if ecu_bytes == img:
            return FlashResult(
                ok=True,
                bytes_transferred=len(ecu_bytes),
                sha256=ecu_sha,
                detail=f"Hitachi CAN ROM verified (SHA-256: {ecu_sha[:12]}).",
            )
        if (
            len(ecu_bytes) == len(img)
            and len(img) > HITACHI_CAL_START
            and ecu_bytes[HITACHI_CAL_START:] == img[HITACHI_CAL_START:]
        ):
            writable_sha = hashlib.sha256(ecu_bytes[HITACHI_CAL_START:]).hexdigest()
            return FlashResult(
                ok=True,
                bytes_transferred=len(ecu_bytes),
                sha256=ecu_sha,
                detail=(
                    f"Hitachi CAN writable flash [0x{HITACHI_CAL_START:X}..end] verified "
                    f"(SHA-256: {writable_sha[:12]}; immutable low-ROM "
                    f"< 0x{HITACHI_CAL_START:X} differs)."
                ),
            )
        return FlashResult(
            ok=False,
            bytes_transferred=len(ecu_bytes),
            sha256=ecu_sha,
            detail=f"Hitachi CAN ROM mismatch: ecu={ecu_sha[:12]} image={img_sha[:12]}",
        )

    def write_rom(  # noqa: PLR0913
        self,
        connection: object,
        image: bytes,
        *,
        confirmed: bool = False,
        on_progress: Callable[[int, int], None] | None = None,
        auto_cal_only: bool = False,
        baseline_image: bytes | bytearray | None = None,
        rom_checksum_layout: object = None,
    ) -> FlashResult:
        if not confirmed:
            return FlashResult(
                ok=False,
                detail="Hitachi CAN write rejected: confirmed=True required.",
                ecu_modified=False,
            )
        verified_read = self._matching_reference(connection, len(image))
        primed_ref = self._matching_primed_baseline(connection, len(image))
        use_primed_probe = bool(auto_cal_only) and (
            baseline_image is not None or primed_ref is not None
        )
        eff_ref = None if use_primed_probe else verified_read
        eff_baseline = baseline_image if baseline_image is not None else primed_ref
        plan = self.prepare_write_plan(image, reference_image=eff_ref or eff_baseline)
        next_ref: bytes | None = None
        try:
            with self._open_flasher(connection, operation="write") as (flasher, hf_mod):
                rep = flasher.write_rom(
                    image,
                    reference_image=eff_ref,
                    auto_cal_only=bool(auto_cal_only),
                    baseline_image=eff_baseline,
                    rom_checksum_layout=rom_checksum_layout,
                    patch_windows=plan.patch_windows or None,
                    vqbh_anchors=plan.vqbh_anchors,
                    legacy_probe_addrs=plan.legacy_probe_addrs,
                    on_progress=self._wrap_progress(on_progress, skip_erase_polls=True),
                )
                if rep.ok:
                    next_ref = self._effective_post_write_reference(
                        bytes(image),
                        ref=eff_ref,
                        live_key32=self._extract_live_key32(rep, flasher),
                        hf_mod=hf_mod,
                        wrote_full=rep.mode != "cal_only",
                    )
            return FlashResult(
                ok=rep.ok,
                bytes_transferred=rep.bytes_written,
                sha256=rep.sha256,
                detail=rep.detail,
                ecu_modified=rep.bytes_written > 0,
            )
        except Exception as exc:  # noqa: BLE001
            return _flash_error_result(exc)
        finally:
            self._primed_baseline = None
            self._set_last_read(connection, next_ref)

    def write_blocks(
        self,
        connection: object,
        image: bytes,
        blocks: Iterable[int],
        *,
        confirmed: bool = False,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> FlashResult:
        block_set, early = validate_hitachi_write_blocks(
            image,
            blocks,
            confirmed=confirmed,
            caps=self.capabilities(),
            sha256_hex=hashlib.sha256(image).hexdigest() if image else "",
        )
        if early is not None:
            return early
        verified_read = self._matching_reference(connection, len(image))
        primed_ref = self._matching_primed_baseline(connection, len(image))
        cal_blocks = (
            _AUTO_CAL_BLOCK_INDICES if self._mcu_mode() == "AUTO" else _EXPLICIT_CAL_BLOCK_INDICES
        )
        plan = self.prepare_write_plan(image, reference_image=primed_ref or verified_read)
        use_primed = block_set <= cal_blocks and primed_ref is not None
        use_cal_ref = (not use_primed) and block_set <= cal_blocks and verified_read is not None
        next_ref: bytes | None = None
        try:
            with self._open_flasher(connection, operation="write") as (flasher, hf_mod):
                rep = flasher.write_rom(
                    image,
                    reference_image=None if use_primed else verified_read,
                    auto_cal_only=use_primed or use_cal_ref,
                    baseline_image=primed_ref if use_primed else None,
                    patch_windows=plan.patch_windows or None,
                    vqbh_anchors=plan.vqbh_anchors,
                    legacy_probe_addrs=plan.legacy_probe_addrs,
                    on_progress=self._wrap_progress(on_progress, skip_erase_polls=True),
                )
                if rep.ok:
                    next_ref = self._effective_post_write_reference(
                        bytes(image),
                        ref=None if use_primed else verified_read,
                        live_key32=self._extract_live_key32(rep, flasher),
                        hf_mod=hf_mod,
                        wrote_full=rep.mode != "cal_only",
                    )
            return FlashResult(
                ok=rep.ok,
                bytes_transferred=rep.bytes_written,
                sha256=rep.sha256,
                detail=rep.detail,
                ecu_modified=rep.bytes_written > 0,
            )
        except Exception as exc:  # noqa: BLE001
            return _flash_error_result(exc)
        finally:
            self._primed_baseline = None
            self._set_last_read(connection, next_ref)

    def recover_ecu(
        self,
        connection: object,
        backup_image: bytes,
        *,
        confirmed: bool = False,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> FlashResult:
        if not confirmed:
            return FlashResult(
                ok=False,
                detail="Hitachi CAN recovery rejected: confirmed=True required.",
                ecu_modified=False,
            )
        next_ref: bytes | None = None
        try:
            with self._open_flasher(connection, operation="recover") as (flasher, hf_mod):
                rep = flasher.recover_ecu(
                    backup_image,
                    on_progress=self._wrap_progress(on_progress, skip_erase_polls=True),
                )
                if rep.ok:
                    next_ref = self._effective_post_write_reference(
                        bytes(backup_image),
                        ref=None,
                        live_key32=self._extract_live_key32(rep, flasher),
                        hf_mod=hf_mod,
                        wrote_full=True,
                    )
            return FlashResult(
                ok=rep.ok,
                bytes_transferred=rep.bytes_written,
                sha256=rep.sha256,
                detail=rep.detail,
                ecu_modified=rep.bytes_written > 0,
            )
        except Exception as exc:  # noqa: BLE001
            return _flash_error_result(exc)
        finally:
            self._primed_baseline = None
            self._set_last_read(connection, next_ref)


__all__ = [
    "HITACHI_CAL_START",
    "HITACHI_CAN_PROVIDER_ID",
    "HITACHI_CODE_START",
    "HITACHI_ECU_PART_PREFIXES",
    "HITACHI_EEP_SIZE",
    "KWP_BAUD_CUSTOM_24BIT_ID",
    "KWP_INIT_BAUDRATE",
    "KWP_NRC_RESPONSE_PENDING",
    "KWP_SESSION_DEFAULT",
    "KWP_SESSION_PROGRAMMING",
    "KWP_SID_ACCESS_TIMING",
    "KWP_SID_ECU_RESET",
    "KWP_SID_NEGATIVE_RESPONSE",
    "KWP_SID_READ_ECU_ID",
    "KWP_SID_READ_MEM_BY_ADDR",
    "KWP_SID_REQUEST_DOWNLOAD",
    "KWP_SID_REQUEST_ROUTINE_RESULTS",
    "KWP_SID_REQUEST_TRANSFER_EXIT",
    "KWP_SID_SECURITY_ACCESS",
    "KWP_SID_START_COMM",
    "KWP_SID_START_ROUTINE_BY_LOCAL_ID",
    "KWP_SID_START_SESSION",
    "KWP_SID_STOP_COMM",
    "KWP_SID_TESTER_PRESENT",
    "KWP_SID_TRANSFER_DATA",
    "KWP_TCM_TARGET_ADDR",
    "KWP_TESTER_SOURCE_ADDR",
    "MPC555_APP_START",
    "MPC555_BAUD_IDS",
    "MPC555_BAUD_SELECTORS",
    "MPC555_BLOCK_DESCRIPTOR_OFFSETS",
    "MPC555_BLOCK_SIZE",
    "MPC555_BOOT_SIZE",
    "MPC555_CAL_START",
    "MPC555_DEFAULT_READ_CHUNK",
    "MPC555_ERASE_BLOCKS",
    "MPC555_MAX_READ_CHUNK",
    "MPC555_READ_BAUD_OPTIONS",
    "MPC555_ROM_SIZE",
    "NISSAN_TCM_MPC555_PROVIDER_ID",
    "SH7058_ERASE_BLOCKS",
    "SH7058_ROM_SIZE",
    "SH7059_ERASE_BLOCKS",
    "SH7059_ROM_SIZE",
    "_AT_IK2_TIMING_SET_PDU",
    "HitachiCanFlashProvider",
    "HitachiCanPluginConfig",
    "Kwp2000KlineClient",
    "KwpFrame",
    "NissanTcmFlashProvider",
    "NissanTcmMpc555Config",
    "_NulzFlasherBridgeHandler",
    "_decode_kwp2000_frame",
    "_encode_kwp2000_frame",
    "_extract_ascii_tag",
    "_kwp_checksum",
    "_parse_sid1a_text",
    "_read_mpc555_chunk",
    "crc16_xmodem",
    "ensure_hitachi_flasher_log_bridge",
    "verify_mpc555_image_checksums",
]
