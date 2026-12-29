"""Nissan RE5R05A Bosch GS19 MPC555 5AT TCM K-Line KWP2000 FlashProvider."""

from __future__ import annotations

import hashlib
import threading
import time
import weakref
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from nulz_studio_sdk import (
    ChecksumReport,
    FlashCapabilities,
    FlashEcuIdentity,
    FlashResult,
    ProtocolError,
    TransportConfig,
)

from .checksums_bosch import (
    MPC555_ROM_SIZE,
    crc16_xmodem,
    verify_mpc555_image_checksums,
)
from .kwp2000_kline import (
    KWP_INIT_BAUDRATE,
    KWP_SID_ACCESS_TIMING,
    KWP_SID_READ_ECU_ID,
    KWP_SID_READ_MEM_BY_ADDR,
    KWP_TCM_TARGET_ADDR,
    KWP_TESTER_SOURCE_ADDR,
    Kwp2000KlineClient,
)
from .tcm_flasher import BoschGs19TcmFlasher
from .tcm_flasher_crypto import (
    MPC555_BAUD_IDS,
    MPC555_BAUD_SELECTORS,
    MPC555_READ_BAUD_OPTIONS,
    validate_mpc555_baudrate,
)
from .tcm_flasher_types import (
    TcmFlasherConfig,
    TcmFlashWriteInterruptedError,
    TcmIdentity,
    TcmSecurityLevel,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable
    from pathlib import Path

    from .kwp2000_kline import _KlineConnection

NISSAN_TCM_MPC555_PROVIDER_ID = "nissan.tcm.re5r05a_mpc555"

MPC555_BOOT_SIZE = 0x10000  # 64 KiB (CMF-A blocks 0..1: BB020209, protected)
MPC555_APP_START = 0x010000
MPC555_CAL_START = 0x060000
MPC555_BLOCK_SIZE = 0x8000  # 32 KiB physical CMF-A/B erase block
MPC555_MAX_READ_CHUNK = 0x3F
MPC555_DEFAULT_READ_CHUNK = 62

# All 14 physical 32 KiB MPC555 CMF-A (0..7) + CMF-B (8..13) erase blocks.
MPC555_ERASE_BLOCKS: tuple[tuple[int, int], ...] = tuple(
    (idx * MPC555_BLOCK_SIZE, (idx + 1) * MPC555_BLOCK_SIZE) for idx in range(14)
)
_PROTECTED_BOOT_BLOCK_INDICES = frozenset({0, 1})
_DAC_BLOCK_INDICES = frozenset({12, 13})

_AT_IK2_TIMING_SET_PDU = bytes((KWP_SID_ACCESS_TIMING, 0x03, 0x00, 0xC8, 0x02, 0x14, 0x00))

MPC555_BLOCK_DESCRIPTOR_OFFSETS: tuple[tuple[str, int], ...] = (
    ("cbbb_start", 0x010080),
    ("cbbb_end", 0x0107C8),
    ("cobb_start", 0x0107DC),
    ("cobb_end", 0x05FF6C),
    ("dac_start", 0x060080),
    ("dac_end", 0x06FFEC),
)


def _extract_ascii_tag(raw: bytes) -> str:
    return "".join(chr(b) for b in raw if 0x20 <= b <= 0x7E).strip()


def _parse_sid1a_text(resp: bytes, subfn: int) -> str:
    if len(resp) < 2 or resp[0] != (KWP_SID_READ_ECU_ID + 0x40):
        return ""
    body = resp[1:]
    if len(body) > 2 and body[0] == (subfn & 0xFF):
        body = body[1:]
    return _extract_ascii_tag(body)


def _read_mpc555_chunk(client: Kwp2000KlineClient, address: int, length: int) -> bytes:
    addr = int(address)
    size = int(length)
    req = bytes(
        (
            KWP_SID_READ_MEM_BY_ADDR,
            (addr >> 16) & 0xFF,
            (addr >> 8) & 0xFF,
            addr & 0xFF,
            size & 0xFF,
        )
    )
    resp = client.request(req)
    if not resp or resp[0] != (KWP_SID_READ_MEM_BY_ADDR + 0x40):
        raise ProtocolError(f"SID 0x23 failed at 0x{addr:06X}")
    data = resp[1:]
    if len(data) != size:
        raise ProtocolError(
            f"SID 0x23 length mismatch at 0x{addr:06X}: expected {size}, got {len(data)}"
        )
    return bytes(data)


@dataclass(frozen=True)
class NissanTcmMpc555Config:
    target_addr: int = KWP_TCM_TARGET_ADDR
    source_addr: int = KWP_TESTER_SOURCE_ADDR
    init_baudrate: int = KWP_INIT_BAUDRATE
    read_baudrate: int = KWP_INIT_BAUDRATE
    write_baudrate: int = 38_400
    read_chunk_size: int = MPC555_DEFAULT_READ_CHUNK
    transfer_chunk_size: int = 252
    data_format: int = 0x00
    security_level: TcmSecurityLevel = "level1"
    rom_size: int = MPC555_ROM_SIZE
    tighten_timings: bool = True
    hardware_qualified: bool = False
    timeout_s: float = 1.5
    max_retries: int = 3
    erase_poll_interval_s: float = 0.25
    erase_timeout_s: float = 45.0
    sum16_poll_interval_s: float = 0.15
    sum16_timeout_s: float = 20.0
    handoff_delay_s: float = 0.25
    post_reset_delay_s: float = 0.50
    post_reset_attempts: int = 4
    idle_before_init_s: float = 0.35
    post_baud_delay_s: float = 0.05
    session_timeout_s: float = 5.2
    min_battery_voltage_v: float = 11.5
    max_battery_voltage_v: float = 15.5
    max_pcb_temp_c: float = 70.0
    max_atf_temp_c: float = 75.0
    verify_pre_flash_sum16: bool = True
    require_pre_write_backup: bool = True
    verify_boot_after_reset: bool = True


def _flash_error_result(exc: Exception) -> FlashResult:
    if isinstance(exc, TcmFlashWriteInterruptedError):
        return FlashResult(
            ok=False,
            bytes_transferred=exc.bytes_written,
            detail=str(exc),
            ecu_modified=True,
        )
    return FlashResult(ok=False, detail=str(exc), ecu_modified=False)


class NissanTcmFlashProvider:
    """``FlashProvider`` for Nissan RE5R05A Bosch GS19 MPC555 5AT TCM over K-Line."""

    provider_id = NISSAN_TCM_MPC555_PROVIDER_ID
    display_name = "Nissan TCM: RE5R05A (Bosch MPC555 K-Line)"
    supported_ecus = (
        "RE5R05A Bosch GS19 MPC555 5AT TCM (448 KB)",
        "Nissan 31000-JK04C / 31000-JK04D (AT_IK2_SC005 K-Line KWP2000)",
    )

    def __init__(
        self,
        config: NissanTcmMpc555Config | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._config = config if config is not None else NissanTcmMpc555Config()
        validate_mpc555_baudrate(self._config.read_baudrate)
        validate_mpc555_baudrate(self._config.write_baudrate)
        self._baud_lock = threading.Lock()
        self._read_baudrate = int(self._config.read_baudrate)
        self._write_baudrate = int(self._config.write_baudrate)
        self._clock = clock
        self._sleep = sleep
        self._last_ecu_identity: FlashEcuIdentity | None = None
        self._last_read: tuple[weakref.ReferenceType[Any], bytes] | None = None
        self._primed_baseline: tuple[weakref.ReferenceType[Any], bytes] | None = None

    @property
    def last_ecu_identity(self) -> FlashEcuIdentity | None:
        """Return the most recent TCM identity observed by this provider without bus I/O."""
        return self._last_ecu_identity

    @property
    def read_baudrate(self) -> int:
        with self._baud_lock:
            return self._read_baudrate

    @property
    def write_baudrate(self) -> int:
        with self._baud_lock:
            return self._write_baudrate

    def read_baud_options(self) -> tuple[tuple[str, int], ...]:
        return MPC555_READ_BAUD_OPTIONS

    def set_read_baudrate(self, baudrate: int) -> None:
        baud = int(baudrate)
        validate_mpc555_baudrate(baud)
        if baud != self._config.init_baudrate and baud not in MPC555_BAUD_SELECTORS:
            raise ValueError(f"unsupported read_baudrate {baud}")
        with self._baud_lock:
            self._read_baudrate = baud

    def set_write_baudrate(self, baudrate: int) -> None:
        baud = int(baudrate)
        validate_mpc555_baudrate(baud)
        if baud != self._config.init_baudrate and baud not in MPC555_BAUD_SELECTORS:
            raise ValueError(f"unsupported write_baudrate {baud}")
        with self._baud_lock:
            self._write_baudrate = baud

    def preferred_transport_config(self, transport_id: str, channel: str) -> TransportConfig | None:
        tid = transport_id.strip().lower()
        ch = channel.strip()
        if tid in ("j2534", "sm2"):
            return TransportConfig(
                provider_id=tid,
                channel=ch,
                interface="iso14230",
                protocol="iso14230",
                bitrate=int(self._config.init_baudrate),
                listen_only=False,
            )
        if tid == "serial-kline":
            return TransportConfig(
                provider_id="serial-kline",
                channel=ch,
                interface="kline",
                protocol="kline",
                bitrate=int(self._config.init_baudrate),
                listen_only=False,
            )
        return None

    def capabilities(self) -> FlashCapabilities:
        qualified = bool(self._config.hardware_qualified)
        return FlashCapabilities(
            supports_read=True,
            supports_verify=True,
            supports_write=True,
            supports_block_write=True,
            supports_recovery=True,
            write_hardware_qualified=qualified,
            read_only_default=not qualified,
            supported_transports=("j2534", "sm2", "serial-kline"),
            expected_rom_sizes=(int(self._config.rom_size),),
            block_size=MPC555_BLOCK_SIZE,
            erase_blocks=MPC555_ERASE_BLOCKS,
            protected_prefix_bytes=MPC555_BOOT_SIZE,
            protected_region_label="Bosch MPC555 Resident Bootloader BB020209 (0x00000..0x0FFFF)",
            cal_region_range=(MPC555_CAL_START, int(self._config.rom_size)),
            ecu_part_prefixes=("31000", "31020"),
            self_verifying_write=True,
            supports_reboot=True,
            notes=(
                "Native Bosch GS19 MPC555 K-Line KWP2000 flasher (Fast Init 0x18/0xF1 -> "
                "SID 0x23 448 KiB flash + 26 KiB SRAM read, commit-last DAC14933 64 KiB and "
                "opt-in 384 KiB non-BL write, resident bootloader recovery; "
                "write_hardware_qualified=False pending bench/vehicle verification)."
            ),
        )

    def _make_client(self, connection: _KlineConnection) -> Kwp2000KlineClient:
        return Kwp2000KlineClient(
            connection,
            target_addr=self._config.target_addr,
            source_addr=self._config.source_addr,
            init_baudrate=self._config.init_baudrate,
            timeout_s=self._config.timeout_s,
            idle_before_init_s=self._config.idle_before_init_s,
            post_baud_delay_s=self._config.post_baud_delay_s,
            session_timeout_s=self._config.session_timeout_s,
            clock=self._clock,
            sleep=self._sleep,
        )

    def _make_flasher(self, connection: _KlineConnection) -> BoschGs19TcmFlasher:
        cfg = TcmFlasherConfig(
            target_addr=self._config.target_addr,
            source_addr=self._config.source_addr,
            init_baudrate=self._config.init_baudrate,
            read_baudrate=self.read_baudrate,
            write_baudrate=self.write_baudrate,
            read_chunk_size=self._config.read_chunk_size,
            transfer_chunk_size=self._config.transfer_chunk_size,
            data_format=self._config.data_format,
            security_level=self._config.security_level,
            tighten_timings=self._config.tighten_timings,
            timeout_s=self._config.timeout_s,
            max_retries=self._config.max_retries,
            erase_poll_interval_s=self._config.erase_poll_interval_s,
            erase_timeout_s=self._config.erase_timeout_s,
            sum16_poll_interval_s=self._config.sum16_poll_interval_s,
            sum16_timeout_s=self._config.sum16_timeout_s,
            handoff_delay_s=self._config.handoff_delay_s,
            post_reset_delay_s=self._config.post_reset_delay_s,
            post_reset_attempts=self._config.post_reset_attempts,
            idle_before_init_s=self._config.idle_before_init_s,
            post_baud_delay_s=self._config.post_baud_delay_s,
            session_timeout_s=self._config.session_timeout_s,
            min_battery_voltage_v=self._config.min_battery_voltage_v,
            max_battery_voltage_v=self._config.max_battery_voltage_v,
            max_pcb_temp_c=self._config.max_pcb_temp_c,
            max_atf_temp_c=self._config.max_atf_temp_c,
            verify_pre_flash_sum16=self._config.verify_pre_flash_sum16,
            require_pre_write_backup=self._config.require_pre_write_backup,
            verify_boot_after_reset=self._config.verify_boot_after_reset,
        )
        return BoschGs19TcmFlasher(
            connection,
            config=cfg,
            clock=self._clock,
            sleep=self._sleep,
            client_factory=self._make_client,
        )

    @staticmethod
    def _wrap_progress(
        on_progress: Callable[[int, int], None] | None,
    ) -> Callable[[int, int, str], None] | None:
        if on_progress is None:
            return None

        def _cb(done: int, total: int, _msg: str) -> None:
            on_progress(done, total)

        return _cb

    def _to_flash_identity(self, ident: TcmIdentity) -> FlashEcuIdentity:
        return FlashEcuIdentity(
            ecu_id=ident.ecu_id,
            rom_id=ident.rom_id,
            mcu="MPC555",
            rom_size=int(self._config.rom_size),
            protocol="kwp2000-kline-mpc555",
            battery_voltage=ident.battery_voltage_v,
            in_bootloader=ident.in_bootloader,
            extra=dict(ident.extra),
        )

    def _set_last_read(self, connection: object, data: bytes | None) -> None:
        if data is None:
            self._last_read = None
            return
        try:
            self._last_read = (weakref.ref(connection), bytes(data))
        except TypeError:
            self._last_read = None

    def prime_reference(self, connection: object, reference_image: bytes | bytearray) -> None:
        """Cache a caller-supplied 448 KiB baseline for ``FlashStateMachine`` block writes."""
        try:
            self._primed_baseline = (weakref.ref(connection), bytes(reference_image))
        except TypeError:
            self._primed_baseline = None

    def _matching_cached(
        self,
        slot: tuple[weakref.ReferenceType[Any], bytes] | None,
        connection: object,
    ) -> bytes | None:
        if slot is None:
            return None
        ref, data = slot
        if ref() is connection and len(data) == int(self._config.rom_size):
            return data
        return None

    def _matching_cached_read(self, connection: object) -> bytes | None:
        return self._matching_cached(self._last_read, connection) or self._matching_cached(
            self._primed_baseline, connection
        )

    def verify_image_checksums(self, image: bytes | bytearray) -> ChecksumReport:
        return verify_mpc555_image_checksums(image)

    def identify_ecu(self, connection: _KlineConnection) -> FlashEcuIdentity:
        ident = self._make_flasher(connection).identify()
        result = self._to_flash_identity(ident)
        self._last_ecu_identity = result
        return result

    def read_rom(
        self,
        connection: _KlineConnection,
        *,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> bytes:
        data = self._make_flasher(connection).read_flash(
            baudrate=self.read_baudrate,
            on_progress=self._wrap_progress(on_progress),
        )
        self._set_last_read(connection, data)
        self._primed_baseline = None
        return data

    def read_sram(
        self,
        connection: _KlineConnection,
        *,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> bytes:
        """Read 26 KiB internal MPC555 SRAM (``0x003F9800..0x003FFFFF``)."""
        return self._make_flasher(connection).read_sram(
            baudrate=self.read_baudrate,
            on_progress=self._wrap_progress(on_progress),
        )

    def write_rom(  # noqa: PLR0913
        self,
        connection: _KlineConnection,
        image: bytes,
        *,
        confirmed: bool = False,
        on_progress: Callable[[int, int], None] | None = None,
        allow_full_non_bl: bool | None = None,
        backup_path: Path | str | None = None,
        reference_image: bytes | bytearray | None = None,
        data_format: int | None = None,
        security_level: TcmSecurityLevel | None = None,
    ) -> FlashResult:
        if not confirmed:
            return FlashResult(
                ok=False,
                detail="Nissan RE5R05A MPC555 TCM write rejected: confirmed=True required.",
                ecu_modified=False,
            )
        eff_ref = (
            reference_image
            if reference_image is not None
            else self._matching_cached_read(connection)
        )
        try:
            flasher = self._make_flasher(connection)
            rep = flasher.write_image(
                image,
                allow_full_non_bl=allow_full_non_bl,
                data_format=data_format,
                security_level=security_level,
                reference_image=eff_ref,
                backup_path=backup_path,
                on_progress=self._wrap_progress(on_progress),
            )
            if rep.post_reset_identity is not None:
                self._last_ecu_identity = self._to_flash_identity(rep.post_reset_identity)
            self._set_last_read(connection, None)
            self._primed_baseline = None
            return FlashResult(
                ok=rep.ok,
                bytes_transferred=rep.bytes_written,
                sha256=rep.sha256,
                detail=rep.detail,
                ecu_modified=rep.bytes_written > 0,
            )
        except Exception as exc:  # noqa: BLE001
            self._set_last_read(connection, None)
            self._primed_baseline = None
            return _flash_error_result(exc)

    def _validate_write_blocks(
        self,
        image: bytes,
        blocks: Iterable[int],
        *,
        confirmed: bool,
        allow_full_non_bl: bool | None,
    ) -> tuple[bool, FlashResult | None]:
        error_detail: str | None = None
        use_full = False
        block_set = {int(b) for b in blocks}
        if not confirmed:
            error_detail = (
                "Nissan RE5R05A MPC555 TCM block write rejected: confirmed=True required."
            )
        elif not block_set:
            return False, FlashResult(
                ok=True,
                bytes_transferred=0,
                sha256=hashlib.sha256(image).hexdigest(),
                detail="No differing MPC555 erase blocks to write.",
                ecu_modified=False,
            )
        elif any(b < 0 or b >= len(MPC555_ERASE_BLOCKS) for b in block_set):
            error_detail = "Nissan RE5R05A MPC555 block write rejected: block indices out of range."
        elif protected := sorted(block_set & _PROTECTED_BOOT_BLOCK_INDICES):
            error_detail = (
                f"Nissan RE5R05A MPC555 block write rejected: blocks {protected} overlap "
                "protected resident bootloader BB020209 [0x000000..0x00FFFF]."
            )
        elif not (block_set <= _DAC_BLOCK_INDICES):
            if allow_full_non_bl is False:
                error_detail = (
                    f"Blocks {sorted(block_set)} modify CBBB0202/COBB0202 [0x010000..0x05FFFF]; "
                    "DAC-only mode forbids non-DAC blocks (allow_full_non_bl=False)."
                )
            else:
                use_full = True
        if error_detail is not None:
            return False, FlashResult(ok=False, detail=error_detail, ecu_modified=False)
        return use_full, None

    def write_blocks(  # noqa: PLR0913
        self,
        connection: _KlineConnection,
        image: bytes,
        blocks: Iterable[int],
        *,
        confirmed: bool = False,
        on_progress: Callable[[int, int], None] | None = None,
        allow_full_non_bl: bool | None = None,
        backup_path: Path | str | None = None,
    ) -> FlashResult:
        use_full, early = self._validate_write_blocks(
            image, blocks, confirmed=confirmed, allow_full_non_bl=allow_full_non_bl
        )
        if early is not None:
            return early
        return self.write_rom(
            connection,
            image,
            confirmed=True,
            on_progress=on_progress,
            allow_full_non_bl=use_full,
            backup_path=backup_path,
        )

    def recover_ecu(
        self,
        connection: _KlineConnection,
        backup_image: bytes,
        *,
        confirmed: bool = False,
        full_non_bl: bool | None = None,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> FlashResult:
        if not confirmed:
            return FlashResult(
                ok=False,
                detail="Nissan RE5R05A MPC555 TCM recovery rejected: confirmed=True required.",
                ecu_modified=False,
            )
        try:
            rep = self._make_flasher(connection).recover_tcm(
                backup_image,
                full_non_bl=full_non_bl,
                on_progress=self._wrap_progress(on_progress),
            )
            if rep.post_reset_identity is not None:
                self._last_ecu_identity = self._to_flash_identity(rep.post_reset_identity)
            self._set_last_read(connection, None)
            self._primed_baseline = None
            return FlashResult(
                ok=rep.ok,
                bytes_transferred=rep.bytes_written,
                sha256=rep.sha256,
                detail=rep.detail,
                ecu_modified=rep.bytes_written > 0,
            )
        except Exception as exc:  # noqa: BLE001
            self._set_last_read(connection, None)
            self._primed_baseline = None
            return _flash_error_result(exc)

    def reboot_ecu(self, connection: _KlineConnection) -> FlashResult:
        try:
            ident = self._make_flasher(connection).reboot()
            if ident is not None:
                self._last_ecu_identity = self._to_flash_identity(ident)
                mode = "bootloader" if ident.in_bootloader else "application"
                return FlashResult(
                    ok=True,
                    detail=f"TCM rebooted into {mode} via SID 0x11 0x01 ({ident.rom_id}).",
                    ecu_modified=False,
                )
            return FlashResult(
                ok=True,
                detail="TCM reboot command sent via SID 0x11 0x01.",
                ecu_modified=False,
            )
        except Exception as exc:  # noqa: BLE001
            return FlashResult(ok=False, detail=str(exc), ecu_modified=False)

    def verify_rom(
        self,
        connection: _KlineConnection,
        image: bytes,
        *,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> FlashResult:
        expected = bytes(image)
        if len(expected) != int(self._config.rom_size):
            return FlashResult(
                ok=False,
                detail=(
                    f"Expected image size {len(expected)} B != "
                    f"MPC555 flash size {self._config.rom_size} B"
                ),
            )
        actual = self.read_rom(connection, on_progress=on_progress)
        sha_actual = hashlib.sha256(actual).hexdigest()
        sha_expected = hashlib.sha256(expected).hexdigest()
        if actual == expected:
            return FlashResult(
                ok=True,
                bytes_transferred=len(actual),
                sha256=sha_actual,
                detail=f"Verified {len(actual)} B (SHA-256 {sha_actual[:12]})",
            )
        if actual[MPC555_BOOT_SIZE:] == expected[MPC555_BOOT_SIZE:]:
            writable_sha = hashlib.sha256(actual[MPC555_BOOT_SIZE:]).hexdigest()
            return FlashResult(
                ok=True,
                bytes_transferred=len(actual),
                sha256=sha_actual,
                detail=(
                    f"Verified non-bootloader TCM flash [0x{MPC555_BOOT_SIZE:06X}..0x06FFFF] "
                    f"(SHA-256 {writable_sha[:12]}; protected BB020209 differs)"
                ),
            )
        return FlashResult(
            ok=False,
            bytes_transferred=len(actual),
            sha256=sha_actual,
            detail=f"TCM ROM mismatch (ECU {sha_actual[:12]} vs expected {sha_expected[:12]})",
        )


__all__ = [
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
    "NissanTcmFlashProvider",
    "NissanTcmMpc555Config",
    "crc16_xmodem",
    "verify_mpc555_image_checksums",
]
