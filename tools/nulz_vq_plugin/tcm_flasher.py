"""Native Bosch GS19 MPC555 5AT TCM (31000-JK04C / 31000-JK04D) K-Line KWP2000 flasher.

Implements the silicon-verified K-Line reprogramming protocol documented in
``defs/analysis/tcm/JK04C.flashing.md``: Application/Bootloader identification,
fast ``SID 0x23`` 448 KiB flash and 26 KiB SRAM reads, mandatory pre-``10 85``
host safety and thermal preflight, commit-last ``DAC14933`` (64 KiB) and opt-in
full non-bootloader (384 KiB) flashing, and resident KWP2000 bootloader recovery.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import struct
import time
from typing import TYPE_CHECKING

from nulz_studio_sdk import ProtocolError, TransportError

from .checksums_bosch import (
    MPC555_DAC_PAYLOAD_START,
    MPC555_DAC_SIZE,
    MPC555_ROM_SIZE,
    MPC555_SRAM_SIZE,
    MPC555_SRAM_START,
    bosch_mpc555_sum16,
)
from .kwp2000_kline import (
    KWP_DDL2_MODE_SINGLE,
    KWP_SESSION_DEFAULT,
    KWP_SID_ACCESS_TIMING,
    KWP_SID_NEGATIVE_RESPONSE,
    KWP_SID_READ_DATA_BY_COMMON_ID,
    KWP_SID_READ_ECU_ID,
    KWP_SID_READ_MEM_BY_ADDR,
    Kwp2000KlineClient,
)
from .protocols_tcm_dids import TCM_SELECTOR_LABELS
from .tcm_flasher_bl import _BoschGs19BootloaderMixin
from .tcm_flasher_crypto import (
    AN50_SRAM_PCB_TEMP_C_P40,
    AN50_SRAM_PCB_TEMP_MV,
    AN50_VALID_MAX_MV,
    AN50_VALID_MIN_MV,
    an50_mv_to_celsius,
    validate_mpc555_baudrate,
)
from .tcm_flasher_types import (
    TcmCancelCheck,
    TcmFlashCancelledError,
    TcmFlasherConfig,
    TcmFlashNegativeResponseError,
    TcmFlashProtocolError,
    TcmFlashSafetyViolationError,
    TcmFlashThermalCutoffError,
    TcmFlashWriteInterruptedError,
    TcmFlashWriteReport,
    TcmIdentity,
    TcmPreflightSnapshot,
    TcmProgressCallback,
    TcmSecurityLevel,
    TcmWritePlan,
    TcmWriteSessionState,
    build_write_plan,
    build_write_report,
    ensure_post_reset_boot,
    save_tcm_atomic_backup,
    validate_baseline_and_resolve_plan,
    wrap_write_interrupted,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from .kwp2000_kline import _KlineConnection

_LOG = logging.getLogger(__name__)

_AT_IK2_TIMING_SET_PDU = bytes((KWP_SID_ACCESS_TIMING, 0x03, 0x00, 0xC8, 0x02, 0x14, 0x00))
_VERIFIED_JK04C_SRAM_IDS: frozenset[tuple[str, str]] = frozenset(
    {
        ("JK04C", "RX2339"),
        ("JK04D", "RX2502"),
    }
)


def _extract_ascii_tag(raw: bytes) -> str:
    return "".join(chr(b) for b in raw if 0x20 <= b <= 0x7E).strip()


def _parse_sid1a_text(resp: bytes, subfn: int) -> str:
    if len(resp) < 2 or resp[0] != (KWP_SID_READ_ECU_ID + 0x40):
        return ""
    body = resp[1:]
    if len(body) > 1 and body[0] == (subfn & 0xFF):
        body = body[1:]
    return _extract_ascii_tag(body)


def _read_adapter_voltage(connection: object) -> float | None:
    reader = getattr(connection, "read_battery_voltage", None)
    if not callable(reader):
        return None
    try:
        val = reader()
        return float(val) if isinstance(val, (int, float)) else None
    except Exception:  # noqa: BLE001
        return None


class BoschGs19TcmFlasher(_BoschGs19BootloaderMixin):
    """High-level K-Line KWP2000 flasher for Bosch GS19 MPC555 TCMs (``31000-JK04C``)."""

    def __init__(
        self,
        connection: _KlineConnection,
        *,
        config: TcmFlasherConfig | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        client_factory: Callable[[_KlineConnection], Kwp2000KlineClient] | None = None,
    ) -> None:
        self._conn = connection
        self.config = config if config is not None else TcmFlasherConfig()
        self._clock = clock
        self._sleep = sleep
        self._client_factory = client_factory
        self.last_identity: TcmIdentity | None = None

    def _make_client(self) -> Kwp2000KlineClient:
        if self._client_factory is not None:
            return self._client_factory(self._conn)
        return Kwp2000KlineClient(
            self._conn,
            target_addr=self.config.target_addr,
            source_addr=self.config.source_addr,
            init_baudrate=self.config.init_baudrate,
            timeout_s=self.config.timeout_s,
            idle_before_init_s=self.config.idle_before_init_s,
            post_baud_delay_s=self.config.post_baud_delay_s,
            session_timeout_s=self.config.session_timeout_s,
            clock=self._clock,
            sleep=self._sleep,
        )

    @staticmethod
    def _kwp_req(
        client: Kwp2000KlineClient,
        pdu: bytes,
        *,
        context: str,
        timeout_s: float | None = None,
    ) -> bytes:
        resp = client.request(pdu, timeout_s=timeout_s)
        if not resp:
            raise TcmFlashProtocolError(f"{context}: empty KWP2000 response")
        if resp[0] == KWP_SID_NEGATIVE_RESPONSE and len(resp) >= 3:
            raise TcmFlashNegativeResponseError(resp[1], resp[2], resp, context=context)
        expected = (pdu[0] + 0x40) & 0xFF
        if resp[0] != expected:
            raise TcmFlashProtocolError(
                f"{context}: unexpected response SID 0x{resp[0]:02X} "
                f"(expected 0x{expected:02X}): {resp.hex()}"
            )
        return resp

    @staticmethod
    def _read_mem_once(client: Kwp2000KlineClient, address: int, length: int) -> bytes:
        addr, size = int(address), int(length)
        req = bytes((KWP_SID_READ_MEM_BY_ADDR,)) + addr.to_bytes(3, "big") + bytes((size & 0xFF,))
        resp = BoschGs19TcmFlasher._kwp_req(client, req, context=f"23 0x{addr:06X}[{size}]")
        data = resp[1:]
        if len(data) != size:
            raise TcmFlashProtocolError(
                f"SID 0x23 length mismatch at 0x{addr:06X}: expected {size}, got {len(data)}"
            )
        return bytes(data)

    def _read_chunk_with_retries(
        self,
        client: Kwp2000KlineClient,
        address: int,
        length: int,
    ) -> bytes:
        max_retries = max(1, int(self.config.max_retries))
        last_err = ""
        for attempt in range(max_retries):
            try:
                return self._read_mem_once(client, address, length)
            except (ProtocolError, TransportError) as exc:
                if isinstance(exc, TcmFlashNegativeResponseError) and exc.nrc == 0x11:
                    raise
                last_err = str(exc)
                client.flush()
                if attempt + 1 < max_retries and self.config.post_baud_delay_s > 0:
                    self._sleep(float(self.config.post_baud_delay_s))
        raise TcmFlashProtocolError(f"Failed to read TCM memory at 0x{address:06X}: {last_err}")

    @staticmethod
    def _probe_sid1a_map(
        client: Kwp2000KlineClient,
        specs: tuple[tuple[int, str], ...],
        extra: dict[str, str],
    ) -> dict[str, str]:
        found: dict[str, str] = {}
        for subfn, key in specs:
            try:
                resp = client.request(bytes((KWP_SID_READ_ECU_ID, subfn)), timeout_s=0.8)
                txt = _parse_sid1a_text(resp, subfn)
                if txt:
                    extra[key] = txt
                    found[key] = txt
            except (ProtocolError, TransportError, OSError, ValueError) as exc:
                _LOG.debug("Optional TCM SID 0x1A subfn 0x%02X failed: %s", subfn, exc)
        return found

    def _probe_cal_header_or_bootloader(
        self,
        client: Kwp2000KlineClient,
        extra: dict[str, str],
    ) -> tuple[str, bool]:
        try:
            cal_hdr = self._read_mem_once(client, MPC555_DAC_PAYLOAD_START, 16)
        except TcmFlashNegativeResponseError as exc:
            if exc.nrc == 0x11:
                return "", True
            _LOG.debug("Optional TCM cal header read NRC 0x%02X", exc.nrc)
            return "", False
        except (ProtocolError, TransportError, OSError, ValueError) as exc:
            _LOG.debug("Optional TCM cal header read failed: %s", exc)
            return "", False
        cal_header = _extract_ascii_tag(cal_hdr[:8])
        if cal_header:
            extra["cal_header"] = cal_header
        return cal_header, False

    def _identify_on_client(self, client: Kwp2000KlineClient) -> TcmIdentity:
        vbat = _read_adapter_voltage(self._conn)
        kb1, kb2 = client.start_communication()
        extra: dict[str, str] = {"kwp_keybytes": f"0x{kb1:02X} 0x{kb2:02X}"}
        app_ids = self._probe_sid1a_map(client, ((0x81, "hw_id"), (0x84, "cal_id")), extra)
        cal_header, in_bootloader = self._probe_cal_header_or_bootloader(client, extra)
        bl_ids: dict[str, str] = {}
        if in_bootloader:
            bl_ids = self._probe_sid1a_map(
                client,
                ((0x8A, "bootloader_tag"), (0x8B, "bootloader_hw"), (0x8C, "bootloader_sw")),
                extra,
            )
        ident = TcmIdentity(
            hw_id=app_ids.get("hw_id", ""),
            cal_id=app_ids.get("cal_id", ""),
            bosch_sw_id=bl_ids.get("bootloader_sw", ""),
            bootloader_tag=bl_ids.get("bootloader_tag", ""),
            bootloader_hw=bl_ids.get("bootloader_hw", ""),
            cal_header=cal_header,
            in_bootloader=in_bootloader,
            kwp_keybytes=(kb1, kb2),
            battery_voltage_v=vbat,
            extra=extra,
        )
        self.last_identity = ident
        return ident

    def identify(self) -> TcmIdentity:
        """Probe TCM identity and detect Application vs resident KWP2000 Bootloader mode."""
        client = self._make_client()
        try:
            return self._identify_on_client(client)
        finally:
            client.stop_communication()

    # ------------------------------------------------------------------
    # Fast memory read (SID 0x23: 448 KiB Flash + optional 26 KiB SRAM)
    # ------------------------------------------------------------------

    def _read_memory_range_on_client(  # noqa: PLR0913
        self,
        client: Kwp2000KlineClient,
        start_addr: int,
        total_bytes: int,
        *,
        baudrate: int,
        label: str,
        on_progress: TcmProgressCallback | None = None,
        cancel_check: TcmCancelCheck | None = None,
    ) -> bytes:
        chunk_max = max(1, min(63, int(self.config.read_chunk_size)))
        if baudrate != self.config.init_baudrate:
            client.switch_baudrate(
                session_id=KWP_SESSION_DEFAULT,
                target_baud=baudrate,
                timing_payload=_AT_IK2_TIMING_SET_PDU if self.config.tighten_timings else None,
            )
        out = bytearray()
        if on_progress is not None:
            on_progress(0, total_bytes, f"Reading {label} ({client.active_baudrate} bps)")
        offset = 0
        while offset < total_bytes:
            if cancel_check is not None and cancel_check():
                raise TcmFlashCancelledError(f"{label} read cancelled at offset 0x{offset:06X}")
            want = min(chunk_max, total_bytes - offset)
            addr = start_addr + offset
            try:
                chunk = self._read_chunk_with_retries(client, addr, want)
            except TcmFlashProtocolError:
                if client.active_baudrate == self.config.init_baudrate:
                    raise
                client.recover_to_init_baud()
                chunk = self._read_chunk_with_retries(client, addr, want)
            out.extend(chunk)
            offset += len(chunk)
            if on_progress is not None:
                on_progress(offset, total_bytes, f"Reading {label} 0x{start_addr + offset:06X}")
        return bytes(out)

    def read_flash(
        self,
        *,
        baudrate: int | None = None,
        on_progress: TcmProgressCallback | None = None,
        cancel_check: TcmCancelCheck | None = None,
    ) -> bytes:
        """Read the full 448 KiB internal MPC555 CMF flash via ``SID 0x23``."""
        target_baud = int(self.config.read_baudrate if baudrate is None else baudrate)
        validate_mpc555_baudrate(target_baud)
        client = self._make_client()
        try:
            client.start_communication()
            return self._read_memory_range_on_client(
                client,
                0x000000,
                MPC555_ROM_SIZE,
                baudrate=target_baud,
                label="TCM flash",
                on_progress=on_progress,
                cancel_check=cancel_check,
            )
        finally:
            client.stop_communication()

    def read_sram(
        self,
        *,
        baudrate: int | None = None,
        on_progress: TcmProgressCallback | None = None,
        cancel_check: TcmCancelCheck | None = None,
    ) -> bytes:
        """Read the 26 KiB internal MPC555 SRAM (``0x003F9800..0x003FFFFF``) via ``SID 0x23``."""
        target_baud = int(self.config.read_baudrate if baudrate is None else baudrate)
        validate_mpc555_baudrate(target_baud)
        client = self._make_client()
        try:
            client.start_communication()
            return self._read_memory_range_on_client(
                client,
                MPC555_SRAM_START,
                MPC555_SRAM_SIZE,
                baudrate=target_baud,
                label="TCM SRAM",
                on_progress=on_progress,
                cancel_check=cancel_check,
            )
        finally:
            client.stop_communication()

    # ------------------------------------------------------------------
    # Pre-10 85 host safety preflight in Application
    # ------------------------------------------------------------------

    @staticmethod
    def _read_ddl2_did_u8(client: Kwp2000KlineClient, did: int) -> int:
        hi, lo = (did >> 8) & 0xFF, did & 0xFF
        resp = BoschGs19TcmFlasher._kwp_req(
            client,
            bytes((KWP_SID_READ_DATA_BY_COMMON_ID, hi, lo, KWP_DDL2_MODE_SINGLE, 0x01)),
            context=f"22 {did:04X}",
        )
        if len(resp) < 4 or resp[1] != hi or resp[2] != lo:
            raise TcmFlashProtocolError(
                f"SID 0x22 DID 0x{did:04X} malformed response: {resp.hex()}"
            )
        return resp[3]

    def _read_an50_pcb_temp(
        self,
        client: Kwp2000KlineClient,
        ident: TcmIdentity,
    ) -> tuple[float | None, int | None]:
        if (ident.hw_id, ident.cal_id) not in _VERIFIED_JK04C_SRAM_IDS:
            return None, None
        mv_raw = self._read_mem_once(client, AN50_SRAM_PCB_TEMP_MV, 2)
        pcb_mv = struct.unpack(">H", mv_raw)[0]
        p40_raw = self._read_mem_once(client, AN50_SRAM_PCB_TEMP_C_P40, 1)[0]
        if not (AN50_VALID_MIN_MV <= pcb_mv <= AN50_VALID_MAX_MV):
            return None, pcb_mv
        mv_temp = an50_mv_to_celsius(pcb_mv)
        if p40_raw > 0:
            return max(mv_temp, float(p40_raw - 40)), pcb_mv
        return mv_temp, pcb_mv

    def _run_preflight_on_client(
        self,
        client: Kwp2000KlineClient,
        ident: TcmIdentity,
    ) -> TcmPreflightSnapshot:
        engine_rpm = self._read_ddl2_did_u8(client, 0x1107) * 32.0
        vss_at = float(self._read_ddl2_did_u8(client, 0x1101))
        vss_mtr = float(self._read_ddl2_did_u8(client, 0x1102))
        vehicle_speed = float(self._read_ddl2_did_u8(client, 0x113C))
        output_rev = self._read_ddl2_did_u8(client, 0x1103) * 32.0
        input_speed = self._read_ddl2_did_u8(client, 0x1104) * 32.0
        selector_raw = self._read_ddl2_did_u8(client, 0x130A)
        selector_label = TCM_SELECTOR_LABELS.get(selector_raw, f"0x{selector_raw:02X}")
        battery_v = self._read_ddl2_did_u8(client, 0x110F) * 0.08
        adapter_v = _read_adapter_voltage(self._conn)

        atf_1: float | None = None
        atf_2: float | None = None
        with contextlib.suppress(ProtocolError, TransportError):
            atf_1 = float(self._read_ddl2_did_u8(client, 0x110B) - 40)
        with contextlib.suppress(ProtocolError, TransportError):
            atf_2 = float(self._read_ddl2_did_u8(client, 0x110C) - 40)

        pcb_temp_c, pcb_temp_mv = self._read_an50_pcb_temp(client, ident)
        snapshot = TcmPreflightSnapshot(
            engine_rpm=engine_rpm,
            vss_at_kmh=vss_at,
            vss_mtr_kmh=vss_mtr,
            vehicle_speed_kmh=vehicle_speed,
            output_rev_rpm=output_rev,
            input_speed_rpm=input_speed,
            selector_raw=selector_raw,
            selector_label=selector_label,
            battery_voltage_v=battery_v,
            adapter_battery_voltage_v=adapter_v,
            pcb_temp_c=pcb_temp_c,
            pcb_temp_mv=pcb_temp_mv,
            atf_temp_1_c=atf_1,
            atf_temp_2_c=atf_2,
        )
        safety_issues = snapshot.safety_violations(self.config)
        thermal_issues = snapshot.thermal_violations(self.config)
        if safety_issues:
            raise TcmFlashSafetyViolationError(
                "Refusing SID 0x10 0x85 (pre-flash safety preflight failed): "
                + "; ".join(safety_issues)
            )
        if thermal_issues:
            raise TcmFlashThermalCutoffError(
                "Refusing SID 0x10 0x85 (thermal preflight failed): " + "; ".join(thermal_issues)
            )
        return snapshot

    def run_preflight(self) -> TcmPreflightSnapshot:
        """Connect in Application mode and enforce all pre-``10 85`` safety checks."""
        client = self._make_client()
        try:
            ident = self._identify_on_client(client)
            if ident.in_bootloader:
                raise TcmFlashSafetyViolationError(
                    "TCM is already in resident KWP2000 bootloader; use recover_tcm() "
                    "instead of Application preflight"
                )
            return self._run_preflight_on_client(client, ident)
        finally:
            client.stop_communication()

    # ------------------------------------------------------------------
    # High-level write and recovery workflows
    # ------------------------------------------------------------------

    def _prepare_backup_and_check_baseline(  # noqa: PLR0913
        self,
        client: Kwp2000KlineClient,
        plan: TcmWritePlan,
        *,
        auto_scope: bool,
        reference_image: bytes | bytearray | None,
        backup_path: Path | str | None,
        overwrite_backup: bool,
        on_progress: TcmProgressCallback | None,
        cancel_check: TcmCancelCheck | None,
    ) -> tuple[TcmWritePlan, bytes | None, str | None, Path | None]:
        saved_path: Path | None = None
        backup_bytes: bytes | None = None
        if backup_path is not None or (
            reference_image is None and self.config.require_pre_write_backup
        ):
            read_baud = int(self.config.read_baudrate)
            validate_mpc555_baudrate(read_baud)
            backup_bytes = self._read_memory_range_on_client(
                client,
                0x000000,
                MPC555_ROM_SIZE,
                baudrate=read_baud,
                label="pre-write backup",
                on_progress=on_progress,
                cancel_check=cancel_check,
            )
            if backup_path is not None:
                saved_path, backup_sha = save_tcm_atomic_backup(
                    backup_bytes, backup_path, overwrite=overwrite_backup
                )
            else:
                backup_sha = hashlib.sha256(backup_bytes).hexdigest()
        elif reference_image is not None:
            backup_bytes = bytes(reference_image)
            backup_sha = hashlib.sha256(backup_bytes).hexdigest()
        else:
            backup_sha = None

        resolved_plan = validate_baseline_and_resolve_plan(
            plan, backup_bytes, auto_scope=auto_scope
        )
        return resolved_plan, backup_bytes, backup_sha, saved_path

    @staticmethod
    def _check_not_cancelled(cancel_check: TcmCancelCheck | None, stage: str) -> None:
        if cancel_check is not None and cancel_check():
            raise TcmFlashCancelledError(f"TCM flash cancelled {stage}")

    @staticmethod
    def _ensure_not_unexpected_bootloader(ident: TcmIdentity, *, recovery: bool) -> None:
        if not recovery and ident.in_bootloader:
            raise TcmFlashSafetyViolationError(
                "TCM is currently in resident KWP2000 bootloader; use recover_tcm() "
                "with a verified backup image"
            )

    def _run_write_workflow(  # noqa: PLR0913
        self,
        image: bytes | bytearray,
        *,
        full_non_bl: bool | None,
        recovery: bool,
        baudrate: int | None,
        data_format: int | None,
        security_level: TcmSecurityLevel | None,
        reference_image: bytes | bytearray | None,
        backup_path: Path | str | None,
        overwrite_backup: bool,
        on_progress: TcmProgressCallback | None,
        cancel_check: TcmCancelCheck | None,
    ) -> TcmFlashWriteReport:
        auto_scope = full_non_bl is None and not recovery
        plan = build_write_plan(
            self.config,
            image,
            full_non_bl=bool(full_non_bl),
            recovery=recovery,
            baudrate=baudrate,
            data_format=data_format,
            security_level=security_level,
            reference_image=reference_image,
            backup_path=backup_path,
            overwrite_backup=overwrite_backup,
        )
        self._check_not_cancelled(cancel_check, "before bus connect")
        client = self._make_client()
        state = TcmWriteSessionState()
        preflight: TcmPreflightSnapshot | None = None
        backup_bytes: bytes | None = None
        backup_sha: str | None = None
        saved_path: Path | None = None
        try:
            ident = self._identify_on_client(client)
            self._ensure_not_unexpected_bootloader(ident, recovery=recovery)
            if not ident.in_bootloader:
                preflight = self._run_preflight_on_client(client, ident)
            if not recovery:
                plan, backup_bytes, backup_sha, saved_path = (
                    self._prepare_backup_and_check_baseline(
                        client,
                        plan,
                        auto_scope=auto_scope,
                        reference_image=reference_image,
                        backup_path=backup_path,
                        overwrite_backup=overwrite_backup,
                        on_progress=on_progress,
                        cancel_check=cancel_check,
                    )
                )
            self._check_not_cancelled(cancel_check, "before entering bootloader")
            active_baud = self._enter_bootloader_session_85(
                client,
                already_in_bootloader=ident.in_bootloader,
                target_baud=plan.baudrate,
                state=state,
            )
            if (
                not recovery
                and self.config.verify_pre_flash_sum16
                and backup_bytes is not None
                and len(backup_bytes) == MPC555_ROM_SIZE
            ):
                pre_sum = bosch_mpc555_sum16(backup_bytes, plan.erase_start, plan.erase_end)
                self.verify_sum16_on_client(client, plan.erase_start, plan.erase_end, pre_sum)

            self._unlock_security(client, level=plan.security_level)
            self._check_not_cancelled(cancel_check, "before flash erase")

            program_fn = (
                self._program_full_non_bl_in_bl
                if plan.full_non_bl
                else self._program_dac_only_in_bl
            )
            written, payload_sum, full_sum = program_fn(
                client, plan, state=state, on_progress=on_progress, cancel_check=cancel_check
            )
            state.phase = "reset"
            state.bytes_written = written
            state.last_address = plan.erase_end
            state.commit_sentinel_written = True
            rebooted, post_ident = self._reset_and_verify_boot(client)
            ensure_post_reset_boot(
                plan,
                post_ident,
                written,
                verify_boot_after_reset=self.config.verify_boot_after_reset,
            )
            return build_write_report(
                plan,
                written=written,
                active_baud=active_baud,
                payload_sum=payload_sum,
                full_sum=full_sum,
                backup_sha=backup_sha,
                saved_path=saved_path,
                preflight=preflight,
                rebooted=rebooted,
                post_ident=post_ident,
            )
        except Exception as exc:
            if state.entered_bl_from_app and not state.flash_modified:
                self._best_effort_exit_unmodified_bootloader(client)
            if state.flash_modified and not isinstance(exc, TcmFlashWriteInterruptedError):
                raise wrap_write_interrupted(
                    exc,
                    message=f"TCM flash failed during {state.phase}",
                    mode=plan.mode,
                    phase=state.phase,
                    bytes_written=state.bytes_written,
                    last_address=state.last_address,
                    commit_sentinel_written=state.commit_sentinel_written,
                ) from exc
            raise
        finally:
            client.stop_communication()

    def write_image(  # noqa: PLR0913
        self,
        image: bytes | bytearray,
        *,
        allow_full_non_bl: bool | None = None,
        baudrate: int | None = None,
        data_format: int | None = None,
        security_level: TcmSecurityLevel | None = None,
        reference_image: bytes | bytearray | None = None,
        backup_path: Path | str | None = None,
        overwrite_backup: bool = False,
        on_progress: TcmProgressCallback | None = None,
        cancel_check: TcmCancelCheck | None = None,
    ) -> TcmFlashWriteReport:
        """Flash a TCM image (auto-selecting DAC-only vs full non-BL when ``None``)."""
        return self._run_write_workflow(
            image,
            full_non_bl=allow_full_non_bl,
            recovery=False,
            baudrate=baudrate,
            data_format=data_format,
            security_level=security_level,
            reference_image=reference_image,
            backup_path=backup_path,
            overwrite_backup=overwrite_backup,
            on_progress=on_progress,
            cancel_check=cancel_check,
        )

    def write_dac_calibration(  # noqa: PLR0913
        self,
        image: bytes | bytearray,
        *,
        baudrate: int | None = None,
        data_format: int | None = None,
        security_level: TcmSecurityLevel | None = None,
        reference_image: bytes | bytearray | None = None,
        backup_path: Path | str | None = None,
        overwrite_backup: bool = False,
        on_progress: TcmProgressCallback | None = None,
        cancel_check: TcmCancelCheck | None = None,
    ) -> TcmFlashWriteReport:
        """Commit-last independent 64 KiB ``DAC14933`` calibration flash."""
        return self._run_write_workflow(
            image,
            full_non_bl=False,
            recovery=False,
            baudrate=baudrate,
            data_format=data_format,
            security_level=security_level,
            reference_image=reference_image,
            backup_path=backup_path,
            overwrite_backup=overwrite_backup,
            on_progress=on_progress,
            cancel_check=cancel_check,
        )

    def write_full_non_bl(  # noqa: PLR0913
        self,
        image: bytes | bytearray,
        *,
        baudrate: int | None = None,
        data_format: int | None = None,
        security_level: TcmSecurityLevel | None = None,
        reference_image: bytes | bytearray | None = None,
        backup_path: Path | str | None = None,
        overwrite_backup: bool = False,
        on_progress: TcmProgressCallback | None = None,
        cancel_check: TcmCancelCheck | None = None,
    ) -> TcmFlashWriteReport:
        """Opt-in commit-last full non-bootloader flash (``0x010000..0x06FFFF``, 384 KiB)."""
        return self._run_write_workflow(
            image,
            full_non_bl=True,
            recovery=False,
            baudrate=baudrate,
            data_format=data_format,
            security_level=security_level,
            reference_image=reference_image,
            backup_path=backup_path,
            overwrite_backup=overwrite_backup,
            on_progress=on_progress,
            cancel_check=cancel_check,
        )

    def recover_tcm(  # noqa: PLR0913
        self,
        backup_image: bytes | bytearray,
        *,
        full_non_bl: bool | None = None,
        baudrate: int | None = None,
        data_format: int | None = None,
        security_level: TcmSecurityLevel | None = None,
        on_progress: TcmProgressCallback | None = None,
        cancel_check: TcmCancelCheck | None = None,
    ) -> TcmFlashWriteReport:
        """Recover a TCM stuck in resident KWP2000 bootloader from a verified backup image."""
        raw = bytes(backup_image)
        use_full = (len(raw) != MPC555_DAC_SIZE) if full_non_bl is None else bool(full_non_bl)
        return self._run_write_workflow(
            raw,
            full_non_bl=use_full,
            recovery=True,
            baudrate=baudrate,
            data_format=data_format,
            security_level=security_level,
            reference_image=None,
            backup_path=None,
            overwrite_backup=False,
            on_progress=on_progress,
            cancel_check=cancel_check,
        )

    def reboot(self) -> TcmIdentity | None:
        """Issue ``SID 0x11 0x01`` reset and optionally identify post-reset state."""
        client = self._make_client()
        try:
            client.start_communication()
            _rebooted, ident = self._reset_and_verify_boot(client)
            return ident
        finally:
            client.stop_communication()


__all__ = [
    "BoschGs19TcmFlasher",
]
