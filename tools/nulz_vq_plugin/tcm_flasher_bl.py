"""Bootloader KWP2000 primitives mixin for Bosch GS19 MPC555 K-Line flashing."""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING

from nulz_studio_sdk import NegativeResponseError, ProtocolError, TransportError

from .checksums_bosch import (
    MPC555_BOOT_END,
    MPC555_CBBB_START,
    MPC555_DAC_PAYLOAD_START,
    MPC555_DAC_SIZE,
    MPC555_DAC_START,
    MPC555_NON_BL_SIZE,
    MPC555_ROM_SIZE,
    MPC555_SENTINEL_SIZE,
    bosch_mpc555_sum16,
)
from .kwp2000_kline import (
    KWP_SESSION_PROGRAMMING,
    KWP_SID_ACCESS_TIMING,
    KWP_SID_ECU_RESET,
    KWP_SID_REQUEST_DOWNLOAD,
    KWP_SID_REQUEST_ROUTINE_RESULTS,
    KWP_SID_REQUEST_TRANSFER_EXIT,
    KWP_SID_SECURITY_ACCESS,
    KWP_SID_START_ROUTINE_BY_LOCAL_ID,
    KWP_SID_START_SESSION,
    KWP_SID_TRANSFER_DATA,
    Kwp2000KlineClient,
)
from .tcm_flasher_crypto import (
    SEC27_L1_KEY_SUB,
    SEC27_L1_SEED_SUB,
    SEC27_L2_KEY_SUB,
    SEC27_L2_SEED_SUB,
    derive_key_27_level1,
    derive_key_27_level2,
    feistel_encrypt_bytes,
)
from .tcm_flasher_types import (
    TcmCancelCheck,
    TcmFlasherConfig,
    TcmFlashNegativeResponseError,
    TcmFlashProtocolError,
    TcmFlashSafetyViolationError,
    TcmFlashThermalCutoffError,
    TcmIdentity,
    TcmProgressCallback,
    TcmSecurityLevel,
    TcmWriteMode,
    TcmWritePlan,
    TcmWriteSessionState,
    make_write_interrupted,
    wrap_write_interrupted,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_AT_IK2_TIMING_SET_PDU = bytes((KWP_SID_ACCESS_TIMING, 0x03, 0x00, 0xC8, 0x02, 0x14, 0x00))
_MAX_TRANSFER_PAYLOAD = 0xFE  # 0x00002A04 hard cap (254 B)
_SUPPORTED_DATA_FORMATS = frozenset({0x00, 0x02})
_ERASE_BLOCK_ALIGN = 0x8000  # 32 KiB CMF-A/B block size
_COMMIT_ZERO_64 = bytes(MPC555_SENTINEL_SIZE)
_COBB_PAYLOAD_END = 0x05FF7F
_COBB_COMMIT_ZERO_ADDR = 0x05FF80


class _BoschGs19BootloaderMixin:
    """KWP2000 Bootloader session, security, erase, download, sum16, and reset primitives."""

    if TYPE_CHECKING:
        config: TcmFlasherConfig
        _clock: Callable[[], float]
        _sleep: Callable[[float], None]

        @staticmethod
        def _kwp_req(
            client: Kwp2000KlineClient,
            pdu: bytes,
            *,
            context: str,
            timeout_s: float | None = None,
        ) -> bytes: ...

        def _identify_on_client(self, client: Kwp2000KlineClient) -> TcmIdentity: ...

    def _handoff_app_to_bootloader(
        self,
        client: Kwp2000KlineClient,
        *,
        state: TcmWriteSessionState | None = None,
    ) -> None:
        if client.active_baudrate != self.config.init_baudrate:
            client.recover_to_init_baud()
        self._kwp_req(
            client,
            bytes((KWP_SID_START_SESSION, KWP_SESSION_PROGRAMMING)),
            context="App 10 85 handoff",
        )
        if state is not None:
            state.entered_bl_from_app = True
        if self.config.handoff_delay_s > 0:
            self._sleep(float(self.config.handoff_delay_s))
        client.reset_to_init_baud()
        client.start_communication()

    def _best_effort_exit_unmodified_bootloader(self, client: Kwp2000KlineClient) -> None:
        """Issue best-effort ``SID 0x11 0x01`` to leave BL when flash was never modified."""
        with contextlib.suppress(Exception):
            try:
                self._kwp_req(
                    client,
                    bytes((KWP_SID_ECU_RESET, 0x01)),
                    context="11 01 unmodified BL exit",
                    timeout_s=0.8,
                )
            except Exception:  # noqa: BLE001
                client.recover_to_init_baud()
                self._kwp_req(
                    client,
                    bytes((KWP_SID_ECU_RESET, 0x01)),
                    context="11 01 unmodified BL exit",
                    timeout_s=0.8,
                )
            client.reset_to_init_baud()

    def _try_elevated_bl_session_85(self, client: Kwp2000KlineClient, target_baud: int) -> bool:
        timing = _AT_IK2_TIMING_SET_PDU if self.config.tighten_timings else None
        try:
            return client.switch_baudrate(
                session_id=KWP_SESSION_PROGRAMMING,
                target_baud=target_baud,
                timing_payload=timing,
                raise_on_nrc=True,
            )
        except NegativeResponseError as exc:
            if exc.nrc == 0x22:
                raise TcmFlashThermalCutoffError(
                    "Bootloader rejected SID 0x10 0x85 with NRC 0x22 "
                    "(PCB/AN50 temperature >= +80.1 degC); flash was not modified"
                ) from exc
            if exc.nrc != 0x31:
                raise TcmFlashNegativeResponseError(
                    exc.sid, exc.nrc, bytes((0x7F, exc.sid, exc.nrc)), context="BL 10 85"
                ) from exc
            client.recover_to_init_baud()
            return False

    def _enter_bootloader_session_85(
        self,
        client: Kwp2000KlineClient,
        *,
        already_in_bootloader: bool,
        target_baud: int,
        state: TcmWriteSessionState | None = None,
    ) -> int:
        if not already_in_bootloader:
            self._handoff_app_to_bootloader(client, state=state)
        if target_baud != self.config.init_baudrate and self._try_elevated_bl_session_85(
            client, target_baud
        ):
            return client.active_baudrate
        try:
            self._kwp_req(
                client,
                bytes((KWP_SID_START_SESSION, KWP_SESSION_PROGRAMMING)),
                context="BL 10 85",
            )
        except TcmFlashNegativeResponseError as exc:
            if exc.nrc == 0x22:
                raise TcmFlashThermalCutoffError(
                    "Bootloader rejected SID 0x10 0x85 with NRC 0x22 "
                    "(PCB/AN50 temperature >= +80.1 degC); flash was not modified"
                ) from exc
            raise
        return client.active_baudrate

    def _unlock_security(
        self,
        client: Kwp2000KlineClient,
        *,
        level: TcmSecurityLevel,
        extra: int = 0,
    ) -> None:
        if level == "level1":
            seed_sub, key_sub = SEC27_L1_SEED_SUB, SEC27_L1_KEY_SUB
            seed_req = (
                bytes((KWP_SID_SECURITY_ACCESS, seed_sub, extra & 0xFF))
                if extra
                else bytes((KWP_SID_SECURITY_ACCESS, seed_sub))
            )
        elif level == "level2":
            seed_sub, key_sub = SEC27_L2_SEED_SUB, SEC27_L2_KEY_SUB
            seed_req = bytes((KWP_SID_SECURITY_ACCESS, seed_sub))
        else:
            raise ValueError(f"unsupported TCM security level: {level!r}")

        seed_resp = self._kwp_req(client, seed_req, context=f"27 {seed_sub:02X}")
        if len(seed_resp) < 2 or seed_resp[1] != seed_sub:
            raise TcmFlashProtocolError(f"27 {seed_sub:02X} malformed reply: {seed_resp.hex()}")
        seed_bytes = seed_resp[2:]
        if seed_bytes in (b"\x00\x00", b"\x00\x00\x00\x00"):
            return
        if len(seed_bytes) != 4:
            raise TcmFlashProtocolError(
                f"27 {seed_sub:02X} expected 4-byte seed, got {len(seed_bytes)} B"
            )
        key4 = (
            derive_key_27_level1(seed_bytes, extra=extra)
            if level == "level1"
            else derive_key_27_level2(seed_bytes)
        )
        key_resp = self._kwp_req(
            client,
            bytes((KWP_SID_SECURITY_ACCESS, key_sub)) + key4,
            context=f"27 {key_sub:02X}",
        )
        if len(key_resp) < 2 or key_resp[1] != key_sub:
            raise TcmFlashProtocolError(f"27 {key_sub:02X} malformed reply: {key_resp.hex()}")

    def _poll_sum16_step(
        self,
        client: Kwp2000KlineClient,
        *,
        span_label: str,
        expected_sum16: int,
        deadline: float,
    ) -> bool:
        try:
            resp = self._kwp_req(
                client,
                bytes((KWP_SID_REQUEST_ROUTINE_RESULTS, 0x01)),
                context=f"33 01 {span_label}",
            )
        except TcmFlashNegativeResponseError as exc:
            if exc.nrc == 0x23:
                if self._clock() >= deadline:
                    raise TcmFlashProtocolError(f"33 01 sum16 timed out for {span_label}") from exc
                if self.config.sum16_poll_interval_s > 0:
                    self._sleep(float(self.config.sum16_poll_interval_s))
                return False
            if exc.nrc == 0xFA:
                raise TcmFlashProtocolError(
                    f"Bootloader sum16 mismatch (NRC 0xFA) over {span_label} "
                    f"(expected 0x{expected_sum16:04X})"
                ) from exc
            raise
        if len(resp) < 2 or resp[1] != 0x01:
            raise TcmFlashProtocolError(f"33 01 unexpected reply: {resp.hex()}")
        return True

    def verify_sum16_on_client(
        self,
        client: Kwp2000KlineClient,
        start: int,
        end_inclusive: int,
        expected_sum16: int,
    ) -> None:
        """Run bootloader ``SID 0x31 0x01`` + ``SID 0x33 0x01`` over ``[start..end_inclusive]``."""
        span_label = f"0x{start:06X}..0x{end_inclusive:06X}"
        req = (
            bytes((KWP_SID_START_ROUTINE_BY_LOCAL_ID, 0x01))
            + start.to_bytes(3, "big")
            + end_inclusive.to_bytes(3, "big")
            + (expected_sum16 & 0xFFFF).to_bytes(2, "big")
        )
        self._kwp_req(client, req, context=f"31 01 {span_label}")
        deadline = self._clock() + max(0.5, float(self.config.sum16_timeout_s))
        max_timeouts = max(1, int(self.config.max_retries))
        timeouts = 0
        while True:
            try:
                done = self._poll_sum16_step(
                    client,
                    span_label=span_label,
                    expected_sum16=expected_sum16,
                    deadline=deadline,
                )
            except TcmFlashProtocolError:
                raise
            except (ProtocolError, TransportError) as exc:
                timeouts += 1
                if timeouts > max_timeouts or self._clock() >= deadline:
                    raise TcmFlashProtocolError(
                        f"33 01 sum16 lost contact after {timeouts} attempts: {exc}"
                    ) from exc
                client.flush()
                if self.config.sum16_poll_interval_s > 0:
                    self._sleep(float(self.config.sum16_poll_interval_s))
                continue
            timeouts = 0
            if done:
                return

    def _poll_erase_step(
        self,
        client: Kwp2000KlineClient,
        *,
        start: int,
        span_label: str,
        mode: TcmWriteMode,
        deadline: float,
    ) -> bool:
        try:
            resp = self._kwp_req(
                client,
                bytes((KWP_SID_REQUEST_ROUTINE_RESULTS, 0x02)),
                context=f"33 02 {span_label}",
            )
        except TcmFlashNegativeResponseError as exc:
            if exc.nrc == 0xFB:
                if self._clock() >= deadline:
                    raise make_write_interrupted(
                        f"33 02 erase timed out for {span_label}",
                        mode=mode,
                        phase="erase",
                        last_address=start,
                    ) from exc
                if self.config.erase_poll_interval_s > 0:
                    self._sleep(float(self.config.erase_poll_interval_s))
                return False
            raise make_write_interrupted(
                f"Erase failed for {span_label}: {exc}",
                mode=mode,
                phase="erase",
                last_address=start,
                nrc=exc.nrc,
            ) from exc
        if len(resp) < 2 or resp[1] != 0x02:
            raise make_write_interrupted(
                f"33 02 unexpected reply: {resp.hex()}",
                mode=mode,
                phase="erase",
                last_address=start,
            )
        return True

    def _start_erase_routine(  # noqa: PLR0913
        self,
        client: Kwp2000KlineClient,
        start: int,
        end_inclusive: int,
        span_label: str,
        *,
        mode: TcmWriteMode,
        state: TcmWriteSessionState,
    ) -> None:
        if start < MPC555_BOOT_END or end_inclusive >= MPC555_ROM_SIZE or end_inclusive < start:
            raise TcmFlashSafetyViolationError(
                f"Refusing erase {span_label}: must stay inside non-bootloader flash "
                "[0x010000..0x06FFFF]"
            )
        if (start & (_ERASE_BLOCK_ALIGN - 1)) != 0 or (
            (end_inclusive + 1) & (_ERASE_BLOCK_ALIGN - 1)
        ) != 0:
            raise TcmFlashSafetyViolationError(
                f"Erase range {span_label} is not 32 KiB block-aligned"
            )
        req = (
            bytes((KWP_SID_START_ROUTINE_BY_LOCAL_ID, 0x02))
            + start.to_bytes(3, "big")
            + end_inclusive.to_bytes(3, "big")
        )
        try:
            self._kwp_req(client, req, context=f"31 02 {span_label}")
        except TcmFlashNegativeResponseError:
            raise
        except (ProtocolError, TransportError) as exc:
            state.flash_modified = True
            state.phase = "erase"
            state.last_address = start
            raise wrap_write_interrupted(
                exc,
                message=f"31 02 erase transport error for {span_label}",
                mode=mode,
                phase="erase",
                bytes_written=0,
                last_address=start,
                commit_sentinel_written=False,
            ) from exc
        state.flash_modified = True
        state.phase = "erase"
        state.last_address = start

    def _erase_flash_range(
        self,
        client: Kwp2000KlineClient,
        start: int,
        end_inclusive: int,
        *,
        mode: TcmWriteMode,
        state: TcmWriteSessionState,
    ) -> None:
        span_label = f"0x{start:06X}..0x{end_inclusive:06X}"
        self._start_erase_routine(client, start, end_inclusive, span_label, mode=mode, state=state)
        deadline = self._clock() + max(1.0, float(self.config.erase_timeout_s))
        max_timeouts = max(1, int(self.config.max_retries))
        timeouts = 0
        while True:
            try:
                done = self._poll_erase_step(
                    client,
                    start=start,
                    span_label=span_label,
                    mode=mode,
                    deadline=deadline,
                )
            except TcmFlashProtocolError:
                raise
            except (ProtocolError, TransportError) as exc:
                timeouts += 1
                if timeouts > max_timeouts or self._clock() >= deadline:
                    raise make_write_interrupted(
                        f"33 02 erase lost contact after {timeouts} attempts: {exc}",
                        mode=mode,
                        phase="erase",
                        last_address=start,
                    ) from exc
                client.flush()
                if self.config.erase_poll_interval_s > 0:
                    self._sleep(float(self.config.erase_poll_interval_s))
                continue
            timeouts = 0
            if done:
                return

    def _request_download(  # noqa: PLR0913
        self,
        client: Kwp2000KlineClient,
        plan: TcmWritePlan,
        start_addr: int,
        size: int,
        *,
        phase: str,
        commit_sentinel_written: bool,
        progress_base: int,
    ) -> int:
        req34 = (
            bytes((KWP_SID_REQUEST_DOWNLOAD,))
            + start_addr.to_bytes(3, "big")
            + bytes((plan.data_format & 0xFF,))
            + size.to_bytes(3, "big")
        )
        try:
            resp34 = self._kwp_req(client, req34, context=f"34 0x{start_addr:06X}[{size}]")
        except (ProtocolError, TransportError) as exc:
            raise wrap_write_interrupted(
                exc,
                message=f"SID 0x34 rejected at 0x{start_addr:06X}",
                mode=plan.mode,
                phase=phase,
                bytes_written=progress_base,
                last_address=start_addr,
                commit_sentinel_written=commit_sentinel_written,
            ) from exc
        ecu_max_block = resp34[1] if len(resp34) >= 2 and resp34[1] >= 8 else 0xFF
        max_chunk = min(
            int(self.config.transfer_chunk_size), ecu_max_block - 1, _MAX_TRANSFER_PAYLOAD
        )
        if plan.data_format == 0x02:
            max_chunk = (max_chunk // 4) * 4
        if max_chunk < 4:
            raise make_write_interrupted(
                f"invalid transfer chunk size {max_chunk}",
                mode=plan.mode,
                phase=phase,
                bytes_written=progress_base,
                last_address=start_addr,
                commit_sentinel_written=commit_sentinel_written,
            )
        return max_chunk

    def _download_region(  # noqa: PLR0913
        self,
        client: Kwp2000KlineClient,
        plan: TcmWritePlan,
        start_addr: int,
        payload: bytes,
        *,
        phase: str,
        marks_commit_sentinel: bool,
        state: TcmWriteSessionState,
        progress_base: int,
        progress_total: int,
        on_progress: TcmProgressCallback | None,
        cancel_check: TcmCancelCheck | None,
    ) -> int:
        size = len(payload)
        if start_addr < MPC555_BOOT_END or start_addr + size > MPC555_ROM_SIZE:
            raise TcmFlashSafetyViolationError(
                f"Download span 0x{start_addr:06X}[{size}] outside non-bootloader flash"
            )
        if plan.data_format not in _SUPPORTED_DATA_FORMATS:
            raise ValueError(
                f"unsupported SID 0x34 data_format 0x{plan.data_format:02X} (expected 0x00 or 0x02)"
            )
        state.phase = phase
        state.last_address = start_addr
        wire_payload = (
            feistel_encrypt_bytes(payload) if plan.data_format == 0x02 else bytes(payload)
        )
        max_chunk = self._request_download(
            client,
            plan,
            start_addr,
            size,
            phase=phase,
            commit_sentinel_written=state.commit_sentinel_written,
            progress_base=progress_base,
        )
        sent = 0
        while sent < size:
            if cancel_check is not None and cancel_check():
                raise make_write_interrupted(
                    f"Transfer cancelled during {phase} at 0x{start_addr + sent:06X}",
                    mode=plan.mode,
                    phase=phase,
                    bytes_written=progress_base + sent,
                    last_address=start_addr + sent,
                    commit_sentinel_written=state.commit_sentinel_written,
                )
            step = min(max_chunk, size - sent)
            chunk = wire_payload[sent : sent + step]
            if marks_commit_sentinel:
                state.commit_sentinel_written = True
            try:
                self._kwp_req(
                    client,
                    bytes((KWP_SID_TRANSFER_DATA,)) + chunk,
                    context=f"36 0x{start_addr + sent:06X}[{step}]",
                )
            except (ProtocolError, TransportError) as exc:
                raise wrap_write_interrupted(
                    exc,
                    message=f"SID 0x36 failed during {phase} at 0x{start_addr + sent:06X}",
                    mode=plan.mode,
                    phase=phase,
                    bytes_written=progress_base + sent,
                    last_address=start_addr + sent,
                    commit_sentinel_written=state.commit_sentinel_written,
                ) from exc
            sent += step
            state.bytes_written = progress_base + sent
            state.last_address = start_addr + sent
            if on_progress is not None:
                on_progress(
                    progress_base + sent,
                    progress_total,
                    f"Writing {phase} 0x{start_addr + sent:06X}",
                )

        try:
            self._kwp_req(client, bytes((KWP_SID_REQUEST_TRANSFER_EXIT,)), context=f"37 {phase}")
        except (ProtocolError, TransportError) as exc:
            raise wrap_write_interrupted(
                exc,
                message=f"SID 0x37 failed after {phase}",
                mode=plan.mode,
                phase=phase,
                bytes_written=progress_base + sent,
                last_address=start_addr + sent,
                commit_sentinel_written=state.commit_sentinel_written,
            ) from exc
        return sent

    def _reset_and_verify_boot(self, client: Kwp2000KlineClient) -> tuple[bool, TcmIdentity | None]:
        self._kwp_req(client, bytes((KWP_SID_ECU_RESET, 0x01)), context="11 01")
        client.reset_to_init_baud()
        if not self.config.verify_boot_after_reset:
            return True, None
        attempts = max(1, int(self.config.post_reset_attempts))
        for _ in range(attempts):
            if self.config.post_reset_delay_s > 0:
                self._sleep(float(self.config.post_reset_delay_s))
            try:
                post_ident = self._identify_on_client(client)
            except (ProtocolError, TransportError):
                client.reset_to_init_baud()
            else:
                return True, post_ident
        return True, None

    def _verify_sum16_or_interrupt(  # noqa: PLR0913
        self,
        client: Kwp2000KlineClient,
        spans: tuple[tuple[int, int, int], ...],
        *,
        mode: TcmWriteMode,
        phase: str,
        bytes_written: int,
        commit_sentinel_written: bool,
        failure_prefix: str,
    ) -> None:
        try:
            for start, end_incl, expected in spans:
                self.verify_sum16_on_client(client, start, end_incl, expected)
        except (ProtocolError, TransportError) as exc:
            raise make_write_interrupted(
                f"{failure_prefix}: {exc}",
                mode=mode,
                phase=phase,
                bytes_written=bytes_written,
                last_address=spans[-1][1],
                commit_sentinel_written=commit_sentinel_written,
            ) from exc

    def _program_dac_only_in_bl(
        self,
        client: Kwp2000KlineClient,
        plan: TcmWritePlan,
        *,
        state: TcmWriteSessionState,
        on_progress: TcmProgressCallback | None,
        cancel_check: TcmCancelCheck | None,
    ) -> tuple[int, int, int]:
        rel = MPC555_DAC_START - plan.validation.base_address
        dac_64k = plan.raw[rel : rel + MPC555_DAC_SIZE]
        payload = dac_64k[0x80:]
        sum_payload = bosch_mpc555_sum16(
            dac_64k, MPC555_DAC_PAYLOAD_START, 0x06FFFF, base_address=MPC555_DAC_START
        )
        sum_full = bosch_mpc555_sum16(
            dac_64k, MPC555_DAC_START, 0x06FFFF, base_address=MPC555_DAC_START
        )
        total_write = len(payload) + MPC555_SENTINEL_SIZE

        self._erase_flash_range(client, MPC555_DAC_START, 0x06FFFF, mode=plan.mode, state=state)
        written = self._download_region(
            client,
            plan,
            MPC555_DAC_PAYLOAD_START,
            payload,
            phase="dac_payload",
            marks_commit_sentinel=False,
            state=state,
            progress_base=0,
            progress_total=total_write,
            on_progress=on_progress,
            cancel_check=cancel_check,
        )
        self._verify_sum16_or_interrupt(
            client,
            ((MPC555_DAC_PAYLOAD_START, 0x06FFFF, sum_payload),),
            mode=plan.mode,
            phase="verify_dac_payload",
            bytes_written=written,
            commit_sentinel_written=False,
            failure_prefix="DAC14933 payload sum16 verification failed before commit",
        )
        written += self._download_region(
            client,
            plan,
            MPC555_DAC_START,
            _COMMIT_ZERO_64,
            phase="dac_commit_sentinel",
            marks_commit_sentinel=True,
            state=state,
            progress_base=written,
            progress_total=total_write,
            on_progress=on_progress,
            cancel_check=None,
        )
        self._verify_sum16_or_interrupt(
            client,
            ((MPC555_DAC_START, 0x06FFFF, sum_full),),
            mode=plan.mode,
            phase="verify_dac_full",
            bytes_written=written,
            commit_sentinel_written=True,
            failure_prefix="DAC14933 full 64 KiB sum16 verification failed after commit",
        )
        return written, sum_payload, sum_full

    def _program_full_non_bl_in_bl(
        self,
        client: Kwp2000KlineClient,
        plan: TcmWritePlan,
        *,
        state: TcmWriteSessionState,
        on_progress: TcmProgressCallback | None,
        cancel_check: TcmCancelCheck | None,
    ) -> tuple[int, int, int]:
        rel = MPC555_CBBB_START - plan.validation.base_address
        non_bl = plan.raw[rel : rel + MPC555_NON_BL_SIZE]
        seg1_start = 0x010080
        seg1 = non_bl[seg1_start - MPC555_CBBB_START : _COBB_PAYLOAD_END - MPC555_CBBB_START + 1]
        seg2 = non_bl[MPC555_DAC_PAYLOAD_START - MPC555_CBBB_START :]

        sum_seg1 = bosch_mpc555_sum16(
            non_bl, seg1_start, _COBB_PAYLOAD_END, base_address=MPC555_CBBB_START
        )
        sum_seg2 = bosch_mpc555_sum16(
            non_bl, MPC555_DAC_PAYLOAD_START, 0x06FFFF, base_address=MPC555_CBBB_START
        )
        sum_full = bosch_mpc555_sum16(
            non_bl, MPC555_CBBB_START, 0x06FFFF, base_address=MPC555_CBBB_START
        )
        total_write = len(seg1) + len(seg2) + 3 * MPC555_SENTINEL_SIZE

        self._erase_flash_range(client, MPC555_CBBB_START, 0x06FFFF, mode=plan.mode, state=state)
        written = self._download_region(
            client,
            plan,
            seg1_start,
            seg1,
            phase="cbbb_cobb_payload",
            marks_commit_sentinel=False,
            state=state,
            progress_base=0,
            progress_total=total_write,
            on_progress=on_progress,
            cancel_check=cancel_check,
        )
        written += self._download_region(
            client,
            plan,
            MPC555_DAC_PAYLOAD_START,
            seg2,
            phase="dac_payload",
            marks_commit_sentinel=False,
            state=state,
            progress_base=written,
            progress_total=total_write,
            on_progress=on_progress,
            cancel_check=cancel_check,
        )
        self._verify_sum16_or_interrupt(
            client,
            (
                (seg1_start, _COBB_PAYLOAD_END, sum_seg1),
                (MPC555_DAC_PAYLOAD_START, 0x06FFFF, sum_seg2),
            ),
            mode=plan.mode,
            phase="verify_non_bl_payload",
            bytes_written=written,
            commit_sentinel_written=False,
            failure_prefix="Non-BL payload sum16 verification failed before commit",
        )
        for sentinel_addr, sentinel_phase in (
            (MPC555_DAC_START, "dac_commit_sentinel"),
            (_COBB_COMMIT_ZERO_ADDR, "cobb_commit_sentinel"),
            (MPC555_CBBB_START, "cbbb_commit_sentinel"),
        ):
            written += self._download_region(
                client,
                plan,
                sentinel_addr,
                _COMMIT_ZERO_64,
                phase=sentinel_phase,
                marks_commit_sentinel=(sentinel_addr == MPC555_CBBB_START),
                state=state,
                progress_base=written,
                progress_total=total_write,
                on_progress=on_progress,
                cancel_check=None,
            )
        self._verify_sum16_or_interrupt(
            client,
            ((MPC555_CBBB_START, 0x06FFFF, sum_full),),
            mode=plan.mode,
            phase="verify_non_bl_full",
            bytes_written=written,
            commit_sentinel_written=True,
            failure_prefix="Full non-BL sum16 verification failed after commit",
        )
        return written, sum_seg2, sum_full


__all__ = ["_BoschGs19BootloaderMixin"]
