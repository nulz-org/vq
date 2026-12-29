"""Silicon-accurate in-memory Bosch GS19 MPC555 TCM K-Line KWP2000 simulator.

Models both Application (``COBB0202``) and resident Bootloader (``BB020209``)
behavior verified on ``31000-JK04C`` / ``31000-JK04D`` for offline E2E flash,
preflight, thermal ``NRC 0x22``, baud tolerance, Feistel ``0xB443F44C``, and
interrupted-transfer recovery testing.
"""

from __future__ import annotations

import struct
from collections import deque
from typing import TYPE_CHECKING

from .checksums_bosch import (
    MPC555_BOOT_END,
    MPC555_ROM_SIZE,
    MPC555_SRAM_SIZE,
    MPC555_SRAM_START,
    bosch_mpc555_sum16,
    crc16_xmodem,
)
from .kwp2000_kline import (
    KWP_INIT_BAUDRATE,
    KWP_SID_ACCESS_TIMING,
    KWP_SID_ECU_RESET,
    KWP_SID_READ_DATA_BY_COMMON_ID,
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
    _decode_kwp2000_frame,
    _encode_kwp2000_frame,
)
from .tcm_flasher_crypto import (
    AN50_NRC22_RAW_THRESHOLD,
    AN50_SRAM_PCB_TEMP_C_P40,
    AN50_SRAM_PCB_TEMP_MV,
    AN50_WDG_RAW_THRESHOLD,
    SEC27_L1_KEY_SUB,
    SEC27_L1_SEED_SUB,
    SEC27_L2_SEED_SUB,
    an50_raw_to_celsius,
    celsius_to_an50_raw,
    decode_mpc555_baud_selector,
    derive_key_27_level1,
    derive_key_27_level2,
    feistel_decrypt_bytes,
    validate_mpc555_baudrate,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_BOOT_DESCRIPTORS: tuple[tuple[int, int, int | None], ...] = (
    (0x010080, 0x0107C8, 0x00FFE4),  # CBBB checked by 0x0000A364
    (0x0107DC, 0x05FF6C, 0x0105B8),  # COBB checked by 0x00010258
    (0x060080, 0x06FFEC, 0x0105C0),  # DAC  checked by 0x00010258
)
_BOOT_SENTINELS: tuple[tuple[int, int], ...] = (
    (0x010000, 0x00),
    (0x010040, 0xFF),
    (0x05FF80, 0x00),
    (0x05FFC0, 0xFF),
    (0x060000, 0x00),
    (0x060040, 0xFF),
)
_BL_SID1A_IDS: dict[int, bytes] = {
    0x8A: b"BB020209",
    0x8B: b"BOSCH GS19 MPC555 CC_OFF",
    0x8C: b"BDM_RBWERK 1270H00114 000000000000000000000000",
}


class BoschGs19TcmSimulator:
    """In-memory ``_KlineConnection`` modeling a ``31000-JK04C`` Bosch GS19 MPC555 TCM."""

    has_hardware_checksum = False

    def __init__(  # noqa: PLR0913
        self,
        flash_image: bytes | bytearray,
        *,
        hw_id: str = "JK04C",
        cal_id: str = "RX2339",
        in_bootloader: bool = False,
        pcb_temp_c: float = 35.0,
        battery_voltage_v: float = 12.6,
        adapter_voltage_v: float | None = 12.6,
    ) -> None:
        raw = bytes(flash_image)
        if len(raw) != MPC555_ROM_SIZE:
            raise ValueError(
                f"BoschGs19TcmSimulator requires {MPC555_ROM_SIZE}-byte flash image, got {len(raw)}"
            )
        self.flash = bytearray(raw)
        self.sram = bytearray(MPC555_SRAM_SIZE)
        self.hw_id = hw_id
        self.cal_id = cal_id
        self.in_bootloader = bool(in_bootloader)
        self.session: int = 0x81
        self.comm_active = False
        self.ecu_baudrate = KWP_INIT_BAUDRATE
        self.host_baudrate = KWP_INIT_BAUDRATE

        self._init_vehicle_state(pcb_temp_c, battery_voltage_v, adapter_voltage_v)
        self._init_bootloader_state()
        self._init_fault_hooks()

        self.rx_pdus: list[bytes] = []
        self.erase_history: list[tuple[int, int]] = []
        self.download_history: list[tuple[int, int, int]] = []
        self.baud_history: list[int] = [KWP_INIT_BAUDRATE]
        self._rx_queue: deque[bytes] = deque()
        self._sync_an50_sram()

    def _init_vehicle_state(
        self, pcb_temp_c: float, battery_voltage_v: float, adapter_voltage_v: float | None
    ) -> None:
        self.engine_rpm: float = 0.0
        self.vss_at_kmh: float = 0.0
        self.vss_mtr_kmh: float = 0.0
        self.vehicle_speed_kmh: float = 0.0
        self.output_rev_rpm: float = 0.0
        self.input_speed_rpm: float = 0.0
        self.selector_raw: int = 0x84
        self.battery_voltage_v: float = float(battery_voltage_v)
        self.adapter_voltage_v: float | None = adapter_voltage_v
        self.atf_temp_1_c: float = float(pcb_temp_c)
        self.atf_temp_2_c: float = float(pcb_temp_c)
        self.an50_raw: int = celsius_to_an50_raw(pcb_temp_c)
        self.an50_mv_override: int | None = None
        self.vpp_present: bool = True

    def _init_bootloader_state(self) -> None:
        self.security_mask: int = 0x01
        self._pending_seed_sub: int | None = None
        self._pending_seed: bytes = b""
        self._pending_extra: int = 0
        self.sec27_fail_count: int = 0
        self.sec27_locked_until_reset: bool = False
        self.sec27_seed_counter: int = 0x12345678
        self._erase_polls_remaining: int = 0
        self._erase_pending_error_nrc: int | None = None
        self._sum16_polls_remaining: int = 0
        self._sum16_match: bool | None = None
        self._dl_active: bool = False
        self._dl_addr: int = 0
        self._dl_remaining: int = 0
        self._dl_fmt: int = 0
        self._dl_chunks_seen: int = 0

    def _init_fault_hooks(self) -> None:
        self.erase_pending_polls: int = 2
        self.sum16_pending_polls: int = 2
        self.abort_after_transfer_chunks: int | None = None
        self.inject_transfer_nrc: int | None = None
        self.inject_sum16_mismatch: bool = False
        self.drop_baud_switch_tester_present: bool = False

    def set_pcb_temp_c(self, temp_c: float) -> None:
        self.an50_raw = celsius_to_an50_raw(temp_c)
        self.atf_temp_1_c = float(temp_c)
        self.atf_temp_2_c = float(temp_c)
        self._sync_an50_sram()

    def _sync_an50_sram(self) -> None:
        mv = (
            self.an50_mv_override
            if self.an50_mv_override is not None
            else round(self.an50_raw * 5000.0 / 1023.0)
        )
        mv = max(0, min(65535, mv))
        struct.pack_into(">H", self.sram, AN50_SRAM_PCB_TEMP_MV - MPC555_SRAM_START, mv)
        temp_c = round(an50_raw_to_celsius(self.an50_raw))
        self.sram[AN50_SRAM_PCB_TEMP_C_P40 - MPC555_SRAM_START] = max(0, min(255, temp_c + 40))

    # ------------------------------------------------------------------
    # _KlineConnection interface
    # ------------------------------------------------------------------

    def read_battery_voltage(self) -> float | None:
        return self.adapter_voltage_v

    def set_baudrate(self, baudrate: int) -> None:
        self.host_baudrate = int(baudrate)

    def flush(self) -> None:
        self._rx_queue.clear()

    def fast_init(self, start_frame: bytes) -> bytes:
        self.write_bytes(start_frame)
        return self._rx_queue.popleft() if self._rx_queue else b""

    def read_kline_message(self, *, timeout_s: float = 1.0) -> bytes:
        _ = timeout_s
        return self._rx_queue.popleft() if self._rx_queue else b""

    def read_bytes(self, size: int, *, timeout_s: float = 1.0) -> bytes:
        _ = timeout_s
        if not self._rx_queue:
            return b""
        buf = self._rx_queue.popleft()
        if len(buf) <= size:
            return buf
        self._rx_queue.appendleft(buf[size:])
        return buf[:size]

    def write_bytes(self, data: bytes) -> None:
        frame = _decode_kwp2000_frame(bytes(data), has_checksum=True)
        if frame.target != KWP_TCM_TARGET_ADDR or self.host_baudrate != self.ecu_baudrate:
            return
        pdu = frame.payload
        self.rx_pdus.append(pdu)
        resp = self._dispatch(pdu)
        if resp is not None:
            encoded = _encode_kwp2000_frame(
                resp,
                target=KWP_TESTER_SOURCE_ADDR,
                source=KWP_TCM_TARGET_ADDR,
                include_checksum=True,
            )
            self._rx_queue.append(encoded)

    # ------------------------------------------------------------------
    # Boot validation (0x0000A364 + 0x00010258)
    # ------------------------------------------------------------------

    def check_boot_valid(self) -> bool:
        """Evaluate exact ``0x0000A364`` (CBBB) and ``0x00010258`` (COBB/DAC) boot checks."""
        for addr, expected_fill in _BOOT_SENTINELS:
            if any(b != expected_fill for b in self.flash[addr : addr + 64]):
                return False
        for start_off, end_off, ref_off in _BOOT_DESCRIPTORS:
            s_tag = bytes(self.flash[start_off : start_off + 8])
            e_tag = bytes(self.flash[end_off : end_off + 8])
            s_peer, s_pad = struct.unpack_from(">IH", self.flash, start_off + 8)
            e_peer, e_pad = struct.unpack_from(">IH", self.flash, end_off + 8)
            if (
                s_tag != e_tag
                or s_peer != end_off
                or e_peer != start_off
                or s_pad != 0xFFFF
                or e_pad != 0xFFFF
                or (ref_off is not None and s_tag != bytes(self.flash[ref_off : ref_off + 8]))
            ):
                return False
            for off in (start_off, end_off):
                stored = struct.unpack_from(">H", self.flash, off + 14)[0]
                if stored != crc16_xmodem(self.flash[off : off + 14]):
                    return False
        return True

    def power_cycle(self) -> None:
        """Reset ECU and evaluate boot handoff (falls into resident KWP BL if invalid)."""
        self.comm_active = False
        self.session = 0x81
        self.ecu_baudrate = KWP_INIT_BAUDRATE
        self._init_bootloader_state()
        self.in_bootloader = not self.check_boot_valid()

    def _enter_bootloader_from_app(self) -> None:
        self.in_bootloader = True
        self.comm_active = False
        self.session = 0x81
        self.ecu_baudrate = KWP_INIT_BAUDRATE
        self.security_mask = 0x01
        self._pending_seed_sub = None
        self._dl_active = False
        if self.an50_raw >= AN50_WDG_RAW_THRESHOLD:
            self.power_cycle()

    # ------------------------------------------------------------------
    # KWP2000 dispatcher
    # ------------------------------------------------------------------

    @staticmethod
    def _neg(sid: int, nrc: int) -> bytes:
        return bytes((0x7F, sid & 0xFF, nrc & 0xFF))

    def _handle_start_comm(self, _pdu: bytes) -> bytes:
        self.comm_active = True
        self.session = 0x81
        return bytes((0xC1, 0xDF, 0x8F)) if self.in_bootloader else bytes((0xC1, 0xEF, 0x8F))

    def _handle_stop_comm(self, _pdu: bytes) -> bytes:
        self.comm_active = False
        self.session = 0x81
        self.ecu_baudrate = KWP_INIT_BAUDRATE
        return bytes((0xC2,))

    def _handle_tester_present(self, _pdu: bytes) -> bytes | None:
        if self.drop_baud_switch_tester_present and self.ecu_baudrate != KWP_INIT_BAUDRATE:
            return None
        return bytes((0x7E,))

    @staticmethod
    def _handle_access_timing(pdu: bytes) -> bytes:
        return bytes((0xC3, pdu[1] if len(pdu) > 1 else 0x03))

    def _handle_ecu_reset(self, pdu: bytes) -> bytes:
        if len(pdu) != 2 or pdu[1] != 0x01:
            return self._neg(KWP_SID_ECU_RESET, 0x12)
        self.power_cycle()
        return bytes((0x51,))

    def _dispatch(self, pdu: bytes) -> bytes | None:
        if not pdu:
            return None
        sid = pdu[0]
        common: dict[int, Callable[[bytes], bytes | None]] = {
            KWP_SID_START_COMM: self._handle_start_comm,
            KWP_SID_STOP_COMM: self._handle_stop_comm,
            KWP_SID_TESTER_PRESENT: self._handle_tester_present,
            KWP_SID_ACCESS_TIMING: self._handle_access_timing,
            KWP_SID_START_SESSION: self._handle_sid10,
            KWP_SID_ECU_RESET: self._handle_ecu_reset,
            KWP_SID_READ_ECU_ID: self._handle_sid1a,
        }
        handler = common.get(sid)
        if handler is not None:
            return handler(pdu)
        return self._dispatch_bootloader(pdu) if self.in_bootloader else self._dispatch_app(pdu)

    @staticmethod
    def _parse_sid10_baud(pdu: bytes) -> tuple[int | None, int | None]:
        if len(pdu) == 2:
            return None, None
        selector = pdu[2:]
        if len(selector) not in (1, 4):
            return None, 0x12
        decoded = decode_mpc555_baud_selector(selector)
        if decoded <= 0:
            return None, 0x31
        try:
            validate_mpc555_baudrate(decoded)
        except ValueError:
            return None, 0x31
        return decoded, None

    def _handle_app_sid10(self, pdu: bytes, sess: int, new_baud: int | None) -> bytes:
        if sess == 0x85:
            self._enter_bootloader_from_app()
            return bytes((0x50, 0x85))
        self.session = sess
        if new_baud is not None:
            self.ecu_baudrate = new_baud
            self.baud_history.append(new_baud)
            return bytes((0x50, sess, pdu[2]))
        return bytes((0x50, sess))

    def _handle_sid10(self, pdu: bytes) -> bytes:
        if len(pdu) < 2 or pdu[1] not in (0x81, 0x84, 0x85):
            return self._neg(0x10, 0x12)
        sess = pdu[1]
        new_baud, err_nrc = self._parse_sid10_baud(pdu)
        if err_nrc is not None:
            return self._neg(0x10, err_nrc)
        if not self.in_bootloader:
            return self._handle_app_sid10(pdu, sess, new_baud)
        if sess in (0x84, 0x85) and self.an50_raw >= AN50_NRC22_RAW_THRESHOLD:
            return self._neg(0x10, 0x22)
        self.session = sess
        if new_baud is not None:
            self.ecu_baudrate = new_baud
            self.baud_history.append(new_baud)
        return bytes((0x50,)) + pdu[1:]

    def _handle_sid1a(self, pdu: bytes) -> bytes:
        if len(pdu) != 2:
            return self._neg(0x1A, 0x12)
        sub = pdu[1]
        if self.in_bootloader:
            txt = _BL_SID1A_IDS.get(sub)
            return bytes((0x5A, sub)) + txt if txt is not None else self._neg(0x1A, 0x12)
        app_ids = {
            0x81: b"\x5a\x00" + self.hw_id.encode("ascii"),
            0x84: b"\x5a" + self.cal_id.encode("ascii"),
            0x95: b"\x5a\x95149149C3333",
        }
        return app_ids.get(sub, self._neg(0x1A, 0x12))

    def _dispatch_app(self, pdu: bytes) -> bytes:
        sid = pdu[0]
        if sid == KWP_SID_READ_MEM_BY_ADDR:
            return self._handle_app_sid23(pdu)
        if sid == KWP_SID_READ_DATA_BY_COMMON_ID:
            return self._handle_app_sid22(pdu)
        return self._neg(sid, 0x11)

    def _handle_app_sid23(self, pdu: bytes) -> bytes:
        if len(pdu) != 5:
            return self._neg(0x23, 0x13)
        self._sync_an50_sram()
        addr = (pdu[1] << 16) | (pdu[2] << 8) | pdu[3]
        size = pdu[4]
        if size == 0 or size > 63:
            return self._neg(0x23, 0x31)
        if addr >= 0 and addr + size <= MPC555_ROM_SIZE:
            return bytes((0x63,)) + bytes(self.flash[addr : addr + size])
        if addr >= MPC555_SRAM_START and addr + size <= MPC555_SRAM_START + MPC555_SRAM_SIZE:
            off = addr - MPC555_SRAM_START
            return bytes((0x63,)) + bytes(self.sram[off : off + size])
        return self._neg(0x23, 0x31)

    def _handle_app_sid22(self, pdu: bytes) -> bytes:
        if len(pdu) != 5 or pdu[3] != 0x04 or pdu[4] != 0x01:
            return self._neg(0x22, 0x13)
        did = (pdu[1] << 8) | pdu[2]
        values: dict[int, int] = {
            0x1101: max(0, min(255, round(self.vss_at_kmh))),
            0x1102: max(0, min(255, round(self.vss_mtr_kmh))),
            0x1103: max(0, min(255, round(self.output_rev_rpm / 32.0))),
            0x1104: max(0, min(255, round(self.input_speed_rpm / 32.0))),
            0x1107: max(0, min(255, round(self.engine_rpm / 32.0))),
            0x110B: max(0, min(255, round(self.atf_temp_1_c + 40.0))),
            0x110C: max(0, min(255, round(self.atf_temp_2_c + 40.0))),
            0x110F: max(0, min(255, round(self.battery_voltage_v / 0.08))),
            0x113C: max(0, min(255, round(self.vehicle_speed_kmh))),
            0x130A: self.selector_raw & 0xFF,
        }
        if did not in values:
            return self._neg(0x22, 0x31)
        val = values[did]
        if (did & 0xFF00) == 0x1300:
            return bytes((0x62, pdu[1], pdu[2], val, 0xFF))
        return bytes((0x62, pdu[1], pdu[2], val))

    # ------------------------------------------------------------------
    # Bootloader services
    # ------------------------------------------------------------------

    def _dispatch_bootloader(self, pdu: bytes) -> bytes:
        bl_table: dict[int, Callable[[bytes], bytes]] = {
            KWP_SID_SECURITY_ACCESS: self._handle_bl_sid27,
            KWP_SID_START_ROUTINE_BY_LOCAL_ID: self._handle_bl_sid31,
            KWP_SID_REQUEST_ROUTINE_RESULTS: self._handle_bl_sid33,
            KWP_SID_REQUEST_DOWNLOAD: self._handle_bl_sid34,
            KWP_SID_TRANSFER_DATA: self._handle_bl_sid36,
            KWP_SID_REQUEST_TRANSFER_EXIT: self._handle_bl_sid37,
        }
        handler = bl_table.get(pdu[0])
        return handler(pdu) if handler is not None else self._neg(pdu[0], 0x11)

    def _handle_bl_sid27_seed(self, pdu: bytes) -> bytes:
        sub = pdu[1]
        if len(pdu) not in (2, 3):
            return self._neg(0x27, 0x12)
        req_mask = 0x02 if sub == SEC27_L1_SEED_SUB else 0x04
        if self.security_mask & req_mask:
            return bytes((0x67, sub, 0x00, 0x00))
        self._pending_seed_sub = sub
        self._pending_extra = pdu[2] if len(pdu) == 3 else 0
        self.sec27_seed_counter = (self.sec27_seed_counter + 0x01010101) & 0xFFFFFFFF
        if self.sec27_seed_counter in (0, 0xFFFFFFFF):
            self.sec27_seed_counter = 0xA55A1234
        self._pending_seed = struct.pack(">I", self.sec27_seed_counter)
        return bytes((0x67, sub)) + self._pending_seed

    def _handle_bl_sid27_key(self, pdu: bytes) -> bytes:
        sub = pdu[1]
        if self._pending_seed_sub is None or sub != self._pending_seed_sub + 1 or len(pdu) != 6:
            return self._neg(0x27, 0x12)
        if self.sec27_locked_until_reset or self.sec27_fail_count >= 10:
            return self._neg(0x27, 0x36)
        expected = (
            derive_key_27_level1(self._pending_seed, extra=self._pending_extra)
            if self._pending_seed_sub == SEC27_L1_SEED_SUB
            else derive_key_27_level2(self._pending_seed)
        )
        self._pending_seed_sub = None
        if pdu[2:6] == expected:
            self.security_mask |= 0x02 if sub == SEC27_L1_KEY_SUB else 0x04
            return bytes((0x67, sub, 0x34))
        self.sec27_fail_count += 1
        if self.sec27_fail_count >= 10:
            self.sec27_locked_until_reset = True
            return self._neg(0x27, 0x36)
        return self._neg(0x27, 0x35)

    def _handle_bl_sid27(self, pdu: bytes) -> bytes:
        if len(pdu) < 2:
            return self._neg(0x27, 0x12)
        if pdu[1] in (SEC27_L1_SEED_SUB, SEC27_L2_SEED_SUB):
            return self._handle_bl_sid27_seed(pdu)
        return self._handle_bl_sid27_key(pdu)

    def _require_prog_session(self, sid: int) -> bytes | None:
        return None if self.session in (0x84, 0x85) else self._neg(sid, 0x22)

    def _handle_bl_sid31_sum16(self, pdu: bytes) -> bytes:
        if len(pdu) != 10:
            return self._neg(0x31, 0x12)
        start = (pdu[2] << 16) | (pdu[3] << 8) | pdu[4]
        end = (pdu[5] << 16) | (pdu[6] << 8) | pdu[7]
        expected_sum = (pdu[8] << 8) | pdu[9]
        if end < start or end >= MPC555_ROM_SIZE:
            return self._neg(0x31, 0x31)
        actual_sum = bosch_mpc555_sum16(self.flash, start, end)
        self._sum16_match = (actual_sum == expected_sum) and (not self.inject_sum16_mismatch)
        self._sum16_polls_remaining = max(0, int(self.sum16_pending_polls))
        return bytes((0x71, 0x01))

    def _handle_bl_sid31_erase(self, pdu: bytes) -> bytes:
        if len(pdu) != 8:
            return self._neg(0x31, 0x12)
        if (self.security_mask & 0x06) == 0:
            return self._neg(0x31, 0x33)
        start = (pdu[2] << 16) | (pdu[3] << 8) | pdu[4]
        end = (pdu[5] << 16) | (pdu[6] << 8) | pdu[7]
        if start < MPC555_BOOT_END:
            return self._neg(0x31, 0x33)
        if (
            end < start
            or end >= MPC555_ROM_SIZE
            or (start & 0x7FFF) != 0
            or ((end + 1) & 0x7FFF) != 0
        ):
            return self._neg(0x31, 0x12)
        self.erase_history.append((start, end))
        if not self.vpp_present:
            self._erase_pending_error_nrc = 0xFD
            self._erase_polls_remaining = 0
        else:
            self.flash[start : end + 1] = b"\xff" * (end - start + 1)
            self._erase_pending_error_nrc = None
            self._erase_polls_remaining = max(0, int(self.erase_pending_polls))
        return bytes((0x71, 0x02))

    def _handle_bl_sid31(self, pdu: bytes) -> bytes:
        err = self._require_prog_session(0x31)
        if err is not None:
            return err
        if len(pdu) < 2:
            return self._neg(0x31, 0x12)
        if pdu[1] == 0x01:
            return self._handle_bl_sid31_sum16(pdu)
        if pdu[1] == 0x02:
            return self._handle_bl_sid31_erase(pdu)
        return self._neg(0x31, 0x12)

    def _handle_bl_sid33_sum16(self) -> bytes:
        if self._sum16_match is None:
            return self._neg(0x33, 0x22)
        if self._sum16_polls_remaining > 0:
            self._sum16_polls_remaining -= 1
            return self._neg(0x33, 0x23)
        matched = self._sum16_match
        self._sum16_match = None
        return bytes((0x73, 0x01)) if matched else self._neg(0x33, 0xFA)

    def _handle_bl_sid33_erase(self) -> bytes:
        if (self.security_mask & 0x06) == 0:
            return self._neg(0x33, 0x33)
        if self._erase_pending_error_nrc is not None:
            nrc = self._erase_pending_error_nrc
            self._erase_pending_error_nrc = None
            return self._neg(0x33, nrc)
        if self._erase_polls_remaining > 0:
            self._erase_polls_remaining -= 1
            return self._neg(0x33, 0xFB)
        return bytes((0x73, 0x02))

    def _handle_bl_sid33(self, pdu: bytes) -> bytes:
        err = self._require_prog_session(0x33)
        if err is not None:
            return err
        if len(pdu) != 2:
            return self._neg(0x33, 0x12)
        if pdu[1] == 0x01:
            return self._handle_bl_sid33_sum16()
        if pdu[1] == 0x02:
            return self._handle_bl_sid33_erase()
        return self._neg(0x33, 0x12)

    def _validate_sid34_request(self, pdu: bytes) -> int | None:
        if self._dl_active:
            return 0x40
        if len(pdu) != 8:
            return 0x12
        if (self.security_mask & 0x06) == 0:
            return 0x33
        addr = (pdu[1] << 16) | (pdu[2] << 8) | pdu[3]
        fmt = pdu[4]
        size = (pdu[5] << 16) | (pdu[6] << 8) | pdu[7]
        if addr < MPC555_BOOT_END or size == 0 or addr + size > MPC555_ROM_SIZE:
            return 0x42
        return 0x22 if fmt >= 4 else None

    def _handle_bl_sid34(self, pdu: bytes) -> bytes:
        err = self._require_prog_session(0x34)
        if err is not None:
            return err
        nrc = self._validate_sid34_request(pdu)
        if nrc is not None:
            return self._neg(0x34, nrc)
        addr = (pdu[1] << 16) | (pdu[2] << 8) | pdu[3]
        fmt = pdu[4]
        size = (pdu[5] << 16) | (pdu[6] << 8) | pdu[7]
        self._dl_active = True
        self._dl_addr = addr
        self._dl_remaining = size
        self._dl_fmt = fmt
        self._dl_chunks_seen = 0
        self.download_history.append((addr, size, fmt))
        return bytes((0x74, 0xFF))

    def _validate_sid36_state(self, chunk: bytes) -> int | None:
        if (self.security_mask & 0x06) == 0:
            return 0x33
        if not self._dl_active:
            return 0x22
        if self._dl_remaining == 0:
            return 0x40
        if not chunk or len(chunk) > 0xFE:
            return 0xFE
        if len(chunk) > self._dl_remaining:
            return 0x43
        return None

    def _handle_bl_sid36(self, pdu: bytes) -> bytes:
        err = self._require_prog_session(0x36)
        if err is not None:
            return err
        chunk = pdu[1:]
        state_nrc = self._validate_sid36_state(chunk)
        if state_nrc is not None:
            return self._neg(0x36, state_nrc)
        if self.inject_transfer_nrc is not None:
            nrc = self.inject_transfer_nrc
            self.inject_transfer_nrc = None
            return self._neg(0x36, nrc)
        if (
            not self.vpp_present
            or (
                self.abort_after_transfer_chunks is not None
                and self._dl_chunks_seen >= self.abort_after_transfer_chunks
            )
            or (self._dl_fmt in (0x02, 0x03) and len(chunk) % 4 != 0)
        ):
            return self._neg(0x36, 0xFE)
        plain = feistel_decrypt_bytes(chunk) if self._dl_fmt in (0x02, 0x03) else chunk
        end = self._dl_addr + len(plain)
        self.flash[self._dl_addr : end] = plain
        self._dl_addr = end
        self._dl_remaining -= len(plain)
        self._dl_chunks_seen += 1
        return bytes((0x76,))

    def _handle_bl_sid37(self, pdu: bytes) -> bytes:
        err = self._require_prog_session(0x37)
        if err is not None:
            return err
        if len(pdu) != 1:
            return self._neg(0x37, 0x12)
        if not self._dl_active:
            return self._neg(0x37, 0x22)
        if (self.security_mask & 0x06) == 0:
            return self._neg(0x37, 0x33)
        self._dl_active = False
        return bytes((0x77,)) if self.vpp_present else self._neg(0x37, 0xFE)


__all__ = ["BoschGs19TcmSimulator"]
