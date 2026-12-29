"""Protocol types, safety preflight, atomic backup, and recovery guidance for GS19 TCM flasher."""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Literal

from nulz_studio_sdk import ProtocolError

from .checksums_bosch import (
    MPC555_BOOT_END,
    MPC555_CBBB_START,
    MPC555_DAC_PAYLOAD_START,
    MPC555_DAC_START,
    MPC555_ROM_SIZE,
    Mpc555ImageValidation,
    validate_mpc555_image,
)
from .tcm_flasher_crypto import AN50_VALID_MAX_MV, AN50_VALID_MIN_MV, validate_mpc555_baudrate

_LOG = logging.getLogger(__name__)
_SUPPORTED_DATA_FORMATS = frozenset({0x00, 0x02})
_BB_CBBB_REF_TAG_ADDR = 0x00FFE4
_CBBB_START_TAG_ADDR = 0x010080
_CBBB_DAC_REF_TAG_ADDR = 0x0105C0

TcmWriteMode = Literal["dac_only", "full_non_bl", "recovery_dac", "recovery_full"]
TcmSecurityLevel = Literal["level1", "level2"]
TcmProgressCallback = Callable[[int, int, str], None]
TcmCancelCheck = Callable[[], bool]

TCM_SELECTOR_PN = 0x84


class TcmFlashProtocolError(ProtocolError):
    """Base protocol failure during Bosch GS19 MPC555 K-Line flashing."""


class TcmFlashSafetyViolationError(TcmFlashProtocolError):
    """Raised before ``10 85`` / erase when a host safety preflight guard fails."""


class TcmFlashThermalCutoffError(TcmFlashProtocolError):
    """Raised when PCB/AN50 temperature exceeds the safe ceiling or BL returns NRC ``0x22``."""


class TcmFlashCancelledError(TcmFlashProtocolError):
    """Raised when an operation is cancelled before flash contents are modified."""


class TcmFlashNegativeResponseError(TcmFlashProtocolError):
    """Raised when the TCM returns a KWP2000 Negative Response (``0x7F``)."""

    def __init__(self, sid: int, nrc: int, raw: bytes, context: str = "") -> None:
        self.sid = int(sid) & 0xFF
        self.nrc = int(nrc) & 0xFF
        self.raw = bytes(raw)
        self.context = context
        prefix = f"{context}: " if context else ""
        super().__init__(
            f"{prefix}TCM negative response for SID 0x{self.sid:02X}: "
            f"NRC 0x{self.nrc:02X} ({self.raw.hex()})"
        )


class TcmFlashWriteInterruptedError(TcmFlashProtocolError):
    """Raised when erase, transfer, verification, or commit fails after flash modification."""

    def __init__(  # noqa: PLR0913
        self,
        message: str,
        *,
        phase: str,
        bytes_written: int = 0,
        last_address: int = 0,
        commit_sentinel_written: bool = False,
        ecu_in_bootloader: bool = True,
        recovery_guidance: str = "",
    ) -> None:
        self.phase = phase
        self.bytes_written = int(bytes_written)
        self.last_address = int(last_address)
        self.commit_sentinel_written = bool(commit_sentinel_written)
        self.ecu_in_bootloader = bool(ecu_in_bootloader)
        self.recovery_guidance = recovery_guidance
        full_msg = f"{message}\nRecovery: {recovery_guidance}" if recovery_guidance else message
        super().__init__(full_msg)


@dataclass(frozen=True)
class TcmFlasherConfig:
    """Timing, transfer, baud, and host safety configuration for ``BoschGs19TcmFlasher``."""

    target_addr: int = 0x18
    source_addr: int = 0xF1
    init_baudrate: int = 10_400
    read_baudrate: int = 10_400
    write_baudrate: int = 38_400
    read_chunk_size: int = 62
    transfer_chunk_size: int = 252  # <= 254 (0xFE) and 4-byte aligned for Feistel fmt=0x02
    data_format: int = 0x00  # 0x00 linear plaintext (recommended), 0x02 linear Feistel 0xB443F44C
    security_level: TcmSecurityLevel = "level1"  # level1=27 09/0A, level2=27 01/02
    tighten_timings: bool = True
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
    max_pcb_temp_c: float = 70.0  # safely below bootloader +80.1 degC (AN50 >= 0x028A -> NRC 0x22)
    max_atf_temp_c: float = 75.0
    verify_pre_flash_sum16: bool = True
    require_pre_write_backup: bool = True
    verify_boot_after_reset: bool = True


@dataclass(frozen=True)
class TcmIdentity:
    """Probed Bosch GS19 MPC555 TCM identity across Application and Bootloader modes."""

    hw_id: str = ""
    cal_id: str = ""
    bosch_sw_id: str = ""
    bosch_cal_id: str = ""
    bootloader_tag: str = ""
    bootloader_hw: str = ""
    cal_header: str = ""
    in_bootloader: bool = False
    kwp_keybytes: tuple[int, int] = (0, 0)
    battery_voltage_v: float | None = None
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def ecu_id(self) -> str:
        if self.in_bootloader:
            return self.bootloader_tag or "MPC555_TCM_BL"
        return self.hw_id or self.cal_header or "MPC555_TCM"

    @property
    def rom_id(self) -> str:
        if self.hw_id and self.cal_id:
            return f"{self.hw_id}_{self.cal_id}"
        return self.ecu_id


@dataclass(frozen=True)
class TcmPreflightSnapshot:
    """Live Application-mode vehicle and thermal state checked prior to ``SID 0x10 0x85``."""

    engine_rpm: float
    vss_at_kmh: float
    vss_mtr_kmh: float
    vehicle_speed_kmh: float
    output_rev_rpm: float
    input_speed_rpm: float
    selector_raw: int
    selector_label: str
    battery_voltage_v: float
    adapter_battery_voltage_v: float | None = None
    pcb_temp_c: float | None = None
    pcb_temp_mv: int | None = None
    atf_temp_1_c: float | None = None
    atf_temp_2_c: float | None = None

    def thermal_violations(self, config: TcmFlasherConfig) -> tuple[str, ...]:
        """Return thermal preflight violations (PCB ``AN50`` / ATF over-temperature)."""
        issues: list[str] = []
        if self.pcb_temp_c is not None:
            if self.pcb_temp_c >= config.max_pcb_temp_c:
                issues.append(
                    f"PCB temperature (AN50) is {self.pcb_temp_c:.1f} degC >= safe limit "
                    f"{config.max_pcb_temp_c:.1f} degC (bootloader rejects 10 85 with NRC 0x22 "
                    "at +80.1 degC / raw >= 0x028A; cool TCM before flashing)"
                )
        else:
            if self.atf_temp_1_c is None and self.atf_temp_2_c is None:
                issues.append(
                    "neither PCB AN50 nor ATF temperature could be read; refusing 10 85 without "
                    "thermal verification"
                )
            if self.atf_temp_1_c is not None and self.atf_temp_1_c >= config.max_atf_temp_c:
                issues.append(
                    f"ATF temp 1 is {self.atf_temp_1_c:.1f} degC >= safe limit "
                    f"{config.max_atf_temp_c:.1f} degC"
                )
            if self.atf_temp_2_c is not None and self.atf_temp_2_c >= config.max_atf_temp_c:
                issues.append(
                    f"ATF temp 2 is {self.atf_temp_2_c:.1f} degC >= safe limit "
                    f"{config.max_atf_temp_c:.1f} degC"
                )
        return tuple(issues)

    def safety_violations(self, config: TcmFlasherConfig) -> tuple[str, ...]:
        """Return non-thermal operational preflight violations (RPM, VSS, P/N, VBAT, AN50 fault)."""
        issues: list[str] = []
        if self.engine_rpm != 0.0:
            issues.append(
                f"engine must be OFF (0 RPM required before 10 85; got {self.engine_rpm:.0f} RPM)"
            )
        if (
            self.vss_at_kmh != 0.0
            or self.vss_mtr_kmh != 0.0
            or self.vehicle_speed_kmh != 0.0
            or self.output_rev_rpm != 0.0
            or self.input_speed_rpm != 0.0
        ):
            issues.append(
                "vehicle must be stationary (0 VSS and 0 shaft RPM required; got "
                f"vss_at={self.vss_at_kmh:.0f}, vss_mtr={self.vss_mtr_kmh:.0f}, "
                f"vss={self.vehicle_speed_kmh:.0f}, out={self.output_rev_rpm:.0f}, "
                f"in={self.input_speed_rpm:.0f})"
            )
        if self.selector_raw != TCM_SELECTOR_PN:
            issues.append(
                f"selector lever must be in P/N (0x84); got {self.selector_label} "
                f"(0x{self.selector_raw:02X})"
            )
        if self.battery_voltage_v < config.min_battery_voltage_v:
            issues.append(
                f"TCM battery voltage {self.battery_voltage_v:.2f} V < minimum "
                f"{config.min_battery_voltage_v:.2f} V (connect stabilized charger)"
            )
        if self.battery_voltage_v > config.max_battery_voltage_v:
            issues.append(
                f"TCM battery voltage {self.battery_voltage_v:.2f} V > maximum "
                f"{config.max_battery_voltage_v:.2f} V"
            )
        if self.adapter_battery_voltage_v is not None:
            if self.adapter_battery_voltage_v < config.min_battery_voltage_v:
                issues.append(
                    f"adapter battery voltage {self.adapter_battery_voltage_v:.2f} V < minimum "
                    f"{config.min_battery_voltage_v:.2f} V"
                )
            elif self.adapter_battery_voltage_v > config.max_battery_voltage_v:
                issues.append(
                    f"adapter battery voltage {self.adapter_battery_voltage_v:.2f} V > maximum "
                    f"{config.max_battery_voltage_v:.2f} V"
                )
        if self.pcb_temp_mv is not None and not (
            AN50_VALID_MIN_MV <= self.pcb_temp_mv <= AN50_VALID_MAX_MV
        ):
            issues.append(
                f"AN50 PCB temperature sensor voltage {self.pcb_temp_mv} mV outside valid "
                f"AD22100 window [{AN50_VALID_MIN_MV}..{AN50_VALID_MAX_MV}] mV "
                "(shorted/open sensor can trigger bootloader WDG reset at >= 4531 mV)"
            )
        return tuple(issues)

    def violations(self, config: TcmFlasherConfig) -> tuple[str, ...]:
        """Return all unmet pre-``10 85`` safety and thermal preconditions."""
        return (*self.safety_violations(config), *self.thermal_violations(config))


@dataclass(frozen=True)
class TcmFlashWriteReport:
    """Outcome summary returned after a Bosch GS19 MPC555 K-Line write or recovery."""

    ok: bool
    mode: TcmWriteMode
    erase_range: tuple[int, int]
    bytes_written: int
    data_format: int
    security_level: TcmSecurityLevel
    baudrate: int
    sha256: str
    verified_payload_sum16: int
    verified_full_sum16: int
    backup_sha256: str | None = None
    backup_path: Path | None = None
    preflight: TcmPreflightSnapshot | None = None
    rebooted: bool = False
    post_reset_identity: TcmIdentity | None = None
    detail: str = ""


def build_recovery_guidance(
    *,
    mode: TcmWriteMode,
    phase: str,
    commit_sentinel_written: bool,
    nrc: int | None = None,
) -> str:
    """Return deterministic Bosch GS19 MPC555 recovery steps grounded in silicon behavior."""
    if nrc == 0x22 and phase in ("enter_bootloader", "session_85"):
        return (
            "Bootloader rejected 10 85 with NRC 0x22 (PCB/AN50 >= +80.1 degC). "
            "Flash was NOT modified; allow the TCM to cool below +70 degC and retry."
        )
    if nrc in (0xFD, 0xFE):
        sentinel_note = (
            "Commit sentinel remains erased (0xFF * 64), so the TCM drops cleanly into the "
            "resident KWP2000 bootloader. "
            if not commit_sentinel_written
            else ""
        )
        return (
            f"Flash driver reported hardware/VPP error (NRC 0x{nrc:02X}) during {phase}. "
            f"{sentinel_note}"
            "Verify stable ignition KL15/VPP power supply (>= 12.0 V) and K-Line harness; "
            "reconnect at 10400 bps (81 -> C1 DF 8F) and run bootloader recovery."
        )
    if not commit_sentinel_written:
        span = "0x060000..0x06FFFF (DAC14933)" if "dac" in mode else "0x010000..0x06FFFF (non-BL)"
        return (
            f"Aborted during {phase} BEFORE writing the 64-byte commit sentinel. "
            f"Commit sentinel remains erased (0xFF * 64), so boot validation falls cleanly "
            f"into the resident KWP2000 bootloader (BB020209 is hardware-protected). "
            f"Keep ignition ON (or power-cycle), reconnect at 10400 bps (81 -> C1 DF 8F), "
            f"and run recovery for {span} using your verified backup image."
        )
    if phase == "post_reset_verify":
        return (
            "Post-reset boot verification failed after writing commit sentinel(s): the TCM "
            "either remained in resident KWP2000 bootloader (boot tag/CRC rejection) or did not "
            "respond after SID 0x11 0x01. Keep ignition ON (or power-cycle), reconnect at 10400 "
            "bps (81 -> C1 DF 8F), and run recover_tcm() with a verified matching backup image."
        )
    return (
        f"Failure occurred during {phase} AFTER writing commit sentinel(s). "
        "Attempt K-Line reconnect at 10400 bps (10 85 if Application responds, or resident "
        "bootloader if validation failed). If Application fault-loops, recover on bench via "
        "TPU3 Mode 1 (9766 Hz + 7808 Hz -> resident KWP bootloader) or BDM."
    )


def _fsync_dir(directory: Path) -> None:
    if not hasattr(os, "O_RDONLY"):
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(str(directory), flags)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(dir_fd)
    finally:
        with contextlib.suppress(OSError):
            os.close(dir_fd)


def _write_fd_and_fsync(fd: int, payload: bytes) -> None:
    fd_owned = True
    try:
        handle_ctx = os.fdopen(fd, "wb")
        fd_owned = False
        with handle_ctx as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise


def save_tcm_atomic_backup(
    data: bytes | bytearray,
    dest: Path | str,
    *,
    overwrite: bool = False,
) -> tuple[Path, str]:
    """Atomically write ``data`` to ``dest``, fsync file & dir, and verify SHA-256."""
    payload = bytes(data)
    expected_sha = hashlib.sha256(payload).hexdigest()
    target = Path(dest)
    if not overwrite and (target.exists() or target.is_symlink()):
        raise FileExistsError(f"TCM backup destination already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        _write_fd_and_fsync(fd, payload)
        if overwrite:
            tmp_path.replace(target)
        else:
            try:
                os.link(tmp_path, target)
            except FileExistsError:
                raise
            except OSError:
                ex_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
                ex_fd = os.open(str(target), ex_flags, 0o600)
                _write_fd_and_fsync(ex_fd, payload)
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        _fsync_dir(target.parent)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    actual_sha = hashlib.sha256(target.read_bytes()).hexdigest()
    if actual_sha != expected_sha:
        raise TcmFlashSafetyViolationError(
            f"TCM backup SHA-256 mismatch for {target}: {actual_sha} != {expected_sha}"
        )
    return target, actual_sha


@dataclass
class TcmWriteSessionState:
    """Mutable progress and modification tracker for a single GS19 write/recovery run."""

    entered_bl_from_app: bool = False
    flash_modified: bool = False
    commit_sentinel_written: bool = False
    bytes_written: int = 0
    last_address: int = 0
    phase: str = "init"


@dataclass(frozen=True)
class TcmWritePlan:
    """Validated offline flash plan passed from workflow setup to bootloader writer."""

    raw: bytes
    validation: Mpc555ImageValidation
    mode: TcmWriteMode
    full_non_bl: bool
    recovery: bool
    baudrate: int
    data_format: int
    security_level: TcmSecurityLevel
    erase_start: int
    erase_end: int


def build_write_plan(  # noqa: PLR0913
    config: TcmFlasherConfig,
    image: bytes | bytearray,
    *,
    full_non_bl: bool,
    recovery: bool,
    baudrate: int | None,
    data_format: int | None,
    security_level: TcmSecurityLevel | None,
    reference_image: bytes | bytearray | None = None,
    backup_path: Path | str | None,
    overwrite_backup: bool,
) -> TcmWritePlan:
    """Validate baud rate, format, backup/reference, and MPC555 image before touching the bus."""
    eff_baud = int(config.write_baudrate if baudrate is None else baudrate)
    validate_mpc555_baudrate(eff_baud)
    eff_fmt = int(config.data_format if data_format is None else data_format)
    if eff_fmt not in _SUPPORTED_DATA_FORMATS:
        raise ValueError(f"unsupported data_format 0x{eff_fmt:02X} (expected 0x00 or 0x02)")
    eff_sec: TcmSecurityLevel = config.security_level if security_level is None else security_level
    if eff_sec not in ("level1", "level2"):
        raise ValueError(f"unsupported security_level {eff_sec!r}")
    if reference_image is not None and len(reference_image) != MPC555_ROM_SIZE:
        raise TcmFlashSafetyViolationError(
            f"reference_image must be a full {MPC555_ROM_SIZE}-byte MPC555 dump, "
            f"got {len(reference_image)} B"
        )
    if backup_path is not None and not overwrite_backup:
        bkp = Path(backup_path)
        if bkp.exists() or bkp.is_symlink():
            raise FileExistsError(f"TCM backup destination already exists: {bkp}")

    raw = bytes(image)
    val = validate_mpc555_image(raw)
    if not val.ok:
        reasons = "; ".join(val.errors) or "invalid MPC555 image"
        raise TcmFlashSafetyViolationError(f"Offline MPC555 image validation failed: {reasons}")
    if full_non_bl and val.image_kind not in ("full_448k", "non_bl_384k"):
        raise TcmFlashSafetyViolationError(
            f"Full non-BL flash requires a 448 KiB or 384 KiB image, got {len(raw)} B"
        )
    mode: TcmWriteMode = (
        ("recovery_full" if full_non_bl else "recovery_dac")
        if recovery
        else ("full_non_bl" if full_non_bl else "dac_only")
    )
    return TcmWritePlan(
        raw=raw,
        validation=val,
        mode=mode,
        full_non_bl=full_non_bl,
        recovery=recovery,
        baudrate=eff_baud,
        data_format=eff_fmt,
        security_level=eff_sec,
        erase_start=MPC555_CBBB_START if full_non_bl else MPC555_DAC_START,
        erase_end=0x06FFFF,
    )


def _check_cross_partition_tags(plan: TcmWritePlan, backup_bytes: bytes) -> None:
    val = plan.validation
    if plan.full_non_bl:
        cbbb_off = _CBBB_START_TAG_ADDR - val.base_address
        tgt_cbbb = plan.raw[cbbb_off : cbbb_off + 8]
        live_bb_ref = backup_bytes[_BB_CBBB_REF_TAG_ADDR : _BB_CBBB_REF_TAG_ADDR + 8]
        if tgt_cbbb != live_bb_ref:
            raise TcmFlashSafetyViolationError(
                f"Target CBBB tag {tgt_cbbb!r} mismatches live protected BB020209 reference "
                f"tag {live_bb_ref!r} at 0x00FFE4; flashing would fail 0x0000A364 boot validation"
            )
        return
    dac_off = MPC555_DAC_PAYLOAD_START - val.base_address
    tgt_dac = plan.raw[dac_off : dac_off + 8]
    live_cbbb_ref = backup_bytes[_CBBB_DAC_REF_TAG_ADDR : _CBBB_DAC_REF_TAG_ADDR + 8]
    if tgt_dac != live_cbbb_ref:
        raise TcmFlashSafetyViolationError(
            f"Target DAC tag {tgt_dac!r} mismatches live CBBB0202 reference tag "
            f"{live_cbbb_ref!r} at 0x0105C0; DAC-only flash would fail 0x00010258 boot check"
        )


def validate_baseline_and_resolve_plan(
    plan: TcmWritePlan,
    backup_bytes: bytes | None,
    *,
    auto_scope: bool,
) -> TcmWritePlan:
    """Enforce baseline diff guards and cross-partition boot reference tags before erase."""
    val = plan.validation
    if backup_bytes is None or len(backup_bytes) != MPC555_ROM_SIZE:
        if auto_scope and not plan.full_non_bl and val.image_kind in ("full_448k", "non_bl_384k"):
            return replace(
                plan,
                mode="full_non_bl",
                full_non_bl=True,
                erase_start=MPC555_CBBB_START,
            )
        return plan

    if (
        val.image_kind == "full_448k"
        and plan.raw[:MPC555_BOOT_END] != backup_bytes[:MPC555_BOOT_END]
    ):
        _LOG.warning(
            "Target 448 KiB image differs from live TCM in protected BB020209 "
            "[0x000000..0x00FFFF]; resident bootloader is hardware-protected and "
            "will remain untouched"
        )

    if val.image_kind in ("full_448k", "non_bl_384k"):
        tgt_cbbb_cobb = plan.raw[
            MPC555_CBBB_START - val.base_address : MPC555_DAC_START - val.base_address
        ]
        if tgt_cbbb_cobb != backup_bytes[MPC555_CBBB_START:MPC555_DAC_START]:
            if auto_scope and not plan.full_non_bl:
                plan = replace(
                    plan,
                    mode="full_non_bl",
                    full_non_bl=True,
                    erase_start=MPC555_CBBB_START,
                )
            elif not plan.full_non_bl:
                raise TcmFlashSafetyViolationError(
                    "Target image modifies CBBB0202/COBB0202 [0x010000..0x05FFFF]; "
                    "DAC14933-only mode only flashes [0x060000..0x06FFFF] - use opt-in "
                    "write_full_non_bl() / allow_full_non_bl=True"
                )

    _check_cross_partition_tags(plan, backup_bytes)
    return plan


def build_write_report(  # noqa: PLR0913
    plan: TcmWritePlan,
    *,
    written: int,
    active_baud: int,
    payload_sum: int,
    full_sum: int,
    backup_sha: str | None,
    saved_path: Path | None,
    preflight: TcmPreflightSnapshot | None,
    rebooted: bool,
    post_ident: TcmIdentity | None,
) -> TcmFlashWriteReport:
    """Build the final ``TcmFlashWriteReport`` after post-reset verification succeeds."""
    fmt_label = "Feistel 0xB443F44C" if plan.data_format == 0x02 else "plaintext"
    return TcmFlashWriteReport(
        ok=True,
        mode=plan.mode,
        erase_range=(plan.erase_start, plan.erase_end),
        bytes_written=written,
        data_format=plan.data_format,
        security_level=plan.security_level,
        baudrate=active_baud,
        sha256=plan.validation.sha256,
        verified_payload_sum16=payload_sum,
        verified_full_sum16=full_sum,
        backup_sha256=backup_sha,
        backup_path=saved_path,
        preflight=preflight,
        rebooted=rebooted,
        post_reset_identity=post_ident,
        detail=(
            f"Bosch GS19 MPC555 {plan.mode} complete ({written} B via {fmt_label} at "
            f"{active_baud} bps, sum16=0x{full_sum:04X}, SHA-256={plan.validation.sha256[:12]})"
        ),
    )


def ensure_post_reset_boot(
    plan: TcmWritePlan,
    post_ident: TcmIdentity | None,
    written: int,
    *,
    verify_boot_after_reset: bool,
) -> None:
    """Fail closed when post-reset verification observes bootloader fallback or lost contact."""
    if not verify_boot_after_reset or (post_ident is not None and not post_ident.in_bootloader):
        return
    in_bl = bool(post_ident is not None and post_ident.in_bootloader)
    reason = (
        "TCM remained in resident KWP2000 bootloader after SID 0x11 0x01 reset "
        "(boot validation rejected programmed partition)"
        if in_bl
        else "TCM did not respond to post-reset identification after SID 0x11 0x01"
    )
    raise TcmFlashWriteInterruptedError(
        reason,
        phase="post_reset_verify",
        bytes_written=written,
        last_address=plan.erase_end,
        commit_sentinel_written=True,
        ecu_in_bootloader=in_bl,
        recovery_guidance=build_recovery_guidance(
            mode=plan.mode,
            phase="post_reset_verify",
            commit_sentinel_written=True,
        ),
    )


def make_write_interrupted(  # noqa: PLR0913
    message: str,
    *,
    mode: TcmWriteMode,
    phase: str,
    bytes_written: int = 0,
    last_address: int = 0,
    commit_sentinel_written: bool = False,
    nrc: int | None = None,
) -> TcmFlashWriteInterruptedError:
    """Create a ``TcmFlashWriteInterruptedError`` with deterministic recovery guidance."""
    return TcmFlashWriteInterruptedError(
        message,
        phase=phase,
        bytes_written=bytes_written,
        last_address=last_address,
        commit_sentinel_written=commit_sentinel_written,
        recovery_guidance=build_recovery_guidance(
            mode=mode,
            phase=phase,
            commit_sentinel_written=commit_sentinel_written,
            nrc=nrc,
        ),
    )


def wrap_write_interrupted(  # noqa: PLR0913
    exc: Exception,
    *,
    message: str,
    mode: TcmWriteMode,
    phase: str,
    bytes_written: int,
    last_address: int,
    commit_sentinel_written: bool,
) -> TcmFlashWriteInterruptedError:
    """Wrap a protocol/transport exception raised after flash modification began."""
    nrc = exc.nrc if isinstance(exc, TcmFlashNegativeResponseError) else None
    return make_write_interrupted(
        f"{message}: {exc}",
        mode=mode,
        phase=phase,
        bytes_written=bytes_written,
        last_address=last_address,
        commit_sentinel_written=commit_sentinel_written,
        nrc=nrc,
    )


__all__ = [
    "TCM_SELECTOR_PN",
    "TcmCancelCheck",
    "TcmFlashCancelledError",
    "TcmFlashNegativeResponseError",
    "TcmFlashProtocolError",
    "TcmFlashSafetyViolationError",
    "TcmFlashThermalCutoffError",
    "TcmFlashWriteInterruptedError",
    "TcmFlashWriteReport",
    "TcmFlasherConfig",
    "TcmIdentity",
    "TcmPreflightSnapshot",
    "TcmProgressCallback",
    "TcmSecurityLevel",
    "TcmWriteMode",
    "TcmWritePlan",
    "TcmWriteSessionState",
    "build_recovery_guidance",
    "build_write_plan",
    "build_write_report",
    "ensure_post_reset_boot",
    "make_write_interrupted",
    "save_tcm_atomic_backup",
    "validate_baseline_and_resolve_plan",
    "wrap_write_interrupted",
]
