# TCM Support (RE5R05A 5AT)

Read, inspect, and diagnose Nissan 5AT (**RE5R05A** Bosch GS19 `MPC555`) transmission control modules over K-Line and view base TCM calibration tables in `nulz studio`.

![RE5R05A 5AT TCM calibration tables for 31000-JK04C in nulz studio](../assets/guides/tcm-support.png)

## Current status (`🛠️ In development`)

| Capability | Status | Details |
| --- | :---: | --- |
| **K-Line flash read (`448 KiB`)** | ✅ | Verified in-vehicle on `31000-JK04C` (`RX2339`) with high-speed baud options (`10400` up to `125000 bps`). |
| **K-Line diagnostics & NVM resets** | ✅ | Read/clear DTCs, freeze frames, live `0x22` diagnostic polling, and KOEO-gated Level 11/12 adaptation resets. |
| **Base ROM editor definitions & checksums** | ✅ | Flat `1D`/`2D`/`3D`/`Switch` definitions for `31000-JK04C` and `31000-JK04D` (`COBB0202` + `DAC14933`) with `bosch-mpc555` checksum recalculation. |
| **Stock CAN TCM telemetry** | ✅ | Factory transmission CAN frames (`0x174`, `0x176`, `0x177`, `0x421`, `0x560`) decoded automatically in `nulz studio`. |
| **7AT RE7R01A (CAN `0x7E1`)** | ✅ | DTC read/clear and G-sensor calibration via `Tools -> Service Functions...` (diagnostics only; no flasher/ROM defs). |
| **K-Line flash write & recovery** | 🛠️ | Implemented and simulator-tested, kept read-only by default pending live hardware write qualification. |
| **Packed curves & 4D cubes in GUI** | 🛠️ | Bosch GS19 packed Q4/Q16 curves and 4D pointer cubes are documented in the KB and awaiting editor codec support. |

## Requirements

- **K-Line adapter** on OBD-II pin 7: `Scanmatik 2 / 2 Pro` (`iso14230`), `J2534 PassThru` with ISO 14230 support, or a direct `Serial K-Line` (FTDI / VAG-KKL) cable. See [Supported CAN and OBD interfaces](../interfaces.md).
- Ignition **ON**, engine **OFF** (KOEO), transmission in **Park or Neutral (`P/N`)**, and stable battery voltage (`>= 12.0 V`).

## Reading the TCM ROM in `nulz studio`

![ECU Flasher dialog in nulz studio configured for Nissan RE5R05A Bosch MPC555 K-Line](../assets/guides/tcm-flasher.png)

1. Connect your K-Line adapter and open **Tools -> ECU Flasher...**.
2. Set **Target** to **Nissan TCM: RE5R05A (Bosch MPC555 K-Line)**.
3. Select **Read Baud**:
   - `10 400 bps (default, safest)` – works everywhere (`~22 min` for 448 KiB).
   - `38 400 bps (standard fast)` – verified in-vehicle on `31000-JK04C` (`~6.8 min`, `3.3x` faster).
   - `62 500`, `100 000`, or `125 000 bps` – exact custom baud divisors for faster bench or vehicle reads (`57 600` and `115 200` are rejected automatically because they exceed the MPC555 SCI1 clock tolerance).
4. Click **Identify ECU** to confirm the TCM part number and software ID, then click **Read ROM** to save a full `448 KiB` backup `.bin`.
5. Click **Open Readback...** (or **ROM -> Open ROM (.bin)...**) to inspect the readback in the ROM Editor.

## Inspecting TCM calibration tables

When you open a supported RE5R05A readback (`31000-JK04C` / `31000-JK04D`), tables are organized by Bosch memory partition:

- **`TCM [COBB0202]`:** `Adaptive Learning`, `Adaptive Shift Control (ASC)`, `Driveline and Variant Config` (including `TCM Engineering CAN Telemetry (0x25D / 0x25E) Switch`), `Hydraulics and Clutches`, `Shift Phase Matrices`, `Torque Converter`, and `Torque Cut and SynchroRev`.
- **`TCM [DAC14933]`:** `Base and Power Supply` and `Torque Cut RPM Axes` (independent `64 KiB` calibration region `0x060000..0x06FFFF`).

Checksums (`bosch-mpc555`: commit sentinels, block descriptors, and CRC-16/XMODEM footers) verify automatically in **ROM -> ROM Info & Checksums...**. The resident bootloader (`BB020209`, `0x00000..0x0FFFF`) is strictly read-only.

## K-Line diagnostics and NVM resets

- **DTCs & Freeze Frame:** Open **Tools -> DTC Manager...**, choose **Nissan TCM (5AT K-Line)**, and click **Read DTCs**, **Read Freeze Frame**, or **Clear DTCs...**.
- **Live polling:** Select **ECU -> Diagnostic Polling -> Nissan TCM (5AT K-Line)** to stream live K-Line transmission DIDs (`0x22`).
- **Adaptation resets:** Open **Tools -> Service Functions...** and select **Nissan TCM (5AT K-Line)** to run KOEO-gated **TCM Adaptation & History Reset (Level 11)** or **TCM Full Factory Init (Level 12)**. *(RE5R05A firmware does not implement `0x30` Active Tests.)*

## Safety notes

> [!IMPORTANT]
> Flash writing for RE5R05A (`Write ROM` / `Recover ECU`) is **not yet hardware-qualified** and remains read-only by default. Do not attempt to force-write a daily-driven vehicle's only TCM until hardware write qualification is complete; always test on a spare TCM first.

- Pre-write safety limits (once write qualification lands) enforce KOEO, `0 km/h`, `P/N`, battery `11.5..15.5 V`, PCB temp `<= 70 C`, and ATF temp `<= 75 C`.
- **Custom ROM Builder** applies only to Hitachi ECMs, not RE5R05A TCMs.

## Technical reference

- [RE5R05A 5AT TCM reverse-engineering overview](../../defs/analysis/tcm/README.md)
- [JK04C architecture](../../defs/analysis/tcm/JK04C.architecture.md) and [calibrations](../../defs/analysis/tcm/JK04C.calibrations.md)
- [JK04C K-Line diagnostic protocols](../../defs/analysis/tcm/JK04C.protocols.md) and [flashing protocol](../../defs/analysis/tcm/JK04C.flashing.md)
- [Hardware verification status](../../rom-images/support-matrix.md#hardware-verification-status) and [hardware test results](../../patches/hardware-results.toml)
