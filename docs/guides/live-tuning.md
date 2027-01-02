# Live Tuning

Edit calibration maps, axes, and key fueling or limiter scalars directly in ECU RAM while the engine is running, without stopping to reflash between revisions.

![Live Tuning armed in nulz studio with synced RAM cells, live tracking crosshair, and telemetry trace](../assets/guides/live-tuning.png)

## Requirements and compatibility

- Supported on qualified Hitachi SH7058 and SH7059 layouts listed in the [support matrix](../../rom-images/support-matrix.md#feature-targets); hardware-verified in-vehicle on `7mfk` (`23710-JK08A`) and on bench KOEO on `1me3b` (`23710-1ME3B`).
- Check the [support matrix](../../rom-images/support-matrix.md#feature-targets), [hardware verification status](../../rom-images/support-matrix.md#hardware-verification-status), and [hardware results](../../patches/hardware-results.toml) for current layout status.
- Requires a custom ROM built with **Live Tuning (LTCF v1 / RamTune)** enabled and flashed to the ECU, plus an active CAN adapter connection (not Listen-Only mode).

## Setup in `nulz studio`

1. Build your custom ROM in **ROM -> Custom ROM Builder...** with **Live Tuning (LTCF v1 / RamTune)** enabled:
   - Leave **RAM Pool Size** on `Auto (Maximum Fit)` unless you need a specific pool size.
   - If using standalone Live Tuning on `1me3b` without High-Speed Telemetry, leave **Base CAN ID (Standalone)** at `0x6F0` unless another module on the bus uses that range.
2. Flash the custom ROM to your spare ECU and keep that exact `.bin` file on disk.
3. Open that exact `.bin` file in `nulz studio` (**ROM -> Open ROM (.bin)...**) and connect to the vehicle CAN bus (**ECU -> Connect**).
   - Before arming, `nulz studio` verifies the 32-bit build fingerprint stored in the ECU against the open `.bin`. A mismatch blocks Live Edit so RAM writes cannot land at wrong addresses.

## Live editing workflow

1. Click the **Live** pill in the top toolbar (or select **ROM -> Enable Live Edit**).
   - The pill turns green (`Live · <used>/<total>`) and shows slot count and RAM pool usage.
2. Edit any supported 3D map, 2D curve, axis, or direct scalar just like offline editing.
   - Changes transmit immediately in lockstep over CAN (`0x6FF` -> `0x6FE`), and cards display cell/table sync badges (`SYNCED`, `PENDING`, `FAILED`, or `FLASH-ONLY`).
   - Tables that are not live-tunable are marked `FLASH-ONLY`; edits to those tables stay in your local `.bin` buffer until you flash.
3. Open the **Live** pill popover at any time to:
   - Inspect **Active RAM Tables** and click **Unmap** on an individual table to free its RAM slot.
   - Run **Verify RAM Readback** to confirm ECU RAM matches the editor byte-for-byte.
   - Run **Reconnect Sync** if the USB/CAN link dropped while the ECU stayed powered.
   - Run **Revert RAM to Flash** to discard all RAM overrides immediately.
4. When pausing Live Edit (**Disable Live Edit...**), choose:
   - **Keep changes active in RAM (until ignition off)** – locks RAM edits in place until the next key cycle (yellow `Live · RAM active` pill).
   - **Revert ECU back to Flash** – immediately restores flashed tables.
5. To make your calibration permanent, shut the engine off (KOEO) and click **Commit Changes to Flash...** (or **ROM -> Commit Changes to Flash...**). This opens **ECU Flasher** with your modified `.bin`. Changes limited to Map 1 calibration space can use the fast **Calibrations only** write mode.

## What can be tuned live

| Category | Behavior |
| --- | --- |
| **3D and 2D maps** | Allocated dynamically into the on-ECU RAM redirect pool on first edit (up to 16 active slots). Dual-bank MAF curves (`Bank 1` + `Bank 2`) map as a matched pair. |
| **Table axes** | Transmitted atomically with strict monotonicity validation (`axis[i] <= axis[i+1]`). |
| **Direct fueling scalars** | Zero RAM-pool overhead: `Base Fuel Schedule K-Value`, `MAF Factor`, `Internal Load Normalization Reference`, `Injector Latency` (14 V offset and voltage slope), and `Injector Minimum Pulse`. |
| **Map Switching rev limits** | Live shadow registers for active-slot fuel-cut and throttle-request rev limits. Switching map slots in-vehicle reloads the newly selected slot's flashed limiters. |

## Safety notes

> [!WARNING]
> Never flash ECU memory while the engine is running. Always turn the engine off (ignition ON, KOEO) before running **Commit Changes to Flash...**.

- **Volatile by design:** Turning the ignition off (or resetting the ECU) always clears RAM edits and boots cleanly from Flash.
- **Instant in-car fallback:** When paired with Map Switching, tune in `Map 2` while keeping a proven calibration in `Map 1` – switching to `Map 1` from the steering wheel instantly restores unmodified Flash tables.
- While **Launch Control** or **Rotational Idle** is actively firing, its ignition override takes priority over live ignition table edits until the mode exits.

## Technical reference

- [Live Tuning specification](../../patches/live_tuning/live-tuning.md)
- [ROM Builder architecture](../../patches/rom-builder.md)
- [Hardware verification status](../../rom-images/support-matrix.md#hardware-verification-status) and [hardware test results](../../patches/hardware-results.toml)
