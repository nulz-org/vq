# ECU Flashing, Cloning, and Immobilizer

Read, write, verify, compare, and recover Hitachi SH7058 (1 MiB) and SH7059 (1.5 MiB) ECU ROMs over 500 kbps CAN, read and write the 4 KiB external Serial EEPROM (`ST M95320`) for full ECU cloning, and configure the factory **Developer Immobilizer** switch in `nulz studio`.

![ECU Flasher dialog in nulz studio with Hitachi CAN provider and patched JK08A ROM](../assets/guides/ecu-flasher.png)

## Requirements and compatibility

- **Spare ECU first:** Always perform all flashing and cloning experiments on a spare/donor ECU while keeping your original factory ECU untouched as a fallback.
- **Adapter:** Use a [supported CAN/OBD interface](../interfaces.md). For regular flashing, prefer an adapter with **hardware ISO-TP** (`Scanmatik 2 / 2 Pro`, `J2534 PassThru`, or `gs_usb` / candleLight with ISO-TP firmware); software ISO-TP adapters also work but take noticeably longer.
- **Power supply:** Connect a battery charger/maintainer in-vehicle or a regulated 12 V supply on the bench. Maintain battery voltage **above `12.0 V`** (warnings trigger below `11.8 V`; ECU hardware blocks writes below `~10.5 V`).
- **Ignition state:** Ignition **ON**, engine **OFF** (KOEO), headlights/HVAC/fans turned off.
- Hardware-verified on SH7058 (`23710-JK08A` bench + vehicle NATS clone) and SH7059 (`23710-1ME3B` bench); see [hardware verification status](../../rom-images/support-matrix.md#hardware-verification-status) and [hardware results](../../patches/hardware-results.toml).

## Reading and writing the ECU ROM in `nulz studio`

Open **Tools -> ECU Flasher...** (if live telemetry or recording is active, click **Disconnect Live Telemetry & Stop Recording** when prompted):

1. Verify **Target** is set to **Hitachi SH7058/SH7059 Native CAN Flasher** and check your adapter under **Connection Settings...**.
2. Click **Identify ECU** to read the ECU ID, MCU family (1 MiB SH7058 or 1.5 MiB SH7059), bootloader state, and `VBAT`.
3. Click **Read ROM** to back up the full stock image (uses the fast `10 FA` RAM-kernel reader with automatic fallback to `10 FB / 0x23`). Save the backup in a safe folder and keep it unmodified. Click **Open Readback...** to inspect it in the ROM Editor.
4. To write a calibrated or custom ROM:
   - Click **Browse...** to select your `.bin` (or hand it in directly from **Custom ROM Builder** or **ROM -> Commit Changes to Flash...**).
   - Confirm **Checksums: OK** (click **Recalculate Checksums** if needed).
   - Click **Write ROM** and choose the write mode in the confirmation dialog:
     - **Calibrations only (`0x8200..0x1FFFF`, fast):** available only when the ECU already runs the same base code/patches and all changes stay inside the calibration window (`~17–19 s` over HW ISO-TP).
     - **Full flash (`0x8200..end`):** required when installing, rebuilding, or removing custom ROM features, upgrading a superseded ROM, or cross-flashing a donor ECU. Preserves the protected low-ROM bootloader (`0x0000..0x81FF`) and encrypts automatically with the live target ECU's bootloader key.
5. Use **Verify ECU** or **Compare ECU** to read back and confirm the flashed contents against your `.bin` file.

### Recovering an interrupted flash

If power or USB drops mid-erase or mid-write, the ECU stays safely in its permanent low-ROM bootloader (`0x0000..0x81FF`, shown by a red **Bootloader** badge):

1. Keep ignition ON and battery voltage stable.
2. Select your original full stock backup `.bin` (which contains the ECU's low-ROM key) in **ECU Flasher**.
3. Click **Recover ECU** and follow the confirmation prompt to rewrite `0x8200..end` and reboot the ECU back into normal operation.

## Cloning a spare ECU (preserving factory NATS)

Cloning copies both the full ROM and the 4 KiB external `ST M95320` EEPROM so your spare ECU starts the car with your factory keys and zero NATS faults:

1. Connect to your **original ECU** -> click **Read ROM** and **Read EEPROM** (save both files clearly labeled as original backups).
2. Install or bench-connect the **spare ECU** -> click **Read ROM** and **Read EEPROM** (save donor backups).
3. Click **Write EEPROM**, select the **original ECU's 4 KiB EEPROM dump**, verify the mandatory **Pre-write Backup** path, and write (`Changed pages only (fast, recommended)`).
4. Click **Reboot ECU** (or enable **Auto-reboot ECU after write**), then flash your original or custom ROM with **Write ROM** (`Full flash`).

## Developer Immobilizer switch (immo-off)

If you need a bench or swap ECU to run without cloning the NATS EEPROM:

1. Open the ROM in `nulz studio` and navigate to **NATS / Immobilizer -> Developer Immobilizer**.
2. Change the switch from `Enabled (Stock)` to `Disabled (IMMO OFF)`.
3. Save the ROM (checksums recalculate automatically) and flash it via **Tools -> ECU Flasher...**.

> [!NOTE]
> `Developer Immobilizer` removes the fuel/ignition start inhibit, but does **not** suppress NATS diagnostic trouble codes (`P1610..P1615`) or the dashboard security lamp. If you need to suppress NATS DTCs on a standalone swap, configure them separately under **Diagnostics / DTC -> NATS / Immobilizer**.

## Safety notes

> [!CAUTION]
> Never disconnect the adapter, close `nulz studio`, or turn off ignition while an erase or write is in progress. Never flash with the engine running.

- Keep both your **original ROM backup** and **original 4 KiB EEPROM backup** stored safely off the vehicle before modifying any ECU.
- For bench harnesses without vehicle modules, install a 120-ohm termination resistor across CAN-H and CAN-L (or enable internal termination on Scanmatik 2 / 2 Pro).

## Technical reference

- [Hitachi CAN flasher and EEPROM RAM-kernel guide](../../tools/hitachi_flasher/README.md)
- [Bootloader protocol and key architecture](../../defs/analysis/runtime/JK08A.bootloader.md)
- [Developer Immobilizer flag reference](../../patches/immo-off-developer-flag.md)
- [Supported CAN and OBD interfaces](../interfaces.md)
