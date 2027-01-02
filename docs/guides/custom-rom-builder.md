# Custom ROM Builder

Inspect a stock or patched ECU ROM, choose modular firmware features against live Flash and RAM budgets, build a custom ROM, roll back to stock, or upgrade a superseded stock ROM directly inside `nulz studio`.

![Custom ROM Builder in nulz studio showing Step 2 Features and live Flash and RAM budgets](../assets/guides/custom-rom-builder.png)

## Requirements and compatibility

- Available directly in `nulz studio` with the **Nissan VQ HR / Hitachi Platform (`nulz.vq`)** plugin – no local Git clone, compiler, or CLI toolchain is required.
- Supports all qualified Hitachi SH7058 and SH7059 ECM layouts listed in the [support matrix](../../rom-images/support-matrix.md#feature-targets).
- Unsupported or unqualified images (such as `6gg0c` / `1UX0E`, synthetic `.dat` donor-prefix files, corrupt build headers, or legacy pre-header patched images) are rejected automatically before building.
- RE5R05A 5AT TCM images are not targets of the Custom ROM Builder.

## Building a custom ROM in `nulz studio`

1. Open **ROM -> Custom ROM Builder...** (or click **Customize ROM...** inside **Tools -> ECU Flasher...**).
2. **Step 1 – Source ROM:**
   - Leave **Builder** on `Auto (detect from ROM)`.
   - Click **Browse .bin...** and select a clean on-disk `.bin` read from your ECU. (Unsaved editor edits are intentionally ignored so builds always start from a known file on disk.)
   - Review the detected ROM ID, layout, checksum type, and match status, then click **Next**.
3. **Step 2 – Features & Budget:**
   - Select the features you want to install. Feature dependencies (such as Map Switching required by Launch Control) are managed automatically.
   - Configure per-feature options where shown:
     - **Map Switching (MSCF v2):** toggle **EEPROM Map Persistence (MSPE)** (enabled by default).
     - **High-Speed Telemetry (`CAN Telemetry v3`):** optional **Base CAN ID** (default `0x6F0`; keep default unless you verified a bus conflict).
     - **Live Tuning (LTCF v1 / RamTune):** **RAM Pool Size** (`Auto (Maximum Fit)` recommended) and **Base CAN ID (Standalone)** on layouts that support standalone Live Tuning.
   - Check the **Flash Budget** and **RAM Budget** panels on the right to verify everything fits cleanly.
   - Click **Build Custom ROM** (or **Rebuild Custom ROM** / **Rollback to Stock** when starting from an already patched image).
4. **Step 3 – Build & Output:**
   - Click **Save .bin** to store the built image on disk, **Open in ROM Editor** to configure maps and patch parameters, or **Use in Flasher** to hand it straight to **ECU Flasher**.

## Rebuilding, rolling back, and superseded ROM upgrades

- **Rebuilding a patched ROM:** Opening a previously built `VQBH` custom ROM lets you add or remove features cleanly. Patch configuration blocks (`MSCF`, `LCCF`, `RICF`, `CAN_CFG`) reset to clean defaults on rebuild and `Map 2..5` re-seed from `Map 1`. To carry settings forward from an earlier tune, open your previous `.bin` as a Compare ROM in the editor and copy tables across.
- **Rolling back to stock:** Open a `VQBH` custom ROM in Step 1, uncheck all features in Step 2, and click **Rollback to Stock** to restore stock executable code.
- **Upgrading a superseded stock ROM:** If your stock read belongs to a Nissan factory supersession chain, Step 1 displays a **Superseded ROM Upgrade** section. Select the matching **Target Base .bin** and confirm the upgrade notice. The builder preserves your ECU's low-ROM bootloader (`0x0000..0x81FF`), splices the verified target calibration and code region (`0x8200..end`), and enforces a **Full Flash (`34 82`)** write.

## Safety notes

> [!IMPORTANT]
> Installing, rebuilding, removing patches, or upgrading a superseded ROM modifies executable code and requires **Full flash (`34 82`)** in **ECU Flasher** (the builder displays a **Full Flash Write Required** banner whenever calibration-only write is disallowed).

- Always perform initial flashing on a spare ECU with a verified stock backup saved safely off the vehicle.
- Check the [hardware verification status](../../rom-images/support-matrix.md#hardware-verification-status) and per-run records in [hardware results](../../patches/hardware-results.toml); unverified layouts should be validated on a bench before road use.

## Technical reference

- [ROM Builder and CLI reference](../../patches/rom-builder.md)
- [Runtime Flash and RAM reservations](../../patches/runtime-reservations.md)
- [Full support matrix](../../rom-images/support-matrix.md#feature-targets)
