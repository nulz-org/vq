# Map Switching

Switch between 5 independent calibration slots (`Map 1` through `Map 5`) inside the vehicle using steering wheel cruise buttons or accelerator/brake pedals, with tachometer and MIL feedback and optional persistence across ignition cycles.

![Map Switching configuration and EEPROM persistence settings in nulz studio](../assets/guides/map-switching.png)

## Requirements and compatibility

- Supported on all qualified Hitachi SH7058 and SH7059 ECM layouts in the [support matrix](../../rom-images/support-matrix.md#feature-targets).
- Hardware-verified on `7mfk` (in-vehicle) and `1me3b` (bench); see [hardware verification status](../../rom-images/support-matrix.md#hardware-verification-status) and [hardware results](../../patches/hardware-results.toml) for per-ROM test evidence.
- Requires a custom ROM built with **Map Switching** enabled in `nulz studio`.
- Perform initial flashing and verification on a spare ECU before road use.

## Setup in `nulz studio`

1. Open **ROM -> Custom ROM Builder...** (or click **Customize ROM...** inside **Tools -> ECU Flasher...**).
2. Select your clean stock `.bin` image and advance to **2. Features & Budget**.
3. Enable **Map Switching (MSCF v2)**.
4. Leave **EEPROM Map Persistence (MSPE)** checked if you want the ECU to remember the selected slot after turning the ignition off. Without MSPE, the ECU always boots on `Map 1`.
5. Build the image, click **Open in ROM Editor**, and configure each slot:
   - Stock tables are automatically renamed to `Map 1 - ...`, and `Map 2 - ...` through `Map 5 - ...` appear alongside them (copied from `Map 1` by default).
   - Depending on engine family, switched tables cover ignition timing surfaces and addends, fuel compensation, deceleration fuel cut (DFCO), engine speed limits, and CVTC targets.
6. If your vehicle did not come with factory cruise control buttons from the factory (for example `JK00A`, `JK03A`, `JK03B`, `JK00C`, `JK00D`, `1NF2D`, `1ND0A`, `1ND3B`, or `1EK7A`) and you have installed steering wheel switches, open **Cruise Control / Steering Switch -> Cruise Control Switch** and select the matching switch type (`ICC Early (5 Buttons)`, `ICC (5 Buttons)`, or `Standard ASCD (4 Buttons)`) instead of `Not Installed`.
7. Flash the resulting ROM using **Tools -> ECU Flasher...** (full flash write required when installing or removing features).

## Key configuration parameters

Open **ROM -> Open Parameters Panel** and check **Map Switching / Configuration** and **Map Switching / EEPROM Persistence**:

| Parameter | Purpose |
| --- | --- |
| `Map Switching Feature Flags` | Enables or disables steering switch mode, cruise-free brake+pedal mode, tachometer slot display, and MIL blink feedback. |
| `Map Switching Stationary Menu Cancel Hold Time` | How long to hold `CANCEL` while stopped to enter the slot menu (default `~1.0 s`). |
| `Map Switching Stationary Menu Inactivity Timeout` | Auto-commits and exits the stationary menu after inactivity (default `~30 s`). |
| `Map Switching Pedal Released Maximum Count` / `Pressed Minimum Count` | Raw pedal thresholds for cruise-free selection mode. |
| `Map Switching EEPROM Persistence Enable` | Master toggle for saving the active slot to the external 4 KiB EEPROM (`MSPE`). |

## Selecting maps in the vehicle

Keep factory cruise control **OFF** (`CRUISE` lamp off) whenever using steering wheel gestures.

### 1. Stationary menu (steering wheel buttons)

1. Come to a complete stop (`0 km/h`) with the accelerator pedal released.
2. Hold **`CANCEL`** for `~1.0 s`. The MIL flashes once and the tachometer displays the active slot (`1000 RPM` = Map 1 ... `5000 RPM` = Map 5).
3. Press **`RESUME/ACCEL`** to step up (`+1`, wrapping `5 -> 1`) or **`SET/COAST`** to step down (`-1`).
4. Press **`CANCEL`** again (or wait for the menu timeout / begin driving) to confirm. The MIL flashes once and live RPM returns.
5. Pressing the accelerator pedal or cruise **`MAIN`** cancels without changing the active map.

### 2. Direct gesture while driving (steering wheel buttons)

1. While moving (`speed > 0`), press and hold **`SET/COAST`**.
2. Tap **`CANCEL`** `1` to `5` times to choose `Map 1` through `Map 5`.
3. Release **`SET/COAST`**. The ECU switches immediately and flashes the MIL `1` to `5` times to confirm. The tachometer stays live throughout.
4. Pressing **`MAIN`** or **`RESUME/ACCEL`** cancels the gesture without changing the map.

### 3. Cruise-free mode (vehicles without steering wheel buttons)

1. Stop the vehicle (`0 km/h`) with **ignition ON and engine OFF** (`0 RPM`).
2. Press and hold the **brake pedal** with the accelerator released, then press the **accelerator pedal fully** once to enter selection mode (1 MIL flash; tachometer shows `1000..5000 RPM`).
3. Release and fully press the accelerator again to cycle `1 -> 2 -> 3 -> 4 -> 5 -> 1`.
4. Release the **brake pedal** (with engine still off) to confirm (1 MIL flash). Starting the engine or moving cancels without saving.

## Safety notes

> [!IMPORTANT]
> On a layout without prior vehicle hardware verification, validate MIL feedback, tachometer display, brake/pedal polarity, and EEPROM persistence on a spare ECU before relying on map switching on the road.

- Keep `Map 1` as a known-safe baseline calibration. If EEPROM persistence fails to read a valid record on power-up, the ECU falls back to `Map 1`.
- On `7mfk`, lowering `Engine Speed Limit - Throttle Request` in a slot can also affect torque-request scaling during automatic downshifts (`4 -> 3` and `3 -> 2`).

## Technical reference

- [Map Switching selector specification](../../patches/map_switching/map-switching-selector.md)
- [Cruise-free selector specification](../../patches/map_switching/map-switching-cruise-free.md)
- [Cruise control switch configuration](../../patches/cruise-control-switch.md)
- [Full support matrix](../../rom-images/support-matrix.md#feature-targets)
