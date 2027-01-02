# ECU Maps and Parameters

Edit factory Hitachi SH7058 and SH7059 calibration tables, axes, configuration switches, and individual DTC controls in `nulz studio` with automatic checksum recalculation and built-in ROM comparison.

![ECU calibration editor in nulz studio showing 3D ignition map, 3D surface, MAF curve, and DTC switches](../assets/guides/ecu-maps.png)

## Requirements and compatibility

- Install [`nulz studio`](https://github.com/nulz-org/studio) and the **Nissan VQ HR / Hitachi Platform (`nulz.vq`)** plugin from **Tools -> Plugins... -> Catalog**.
- The plugin bundles stock ROM definitions for all registered VQ25HR, VQ35HR, and VQ37VHR layouts plus automatic patch overlays when opening custom patched ROMs.
- See the [support matrix](../../rom-images/support-matrix.md#feature-targets) to verify your exact ECU part number and ROM ID.

## Opening and inspecting a ROM in `nulz studio`

1. Open your stock or custom ROM via **ROM -> Open ROM (.bin)...** (`Ctrl+Shift+O`).
2. Toggle the left calibration browser with **ROM -> ROM Calibration Tree** (`Alt+M`), or open a full calibration workspace with **ROM -> Open ROM Tuning Tab**.
3. Use the search box (`Filter maps...`), level filter (`L1`..`L5`), and **Mod** / **Cmp** toggles to find tables quickly.
4. Click any table in the tree to open it as a **3D Map**, **2D Map**, or **ROM Parameters** card.
5. Check **ROM -> ROM Info & Checksums...** to inspect the detected ROM ID, layout, mirror parity, and checksum validity.

## What you can calibrate

Definitions are grouped by ECU subsystem:

| Subsystem | Examples |
| --- | --- |
| **Fuelling** | MAF transfer curves (Bank 1/2), MAF Factor, K-Value, Target Mixture, Fuel Compensation, injector latency and minimum pulse, closed-loop STFT/LTFT limits, cranking fuel, transient wall-wetting, DFCO thresholds |
| **Ignition Timing** | Cold, High-Octane, and High-Detonation surfaces (VQ25HR/VQ35HR) or VVEL state-code ignition surfaces (VQ37VHR), timing-state addends, knock-state path enables, knock retard/recovery steps and thresholds |
| **Variable Valve Timing** | Intake CVTC targets (all VQ HR/VHR), Exhaust CVTC targets (VQ25HR/VQ35HR), VVEL tables (VQ37VHR) |
| **Electronic Throttle Control** | Accelerator pedal maps (Normal/Snow, Fast/Slow), requested torque by QH0, target drive force, throttle angle and upper-bound caps |
| **Idle, Limiters & Cooling** | Target idle RPM, idle air/ignition addends, driving and stationary rev limits (fuel cut and throttle request), vehicle speed limiters, cooling fan PWM and thresholds |
| **Driveline & Torque Model** | Gear ratios, final drive ratio, engine torque model, shift transition torque |
| **Diagnostics & Configuration** | Grouped OEM DTC switches (`Diagnostics / DTC`), misfire thresholds, OBD/emissions monitor flags, `Cruise Control Switch`, `Developer Immobilizer` |

## Editing tools and shortcuts

- **3D and 2D views:** Press **`K`** (or click **3D** / **Table**) to switch between table view and interactive 3D surface or 2D curve view. Toggle heatmap coloring with **`H`**.
- **Math editing:** Select one or more cells and press **`Enter`** or type a number or operator (`=`, `+`, `-`, `*`, `/`, `%`, `+10%`, `-5%`) to preview and apply changes across the selection, row, or full table.
- **Step adjustments:** Use **`=`** / **`-`** for fine steps and **`Shift+=`** / **`Shift+-`** (`PageUp` / `PageDown`) for coarse steps.
- **Interpolation and smoothing:** Press **`H`** (horizontal), **`V`** (vertical), **`B`** (2D bilinear), **`O`** (smooth selection), or **`U`** (revert selected cells to stock).
- **Breakpoints and live tracking:** Press **`X`** to edit ROM axis breakpoints or bind live telemetry tracking (`Cross`, `Trail`, and `Hits` overlays follow live operating points when connected or replaying logs).
- **ROM comparison:** Use **ROM -> Load Compare ROM (.bin)...** or **Compare Against Open ROM...**, then switch between **Current**, **Compare ROM**, **Delta**, and **% Diff** views, or copy whole tables from the compare ROM via right-click.
- **Mirrored tables and checksums:** Tables with mirrored ROM copies update atomically together. Checksums (`hitachi-sh705x` `SUM16` + `runtime32`) recalculate automatically when saving (**ROM -> Save ROM As (.bin)...**) or flashing.

## Safety notes

> [!WARNING]
> Always keep an unmodified backup of your original stock ROM read before making any edits. Verify checksums and review **ROM -> ROM Diff Summary...** before flashing.

- **DTC switches:** Do not blindly disable critical safety or control DTCs. Disabling `P1217` removes overheat protection, disabling both `P0011` and `P0021` on later SH7059 VQ37VHR layouts alters VVEL/LTFT thresholds, and disabling `P0420`/`P0430` affects rear O2 sub-feedback. Individual cylinder misfire codes (`P0301`..`P0306`) follow the `P0300` master bit.
- **Layout readiness:** Having editor definitions for a ROM does not mean custom firmware patches are enabled for it (for example `6gg0c` is editor-definitions-only and excluded from the Custom ROM Builder).

## Technical reference

- [ROM definitions overview](../../defs/README.md)
- [JK08A definition presentation](../../defs/analysis/calibration/JK08A.definition-presentation.md)
- [Full support matrix](../../rom-images/support-matrix.md#feature-targets)
