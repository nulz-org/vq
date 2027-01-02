# Launch Control

Hold a configurable stationary two-step RPM off the line (with live steering-wheel RPM adjustment and tachometer feedback) or hold a target speed for a rolling launch using spark-cut and ignition retard.

![Launch Control parameters in nulz studio](../assets/guides/launch-control.png)

## Requirements and compatibility

- Currently available on the **`7mfk`** layout (`JK00A`, `JK03A`, `JK03B`, `JK08A`; vehicle-verified on `23710-JK08A`). See the [support matrix](../../rom-images/support-matrix.md#feature-targets) for expansion status.
- Requires **Map Switching (MSCF v2)** and **Launch Control (LCCF v1)** built via **ROM -> Custom ROM Builder...**.
- On `JK00A`, `JK03A`, or `JK03B` cars originally shipped without factory cruise control, Rolling Launch and live steering-wheel RPM adjustment require steering switches plus setting **Cruise Control / Steering Switch -> Cruise Control Switch** to `ICC Early (5 Buttons)`.

> [!WARNING]
> **De-cat / off-road exhaust only:** Launch Control uses ignition retard and rotating 6-cylinder spark-cut without cutting fuel. Unburned fuel enters the exhaust and will destroy catalytic converters. On 5AT vehicles, holding brake + throttle in `D` or `M1` heats ATF rapidly – keep hold times short.

## Setup in `nulz studio`

1. Build a custom ROM in **ROM -> Custom ROM Builder...** with **Map Switching (MSCF v2)** and **Launch Control (LCCF v1)** enabled.
2. Open the built ROM in the editor (**ROM -> Open Parameters Panel**) and configure the **Launch Control** groups:
   - **Launch Control / Map Enable:** enable stationary and/or rolling launch per map slot (`Map 1`..`Map 5`). All slots start disabled by default for safety.
   - **Launch Control / Map 1..5:** set each slot's target RPM, soft cut width, rolling integral gain (`Ki`), stationary/rolling ignition retard, and timing floor.
   - **Launch Control / Stationary**, **Launch Control / Rolling**, and **Launch Control / Activation:** tune speed windows, pedal thresholds, coolant temperature window, live RPM step/min/max, and hold timeouts.
3. Flash the ROM to your spare ECU via **Tools -> ECU Flasher...**.
4. For track or dyno tuning, log `rolling_launch_phase` and `rolling_launch_abort_reason` over High-Speed Telemetry, or load the built-in `Launch Control Regulator` / `Launch Control Actuation & Q-Sum` presets in **Tools -> Dynamic Watch...**.

## Key configuration parameters

| Group | Key parameters | Notes |
| --- | --- | --- |
| **Map Enable** | `Stationary Enable by Map`, `Rolling Enable by Map` | Per-slot bitmasks (`Map 1..5`); keep `Map 1` disabled if you want a clean street slot. |
| **Map 1..5** | `Stationary Launch RPM`, `Stationary Soft Width`, `Stationary/Rolling Ignition Retard`, `Timing Floor`, `Rolling Integral Gain Ki` | Default `4000 RPM`, `250 RPM` soft band, `20 deg` retard, timing floor down to `-10 deg BTDC`. |
| **Stationary** | `Maximum Speed`, `Minimum Pedal`, `Retard Approach Band`, `Live RPM Step / Min / Max`, `Hold Timeout` | Default `5.0 km/h` max speed, `100 RPM` live step (`1800..5500 RPM`), `~5.0 s` timeout. |
| **Rolling** | `Minimum / Maximum Speed`, `Minimum Pedal`, `Target Speed Offset`, `Speed Window Width / Top`, `Hold Timeout` | Default `20..120 km/h` window (`0` disables max speed), `~8.0 s` timeout. |
| **Activation** | `Minimum / Maximum Coolant Temperature`, `Minimum Engine Speed`, `Rearm Cooldown Time` | Default `500 RPM` minimum, `~1.0 s` rearm cooldown. |

## Operating Launch Control in the vehicle

Keep factory cruise control **OFF** (`CRUISE` lamp off).

### Stationary two-step launch

1. Select a map slot with **Stationary Launch Enable** active.
2. Stop the vehicle (`speed < Stationary Launch Maximum Speed`, engine warm within coolant limits).
3. Press and hold the **brake pedal**, then press the **accelerator pedal** past `Stationary Launch Minimum Pedal`. The ECU holds the target launch RPM using ignition retard and rotating spark-cut (with automatic misfire DTC suppression).
4. **Release the brake** while keeping the throttle down to launch immediately with full torque.
5. To re-arm after a launch or timeout, release either the brake or the accelerator pedal.

### Live stationary RPM adjustment (in RAM)

1. Come to a complete stop (`0 km/h`) with the **engine running**, cruise `MAIN` off, Map Switching menu closed, **brake pedal held**, and **accelerator released**.
2. Press **`RESUME/ACCEL`** to raise launch RPM by one step (default `+100 RPM`) or **`SET/COAST`** to lower it within `[Live RPM Minimum, Live RPM Maximum]`.
3. The tachometer displays the chosen target RPM for `~2.0 s` before returning to live RPM. (Live RPM offsets stay in RAM and reset to the flashed map default when ignition turns off.)

### Rolling launch

1. Select a map slot with **Rolling Launch Enable** active and drive within `[Rolling Launch Minimum Speed, Rolling Launch Maximum Speed]`.
2. Press and hold **`CANCEL`** on the steering wheel while pressing the accelerator pedal past `Rolling Launch Minimum Pedal`. The ECU locks the entry speed and holds it via ignition retard and spark-cut.
3. **Release `CANCEL`** while staying on the throttle to accelerate cleanly. Pressing `SET` also aborts the hold.

## Safety notes

- Never enable Launch Control on a vehicle equipped with catalytic converters.
- Always test stationary and rolling launch enable masks, brake/pedal thresholds, and abort behavior in a safe closed area before competitive use.

## Technical reference

- [Launch Control specification](../../patches/launch_control/launch-control.md)
- [Cruise control switch configuration](../../patches/cruise-control-switch.md)
- [Hardware verification status](../../rom-images/support-matrix.md#hardware-verification-status) and [hardware test results](../../patches/hardware-results.toml)
