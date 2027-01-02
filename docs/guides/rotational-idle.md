# Rotational Idle

Enable a configurable rotating cylinder fuel-cut idle ("ghost cam" / anti-lag style idle) per map slot with closed-loop target RPM control, idle airflow addition, fixed ignition timing, and automatic fuel-trim and misfire protection.

![Rotational Idle parameters in nulz studio](../assets/guides/rotational-idle.png)

## Requirements and compatibility

- Currently available on the **`7mfk`** layout (`JK00A`, `JK03A`, `JK03B`, `JK08A`; vehicle-verified on `23710-JK08A`). See the [support matrix](../../rom-images/support-matrix.md#feature-targets) for layout status.
- Requires **Map Switching (MSCF v2)** and **Rotational Idle (RICF v2)** built via **ROM -> Custom ROM Builder...**.
- Steering wheel activation requires cruise control switches (there is no cruise-free pedal toggle for Rotational Idle). On cars without factory cruise (`JK00A`, `JK03A`, `JK03B`), install steering buttons and set **Cruise Control / Steering Switch -> Cruise Control Switch** to `ICC Early (5 Buttons)`.

> [!WARNING]
> **De-cat / off-road exhaust only:** Rotating cylinder fuel-cut pumps unburned air into the exhaust and causes rapid exhaust-gas composition swings that can damage catalytic converters.

## Setup in `nulz studio`

1. Build a custom ROM in **ROM -> Custom ROM Builder...** with **Map Switching (MSCF v2)** and **Rotational Idle (RICF v2)** enabled.
2. Open the built ROM in the editor (**ROM -> Open Parameters Panel**) and configure the **Rotational Idle** groups:
   - **Rotational Idle / Map Enable:** check which map slots (`Map 1`..`Map 5`) allow Rotational Idle. All slots start disabled by default.
   - **Rotational Idle / Map 1..5:** set each enabled slot's target RPM, idle air addition, and fixed ignition timing.
   - **Rotational Idle / Engineering:** leave the PI gains and maximum cut fraction (`75.0%` default) at defaults unless fine-tuning idle stability.
3. Flash the ROM to your spare ECU via **Tools -> ECU Flasher...**.
4. To monitor live cut fraction and ISC freeze behavior, use the built-in `Rotational Idle Debug` and `Rotational Idle & ISC Freeze` presets in **Tools -> Dynamic Watch...**.

## Key configuration parameters

| Group | Parameter | Range / Notes |
| --- | --- | --- |
| **Map Enable** | `Rotational Idle Enable by Map` | Per-slot enable bitmask (`Map 1..5`). Unchecking all slots disables the feature globally. |
| **Map 1..5** | `Target RPM` | `400..3000 RPM` closed-loop rotational idle target. |
| **Map 1..5** | `Air Addition` | `0..500 raw` extra throttle airflow opening while active (bounded within ETC safety limits). |
| **Map 1..5** | `Fixed Ignition Timing` | `+35..-10 deg BTDC` fixed timing while active. |
| **Engineering** | `Maximum Cut Fraction`, `PI Proportional Gain`, `PI Integral Gain` | Default `75.0%` max cut, `Kp = 32`, `Ki = 8`. |

## Activating and using Rotational Idle in the vehicle

### Toggle on / off

1. Ensure all entry conditions are met:
   - Active map slot is enabled in **Rotational Idle Enable by Map**
   - Vehicle stationary (`0 km/h`), selector in **Park or Neutral (`P/N`)**
   - Accelerator pedal and brake pedal **both released**
   - Engine running within `400..3000 RPM` (no crank sensor `P0335` fault)
   - Cruise `MAIN` **OFF**, Launch Control inactive, Map Switching menu closed
2. Hold **`RESUME/ACCEL`** on the steering wheel for `~0.5 s` to toggle Rotational Idle **ON** (release before toggling again; `~1.0 s` cooldown between toggles).
3. Repeat the `~0.5 s` hold on **`RESUME/ACCEL`** to turn it **OFF** smoothly.

### Dashboard feedback and automatic exit

- **On / Off confirmation:** Single `~0.3 s` MIL flash on activation and deactivation.
- **Active indicator:** `CRUISE` lamp solid + `SET` lamp blinking while Rotational Idle is active. If an activation attempt is blocked by an unmet safety gate, `CRUISE` illuminates briefly without `SET`.
- **Automatic smooth exit:** Pressing the accelerator or brake pedal, shifting out of `P/N`, vehicle movement, switching to a map slot with Rotational Idle disabled, or RPM leaving `400..3000 RPM` ramps Rotational Idle out immediately.
- **Ignition cycle reset:** Rotational Idle always starts **OFF** after turning the ignition off and back on.
- **Live slot change:** Switching between two enabled map slots smoothly transitions to the new slot's target RPM, air addition, and fixed ignition timing.

## Safety notes

- While active, the firmware automatically freezes STFT at neutral `100%`, pauses LTFT and idle air volume learning, and suppresses false `P0300..P0306` and `P0506`/`P0507` faults caused by intentional cylinder cuts.
- Do not run Rotational Idle on vehicles with catalytic converters.

## Technical reference

- [Rotational Idle specification](../../patches/rotational_idle/rotational-idle.md)
- [Cruise control switch configuration](../../patches/cruise-control-switch.md)
- [Hardware verification status](../../rom-images/support-matrix.md#hardware-verification-status) and [hardware test results](../../patches/hardware-results.toml)
