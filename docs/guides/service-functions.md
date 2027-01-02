# Service Functions and Diagnostics

Run factory Nissan Work Support routines (Idle Air Volume Learning, self-learn reset, VIN registration), Active Tests (cylinder power balance, cooling fan, fuel/ignition/CVTC overrides), multi-module DTC scanning, and Learning Table View directly in `nulz studio`.

![Service Functions dialog in nulz studio showing Power Balance active test, preconditions, and parameters](../assets/guides/service-functions.png)

## Requirements and compatibility

- Works on **stock and custom-patched** Nissan/Infiniti VQ25HR, VQ35HR, and VQ37VHR vehicles with no ROM patching required.
- Uses a [supported CAN adapter](../interfaces.md) for ECM (`0x7E0`) and FM-platform CAN modules, and a K-Line adapter (`Scanmatik 2 / 2 Pro`, `J2534`, or `serial-kline`) for early-V36 K-Line modules (`RE5R05A 5AT TCM`, K-Line `AWD`, `ABS`, and `Head Lamp Levelizer`).
- **Authorized NATS required on ECM:** Factory ECM Active Tests (`0x30`), Work Support (`0x3B`), and maintenance routines (`0x31`) require an authorized NATS state (normal in-vehicle key-on). On a standalone bench without BCM/key authorization, the ECM rejects these requests with `NRC 0x22`.

## Running Service Functions in `nulz studio`

1. Connect your adapter and open **Tools -> Service Functions...**.
   - Service Functions require exclusive diagnostic access; if live telemetry is running, accept the prompt to pause the live stream first.
2. Filter by **Target** (for example `ECM`, `BCM`, `IPDM E/R`, `ABS`, `AWD`, `HVAC`, `TPMS`, or `RE5R05A 5AT TCM`), **Category** (`Active Tests`, `Work Support`, `Routines`), or the search box.
   - Procedures are tagged `[ACTIVE]` (live actuator override), `[NVM]` (writes persistent ECU memory), and `[EXCL]` (exclusive bus/group lock).
3. Select a procedure and inspect the right pane:
   - Read any orange **WARNING** banner (for example NVM writes or fuel-pressure release).
   - Click **Check Preconditions** to verify live conditions (coolant temperature, vehicle speed `0 km/h`, `P/N`, battery voltage) before running.
4. Set any required parameters (duty cycle, cylinder mask, timing offset, or 17-character VIN) and click **Start / Run...**.
5. For live Active Tests, adjust values with **Update** and return control cleanly with **Stop / Return Control** or **Stop All**. (Closing the dialog or timing out automatically returns factory ECU control.)

## Available ECM procedures

The `nulz.vq` plugin automatically queries the ECU's live capability bitmaps and enables only procedures supported by your specific ROM:

| Category | Procedures |
| --- | --- |
| **Active Tests (`0x30`)** | Power Balance (Cylinder Cut 1–6), Cooling Fan Duty Override (`0..100%`), Fuel Injection Trim Override (`-25..+25%`), Ignition Timing Retard Override (`-10..0 deg`), Intake VTC Timing Override (`-20..+20 degCA`), Exhaust VTC Timing Override (VQ25HR/VQ35HR), EVAP Purge Control Valve, Fuel Pump Relay / Fuel Pressure Release, EVAP Vent Control Valve |
| **Routines (`0x31`/`0x32`, NVM)** | Idle Air Volume Learning (IAVL – requires `ECT 70..100 C`, `VBatt >= 12.88 V`, `P/N`, `0 km/h`, fans/A/C/loads OFF), Throttle Valve Closed Position Learning, Clear Self-Learning Control (LTFT Reset), Exhaust V/T Control Learn Reset (HR), VVEL Position Sensor Adjust Prep (VQ37VHR), 6MT Neutral Position Learn (SyncRev) |
| **Work Support (`0x3B`, NVM)** | Target Ignition Timing Adjustment (`-5..0 deg`), Target Idle RPM Adjustment (`0..+250 RPM` in `12.5 RPM` steps), VIN Registration (`3B 81` with automatic CRC-16/X-25 verification) |

Additional FM-platform modules also expose capability-gated service procedures in the same dialog, including `RE5R05A 5AT TCM` NVM resets (Level 11/12), `7AT TCM` G-sensor calibration, `ABS/VDC` steering/G-sensor calibrations and roller-bench mode, `ALL MODE AWD` ETS solenoid override and air bleeding, `BCM` lighting/indicator tests, `IPDM E/R` relay tests, `HVAC` door-motor reset, `TPMS` ID registration, `Auto Drive Positioner`, `AFS`, and `Head Lamp Levelizer`.

## DTC Manager, ECU Tools, and live diagnostic polling

- **Multi-module DTC scan (`Tools -> DTC Manager...`):** Scan or clear fault codes on a single target or across **All Compatible Modules** (ECM, 5AT/7AT TCM, AWD, ABS/VDC, Meter, BCM, IPDM, HVAC, TPMS, 4WAS, EPS, ADAS, and body modules; Air Bag / SRS is intentionally excluded for safety) with full Nissan manufacturer DTC descriptions.
- **ECU info & Learning Table View (`Tools -> ECU Tools & Learning Table View...`):** Read VIN, calibration ID/CVN, part number, and A/F trim learning tables, or reset learned values.
- **Stock diagnostic polling (`ECU -> Diagnostic Polling`):** Poll live ECM and chassis diagnostic PIDs (`0x22`) on completely stock vehicles; pick channels under **ECU -> Select Poll Parameters...**.

## Safety notes

- **Active Test exclusivity:** Starting an incompatible `0x30` test while another test is active causes the ECU to reject the request and release all active overrides. Stop the current test before starting another.
- **Idle Air Volume Learning (IAVL):** Ensure the engine is fully warmed up (`70..100 C`), steering wheel straight, transmission in `P/N`, A/C and electrical loads off, and cooling fans off, or the ECU will abort learning.
- **Safety exclusions:** SRS/Air Bag modules and Intelligent Key / NATS key programming are intentionally excluded from `nulz.vq`.

## Technical reference

- [ECM service procedures across 34 layouts](../../defs/analysis/diagnostics/service-procedures-34-layouts.md)
- [Plugin diagnostics and service action catalog](../../tools/nulz_vq_plugin/README.md)
- [Supported CAN and OBD interfaces](../interfaces.md)
