# nulz vq

Open-source ECU tuning, modular custom firmware patches, high-speed telemetry,
diagnostics, and flashing platform for Nissan and Infiniti Hitachi CAN ECUs
(VQ25HR, VQ35HR, and VQ37VHR on Renesas SH7058 and SH7059) and RE5R05A 5AT
transmission control modules (Bosch GS19 MPC555).

![Hitachi SH7058 and SH7059 ECU firmware architecture graph derived from the nulz vq knowledge base](assets/ecu-architecture.png)

> [!WARNING]
> This is an open-source research project for noncommercial use. An incorrect
> flash or calibration can brick an ECU, damage the engine, or make a vehicle
> unsafe to drive. Perform initial flashing and validation on a spare ECU with
> verified stock ROM and EEPROM backups before road use.

## Quick start in `nulz studio`

All tuning, custom ROM building, live RAM editing, high-speed logging,
diagnostics, factory service functions, and ECU/TCM flashing run inside
[`nulz studio`](https://docs.nulz.org/studio/) through the
[`nulz.vq`](../tools/nulz_vq_plugin/README.md) plugin – no local Git checkout
or CLI toolchain is required:

1. Install [`nulz studio`](https://docs.nulz.org/studio/).
2. Open **Tools -> Plugins... -> Catalog** and install
   **Nissan VQ HR / Hitachi Platform (`nulz.vq`)**.
3. Connect a [supported CAN/OBD interface](interfaces.md), read and back up
   your stock ROM (and 4 KiB Serial EEPROM when cloning onto a spare ECU), and
   match your exact ECU part number and ROM ID against the
   [ROM family and support matrix](../rom-images/support-matrix.md#feature-targets).
4. Review the [hardware verification status](../rom-images/support-matrix.md#hardware-verification-status)
   for your target ECU before flashing custom firmware features.

## Getting started

- [Supported CAN and OBD interfaces](interfaces.md) – CAN, hardware ISO-TP,
  and K-Line adapters for Hitachi ECMs and RE5R05A 5AT TCMs.
- [ROM family and support matrix](../rom-images/support-matrix.md) – generated
  per-layout feature targets, editor definition coverage, and
  [hardware verification status](../rom-images/support-matrix.md#hardware-verification-status).

## Feature guides

| Guide | What it covers |
| --- | --- |
| [Custom ROM Builder](guides/custom-rom-builder.md) | Inspect stock or patched ROMs, pick modular firmware features against live Flash and RAM budgets, roll back to stock, and upgrade superseded stock ROMs. |
| [ECU Maps and Parameters](guides/ecu-maps.md) | Edit factory fuel, ignition, CVTC/VVEL, throttle, idle, limiter, cooling, driveline, switch, and DTC calibration tables with automatic checksums. |
| [Map Switching](guides/map-switching.md) | Configure and switch between 5 calibration slots using steering-wheel buttons or cruise-free brake/pedal gestures, with MIL/tachometer feedback and EEPROM persistence. |
| [Live Tuning](guides/live-tuning.md) | Modify maps, axes, and fueling or limiter scalars directly in ECU RAM over CAN while the engine is running, then commit changes to Flash. |
| [High-Speed Telemetry](guides/high-speed-telemetry.md) | Stream Multi-ID calibration channels up to `~97.7 Hz` alongside stock Nissan CAN frames and configure custom RAM Dynamic Watch groups. |
| [Launch Control](guides/launch-control.md) | Configure stationary two-step launch with live steering-wheel RPM adjustment and tachometer readout, plus rolling speed-hold launch over spark-cut and retard. |
| [Rotational Idle](guides/rotational-idle.md) | Enable selectable 6-cylinder rotating fuel-cut and ignition-retard idle per map slot with closed-loop target RPM and fuel-trim/misfire protection. |
| [ECU Flashing, Cloning, and Immobilizer](guides/ecu-flashing-cloning.md) | Read, write, verify, compare, and recover SH7058/SH7059 ROMs, clone 4 KiB ST M95320 Serial EEPROMs for factory NATS, and toggle Developer Immobilizer. |
| [Service Functions and Diagnostics](guides/service-functions.md) | Run factory Work Support routines, Active Tests, multi-module DTC scans, Learning Table View, and stock `0x22` diagnostic polling. |
| [TCM Support (RE5R05A 5AT)](guides/tcm-support.md) | Read `448 KiB` Bosch GS19 MPC555 TCM ROMs over K-Line, inspect base calibration tables, scan DTCs, and run adaptation resets. |

## Engineering reference

Deep firmware specifications, reverse-engineering tools, and registries live in
the `nulz-org/vq` repository:

- [Interactive ROM atlas](https://nulz-org.github.io/vq/) – visual memory map
  and subsystem explorer generated from the knowledge base.
- [ROM Builder architecture and CLI](../patches/rom-builder.md)
- [Generated editor definitions overview](../defs/README.md)
- [Hardware verification records (`patches/hardware-results.toml`)](../patches/hardware-results.toml)
- [Repository tools and local workspace guide](../tools/README.md)
