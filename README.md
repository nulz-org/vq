<div align="center">

<img src="docs/assets/logo.svg" width="96" alt="nulz vq logo" />

# nulz vq

**Open-source ECU tuning, custom firmware patches, high-speed telemetry, and reverse-engineering platform for Nissan/Infiniti Hitachi CAN ECUs (VQ25HR, VQ35HR, VQ37VHR).**
Calibrate factory maps, switch maps in-vehicle, tune live in RAM, log high-rate engine data, build custom patched ROMs, and flash or clone ECUs directly through <a href="https://github.com/nulz-org/studio">nulz studio</a>.

<p>
  <a href="https://nulz-org.github.io/vq/">
    <img src="docs/assets/ecu-architecture.png" width="100%" alt="Hitachi SH7058 and SH7059 ECU firmware architecture graph derived from the nulz vq knowledge base" />
  </a>
</p>

</div>

> [!WARNING]
> This is a personal research project.
> Use it at your own risk. A bad flash or calibration can brick the ECU, damage
> the engine, or make the car unsafe to drive. Have all calibration work performed
> by a qualified tuner. Validate the exact image and ECU on a bench before road use.

**Contents:** [Features](#features) · [ECU and vehicle support](#ecu-and-vehicle-support) · [Engineering platform](#engineering-platform) · [Getting started](#getting-started) · [Repository map](#repository-map) · [Contributing](#contributing) · [Donate](#donate) · [License](#license)

## Features

> [!NOTE]
> **All implemented features below are available directly in [`nulz studio`](https://github.com/nulz-org/studio)** via the [`nulz.vq`](tools/nulz_vq_plugin/README.md) plugin (`Tools -> Plugins... -> Catalog` -> **Nissan VQ HR / Hitachi Platform**). Build custom ROMs, edit maps, tune live in RAM, log high-speed telemetry, diagnose vehicle modules, run factory service functions, and flash or clone ECUs in one app – no local Git clone or CLI toolchain required.

Platform capabilities for Nissan and Infiniti VQ25HR, VQ35HR, and VQ37VHR Hitachi CAN ECUs. Status: ✅ Implemented · 🛠️ In development · ⏳ Planned. Plans may change; click any implemented feature for its setup guide, or see [ECU and vehicle support](#ecu-and-vehicle-support) and the [full support matrix](rom-images/support-matrix.md#feature-targets) for per-ROM coverage.

| Feature | Status | What you can do |
| --- | :---: | --- |
| [**Map Switching**](docs/guides/map-switching.md) | ✅ | Switch between 5 calibration slots using steering wheel buttons or pedals, with dashboard feedback and optional persistence across ignition cycles. |
| [**ECU Maps & Parameters**](docs/guides/ecu-maps.md) | ✅ | Edit factory engine maps (fuel, ignition, CVTC/VVEL, throttle, idle, torque, cooling fan PWM and relay staging, gear ratios and final drive), calibration parameters, configuration switches, and individual DTC controls. |
| [**Live Tuning**](docs/guides/live-tuning.md) | ✅ | Edit maps and parameters in ECU RAM while the engine is running, without reflashing. |
| [**Custom ROM Builder**](docs/guides/custom-rom-builder.md) | ✅ | Inspect stock or patched ROMs, pick modular firmware features against live Flash and RAM budgets, and build or roll back custom ROMs directly in `nulz studio`. |
| [**High-Speed Telemetry**](docs/guides/high-speed-telemetry.md) | ✅ | Monitor and log high-rate engine data and custom memory watches in real time as you tune. |
| [**Launch Control**](docs/guides/launch-control.md) | ✅ | Set stationary two-step RPM from the steering wheel with tachometer feedback, or hold a target speed for a rolling launch. |
| [**Rotational Idle**](docs/guides/rotational-idle.md) | ✅ | Enable rotating cylinder fuel-cut idle per map with configurable target RPM, idle airflow addition, and fixed ignition timing. |
| [**ECU Flashing, Cloning & Immobilizer**](docs/guides/ecu-flashing-cloning.md) | ✅ | Read, write, and recover full ECU ROMs and 4 KiB Serial EEPROM over CAN for ECU cloning, plus toggle the factory Developer Immobilizer switch. |
| [**Service Functions (Work Support & Active Tests)**](docs/guides/service-functions.md) | ✅ | Run factory Work Support routines (idle air volume learn, self-learn reset, VIN write), Active Tests (power balance, cooling fan, CVTC), and multi-module diagnostics. |
| [**TCM Support**](docs/guides/tcm-support.md) | 🛠️ | Read, inspect, and diagnose Nissan 5AT (RE5R05A) transmission control modules over K-Line (flash write qualification and packed-curve codecs in development). |
| **ECU Logic Builder** | ⏳ | Build custom ECU functions by connecting available signals, conditions, maps, and actions. |
| **Configurable ECU I/O** | ⏳ | Assign spare ECU pins or repurpose existing inputs and outputs for external sensors and actuators. |
| **Boost & Shift Torque Control** | ⏳ | Control turbocharger boost pressure through the factory ECU and adjust torque and boost during gear changes. |
| **Per-Gear Rev and Boost Limits** | ⏳ | Configure separate rev limits and boost limits for each gear. |
| **Simplified Ignition Module** | ⏳ | Set base ignition timing in degrees and adjust timing corrections directly. |
| **MT Swap** | ⏳ | Adapt a factory automatic-transmission ECU for a manual transmission swap. |
| **Gauge Hijack** | ⏳ | Drive factory instrument cluster gauges with live ECU telemetry channels. |

## ECU and vehicle support

Match the exact ECU part number and ROM identity. Vehicle applications describe
the registered images. See [ROM provenance](rom-images/README.md#provenance-and-confidence)
for the evidence behind each application.

| Module / family | MCU & flash | Vehicles covered | Software support |
| --- | --- | --- | --- |
| **VQ25HR** | SH7058 (1 MiB) | Nissan Skyline V36 250GT<br>Infiniti G25 (V36)<br>Infiniti EX25 (J50), M25 (Y51) | ✅ `7mfk`: all 5 runtime features (vehicle-verified)<br>✅ Facelift: Map Switching, High-Speed Telemetry, editor defs |
| **VQ35HR** | SH7058 (1 MiB) | Nissan Skyline V36 / PV36 350GT<br>Infiniti G35 / G35x (V36)<br>Infiniti EX35 (J50), FX35 (S51) | ✅ All layouts: Map Switching, High-Speed Telemetry, editor defs<br>✅ `JK00A`: all 5 runtime features (shared `7mfk`) |
| **VQ37VHR** (early) | SH7058 (1 MiB) | Infiniti G37 Coupe (CV36, 2008-2009) | ✅ `jk78c`, `jk75c`, `jk71b`: Map Switching, High-Speed Telemetry, editor defs |
| **VQ37VHR** (late) | SH7059 (1.5 MiB) | Nissan 370Z (Z34 / NISMO)<br>Nissan Skyline Coupe CKV36, Fuga KY51<br>Infiniti G37 / Q40 / Q60 (V36 / CV36 / HV36 / IPL)<br>Infiniti EX37 (J50), FX37 / QX70 (S51), M37 / M37x (Y51) | ✅ `1me3b`: Map Switching, High-Speed Telemetry, Live Tuning (bench-verified)<br>✅ Other qualified layouts: Map Switching, High-Speed Telemetry, editor defs<br>⚠️ `6gg0c`: editor defs only |
| **RE5R05A 5AT TCM** | Bosch GS19 MPC555 (448 KiB) | Nissan Skyline V36 250GT FOUR (`NV36`, VQ25HR AWD, `31000-JK04C`) | ✅ `jk04c`: K-Line flash read, diagnostics, base editor defs<br>🛠️ Flash write qualification & packed-curve codecs ([TCM guide](docs/guides/tcm-support.md)) |

The full list of registered layouts, ROM IDs, and per-feature target statuses is
generated from `kb/` in the [full support matrix](rom-images/support-matrix.md#feature-targets).
See [hardware results](patches/hardware-results.toml) for per-image bench and
vehicle test evidence.

## Engineering platform

| Component | Details |
| --- | --- |
| **Agent-first firmware analysis** | Structured [knowledge base](tools/kb/README.md) (`kb` CLI and MCP), Memgraph index, cross-ROM anchor homology, and interactive [ROM atlas](https://nulz-org.github.io/vq/) designed to be driven directly by coding agents via [`AGENTS.md`](AGENTS.md) |
| **Generated editor definitions** | Sharded project-native JSON pack in [`defs/rom-defs/`](defs/README.md) for [`nulz studio`](https://github.com/nulz-org/studio) via the [`nulz.vq`](tools/nulz_vq_plugin/README.md) plugin, covering calibration tables, axes, switches, and DTC controls per registered ROM |
| **ROM builder & calibration transfer** | Deterministic [ROM builder](patches/rom-builder.md) with SH-2E patch composition, calibration extraction/transfer, checksum verification, runtime profiles, and reproducible build manifests |
| **GNU SH-2E firmware simulator** | Instruction-level [GNU SH-2E simulator](tools/sh_elf_run/README.md) binding exact ROM patch bytes to independently assembled fixtures across branch outcomes, delay slots, and call/return paths |

## Getting started

Choose the path that matches your goal:

- [**Patching, calibrating, and flashing a vehicle**](#patching-calibrating-and-flashing-a-vehicle) – edit factory maps, log stock data, diagnose faults, flash or clone ECUs, and build custom patched ROMs.
- [**Developing and reverse-engineering**](#developing-and-reverse-engineering) – investigate firmware, onboard stock ROMs, update definitions or patches, and run the repository verification suite.

### Patching, calibrating, and flashing a vehicle

All tuning, custom ROM building, logging, live RAM tuning, diagnostics, service
functions, and ECU/TCM flashing run inside [`nulz studio`](https://github.com/nulz-org/studio) –
you do not need to clone this repository:

0. **Do all flashing on a spare ECU.** Keep your original factory ECU untouched
   as a fallback. Clone your stock ROM and 4 KiB EEPROM onto a spare ECU first
   (see the [ECU Flashing & Cloning guide](docs/guides/ecu-flashing-cloning.md)).
1. Install [`nulz studio`](https://github.com/nulz-org/studio).
2. Open **Tools -> Plugins... -> Catalog** and install
   **Nissan VQ HR / Hitachi Platform (`nulz.vq`)** (see
   [plugin installation](tools/nulz_vq_plugin/README.md#installing-in-nulz)).
   The plugin bundles ROM definitions, the in-app Custom ROM Builder and patch
   overlays, native Hitachi CAN and RE5R05A TCM flashers, DTC catalog, service
   functions, Live Tuning, and High-Speed Telemetry.
3. Connect a [supported CAN/OBD interface](docs/interfaces.md), read and back
   up your stock ECU ROM (and 4 KiB Serial EEPROM when cloning), and match the
   exact ECU part number and ROM ID against the
   [support matrix](rom-images/support-matrix.md#feature-targets).
4. To add firmware features (Map Switching, High-Speed Telemetry, Live Tuning,
   Launch Control, or Rotational Idle where supported by your layout), open
   **ROM -> Custom ROM Builder...** in `nulz studio`, pick features against the
   live Flash/RAM budget, and hand the built ROM to the editor or flasher (see
   the [Custom ROM Builder guide](docs/guides/custom-rom-builder.md)).

### Developing and reverse-engineering

#### 1. Use a coding agent (recommended)

The repository is built around an agent-first workflow. The fastest way to
investigate a firmware routine, onboard a new stock ROM, trace a calculation
chain, or build a custom patch is to open the repo in a coding agent and point
it at your task. The agent reads [`AGENTS.md`](AGENTS.md), queries the
structured knowledge base via `uv run kb`, and runs the repository checks and
generators automatically.

#### 2. Prerequisites

Install:

- Git, Make, and [`uv`](https://docs.astral.sh/uv/) for the locked Python
  environment
- Docker with Compose for the local Memgraph knowledge-graph index and the
  GNU SH-2E firmware simulator gate (`tools/sh_elf_run/`)
- Node.js and npm for the ROM atlas and pin-tracer checks
- Poppler (`pdftotext` and `pdfinfo`) for the diagnostic source checks

The [tool index](tools/README.md#local-deployment) lists task-specific
dependencies, including Ghidra with JDK 21 for new structure exports and the
PEAK driver for live PCAN-USB capture.

#### 3. Initialize the workspace

```sh
make setup
uv run kb brief
make hooks-install
```

`make setup` installs the locked Python environment and builds the local
Memgraph index. `make hooks-install` enables the local pre-commit checks.
[ROM intake](rom-images/new-rom-intake.md),
[definition generation](tools/mapkit/README.md), and the
[analysis pipeline](tools/map-analysis-pipeline.md) describe where to record
reviewed findings and how to regenerate their projections.

#### 4. Check, test, and verify

```sh
make check
make test
make verify
```

- `make check` validates static analysis, tracked sources, generated
  projections, payload locks, and the ROM atlas (using a populated Memgraph
  instance). Use `make static-check`, `make source-check`, `make graph-check`,
  and `make payload-check` to run individual lanes.
- `make test` runs the fast offline Python tests (excluding `slow` and `graph`)
  and the pin-tracer tests. `make test-full` adds the slow and Memgraph-backed
  Python tests.
- `make verify` runs the GNU SH-2E firmware gate (`make verify-firmware`),
  `make check`, and `make test-full`.

Run `make help` for all targets and options, including definition generation
(`make defs-generate`), payload lock regeneration
(`make runtime-targets-generate`), and the ROM atlas (`make romviz`).

## Repository map

| Path | Contents |
| --- | --- |
| [`defs/`](defs/README.md) | Generated sharded editor definitions (`rom-defs/`), reviewed registries, and ECM/TCM subsystem specifications ([`analysis/tcm/`](defs/analysis/tcm/README.md)) |
| [`docs/guides/`](docs/guides/) | End-user setup and operating guides with `nulz studio` screenshots for all implemented features and TCM support |
| [`docs/interfaces.md`](docs/interfaces.md) | Supported CAN, ISO-TP, and K-Line hardware adapters for Hitachi ECUs and 5AT TCMs |
| [`patches/`](patches/rom-builder.md) | SH-2E patch specifications, Map Switching, Launch Control, Live Tuning, Rotational Idle, CAN telemetry, ROM builder, and hardware test records |
| [`rom-images/`](rom-images/README.md) | Stock ROM catalog (`roms.csv`), provenance records, support matrix, intake guide, and homology data |
| [`refs/`](refs/README.md) | Reference manuals, diagnostic cross-checks, and extraction provenance |
| [`tools/`](tools/README.md) | Knowledge base CLI (`kb`), `rom_builder` CLI and offline verification, `mapkit`, `romviz` atlas, `nulz.vq` plugin builder, GNU SH-2E simulator (`sh_elf_run/`), Memgraph loaders, and log tools |
| [`Makefile`](Makefile) | Entry points for setup, ROM builds, checks, test tiers, and full verification |

## Contributing

Pull requests and feedback are welcome. Small fixes, documentation,
reproducible firmware findings, and reports from bench or road tests are all
useful. For a ROM-specific report, include the ECU part number, ROM ID, and
the steps or conditions that reproduce the result. Open an
[issue](https://github.com/nulz-org/vq/issues) for feedback or a bug report.

## Donate

`nulz vq` is developed and maintained independently. If this platform or its ROM definitions help with your tuning or research, you can support ongoing development at [nulz.org/donate](https://nulz.org/donate/?from=vq).

## License

This project is **free for noncommercial use** under the
[PolyForm Noncommercial License 1.0.0](LICENSE):

- **You can** use, study, modify, and share the code for personal, hobby,
  research, educational, charitable, or other noncommercial purposes.
- **You must** include a copy of [LICENSE](LICENSE) (or its URL) and keep
  existing notices whenever you distribute copies or derivative works.
- **You can't** use, distribute, or bundle this project for commercial
  purposes, sell firmware or paid flashing/tuning services built from it, or
  include it in a for-profit product without separate written permission.

Third-party firmware and reference materials remain subject to their respective
terms.

> Required Notice: Copyright 2026 Ivan Rudoy
