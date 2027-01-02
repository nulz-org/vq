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

Platform capabilities for Nissan and Infiniti VQ25HR, VQ35HR, and VQ37VHR Hitachi CAN ECUs. Status: ✅ Implemented · 🛠️ In development · ⏳ Planned. Plans may change; see [ECU and vehicle support](#ecu-and-vehicle-support) and the [full support matrix](rom-images/support-matrix.md#feature-targets) for per-ROM coverage.

| Feature | Status | What you can do |
| --- | :---: | --- |
| [**Map Switching**](patches/map_switching/map-switching-selector.md) | ✅ | Switch between 5 calibration slots using steering wheel buttons or pedals, with dashboard feedback and optional persistence across ignition cycles. |
| [**ECU Maps & Parameters**](defs/README.md) | ✅ | Edit factory engine maps (fuel, ignition, CVTC/VVEL, throttle, idle, torque, cooling fan PWM and relay staging, gear ratios and final drive), calibration parameters, configuration switches, and individual DTC controls. |
| [**Live Tuning**](patches/live_tuning/live-tuning.md) | ✅ | Edit maps and parameters in ECU RAM while the engine is running, without reflashing. |
| [**High-Speed Telemetry**](patches/can_telemetry/can-telemetry.md) | ✅ | Monitor and log high-rate engine data and custom memory watches in real time as you tune. |
| [**Launch Control**](patches/launch_control/launch-control.md) | ✅ | Set stationary two-step RPM from the steering wheel with tachometer feedback, or hold a target speed for a rolling launch. |
| [**Rotational Idle**](patches/rotational_idle/rotational-idle.md) | ✅ | Enable rotating cylinder fuel-cut idle per map with configurable target RPM, idle airflow addition, and fixed ignition timing. |
| [**ECU Flashing, Cloning & Immobilizer**](tools/hitachi_flasher/README.md) | ✅ | Read, write, and recover full ECU ROMs and 4 KiB Serial EEPROM over CAN for ECU cloning, plus toggle the factory [Developer Immobilizer](patches/immo-off-developer-flag.md) flag. |
| [**nulz studio integration**](tools/nulz_vq_plugin/README.md) | ✅ | Build custom ROMs, edit maps, tune live, log telemetry, diagnose faults across vehicle modules, and flash the ECU in one app via [`nulz studio`](https://github.com/nulz-org/studio). |
| [**Custom ROM Builder**](patches/rom-builder.md) | ✅ | Inspect stock or patched ROMs, pick modular firmware features against live Flash and RAM budgets, and build or roll back custom ROMs directly in `nulz studio` or from the CLI. |
| [**Service Functions (Work Support & Active Tests)**](defs/analysis/diagnostics/service-procedures-34-layouts.md) | ✅ | Factory CAN `0x3B` Work Support (idle air volume learn, self-learn reset, VIN write), `0x30` Active Tests (power balance, cooling fan, CVTC), and `0x31`/`0x32` Routine Control protocol layer and 34-layout specification. |
| [**TCM Support**](defs/analysis/tcm/README.md) | 🛠️ | Read, flash, calibrate, and diagnose Nissan 5AT (RE5R05A) transmission control modules over K-Line. |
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
| **VQ25HR** | SH7058 (1 MiB) | Nissan Skyline V36 250GT; Infiniti G25 (V36), EX25 (J50), M25 (Y51) | ✅ (`7mfk`: full 5-layer runtime, vehicle-verified; facelift layouts: Map Switching, CAN Telemetry v3, and editor definitions) |
| **VQ35HR** | SH7058 (1 MiB) | Nissan Skyline V36 / PV36 350GT; Infiniti G35 / G35x (V36), EX35 (J50), FX35 (S51) | ✅ (Map Switching, CAN Telemetry v3, and editor definitions across all registered layouts; `JK00A` shares `7mfk` full 5-layer runtime) |
| **VQ37VHR** (early) | SH7058 (1 MiB) | Infiniti G37 Coupe (CV36, 2008-2009) | ✅ (`jk78c`, `jk75c`, `jk71b`: Map Switching, CAN Telemetry v3, and editor definitions) |
| **VQ37VHR** (late) | SH7059 (1.5 MiB) | Nissan 370Z (Z34 / NISMO), Skyline Coupe CKV36, Fuga KY51; Infiniti G37 / Q40 / Q60 (V36 / CV36 / HV36 / IPL), EX37 (J50), FX37 / QX70 (S51), M37 / M37x (Y51) | ✅ (`1me3b`: Map Switching, CAN Telemetry v3, and Live Tuning, bench-verified; all other qualified SH7059 layouts: Map Switching, CAN Telemetry v3, and editor definitions; `6gg0c`: editor definitions only) |
| **RE5R05A 5AT TCM** | Bosch GS19 MPC555 (448 KiB) | Nissan Skyline V36 250GT FOUR (`NV36`, VQ25HR AWD, `31000-JK04C`) | 🛠️ (`jk04c`: K-Line flash read, K-Line diagnostics, base editor definitions, full KB, ROM atlas, and [TCM specifications](defs/analysis/tcm/README.md); flash write hardware qualification and packed-curve editor codecs in development) |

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

#### 1. Calibration, custom ROM builds, diagnostics, logging, and flashing (`nulz studio`)

For editing factory or patched maps, building custom patched ROMs, stock and
high-rate telemetry logging, live RAM tuning, multi-module diagnostics, factory
service functions, and ECU/TCM flashing or cloning, you do not need to clone
this repository:

1. Install [`nulz studio`](https://github.com/nulz-org/studio).
2. Open **Tools -> Plugins... -> Catalog** and install
   **Nissan VQ HR / Hitachi Platform (`nulz.vq`)** (see
   [plugin installation](tools/nulz_vq_plugin/README.md#installing-in-nulz)).
   The plugin bundles the ROM definitions, the in-app Custom ROM Builder and
   patch overlays, native Hitachi CAN and RE5R05A TCM flashers, DTC catalog,
   service actions, and clients for Live Tuning and CAN Telemetry v3.
3. Connect a [supported CAN/OBD interface](docs/interfaces.md), read and back
   up your stock ECU ROM (and 4 KiB Serial EEPROM when cloning), and match the
   exact ECU part number and ROM ID against the
   [support matrix](rom-images/support-matrix.md#feature-targets).
4. To add firmware features (Map Switching, CAN Telemetry v3, Live Tuning,
   Launch Control, or Rotational Idle where supported by your layout), open the
   **Custom ROM Builder** directly in `nulz studio`, select features against
   the Flash/RAM budget, and hand off the built ROM to the editor or flasher.

#### 2. CLI ROM builder and calibration transfer (optional)

Use the CLI builder in this repository when you need local TOML build profiles,
`UPGRADE=1` calibration transfer from an existing tuned binary, `make preflash`
/ `make flash-kit` workflows, or unregistered ROM intake.

**Prerequisites:** Git, Make, and [`uv`](https://docs.astral.sh/uv/) (Docker,
Memgraph, Node.js, and Poppler are not required for ROM builds).

```sh
git clone https://github.com/nulz-org/vq.git
cd vq
uv sync --frozen
```

Use a registered stock ROM matching your ECU identity (if your stock read is
not registered yet, see [ROM intake](rom-images/new-rom-intake.md)):

```sh
# Build a patched ROM from stock (add PROFILE=tmp/profile.toml for custom settings)
make rom-build INPUT=STOCK.bin OUTPUT=tmp/output.bin

# Upgrade an existing tuned image onto a newer runtime while preserving calibrations
make rom-build INPUT=tmp/tuned.bin OUTPUT=tmp/upgraded.bin UPGRADE=1
```

Edit maps and parameters in `nulz studio` (`nulz.vq`) and flash the resulting
ROM over a [supported CAN/OBD interface](docs/interfaces.md). See the
[builder guide](patches/rom-builder.md) for runtime profiles, manual
calibration transfer, ROM supersessions, and pre-flash verification. Keep tuned
images and profiles outside Git.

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
| [`docs/interfaces.md`](docs/interfaces.md) | Supported CAN, ISO-TP, and K-Line hardware adapters for Hitachi ECUs and 5AT TCMs |
| [`patches/`](patches/rom-builder.md) | SH-2E patch specifications, Map Switching, Launch Control, Live Tuning, Rotational Idle, CAN telemetry, ROM builder, and hardware test records |
| [`rom-images/`](rom-images/README.md) | Stock ROM catalog (`roms.csv`), provenance records, support matrix, intake guide, and homology data |
| [`refs/`](refs/README.md) | Reference manuals, diagnostic cross-checks, and extraction provenance |
| [`tools/`](tools/README.md) | Knowledge base CLI (`kb`), `mapkit`, `romviz` atlas, `nulz.vq` plugin builder, GNU SH-2E simulator (`sh_elf_run/`), Memgraph loaders, and log tools |
| [`Makefile`](Makefile) | Entry points for setup, ROM build/preflash/flash-kit, checks, test tiers, and full verification |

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
