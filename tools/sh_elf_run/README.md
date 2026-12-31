# GNU SH-ELF firmware instruction verification

The firmware gate independently assembles and executes the instruction-changing
patches (Map Switching, Launch Control, CAN Telemetry, Rotational Idle, Live
Tuning, and the CAN EEPROM RAM kernel), along with delayed-branch incident
controls and redirected ignition-literal consumers. The GNU assembler, linker,
compiler, and simulator run in the pinned container defined by `Dockerfile`.

## Run the patch gate

```sh
make verify-firmware
```

`make verify` includes this gate along with the repository checks and tests.
The first invocation builds the toolchain image; subsequent invocations reuse
Docker layers. `run.sh`, `generate-targets.sh`, and `docker_lifecycle.py`
select the local `default` Docker context and discard `DOCKER_HOST` for child
processes so builds, input-label checks, and execution use the same local
daemon. `run.sh` mounts the checkout read-only.

The gate consumes only patch layouts, payload manifests, runtime bindings, and
stock ROM images; it has no `kb` or Memgraph dependency.

- `run.sh --rom <ROM>` runs only the stages covering one supported ROM (the
  canonical stages for `7MFK` members, or the runtime target stages for one
  relocated ROM), plus the toolchain and delay-slot probes. Under default
  `--tier auto`, single-ROM `--rom` runs execute the **Deep Gate** so
  `make preflash --local-gates` qualifies the target ROM with full dynamic
  checks.
- `run.sh --layouts <id[,id,...]>` runs only the stages covering the listed
  `code_layout_id` values (canonical `7mfk` stages only when `7mfk` is listed,
  and one relocated `sh-elf-run` pass per listed non-canonical layout). Pull
  request CI uses this scope from `tools/ci/route_verify.py`.
- `run.sh --tier {auto,deep,smoke}` controls the relocated target tier. Under
  the default `auto` policy, archetype exemplars (`7mfk`, `jk00d`, `1nh0c`,
  `jk78c`, `1nd`, `1me3b`) execute the **Deep Gate** (full negative-coverage
  sweeps, 22k standalone `live_tuning` cases, IRQ atomicity, and SH7059
  Service `0xA0/01` RAM-test execution), while remaining layouts execute the
  **Layout Smoke/Hook Gate** (GNU `sh-elf-as` byte-identity lock, instruction
  semantics, composition lock, static witness/consumer reconstruction audits,
  and positive PC-traced `sh-elf-run` smoke without negative recompile sweeps).
  Full runs execute `sh-elf-run` once per unique `code_layout_id`; exact-code
  sibling ROMs are covered by the pure-Python sibling test suite.
- `run.sh --rolling-ignition` runs the dwell-veto / spark-cut kernel, stock
  command builders/schedulers, coupled tooth/compare fixtures, and
  instruction-boundary IRQ atomicity checks.

Environment controls:

- `VQ_SH_ELF_IMAGE` selects the local image tag.
- `VQ_SH_ELF_SKIP_BUILD=1` reuses that tag without rebuilding (the input-label
  check still runs).
- `VQ_SH_ELF_STOCK_TIMEOUT_SECONDS` sets the bounded ignition-consumer timeout.

## Image inputs

`Dockerfile` binds the base image by digest and resolves Debian packages from
fixed `snapshot.debian.org` timestamps, building pinned binutils, GCC, newlib,
Python, and GDB SH simulator 16.3.

`image_inputs.py` fingerprints `Dockerfile` and its local copied inputs into
the `vhrev.sh-elf-run.inputs` image label. Before running any container,
`docker_lifecycle.py --identify` verifies that label and refuses stale or
unlabeled images (`VQ_SH_ELF_LIFECYCLE status=REFUSE kind=stale`).

`generate-targets.sh` runs `generate_runtime_targets.py` inside the verified
container image under the invoking user's UID/GID to regenerate or `--check`
committed archetype ELF templates and locked canonical payload manifests
(`patches/archetype-templates.json`,
`patches/can_telemetry/can-telemetry-payloads.toml`,
`tools/hitachi_flasher/eep_kernel_payload.py`).
`make telemetry-update` runs `--telemetry --update` and then rebuilds the
archetype templates.

## Executable boundary

Every verifier script:

- independently assembles SH-2E sources with GNU `sh-elf-as` and requires
  byte-for-byte identity against the locked payload manifests;
- composes the target ROM in memory and verifies write sets, hooks, entries,
  pointer tables, and mailbox configuration;
- executes C/SH-2E harnesses in `sh-elf-run` covering all changed entries,
  branch outcomes, delay slots, call/return paths, and boundary/fail-closed
  cases, plus `VQ_SH_IRQ_*` interrupt-boundary atomicity where shared RAM
  state crosses ISR boundaries.

| Verifier | Scope |
|---|---|
| `verify_simulator_memory.py` | High-RAM alias (`VQ_SH_HIGH_RAM_BASE`) probes before patch gates |
| `verify_simulator_irq.py` | One-shot maskable IRQ injection (`VQ_SH_IRQ_*`) and SH-2E RTE probes |
| `verify_map_switching.py` | Canonical `7MFK` Map Switching (`MSCF` v2, stationary menu, cruise-free, EEPROM) |
| `verify_launch_control.py` | Canonical `7MFK` Launch Control (`LCCF` v1, speed control, spark cut, live adjust) |
| `verify_can_telemetry.py` | Canonical `7MFK` CAN Telemetry v3 (Multi-ID, Dynamic Watch, `0x6FF` control) |
| `verify_rotational_idle.py` | Canonical `7MFK` Rotational Idle (`RICF` v2, rotated injector cut, ISC freeze) |
| `verify_live_tuning.py` | Canonical `7MFK` Live Tuning (`LTCF` v1 / Dynamic RamTune) |
| `verify_live_tuning_1me3b.py` | Standalone `1ME3B` SH7059 Live Tuning over all 39 fused interpolation leaves |
| `verify_runtime_targets.py` | Two-tier relocated layout gate (Deep on exemplars, Smoke/Hook on remaining layouts; one run per `code_layout_id`) |
| `verify_ignition_consumers.py` | Stock consumers of redirected ignition lookup literals |
| `verify_eep_kernel.py` | CAN RAM-kernel EEPROM reader/writer (`tools/hitachi_flasher/eep_kernel/`) |
| `verify_sh7059_ram_test.py` | SH7059 RAM-kernel smoke verification |

## Container lifecycle and results

The container runner serializes one gate per checkout and refuses concurrent or
ambiguous container states without touching unrelated containers. Owner,
attempt, and stage records are written under `tmp/local-results/sh-elf-run`.
A partial stream or unfinished stage does not qualify a verification run.

## Simulator boundaries

Verifiers validate original instruction and operand bytes before applying
explicit simulator-only RAM translations or stock-function stubs; instructions
under test remain untouched, and harness storage stays disjoint from ROM,
target RAM, and observation windows.

- **High-RAM alias (`gnu16.3-sh-high-ram-alias.patch`):** setting
  `VQ_SH_HIGH_RAM_BASE=0x01000000` (nonzero, 64 KiB aligned) aliases aligned
  accesses in `0xFFFF0000..0xFFFFFFFF` to flat simulator RAM at
  `base + (addr & 0xFFFF)` without altering instruction addresses or unaligned
  bus errors. Mapped peripherals behave as ordinary memory (HCAN W1C registers
  do not auto-clear).
- **SH-2E interrupt injection (`gnu16.3-sh-irq-injection.patch`):** setting
  `VQ_SH_IRQ_PC`, `VQ_SH_IRQ_COUNT`, `VQ_SH_IRQ_LEVEL`, `VQ_SH_IRQ_VECTOR`, and
  `VQ_SH_IRQ_REPORT` delivers a one-shot maskable IRQ at the first permitted
  instruction boundary after the selected execution count (respecting delayed
  branches and SH-2E interrupt-inhibiting instructions per SH7059/SH7058S
  Hardware Manual section 6.6). Undelivered or unreturned requests fail the run
  with exit status 125.

The simulator does not model full peripheral hardware, INTC arbitration, cycle
timing, electrical coil behavior, or vehicle power sequences. Software gates
complement static audit and bench/vehicle validation; they never replace either.

## Instruction-changing patches

Every patch changing executable instructions must extend this gate in the same
change, binding exact emitted bytes to an independently assembled or
reconstructed fixture across all changed entries, branch outcomes, delay slots,
call/return paths, and boundaries. Simulator relocations and stubs must be
explicit without altering tested instruction bytes; any simulator limitation
blocks hardware testing until equivalent coverage exists.
