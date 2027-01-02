# Unified ROM builder

`build_rom.py` is the production entry point for constructing a complete ROM.
Its default input is the registered stock image of the selected ROM. It installs every
current firmware runtime registered for the selected series, closes its
registered checksum fields, verifies the final closed write set, and creates one ROM with
digest sidecars and a machine-readable manifest. Calibration of an existing
image moves to a fresh build through the [calibration transfer](#calibration-transfer).

Registered builder series, ROM membership, and active vs planned runtimes live
in `../rom-images/support-matrix.md#feature-targets`, `features.toml`, and
`rom-address-profiles.toml`. Every member retains its own stock identity,
calibration, and checksum layout (`1EK7A` also preserves the exact stock prefix
below `0x8200`, recorded in `audit.retained_checksums`).

The `apply_*.py` scripts are isolated diagnostic stages for one runtime each.
They are not the production image workflow, and the composition and assembly
modules behind them operate in memory without a flashable output path.

The command has two selection modes:

```bash
make rom-build INPUT=STOCK.bin OUTPUT=OUTPUT.bin
make rom-build INPUT=STOCK.bin OUTPUT=OUTPUT.bin ROM=JK08A
make rom-build INPUT=STOCK.bin OUTPUT=OUTPUT.bin ROM=JK00C
make rom-build INPUT=STOCK.bin OUTPUT=OUTPUT.bin ROM=JK78C
make rom-build INPUT=STOCK.bin OUTPUT=OUTPUT.bin ROM=1ND0A
```

The default `--rom auto` mode identifies the exact member from the registered
image size and immutable identity bytes at `0x8204..0x8219`. It does not inspect
the file name. An explicit selector bypasses selection ambiguity but does not
bypass image validation. Without `UPGRADE=1` or `--allow-supersession`, both
modes require the input to be byte-identical to the registered stock image of
the selected member. A built, calibrated, or otherwise modified image is
rejected before composition, and the message names the calibration transfer
commands.

## Fail-closed ROM supersession (`--allow-supersession`)

When moving an ECU from a superseded factory revision (`v1`/`v2`) to its
declared latest active baseline (`v3`) in `../defs/rom-supersessions.toml`,
pass `--allow-supersession` with the vehicle's full ECU readback backup:

```bash
uv run python -m patches.build_rom tmp/v2-backup.bin \
  --allow-supersession --discard-source-calibrations \
  --output tmp/v3-spliced.bin
```

Without `--allow-supersession`, the builder remains strictly 1-to-1 and
fail-closed. With `--allow-supersession`:

1. **Registry and bootloader gate:** The dual embedded ROM ID stamps at
   `0x8204..0x8219` (both copies identical) must match a declared
   `source -> target` entry in `../defs/rom-supersessions.toml`, and `--rom`
   (if specified) must equal `target`. The registry is checked for single-hop
   acyclicity, both `source` and target stock images must satisfy `flash_size`,
   non-blank low-ROM bootloader, `key32@0x5FE0` in `required_key32`, and
   `sha256([0x0000..0x6EFE))` in `allowed_bootloader_sha256`, and `source` must
   pass low-ROM `boot_sum16` (`0x0000..0x5FFE` against `0x5FFE`) and boot
   header flags at `0x8000`/`0x8080`.
2. **Non-stock and unverified calibration guard:** The builder scans
   `backup[0x8200:]` for runtime magic headers (`MSCF`, `MSPE`, `LCCF`, `CTCF`,
   `RICF`, `LTCF`, `TEL3`) and compares against registered stock when `source`
   exists in `rom-images/roms.csv`. When `source` is unregistered (the normal
   supersession case) or carries non-stock bytes or runtime headers, the build
   refuses to proceed unless `--discard-source-calibrations` is passed
   explicitly.
3. **Target runtime build and low-ROM splice:** The builder runs the normal
   stock composition and preservation checks on the registered stock `target`
   (`stock_v3 -> built_v3`), then splices `backup_v2[0x0000:0x8200] +
   built_v3[0x8200:]`. For layouts with an unrewritable low-ROM `vector_sum16`
   (below `0x8200`, such as `2FZ35YN21`), the builder checks that the stored
   value at `0x6EFE` matches the target stock reference while keeping
   `boot_sum16` verification strict and prefix-free across all writable and
   low-ROM domains.
4. **Manifest provenance:** Output manifests include a `supersession` object
   recording `source_rom_id`, `target_rom_id`, `source_sha256`,
   `bootloader_sha256`, `bootloader_preserved = true`,
   `required_write_mode = "full"`, `discard_source_calibrations`, and the
   intermediate `target_stock_sha256` / `target_built_sha256` digests. Spliced
   images must be written in `full` mode (`34 82`); `cal_only` (`34 81`)
   rejects any embedded ROM ID change.

An existing complete image upgrades in one invocation of the same builder:

```bash
make rom-build INPUT=tmp/in-car-profile7.bin OUTPUT=tmp/current-runtime.bin \
  UPGRADE=1 PROFILE=tmp/launch-profile.toml
make rom-build INPUT=tmp/in-car-profile7.bin OUTPUT=tmp/current-runtime.bin \
  UPGRADE=1 DISABLE_LAUNCH_CONTROL=1
```

`UPGRADE=1` selects `--upgrade`. The builder validates the source through the
calibration extractor, builds the current runtime from the registered stock
image, and applies every calibration element through the calibration writer.
The Launch Control settings of the output come from one of three sources:

- without `PROFILE`, the extracted settings of a current record, which the
  output must match;
- `PROFILE` (`--profile`), whose Launch Control settings replace those of the
  source (and whose optional `[map_switching]`, `[rotational_idle]`, or
  `[live_tuning]` sections override the extracted ones when present); the
  profile scope must include the source ROM;
- `DISABLE_LAUNCH_CONTROL=1` (`--disable-launch-control`), the built-in
  disabled profile with every map disabled; it requires `UPGRADE=1` and no
  `PROFILE`.

A registered historical Rolling Launch endpoint has no profile schema 5 form,
so its upgrade requires `PROFILE` or `DISABLE_LAUNCH_CONTROL=1`. The CAN
telemetry settings always come from the source and must match; the command
uses no `REPLACE_SETTINGS` bypass. Its manifest records source runtime
identities, the settings match or replacement, the fresh runtime stage, and
the calibration transfer. The output remains untested on hardware.

Every invocation validates `rom-images/roms.csv` and
`rom-images/homology.toml`. The selected stock image must match its registered
SHA-256 identity and its family contract before any composition is accepted.

Use `--verify-only` to run the complete in-memory composition and verification
without creating files:

```bash
make rom-verify INPUT=STOCK.bin
make rom-verify INPUT=STOCK.bin ROM=JK00D
```

## Registered-family pipeline

The common handler performs these operations in one invocation:

1. Validate image size and immutable identity, require the input to equal the
   registered stock image, and verify every stored checksum value declared by
   the selected layout in `checksum-layouts.toml`.
2. Validate either the exact-family ownership ledger or the SHA-bound relocated
   address profile, erased allocation, capabilities, and target payload registry.
3. Apply the current Map Switching composition (including cruise-free selector
   and optional EEPROM persistence) from the canonical payload manifest or by
   relocating the archetype ELF templates in `archetype-templates.json` via
   `tools/rom_builder/`. Each Map 2
   through Map 5 slot starts as a copy of the stock Map 1 values.
4. Apply the current Launch Control (`LCCF v1`) composition from the applicable
   payload registry and selected local profile when the target supports it. The
   `sh7058_7mfkavn86` family has the Launch Control stage; the relocated
   families have none.
5. Apply the current CAN Telemetry v3 composition when the target enables
   `can_telemetry`. CAN Telemetry v3 is active across all qualified ECM layouts
   (`capabilities.can_telemetry = true`, installed in fail-closed
   disabled-at-startup mode by default); default `build_rom.py` runs on `1ME3B`
   keep standalone Live Tuning unless `--features` selects CAN Telemetry v3.
   `can-telemetry.md` defines the preserved stock reception and the
   primary/recovery initialization boundaries.
6. Apply the current Rotational Idle (`RICF v2`) composition when the target
   supports it (`sh7058_7mfkavn86`, layered above CAN Telemetry v3).
   `rotational-idle.md` defines its per-map idle regulation, safety gates, and
   ignition/airflow control loop.
7. Apply the current Live Tuning (`LTCF v1`) composition when the target
   supports it: layered on top of Rotational Idle / CAN Telemetry v3 on
   `sh7058_7mfkavn86`, and either standalone on top of Map Switching (default
   `build_rom.py`) or layered on top of CAN Telemetry v3 (modular `--features`
   or the `nulz studio` Custom ROM Builder) on `1ME3B` (using HCAN1 mailboxes
   `MB22` RX `0x6FF` / `MB26` TX `0x6FE`).
   `live-tuning.md` defines the RAM pool, redirect contract, and lockstep
   wire protocol.
8. Recalculate the selected layout's checksum domains in their declared
   dependency order, then verify every stored value again. The SH7058 layout
   uses self-test B, self-test A, SUM16 A, and SUM16 B; the SH7059 layouts use
   their declared SUM16 fields and runtime XOR/SUM domains.
9. Require every final difference from the input to be inside the union of the
   enabled component write sets and the checksum fields.

Calibration edits, including Map 1 through Map 5 tables, the Developer
Immobilizer bit, and the cruise control configuration byte of the Cruise
Control Switch, are made on a built image through `defs/rom-defs/`.
Map 1 and the initial Map 2 through Map 5
copies come from the selected stock image, never from JK08A. The builder does
not call an Immobilizer patcher. Historical image identities and hardware
outcomes are retained in `hardware-results.toml`; the production path imports
only the current composition modules.

## Calibration transfer

`UPGRADE=1` performs the transfer in memory through the unified builder. The
same stages are available as an explicit local workflow: extraction into
local files, then application over a build of the stock image.

```bash
make rom-extract INPUT=tmp/tuned.bin \
  CALIBRATION=tmp/tuned-calibration.toml PROFILE=tmp/tuned-profile.toml
make rom-build INPUT=STOCK.bin OUTPUT=tmp/fresh.bin \
  PROFILE=tmp/tuned-profile.toml
make rom-calibrate INPUT=tmp/fresh.bin \
  CALIBRATION=tmp/tuned-calibration.toml OUTPUT=tmp/calibrated.bin
```

`calibration_ranges.py` declares the calibration ranges of each registered
ROM: the compatible window `0x8200..0x20000` without the ROM identity, the
builder write sets, the checksum fields, and every byte that a build layout
pins to its stock value, plus each Map 2 through Map 5 slot. The Rolling
Launch and CAN telemetry configuration records are builder write sets; their
settings travel in a build profile. Editor elements outside these ranges, such
as the load axis of the Engine Torque Map, are rejected by address.

`extract_calibration.py` accepts a registered stock image or an image built
from one: a calibrated stock image, a current builder output, or a registered
historical runtime endpoint of the selected ROM. It requires valid checksums
and every difference from the stock image inside the calibration ranges, the
builder write sets, or the checksum fields; any other difference is rejected
by address. The builder write sets must hold no runtime or one complete
runtime. The CAN telemetry layer must be wholly absent or match the current v3 payload,
configuration, mailbox record, and hooks. After removing a validated telemetry
layer in memory, the Rolling Launch layer, when supported, must be wholly
absent, match the exact current payload and configuration schema, or match one
registered historical endpoint. An endpoint places its
unit fingerprints, hook values, DID slots and record by its own addresses and
validates the record against the frozen contract of its schema; every other
offset of the current Rolling Launch layout and of the other registered
Rolling Launch and CAN telemetry endpoints of the ROM must hold the bytes below
the Rolling Launch layer: stock bytes, and the Map Switching replacement at the
hook words that both layers share.
Extraction and `UPGRADE` admit the writes of the registered endpoints of the selected ROM. A current telemetry layer is accepted only above the current Rolling
Launch endpoint or above a registered complete endpoint explicitly marked
compatible with that telemetry contract. The previous guarded ignition
controller remains a registered endpoint on every ROM that accepts a complete
Rolling Launch layer, including the JK08A ASCD state-6/7 arbiter variant. A
target without Rolling Launch must contain no Rolling Launch artifacts. Mixed
hooks or DIDs, unknown payload bytes, partial pointer tables, and invalid
configuration records are rejected as partial or unknown states.

The calibration file is local TOML schema 1. It binds the exact ROM and the
SHA-256 of its registered stock image, records the SHA-256 and runtime states
of the source, and lists each contiguous run of calibration bytes that differs
from a fresh stock build: the stock bytes for the window and the Map 1 bytes
for each Map 2 through Map 5 slot. No run crosses a range boundary. Its
`[settings]` table binds configuration settings by SHA-256; it is a check,
not a second source. CAN telemetry uses the configuration record bytes. The
Launch Control binding is the SHA-256 of the current `LCCF` v1 record, which
holds only logical settings. The derived efficiency table lies outside the
record, so the binding holds when a calibrated F table changes it; the F bytes
travel as calibration elements.
The historical telemetry wire identity is omitted from that settings binding;
its enabled state, CAN ID, and divisor transfer through the current profile
format. The
extracted profile carries the settings in the strict profile format below and
is read back through the profile loader before it is written. A source without
Launch Control settings yields the calibration file only. Every registered
historical Rolling Launch record has no profile schema 5 form: it is reported
with its fields, and the command then writes the calibration file only and
exits with status 3.

`apply_calibration.py` accepts only an image that a rebuild of the registered
stock image with the settings of its own configuration records reproduces byte
for byte. Each configuration record that the calibration file binds must hold
the extracted settings, so a transfer cannot fall back to the built-in profile
unnoticed; `REPLACE_SETTINGS=1` (`--replace-settings`) replaces them
explicitly. The command writes the calibration elements, derives the Launch
Control efficiency table again from F of the result, recalculates every
checksum, requires every difference from the build to lie inside the
calibration ranges, the efficiency table or checksum fields, and requires
the output to remain an extraction input. It creates the ROM with SHA-256,
MD5, and JSON manifest
sidecars under the same publication rules as the builder. Its manifest binds
the input, the calibration file and the result of its settings check, and the
output, which is marked `hardware_status=UNTESTED`.

Calibration files, profiles, and calibrated images are local artifacts. Both
commands write only outside the repository or to a path that Git ignores, such
as `tmp/`.

### Map calibration copy

`copy_map_slot.py` gives other maps the calibration of one map of an image
with the current Map Switching runtime:

```bash
uv run python -m patches.copy_map_slot tmp/upgraded.bin --source-map 3 \
  --output tmp/map-3-base.bin
uv run python -m patches.copy_map_slot tmp/upgraded.bin --source-map 3 \
  --target-maps 1 5 --output tmp/maps-1-5-from-3.bin
```

For every Map Switching family of the layout of the ROM, the command copies
the slot of `--source-map` over the slot of each target map; Map 1 is the
canonical stock table. `--target-maps` defaults to every other map. The
command recalculates the checksum fields and requires every changed byte to
lie in a target slot or a checksum field, and the result to remain an
extraction input that a build of the registered stock image followed by its
calibration reproduces byte for byte. It refuses an image without the current
Map Switching runtime, a source map among the targets, and an output path
equal to the input. It writes the ROM with SHA-256, MD5, and JSON manifest
sidecars under the publication rules of the builder; the manifest names the
families whose target slots changed and the changed byte count, and marks the
output `hardware_status=UNTESTED`. The Launch Control safety checks and
offline image verification remain those of `uv run python -m tools.rom_builder check`
(`tools/rom_builder/verify.py`), paired with the CI `Verify` gate on `master`.

## Offline verification, modular CLI, and devkit workflow

`tools/rom_builder/` provides the Layer-0 stdlib-only offline verification
engine (`tools/rom_builder/verify.py`), modular stockless ROM CLI
(`python -m tools.rom_builder`), and bench/vehicle devkit packaging workflow.
See [`../tools/rom_builder/README.md`](../tools/rom_builder/README.md) for the
full API and CLI reference.

- **Subcommands (`uv run python -m tools.rom_builder`):**
  - `inspect <image.bin>` reports ROM identity, checksum validity, `VQBH v2`
    metadata, active features, flash/RAM windows, and effective write mode.
  - `plan <image.bin> --features ... [--target-base <base.bin>]` computes
    Flash/RAM budgets, window placement, HCAN1 mailbox allocation, and
    conflicts.
  - `build <image.bin> --features ... -o <out.bin> [--target-base <base.bin>]`
    builds a modular `VQBH v2` ROM stocklessly, runs `verify_rom_image`
    fail-closed, and writes the image with its JSON manifest.
  - `rollback <image.bin> -o <out.bin>` rolls back a `VQBH v2` image to its
    calibrated stock base and recalculates checksums.
  - `check <image.bin> [--reference <ecu.bin>] [--mode auto|cal_only|full]`
    runs fast offline verification (~20-50 ms) without requiring stock `.bin`
    files on disk.
  - `devkit init` / `devkit seal` assembles verified bench/vehicle test
    directories (`firmware/`, `dashboard/`, `outputs/{logs,screens,...}/`, root
    checklists/docs) and seals `SHA256SUMS.txt` (excluding `outputs/` and
    `.DS_Store`).
- **Offline verification invariants (`verify_rom_image`):** every `check` run
  validates hardware preflight invariants (1 MiB / 1.5 MiB flash size, boot
  header flags `0x8000`/`0x8080`, `NHU\xF9` tail magic at `len - 0x7C`, and
  synthetic donor / unqualified `1UX0E` guards), full checksum domains across
  all 36 `checksum_schemas`, stockless classification via `classify_rom_image`,
  `VQBH v2` integrity and 4-invariant stockless rollback to
  `code_fingerprint_sha256`, feature safety invariants (`LCCF v1`,
  `hold_actuator` requirement, `E[0..40]` parity against stock table `F`,
  `ROM8[0x00008C2E] != 1`, `CAN_CFG`, `LTCF v1`), and optional
  `reference_image` + `mode` (`auto` / `cal_only` / `full`) write-mode
  compatibility.
- **Targeted local `.s` patch iteration:** all subcommands accept
  `--patch-pack <dir>` (default `defs/patch-pack`) and `--json`. During local
  assembly work, compile a targeted pack outside tracked `defs/patch-pack/`
  with `uv run python -m tools.mapkit.build_patch_pack --layouts <id> --output <dir>`
  and pass `--patch-pack <dir>` to `python -m tools.rom_builder`.
- **CI qualification:** firmware commits on `master` are qualified by the CI
  `Verify` gate (`.github/workflows/verify.yml`), which runs the static,
  source, graph, payload-lock, Python/JS test, and GNU `sh-elf-run` suites.

## Relocated address profiles

`rom-address-profiles.toml` records the exact stock addresses, capabilities,
and runtime allocations of the relocated targets.
`rom_address_profiles.py` binds every profile to its registered stock image,
verifies all original hook words, requires the complete erased ROM envelope,
preserves occupied stock mailboxes, and rejects incomplete variant contracts or
semantic tables. The registry has no implicit ROM selector.

The 8MFK runtime uses a uniform ROM relocation of `0xC700` and a RAM relocation
of `0x300`, while retaining explicit nonuniform stock hooks and application-RAM
sources. It switches an intake-cam target family and an exhaust-cam target
family independently. The intake family reuses the canonical CVTC allocation;
the exhaust family adds a second adapter and four map copies at the beginning
of the former telemetry future reserve. The target limiter copies the
two-byte-aligned stock throttle container with `MOV.W`; using the canonical
`MOV.L` loop would fault on SH-2E.
CAN Telemetry v3 on 8MFK uses stock-inactive mailbox 26 and a
completion ISR that handles that mailbox before tail-chaining to the complete
stock ISR. Its final `JMP` delay
slot restores `r0`, preserving the interrupted register file at the stock ISR
boundary. JK00C and JK00D telemetry binds the ECU-RAM fields to target source
symbols, whose meanings hold the producer correspondence of each binding, for
example `uv run kb show alpha_n_flow/ram`;
`uv run kb gaps --feature can_telemetry --layout jk00c` lists any unavailable
field.

The 1ND runtime uses a uniform ROM relocation of `0x60000` and a RAM relocation
of `-0x5100`, with explicit nonuniform SH7059 stock hooks and application-RAM
sources. Separate adapters cover both fuel-compensation banks and both warm-idle
banks. Its limiter atomically publishes two native fuel-cut caps, independent
eight-point activation and release curves, and the selected throttle scalar.
Exact pointer redirects feed those RAM shadows to the stock 190-byte hysteresis
state machine.
CAN Telemetry v3 uses mailbox 26 and a register-preserving
completion wrapper that tail-chains to the complete stock ISR.

The 1ME3B runtime uses a uniform ROM relocation of `0x69000` and a RAM
relocation of `-0x5100`, with explicit nonuniform SH7059 stock hooks and
application-RAM sources. The audited erased ROM envelope is
`0x00139DC4..0x0013FF00`, of which the Map Switching runtime claims
`0x0013B108..0x0013F000`; the audited Map Switching RAM allocation is
`0xFFFF0C00..0xFFFF1000`, of which Map Switching claims
`0xFFFF0C00..0xFFFF0F00`. Live Tuning (`LTCF v1`, see `live_tuning/live-tuning.md`) composes on `1ME3B`
either standalone above Map Switching (`build_rom.py` default) or layered above
CAN Telemetry v3 (modular `--features` / `nulz studio` Custom ROM Builder),
using HCAN1 mailboxes `MB22` RX `0x6FF` and `MB26` TX `0x6FE`. The adapter,
limiter, and telemetry contract matches the 1ND contract (with `1ME3B`
bench-qualified for layered MSCF v2 + CAN Telemetry v3 + Live Tuning in
`patches/hardware-results.toml`). The compiler lays out
the bitfield status
bytes of this image independently: the active and armed flags of the native
fuel-cut state byte are bits 3 and 2, and the MAIN switch bit of the ASCD flag
byte `0xFFFEB985` is bit 1. Bytes tested through explicit masks keep the 1ND
layout. Telemetry uses mailbox 26 and the same register-preserving completion
wrapper.

The JK78C runtime uses a uniform ROM relocation of `-0xB5600` from the VQ37
assembly layout and a RAM relocation of `-0x5100`, with explicit nonuniform
stock hooks and SH7058 application-RAM sources. The audited erased ROM envelope
is `0x0001CAAC..0x00020000`; active generated units end at `0x0001FA80`, leaving
a `0x580`-byte reserve. The audited RAM allocation is
`0xFFFF0C00..0xFFFF1000`, of which the runtime claims
`0xFFFF0C00..0xFFFF0F00`. Separate adapters cover both fuel-compensation banks
and both warm-idle banks. The limiter publishes the same native cap, curve, and
throttle contract as 1ND through JK78C-specific pointers and state bits.
CAN Telemetry v3 uses mailbox 26 and a register-preserving
completion wrapper that tail-chains to the complete stock ISR.

Every telemetry-profiled target binds the knock margin wrapper to its own slice
evaluator through hook `knock_margin_latch`, the only literal of that
evaluator, and reads the target selector byte, both channel bytes, the metric
array, and the threshold array through profile symbols. The wrapper tests
selector bit 3 at run time, so one source serves the stock primary selection
of JK08A and the stock alternate selection of the other targets. Query the
authoritative per-layout addresses directly from `kb` (`uv run kb where
knock_margin_latch/hook` and `patches/rom-address-profiles.toml`).

`runtime_targets.py` renders every target source through explicit stock and RAM
bindings. The JK08A values of the key tables of the feature targets and the
hook keys of each map target come from the entity files through `kb.targets`.
The selector host tests the named bit `main` of `ascd_state/ram` on each
layout, and the Launch Control engine tests it on JK08A: bit 7 on JK08A, JK00C,
and JK00D, bit 4 of
`0xFFFF450B` on JK78C, bit 5 on 1ND0A, 1ND3B, and JU66B, and bit 1 on 1ME3B.
`archetype-templates.json` stores the GNU-assembled SH-2E archetype ELF `.o`
templates (machine code plus symbolic relocations) that `tools/rom_builder/`
relocates at runtime for every registered target without requiring `sh-elf-as`.
Regenerate the template bundle only through:

```bash
make runtime-targets-generate
```

The production builder and executable gate consume the same projected layouts
and relocated payloads for every relocated target, and
`generate-targets.sh --check` proves bit-for-bit equality against GNU
`sh-elf-as` across all donor layouts.

## SH7059 1ND correspondence

`[layout.1nd]` in `patches/rom-address-profiles.toml` (projected from
`kb/feature/`) records the reviewed 1ND0A runtime allocation,
stock hooks, target-specific map topology, CAN bindings, and the 34 ECU-RAM
telemetry fields (51 total wire fields in CAN Telemetry v3; see
`can_telemetry/can-telemetry.md#telemetry-slots`). 1ND3B and JU66B share the
exact executable image and therefore the same addresses. `kb/feature/`
distinguishes direct mappings from target-specific adapters and unsupported
source semantics.

The 1ND knock function `0x06D948` stores the signed Q8 knock timing state
`0xFFFE8214` at `0x06DD78` only while bit 5 of `ROM8[0x8A2B]` is clear.
`knock_timing_state_raw` reads that word, which the stock configuration never
stores and so leaves at its start value. Bit 6 of `0xFFFE9488`, which the target
correction paths also consume, selects the high- or low-octane surface only
inside the gated half of the ignition coordinator `0x074D98`. Stock `ROM8[0x8A2B]` = `0xBA` (bit 5 set) executes the
mode-selected half instead, which picks its surface by the state code derived
from the VVEL mode.

The two ignition families are the executed 16x16 surfaces `0x00A410` and
`0x00A510` of that half. They reuse the geometry, slot storage, and pointer
tables of the two canonical 16x16 ignition families. The three surfaces of the
gated half, `0x009880`, `0x009980`, and `0x009A80`, hold equal stock bytes and
belong to no family. The ignition hook at `0x0757B8` serves a literal that only
the gated half reads, so every call through it passes through the adapter to
the stock lookup. The profile validator requires bit 5
of the stock configuration byte, equal stock bytes in the three gated
surfaces, and their absence from the family set.

The four 8x8 state-code surfaces `0x00A610`, `0x00A710`, `0x00A690`, and
`0x00A6D0` are four further ignition families. The coordinator reads them
through the separate 8x8 lookup `0x0285B4`, whose pointer it takes from the
single literal `0x074FB0`; the hook `ignition_state_lookup` redirects that
literal to the adapter `ignition_state_adapter`. The lookup takes `r4` to `r7`
and one stack argument, so the adapter substitutes only `r4`, leaves `r15` and
`PR` untouched, and tail-jumps to the stock lookup; any other table base
passes through unchanged. Its slot selection is local because the shared
helper lies outside `BRA` range. The second literal of the lookup, `0x075570`,
serves only the reference surface `0x00A650` of the stock-inert path and stays
stock. The adapter, four pointer tables, and sixteen 64-byte slot copies occupy
`0x135400..0x135900`, directly behind CAN Telemetry v3 `ecu_control`, and the
telemetry reserve starts at `0x135900`. The profile table
`ignition_state_storage` declares that allocation, and the target validator
requires each of the four table bases to occur exactly once in the stock
image, inside the literal pool of the hooked literal.

The 1ND address profile binds eighteen switched families: four DFCO rows, the
two executed 16x16 ignition surfaces, the four 8x8 state-code ignition
surfaces, shared cold-idle timing, default and alternate warm-idle
timing, default and alternate fuel compensation, native fuel-cut caps and
curves, and the throttle-limiter scalar. Custom CAN telemetry binds the schema
fields to 1ND0A source symbols, which hold the evidence of each binding. The two
intake CVTC duty command fields read 8-bit command cells: in the 16-bit duty
scheme that the stock calibration selects, the BFR programmer writes BFR7B and
BFR7A from 16-bit duty words, and the cells hold their high bytes after two
scheduler copies. The source symbols record the cell scale of that scheme
(`uv run kb show intake_cvtc_duty_command_b1/ram`,
[`JK78C.cvtc.md`](../defs/analysis/valve-timing/JK78C.cvtc.md)). The knock branch field reads the
target direct-difference inhibit state in its role, and the knock branch and
LTFT neutral control bytes keep their bit in another bit than 7mfk; the
capture moves each bit into the bit that the wire contract decodes and clears
the other bits of the byte. A field whose source meaning has a
status on the layout is encoded from cleared reserved RAM and remains
identified as unavailable in metadata;
`uv run kb gaps --feature can_telemetry --layout 1nd` lists those fields with
the evidence of each status.
1ND0A, 1ND3B, and JU66B share executable payload bytes but retain separate
stock identities, stage hashes, and six-field checksum closure.

## SH7059 1ME3B correspondence

`[layout.1me3b]` in `patches/rom-address-profiles.toml` (projected from
`kb/feature/`) records the reviewed 1ME3B runtime
allocation, stock hooks, target-specific map topology, CAN bindings, and all 60
ECU-RAM telemetry fields, distinguishing direct mappings from
target-specific adapters and unsupported source semantics.

The 1ME3B address profile binds the eighteen 1ND families. Stock
`ROM8[0x8A7D]` = `0x1C` has bit 3 set for the state-code dispatch. The two
16x16 surfaces `0x00A344` and `0x00A444` use lookup `0x029BA8` through five
aligned literals: `0x079420`, `0x0796F4`, `0x0799A4`, `0x079CAC`, and
`0x079E24`. Each literal redirects to the adapter at `0x13B340`. The four
8x8 state-code surfaces `0x00A544`, `0x00A644`, `0x00A5C4`, and `0x00A604`
use lookup `0x0293D8` through literals `0x079404` and `0x079994`, both of
which redirect to the adapter at `0x13E400`. The state adapter, four pointer
tables, and sixteen 64-byte slot copies occupy `0x13E400..0x13E900`.

Positive call-window obligations bind each lookup load, its actual indirect
JSR register, delay slot, table and axis operands, and any intervening stack
argument store. The executable gate reconstructs these stock instructions
independently and observes the changed lookup paths through the adapters.
The unchanged interpolation body is an observing simulator stub; interpolation
arithmetic, scheduler reachability, arbitrary computed consumers, and hardware
behavior remain outside this boundary. The reference surface `0x00A584`
remains outside the switched families.

The legacy profile key `ignition_unreferenced_routine` names
`0x0791A4..0x0797CB` for a bounded image scan. That scan rejects aligned
inbound pointer values and direct PC-relative branch encodings to the entry.
It does not establish absence of interior or computed control-flow entries.
No lookup pointer is excluded from coverage because of this region key.

CAN Telemetry v3 binds the ECU-RAM fields to 1ME3B source symbols,
which hold the evidence of each binding (selectable via modular
`--features map_switching,can_telemetry` or
`--features map_switching,can_telemetry,live_tuning` and the `nulz studio`
Custom ROM Builder; default `build_rom.py` runs on `1ME3B` keep standalone
Live Tuning via `MB22`/`MB26`). The two intake solenoid duty command fields
use the 16-bit duty scheme of 1ND. The knock surface and LTFT neutral control
fields read target bytes that keep their bit in another bit than 7mfk; the
capture moves each bit into the bit that the wire contract decodes and clears
the other bits of the byte (`uv run kb show knock_surface_state/ram`,
`uv run kb show ltft_publication_neutral_control/ram`). A field whose source meaning has a
status on the layout is encoded from cleared reserved RAM and remains
identified as unavailable in metadata;
`uv run kb gaps --feature can_telemetry --layout 1me3b` lists those fields with
the evidence of each status.

## SH7059 1EK7A correspondence

`[layout.1ek7a]` in `patches/rom-address-profiles.toml` (projected from
`kb/feature/`) records the stock hooks, native map
families, CAN bindings, and supported telemetry sources. The runtime uses
its own SH7059 flash and RAM reservations. The fused ignition coordinator
routes the hot and cold surfaces and the four state-code surfaces through
target-specific lookup literals. The executable fixture binds every redirected
lookup and checks pass-through calls using the original table and axis operands.
The stock CAN completion ISR remains the tail-call target for CAN
Telemetry v3, where
mailbox 26 carries payloads and mailbox 31 accepts control commands.

The on-request service `0xA0` mode `0x01` (`0x0013339C` loop `0x00133678..0x001337EE`
on 1ME3B; `0x00154458` loop `0x00154736..0x001548B6` on 1EK7A) tests
`[0xFFFE8000, 0xFFFFC000)` longword by longword with `0x55555555` and
`0xAAAAAAAA`, which covers the runtime RAM allocations
`[0xFFFF0C00, 0xFFFF0F00)` on 1ME3B (`free_ram` `[0xFFFF0C00, 0xFFFF1000)`)
and `[0xFFFF5600, 0xFFFF5900)` on 1EK7A (`free_ram` `[0xFFFF5600, 0xFFFF5A00)`).
For each tested longword the routine polls `CHCR0.DE`, `CHCR1.DE`, and
`CHCR2.DE` (`0xFFFFECCC`, `0xFFFFECDC`, `0xFFFFECEC`), masks ordinary
interrupts (`SR.IMASK = 0xF`), writes the test patterns, and restores the
original word before unmasking on success and on either mismatch path.

Both stock images set the active application `VBR` to `0x00020004` during boot
(`0x00002682` on 1ME3B, `0x000024D8` on 1EK7A) and again at application startup
(`0x00022362`, `0x000223F6`), initializing `R15` to `0xFFFF7FFC`. Along the
scheduled RAM-test path, `R15` sits at `0xFFFF7F40` (`0xFFFF7F2C` via cold boot
`TRAPA #62`) on 1ME3B and `0xFFFF7F38` (`0xFFFF7F28` via cold boot) on 1EK7A.
The active application NMI vector at `VBR + 0x2C = 0x00020030` selects
`0x0002E194` on 1ME3B and `0x0002EE9C` on 1EK7A. Both 106-byte NMI handlers are
byte-identical and access only a 40-byte stack frame on `R15` (32 bytes pushed
by the handler plus the 8-byte CPU exception frame), `SYSCR1` (`0xFFFFF708`,
toggling `RAME` around a register-only delay loop selected by `SYSCR2`
`0xFFFFF70B` bit 7 `CKSEL`), and `DMAOR` (`0xFFFFECB0`, clearing `NMIF` bit 1).
Neither NMI handler reads or writes any ECU RAM outside its 40-byte stack
frame, which remains more than 28 KiB above the 1ME3B allocation and more than
9 KiB above the 1EK7A allocation. Low-ROM `VBR = 0x00000000` maps NMI
(`0x0000002C`) to the reset entry (`0x00002614` / `0x00002470`) and is entered
only on reset or reflash handoff (`0x0012B634` / `0x0014BE7A`).

An exhaustive scan of all 32-bit literals, 16-bit `mov.w` literals, and
`0xFFFFEC00`/`0xFFFFED00` register-base sequences across both 1.5 MiB stock
images shows that only DMAC channel 2 is configured or enabled. Startup
(`0x0002DEB4` and `0x0002DFAE` on 1ME3B; `0x0002EBBC` and `0x0002ECB6` on
1EK7A) clears `TE` (`&= ~0x02`, preserving `DE` and `RS`) in all four channel
control registers `CHCR0..CHCR3`, `0x0002F3E4` / `0x00030100` enables
`DMAOR = 0x0001`, and `0x000D9310` / `0x000E3580` performs a separate read-only
`DE` check across all four channels. Channel 2 (`0x00072D4C` / `0x00074334`,
`DEI2` at `0x00020134` -> `0x00072E0E` / `0x000743F6`) writes only two
128-byte ADC2 knock buffers (`DMATCR2 = 0x80`, bank index 0/1) at
`[0xFFFEE1B8, 0xFFFEE2B8)` on 1ME3B and `[0xFFFEE718, 0xFFFEE818)` on 1EK7A,
both disjoint from the runtime allocations and polled by `CHCR2.DE` before each
tested word. Channels 0, 1, and 3 have no `SAR`, `DAR`, `DMATCR`, or
`CHCR.DE = 1` writes anywhere in either stock image, and their interrupt
vectors (`DEI0`/`DEI1`/`DEI3` at `0x00020124`, `0x0002012C`, `0x0002013C`)
point to the default startup stub (`0x00022358` / `0x000223EC`). Thus no stock
NMI or DMA context reaches the reserved runtime RAM while the `0xA0` mode
`0x01` test patterns are present. The executable patch fixtures cover their
declared simulator contexts. Live bench RAM-test state preservation, live DMAC
register state (`DMAOR = 0x0001`, `CHCR0..CHCR3 = 0`), and clean runtime
reinitialization after an asynchronous power-loss reset mid-sweep are validated
on `23710-1ME3B` (`patches/hardware-results.toml`,
`sh7059_ram_test.1me3b_bench_2026_12_29`); `1EK7A` and `1ND` hardware bench
parity remains untested.

## SH7058 JK78C correspondence

`[layout.jk78c]` in `patches/rom-address-profiles.toml` (projected from
`kb/feature/`) records the reviewed JK78C runtime
allocation, stock hooks, VQ37 map topology, CAN bindings, and the 34 ECU-RAM
telemetry fields (51 total wire fields in CAN Telemetry v3), distinguishing
direct mappings from target-specific adapters and unsupported source semantics.

The JK78C address profile binds fourteen families, the 1ND set without the
four state-code ignition surfaces that the JK78C coordinator does not carry,
while retaining independent SH7058 addresses and stock code. Its two ignition families
are the executed surfaces `0x00A10A` and `0x00A20A` of the mode-selected half of
the coordinator `0x069AB8`, which stock `ROM8[0x8965]` = `0xBA` (bit 5 set)
executes and which picks the surface by coolant temperature. The three
equal-byte surfaces of the gated half, `0x0095CA`, `0x0096CA`, and `0x0097CA`,
belong to no family and pass through the adapter under the same validator
rules as 1ND. The ignition hooks at `0x062F10` and `0x069DB0` serve the knock
path and the gated half only, so every call through them passes through. CAN Telemetry v3 binds the schema fields to JK78C source symbols, which hold the
evidence of each binding. Under the stock calibration the knock timing field carries the
start value of its word (`uv run kb show knock_timing_state/ram`), and the Fuel
Compensation Main column field reads the column word of the target Fuel
Compensation surfaces in place of the JK08A coordinate cell
(`uv run kb show fuel_compensation_column_coordinate_snapshot/ram`). The knock branch field reads the
target direct-difference inhibit state in its role, and the capture moves the
bits of the knock branch and LTFT neutral control bytes into the bits that the
wire contract decodes. The profile also binds both SUM16 regions and both runtime SUM/XOR
regions to the independently reproduced stock checksum values.

The flash-envelope audit distinguishes comparison operands from executable
address references. The reviewed literal loads have these uses:

| Value | Load instructions | Use |
| --- | --- | --- |
| `0x1E30C` | `0x0DA356`, `0x0DA462` | Unsigned comparison limit at `0x0DA35C` and `0x0DA468` |
| `0x1FFFE` | `0x088196` | Saturation comparisons at `0x0881A0` and `0x0881B0` |
| `0x1FFFF` | `0x001816`, `0x002C98` | Unsigned range bounds at `0x001818` and `0x002C9E` |

These sites compare the loaded values rather than dereferencing them or
transferring control to them. A numeric operand equal to a flash address does
not by itself establish a memory access. The reference exclusion check covers
the combined Map Switching and CAN telemetry write ranges.
It conservatively preserves the disjoint audit candidates `0x1FE00`,
`0x1FFFE`, and `0x1FFFF`. The exported 32-bit load query has no exact match for
`0x1FE00`; its use remains unclassified, and absence of a match does not
establish absence of runtime access.

A full instruction and p-code RAM audit found no stock access to the claimed RAM
range. These static results establish software ownership only; JK78C remains
`UNTESTED` on bench and vehicle hardware.

## MultiROM Wave 1.2 correspondence

`patches/rom-address-profiles.toml` (projected from `kb/feature/`) binds six
additional qualified layouts covering 120 sibling ROMs with five-slot Map
Switching and CAN Telemetry v3:

| Layout | Canonical ROM (siblings) | MCU / archetype | Verified Flash windows | Verified free RAM window | HCAN1 mailbox table / completion | Service `0xA0/01` audit |
| --- | --- | --- | --- | --- | --- | --- |
| `1pn5a` | `1PN5A` (30; 3 checksum schemas: `1PN5A`, `1PN5B`, `1PP9A`) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x15B77C..0x17FF80` | `0xFFFF2100..0xFFFF7000` (20,224 B; boot zero-fill `0x02EB40..0x02EB50` clears through `0xFFFF200B`) | 36-rec at `0x9944`; MB22 (`0x9998`, `0xFFFFDBC8`) free across all 30 siblings (`1PN5A`/`1PN5B`/`1PP9A` pair TX=MB22 / RX=MB19); `tail_chain` SLE1 `0x148150` | `1me3b_baseline`, 106 B zero-RAM NMI, entry `0x154524` |
| `jl20a` | `JL20A` (1) | SH7058 / `single_exhaust`, `dual_octane`, `split` | `primary` `0x0D1CC4..0x0FFF80` (exclusions `0x0F4240..0x0F4244`, `0x0FB61C..0x0FB620`) | `0xFFFF5D00..0xFFFF7000` (4,864 B) + `0xFFFF0C00..0xFFFF1000` (1,024 B; boot copy ceiling `0xFFFF0AF4`, debug monitor `0xFFFF013C..0xFFFF0800`) | 30-rec at `0x975A`; MB26 (`0x97BE`) inactive, off-table MB31 free; `tail_chain` SLE1 `0x0C74C0` | N/A (SH7058) |
| `ey00e` | `EY00E` (26) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x159000..0x17FF80` | `0xFFFF1D00..0xFFFF7000` (21,248 B; boot zero-fill ceiling below `0xFFFF1D00`) | 36-rec at `0x9904`; MB26 (`0x9968`) inactive on 22 siblings, dynamic allocation on 4 ICC siblings (`1JT5E`/`1JT6E`/`EY05E`/`EY06E`); `tail_chain` SLE1 `0x1454F8` | `1me3b_baseline`, 106 B zero-RAM NMI, entry `0x1518BC` |
| `jl26b` | `JL26B` (28) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x154000..0x17FF80` | `0xFFFF1D00..0xFFFF7000` (21,248 B; boot zero-fill ceiling below `0xFFFF1D00`) | 36-rec at `0x9978`; MB26 (`0x99DC`) inactive on 24 siblings, dynamic allocation on 4 ICC siblings (`JL36B`/`JL37B`/`JL48B`/`JL49B`); `tail_chain` SLE1 `0x13FE1C` | `1me3b_baseline`, 106 B zero-RAM NMI, entry `0x14BFE0` |
| `3wj0c` | `3WJ0C` (20) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x164000..0x17DFF0`, `verified_tail` `0x17F200..0x17FF80` (bypasses ROM-resident kernel `[0x17E000..0x17F194)`) | `0xFFFF3800..0xFFFF7000` (14,336 B; boot zero-fill ceiling below `0xFFFF3800`) | Gen D 37-rec at `0x99B4`; MB26 (`0x9A18`) inactive on 18 siblings, cross-bank TX=MB15 (Bank 0) / RX=MB31 (Bank 1) on `3WJ5C`/`3WJ6C`; `tail_chain` SLE1 `0x150230` | `gen_d_r2`, 106 B zero-RAM NMI, entry `0x15C674` |
| `6wa0b` | `6WA0B` (15) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x165000..0x17DFF0`, `verified_tail` `0x17F200..0x17FF80` (bypasses ROM-resident kernel `[0x17E000..0x17F194)`) | `0xFFFF3900..0xFFFF7000` (14,080 B; boot zero-fill ceiling below `0xFFFF3900`) | Gen D 37-rec at `0x99C8`; MB26 (`0x9A2C`) inactive on 12 siblings, cross-bank TX=MB15 (Bank 0) / RX=MB31 (Bank 1) on `6WA5B`/`6WA6B`/`6WJ1B`; `tail_chain` SLE1 `0x15137C` | `gen_d_6wa0b`, 106 B zero-RAM NMI, entry `0x15D7A0` |

On the five SH7059 fused layouts, the four unavailable telemetry fields
(`exhaust_cvtc_actual_b1`, `exhaust_cvtc_actual_b2`, `exhaust_cvtc_target`, and
`knock_timing_state`) read the cleared layout `can_state + 0x1E` zero byte
(`0xFFFF571E` on `1pn5a`, `0xFFFF1E1E` on `ey00e`/`jl26b`, `0xFFFF391E` on
`3wj0c`, and `0xFFFF3A1E` on `6wa0b`). On `jl20a`, all 34 ECU-RAM telemetry
sources are populated. Each of the six layouts is validated statically and
dynamically in GNU `sh-elf-run` (including deep-tier ignition consumer
execution, SH7059 Service `0xA0/01` sweeps, and Gen D cross-bank `3WJ5C`/`6WA5B`
verification) and remains `UNTESTED` on bench and vehicle hardware.

## MultiROM Wave 1.3 correspondence

`patches/rom-address-profiles.toml` (projected from `kb/feature/`) completes
qualified SH7059 VQ37VHR coverage across the remaining eight layouts covering
29 sibling ROMs with five-slot Map Switching and CAN Telemetry v3:

| Layout | Canonical ROM (siblings) | MCU / archetype | Verified Flash windows | Verified free RAM window | HCAN1 mailbox table / completion | Service `0xA0/01` audit |
| --- | --- | --- | --- | --- | --- | --- |
| `1bu4a` | `1BU4A` (4: `1BU4A`/`1BU5A`/`1WW2A`/`1WW3A`) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x13867C..0x17FF80` (exclusions `0x13FFEC..0x13FFF0`, `0x140104..0x140108`) | `0xFFFF0C00..0xFFFF7000` (25,600 B; bootloader copy `0x0028E2..0x002900` reaches `0xFFFF0B07`) | 36-rec at `0x9798`; MB22 (`0x97EC`, `0xFFFFDBC8`) free across all 4 siblings (cross-bank TX=MB22/RX=MB15 on `1WW2A`/`1WW3A`); `tail_chain` SLE1 `0x126174` | `1me3b_baseline`, 106 B zero-RAM NMI (`0x02E170`), entry `0x131C28` |
| `1ww3b` | `1WW3B` (3; 3 checksum schemas: `1WW3B`/`3EV2A`/`3EV3A`) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x13B048..0x17FF80` (exclusions `0x13FFEC..0x13FFF0`, `0x140104..0x140108`) | `0xFFFF0C00..0xFFFF7000` (25,600 B; bootloader copy `0x002740..0x002752` reaches `0xFFFF0B1B`) | 36-rec at `0x97D8`; MB22 (`0x982C`, `0xFFFFDBC8`) free across all 3 siblings (cross-bank TX=MB22/RX=MB15 on all 3); `tail_chain` SLE1 `0x1286B4` | `1me3b_baseline`, 106 B zero-RAM NMI (`0x02E4B0`), entry `0x134574` |
| `1mh2a` | `1MH2A` (1) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x13B93C..0x17FF80` (exclusions `0x13FFEC..0x13FFF0`, `0x140104..0x140108`) | `0xFFFF0C00..0xFFFF7000` (25,600 B; boot zero-fill `0x02E07C` clears through `0xFFFF0B43`) | 36-rec at `0x9818`; MB22 (`0x986C`, `0xFFFFDBC8`) free (TX=MB22/RX=MB19); `tail_chain` SLE1 `0x128918` | `1me3b_baseline`, 106 B zero-RAM NMI (`0x02E3DC`), entry `0x134864` |
| `1nk6a` | `1NK6A` (1) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x13B538..0x17FF80` (exclusions `0x13FFEC..0x13FFF0`, `0x140104..0x140108`) | `0xFFFF0C00..0xFFFF7000` (25,600 B; bootloader copy `0x002740..0x002752` reaches `0xFFFF0B1B`) | 36-rec at `0x97EC`; MB26 (`0x9850`, `0xFFFFDC48`) inactive (TX=MB26/RX=MB31); `tail_chain` SLE1 `0x128BBC` | `1me3b_baseline`, 106 B zero-RAM NMI (`0x02E4B0`), entry `0x134A7C` |
| `1my2a` | `1MY2A` (2; 2 checksum schemas: `1MY2A`/`1MY3A`, 192 B split-byte native fuel-cut) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x154000..0x17FF80` | `0xFFFF1D00..0xFFFF7000` (21,248 B; boot zero-fill `0x02E844` clears through `0xFFFF1C9B`) | 36-rec at `0x9950`; MB22 (`0x99A4`, `0xFFFFDBC8`) free on both siblings (TX=MB22/RX=MB19); `tail_chain` SLE1 `0x13ECD4` | `1me3b_baseline`, 106 B zero-RAM NMI (`0x02EBA4`), entry `0x14AEAC` |
| `6ga0b` | `6GA0B` (6) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x165000..0x17DFF0`, `verified_tail` `0x17F200..0x17FF80` (bypasses ROM-resident kernel `[0x17E000..0x17F194)`) | `0xFFFF3900..0xFFFF7000` (14,080 B; boot zero-fill `0x031EA8` clears through `0xFFFF381B`) | Gen D 37-rec at `0x99B4`; MB26 (`0x9A18`, `0xFFFFDC48`) inactive across all 6 siblings (TX=MB26/RX=MB31); `tail_chain` SLE1 `0x151034` | `gen_d_r2`, 106 B zero-RAM NMI (`0x032240`), entry `0x15D44C` |
| `6gc0b` | `6GC0B` (6) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x169000..0x17DFF0`, `verified_tail` `0x17F200..0x17FF80` (bypasses ROM-resident kernel `[0x17E000..0x17F194)`) | `0xFFFF4000..0xFFFF7000` (12,288 B; boot zero-fill `0x031F90` clears through `0xFFFF3F33`) | Gen D 37-rec at `0x99F8`; MB26 (`0x9A5C`, `0xFFFFDC48`) inactive across all 6 siblings (TX=MB26/RX=MB31); `tail_chain` SLE1 `0x154D1C` | `gen_d_r2`, 106 B zero-RAM NMI (`0x032328`), entry `0x1611D0` |
| `6ge0c` | `6GE0C` (6, Deep Gate #2; 180 B native fuel-cut `0x082EDA`) | SH7059 / `vvel_intake`, `vq37_fused_state`, `fused` | `primary` `0x16D000..0x17DFF0`, `verified_tail` `0x17F200..0x17FF80` (bypasses ROM-resident kernel `[0x17E000..0x17F194)`) | `0xFFFF4800..0xFFFF7000` (10,240 B; boot zero-fill `0x033F44` clears through `0xFFFF4797`) | Gen D 37-rec at `0x9B08`; MB26 (`0x9B6C`, `0xFFFFDC48`) inactive across all 6 siblings (TX=MB26/RX=MB31); `tail_chain` SLE1 `0x1597EA` | `gen_d_r7`, 110 B zero-RAM NMI (`0x0342D4`), entry `0x165D50` |

On all eight SH7059 fused layouts, the four unavailable telemetry fields
(`exhaust_cvtc_actual_b1`, `exhaust_cvtc_actual_b2`, `exhaust_cvtc_target`, and
`knock_timing_state`) read the cleared layout `can_state + 0x1E` zero byte
(`0xFFFF0D1E` on `1bu4a`/`1ww3b`/`1mh2a`/`1nk6a`, `0xFFFF1E1E` on `1my2a`,
`0xFFFF3A1E` on `6ga0b`, `0xFFFF411E` on `6gc0b`, and `0xFFFF491E` on `6ge0c`).
`6ge0c` is promoted to the Deep Gate exemplar set (`DEEP_GATE_LAYOUTS`) with
recompiled ignition consumers, `gen_d_r7` Service `0xA0/01` sweep execution,
110 B zero-ECU-RAM NMI verification, and 180 B native fuel-cut execution.
Each layout remains `UNTESTED` on bench and vehicle hardware.

## SH7058 VQ37 tight MultiROM

`patches/rom-address-profiles.toml` (projected from `kb/feature/`) binds the two
tight SH7058 VQ37VHR layouts (`jk71b` and `jk75c`) with five-slot Map Switching
(`MSCF v2` + `MSPE`), Rolling Launch disabled, and CAN Telemetry v3:

| Layout | Canonical ROM | MCU / archetype | Verified Flash windows and split allocation | Verified free RAM windows | HCAN1 mailbox table / completion | Shutdown mask and telemetry zero |
| --- | --- | --- | --- | --- | --- | --- |
| `jk71b` | `JK71B` (5AT) | SH7058 / `vvel_intake`, `vq37_gated_no_state`, `split` | `cal_envelope` `0x01CCB0..0x020000` (13,136 B; `0x01E30C` proven-safe constant; `injected_rom` `0x01CD08..0x01EE80`, `rom_offset = -0xB5400`), `verified_tail` `0x0FCDDC..0x0FFF80` (12,708 B; split `injected_can_rom` `0x0FDA80..0x0FED00`, `can_rom_offset = +0x29800`, `cruise_free` `0x0FED00..0x0FF500`, `eeprom_persistence` `0x0FF500..0x0FFD00`, VQBH anchor `0x0FFE00`) | `primary` `0xFFFF6400..0xFFFF7000` (3,072 B; `injected_ram` `0xFFFF6400..0xFFFF6700`, `cruise_free` `0xFFFF6700..0xFFFF6720`, `eeprom` `0xFFFF6720..0xFFFF6760`), `secondary` `0xFFFF0C00..0xFFFF1000` (1,024 B; debug RAM monitor `0xFFFF013C..0xFFFF0800` excluded) | 30-rec at `0x941A`; TX=MB26 (`0x947E`, stock `0x05000000`), RX=MB31 off-table; `tail_chain` SLE1 `0x0EE5F0` | `shutdown_req_mask = 0x04` (bit 2 of `0xFFFF44AC`), `ascd_state` `0xFFFF443B` bit 4 (`0x10`), `telemetry_zero_source = 0xFFFF651E` (`can_state + 0x1E`) |
| `jk75c` | `JK75C` (6MT) | SH7058 / `vvel_intake`, `vq37_gated_no_state`, `split` | `cal_envelope` `0x01CD14..0x020000` (13,036 B; `0x01E30C` proven-safe constant; `injected_rom` `0x01CE08..0x01EF80`, `rom_offset = -0xB5300`), `verified_tail` `0x0FD980..0x0FFF80` (9,728 B; split `injected_can_rom` `0x0FDA80..0x0FED00`, `can_rom_offset = +0x29800`, `cruise_free` `0x0FED00..0x0FF500`, `eeprom_persistence` `0x0FF500..0x0FFD00`, VQBH anchor `0x0FFE00`) | `primary` `0xFFFF6500..0xFFFF7000` (2,816 B; `injected_ram` `0xFFFF6500..0xFFFF6800`, `cruise_free` `0xFFFF6800..0xFFFF6820`, `eeprom` `0xFFFF6820..0xFFFF6860`), `secondary` `0xFFFF0C00..0xFFFF1000` (1,024 B; debug RAM monitor `0xFFFF013C..0xFFFF0800` excluded) | 30-rec at `0x9426`; TX=MB26 (`0x948A`, stock `0x05000000`), RX=MB31 off-table; `tail_chain` SLE1 `0x0EF194` | `shutdown_req_mask = 0x04` (bit 2 of `0xFFFF44D5`), `ascd_state` `0xFFFF4463` bit 4 (`0x10`), `telemetry_zero_source = 0xFFFF661E` (`can_state + 0x1E`) |

Neither layout has enough contiguous erased Flash inside `cal_envelope` alone
for both Map Switching (`0x2178` B) and CAN Telemetry v3 (`0x1280` B), so both
profiles use the optional split `injected_can_rom` Flash window
(`0x0FDA80..0x0FED00`, `can_rom_offset = +0x29800`) inside `verified_tail`
while keeping Map Switching code inside `cal_envelope`. Because `injected_rom`
resides inside `[0x008200..0x020000)`, calibration-only writes (`cal_only`,
service `34 81`) overlapping the patch window are rejected fail-closed by the
Flash safety validator and require full-mode flashing (`34 82`). Both layouts
share `startup_warm_return_pc = 0x0002A2EC`, `startup_cold_return_pc = 0x0002A576`,
and `startup_shared_pointer = true`. The three absent exhaust-CVTC telemetry
fields (`exhaust_cvtc_actual_b1_raw`, `exhaust_cvtc_actual_b2_raw`,
`exhaust_cvtc_target_raw`) read the cleared `telemetry_zero_source` byte
(`0xFFFF651E` on `jk71b`, `0xFFFF661E` on `jk75c`); `intake_cvtc_target/ram` is
16-bit (`0xFFFF21D6` on `jk71b`, `0xFFFF21E6` on `jk75c`, matching the 16-bit
`coherent_snapshot` copy at `0x0002135E`). Both layouts are validated statically
and dynamically in GNU `sh-elf-run` (`make verify-firmware FIRMWARE_LAYOUTS=jk78c,jk75c,jk71b`)
and remain `UNTESTED` on bench and vehicle hardware.

## Build profile (schema 5)

Without `--profile`, every target uses the built-in disabled `LCCF` v1 record
with every Stationary and Rolling map disabled, CAN telemetry disabled, default
Map Switching cruise-free/EEPROM settings, Rotational Idle disabled, and the
target's default Live Tuning configuration where supported. It is a valid
disabled record, not a hardware test profile.
`uv run python -m tools.rom_builder check` (`tools/rom_builder/verify.py`)
refuses an enabled map while the Launch Control layout declares no hold
actuator. All qualified relocated targets carry Map Switching and CAN Telemetry
v3 (plus Live Tuning on `1ME3B`); Launch Control and Rotational Idle remain
active on
`sh7058_7mfkavn86` and planned on relocated targets. A separate local TOML file
of profile schema 5 configures Launch Control and any optional `[can_telemetry]`,
`[map_switching]`, `[rotational_idle]`, and `[live_tuning]` sections. The values
below show the format and are not recommended settings:

```toml
schema_version = 5
rom = "sh7058_7mfkavn86"
name = "launch-maps-2-3"

[launch_control]
stationary_enabled_maps = [2, 3]
rolling_enabled_maps = [2, 3]
coolant_min = 10
coolant_max = 220
stationary_max_speed = 30
stationary_min_pedal = 150
stationary_trim_band_native = 32
rolling_min_speed = 200
rolling_max_speed = 1200
min_rpm_native = 160
rolling_min_pedal = 3
target_speed_offset = 0
window_width = 40
window_top = 20
u_rate_limit = 50
integrator_limit = 500
abort_above = 150
abort_below = 100
stationary_timeout_ticks = 488
rolling_timeout_ticks = 781
rearm_ticks = 98
speed_frame_age_limit = 10
live_rpm_min_native = 200
live_rpm_max_native = 440
rpm_step_native = 8
stationary_rpm_native = [320, 320, 360, 320, 320]
stationary_soft_width_native = [0, 16, 16, 0, 0]
stationary_trim = [0, 10, 10, 0, 0]
rolling_ki = [0, 2, 2, 0, 0]
rolling_trim = [0, 20, 20, 0, 0]
floor_command = [0, 120, 120, 0, 0]

[can_telemetry]
enabled = false
can_id = 0x6F0
tick_divisor = 1
```

Run it with:

```bash
make rom-build INPUT=INPUT.bin OUTPUT=OUTPUT.bin \
  PROFILE=LOCAL-PROFILE.toml
```

`stationary_enabled_maps` and `rolling_enabled_maps` use one-based map numbers.
`stationary_rpm_native`, `stationary_soft_width_native`, `stationary_trim`,
`rolling_ki`, `rolling_trim`, and `floor_command` are map-slot fields: a scalar
sets all five maps, and a list of five values sets Maps 1 through 5 in order.
Omitted fields in `[launch_control]` fall back to `launch_control.Calibration()`
defaults; unknown fields and legacy `[rolling_launch]` profiles (schemas 1
through 4) are rejected. Every slot must satisfy its field
contract whether or not its map is enabled, and the resulting 110-byte `LCCF`
v1 configuration must pass the independent fail-closed model.
The builder writes the efficiency table from F of the image it builds; the
table is not a profile field.
`rom` may name an applicable registered family or one exact member. Enabled
Launch Control settings require a member of `sh7058_7mfkavn86`. A relocated
target uses the disabled Launch Control record.
Optional root tables in schema 5 profiles:

- `[can_telemetry]`: strict keys `enabled`, `can_id`, and `tick_divisor`.
- `[map_switching]`: cruise-free selector flags (`ascd_enabled`,
  `cruise_free_enabled`, `tach_allowed`, `mil_enabled`), thresholds/timers, and
  optional EEPROM persistence fields (`eeprom_persistence`,
  `eeprom_write_delay_ticks`, `eeprom_wip_timeout_ticks`,
  `eeprom_max_retries`).
- `[rotational_idle]`: `sh7058_7mfkavn86` only: `enabled_maps`, controller
  fields (`q_max`, `kp_q8`, `ki_q8`), and per-map slot fields
  (`target_rpm_native`, `air_add_native`, `fixed_ign_cmd`).
- `[live_tuning]`: `sh7058_7mfkavn86` and `1ME3B` only: optional
  `build_fingerprint` and `session_key` overrides.
Speeds and the window and abort fields are km/h*10; `rolling_min_speed = 0` and
`rolling_max_speed = 0` disable their side of the Rolling activation range, and
`rolling_min_pedal = 0` disables the Rolling pedal-position activation gate.
RPM fields are native counts of 12.5 RPM, `stationary_max_speed` is km/h*10,
the trims and the floor are APC command counts, the controller fractions are
thousandths, the timers count runtime ticks, and `launch-control.md` states the
branches and the contract of every field.
Concrete profiles remain local and are not versioned.

### Editor changes to map slots

The ROM editor (`defs/rom-defs/`) exposes
each map's Stationary RPM target and soft width in RPM, the Stationary and
Rolling trims in degrees, the Rolling integral gain, and the timing floor in
degrees ATDC. A zero soft width is the hard two-step.
The floor display is `floor_command - 110`; a negative ATDC value is before TDC.
The unsigned stored gain has the runtime's signed-positive limit of 32767. Each
trim is limited to 0..40 degrees. The efficiency table is hidden from the
editors. A map-slot edit leaves the table current.

After editing the F table, normalize the image into a new file:

```bash
uv run python -m patches.build_rom tmp/edited.bin \
  --refresh-launch-control \
  --output tmp/ready.bin
uv run python -m tools.rom_builder check tmp/ready.bin
```

The command rewrites only the efficiency table from F of the edited image and
the checksum fields. It rejects invalid independent settings, unknown or
partial runtimes, illegal calibration changes, and a result that does not
rebuild byte for byte. It never replaces the input. The image remains
`UNTESTED`; offline verification via `uv run python -m tools.rom_builder check`
(`tools/rom_builder/verify.py`) and a green CI `Verify` run on `master` remain
mandatory. A direct editor save of F with a stale `E[0..40]` table is refused
by `tools/rom_builder/verify.py` (`lc_efficiency_mismatch`).

The efficiency table covers every retard count 0..40 of the F axis, so no
slot field depends on it, and an editor never computes it. Calibration
extraction and `rom-calibrate` preserve all logical map-slot settings and
derive the table again after F-table calibration bytes are applied.

Launch Control and CAN telemetry settings edited in a built image through an
editor travel in the extracted profile of the calibration transfer. Application
of a calibration file refuses a build whose configuration records differ from
the extracted settings and names the differing components, such as
`rolling_launch` or `can_telemetry`. Disabling Map 1 Launch Control through an
editor therefore carries over only through the extracted profile or an explicit
replacement. On a Launch Control layout with the spark-cut hold actuator, the
application also refuses a calibration that sets the misfire-latch byte
`ROM8[0x00008C2E]` to the actuator marker `0x01`, and
`uv run python -m tools.rom_builder check` (`tools/rom_builder/verify.py`)
refuses such an image (`lc_misfire_marker_collision`).

## CAN telemetry v3 configuration

The optional `[can_telemetry]` table is strict: `enabled`, `can_id`
(`0x001..0x6F0`, reserving the 16-ID block `can_id..can_id + 0x0F`), and
`tick_divisor` (`1..255`). Omitting it selects the disabled default
(`enabled = false`, `can_id = 0x6F0`, `tick_divisor = 1`). CAN Telemetry v3 is
active across all qualified ECM layouts in
`../rom-images/support-matrix.md#feature-targets` (vehicle-qualified on `7mfk`
and KOEO bench-qualified on `1ME3B` in `hardware-results.toml`).

On `7mfk`, the builder configures stock-inactive mailbox 26 (`0x000097BE`) as
interrupt-enabled transmit type 4 for `can_id` (reprogrammed per frame across
`can_id + 0..9` at runtime) and configures mailbox 31 for polled CRC-16
control on `can_id + 0x0F` (`0x6FF`). `enabled` controls ROM byte `0x000D4E03`
(default `00`); persistent startup streaming is managed via EEPROM record v2
(`AUTOSTART_ON`/`AUTOSTART_OFF`), and `START`/`STOP` override streaming until
reset.

The 16-byte runtime configuration record binds magic `0x4354`, protocol
version `3`, enable state, schema version `3`, core frame count `9`, divisor,
base CAN ID, schema CRC-16 (`0x94E7`), and integrity word `0x54454C33`
(`TEL3`). The current active and future allocations are listed in
`runtime-reservations.md`.

## Output contract

One successful file build creates four non-overwriting artifacts:

- `OUTPUT.bin`;
- `OUTPUT.bin.sha256`;
- `OUTPUT.bin.md5`;
- `OUTPUT.bin.manifest.json`.

An existing byte-identical set is accepted as idempotent. A conflicting file
found before staging causes the invocation to fail before any missing artifact
is created. Missing artifacts are written to temporary sibling files, flushed,
synchronized, and read back before publication. Sidecars are published before
the ROM, using atomic links that cannot replace existing files. An ordinary
publication failure removes only unchanged files created by that invocation;
identical files from an earlier attempt remain available for a retry. An
interruption can leave complete sidecars or temporary files, but cannot expose
a partially written ROM at its final path. The default output is adjacent to
the input; inputs under `rom-images/` require an explicit `--output`.

The JSON manifest binds the stock input, all enabled runtime stages (Map
Switching, Launch Control, CAN Telemetry, Rotational Idle, and Live Tuning),
their runtime configurations, CAN mailbox record, final output, checksum
values, write-set counts, exact instruction audit counts, and any
`calibration_transfer` or `supersession` provenance. Manifest schema 6 records
both the series and exact member. Every new image is marked
`hardware_status=UNTESTED`; software verification does not make it eligible for
flashing without target-specific bench and vehicle gates.

Manifest input and output paths are resolved absolute paths. Relative and
absolute spellings of the same paths produce byte-identical manifests.

The `input` section holds the path, SHA-256, and checksum values of the stock
image. `output.configuration` contains the `rolling_launch` and `can_telemetry`
records (each `null` when unsupported by the target), their decoded settings,
the Launch Control efficiency table of the output as `efficiency_hex`, the
telemetry mailbox record, and `rotational_idle` / `live_tuning` records when
enabled on the target. The `profile` section describes the selected output
profile.
