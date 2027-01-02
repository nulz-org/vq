# `tools/rom_builder` – Layer-0 ROM Builder, Verifier, CLI, and Devkit Toolkit

`tools/rom_builder/` implements the Layer-0 stdlib-only SH-2E relocatable patch
engine, Hitachi checksum library, stockless offline ROM verifier, unified
developer CLI, and bench/vehicle devkit packaging workflow.

## Architecture

The package splits cleanly between the bundled runtime core and unbundled
developer tooling:

- **Bundled runtime core (`vq_rom_builder/` in `nulz-plugin-vq.zip`):** pure
  Python 3.11+ standard library with zero external dependencies and zero
  runtime imports from `tools.*`, `romcore`, `patches`, or `kb` (`python -I -S`
  clean). Bundled modules cover ELF template relocation (`relocator.py`),
  Flash/RAM window packing (`allocator.py`), Feature Graph hook chaining
  (`feature_graph.py`), dynamic HCAN1 mailbox allocation (`mailbox.py`),
  modular stockless build planning and execution (`builder.py`,
  `_builder_types.py`, `spec_loader.py`), sharded `defs/patch-pack/` validation
  and loading (`patch_pack.py`, `_patch_pack_validate.py`,
  `_patch_pack_build_validate.py`), stockless ROM classification
  (`identify.py`, `_identify_parse.py`), `VQBH v2` serialization and rollback
  (`vqbh.py`, `_vqbh_rollback.py`), record/checksum codecs (`codecs.py`),
  schema-registry checksum helpers (`checksums.py`), and offline image
  verification (`verify.py`, `_verify_compat.py`, `_verify_features.py`,
  `errors.py`).
- **Unbundled developer CLI and build-time tools:** the developer CLI
  (`__main__.py`, `_cli_common.py`, `_cli_ops.py`, `_cli_devkit.py`), ELF `.o`
  extractor (`elf_parser.py`), and relocatable SH-2E assembly preprocessor
  (`asm_prep.py`) stay outside `nulz-plugin-vq.zip`.

Runtime callers consume the sharded `defs/patch-pack/` directory (`index.json`
plus per-layout `<layout_id>.json` shards) without needing stock `.bin` images
or Memgraph on disk.

## Checksum library (`tools/rom_builder/checksums.py`)

`checksums.py` wraps the core sum16 and runtime32 implementation in `codecs.py`
without duplicating checksum math and exposes schema-registry helpers across
all 36 `checksum_schemas` in `defs/patch-pack/`:

- `verify_checksum_layout(image, checksum_layout_id, checksum_schemas, *, strict_stock_prefix=False) -> ChecksumVerificationResult`
  verifies every sum16 and runtime32 domain declared by `checksum_layout_id`.
- `recalculate_checksum_layout(image, checksum_layout_id, checksum_schemas, *, strict_stock_prefix=False) -> bytes`
  recalculates all writable checksum domains in their declared dependency order.
- `checksum_byte_offsets(schema, *, writable_only=False) -> frozenset[int]`
  returns all byte offsets occupied by sum16 and runtime32 fields in a schema.
- `detect_matching_checksum_layouts(image, checksum_schemas, *, strict_stock_prefix=False) -> tuple[str, ...]`
  returns sorted `checksum_layout_id` keys whose schemas validate `image`.

Low-level helpers `verify_hitachi_checksums`, `recalculate_hitachi_checksums`,
and `is_unrewritable_vector_sum16` are re-exported from `codecs.py`.

## Offline verification library (`tools/rom_builder/verify.py`)

`verify_rom_image(image, *, patch_pack, reference_image=None, mode="auto", ...) -> VerificationReport`
qualifies any Hitachi SH7058/SH7059 ROM image offline in ~20-50 ms without
stock `.bin` files. `VerificationReport` exposes `ok`, `status`, `write_mode`,
`requires_full_write`, `active_features`, `checksums`, `vqbh`,
`rollback_verified`, structured `findings` (`error` / `warning` / `info`),
`summary()`, and `to_dict()`.

Checks executed by `verify_rom_image`:

1. **Hardware preflight invariants:**
   - Supported flash size: `0x100000` (1 MiB SH7058) or `0x180000` (1.5 MiB SH7059).
   - Valid boot header flags at `0x8000` and `0x8080`.
   - `NHU\xF9` (`0x4E4855F9`) tail magic at `len(image) - 0x7C`.
   - Guards rejecting synthetic `1PN5A`/`1UX0A` `.dat` donor low-ROM prefixes
     (`[:0x8200]`) and unqualified `23710-1UX0E` (`6GG*`) images.
2. **Stockless classification:** `classify_rom_image` classifies the image as
   `stock`, `calibrated`, `vq_patched`, `legacy_patched`, `superseded`, or
   `unsupported` (with optional `expected_layout_id` and `expected_rom_id`
   assertions).
3. **Full checksum verification:** validates every declared sum16 and runtime32
   domain across all 36 `checksum_schemas` (or dual sum16 fallback for
   unregistered superseded/unknown images), with optional `strict_stock_prefix`
   enforcement for SH7059 `build_stock_prefix` SHA-256 digests.
4. **`VQBH v2` integrity and 4-invariant stockless rollback:** parses and
   validates the `VQBH v2` header (CRC-32, flash window and section bounds
   `>= 0x008200`, layout feature support) and runs stockless rollback
   verification (`verify_rollback=True` by default) enforcing four invariants:
   - `VQBH.flash_windows[]` is a strict subset of the layout's declared
     non-excluded free windows (`>= 0x008200`).
   - Every patched hook passes typed verification (`flash_ptr`, `ram_ptr`,
     `branch12`, plus multi-stock stubs).
   - Every `write_journal` entry (`mailbox_record_address`) lies strictly inside
     the layout's `hcan1_mailbox_table`.
   - Post-rollback `code_fingerprint_sha256` equals the layout stock
     fingerprint.
5. **Feature safety invariants (`_verify_features.py`):**
   - `LCCF v1`: validates all 110 bytes of the Launch Control record (field
     ranges, ordering constraints, five map slots, and `0xA55A` head/tail
     sentinels).
   - `hold_actuator`: rejects any enabled Stationary or Rolling map when the
     layout's `build_spec` declares no hold actuator (`lc_no_hold_actuator`).
   - `E[0..40]` parity vs `F`: recomputes the 82-byte spark-efficiency table
     `E[0..40]` from the image's stock table `F` and rejects any mismatch
     (`lc_efficiency_mismatch`).
   - Misfire marker guard: rejects `ROM8[0x00008C2E] == 1` when a hold actuator
     is present (`lc_misfire_marker_collision`).
   - `CAN_CFG`: validates CAN Telemetry v3 record fields, schema CRC-16, and
     `base_can_id` parity with `VQBH`.
   - `LTCF v1`: validates the Live Tuning record, `pool_size` parity with
     `VQBH`, and `MSCF_PRESENT` capability flag parity with `map_switching`.
6. **Reference image and write-mode compatibility (`reference_image` + `mode`):**
   - Compares image size, layout compatibility (recognizing declared
     supersession upgrades), and unqualified `1UX0E` guards on
     `reference_image`, warning if immutable low-ROM `[0x0000..0x7000)` differs
     (since `34 81`/`34 82` never overwrite low-ROM).
   - Evaluates `cal_only` (`34 81`) vs `full` (`34 82`) compatibility across
     `mode="auto"`, `mode="cal_only"`, and `mode="full"`. Calibration-only
     flashing requires `reference_image`, matching embedded ROM ID
     `[0x008204..0x00821A)`, byte-identical code region `[0x020000..end)`, no
     supersession, and no target or reference patch window intersecting
     `[0x008200..0x01FFFF)`.

## Unified developer CLI (`python -m tools.rom_builder`)

Run the CLI from the repository root with `uv run python -m tools.rom_builder`:

| Subcommand | Purpose |
| --- | --- |
| `inspect <image.bin>` | Report ROM identity, classification status, checksum validity, `VQBH v2` metadata, active features, windows, and effective write mode |
| `plan <image.bin> --features ... [--target-base <base.bin>]` | Plan Flash/RAM budgets, window placement, HCAN1 mailbox allocation, hook count, and feature/resource conflicts |
| `build <image.bin> --features ... -o <out.bin> [--target-base <base.bin>]` | Build a modular `VQBH v2` ROM stocklessly, run `verify_rom_image` fail-closed, and write the image plus JSON manifest (`--manifest` / `--no-manifest`) |
| `rollback <image.bin> -o <out.bin>` | Roll back a `VQBH v2` ROM stocklessly to its calibrated stock base, recalculate checksums, and verify the result |
| `check <image.bin> [--reference <ecu.bin>] [--mode auto\|cal_only\|full]` | Run fast offline verification (~20-50 ms; supports `--strict-stock-prefix`) |
| `devkit init <dir> ...` | Assemble and verify a bench/vehicle test kit and seal `SHA256SUMS.txt` |
| `devkit seal <dir>` | Recompute `SHA256SUMS.txt` for an existing devkit directory |

### Shared and build options

- `--patch-pack <dir>` (default `defs/patch-pack`) and `--json` are accepted by
  every subcommand, either before or after the subcommand name.
- `--rom-defs <path>` optionally points to `defs/rom-defs` or a
  `supersessions.romdef.json` file.
- `--features` accepts comma-separated or repeated feature names
  (`map_switching`, `launch_control`, `can_telemetry`, `rotational_idle`,
  `live_tuning`) or short aliases (`ms`, `lc`, `ct`, `ri`, `lt`).
- `plan`, `build`, and `devkit init --base` also support `--target-base <base.bin>`
  (target stock ROM for superseded ROM upgrade splicing), `--base-can-id`,
  `--lt-pool-size`, `--no-mspe`, and `--no-preserve`.

Examples:

```sh
uv run python -m tools.rom_builder inspect tmp/ecu.bin
uv run python -m tools.rom_builder plan tmp/ecu.bin --features ms,ct,lt
uv run python -m tools.rom_builder build tmp/ecu.bin --features ms,ct,lt -o tmp/out.bin
uv run python -m tools.rom_builder rollback tmp/out.bin -o tmp/stock-cal.bin
uv run python -m tools.rom_builder check tmp/out.bin --reference tmp/ecu.bin --mode auto
```

### Rapid local `.s` patch iteration workflow

When editing SH-2E `.s` patch sources locally, rebuild only the affected
layout(s) into a scratch directory instead of regenerating all 33 layouts in
tracked `defs/patch-pack/`:

```sh
# 1. Regenerate templates for the modified .s source, then compile a targeted patch-pack
uv run python -m tools.mapkit.build_patch_pack --layouts 7mfk --output tmp/dev-pack

# 2. Iterate with plan / build / check against the targeted pack
uv run python -m tools.rom_builder --patch-pack tmp/dev-pack build tmp/ecu.bin \
  --features ms,lc,ct,ri,lt -o tmp/test.bin
uv run python -m tools.rom_builder --patch-pack tmp/dev-pack check tmp/test.bin \
  --reference tmp/ecu.bin --mode auto
```

`tools.mapkit.build_patch_pack --layouts` refuses to overwrite tracked
`defs/patch-pack/` (exiting with status 2) unless `--output` points to a
separate directory. Once iteration completes, regenerate the full tracked
`defs/patch-pack/` without `--layouts`.

## Devkit workflow (`devkit init` and `devkit seal`)

`devkit init` prepares a self-contained, verified directory for bench or
vehicle test sessions, accepting either a prebuilt ROM (`--image`) or an
on-the-fly modular build (`--base` + `--features`):

```sh
# Initialize from a base ECU backup with rollback image, session JSON, and checklist
uv run python -m tools.rom_builder devkit init tmp/trip-2027-01-02 \
  --base tmp/ecu-backup.bin \
  --features ms,ct,lt \
  --name jk08a-ms-ct-lt \
  --reference tmp/ecu-backup.bin \
  --rollback tmp/ecu-backup.bin \
  --session tmp/dashboard-session.json \
  --slot can-traces \
  --doc tmp/CHECKLIST.md

# After editing CHECKLIST.md / POST_TRIP.md or adding docs, reseal SHA256SUMS.txt
uv run python -m tools.rom_builder devkit seal tmp/trip-2027-01-02
```

`devkit init` verifies the target image and every `--rollback` image through
`verify_rom_image` fail-closed, validates every `--session` file as well-formed
JSON, checks filename uniqueness inside `firmware/`, `dashboard/`, and root,
and seals `SHA256SUMS.txt`.

### Standard devkit directory layout

```text
<devkit-dir>/
  firmware/
    <name>.bin              # Verified target ROM image
    <name>.manifest.json    # Build/verification manifest (including verified rollback_images)
    <rollback>.bin          # Verified --rollback image(s)
    <extra>                 # Optional --extra-firmware file(s)
  dashboard/
    <session>.json          # Validated JSON --session file(s)
  outputs/
    logs/                   # Default runtime log capture slot (unsealed)
    screens/                # Default screenshot capture slot (unsealed)
    <slot>/                 # Custom --slot subdirectories (unsealed)
  CHECKLIST.md              # Optional root --doc files and trip checklists (e.g. POST_TRIP.md)
  SHA256SUMS.txt            # SHA-256 manifest sealed by devkit init / devkit seal
```

`SHA256SUMS.txt` covers every regular file under `<devkit-dir>` sorted by
POSIX relative path, excluding `outputs/`, `.DS_Store`, and `SHA256SUMS.txt`
itself. `devkit seal` rejects symlinks anywhere outside `outputs/`.
