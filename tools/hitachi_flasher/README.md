# Hitachi SH7058 / SH7059 Native CAN Flashing Library (`tools/hitachi_flasher`)

Transport-agnostic, zero-Qt, zero-driver-dependency flashing protocol library
and silicon-faithful ECU simulator for Hitachi/Nissan SH7058 (1 MiB, e.g.
`JK08A`/`JK00D`/`JK78C`) and SH7059 (1.5 MiB, e.g. `1ME3B`/`1ND0A`) CAN ECUs.

Protocol specification: `defs/analysis/runtime/JK08A.bootloader.md`.

## Architecture

- **Protocol library in `nulz-org/vq`:** `tools/hitachi_flasher/` owns the
  Nissan/Hitachi wire protocols (`protocol*.py`, `crypto.py`, `eep_kernel_*`,
  pure `isotp.py` abstractions) and the in-memory `HitachiEcuSimulator`
  (`simulator*.py`) used by offline tests and fault-recovery verification.
- **Host adapter transports in `nulz-org/studio`:** live hardware CAN and
  ISO-TP drivers (`python-can`, `gs_usb` / `candlelight-isotp`, `sm2`,
  `j2534`, `serial-kline`) and the interactive flashing UI live in
  [`nulz studio`](https://github.com/nulz-org/studio).
- **Plugin bridge (`nulz.vq`):** `tools/nulz_vq_plugin/flashers.py` bundles
  this package into the `nulz.vq` plugin archive and connects
  `HitachiCanFlasher` strictly through `nulz_studio_sdk.TransportConnection` and
  `nulz_studio_sdk.IsoTpRequestClient`. For Scanmatik 2 / 2 Pro (`sm2`),
  `HitachiCanFlashProvider.preferred_transport_config()` selects hardware ISO-TP
  (`interface="iso15765"`), and `HitachiCanFlashProvider._build_flasher()`
  fails closed when handed a raw-CAN `Sm2Connection`
  (`hardware_isotp_max_pdu_size is None`) for `read` / `write` / `recover`.
  Before live writes or recovery, `HitachiCanFlashProvider.prepare_write_plan()`
  attaches a Layer-0 `vq_rom_builder.verify.verify_rom_image()` preflight
  validator covering all 36 `checksum_schemas`, `VQBH v2` stockless rollback,
  feature safety invariants (`LCCF v1`, `CAN_CFG`, `LTCF v1`), and `cal_only`
  constraints.
- **Official CLI (`python -m tools.hitachi_flasher`):** unbundled developer CLI
  (`__main__.py`, `cli.py`, `_cli_*.py`; omitted from the `nulz.vq` plugin
  archive) that always opens transports through
  `HitachiCanFlashProvider().preferred_transport_config()` and reports periodic
  progress, transfer rate, and ETA during `read`, `write`, and `recover`.

## CLI (`python -m tools.hitachi_flasher`)

Live hardware transports require `nulz.transport` (from `nulz-org/studio`) in
the active Python environment. Pass `--simulate` to run any subcommand offline
against `HitachiEcuSimulator`.

| Subcommand | Purpose |
|---|---|
| `identify` | Read ECU part number, ROM ID, MCU/size, bootloader state, VBAT, RPM, and low-ROM security words |
| `read <out.bin>` | Read full ROM via fast `10 FA` RAM-kernel (or `--legacy-read` for `10 FB -> 0x23`) with atomic SHA-256 save |
| `write <image.bin>` | Flash full ROM (`34 82`) or calibrations (`--cal-only` `34 81` / `--auto-cal-only`); requires `--allow-write` and `--backup <path>` (or `--skip-backup`) unless `--dry-run` is set |
| `recover <backup.bin>` | Recover an ECU stuck in low-ROM bootloader using a known-good backup image (`--allow-write` required unless `--dry-run`) |
| `dtcs` | Read ECM DTCs over Nissan NCS CAN (`17 FF 00` / `18` / `19`); pass `--clear` to clear (`14 FF 00` with `10 FB` fallback on NATS NRC `0x22`) |
| `vqbh [image.bin]` | Read and CRC-32-verify the `VQBH` build header from the live ECU via O(1) `10 FB -> 0x23` reads, or inspect a local ROM image when a file path is given |

Common options (accepted before or after the subcommand):

- `-t/--transport {auto,sm2,gs_usb,j2534,python-can}` and `-c/--channel <ch>`
  (auto-discovers when omitted; SM2 always uses `interface="iso15765"` via
  `preferred_transport_config()` and rejects `--interface can`).
- `--progress-interval <seconds>` (default `5.0`) controls the periodic
  progress, transfer rate (`KiB/s`), and ETA output on `stderr`.
- `--patch-pack <path>` overrides the sharded `patch-pack` directory (default
  `defs/patch-pack`) used for `verify_rom_image` preflight and `VQBH` anchor
  discovery.
- `--json` emits machine-readable JSON on `stdout`.
- `--simulate [--sim-mcu sh7058|sh7059] [--sim-rom <path>] [--sim-stuck-bootloader]`
  runs against the in-memory `HitachiEcuSimulator`.

```bash
# Identify ECU and verify live VQBH header over SM2 (hardware ISO-TP)
uv run python -m tools.hitachi_flasher identify --transport sm2
uv run python -m tools.hitachi_flasher vqbh --transport sm2

# Full ROM backup read with ~5 s progress/rate/ETA updates
uv run python -m tools.hitachi_flasher read ecu-backup.bin --transport sm2

# Dry-run preflight, then live flash with mandatory pre-flash backup
uv run python -m tools.hitachi_flasher write tune.bin --dry-run --transport sm2
uv run python -m tools.hitachi_flasher write tune.bin --allow-write --backup pre-flash.bin --transport sm2

# Read or clear ECM DTCs
uv run python -m tools.hitachi_flasher dtcs --transport sm2
uv run python -m tools.hitachi_flasher dtcs --clear --transport sm2

# Offline smoke check against the built-in ECU simulator
uv run python -m tools.hitachi_flasher identify --simulate --json
```

## Capabilities

- **Identify (`identify`):** reads `21 10/81/83/FE/F1`, auto-detects flash size
  via the `NHU\xF9` tail signature (`0x07FF84`/`0x0FFF84`/`0x13FF84`/`0x17FF84`),
  reads low-ROM security words (`key32@0x5FE0`, `a@0x6F2E`, `0x6080`/`0x6280`),
  and detects when an ECU is stuck in low-ROM bootloader (`in_bootloader=True`,
  where `SID 0x23` returns NRC `0x11`).
- **Read (`read_rom`, `read_eeprom`, `run_eeprom_kernel_read`):** fast `10 FA`
  RAM-kernel v1.1 ISO-TP Multi-Frame ROM read (`0xA8 READ_MEM` up to 496 B/PDU
  + `0xA9 CRC16_MEM` verification + clean `0xA7` WDT reboot) with automatic
  fallback to native CAN Application `10 FB -> SID 0x23` (63 bytes max per
  request), plus 4 KiB Serial EEPROM read/write via RAM-kernel or virtual
  mirror (`0xFFFE0000`/`0xFFF50000`), chunk retry, and atomic SHA-256-verified
  backups.
- **Write (`write_rom`, `write_calibrations`):** native low-ROM NERS protocol
  (`10 85 -> 27 81/82 -> 31 81 82/81 F0 5A -> 34 82/81 -> 31 82 -> 34 83 ->
  10 81`) with 2-round Feistel encryption using the ECU's live `key32@0x5FE0`
  (logging an advisory warning when the target image carries a different
  low-ROM key), CRC-16-CCITT (`0xF0B8`), idempotent same-address block retry
  (`addr == prev_addr`), immutable low-ROM `[0x0000..0x81FF]` preservation,
  dual-`SUM16` verification, synthetic `.dat` donor-prefix and blank
  `23710-1UX0E` (`6GG*`) fail-closed safety guards, and fast calibrations-only
  mode (`34 81`, `[0x8200..0x1FFFF]`) gated by live `10 FB -> 0x23` preflight
  verification across the full calibration header `[0x008202..0x008219]`,
  lower-window patch-window guards (`[0x008200..0x01FFFF]`), and code-region
  probes (`SUM16_B`/code head, `VQBH` headers/sections/anchors, dynamic patch
  magics, and optional `runtime32` layout fields).
- **Recovery (`recover_ecu`):** recovers an ECU stuck in low-ROM bootloader
  after an interrupted erase/write using `key32@0x5FE0` extracted from a local
  known-good backup image.
- **RAM-kernel loader (`upload_ram_kernel`):** native `10 FA -> 27 FA/FB ->
  34 80 -> 31 82` uploader with RIPEMD-160 trailer framing
  (`0xFFFF8500..0xFFFFBD00`).

## Verification

```bash
# Run offline Hitachi flasher protocol, EEPROM RAM-kernel, and fault-recovery tests
uv run pytest -q tools/hitachi_flasher/tests tools/tests/test_nulz_vq_flashers.py

# Build the self-contained nulz.vq plugin archive for nulz studio
uv run python -m tools.nulz_vq_plugin.build_plugin_zip --output tmp/nulz-plugin-vq
```
