# RE5R05A 5AT TCM analysis (`MPC555`)

Reverse-engineering specifications and firmware reference for Nissan/Infiniti
5AT (`RE5R05A`) Bosch GS19 Motorola/Freescale `MPC555` transmission control
modules (TCMs) paired with Hitachi SH7058/SH7059 VQ HR ECMs.

## Registered stock targets

| Part number | Layout | Family (`homology.toml`) | MCU & flash | Vehicle application | Provenance |
| --- | --- | --- | --- | --- | --- |
| `31000-JK04C` | `jk04c` | `mpc555_jk04c` (`exact-code`, `module = "tcm"`) | `MPC555` (448 KiB CMF flash, 26 KiB SRAM, 32-bit BE PowerPC) | JDM Nissan Skyline V36 250GT FOUR (`NV36`, VQ25HR, ATTESA E-TS AWD, `3.9167:1` final drive) | [`rom-images/31000-JK04C/README.md`](../../../rom-images/31000-JK04C/README.md) |
| `31000-JK04D` | `jk04c` | `mpc555_jk04c` (`exact-code`, `module = "tcm"`) | `MPC555` (448 KiB CMF flash, 26 KiB SRAM, 32-bit BE PowerPC) | JDM Nissan Skyline V36 250GT FOUR (`NV36`, VQ25HR, ATTESA E-TS AWD, `3.9167:1` final drive; `3102062368.dat` factory update) | [`rom-images/31000-JK04D/README.md`](../../../rom-images/31000-JK04D/README.md) |

## Specifications

| Document | Scope |
| --- | --- |
| [`JK04C.architecture.md`](JK04C.architecture.md) | MPC555 memory map, `BB020209`/`CBBB0202`/`COBB0202`/`DAC14933` partitions, `32 MHz` clock tree, ERCOSEK V3.0.11 OAK RTOS (`TT1..TT4`, `TBREFA`), custom TPU3 microcode, QSPI peripherals (SBC watchdog, valve-body ASIC, SPI EEPROM/NVM), and 16-block subsystem taxonomy |
| [`JK04C.calibrations.md`](JK04C.calibrations.md) | Calibration partition accounting across `COBB0202` and `DAC14933`, driveline kinematics (`3.9167:1` final drive, RE5R05A ratios), Bosch curve/map codecs, shift schedules (`20.0 ms/tick`), lockup, line pressure, torque-cut/rev-match, ASC + dual MLPs, stock anomalies, and tuning levers (`4,816 B` free calibration flash) |
| [`JK04C.protocols.md`](JK04C.protocols.md) | TouCAN A/B 500 kbps RX/TX matrices, stock CAN telemetry mapping (`defs/telemetry/nissan-stock-can.toml`), `0x6F0..0x6F9` CAN Telemetry v3 coexistence proof, Bosch engineering/EOL frames (`0x25A..0x25F`), K-Line ISO 14230 / KWP2000 & DDL2 services (`SID 0x22` DIDs, `SID 0x21` LIDs, `SID 0xA2` DTCs, `0x2C`/`0xAC` logging, no `SID 0x30` active tests), and hidden `SID 0x14` (`0x00026200`) reset levels `2`/`11`/`12` |
| [`JK04C.flashing.md`](JK04C.flashing.md) | CMF-A/B 32 KiB erase geometry, `CRC-16/XMODEM` partition descriptors and 64-byte commit sentinels, `SID 0x31 0x01` `sum16`, `SID 0x27` security algorithms (`27 09/0A`, `27 01/02`, `27 81/82`) with test vectors, K-Line baud rates (`10,400`/`38,400`/`62,500`/`100,000`/`125,000` bps), independent 64 KiB `DAC14933` calibration flashing, Feistel `0xB443F44C`, unauthenticated `SID 0x3D` SRAM write, and RB-Werk TPU3 BSL / BDM bench recovery |
| [`JK04C-JK04D.diff.md`](JK04C-JK04D.diff.md) | Complete 384 KiB diff of CONSULT-III Plus factory update `3102062368.dat` (`31000-JK04D` / `RX2502`) against `31000-JK04C` (`RX2339`): zero executable code or `DAC14933` changes, 36-byte accounting (variant IDs, cold fast-idle `P/N -> R` Profile #8 LP floor `0x058B54`, `COBB0202` CRC-16 `0xF646`), CAN `0x560` CVN (`0x280D`), and `mpc555_jk04c` exact-code sibling registration |

## Inspecting TCM knowledge

All reviewed `JK04C` functions, SRAM variables, MPC555 MMIO registers,
calibration tables/axes/constants, ROM DTCs, KWP2000 `SID 0x22` DIDs, blocks,
endpoints, and calculation chains live in the native `kb/` store on layout
`jk04c` and render in the `JK04C` and `JK04D` views of the
[ROM atlas](../../../tools/romviz/README.md).

```bash
# Live layout and symbol counts across ECM and TCM layouts
uv run kb brief

# Search TCM symbols, blocks, DIDs, or DTCs
uv run kb find tcm shift schedule

# Inspect a specific MPC555 address or function disassembly
uv run kb at jk04c:00026200
uv run kb code jk04c:00026200 --listing --full

# Query factory CONSULT-III Plus TRANSMISSION (family 9) metadata
uv run python -m tools.consult_kb monitor --family 9 "TURBINE"
uv run python -m tools.consult_kb dtc --family 9 P0732
```

For headless Ghidra import, `[mpc555.<layout>]` configuration, and reproducible
L0 extraction (`l0/jk04c/`), see [`tools/ghidra/README.md`](../../../tools/ghidra/README.md).

## Current capabilities and active track

- **Implemented:** Native RE5R05A Bosch GS19 MPC555 K-Line flasher and
  offline 448 KiB / 384 KiB / 64 KiB `DAC14933` image validator in `nulz.vq`
  (`nissan.tcm.re5r05a_mpc555`) and `tools/tcm_flasher.py` (`448 KiB` flash +
  `26 KiB` SRAM `SID 0x23` read verified on `31000-JK04C`, custom 24-bit
  `0x06` baud rates `62500`/`100000`/`125000` bps with local rejection of
  `57600`/`115200`, pre-`10 85` host safety/thermal preflight, commit-last
  `DAC14933` and opt-in full non-BL write paths with `SID 0x27` `09/0A` &
  `01/02`, Feistel `0xB443F44C`, `SID 0x31 0x01` `sum16`, mandatory backup,
  and resident bootloader recovery; `write_hardware_qualified=False` until live
  hardware write qualification), RE5R05A K-Line diagnostics (`SID 0xA2` DTCs,
  `SID 0x21`/`0x22`/`0xAC`/`0x2C` polling with verified `JK04C`/`RX2339` and
  `JK04D`/`RX2502` SRAM layout guards, and precondition-gated `SID 0x14`
  resets), silicon-verified `JK04C`/`JK08A` stock CAN telemetry decoding across
  22 CAN IDs in `defs/telemetry/nissan-stock-can.toml` and `nulz.vq`, native
  `MPC555` `kb`/Memgraph/`romviz` platform support, full `jk04c` firmware
  ingest, flat rectangular `1D`/`2D`/`3D`/`Switch` definitions for
  `31000-JK04C` and exact-code sibling `31000-JK04D` in
  `defs/rom-defs/jk04c.romdef.json`, stdlib Bosch GS19 packed-curve/4D-cube
  codecs (`romcore.bosch_gs19_codecs`), `BoschMpc555ChecksumProvider`
  (`bosch-mpc555`), tracked specifications above, and the `31000-JK04C` vs
  `31000-JK04D` (`3102062368.dat`) factory update diff (`JK04C-JK04D.diff.md`)
  with active `mpc555_jk04c` exact-code sibling registration
  (`rom-images/31000-JK04D/`).
- **Pending live hardware write qualification ([issue #336](https://github.com/nulz-org/vq/issues/336)):**
  - Live bench/vehicle write verification on `31000-JK04C` or a bench GS19
    MPC555 TCM before enabling `write_hardware_qualified=True` (`#339`).
