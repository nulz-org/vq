# Exact JK04C Hardware, RTOS, I/O, and Subsystem Architecture

## Scope

This specification documents the hardware platform, clock tree, ERCOSEK V3.0.11
OAK real-time operating system, external QSPI peripheral topology, MPC555 I/O
register map, EEPROM/NVM layout, and 16-block software decomposition of the
stock Bosch GS19 TCM ROM `31000-JK04C` (`rom-images/31000-JK04C/1JK04C-20261227-stock.bin`,
458,752 bytes = `0x70000`, SHA-256
`cabd1d057fb8499b6d5b4796431db7b7f27e7de49be0171851501c48228a9304`).

## Target Identity and Memory Map

- **Vehicle / Transmission:** JDM Nissan Skyline V36 250GT FOUR (`NV36`),
  VQ25HR, ATTESA E-TS AWD, 5AT `RE5R05A` (`3.916:1` final drive, `225/55R17`).
- **Part / Software IDs:** Nissan `31000-JK04C`, calibration `JK04CRX2339`,
  Bosch SW `1270H00242` (`COBB0202`), Bootloader `BB020209 / 1270H00114`,
  Control Block `CBBB0202`, Calibration `DAC14933`.
- **RTOS:** `ERCOSEK   V3.0.11 OAK (c)ETAS Feb 25 2000` (`0x00010820`).
- **MCU:** Motorola/Freescale `MPC555` (PowerPC RCPU 32-bit big-endian, 448 KiB
  CMF flash, 26 KiB SRAM, zero internal CALRAM overlay).

| Region | Address Range | Size | Owner / Purpose |
| --- | --- | ---: | --- |
| Compressed Vectors | `0x00000000..0x000000FF` | 256 B | MPC555 `BBCMCR[ETRE]=1` 8-byte vector slots (`0x08` Reset, `0x28` ExtIRQ, `0x48` DEC `rfi`) |
| Bootloader (`BB020209`) | `0x00000000..0x0000FFFF` | 64 KiB | Resident KWP2000 + RB-Werk BSL, `r13=0x004016F0`, `r2=0x00016000`, CRC `0xD8FA` |
| Control Block (`CBBB0202`) | `0x00010080..0x000107DB` | 1,884 B | Exception trampolines (`0x010090`/`94`/`98`), `COBB`/`DAC` validator (`0x00010258`), CRC `0xC106` |
| Application (`COBB0202`) | `0x000107DC..0x0005FF7F` | 325,540 B | ERCOSEK, drivers, protocols, controls, Master Hub, ASC + MLPs, `r13=0x004017F0`, `r2=0x000187DC`, CRC `0x85E6` |
| Calibration (`DAC14933`) | `0x00060080..0x0006FFFF` | 65,408 B | Base config, hydraulics, torque-cut, shift/TCC 4D cubes, 4,816 B free `0xFF`, CRC `0xAA62` |
| MPC555 Internal I/O | `0x002FC000..0x00307FFF` | 48 KiB | USIU, CMF, DPTRAM, TPU3 A/B, QADC64 A/B, QSMCM, MIOS1, TouCAN A/B, UIMB (369 physical MMIO regs) |
| CALRAM Control | `0x00380000..0x00380FFF` | 4 KiB | Unused (0 accesses in entire 448 KiB image) |
| Internal SRAM | `0x003F9800..0x003FFFFF` | 26 KiB | `.bss` (10,648 B), `.data` (600 B from `0x05F364`/`0x05F4C0`), EEPROM mirror, 10-entry trap ring (`0x003FF800..0x003FF925`), stack (`0x003FFA00..0x003FFFC0`) |
| External CS0/CS1/CS3 | `0x00400000..0x00581FFF` | - | Bosch ETK / external calibration RAM probe (`DMBR`/`DMOR`, unpopulated on stock hardware) |

## Clock Tree (`20.000 MHz` XTAL -> `32.000 MHz` `f_sys`)

Bootloader `0x00006DF4` disables the internal software watchdog (`SYPCR = 0xFFFFFF03`,
`SWE = 0`), ramps `PLPRCR` (`0x002FC284`) from `0x0012D004` (`8 MHz`) to
`0x0072D004` (`DIVF = 4 -> /5`, `MF = 7 -> *8`, **`32.000 MHz`**), sets `SCCR`
(`0x002FC280`) = `0x4221D300` (`DFNH = 0`, `TBS = 1`), and runs IMB3 at full
speed (`UMCR = 0x00000000`).

| Clock Domain | Frequency | Divider Configuration | Consumer |
| --- | ---: | --- | --- |
| Core & IMB3 (`f_sys`) | 32.000 MHz | `PLPRCR = 0x0072D004`, `SCCR[DFNH] = 0` | RCPU, SRAM, CMF, IMB3 |
| Timebase (`TBU`/`TBL`, `TBREFA`) | 2.000 MHz | `SCCR[TBS] = 1` (`f_sys / 16`, 500 ns/tick) | ERCOSEK TimeTable scheduler (`2,000 ticks/ms`), KWP timers |
| TPU3 A & B `TCR1` | 1.000 MHz | `TPUMCR3 = 0x004F` (`/32`, 1.000 us/tick) | Speed sensors (`60,000,000 / teeth`), PWM current feedback, 1 ms counter (`TPU3_B Ch0`) |
| QADC64 A & B `QCLK` | 2.000 MHz | `QACR0` low byte `0x77` (`/16`) | 10-bit SAR conversions (`AN50` PCB temp, ATF1/ATF2, VBAT, KL15/VSOL) |
| MIOS1 `MCPSM` / `MPWMSM` | 16.0 / 8.0 MHz | `MCPSMSCR = 0x8002` (`/2`), `MPWMSCR = 0x44FE` (`/2`) | 6 linear solenoids (`MPWMSM0/1/2/3/16/17`, `PERR = 10000` -> **`800.000 Hz`**) |
| QSMCM QSPI `SCK` | 1.60 / 1.00 MHz | `SPCR0[SPBR] = 0x0A` (App) / `0x10` (Boot) | Bosch I/O ASIC, SBC Watchdog, SPI EEPROM |
| QSMCM SCI1 K-Line | 10,416.7 bps | `1,000,000 Hz / SCBR` (`0x60 = 96`) | ISO 14230 / KWP2000 diagnostic & reprogramming bus |
| TouCAN A & B | 500.0 kbps | `PRESDIV = 3` (`8 MHz`), `1 + 8 + 4 + 3 = 16 Tq` (`81.25%` SP) | Powertrain CAN (`10 TX + 22 RX` mailboxes, polled every 10 ms) |

## ERCOSEK V3.0.11 OAK RTOS and Execution Architecture

- **Scheduler engine:** Driven by USIU Timebase Reference A (`TBREFA`, USIU
  `LVL7`) rather than PIT (`PISCR` disabled). Base `SIMASK = 0x00550000` enables
  USIU levels `LVL4..LVL7`.
- **Modes and TimeTables:** 2 OS modes (`Mode 1` normal runtime, `Mode 2`
  shutdown/after-run), 4 TimeTables (`TT1` 10 ms init/standby; `TT2` standby,
  `TT3` active drive, `TT4` emergency solenoid-OFF – each 100 ms hyperperiod
  with 10/20/50/100 ms tasks + background task), 15 TCBs, and 69 application
  dispatcher wrappers (`0x04E4B4..0x04EE98`: 40 active, 29 empty stubs, calling
  111 unique subsystem entry points).
- **Active drive raster (`TT3`, VBAT window `9.5..16.0 V` at `0x060320..0x060323`):**
  - `10 ms`: QSPI SBC watchdog Q&A (`0x00017A5C`), QSPI ASIC solenoid/switch
    transfer, TouCAN A/B mailbox polling, speed-sensor/ADC acquisition.
  - `20 ms`: Shift-control state machine, hydraulic phase timer (`0x00049910`),
    clutch torque/pressure ramps, engine torque-cut & rev-match coordinator
    (`0x0002DB08`).
  - `50 ms`: Shift-schedule evaluation (`0x00042E4C`), TCC lock-up state machine
    (`0x000354F4`), ASC sportiness/MLP inference (`0x0005CCCC`), cold-OD timer
    (`0x00039658`).
  - `100 ms`: Stack sentinel monitor (`0x0001DCA8` checking `0xAA995566` at
    `0x003F9CA8`, `0x003F9CF8`, `0x003FFF3C`), DTC debounce, thermal derating.

## External Peripherals, Custom TPU3 Microcode, and EEPROM/NVM

- **Custom Bosch TPU3 microcode:** `0x0001DBE8` copies `2,048 B` from ROM
  `0x000115D0..0x00011DCF` into DPTRAM `0x00302000..0x003027FF` (`TPUMCR = 0x0420`,
  `EMU = 1`). Speed-sensor reluctor geometry at `0x0602F2..0x0602FD`: OSS = `20`
  teeth, Front Carrier (`FCARR`) = `60` teeth, Front Sun (`FSUN`) = `60` teeth.
  `TPU3_A Ch0..5` (`func 0xC`) measures closed-loop solenoid current feedback;
  `TPU3_B Ch0` (`func 0x5`) maintains the free-running 1 ms counter at `0x00304502`.
- **External QSPI devices (`QSMCM QSPI` at `0x00305000`):**
  1. **Bosch Q&A Watchdog SBC (`PCS 0x4A`):** Serviced every `10 ms` by
     `0x00017A5C` against 16-entry 32-bit challenge-response LUT `@0x00011118`.
  2. **Bosch Valve-Body / Solenoid Power-Stage ASIC (`PCS 0x49`):** 21-word RX /
     10-word TX transfer carrying per-channel solenoid fault diagnostics,
     solenoid supply/starter/self-hold relays, `RANGE SW 2..4`, and
     `ATF PRES SW 1/2/6`.
  3. **External 16-bit SPI EEPROM (`PCS 0xB7`, M95160/M95320 class):** Dual
     mirrored copies (`A`/`B`), 41 Nissan NVM blocks (valve-body solenoid trims
     `BLK 0x00..0x06`, shift/TCC/pressure adaptations `BLK 0x0C`, DTC/history
     records, variant coding `DAT_003FBE36`), organized into 15 boot load groups
     and 16 XOR+`0x5555` checksum groups, committed during the `1.000 s` IG-OFF
     after-run sequence (`CAL:0x06031A = 1000` ticks at `1.000 ms/tick` on
     `TPU3_B CH0`; NVM Block `0x0C` at `0x04FD68` is 135 bytes across 15 fields).

## 100% Code Recovery and 16-Block Subsystem Taxonomy

Full disassembly and decompilation of `1JK04C-20261227-stock.bin` recovers
**1,853** L0 entries (`325,628 B` = `81,407` PowerPC instructions + 32 vector
instructions; `1,972` static call edges; 100% decompiled):
- **1,815 standalone executable PPC functions** (`1,178` statically called,
  `294` table/vector-referenced, `343` uncalled/inlined library or dormant).
- **35 valid-PPC boundary and switch-table artifacts:** 13 unreachable
  compiler-emitted stack epilogues, 2 single-instruction prologue splits
  (`0x00028FAC`, `0x000322E4`), and 20 KWP switch-table branch slots
  (`0x00004BE8..0x00004C0C`, `0x00013954..0x00013978`).
- **3 non-code data tables excluded from `kb/fn/`:** `0x000105B8` (`"COBB0202DAC14933"`
  tag + CRC-16 table), `0x00012288` (KWP SID `0x1A` ID option table), and
  `0x000123B4` (KWP SID `0x10` session ID/mask table).

All 1,853 L0 entries map cleanly onto **16 mutually exclusive `tcm_*` blocks**
aligned to the repository's universal control stages (84.8% intra-block call
coherence excluding ERCOSEK scheduler dispatchers):

| Canonical Block (`kb/block/`) | Stage (`kb/stage/`) | Total L0 | Executable Fns | Primary Scope |
| --- | --- | ---: | ---: | --- |
| `tcm_bootloader` | `platform` | 329 | 314 | Reset, `BB020209`, KWP reprogramming, `SID 0x27`, RB-Werk TPU3 BSL, `CBBB` validation |
| `tcm_flash_driver` | `platform` | 67 | 67 | Relocated SRAM CMF-A/B erase, linear/striped program, Feistel `0xB443F44C`, `VPP` check |
| `tcm_rtos_scheduler` | `platform` | 230 | 224 | ERCOSEK V3.0.11 OAK kernel, TimeTables `TT1..TT4`, 69 dispatchers, trap/stack monitor |
| `tcm_eeprom_adaptation` | `platform` | 95 | 95 | SPI EEPROM dual-mirror driver, 41 NVM blocks, 16 XOR checksums, shift/TCC adaptation |
| `tcm_math_calibration` | `platform` | 101 | 100 | 46 lookup/interpolation kernels (`Q4`, `TPT`, 2D/3D), fixed-point/math utilities |
| `tcm_hw_io_qspi` | `acquisition` | 97 | 94 | MPC555 USIU/QADC64/QSMCM/QSPI HAL, Bosch SBC WDG & Valve-Body ASIC, ETK `DMBR`/`DMOR` |
| `tcm_speed_sensors` | `acquisition` | 21 | 21 | TPU3 OSS/FCARR/FSUN capture, slip/ratio calculation, ABS-based VSS substitution |
| `tcm_driver_mode_asc` | `estimation` | 71 | 71 | Range/paddle decoding, 5-stage ASC sportiness/grade, dual 4-4-1 MLP neural networks |
| `tcm_shift_scheduling` | `control` | 31 | 31 | Cube #1/#5 shift evaluation, Manual shift-permit, cold/hot ATF & snow overrides |
| `tcm_shift_hydraulics` | `control` | 283 | 282 | Fast-fill, pre-charge, rev-match Q4, FR/B-LC/B sync, oncoming/offgoing ramps, inertia PID |
| `tcm_line_pressure_tcc` | `control` | 86 | 86 | Base/shift LP, cavitation roll-off, garage shifts, Cube #2/#3 TCC state & 3D slip PI |
| `tcm_torque_revmatch` | `arbitration` | 33 | 33 | 56-map torque-cut coordinator (`0x177[4]`), predictive pre-cut, SynchroRev (`0x174`) |
| `tcm_solenoid_pwm` | `actuation` | 37 | 37 | 38 `P->I` curves (`12.82 LSB/mA`), IIR smoothing, MIOS1 800 Hz PWM, TPU3 current feedback |
| `tcm_can_bus` | `communication` | 87 | 87 | TouCAN A/B 32-mailbox driver, 10 TX / 22 RX frames, `0x25A..0x25F` engineering/EOL |
| `tcm_kwp_diagnostics` | `communication` | 222 | 210 | K-Line ISO 14230 transport, 29 App SIDs, 104 DIDs, 18 LIDs, `0x2C`/`0xAC`, `0x3D` |
| `tcm_dtc_failsafe` | `diagnostics` | 63 | 63 | 39 ROM DTCs + 6 CAN faults, `0x560` MIL masks, limp-home 4th gear & failsafe clamps |
| **Total** | **8 stages** | **1,853** | **1,815** | **100% L0 coverage (`kb/fn/` + `l0/jk04c/`)** |
