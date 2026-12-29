# Exact `31000-JK04C` vs `31000-JK04D` (`3102062368.dat`) Factory Update Diff

## Scope

This specification records the complete byte-level, function-level, and
calibration-level diff between the registered stock Bosch GS19 `MPC555` 5AT
(`RE5R05A`) TCM ROM `31000-JK04C` (`JK04CRX2339`,
`rom-images/31000-JK04C/1JK04C-20261227-stock.bin`, 448 KiB = `0x70000`) and
the CONSULT-III Plus factory update package `3102062368.dat` (`31000-JK04D`,
`JK04DRX2502` / bench fallback `62368RX2501`, catalog row
`BLNK_9_IK_V36150525.CSV:171`: `blank_pn = 31020-74536`, `sw_pn = 31020-62368`,
`from = 31000-JK04C -> to = 31000-JK04D`, `script_ini = AT_IK2_SC005.ini`,
`description = V36_07/08MY_VQ25HR_JPN_4WD`; rows 170 and 172 map `31000-JK04D`
and blank `31020-74536` to the same package).

Across the entire 384 KiB (`393,216` bytes, `0x010000..0x06FFFF`) payload
delivered by `3102062368.dat`, **exactly 36 bytes (`0.00916%`) differ** from
`31000-JK04C`:

- **`0` executable code bytes** (`CBBB0202` and `COBB0202` code Parts 1 & 2 are
  100% byte-identical; zero Bosch software or diagnostic bugfixes).
- **`0` `DAC14933` calibration bytes** (all 65,536 bytes at `0x060000..0x06FFFF`
  are 100% byte-identical, including shift/TCC 4D cubes, torque-cut maps,
  hydraulics, base layer, and 4,816 B free `0xFF` headroom).
- **`14` bytes** in the `COBB0202` Master Variant Table (`0x054E6F..0x054F2E`)
  updating the three ASCII variant/calibration ID strings (`62323RX2338` ->
  `62368RX2501` in Variants 0/2 and `JK04CRX2339` -> `JK04DRX2502` in Variant 1).
- **`20` bytes** in one `COBB0202` calibration curve (`0x058B65..0x058B8D`,
  inside `0x058B54..0x058B91`) raising the **cold fast-idle `P/N -> R`
  garage-shift initial line-pressure floor** (Profile #8 of
  `tcm_garage_shift_engagement_profiles_8` at `0x058D54`) by `+24.0..+110.0 kPa`
  across `1,200..2,400 RPM` (`+24.0..+102.4 kPa` within the active `< 2,325 RPM`
  gate).
- **`2` bytes** at `0x05FF7C..0x05FF7D` updating the `COBB0202` full-block
  `CRC-16/XMODEM` (`0x85E6` -> `0xF646`).

## Container Verification and Partition Checksums

### `3102062368.dat` Container Integrity (`tools/consult_dat.py`)

`3102062368.dat` parses cleanly as format `tcm_ik2_mpc555` (plaintext, zero RAM
stub frames, `516,168` bytes = `3 x 10 B` headers + `1 x 42 B` metadata frame +
`12,288 x 42 B` data frames):

- **Header records (`0x86 0x18 0x00`, all `sum8` valid):**
  - Header 0: `86 18 00 FF FF FF FF FF FF 98`
  - Header 1: `86 18 00 20 36 32 33 36 38 C7` (ASCII `" 62368"`, matching
    Variant 0/2 prefix `62368RX2501`)
  - Header 2: `86 18 00 00 00 00 00 00 00 9E`
- **Metadata frame (`0x28 0x34 0x80`, address `0x000000`, len `0x20`):**
  `sum8 = 0x2C` valid; payload prefix carries `expected_sum16 = 0x1047`.
- **Data frames (`0x28 0x34 0x82`, `12,288` frames x 32 B):** strictly
  contiguous `0x010000..0x06FFE0` (`0x010000..0x06FFFF`, `393,216` B) with zero
  gaps or overlaps; every frame passes `CRC-16/XMODEM` and `sum8`. The
  bootloader region `0x000000..0x00FFFF` (`BB020209`) is omitted from the `.dat`
  container as standard for `AT_IK2_SC005.ini`.

| Artifact | Size (B) | SHA-256 | MD5 |
| --- | ---: | --- | --- |
| `3102062368.dat` (raw `.dat`) | 516,168 | `b45043b0f1014c9d1b1a1e01a6a2eddd906be0c3aa3746914b3e500bd18261a2` | `af3297f12f2ae67ffb809a1819081b4f` |
| Decoded payload (`0x010000..0x06FFFF`) | 393,216 | `36628baf4bc970b85c9e86df33e8beb408a445281c7faeb64c3f55c3c7a74fce` | `9d9eaa629f90fb3a628b8cc4e7d1ea43` |
| `0xFF`-prefixed 448 KiB analysis image | 458,752 | `e92c4ab962b0853969f89a86731a14b652c5604b973640b1f5b9ec876d2e1aa4` | `02ffeccf9a1c892b3b79d07aba2a92ba` |
| `BB020209`-spliced 448 KiB image (`JK04C` BL donor) | 458,752 | `3aedd56b12da9f7ca1eb6fddc10f96ff20bde90ebe1b135848e732365ad4b90f` | `d50c65f23423c44b771e4f9a26704bab` |
| Baseline `1JK04C-20261227-stock.bin` | 458,752 | `cabd1d057fb8499b6d5b4796431db7b7f27e7de49be0171851501c48228a9304` | `e5a43d590e4732ba5aa9528c6854e92b` |

### Descriptors, Commit Sentinels, `CRC-16/XMODEM`, `sum16`, and CAN `0x560` CVN

All six non-bootloader 16-byte descriptors (`CBBB_start` `0x010080`,
`CBBB_end` `0x0107C8`, `COBB_start` `0x0107DC`, `COBB_end` `0x05FF6C`,
`DAC_start` `0x060080`, `DAC_end` `0x06FFEC`) and all six 64-byte commit
sentinel pages (`0x010000..0x01007F`, `0x05FF80..0x05FFFF`,
`0x060000..0x06007F`) are byte-identical to `31000-JK04C` and pass every
descriptor `CRC-16/XMODEM` and sentinel check (`0x00 * 64` + `0xFF * 64`).

| Integrity Check | Span | `31000-JK04C` | `31000-JK04D` | Verified |
| --- | --- | ---: | ---: | --- |
| `CBBB0202` full-block `CRC-16/XMODEM` (`@0x0107D8`) | `[0x010080..0x0107D8)` | `0xC106` | `0xC106` | Unchanged, valid |
| `COBB0202` full-block `CRC-16/XMODEM` (`@0x05FF7C`) | `[0x0107DC..0x05FF7C)` | `0x85E6` | **`0xF646`** | Updated, valid |
| `DAC14933` full-block `CRC-16/XMODEM` (`@0x06FFFC`) | `[0x060080..0x06FFFC)` | `0xAA62` | `0xAA62` | Unchanged, valid |
| `CBBB0202` `sum16` (`0x010080..0x0107DB`) | 1,884 B | `0x7236` | `0x7236` | Unchanged |
| `COBB0202` body `sum16` (`0x0107DC..0x05FF7B`) | 325,536 B | `0x6058` | **`0x611E`** | `+198` (`-5 + 203`) |
| `COBB0202` + CRC `sum16` (`0x0107DC..0x05FF7F`) | 325,540 B | `0x63C1` | **`0x6458`** | `+151` (`+198 - 47`) |
| `DAC14933` full 64 KiB `sum16` (`0x060000..0x06FFFF`) | 65,536 B | `0xBA39` | `0xBA39` | Unchanged |
| All non-BL `sum16` (`0x010000..0x06FFFF`, `SID 0x31 0x01`) | 393,216 B | `0x0FB0` | **`0x1047`** | Matches `.dat` `0x1047` (`+0x0097`) |
| Runtime CAN `0x560` OBD CVN (`0x0003BF6C` -> `0x003FC0B2`, stock `BB`) | `0x000000..0x06FFFF` | `0x27AE` | **`0x280D`** | Linear `0x63E7` + indirect `0xC426` |

## Complete 384 KiB Region and Function Accounting

| ROM Region | Address Span | Size (B) | Diff Bytes | Changed Span | Functional Scope |
| --- | --- | ---: | ---: | --- | --- |
| `CBBB0202` Control Block | `0x010000..0x0107DB` | 2,012 | `0` | - | Sentinels, vectors, `COBB`/`DAC` validator, CRC table (`12` L0 entries: `9` non-thunk, `3` thunk) |
| `COBB0202` App Code Part 1 | `0x0107DC..0x04EE9B` | 255,680 | `0` | - | ERCOSEK V3.0.11, HAL, CAN, KWP, DTC, shift/hydraulics (`1,445` L0 entries: `1,423` non-thunk, `22` thunk; ends with `0x04EE98` `blr` stub) |
| `COBB0202` 1. Pre-Hub Const | `0x04EE9C..0x054E1F` | 24,452 | `0` | - | Dispatchers, DTC/NVM/DID tables, clamps, 38 `P->I` curves, trims |
| `COBB0202` 2. Variant & Master Hub | `0x054E20..0x0573CF` | 9,648 | **`14`** | `0x054E6F..0x054F2E` | ASCII variant/CALID strings in Variants 0, 1, and 2 only |
| `COBB0202` 3. Master Ptr & In-COBB Maps | `0x0573D0..0x05937F` | 8,112 | **`20`** | `0x058B65..0x058B8D` | Garage-Shift Profile #8 RPM-to-LP floor curve `0x058B54..0x058B91` |
| `COBB0202` App Code Part 2 | `0x059380..0x05EC3F` | 22,720 | `0` | - | ASC Stages 1..5 + SynchroRev ceiling lookup (`14` executable PPC functions) |
| `COBB0202` 4. OEM Const + ASC + MLPs + `.data` | `0x05EC40..0x05FF7F` | 4,928 | **`2`** | `0x05FF7C..0x05FF7D` | `COBB0202` full-block `CRC-16/XMODEM` (`0x85E6` -> `0xF646`) |
| `COBB0202` Commit Sentinel | `0x05FF80..0x05FFFF` | 128 | `0` | - | `0x00 * 64` + `0xFF * 64` |
| `DAC14933` 5. Base Layer | `0x060000..0x060333` | 820 | `0` | - | Sentinels, header, PCB derating, `0x0602D4 = 0x0C`, TPU teeth, VBAT |
| `DAC14933` 6. Hydraulics | `0x060334..0x0673D7` | 28,836 | `0` | - | 28 hydraulic families (954 objects) |
| `DAC14933` 7. Torque Cut & Rev-Match | `0x0673D8..0x06A9E3` | 13,836 | `0` | - | 56 RPM axes, 56 torque-cut maps, predictive pre-cut, rev-match |
| `DAC14933` 8. Shift & TCC + Free Flash | `0x06A9E4..0x06FFFF` | 22,044 | `0` | - | 1,395 Q4 curves, Cubes #1..#5, Manual Permit, 4,816 B free `0xFF`, CRC `0xAA62` |
| **Total (`0x010000..0x06FFFF`)** | **12 regions** | **393,216** | **`36`** | **3 spans** | **0 code changes, 0 `DAC14933` changes, 1 `COBB0202` calibration curve** |

## Executable Code and Known-Bug Audit (`0` Changes)

All `278,400` `COBB0202` executable PowerPC instruction bytes plus `CBBB0202`
(`1,471` L0 entries verified across the `3102062368.dat` payload
`[0x010000..0x070000)`: `1,446` non-thunk and `25` thunk: `12` in `CBBB0202`,
`1,445` in `COBB0202` Part 1, and `14` in `COBB0202` Part 2; the remaining
`382` L0 entries [`367` non-thunk, `15` thunk] of the `1,853` total [`1,813`
non-thunk, `40` thunk] in `l0/jk04c/` belong to the donor `BB020209`
bootloader `[0x000000..0x010000)` omitted by `.dat`), Bosch software identifier
`1270H00242` (`0x05F44D`), `ERCOSEK V3.0.11 OAK` kernel (`0x010820`), and the
600-byte `.data` initializer (`0x05F364`/`0x05F4C0`) are byte-identical between
`31000-JK04C` and `31000-JK04D`. Consequently, **zero firmware bugs or control
algorithms changed**:

- **`DID 0x1124` (`TRGT GR RATIO`, `tcm_app_kwp_dm_pack_10ms` `0x000257BC`):**
  Unchanged; `(core_Q10 * 50) >> 8` still wraps `u8` above ratio `1.275`
  against CONSULT EV 107/512 `/ 64` scaling.
- **`DID 0x1305` (`0x000257BC`):** Unchanged; live bitfield remains shifted
  2 bits left relative to CONSULT EV 107/512.
- **`DID 0x1308` (`0x000257BC`):** Unchanged; live mask `0x62` still clears
  bit 7 (`F-SAFE IND/L`) advertised by ROM mask `0x0524E0 = 0xE2`.
- **Calibration structure anomalies (`JK04C.calibrations.md`):** Unchanged;
  Cube #4 (`0x06DE1C`) 8-vs-9 mode stride mismatch and `M+0x1968`/`M+0x1A68`
  +2-byte column index bug remain identical (and dormant).
- **Shift, TCC, torque-cut, SynchroRev, ASC/MLP, and diagnostics:** Unchanged;
  all shift schedules, TCC Full/Flex lock-up, Auto vs Manual `2->3` torque-cut
  asymmetry, base/shift line pressure maps, pump-cavitation ceiling, `SID 0x14`
  hidden reset levels (`0x00026200`), `SID 0x27` security algorithms, `SID 0x3D`
  unauthenticated SRAM write, and TouCAN/K-Line handlers are byte-identical.

## Detailed Analysis of All 36 Changed Bytes

### 1. Master Variant Table Identity Strings (`14` bytes, `0x054E6F..0x054F2E`)

Only the 11-byte ASCII variant/calibration ID strings at offset `+0x4C..+0x56`
of the three 92-byte Master Variant Table entries (`0x054E20`, `0x054E7C`,
`0x054ED8`) changed. Every feature option byte (`V+0x00..0x11`), stall
protection entry (`V+0x12..0x47`), engineering CAN mute mask (`V1+0x49 = 0x03`),
Nissan CAN enable byte (`V1+0x4A = 0x01`), leading separator (`V+0x4B`), and
Master Hub pointer (`V+0x58 = 0x00054F34`) is identical.

| Variant Entry | `kb` Entity (`jk04c`) | String Span | `31000-JK04C` | `31000-JK04D` | Diff Bytes |
| --- | --- | --- | --- | --- | ---: |
| Variant 0 (`0x054E20`, bench fallback) | `tcm_variant_0_bench_config` | `0x054E6C..0x054E76` | `62323RX2338` | `62368RX2501` | 5 |
| Variant 1 (`0x054E7C`, active production) | `tcm_variant_1_cal_id_and_hub_ptr` (`0x054EC7`) | `0x054EC8..0x054ED2` | `JK04CRX2339` | `JK04DRX2502` | 4 |
| Variant 2 (`0x054ED8`, bench fallback) | (byte-identical copy of Variant 0) | `0x054F24..0x054F2E` | `62323RX2338` | `62368RX2501` | 5 |

Observable wire-protocol effects of the Variant 1 string update:

- **K-Line `SID 0x1A 0x81` (`tcm_ddl2_sid1a_80_81_84_ecu_id` `0x000260A4`):**
  Returns `0x00` + `"JK04D"` (`V1+0x4B..0x50`) instead of `0x00` + `"JK04C"`.
- **K-Line `SID 0x1A 0x84` (`0x000260A4`):** Returns `"RX2502"` (`V1+0x51..0x56`)
  instead of `"RX2339"`.
- **CAN `0x560` mux `0x10..0x15` (`tcm_can_560_diag_mux_fsm` `0x0003BD9C`):**
  Transmits ASCII CALID `"RX2502"` instead of `"RX2339"`.
- **CAN `0x560` mux `0x16..0x17` CVN (`tcm_obd_cvn_scan_init_and_calid_match`
  `0x0003BED0` + `tcm_rom_cal_cvn_checksum_20ms` `0x0003BF6C`):** On first boot
  after updating from `JK04C` to `JK04D`, `0x0003BED0` (comparison loop at
  `0x0003BF00`) detects the mismatch between stored NVM CALID (`0x003FC0AB..B0`)
  and ROM `V1+0x51..0x56` (`"RX2502"`), clearing `0x003FB543.b2`. While
  `0x003FB543.b2 == 0`, `tcm_can_560_diag_mux_fsm` (`0x0003BD9C`,
  `0x0003BE90..0x0003BEB4`) suppresses CAN `0x560` mux tags `0x16..0x17`.
  `0x0003BF6C` (called in `TT2`/`TT3` `20 ms` Slot 4 at `0x0004E714`/`0x0004EA28`,
  not run in `TT4`) scans `16` bytes/call (`8 x 2` bytes) through `0x06FFFF`,
  requiring `28,672 * 20 ms = 573.44 s` (`~= 9.56 min`) of ignition-on runtime to
  recompute `tcm_rom_cal_cvn_checksum` (`0x003FC0B2`) from `0x27AE` to `0x280D`
  (with stock `BB020209`), copy `"RX2502"` into `0x003FC0AB..B0`, set
  `0x003FB543.b1/b2 = 1`, and trigger `tcm_nvm_cvn_block_persist_20ms`
  (`0x00023EAC`) to persist the updated NVM block.

### 2. Cold Fast-Idle `P/N -> R` Garage-Shift RPM-to-LP Floor (`20` bytes, `0x058B65..0x058B8D`)

#### Control Path and Timing Basis (`20.0 ms` / `50 Hz`)

The sole functional calibration change in `31000-JK04D` modifies one packed
10-point `q4_u16_curve` at `0x058B54..0x058B91` (`{u16 rpm, u16 lp_0p1kPa, u16 slope_Q4}`
terminated by `0xFFFF`, evaluated by `tcm_pwl_u16_q4_lookup` at `0x0004DD00`):

- **Pointer chain:** `tcm_master_pointer_table_143` (base `0x0573D0`, slot `[56]`
  at offset `+224` = `M+0x257C` / `0x0574B0`) ->
  `tcm_garage_shift_engagement_profiles_8` (`0x058D54`, 8 x 28-byte profile
  structs) -> **Profile #8** (`0x058E18`, offset `+196`, 1-based index `8`
  loaded from `M+0x2144` at `0x057078`) -> field `+0x10` pointer (`0x058E28`) ->
  **`0x058B54`**.
- **Scheduler raster:** Direct inspection of the ERCOSEK TimeTable (`TT3` at
  `0x010E30..0x010EC0`, activator `0x000173B4` -> TCB `0x010D90` Priority 4,
  firing at `t = 5, 25, 45, 65, 85 ms` of every `100.0 ms` hyperperiod, plus
  matching Priority-4 tasks in `TT2` `0x0001CBA0` and `TT4` `0x010FAC`) confirms
  that `tcm_line_pressure_master_coordinator` (`0x0003F020`, called exclusively
  from `tcm_disp_tt2/3/4_20ms_s3` at `0x0004E6D8`/`0x0004E9EC`/`0x0004ED30`)
  executes strictly at **`20.0 ms / tick` (`50 Hz`)**.
- **Activation and gate logic (`tcm_lp_garage_shift_ramp_controller` `0x0003DD78`):**
  1. Selector range `0x003FBE11` transitions from settled `P/N` (`0x84`, state
     `0`, confirmed after `>= 50` ticks = `1.00 s` via
     `tcm_lp_garage_shift_profile_map_9x2` `0x05703C`) into `R` (`0x8C`, state
     `1`), producing `tcm_lp_garage_shift_trans_id` (`0x003FBB5B`) = `1`.
  2. `tcm_lp_garage_shift_alt_profile_flag` (`0x003FB58F.b0`) acts as a
     **one-tick profile-load trigger**, driven by
     `tcm_lp_garage_shift_can182_feature_gate` (`0x0003DD10`, gated on Variant 1
     flags `V1+0x0A.b3 = 1` and `V1+0x4A.b0 = 1`) ->
     `tcm_lp_garage_shift_alt_profile_trigger` (`0x0003DC78`) ->
     `tcm_lp_garage_shift_can182_edge_detect` (`0x0003DC04`). In every 20 ms
     cycle, Slot 0 (`tcm_disp_tt2/3/4_20ms_s0`) runs
     `tcm_clutch_matrix_master_coordinator` (`0x0004616C`) ->
     `tcm_ic_steady_state_and_anti_squat_selector` (`0x000457A0`), which copies
     `0x003FBB40 = 0x003FBB5B` (previous transition ID) before Slot 3 calls
     `0x0003DD78`. On the initial `P/N -> R` transition tick (`0x003FBB40 != 1`,
     `0x003FBB5B == 1`), `0x0003DC78` sets `0x003FB58F.b0 = 1` if ECM CAN
     `0x182[6].b5` (`tcm_can_182_rx_byte6_raw` `0x003FA58E & 0x20`, cold
     fast-idle gate) is already asserted. On subsequent ticks (`0x003FBB40 == 1`),
     `0x0003DC78` calls `0x0003DC04`, which pulses `0x003FB58F.b0 = 1` only on a
     rising edge (`(0x003FA58E & 0x20) != 0` and `(0x003FBF0B & 0x20) == 0`)
     while `elapsed_ticks < 14` (`< 280 ms`, `M+0x2140` at `0x057074`), and
     clears `0x003FB58F.b0 = 0` on the following tick once `0x0003DD10` has
     latched `0x003FBF0B = 0x003FA58E`.
  3. The profile-load block `0x0003DEC4..0x0003DFD4` runs **once** on tick `0`
     (`elapsed_ticks == 0`) and again only if `0x003FB58F.b0 == 1` pulses on a
     late CAN `0x182[6].b5` rising edge at tick `k < 14`. When `0x003FB58F.b0 == 1`
     and `trans_id == 1`, `0x0003DF14` loads Profile #8 (`M+0x2144 = 8` at
     `0x057078`), instead of normal `P/N -> R` Profile #2 (`0x058D70`) or cold
     fast-idle `P/N -> D` Profile #7 (`M+0x2146 = 7` at `0x05707A`).
  4. Active ramp gates (`0x0003DFE0..0x0003E03C`, evaluated every `20 ms`):
     - Elapsed transition ticks (`tcm_lp_garage_shift_elapsed_ticks`
       `0x003FBD74`) `< 125` (`0..124` ticks = `0..2.48 s`, `2.50 s` max window,
       `Profile #8 +0x00 = 0x007D`).
     - Filtered engine speed (`tcm_engine_rpm_filtered` `0x003FB5A4`)
       `< 2,325 RPM` (`tcm_lp_garage_shift_max_rpm` `0x056F74`).
     - Filtered throttle (`0x003FBDB2`, selected by `V1+0x0A.b2 = 1`)
       `<= 45` (`17.65%`, `tcm_lp_garage_shift_max_pedal` `0x056F76`).
     - Vehicle speed (`0x003FBAB1`) `< 7 km/h` (`tcm_lp_garage_shift_max_vss`
       `0x056F77`).
- **Command synthesis and downstream path:**
  1. Inside the one-shot profile-load block `0x0003DEC4..0x0003DFD4` (tick `0`
     or rising-edge tick `k < 14`), `0x0003DF98` evaluates and **latches**
     `LP_rpm = eval_4dd00(0x058B54, engine_rpm)` (`0.1 kPa/LSB`) into
     `0x003FB916`, latches the ramp increment (`Profile #8 +0x14` `0x058CD8` =
     `32781 - 32768 = +13` = **`+1.3 kPa / 20 ms` = `+65.0 kPa/s`**) into
     `0x003FB91C`, latches pre-hold duration (`0x003FB914 = 0`) and ATF scale
     (`0x003FB926 = 64`), and resets `ramp_acc` (`0x003FB924`) to `0`
     (`0x0003DFD4`).
  2. On every active `20 ms` tick outside the load block, `0x0003E048`
     re-evaluates `LP_thr = eval_4de24(0x0589C0, throttle)` (`716.0 kPa` at
     `0%` throttle, `850.0 kPa` at `1.6%` throttle), and `0x0003E050..0x0003E060`
     computes `LP_base = max(LP_thr, LP_rpm_latched)`.
  3. `0x0003E0A0..0x0003E0D4` adds `ramp_acc` to `LP_base` and increments
     `ramp_acc` by `+1.3 kPa` per tick, reaching `(124 - k) * 1.3 kPa` by tick
     124 (`+161.2 kPa` when loaded at tick `k = 0`).
  4. `0x0003E0D8..0x0003E124` scales excess above `49.0 kPa` (`0x057064` =
     `M+0x2130`) by `Profile #8 +0x18` (`0x058D2A = 64 / 64 = 1.0x` identity),
     applies the `676.0 kPa` Reverse floor (`0x057066` = `M+0x2132` = `0x1A68`,
     state `1` entry of 4-byte-strided `tcm_garage_shift_line_pressure_floors`
     at `0x057060`), and writes `0x003FBD5C`.
  5. `tcm_lp_priority_arbitrator` (`0x0003EAE4`, mode `0x10`, Priority 4 of 9)
     copies `0x003FBD5C` into `tcm_trgt_pres_l_p` (`0x003FB9DC`, K-Line
     `DID 0x112A`). Downstream `tcm_lp_reverse_and_45_ceiling_clamp`
     (`0x0003EBF8`) is disabled (`0xFFFF`), and
     `tcm_lp_high_rpm_pump_cavitation_ceiling` (`0x0003EF50`, `0x0003EF74..0x0003EF7C`)
     explicitly clears `0x003FB537.b3` and **bypasses** the cavitation table
     `tcm_line_pressure_pump_cavitation_ceiling` (`0x058E34`) whenever selector
     `0x003FBA8E == 0x8C` (Reverse). The entire delta therefore propagates
     unclipped to the Normally-High `L/P` solenoid (`#23`, lower current =
     higher line pressure).

#### Breakpoint-by-Breakpoint Calibration Delta (`0x058B54..0x058B91`)

| Breakpoint | Address | Engine Speed (RPM) | `JK04C` LP (kPa) | `JK04D` LP (kPa) | LP Delta (kPa) | LP Delta (%) | `JK04C` Slope Q4 (kPa/RPM) | `JK04D` Slope Q4 (kPa/RPM) | Normal `P/N->R` Profile #2 (`0x058A9A`) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- | --- | ---: |
| 0 | `0x058B54` | 0 | 716.0 (`0x1BF8`) | 716.0 (`0x1BF8`) | `0.0` | `0.00%` | `0` (`0.0000`) | `0` (`0.0000`) | 712.0 kPa |
| 1 | `0x058B5A` | 650 | 716.0 (`0x1BF8`) | 716.0 (`0x1BF8`) | `0.0` | `0.00%` | `0` (`0.0000`) | `0` (`0.0000`) | 712.0 kPa |
| 2 | `0x058B60` | 1,000 | 716.0 (`0x1BF8`) | 716.0 (`0x1BF8`) | `0.0` | `0.00%` | `0` (`0.0000`) | **`19`** (`0.1188`) | 812.0 kPa |
| 3 | `0x058B66` | 1,200 | 716.0 (`0x1BF8`) | **740.0** (`0x1CE8`) | **`+24.0`** | **`+3.35%`** | `11` (`0.0688`) | **`26`** (`0.1625`) | 876.0 kPa |
| 4 | `0x058B6C` | 1,400 | 730.0 (`0x1C84`) | **772.0** (`0x1E28`) | **`+42.0`** | **`+5.75%`** | `16` (`0.1000`) | **`30`** (`0.1875`) | 927.2 kPa (interp) |
| 5 | `0x058B72` | 1,600 | 750.0 (`0x1D4C`) | **810.0** (`0x1FA4`) | **`+60.0`** | **`+8.00%`** | `16` (`0.1000`) | **`32`** (`0.2000`) | 978.0 kPa |
| 6 | `0x058B78` | 1,800 | 770.0 (`0x1E14`) | **850.0** (`0x2134`) | **`+80.0`** | **`+10.39%`** | `16` (`0.1000`) | **`24`** (`0.1500`) | 978.0 kPa |
| 7 | `0x058B7E` | 2,000 | 790.0 (`0x1EDC`) | **880.0** (`0x2260`) | **`+90.0`** | **`+11.39%`** | `24` (`0.1500`) | `24` (`0.1500`) | 978.0 kPa |
| 8 | `0x058B84` | 2,200 | 820.0 (`0x2008`) | **910.0** (`0x238C`) | **`+90.0`** | **`+10.98%`** | `8` (`0.0500`) | **`24`** (`0.1500`) | 978.0 kPa |
| 9 | `0x058B8A` | 2,400 | 830.0 (`0x206C`) | **940.0** (`0x24B8`) | **`+110.0`** | **`+13.25%`** | `0` (`0.0000`) | `0` (`0.0000`) | 978.0 kPa |

Interpolation and active-ceiling notes:

- `tcm_pwl_u16_q4_lookup` (`0x0004DD00`) stops on `x <= next_x`, so at exact
  interior knots it evaluates the left-hand segment endpoint
  `y[i] + (((x - x[i]) * slope[i]) >> 4)`, yielding up to `0.5 kPa` Q4 slope
  quantization rounding (for example at `1,200 RPM`: `7160 + ((200 * 19) >> 4) =
  7397` = `739.7 kPa` in `JK04D` vs `740.0 kPa` stored at knot 3).
- Because `tcm_lp_garage_shift_max_rpm` (`0x056F74`) exits garage-shift ramp
  control at `engine_rpm >= 2,325 RPM`, the highest active operating point is
  `2,324 RPM`, where interpolated `LP_rpm` increases from **`826.2 kPa`**
  (`JK04C`) to **`928.6 kPa`** (`JK04D`, **`+102.4 kPa`**, **`+12.39%`**).
- **Functional impact:** During cold-start fast-idle (`1,200..2,000 RPM`, ECM
  CAN `0x182[6].b5 = 1`), `JK04C`'s Profile #8 pulled `P/N -> R` initial line
  pressure `160..228 kPa` below normal warm `P/N -> R` (Profile #2, `0x058A9A`),
  risking delayed Reverse clutch fill, slip/flare, or late harsh catch with cold
  viscous ATF. `JK04D` restores roughly half of that gap (`+24..+90 kPa` across
  `1,200..2,000 RPM`), keeping cold fast-idle `P/N -> R` softer than normal
  `P/N -> R` (`978.0 kPa` at `>= 1,600 RPM`) while firming cold Reverse
  engagement. At closed throttle (`LP_thr = 716.0 kPa`), `LP_rpm` governs
  whenever `engine_rpm > 1,000 RPM` in `JK04D` (previously `> 1,200 RPM` in
  `JK04C`); even under light throttle (`1.6%`, `LP_thr = 850.0 kPa`), `JK04D`'s
  `LP_rpm` now overrides above `1,800 RPM` (`850.0..928.6 kPa`). Cold fast-idle
  `P/N -> D` (Profile #7, `0x058B16`) and all other garage-shift profiles (#1..#6)
  are unchanged.

### 3. `COBB0202` Full-Block `CRC-16/XMODEM` (`2` bytes, `0x05FF7C..0x05FF7D`)

Bytes `0x05FF7C..0x05FF7D` update from `0x85E6` to `0xF646`, matching
`crc16_xmodem(image[0x0107DC:0x05FF7C])`. In addition to offline tooling and
CONSULT package validation, background task `tcm_rom_bg_crc16_check`
(`0x0001ADD4`, referenced in five ERCOSEK slots: Mode-1 init in `TT1`
`0x010A4C` [`0x010A88`], cyclic `10 ms` task in `TT1` `0x010984` / TCB
`0x0109E8` [`0x0109A8`], and cyclic `100 ms` tasks in `TT2`/`TT3`/`TT4`
`0x010BA0`/`0x010DE8`/`0x011004` [`0x010BA8`/`0x010DF0`/`0x01100C`], calling
`tcm_crc16_xmodem_block` `0x0001E800` at 300 B/call over the descriptor table
at `0x00011224`) actively verifies `COBB0202` (`0x05FF7C`) and `DAC14933`
(`0x06FFFC`) because `*(u8*)0x0602D4 = 0x0C` (bits 2 and 3), recording mismatch
status bits in `tcm_rom_crc_status` (`0x003FA1F6`, whose sole getter
`tcm_unused_hal_get_rom_crc_status` `0x000207A4` has zero callers).

### Complete 36-Byte Patch Table (`0x010000..0x06FFFF`)

| Address | `JK04C` | `JK04D` | Delta | Field |
| --- | ---: | ---: | ---: | --- |
| `0x054E6F..0x054E70` | `32 33` (`"23"`) | `36 38` (`"68"`) | `+9` | Variant 0 ID (`62323` -> `62368`) |
| `0x054E74..0x054E76` | `33 33 38` (`"338"`) | `35 30 31` (`"501"`) | `-8` | Variant 0 CALID (`RX2338` -> `RX2501`) |
| `0x054ECC` | `43` (`"C"`) | `44` (`"D"`) | `+1` | Variant 1 HW ID (`JK04C` -> `JK04D`) |
| `0x054ED0..0x054ED2` | `33 33 39` (`"339"`) | `35 30 32` (`"502"`) | `-8` | Variant 1 CALID (`RX2339` -> `RX2502`) |
| `0x054F27..0x054F28` | `32 33` (`"23"`) | `36 38` (`"68"`) | `+9` | Variant 2 ID (`62323` -> `62368`) |
| `0x054F2C..0x054F2E` | `33 33 38` (`"338"`) | `35 30 31` (`"501"`) | `-8` | Variant 2 CALID (`RX2338` -> `RX2501`) |
| `0x058B65` | `00` | `13` | `+19` | Profile #8 `1,000 RPM` slope Q4 (`0` -> `19`) |
| `0x058B68..0x058B69` | `1B F8` | `1C E8` | `-15` | Profile #8 `1,200 RPM` LP (`716.0` -> `740.0 kPa`) |
| `0x058B6B` | `0B` | `1A` | `+15` | Profile #8 `1,200 RPM` slope Q4 (`11` -> `26`) |
| `0x058B6E..0x058B6F` | `1C 84` | `1E 28` | `-90` | Profile #8 `1,400 RPM` LP (`730.0` -> `772.0 kPa`) |
| `0x058B71` | `10` | `1E` | `+14` | Profile #8 `1,400 RPM` slope Q4 (`16` -> `30`) |
| `0x058B74..0x058B75` | `1D 4C` | `1F A4` | `+90` | Profile #8 `1,600 RPM` LP (`750.0` -> `810.0 kPa`) |
| `0x058B77` | `10` | `20` | `+16` | Profile #8 `1,600 RPM` slope Q4 (`16` -> `32`) |
| `0x058B7A..0x058B7B` | `1E 14` | `21 34` | `+35` | Profile #8 `1,800 RPM` LP (`770.0` -> `850.0 kPa`) |
| `0x058B7D` | `10` | `18` | `+8` | Profile #8 `1,800 RPM` slope Q4 (`16` -> `24`) |
| `0x058B80..0x058B81` | `1E DC` | `22 60` | `-120` | Profile #8 `2,000 RPM` LP (`790.0` -> `880.0 kPa`) |
| `0x058B86..0x058B87` | `20 08` | `23 8C` | `+135` | Profile #8 `2,200 RPM` LP (`820.0` -> `910.0 kPa`) |
| `0x058B89` | `08` | `18` | `+16` | Profile #8 `2,200 RPM` slope Q4 (`8` -> `24`) |
| `0x058B8C..0x058B8D` | `20 6C` | `24 B8` | `+80` | Profile #8 `2,400 RPM` LP (`830.0` -> `940.0 kPa`) |
| `0x05FF7C..0x05FF7D` | `85 E6` | `F6 46` | `-47` | `COBB0202` full-block `CRC-16/XMODEM` (`0x85E6` -> `0xF646`) |

## Flashing and Registration Decision (`rom-images/` and `kb/`)

### Partition Scope for Applying `JK04D` onto `JK04C` Hardware

All 36 differing bytes (`0x054E6F..0x05FF7D`) and the `COBB0202` commit
sentinel (`0x05FF80..0x05FFFF`) lie inside `COBB0202` rather than `DAC14933`:

- **Factory CONSULT-III Plus package span:** `0x010000..0x06FFFF` (384 KiB,
  all 12 non-bootloader 32 KiB CMF blocks).
- **Minimal bootloader-permitted delta span:** Because resident bootloader
  `SID 0x31 0x02` (`0x0000268C` / `0x00005B80`) and `SID 0x34` (`0x000028C4`)
  accept any 32 KiB-aligned erase range inside `[0x010000..0x06FFFF]`,
  applying the `JK04D` delta onto an existing `31000-JK04C` unit requires at
  minimum erasing and rewriting **CMF-B blocks 2..3 (`0x050000..0x05FFFF`,
  64 KiB)** with the `COBB0202` commit sentinel `0x05FF80..0x05FFBF` (`0x00 * 64`)
  written last, leaving `CBBB0202`, `COBB0202` `0x0107DC..0x04FFFF`, and
  `DAC14933` (`0x060000..0x06FFFF`) untouched.
- **Calibration-only limitation:** An independent `DAC14933` calibration flash
  (`0x060000..0x06FFFF`) cannot carry this change.

### Registration in `rom-images/` and `kb/`

1. **Shared `kb/` layout (`jk04c`, no `l0/jk04d/`):** All `1,471` L0 entries
   verified across the `3102062368.dat` payload (`[0x010000..0x04EE9C)` and
   `[0x059380..0x05EC40)`, including all `278,400` `COBB0202` executable code
   bytes), SRAM variables, MMIO bindings, DIDs, DTCs, and all `65,536` bytes
   of `DAC14933` are 100% byte-identical to `31000-JK04C`, so `31000-JK04D`
   inherits layout `jk04c` with zero separate L0 export.
2. **Active exact-code sibling in `rom-images/` (`[family.mpc555_jk04c]`):**
   - **Image and provenance (`rom-images/31000-JK04D/1JK04D-20261229-stock.bin`,
     `rom-images/roms.csv`):** Spliced 448 KiB binary (`SHA-256`
     `3aedd56b12da9f7ca1eb6fddc10f96ff20bde90ebe1b135848e732365ad4b90f`, `MD5`
     `d50c65f23423c44b771e4f9a26704bab`) reconstructed from `3102062368.dat`
     (`0x010000..0x06FFFF`) plus the donor `31000-JK04C` `BB020209` bootloader
     prefix (`0x000000..0x00FFFF`, `382` L0 entries, `SHA-256`
     `aa618b21e3044f71b1b6f843e4391898351414c1352a319d4c1350a1b0fa4528`),
     marked `.dat`-converted for static analysis and definitions (**never flash
     raw** without preserving the target TCM's own `[0x000000..0x010000)`
     bootloader: K-Line `SID 0x31 0x02` rejects `[0x000000..0x010000)` with
     `NRC 0x33`, whereas BDM/BSL bench tools can erase and overwrite
     `BB020209`).
   - **Homology family (`rom-images/homology.toml`, `rom-images/homology.csv`,
     `rom-images/support-matrix.md`):** `[family.mpc555_jk04c]` is declared as
     `kind = "exact-code"`, `same_address_inheritance = true`,
     `members = ["JK04C", "JK04D"]`, `canonical = "JK04C"`,
     `layouts = { jk04c = "JK04C" }`,
     `software_ids = ["JK04CRX2339", "JK04DRX2502", "1270H00242", "BB020209"]`,
     with invariant code/boot `exact_ranges = ["0x000000:0x04ee9c", "0x059380:0x05ec40"]`
     covering all `1,853` L0 entries (`1,882` function ranges; `1,471` verified
     from `.dat` plus `382` from the donor `BB020209` prefix) and disjoint
     multi-span `calibration_region = ["0x04ee9c:0x059380", "0x05ec40:0x070000"]`.
     `romcore.rom_homology`, `kb.compile`, and `kb.model` enforce strict
     disjointness between `exact_ranges` and `calibration_region` across both
     single-span (`str`) and multi-span (`list[str]`) families.
   - **Atlas manifest (`tools/romviz/roms/JK04D.toml`):** Registered alongside
     `JK04C.toml` with `definition_pack = "defs/rom-defs"` to satisfy
     `tools/single_source.py` (`manifests == active labels`) and `romviz`
     manifest completeness.
3. **Editor definitions, codecs, checksums, and plugin integration:**
   - **Editor definitions (`tools/mapkit/tcm_definitions.py`,
     `defs/rom-defs/jk04c.romdef.json`):** `JK04D` (`31000-JK04D`,
     `JK04DRX2502`, `checksum_module = "bosch-mpc555"`) is projected alongside
     `JK04C` in `TCM_REGISTERED_TARGETS`, validated against
     `1JK04D-20261229-stock.bin` inside disjoint writable bounds
     (`0x04EE9C..0x059380`, `0x05EC40..0x05F364`, `0x060090..0x06FFEC`,
     excluding the `0x04EE98` executable `blr` stub and the SRAM `.data`
     initializer / Bosch SWID `1270H00242` from `0x05F364`), and deduplicated
     in `defs/rom-defs/jk04c.romdef.json` with `"inherits_tables_from": "JK04C"`.
   - **Bosch GS19 codecs and checksums (`romcore.bosch_gs19_codecs`,
     `tools/nulz_vq_plugin/checksums_bosch.py`):** Profile #8
     (`0x058B54..0x058B91`) decodes, evaluates (matching `0x0004DD00`
     left-segment interior-knot rounding), and roundtrips byte-identically on
     both `JK04C` and `JK04D` via `decode_q4_u16_curve`, while
     `BoschMpc555ChecksumProvider` verifies all 22 domains on `JK04D` and
     reproduces `1JK04D-20261229-stock.bin` byte-for-byte from `JK04C` plus
     the 34 non-CRC delta bytes.
   - **Diagnostic plugin (`tools/nulz_vq_plugin/protocols_tcm_services.py`):**
     `_VERIFIED_JK04C_SRAM_IDS` accepts both `("JK04C", "RX2339")` and
     `("JK04D", "RX2502")`, enabling automatic `SID 0x2C` polling fallback
     (`tools/nulz_vq_plugin/protocols_tcm.py:582`) on updated `JK04D` hardware
     while failing closed on unverified or cross-paired IDs (`SID 0x14`
     operates via `SID 0x22` DIDs and does not check this flag).
4. **Independent catalog note (`31000-JK05A`):** `BLNK_9_IK_V36150525.CSV`
   also lists a later `AT_IK2_SC005.ini` MPC555 package (`31000-JK05A`,
   `3102074536.dat`, `516,168` B, `JK05ARX3196`) prior to the Renesas M32186
   cutover (`31000-JK05B`/`JK05C`, `AT_IK2_IRR_SC010.ini`). Unlike `JK04D`,
   `3102074536.dat` is a recompiled `DAC14936` image (`279,510` differing
   bytes vs `JK04C` across Code Part 1 [`194,141` B], Code Part 2 [`20,546` B],
   and `DAC` [`31,607` B], with Variant Table shifted `+0x230` to `0x0550F8`
   and SWID `1270H00242` shifted `+0x440` to `0x05F88D`). It therefore
   requires its own separate layout/family and does not belong in
   `[family.mpc555_jk04c]`.
