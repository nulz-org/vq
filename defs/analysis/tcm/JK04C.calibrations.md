# Exact JK04C Calibration Architecture, Physical Units, and Tuning Levers

## Scope

This specification documents the complete calibration layout, physical unit
domains, control structures, stock anomalies, and primary calibration levers of
the Bosch GS19 MPC555 TCM ROM `31000-JK04C` (`JK04CRX2339`, Bosch SW
`1270H00242`, JDM Nissan Skyline V36 250GT FOUR `NV36`, VQ25HR, ATTESA E-TS
AWD, 5AT `RE5R05A`).

Every byte of the 112,680-byte calibration footprint across `COBB0202` and
`DAC14933` is accounted for with zero overlaps and zero gaps. Curated
machine-readable metadata for primary `tcm_*` calibration entities lives in
the native `kb/` store (`kb/tbl/`, `kb/axis/`, `kb/const/`).

## Full-ROM Partition and 100% Calibration Byte Accounting

| Region | Address Span | Bytes | Checksum Block | Contents |
| --- | --- | ---: | --- | --- |
| Bootloader | `0x000000..0x00FFFF` | 65,536 | `BB020209` (`0xD8FA`) | Resident KWP2000/BSL bootloader + flash driver |
| Control Block | `0x010000..0x0107DB` | 2,012 | `CBBB0202` (`0xC106`) | `CBBB` commit sentinels (`0x010000..0x01007F`), exception trampolines, `COBB`/`DAC` validator, CRC table |
| App Code Part 1 | `0x0107DC..0x04EE97` | 255,676 | `COBB0202` (`0x85E6`) | ERCOSEK V3.0.11, HAL, CAN, KWP, DTC, shift/hydraulics |
| **1. Pre-Hub Const** | `0x04EE98..0x054E1F` | **24,456** | `COBB0202` | Dispatchers, DTC/NVM/DID tables, clamps, 38 P->I curves, IIR alpha, solenoid trims |
| **2. Variant Table & Master Hub** | `0x054E20..0x0573CF` | **9,648** | `COBB0202` | 3 x 92 B variant table (`0x054E20`), `M = 0x054F34` scalars, 6 x 1,008 B shift matrices, `M+0x1CE0` clutch geometry |
| **3. Master Ptr + In-COBB Maps** | `0x0573D0..0x05937F` | **8,112** | `COBB0202` | 143 Master Ptrs, 43 L2 ptrs, TCC PI/slip, Base/Shift LP, cavitation ceiling, garage shifts, adaptive windows |
| App Code Part 2 | `0x059380..0x05EC3F` | 22,720 | `COBB0202` | 14 executable PPC functions (ASC Stages 1..5 + SynchroRev ceiling lookup; 0 const bytes) |
| **4. OEM Const + ASC + MLPs + `.data`** | `0x05EC40..0x05FF7F` | **4,928** | `COBB0202` | ASC maps (hypotenuse, pump drag, gearbox loss), two 4-4-1 MLPs + Sigmoid LUT, SynchroRev ceilings, 600 B `.data` init |
| Boundary Sentinel | `0x05FF80..0x05FFFF` | 128 | (sentinel) | 64 B `0x00` + 64 B `0xFF` (`COBB` commit marker) |
| **5. DAC Base Layer** | `0x060000..0x060333` | **820** | `DAC14933` (`0xAA62`) | Sentinels, header, PCB thermal derating, KL15/VSOL scaling, TPU tooth counts (20/60/60), TouCAN masks, VBAT window |
| **6. DAC Hydraulics** | `0x060334..0x0673D7` | **28,836** | `DAC14933` | 28 families (954 objects): fast-fill, pre-charge, rev-match Q4, FR/B-LC/B sync, inertia PID & ratio trajectories, clutch ramps |
| **7. DAC Torque Cut & Rev-Match** | `0x0673D8..0x06A9E3` | **13,836** | `DAC14933` | 56 RPM axes, 56 2D torque-cut maps, predictive pre-cut TPT, rev-match permits/delays/ramps, `0x177` gear-phase crossover |
| **8. DAC Shift & TCC + Free Flash** | `0x06A9E4..0x06FFFF` | **22,044** | `DAC14933` | 1,395 Q4 shift/TCC curves, 5 4D pointer cubes (2,150 ptrs), Manual Permit (10 ptrs), **4,816 B free `0xFF` flash (`0x06ED1C..0x06FFEB`)**, footer |
| **Calibration Total** | **8 regions** | **112,680** | `COBB` + `DAC` | **100.000% covered, 0 overlaps, 0 gaps** |

## Verified Driveline Physics and Core Scaling Domains

### NV36 Final Drive (`3.916:1`) and RE5R05A Gear Ratios

- **OSS-to-VSS kinematic scaling (`M+0x0000` at `0x054F34` = `3129`, read by `0x0004C7D4`):**
  `vss_kmh = (output_rpm * 3129 * 168) >> 24 = 0.03133249 km/h per OSS RPM`
  (**`31.915750 OSS RPM / (km/h)`**, implying `FD / r_dyn = 12.03195 m^-1`).
- **ASC Newtonian tractive-force constant (`0x05EE0A` = `771`, read by `0x00059CBC`):**
  `F_trac [N] = T_out [0.1 Nm] * 771 / 640` -> `FD / r_dyn = 12.046875 m^-1`
  (0.124% agreement with `M+0x0000`).
- **Cross-check with paired ECM `23710-JK08A` (`7mfk`, `vss_to_shaft = 20494`, `trq_wheel_force = 13598` -> `FD / r_dyn = 12.0554 m^-1`, 0.071% agreement):**
  Both `NV36` 250GT FOUR (`JK08A` + `JK04C`) and `V36` 250GT RWD (`JK03A`) use
  the **`3.9167:1` (`47/12`)** final drive with `225/55R17` tires at standard
  loaded dynamic rolling radius `r_dyn = 0.3255 m` (`0.958 * r_unloaded`, `4.2%`
  deflection).
- **RE5R05A gear ratios (`M+0x0024` at `0x054F58..0x054F63`, Q10 `raw / 1024`):**

| Gear | Address | Raw Q10 | Ratio | Locked Engine RPM / (km/h) | Engine RPM @ 100 km/h |
| --- | --- | ---: | ---: | ---: | ---: |
| 1st | `0x054F58` | 3934 | 3.8418 | 122.61 | 12,261 |
| 2nd | `0x054F5A` | 2409 | 2.3525 | 75.08 | 7,508 |
| 3rd | `0x054F5C` | 1566 | 1.5293 | 48.81 | 4,881 |
| 4th | `0x054F5E` | 1024 | 1.0000 | 31.92 | 3,192 |
| 5th | `0x054F60` | 859 | 0.8389 | 26.77 | 2,677 |
| Reverse | `0x054F62` | 2831 | 2.7646 | 88.24 | 8,824 |

### Verified Control Units and Physical Domains

- **Active shift-control raster:** **`20.0 ms / tick` (50 Hz)** in `TT2_T20ms`
  and `TT3_T20ms` (drives shift timer `0x00049910`, torque coordinator
  `0x0002DB08`, and all shift/torque-cut durations). Exception: cold OD timer
  `0x00039658` (`0x060334`) runs at `50 ms * 200 = 10.0 s/count` (stock `13` = `130 s`).
- **Dual hydraulic/torque domains:**
  - **Direct hydraulic pressure (`0.1 kPa/LSB`, ceiling `0x0536F8`/`0x053748 = 1372.0 kPa`, base LP floor `0x053746 = 490.0 kPa`):** Phase `0x10` fast-fill, Phase `0x11`/`0x90` pre-charge standby and rev-match Q4 pre-charge, steady-state/shift line pressure, pump-cavitation ceiling, and TCC pressure (`0x05372C = 1600.0 kPa`, `0x05372E = -384.0 kPa`).
  - **Clutch torque capacity (`0.1 Nm/LSB`, ceiling `0x0536FC = 1000.0 Nm`, inertia PID clamp `0x053700 = +/-140.0 Nm`):** All Phase `0x20`/`0x30`/`0x40` oncoming and offgoing ramps, offgoing torque floors (`M+0x2534`), end targets, and inertia PID control. Converted to `0.1 kPa/LSB` downstream by `0x00028D0C` via the 5-clutch geometry table `M+0x1CE0` (`0x056C14..0x056C3B`):
    `P = clamp((T * 1000) / gain + P_spring + P_offset, 0, 13720)` with gains
    `[19.8, 47.5, 21.4, 52.1, 10.8] Nm/bar` and return springs
    `[252.0, 104.0, 121.0, 127.0, 150.0] kPa` for D/C(4-5), D/C(1-2), HLR/C,
    I/C, and FR/B.
- **Solenoid `P->I` current domain (`0x053A00..0x0543CB`, 38 curves):** Curve Y
  outputs (`0..320` nominal, `360` cold `< 0 degC` overdrive) are shifted `<< 5`
  in `0x00029474` into the Bosch GS19 current domain (`0x3214 = 12820 = 1000.0 mA`,
  **`12.82 LSB/mA`**), yielding **`2.4961 mA/LSB`** (`0..798.8 mA` nominal,
  `898.6 mA` cold overdrive). Factory valve-body trims at `0x054DDC..0x054DFF`
  bind Normally-Low TCC (`#06`) and FR/B (`#13`) vs Normally-High L/P (`#23`),
  I/C (`#23`), D/C (`#23`), and HLR/C (`#27`).
- **ATF temperature sensors (`0x0535B8` 43 pts, `0x05363A` 41 pts):** Inverted
  NTC `x_inv = 255 - adc8` (`V = adc8 * 5.0 / 256`), `degC = raw - 55`
  (`-55..+165 degC`, extrapolating to `+200 degC`).

## Master Variant Table (`0x054E20..0x054F33`)

Three 92-byte (`0x5C`) variant descriptors are indexed by NVM-backed
`DAT_003FBE36`:
- **Variants 0 (`0x054E20`) & 2 (`0x054ED8`):** Byte-identical Bosch/JATCO bench
  fallback (`V+0x4C..56 = "62323RX2338"`, `V+0x4B = 0x20`, `V+0x00.b6 = 1` bench
  CAN + PWM mute, `V+0x49 = 0x00` continuous 100 Hz CAN `0x25D`/`0x25E` TX,
  `V+0x4A = 0x00` Nissan CAN off).
- **Variant 1 (`0x054E7C`, active production):** `V+0x4C..56 = "JK04CRX2339"`,
  `V+0x4B = 0x00`, pointer `+0x58 -> M = 0x054F34`, Nissan production CAN
  enabled, `+/-1` manual gear clamping (`V+0x00.b1`), ECM sport bit -> Auto-Power
  routing (`V+0x04.b5`), M5 grade estimator (`V+0x06.b2`), CAN `0x182`
  garage-shift coordination (`V+0x0A.b3` & `V+0x4A.b0`), and `V1+0x49 @0x054EC5 = 0x03`
  (mutes engineering CAN `0x25D`/`0x25E`).

## Shift Scheduling, TCC Lock-Up, and ASC Architecture

### Five 4D Pointer Cubes (`0x06C9CC..0x06ED1B`) and Q4 `u8` Curves

All 1,395 shift and TCC curves (`1,371` in Pool 1 `0x06A9E4..0x06C9C9`, `24` in
Pool 2 `0x06E484..0x06E612`) use packed 3-byte records `{u8 vss_kmh, u8 thr_0_255, u8 slope_Q4}`
terminated by `0xFF`, evaluated by `0x0004DC6C` (`vss <= next_x`):

| Structure | Address | Dims | Hub Slot | Role |
| --- | --- | --- | --- | --- |
| Cube #1 | `0x06C9CC` | `[8][5][5][2]` | `M+0x2608` | Standard shift schedules (Normal, Power, TCS-1/2, Hot D, Manual, Manual Hot, Mode 8) |
| Cube #2 | `0x06D00C` | `[9][5][5][2]` | `M+0x260C` | TCC Full Lock-Up ON/OFF |
| Cube #3 | `0x06D714` | `[9][5][5][2]` | `M+0x2610` | Primary TCC Flex/Slip Lock-Up A (`003FBB4C == 0`) |
| Cube #4 | `0x06DE1C` | `[8][5][5][2]` | `M+0x2614` | Alternate High-ATF2 TCC Flex/Slip B (disabled; 8-mode stride anomaly) |
| Manual Permit | `0x06E45C` | `[5][2]` | `M+0x2618` | Manual shift button over-rev permit (shares 8 limit curves with Cube #1 Mode 4) |
| Cube #5 | `0x06E614` | `[9][5][5][2]` | Direct (`0x00038AB8`) | ASC / DS Dynamic shift schedules (`U1..U3 x D0..D3`) |

Key decoded stock schedule behaviors:
- **D/DS WOT upshift points (`0x06A9E4`, `0x06AA07`, `0x06AA33`, `0x06AA62`):**
  ROM breakpoints `44/85/135/195` trigger upshift at `>= 45 / 86 / 136 / 196 km/h`
  (**`5,518 / 6,457 / 6,638 / 6,255 RPM`**).
- **Manual mode (`M1..M5`):** True hold-to-redline (zero forced auto-upshift).
  Manual downshift over-rev limits (`0x06B282/67/46/1F`) permit downshifts at
  `<= 45 / 91 / 137 / 195 km/h` (**`5,518 / 6,833 / 6,687 / 6,224 RPM`**).
- **TCC Full Lock-Up (Cube #2):**
  - Normal D: 5th gear only (`0x06B7FB` ON `>= 64..196 km/h`, `0x06B7E8` OFF `<= 60..191 km/h`).
  - Hot ATF D (`> +125 degC` via `M+0x08AD/8AE`): unlocks 4th gear Full Lock-Up (`0x06BB06`, `>= 43 km/h` up to `50.2%` throttle).
  - Manual Mode (`M2..M5`, Cube #2 Modes 5 & 7): mechanical Full Lock-Up up to **100% WOT** on **M2 (`>= 44 km/h`, 3,304 RPM), M3 (`>= 66 km/h`, 3,221 RPM), M4 (`>= 86..96 km/h`, 2,745..3,064 RPM), and M5 (`>= 101..114 km/h`, 2,704..3,052 RPM)**, with Flex/Slip disabled.
- **TCC Flex/Slip (Cube #3):** Active in Normal D, Power, Hot D, and Mode 8 for
  G3/G4/G5 (`0x06BF25/33/41` ON `>= 25 km/h` at `< 18.8%` throttle; `0x06BF1E/2C/3A`
  OFF `< 22 km/h` or `>= 25.1%` throttle). Thermal gates (`0x00035734`, `M+0x1EB5..1EB7`):
  all TCC OFF `< +40 degC`, Full-only `+40..+49 degC`, Full+Flex `+50..+110 degC`,
  Full-only `> +110 degC`. TCC slip targets (`0x057C36`/`0x057C7A`): `20..70 RPM`
  Drive, `70 RPM` Coast; 3D PI gains (`0x057CBE`): `Kp_neg = 20`, `Kp_fine = 70`,
  `Ki_neg = 16`, `Ki_fine = 6`; positive excess-slip curves (`0x057D1E..48`): `Kp_pos = 0`, `Ki_pos = 6..8`.
- **Zero Idle Neutral Control (INC):** Stock `JK04C` performs no standstill clutch
  release in `D`; instead it executes `N->D` Anti-Squat I/C pre-apply (`M+0x08AF..0x08E3`:
  `400 kPa` fill, `350 kPa` cap, `0..+103 degC`, `<= 4 km/h`).

### ASC 5-Stage Adaptive Shift Control and Dual 4-4-1 MLP Neural Networks

`0x05EC40..0x05F363` houses the ASC physical models (`0x05F098` 11x11 Euclidean
hypotenuse LUT `sqrt(ax^2 + ay^2)` at `1/32 m/s^2`, `0x05F11C` oil-pump drag
`0..10.0 Nm`, `0x05F0CC..0x05F10C` per-gear torque loss `0.0..24.0 Nm`),
sportiness integrator (`0x05F15C` reference power `224.2 kW`, `0x05F1D8` DS
boost), and **two 4-4-1 MLP neural networks** evaluated by `0x0005CCCC`:
- **MLP #1 (`0x05F1F0..0x05F221`, 25 x `s16` Q8):** Friction-circle trail-braking
  force-downshift classifier (output bit 3).
- **MLP #2 (`0x05F244..0x05F275`, 25 x `s16` Q8):** Active-low cornering and
  tip-out upshift-hold ridge (output bit 0).
- **Shared Sigmoid LUT (`0x05F2F4`, 19 points Q10):** Matches
  `round(255 / (1 + exp(-x / 1024)))` to `0 LSB`.

## Line Pressure, Clutch Hydraulics, Torque-Cut, and SynchroRev

- **Line pressure (`0x0588F8` Base LP, `0x0588C0` Shift LP):** Clamped by
  `0x0003D894` to `[490.0, 1372.0] kPa` (`0x053746/48`). High-RPM pump-cavitation
  ceiling (`0x058E34`, armed by `M+0x213E/3F = 0xFF`) rolls off from `1372.0 kPa`
  (`7,150 RPM`) to `1275.0 kPa` (`7,550 RPM`). Eight 28-byte garage-shift profiles
  (`0x058D54`) include CAN `0x182[6].b5` cold fast-idle soft engagement (Profiles 7 & 8).
- **Shift hydraulics (`0x060334..0x0673D7`, 28 families):**
  - Fast-fill (`M+0x263C/54/5C`): `400.0 kPa`, warm `140 ms` Auto vs `100 ms` Manual.
  - Oncoming ramp duration divisor (`M+0x2548/4C/50/24BC`): Auto `36..175` ticks
    (`0.72..3.50 s`) vs Manual `15..133` ticks (`0.30..2.66 s`).
  - Upshift inertia PID gains (`M+0x24D8/DC/E0`, 3 byte-identical Normal/Manual/AWD
    tables): warm `Kp = [672, 372, 1387, 133]`, `Ki = [14, 26, 92, 8]`, clamp
    `+/-140.0 Nm` (`0x053700`). Downshift PID (`M+0x2504`) and 4->5 offgoing flare
    PID (`0x053706..0A`) are calibrated to zero.
  - Oncoming torque-cut feedback gain `M+0x1C60` is `0` across all 4 upshifts, so
    hydraulic ramps rely directly on stock torque cut to stay within the `+/-140.0 Nm`
    PID authority.
- **Engine torque cut (`0x0673D8..0x06A9E3`, 56 2D maps, CAN `0x177[4]` Q8 `raw/256`):**
  - Only **20 of 56 maps** actively command non-zero cut (4 Auto D/DS upshifts,
    4 Manual upshifts, 2 Stage-1 dual-release skip downshifts `4->1`/`4->2`, and
    10 Stage-2 sync-catch downshifts; 28 slots are unreachable by `0x0002D998`).
  - Auto vs Manual `2->3` asymmetry at VQ25HR peak torque (~260 Nm): `UP_AUTO 2->3`
    (`0x067C9C`) cuts **`205/256` (`80.1%`)** at `>= 4,400 RPM` vs `UP_MANUAL 2->3`
    (`0x0699A6`) cutting **`167/256` (`65.2%`)**. `4->5` peaks at `102/256` (`39.8%`)
    under NA VQ25HR torque (`154/256 = 60.2%` only `>= 315/350 Nm`).
  - Predictive pre-inertia torque-phase cut (`M+0x26D4`, `0x0002BD74`/`0x0002BEEC`)
    pre-ramps `0x177[4]` over `100 ms` in Manual non-AWD above `+10 degC` on `1->2`
    and `2->3` (`3->4` calibrated at `0x06A2E2..0x06A313` but gated OFF by
    `M+0x2336/3C`).
- **SynchroRev downshift rev-match (`CAN 0x174` status `3` + Word B `2.0 Nm/LSB`):**
  Enabled above `+10 degC` in Manual/Range and ASC/DS decel modes 6..8
  (`M+0x22EE = 0x01C0`). Late-ROM ceilings (`0x05F304..0x05F363`): `3->2`
  `86..310 Nm`, `4->2` `86..508 Nm`, `4->3` `70..200 Nm`, `5->3` `70..260 Nm`,
  `5->2` disabled (`0xFF`). `5->4` and `x->1` rev-match are disabled in stock.

## Stock Firmware Anomalies Found in Silicon

1. **Cube #4 (`0x06DE1C`) 8-vs-9 Mode Stride Mismatch:** Compiled with 8 modes
   (active `{0, 1, 3, 7}`), whereas `0x00039E50` indexes `0..8`, which would
   overflow Mode 8 into Manual Permit `0x06E45C`. Safely unreachable in stock
   (`M+0x1ECA..1EE5 = 0xFFFF/0xFF`).
2. **`M+0x1968`/`M+0x1A68` +2-Byte Off-by-One Column Index Bug:** All 4 readers
   (`0x0003CF04`, `0x00048E34`, `0x00049454`, `0x0004B4D8`) index one column past
   bin 7 (`> 250 Nm`) into the next row. Safely dormant because sole flag writer
   `0x00043C68` (`003FB3D7.b0`) is unlinked (`0` callers, `0` ROM pointers).
3. **Orphaned Data Artifacts:** 3,068-byte self-describing DDL2 SID `0x22` table
   (`0x0527BC..0x0533B7`, 0 code references and 16+ divergences from hand-inlined
   `0x000257BC`), orphaned 12-pt LP curve (`0x058530`), and spare predictive
   `4->5` TPT leaf (`0x06A332`).

## Primary Calibration Levers (CRC-16 Partition Scope)

| Lever | Address(es) | CRC Partition | Effect and Safety Constraint |
| --- | --- | --- | --- |
| WOT D/DS upshift points | `0x06A9E4`, `0x06AA07`, `0x06AA33`, `0x06AA62` + Pool 2 `0x06E484..0x06E54F` | `DAC14933` only | Raises/lowers automatic WOT shift RPM (stock 5518/6457/6638/6255 RPM). |
| Auto `2->3` torque-cut sync | `0x067C9C` (sync `205` -> `167` to match `0x0699A6`) | `DAC14933` only | Eliminates Auto/DS `2->3` shift bog while staying within factory-validated Manual HLR/C load. |
| Upshift ramp duration & fast-fill | `0x064A9C..0x064C43`, `0x061404..0x0616A3`, `0x06189C..0x061D9B` | `DAC14933` only | Tightens Auto shift firmness/speed toward Manual (`140 -> 100 ms` fill, shorter ramp ticks). |
| TCC Full & Flex lock-up curves | `0x06B7FB/E8`, `0x06BB57..BC02`, `0x06BF1E..41` + `0x06ED1C..FFEB` (4,816 B free) | `DAC14933` only | Tunes lock-up speeds or adds custom D-range G4 Full Lock-Up curve in 4,816 B `0xFF` headroom. |
| Manual downshift over-rev caps | `0x06B282/67/46/1F` (+ Hot `0x06B4FD/E2/C1/9A`) | `DAC14933` only | Adjusts M-mode downshift speed ceilings (keep below VQ25HR mechanical valvetrain limit). |
| Base/Shift LP & cavitation ceiling | `0x058F5C..0x059084`, `0x05876C..0x058F0C`, `0x058E34`, `0x053746/48` | `COBB0202` | Raises holding/shift pressure up to `1372.0 kPa`; guard `0x058E34` above `7,150 RPM`. |
| 3D shift phase matrices & `V+0x49` | `M+0x00C8..0x1967` (6 x 1,008 B), `0x054EC5` (`V1+0x49`) | `COBB0202` | Shortens phase durations; setting `V1+0x49 = 0x00` enables 100 Hz native CAN `0x25D`/`0x25E` live telemetry. |
| Final-drive / tire recalibration | `M+0x0000` (`0x054F34 = 3129`), `M+0x0004`, `0x05EE0A` (`771`) | `COBB0202` | Single-point kinematic + ASC rescaling for differential or tire-diameter changes. |
| SynchroRev & ASC MLP gates | `0x05F304..0x05F363`, `M+0x22EE` (`0x01C0`), `0x05F27A..0x05F2AD` | `COBB0202` | Tunes blip authority, enables Normal-D rev-match (bit 9), or adjusts braking/corner MLP gates. |
| Adaptive learning windows | `0x0590D0..0x05937F` | `COBB0202` | Rescale TPT/inertia target windows if hydraulic shift times are reduced significantly so adaptation does not undo edits. |
