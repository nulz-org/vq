# Exact JK04C TouCAN A/B and K-Line KWP2000 Protocols

## Scope

This specification documents all external communication protocols of the stock
Bosch GS19 MPC555 TCM ROM `31000-JK04C` (`JK04CRX2339`,
`rom-images/31000-JK04C/1JK04C-20261227-stock.bin`), cross-checked directly
against its paired JDM `NV36` ECM `23710-JK08A` (`7mfk`),
`defs/telemetry/nissan-stock-can.toml`, and CONSULT-III Plus A/T data.

## TouCAN A/B Vehicle CAN Bus (`500.0 kbps`)

### Controller Configuration and Mailbox Topology

Both `TouCAN_A` (`0x307080`) and `TouCAN_B` (`0x307480`) run at `500.0 kbps`
(`PRESDIV = 3`, 16 Tq, 81.25% sample point) with interrupts disabled
(`IMASK = 0`) and are polled every `10 ms` by `0x00020D3C` (RX) and
`0x00022A04` (TX). Calibration enable masks at `0x060310 = 0x003FFFFF` (22 RX
mailboxes `@0x011260..0x011417`, API `0x0A..0x1F`) and
`0x060314 = 0x000003FF` (10 TX mailboxes `@0x011418..0x0114DF`, API
`0x00..0x09`) allocate all 32 hardware mailboxes.

In active production Variant 1 (`JK04CRX2339`, `0x054E7C`), the TCM runs **5
Nissan TX frames** (`0x174`, `0x176`, `0x177`, `0x421`, `0x560`) and **12
Nissan RX frames** grouped into 5 timeout-failsafe groups
(`0x04F25C..0x04F33F`, `0x00022C60`; startup defaults `0x053486..0x0534E5`;
failsafe defaults `0x053850..0x0538AF`; timers clocked from `TPU3_B CH0`
`0x00304502` at `1.000 ms/tick`, e.g. `0x053828 = 200 ms`, `0x053829 = 20 ms`):
- **Group 0 (ECM):** `0x180`, `0x160`, `0x182`, `0x1F9`, `0x551`
- **Group 1 (VDC/ABS):** `0x245`, `0x354`, `0x2A0`
- **Group 2 (Combination Meter):** `0x2DE`, `0x280`
- **Group 3 (4WD/ATTESA E-TS):** `0x1A5`
- **Group 4 (BCM):** `0x35D`

### Nissan TX Frames (TCM -> Vehicle Bus)

| CAN ID | DLC | Period | Builder (`JK04C`) | Paired `7mfk` ECM RX | Key Payload Layout |
| --- | ---: | ---: | --- | --- | --- |
| `0x174` | 8 | 10 ms | `0x000224BC` | `MB[11]` (`0x000C47EA`) | `B0..B1[7:4]` Word A (`0xFFE` inactive); `B1[3:0]..B2` Word B rev-match torque ceiling (`0.5 Nm/LSB, -400.0 Nm`, `0x3FA4C2 * 4 + 800`, 2 Nm steps); `B3[7:4]` target gear / `B3[3:0]` current gear (`1..5`, `9=R`, `10=P/N`, `15=PNP fault`); `B4[7:5]` status (`0` off, `3` rev-match active); `B4[3:0]` alive counter; `B5[7:6]` drive load (`0`/`2`). |
| `0x176` | 7 | 10 ms | `0x000226A0` | `MB[12]` (`0x000C4A50`) | `B0..B1` `u16be` output speed (`1.0 RPM/LSB`, `0..10000`); `B2..B3` `u16be` turbine speed (`1.0 RPM/LSB`, `600 RPM` failsafe); `B4..B5 = 0x0000`; `B6[3:0]` alive counter. |
| `0x177` | 6 | 10 ms | `0x00022764` | `MB[10]` (`0x000C4ACE`) | `B0 = 0x00`; `B1` status flags (`b7,b5,b4,b2`); `B2[4,3]` flags + `B2[2:0]` gear phase (`0..7`); `B3[7:5]` flags + `B3[3:0]` stall/drivetrain state; `B4` torque reduction (`raw / 256`); `B5[7] = 0`; `B5[6:3]` shift code (`0x3FBB03`). |
| `0x421` | 2 | 60 ms / on-change | `0x00022864` | None (Meter only) | `B0[7:3]` 5-bit selector (`0=TRANS, 1=P, 2=R, 3=N, 4=D, 5=DS, 8=1/L..11=4, 16=M1..20=M5`); `B0[2]` `AT CHECK` lamp; `B0[1]` `ATF WARN` lamp (disabled by `0x0545B0..51 = 0xFF,0xFF`); `B0[0]` `O/D OFF` lamp (from `0x2DE B1[5]`); `B1 = 0x00`. |
| `0x560` | 3 | 100 ms (1 s dwell) | `0x000229A4` | `MB[9]` (`0x000C4DF0 -> 0x000C4150`) | `B0` ATF temp (`raw - 40 degC`); `B1` 12-tag mux (`0x10..0x15` CALID `"RX2339"`, `0x16..0x17` CVN, `0x40..0x43` OBD MIL bytes from `0x0003AE60`); `B2` mux data. |

### Nissan RX Frames (Vehicle Bus -> TCM)

| CAN ID | Group | Decoder (`JK04C`) | Consumed Bytes and Signals |
| --- | --- | --- | --- |
| `0x180` | ECM | `0x000230FC` | `B0..B1` engine RPM (`0.125 RPM/LSB`, quantized to `3.125 RPM` via `/25` then `*25>>3`); `B2..B3[7:4]` actual engine torque (`0.5 Nm/LSB, -400.0 Nm`, `0xFFF` invalid); `B7[7:5]` torque control status. |
| `0x160` | ECM | `0x0002328C` | `B1[3:0]..B2` parallel driver torque (`0.5 Nm/LSB, -400.0 Nm`); `B3..B4[7:6]` primary 10-bit APP -> `0x3FBA80` (`0..255`); `B4[5]` WOT (`W/O THL POS`); `B4[4]` APP fault; `B4[3]` closed throttle (`CLSD THL POS`); `B5..B6[7:6]` inverted redundant APP (`P1705`); `B6[4]` torque-cut enable; `B4[1:0]`, `B6[3:0]` status codes. |
| `0x182` | ECM | `0x00023768` + direct shadow read | `B1[7]` engine running; `B4` throttle monitor (`0..255`, DID `0x110A`); `B5[4]` downshift/TCC inhibit; **`B6[5]` (`0x003FA58E & 0x20`)** read directly by `0x0003DC04`/`0x0003DC78`/`0x0003DD10` (transmitted by `7mfk:0x000C5558` when `*(s8*)0xFFFF2465 < 0`) to gate garage-shift `N->D`/`N->R` cold fast-idle engagement (`0x3FB58F[0]`). |
| `0x1F9` | ECM | `0x0002374C` | `B0[3]` ECM status bit (`0x3FB4BF[1]`). |
| `0x551` | ECM | `0x000230FC` | `B3[7]` inverted -> ECM running CAN diag enable (`0x3FB42B[4]`). |
| `0x2DE` | Meter | `0x00023564` | `B0[0]` manual mode, `B0[1]` non-manual, `B0[2..3]` lever up/down, `B0[4..5]` paddle up/down; `B1[2]` `POWERSHIFT SW` (`0x3FBBD9[2]`); `B1[5]` `OD CONT SW` (`0x3FBBD9[5] -> 0x421 B0[0]`); `B1[6]` `1 POSITION SW`. |
| `0x280` | Meter | `0x000236A8` | `B4..B5` `u16be` ABS vehicle speed (`0.01 km/h/LSB` -> `0x3FBAB2` `1.0 km/h/LSB`, DID `0x1102`). |
| `0x245` | VDC/ABS | `0x00023618` | `B3[4:3]` TCS gear-keep (`!= 3`), `B3[1]` & `B5[6]` VDC/TCS active, `B5[2]` TCS signal 2, `B5[1]` TCS signal 1. |
| `0x354` | VDC/ABS | `0x00023618` | `B6[6]` (`0x40`) ABS active signal (`0x3FB427[6]`; TCM brake switch is NOT on `0x354`). |
| `0x2A0` | VDC/ABS | `0x000236A8` | `B1..B2` lateral G (`s16 = u16be - 0x7FFF`, ~`-0.005 g/LSB`, also shadows `0x003FA610` replacing `0x6F2`). |
| `0x35D` | BCM | `0x00023564` | `B4[5:4]` (`(val & 3) != 0`) BCM brake switch (`0x3FB3BB[2]`, feeds DID `0x1304` and `SID 0x14` L11/12). |
| `0x1A5` | 4WD | `0x000237E8` | `B3[5:4]` (`== 3`) ATTESA E-TS snow-lock mode (`0x3FB527[0]`). |

### Stock CAN Telemetry Mapping (`defs/telemetry/nissan-stock-can.toml`)

`defs/telemetry/nissan-stock-can.toml` mirrors the verified `JK04C` and `JK08A`
wire contract across all 22 stock CAN IDs:

1. **`0x421` `B0` selector and lamps:** `B0[7:3]` decodes the 5-bit selector
   enum (`0=TRANSITION`, `1=P`, `2=R`, `3=N`, `4=D`, `5=DS`, `8=1/L..11=4`,
   `16=M1..20=M5`), while `B0[2]` (`at_check_lamp`), `B0[1]`
   (`atf_warn_lamp`), and `B0[0]` (`od_off_lamp`) decode independently so
   indicator bits do not shift selector values.
2. **12-bit torque words (`0x160`, `0x174`, `0x180`):** All six ECM/TCM 12-bit
   torque words scale at `0.5 Nm/LSB, offset -400.0 Nm` with `0xFFF` (`4095`)
   invalid handling; `0xFFE` (`4094`) is inactive only on `tcm_word_a`
   (`0x174` Word A) and is the `1647.0 Nm` upper clamp on the other five words.
3. **Brake, gear state, and auxiliary frames:** `brake_switch` stays on
   `0x354 B6[4]` (VDC brake switch) alongside `abs_active` (`0x354 B6[6]`) and
   `bcm_brake_switch` (`0x35D B4[5:4] != 0`, the input consumed by `JK04C`);
   `tcm_gear`/`tcm_target_gear` (`valid_range = [1, 7]`) remain numeric
   alongside full `tcm_gear_state`/`tcm_target_gear_state` enums (`1..7`,
   `9=R`, `10=P/N`, `15=PNP_FAULT`); `0x560` (ATF temp + 12-tag CALID/CVN/MIL
   mux), `0x160 B3..B6` (dual 10-bit APP, WOT, APP fault, closed throttle,
   torque-cut enable, status codes), `0x180 B7[7:5]`, `0x182 B1/B5/B6`,
   `0x2DE`, `0x245`, `0x1F9`, `0x1A5`, `0x174`/`0x176` `RPM` units, alive
   counters, and drive load, plus `0x2A0` `0x7FFF` zero-point offsets are
   defined and bundled in `defs/telemetry/vq-telemetry-def.json`.

### Coexistence With `0x6F0..0x6F9` CAN Telemetry v3 (`0x6F2` Proof)

`0x6F0..0x6F9` custom CAN telemetry v3 has **zero interference and zero DTC side
effects** on `JK04C`:
- TouCAN B hardware MB4 (`RX[11] @0x01133C`, API `0x15`) accepts STDID `0x6F2`
  into `0x003F9A68` / `0x003F9AEC`.
- In `0x00020D3C`, API `0x15` is read through wrapper `0x000221A4`, which under
  Variant 1 (`DAT_003FB553 == 0x01`) copies Nissan `0x2A0` shadow `0x003FA610`
  without calling `0x000209D0(0x15)`.
- Neither `0x00022C60` nor the 12-frame timeout table `0x04F18C` monitors API
  `0x15`, and zero application functions read `0x003F9A68` or `0x003F9AEC`.

### Bosch Engineering and EOL CAN Frames (`0x25A..0x25F`)

- **`V1+0x49` TX mute mask (`0x054EC5 = 0x03`, `0x00021334`):** Bit 0 mutes
  `0x25D`, bit 1 mutes `0x25E`, bits 2..3 decimate by `50x` (`10 ms -> 500 ms`).
  Clearing `0x054EC5 = 0x00` enables continuous 100 Hz engineering telemetry.
- **Hidden `0x25F` live-telemetry trigger (`0x00021334`):** Three full
  `R (0x8C) -> P/N (0x84)` selector cycles within `5.00 s` (`0x003FA680 <= 500`)
  latch `0x003FA682 = 1`, enabling 100 Hz `0x25F` TX (`B6..B7 = s16le(0x3FB9DA)`
  TCC pressure at **`0.1 kPa/LSB`**) and extended `0x25E` (`turbine torque 4 Nm/LSB`,
  `shift_phase`, actual & target Q10 gear ratios).
- **Safety warning (`0x25A` & `0x25B`):** `0x00020D3C` polls EOL RX `0x25A`/`0x25B`/`0x25C`
  directly in Variant 1 with **zero authentication or speed interlock**.
  `0x25B B7[4] = 1` overrides all 6 target solenoid pressures (`10 kPa/LSB` in
  `0x0003F35C`); setting **both `B7[4] = 1` and `B7[7] = 1` (`0x90`)** directly
  overrides raw solenoid currents (`5 mA/LSB` in `0x00029474`); `B7[4] = 1` with
  rising edge on `B7[5]` commits/resets NVRAM blocks via `0x00023F24` indexed by
  `0x25A B0`. Never transmit `0x25A` or `0x25B` on a running vehicle.

## K-Line ISO 14230 / KWP2000 Diagnostics

### Transport and Service Dispatchers

Physical addressing: TCM = `0x18`, tester = `0xF1`, Fast-Init (`25 ms` low /
`25 ms` high), default `10,416.7 bps` (`SC1BR = 0x60`), **29 Application SIDs**
(`0x014570`) and **15 Bootloader SIDs** (`0x00F7E4`). No `SID 0x30` Active Tests
are implemented.

High-speed K-Line data logging mechanisms:
1. **`SID 0x2C` + `SID 0x21 0xF0`** (`0x0001EBD8` / `0x0001E884`): Bosch dynamic
   LID supporting up to 20 memory slices in Flash (`0x000000..0x06FFFF`) and
   SRAM (`0x003F9800..0x003FFFFF`), request/response per poll.
2. **`SID 0xAC` + `SID 0x21 0x81..0x83`** (`0x00025DC4` / `0x000267D4`): Nissan
   DDL2 dynamic monitor list (up to 255 entries, up to 62 data bytes/frame,
   mode `0x04` single or `0x06` continuous unsolicited stream). Type `0x83`
   bypasses `0x000147E8` range checking and reads any 32-bit address including
   MPC555 MMIO registers.
3. **`SID 0xA4`** (`0x00026550`): Direct single-byte read (mode `0x04`/`0x06`),
   also bypassing `0x000147E8`.
4. **`SID 0x23` / `SID 0x3D`** (`0x000104C0` / `0x0001EA90`): Direct block
   read (all 448 KiB flash + 26 KiB SRAM, unauthenticated) and unauthenticated
   SRAM write (`0x003F9800..0x003FFFFF`).

### `SID 0x22` DIDs (104), `SID 0x21` LIDs (18), and Silicon vs CONSULT Discrepancies

Runtime packer `0x000257BC` / `0x00025CD4` serves **104 DIDs** (`8` support
bitmaps + `96` data DIDs across `0x11xx..0x15xx`, ingested natively into
`kb/did/`). An orphaned 3,068-byte DDL2 descriptor table at `0x0527BC..0x0533B7`
has zero code references and diverges from live `0x000257BC` on 16+ entries.

Verified firmware/CONSULT-III Plus discrepancies in live `0x000257BC`:
- **`DID 0x1124` (`TRGT GR RATIO`, `0x003FA6C0`):** Core target ratio is Q10
  (`ratio * 1024`), so `(core * 50) >> 8` emits `ratio * 200` (`0.005/LSB`,
  wrapping `u8` above `1.275`), while CONSULT EV 107/512 divide by `64`
  (3.125x display error).
- **`DID 0x1305` (`0x003FA781`):** Silicon packs `b7 = ABS` (masked off by ROM
  mask `0x3F`), `b6 = ACC_OD_CUT` (masked off), `b5 = ACC_SIG`,
  `b4 = TCS_GRP_KEEP`, `b3 = TCS_SIG2`, `b2 = TCS_SIG1`, `b1 = W/O_THL_POS`,
  `b0 = CLSD_THL_POS` – shifted 2 bits left relative to CONSULT EV 107/512.
- **`DID 0x1308` (`0x003FA784`):** ROM mask `0x0524E0 = 0xE2` advertises bit 7
  (`F-SAFE IND/L`), but `0x000257BC` masks with `0x62`, forcing bit 7 to `0`.
- **`DID 0x1323` & `0x1324` (`0x003FA79F..A0`):** Pack the 2-bit OBD gear-ratio
  monitor states for 1st..5th gears (`P0731..P0735`, `0x003FBBF5..F9` from `0x0003A63C`).
- **Signed-vs-unsigned CONSULT EV 512 caveat:** Live firmware emits signed `s8`
  on `0x1108`/`0x140A` (TC slip) and `0x1125..0x1127` (torques), and signed `s16`
  on `0x1235..0x123A` (pressure trims); EV 512 formulas omit sign extension.

All **18 `SID 0x21` LIDs** (`0x00`, `0x20`, `0x30` variant key, `0x31..0x38`
NVM adaptation & 35-byte fault snapshot rings, `0x40`, `0x60`, `0x80`,
`0x81..0x83` DDL2 dynamic list, `0xF0` Bosch dynamic LID) are verified against
ROM descriptors.

### DTCs (39 ROM + 6 Internal/CAN-Only) and `SID 0x14` Hidden Work Supports

- **39 ROM DTCs (`0x051D9C`, ingested natively into `kb/dtc/`):** 27 actively
  monitored (including **`P0615`** starter relay, unconditionally active via
  inhibitor LUT `0x0546EF`), 1 calibration-disabled (`P1825`, disabled by
  `0x05383A = 0x00`), 5 empty-expression entries (`P1701..P1704`, `P1709`), and
  6 detector-less table entries (`P1812`, `P1841..P1846`).
- **6 internal / CAN-only faults:** `P1754/59/64/69` secondary solenoid flags,
  `P0711` (CAN `0x560` mux `0x42` b0 only, 10 min @ `+180 degC`), and
  `4GR/5GR_FUNC` (`0x003FC034[2:1]`).
- **Hidden `SID 0x14` Work Supports (`0x00026200`):**
  - `SID 0x14` takes no level selector byte in its request payload and performs
    no RPM or VSS check inside `0x00026200` (diagnostic tools must enforce
    KOEO, `0 RPM`, and `0 VSS`). Level selection is evaluated purely from live
    selector, throttle, and brake state:
    - **REVERSE (`0x003FBA8E == 0x8C`, NOT Park `0x84`)** with **accelerator
      pedal depressed (`0x003FB3BB` bit 5 `W/O_THL_POS == 1` or bit 4
      `CLSD_THL_POS == 0`, partial or WOT)**:
      - **`BRAKE_SW == 0` (`0x003FB3BB` bit 2 from `0x35D B4[5:4]`) ->
        Level 11 (`0x0B`, Adaptation/History Reset):** clears 13 NVM block
        entries (`0x0E`, `0x0B`, `0x21`, `0x0F`, `0x10`, `0x11`, `0x13`,
        `0x15..0x19`, `0x23`), preserving valve-body trims `BLK 0x00..0x06`
        and adaptation `BLK 0x0C`.
      - **`BRAKE_SW == 1` -> Level 12 (`0x0C`, Full Factory Init):** clears
        all 14 NVM block entries (`0x051A1C`, including 135-byte adaptation
        `BLK 0x0C` at `0x04FD68` across 15 fields), preserving valve-body
        trims `BLK 0x00..0x06`.
    - **All other states (including P/N/D or closed throttle in R) ->
      Level 2 (`0x02`, DTC Clear):** clears only DTC NVM blocks `0x0E` and
      `0x0B`.
  - Every `SID 0x14` invocation also clears the 66 RAM descriptors
    (`0x051A3C`) and 4 bitmask words (`0x051D60`).
