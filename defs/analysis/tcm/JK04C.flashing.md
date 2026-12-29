# Exact JK04C Flashing, Security Access, Checksums, and Recovery

## Scope

This specification documents all firmware write, security access, checksum,
live-memory, and recovery mechanisms present in the Bosch GS19 Motorola/Freescale
MPC555 transmission control module (TCM) ROM `31000-JK04C` registered in
`../../../rom-images/roms.csv` (`rom-images/31000-JK04C/1JK04C-20261227-stock.bin`,
458,752 bytes = `0x70000`, SHA-256
`cabd1d057fb8499b6d5b4796431db7b7f27e7de49be0171851501c48228a9304`, MD5
`e5a43d590e4732ba5aa9528c6854e92b`).

All addresses, bitmasks, algorithms, test vectors, and checksum ranges are
verified directly from the stock ROM bytes and PowerPC 32-bit big-endian
disassembly.

## Hardware and Clock Basis

- **MCU:** Motorola/Freescale `MPC555` (32-bit big-endian PowerPC, 448 KiB
  internal CMF flash `0x000000..0x06FFFF`, 26 KiB internal SRAM
  `0x003F9800..0x003FFFFF`, zero internal CALRAM overlay).
- **Clocks (`0x00006A3C`, `0x0000EBBC`):** `20.000 MHz` XTAL, `PLPRCR = 0x0072D004`
  (`MF = 7` -> `*8`, `DIVF = 4` -> `/5`) -> `f_sys = 32.000 MHz`; `SCCR = 0x4221D300`
  (`TBS = 1`) -> `f_TB = 2.000 MHz` (`0.5 us/tick`); QSMCM SCI1 base clock
  `f_sys / 32 = 1,000,000 Hz`.
- **Reprogramming transport:** Strictly **K-Line** (`QSMCM SCI1` at `0x305000`,
  TCM connector pin 4 -> OBD-II DLC3 pin 7, ISO 14230 / KWP2000 physical
  addressing: TCM = `0x18`, tester = `0xF1`, Fast-Init `25 ms` low / `25 ms`
  high). Bootloader `0x000000..0x00FFFF` contains zero TouCAN (`0x307000..0x3077FF`)
  references; CAN reprogramming is not implemented.

## Flash Partition Layout and Integrity Checks

### Partition Map and CMF Block Geometry

The MPC555 internal flash consists of two arrays: CMF-A (`0x2FC800`, 8 x 32 KiB
blocks = 256 KiB, `0x000000..0x03FFFF`) and CMF-B (`0x2FC840`, 6 x 32 KiB
blocks = 192 KiB, `0x040000..0x06FFFF`).

| Global Blk | Array | Local Blk | Address Range | Mask Bit | 32-Bit Mask | Resident Partition(s) | KWP `31 02` Protected |
| ---: | --- | ---: | --- | ---: | --- | --- | --- |
| 0 | CMF-A | 0 | `0x000000..0x007FFF` | 31 | `0x80000000` | `BB020209` (lower 32 KiB) | Yes (`start < 0x10000` -> NRC `0x33`) |
| 1 | CMF-A | 1 | `0x008000..0x00FFFF` | 30 | `0x40000000` | `BB020209` (upper 32 KiB) | Yes (`start < 0x10000` -> NRC `0x33`) |
| 2 | CMF-A | 2 | `0x010000..0x017FFF` | 29 | `0x20000000` | `CBBB0202` + start of `COBB0202` | No (coupled erase unit) |
| 3 | CMF-A | 3 | `0x018000..0x01FFFF` | 28 | `0x10000000` | `COBB0202` | No |
| 4 | CMF-A | 4 | `0x020000..0x027FFF` | 27 | `0x08000000` | `COBB0202` | No |
| 5 | CMF-A | 5 | `0x028000..0x02FFFF` | 26 | `0x04000000` | `COBB0202` | No |
| 6 | CMF-A | 6 | `0x030000..0x037FFF` | 25 | `0x02000000` | `COBB0202` | No |
| 7 | CMF-A | 7 | `0x038000..0x03FFFF` | 24 | `0x01000000` | `COBB0202` | No |
| 8 | CMF-B | 0 | `0x040000..0x047FFF` | 23 | `0x00800000` | `COBB0202` | No |
| 9 | CMF-B | 1 | `0x048000..0x04FFFF` | 22 | `0x00400000` | `COBB0202` | No |
| 10 | CMF-B | 2 | `0x050000..0x057FFF` | 21 | `0x00200000` | `COBB0202` | No |
| 11 | CMF-B | 3 | `0x058000..0x05FFFF` | 20 | `0x00100000` | `COBB0202` + `0x05FF80..FFFF` sentinels | No |
| 12 | CMF-B | 4 | `0x060000..0x067FFF` | 19 | `0x00080000` | `DAC14933` (lower 32 KiB, incl. sentinels) | No (independent) |
| 13 | CMF-B | 5 | `0x068000..0x06FFFF` | 18 | `0x00040000` | `DAC14933` (upper 32 KiB) | No (independent) |

### CRC-16/XMODEM Descriptors, Block CRCs, and 64-Byte Commit Sentinels

Both lookup tables in ROM (`0x00FDE4..0x00FFE3` in bootloader `0x0000A2AC`, and
`0x0105C8..0x0107C7` in `CBBB` `0x000101AC`, 256 x `u16` BE) implement standard
**CRC-16/XMODEM** (`poly = 0x1021`, `init = 0x0000`, MSB-first, no reflection,
`xorout = 0x0000`).

Each partition has a 16-byte start descriptor and a 16-byte end descriptor with
format `[8B ASCII tag][4B peer address][2B 0xFFFF][2B CRC-16 over bytes +0..+13]`:

| Descriptor | Address | Tag | Peer Ptr | Stored CRC (`+0x0E`) | Boot Checked By |
| --- | --- | --- | --- | ---: | --- |
| `BB_start` | `0x000108` | `BB020209` | `0x00FFEC` | `0x23F0` | Not checked at boot |
| `BB_end` | `0x00FFEC` | `BB020209` | `0x000108` | `0x6216` | Not checked at boot |
| `CBBB_start` | `0x010080` | `CBBB0202` | `0x0107C8` | `0xC0AF` | `0x0000A364` (`0x0000A2AC`) |
| `CBBB_end` | `0x0107C8` | `CBBB0202` | `0x010080` | `0x258E` | `0x0000A364` (dereferences `*(u32*)0x010088`) |
| `COBB_start` | `0x0107DC` | `COBB0202` | `0x05FF6C` | `0x79EF` | `0x00010258` (`0x000101AC`) |
| `COBB_end` | `0x05FF6C` | `COBB0202` | `0x0107DC` | `0x1498` | `0x00010258` (hardcoded `0x05FF6C`) |
| `DAC_start` | `0x060080` | `DAC14933` | `0x06FFEC` | `0x41D7` | `0x00010258` (`0x000101AC`) |
| `DAC_end` | `0x06FFEC` | `DAC14933` | `0x060080` | `0xE47E` | `0x00010258` (hardcoded `0x06FFEC`) |

Full-block CRC-16/XMODEM words reside at end descriptor `+0x10`:

| Block | Covered Range (Half-Open) | Length (B) | CRC Address | Tail 4 Bytes | Stock CRC-16 | Boot / Runtime Checked |
| --- | --- | ---: | --- | --- | ---: | --- |
| `BB020209` | `[0x000000..0x00FFFC)` | 65,532 | `0x00FFFC` | `D8 FA 00 00` | `0xD8FA` | No / No |
| `CBBB0202` | `[0x010080..0x0107D8)` | 1,880 | `0x0107D8` | `C1 06 FF FF` | `0xC106` | No / Masked off (`0x0602D4 = 0x0C`) |
| `COBB0202` | `[0x0107DC..0x05FF7C)` | 325,536 | `0x05FF7C` | `85 E6 FF FF` | `0x85E6` | No / Background `0x0001ADD4` (`0x003FA1F6` unconsumed) |
| `DAC14933` | `[0x060080..0x06FFFC)` | 65,404 | `0x06FFFC` | `AA 62 FF FF` | `0xAA62` | No / Background `0x0001ADD4` (`0x003FA1F6` unconsumed) |

Boot handoff (`0x0000A364`, `0x00010258`) does not read `0x00FFFC`, `0x0107D8`,
`0x05FF7C`, or `0x06FFFC`. At runtime, background task `tcm_rom_bg_crc16_check`
(`0x0001ADD4` -> `0x0001E800`, descriptor table `0x00011224`, enabled for
`COBB0202` and `DAC14933` by `*(u8*)0x0602D4 = 0x0C`) verifies `0x05FF7C` and
`0x06FFFC` and records mismatch bits in `tcm_rom_crc_status` (`0x003FA1F6`),
whose sole getter `0x000207A4` has zero callers. Updating `0x06FFFC` (and
`0x05FF7C` when modifying `COBB0202`) keeps both the runtime background CRC
status and offline tooling / CONSULT package checks consistent.

Six 64-byte commit sentinel pages gate boot handoff (`0x0000A364 -> 0x0000A20C`
for `CBBB`; `0x00010258 -> 0x00010114` for `COBB` and `DAC`):

- `CBBB`: `0x010000..0x01003F = 0x00 * 64` and `0x010040..0x01007F = 0xFF * 64`
- `COBB`: `0x05FF80..0x05FFBF = 0x00 * 64` and `0x05FFC0..0x05FFFF = 0xFF * 64`
- `DAC`: `0x060000..0x06003F = 0x00 * 64` and `0x060040..0x06007F = 0xFF * 64`

If any `CBBB` check fails in `0x0000A364`, or any `COBB`/`DAC` tag, descriptor
CRC, or sentinel check fails in `0x00010258`, boot immediately falls into the
resident KWP2000 bootloader (`0x00000118 -> 0x0000A110 -> 0x00009DFC`).

### `SID 0x31 0x01` / `0x33 0x01` 16-Bit Byte Sum (`0x00004284`)

The bootloader checksum verification routine (`0x00004284`, background worker
`0x000042B0`, 128 bytes/tick over inclusive `[start..end]`) computes an unsigned
16-bit byte sum:

```python
sum16 = sum(rom[start : end + 1]) & 0xFFFF
```

Verified stock reference values on `1JK04C-20261227-stock.bin`:

| Region | Inclusive Span | Length (B) | Verified `sum16` |
| --- | --- | ---: | ---: |
| `BB020209` body | `0x000000..0x00FFFB` | 65,532 | `0x51CE` |
| `CBBB0202` body | `0x010080..0x0107D7` | 1,880 | `0x6F71` |
| `CBBB0202` + tail CRC | `0x010080..0x0107DB` | 1,884 | `0x7236` |
| `COBB0202` body | `0x0107DC..0x05FF7B` | 325,536 | `0x6058` |
| `COBB0202` + tail CRC | `0x0107DC..0x05FF7F` | 325,540 | `0x63C1` |
| `DAC14933` CRC range | `0x060080..0x06FFFB` | 65,404 | `0x776F` |
| `DAC14933` payload | `0x060080..0x06FFFF` | 65,408 | `0x7A79` |
| `DAC14933` full 64 KiB | `0x060000..0x06FFFF` | 65,536 | `0xBA39` |
| All non-BL flash | `0x010000..0x06FFFF` | 393,216 | `0x0FB0` |

## Security Access (`SID 0x27`) Algorithms

### Bootloader Security Levels and Access Masks

`0x000001E0` tracks the active bootloader security bitmask in `DAT_003F9800`
(`0x01` locked, `0x02` Level 1 `27 09/0A`, `0x04` Level 2 `27 01/02`), and
`0x000001FC(mask)` checks `(DAT_003F9800 & mask) != 0`.

| Service | Handler | Mask Checked | Unlocked By |
| --- | --- | ---: | --- |
| `31 02` (Erase Flash) | `0x0000268C` | `0x06` | `27 09/0A` or `27 01/02` |
| `33 02` (Poll Erase) | `0x000027A4` | `0x06` | `27 09/0A` or `27 01/02` |
| `34` (RequestDownload) | `0x000028C4` | `0x06` | `27 09/0A` or `27 01/02` |
| `36` (TransferData) | `0x00002A04` | `0x06` | `27 09/0A` or `27 01/02` |
| `37` (RequestTransferExit) | `0x00002B6C` | `0x06` | `27 09/0A` or `27 01/02` |
| `31 01` (Sum16 Verify Start) | `0x000024F4` | `0x07` (`0x00F6CC`) | None (works while locked) |
| `33 01` (Sum16 Verify Poll) | `0x000025E4` | None | None (works while locked) |

Either Level 1 (`27 09/0A`) or Level 2 (`27 01/02`) unlocks full flash erase and
programming.

Lockout policy (`0x0000329C`, `0x00F644`):
- 1st wrong key: NRC `0x35`, no delay.
- 2nd..9th wrong key: `10.0 s` lockout (`20,000,000` TB ticks @ 2 MHz -> NRC `0x37`).
- 10th wrong key: hard-locked until reset (NRC `0x36`).
- `DAT_003F98CB` (`fail_cnt`) is cleared only during bootloader init (`0x00003264`),
  not on a successful unlock. Requesting a seed when already unlocked returns
  `67 <subfn> 00 00`. PRNG (`0x00004470`) rejects `0x00000000`, `0xFFFFFFFF`,
  and repeated seeds.

### Algorithm Specifications and Verified Test Vectors

1. **Bootloader Level 1 (`SID 0x27 0x09 / 0x0A`, `0x000044F8` / `0x00004524`):**
   - ROM table `0x00F774..0x00F779`: `04 23 42 14 50 91` (`key_len = 4`,
     `base_shifts = 0x23` = 35, `poly = 0x42145091`).
   - Runs `min(0xFF, 35 + extra)` (`extra = 0` for `27 09`, or `req[2]` for
     `27 09 <extra>`) MSB-first 32-bit Galois left shifts XORing `0x42145091`
     when bit 31 is set. Positive response: `67 0A 34`.
2. **Bootloader Level 2 (`SID 0x27 0x01 / 0x02`, `0x00004604` / `0x000046E8` -> `0x00004664`):**
   - ROM table `0x00A57C..0x00A5CB` (copied to SRAM `0x003F9CE8..0x003F9D37`):
     - 4-bit polynomial index bit positions (`0x00A57C`): `[0, 1, 2, 9]` (packed MSB-first).
     - 7-bit shift count bit positions (`0x00A581`): `[0, 15, 9, 1, 11, 2, 5]`;
       `shifts = (extracted + 0x1F) & 0xFF` (`31..158` shifts).
     - 16 x `u32` BE polynomials (`0x00A58C..0x00A5CB`):
       `0x14FA3579`, `0x27CD3964`, `0x1777FE32`, `0x9931AF12`,
       `0x75DB3A49`, `0x19294CAA`, `0xFF18CD76`, `0x0788236D`,
       `0x5A6F7CBB`, `0x7A992254`, `0xADFD5414`, `0x343CFBCB`,
       `0xC2F51639`, `0x6A6D5813`, `0x3729FF68`, `0x22A2C751`.
   - Runs `shifts` MSB-first 32-bit left shifts XORing `POLYS[idx]` when bit 31
     is set. Positive response: `67 02 34`.
3. **Application Diagnostic Level (`SID 0x27 0x81 / 0x82`, `0x00026B74` -> `0x00026A40`):**
   - Hardcoded static seed `20 01 08 09` (`0x20010809`) gated on
     `DAT_003FBA8E == 0x84`.
   - Constants at `0x053470..0x053471` (`c0 = 0x18`, `c1 = 0xFC`) ->
     `d0 = (c0 + c1) & 0xFF = 0x14`, `d1 = (c0 - c1) & 0xFF = 0x1C`:
     `k0 = (ror8(~b0, 3) + 0x14) & 0xFF`, `k1 = (rol8(~b1, 3) + 0x1C) & 0xFF`,
     `k2 = (ror8(~b2, 3) + 0x14) & 0xFF`, `k3 = (rol8(~b3, 3) + 0x1C) & 0xFF`.
   - Key for static seed `0x20010809`: **`0x0F1312D3`**. Positive response:
     `67 82`; sets `DAT_003FB035 = 2` (gates only Application `SID 0x34`
     `0x00024FDC` diagnostic RAM download, not flash programming).

| Seed (`u32` BE) | `27 09/0A` (`extra=0`) | `27 09/0A` (`extra=1`) | `27 01/02` (`idx`, `shifts`) | `27 01/02` Key | App `27 81/82` Key |
| --- | --- | --- | --- | --- | --- |
| `0x00000000` | `0x00000000` | `0x00000000` | `0, 31` | `0x00000000` | `0x131B131B` |
| `0xFFFFFFFF` | `0xCF1F9CBC` | `0xDC2B69E9` | `15, 158` | `0xA00197D2` | `0x141C141C` |
| `0x12345678` | `0xA26BD46E` | `0x06C3F84D` | `1, 48` | `0xD649802C` | `0xD17A4958` |
| `0xA55A1234` | `0x361FF897` | `0x6C3FF12E` | `3, 50` | `0xC970A3D8` | `0x5F49D17A` |
| `0x20010809` | `0xB289A78C` | `0x27071F89` | `8, 99` | `0x30367553` | `0x0F1312D3` |
| `0x00000001` | `0x948A25AA` | `0x6B001BC5` | `8, 95` | `0x2ED118BF` | `0x131B1313` |
| `0xDEADBEEF` | `0x47A3F921` | `0x8F47F242` | `15, 158` | `0xF1C068C9` | `0x38AE3C9C` |
| `0x80000000` | `0xE2D54037` | `0x87BED0FF` | `0, 31` | `0xDA313EFC` | `0x031B131B` |

## K-Line Resident Bootloader Reprogramming Protocol

### Session Entry (`SID 0x10 0x85`), Thermal Cutoffs, and Preconditions

- **Application handoff (`0x0001FF28 -> 0x00016CF4 -> 0x000195A4 -> 0x00016D1C -> 0x000100E8 -> 0x00000118 -> 0x0000A110`):**
  - Application `SID 0x10 0x85` enforces **zero vehicle operational interlocks**
    (no VBAT, RPM, VSS, selector, temperature, or `SID 0x27` checks). It
    immediately replies `50 85`, sets warm-shutdown marker
    `DAT_003FF922 = 0xF0AC`, waits only for QSPI ASIC busy flags
    `DAT_003FA17B == 0` and `DAT_003FA17D == 0`, clears `DMBR`, disables
    external interrupts (`EID`), and branches into bootloader `0x00000118`.
  - Any flasher tool must independently verify engine OFF, selector in P/N,
    and stable battery supply before sending `10 85`.
- **Bootloader AN50 PCB/ATF thermal cutoffs (`0x00006FDC` -> QADC64-B AN50, AD22100 curve `mV = raw * 5000 / 1023`, `T_C = (mV - 1375) * 10 / 225`):**
  - `raw >= 0x028A` (`650` = `3176.9 mV` ~= **`+80.1 degC`**): `0x00003AD8`
    rejects `10 84` / `10 85` with NRC `0x22`.
  - `raw >= 0x039F` (`927` = `4530.8 mV` ~= **`+140.3 degC`**): `0x00009DFC`
    invokes QSPI watchdog reset `0x00006F44`.
- **Programming voltage check:** SRAM flash driver `0x0000E0D8` verifies
  `CMFCTL & 0x20` (`VPP` present) before applying high-voltage erase/program
  pulses (returns error `0x87` -> NRC `0xFD`/`0xFE` if absent).

### Baud-Rate Selection (`0x000039A8`, `0x00001FD0`, `0x00000D08`)

`0x00001FD0` computes `SC1BR = ((baud >> 1) + 1_000_000) // baud` (actual baud
`1_000_000 // SC1BR`) and `0x00000CD4` enforces a strict **`+/-1.9%`** tolerance
(`u16 @0x00F97C = 19 / 1000`), returning NRC `0x31` on mismatch:

| Request | Decoded Req bps | `SC1BR` | Actual bps | Error | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| Default Fast-Init | 10,400 | 96 | 10,416 | `+0.15%` | Accepted |
| `10 85 01` | 9,600 | 104 | 9,615 | `+0.16%` | Accepted |
| `10 85 02` | 19,200 | 52 | 19,230 | `+0.16%` | Accepted |
| `10 85 03` | 38,400 | 26 | 38,461 | `+0.16%` | Accepted (standard high-speed) |
| `10 85 04` | 57,600 | 17 | 58,823 | `+2.12%` | Rejected (NRC `0x31`) |
| `10 85 05` | 115,200 | 9 | 111,111 | `-3.55%` | Rejected (NRC `0x31`) |
| `10 85 06 00 F4 24` | 62,500 | 16 | 62,500 | `0.00%` | Accepted |
| `10 85 06 01 86 A0` | 100,000 | 10 | 100,000 | `0.00%` | Accepted |
| `10 85 7F` | 100,800 | 10 | 100,000 | `-0.79%` | Accepted |
| `10 85 06 01 E8 48` | 125,000 | 8 | 125,000 | `0.00%` | Accepted |
| `10 85 87` | 124,800 | 8 | 125,000 | `+0.16%` | Accepted |

### SRAM Flash Driver and Independent 64 KiB `DAC14933` Flashing

At bootloader startup, `0x0000A038` relocates `0x0E84` words (`14,864 B`) from
ROM `0x00BB80..0x00F58F` to SRAM `0x003FA2EC..0x003FDCFB` (offset
`+0x003EE76C`); trampolines (`0x0000A4B4`, `0x0000D470`, `0x0000D6E8`) switch
`r2` from `0x00016000` to `0x0040476C`.

Issuing `SID 0x31 0x02 06 00 00 06 FF FF` erases **only CMF-B blocks 4 and 5**
(`0x060000..0x06FFFF`):
1. `0x0000268C` validates `start >= 0x010000`, `end <= 0x06FFFF`, and security mask `0x06`.
2. `0x00005B80` verifies 32 KiB alignment (`start & 0x7FFF == 0`, `(end + 1) & 0x7FFF == 0`).
3. `0x0000D328` computes `DAT_003FA240 = 0x000C0000` (global blocks 12..13).
4. `0x0000D85C` leaves CMF-A untouched (`0xFF000000 & 0x000C0000 == 0`) and
   sets `CMFCTL_B |= 0x00000C00`, erasing CMF-B blocks 4..5 alone.
5. `BB020209`, `CBBB0202`, and `COBB0202` remain untouched.

Recommended commit-last calibration flash sequence:
1. Erase `0x060000..0x06FFFF` (`31 02 06 00 00 06 FF FF`, poll `33 02`).
2. Download `0x060080..0x06FFFF` (`65,408 B`, format `0x00` linear plaintext via
   `34` / `36` / `37`), leaving `0x060000..0x06007F` erased (`0xFF`).
3. Verify `0x060080..0x06FFFF` via `31 01 06 00 80 06 FF FF <sum16_hi> <sum16_lo>`
   and poll `33 01`.
4. Commit `0x060000..0x06003F = 0x00 * 64` LAST (`34 06 00 00 00 00 00 40` /
   `36` / `37`), leaving `0x060040..0x06007F = 0xFF * 64`.
5. Verify full `0x060000..0x06FFFF` via `31 01` / `33 01`, then reset (`11 01`).

### `SID 0x34` Data Format Modes and Feistel `0xB443F44C`

`0x0000655C` dispatches `fmt in 0..3` through vtable `0x0000F498` (`fmt >= 4` -> NRC `0x22`):

| `fmt` | `init` | `write` | `finish` | Behavior and Alignment Constraints |
| --- | --- | --- | --- | --- |
| `0x00` | `0x00005CC0` | `0x00005F50` | `0x00005D60` | Linear plaintext; 64 B staging buffer `0x003FA200`; pads partial tail to 4 B with `0xFF`. Recommended. |
| `0x01` | `0x00006234` | `0x000060D8` | `0x00006004` | 32 KiB block-striped plaintext; requires 64-byte aligned start and end. |
| `0x02` | `0x00005CC0` | `0x000064F8` | `0x00005D60` | Feistel `0xB443F44C` in-place decrypt (`0x000063F0`) + linear write. Every `36` chunk length must be a multiple of 4 bytes (else NRC `0xFE`). |
| `0x03` | `0x00006234` | `0x00006494` | `0x00006004` | Feistel `0xB443F44C` decrypt (4 B chunk multiple) + 32 KiB striped write (64 B aligned start/end). |

Feistel decryption (`0x00006390 -> 0x00006324 + 0x000062C8`, key `0xB443F44C`) for
each big-endian 32-bit word `(hi << 16) | lo`:
- `s0 = (lo + 0xF44C) & 0xFFFF`; `t1 = (s0 + rol16(s0, 1) - 1) & 0xFFFF`;
  `u1 = (hi ^ t1 ^ rol16(t1, 4)) & 0xFFFF`
- `s1 = (u1 + 0xB443) & 0xFFFF`; `t2 = (s1 + rol16(s1, 2) - 1) & 0xFFFF`;
  `i2 = (lo ^ t2) & 0xFFFF`
- `plaintext = (i2 << 16) | u1`

Verified Feistel test vectors: `0x00000000 <-> 0xA1E58550`,
`0xFFFFFFFF <-> 0x7CF47AB4`, `0x12345678 <-> 0x3C742792`,
`0x44414331 ("DAC1") <-> 0x33509107`, `0x4800012E <-> 0x4FCAC336`.

## Alternative Write, Live-Memory, and Bench Recovery Mechanisms

### Application `SID 0x3D` (`WriteMemoryByAddress`, `0x0001EA90`)

- Dispatch entry `0x014764` has `session_mask = 0xFFFFFFFF`, zero `SID 0x27`
  checks, and zero vehicle interlocks (`len >= 1`).
- Allows unauthenticated live writes across all 26 KiB internal SRAM
  `0x003F9800..0x003FFFFF` (`0x0001FDF4 -> 0x0001FAC4`).
- Accepts `0x00060000..0x0006FFFF` (effective only when external CS3 overlay
  RAM is populated; ignored by internal CMF-B flash on stock TCMs). Rejects
  `0x00000000..0x0005FFFF` with NRC `0x42` and all other ranges with NRC `0x31`.

### External MEMC `DMBR`/`DMOR` Overlay (`SID 0x10 0x86` / `0x10 0x87`)

- `0x0001D1A8` configures USIU MEMC `BR3 = 0x00400803`, `OR3 = 0xFFFF0120`,
  `DMBR = 0x18000000`, `DMOR = 0x7C000000` for Bosch ETK external calibration
  SRAM. Startup probe `0x00019BC8` / `0x0001CD80` tests 6 bytes at `0x0602A8`.
- On stock production hardware without external SRAM, `DAT_003FA23F = 0` and
  `0x0001CEFC` disables `DMBR` and sets `SIUMCR |= 0x6000`; `10 86` (`0x0001D03C`)
  and `10 87` (`0x0001D120`) are no-ops. Zero accesses to `0x380000..0x380FFF`
  exist in the ROM.

### Bosch RB-Werk TPU3 Factory Boot Strap Loader (BSL)

At reset, `0x000096D4 -> 0x00008B8C -> 0x00008E0C` loads frequency-capture
microcode (`0x00FB70` -> DPTRAM `0x302000`) and scans all 32 TPU3-A/B channels:
- **Mode 2 (`DAT_003FDB70 = 2`, highest priority):** Simultaneous `15,625 Hz`
  (`[0x3F3..0x41C]`) + `10,000 Hz` (`[0x62B..0x66C]`, use nominal `10,000 Hz` =
  `0x640` ticks to avoid overlap with `[0x651..0x66C]`) -> disables external WDG
  (`0x000070D4`), bypasses `0x00009DFC` thermal check, transmits 9-byte banner
  at `SC1BR = 0x68` (`9,615` bps TX-only, `0x00007408`), then switches to
  `SC1BR = 0x60` (`10,416` bps TX+RX, `0x000074B4`) for interactive BSL loop
  `0x00009578` (`81 -> C1 D6 8F`, `27 09 <extra>/0A`, `27 FB/FC`, `0x80` baud,
  `0xF4` SRAM upload `0x003F9800..0x003FD7F7`, `0x00009224` execute
  `*(fn**)0x003F9804` after header + `0x00009800` word-sum `0xF7EAB8EE` check).
- **Mode 1 (`DAT_003FDB70 = 1`):** Simultaneous `9,766 Hz` (`[0x651..0x694]`) +
  `7,808 Hz` (`[0x7E7..0x83A]`) -> forces KWP2000 bootloader (`0x00009DFC`) even
  when valid `CBBB`/`COBB`/`DAC` are present.
- **Normal boot:** `0x00008E0C` returns `0` (`3` occurs only on TPU3 init error).

### Hardware BDM Debug Port

Application startup (`0x00016D94`) checks `mfspr rX, DER (SPR 149) == 0x2082400F`;
on match it sets `DAT_003FA1EC = 0x569A`, which causes `0x000185CC` to clear
`DAT_003FA18F` and bit `0x40` of `DAT_003FA0EE`, suppressing external QSPI
watchdog resets during BDM debugging. Shadow block `CENSOR[0:1]` state cannot
be queried over K-Line (`SIE = 0`).

## Brick-Risk and Recovery Matrix

Bootloader execution keeps `MSR[EE] = 0` throughout (`0x00006A3C`, `0x0000CA0C`,
`0x0000CA4C`), so erasing CMF-A block 2 (`CBBB0202` exception vectors) does not
disrupt polled KWP2000 flashing.

| Failure Scenario | Resulting Flash State | Next Boot Behavior | Risk | Recovery Path |
| --- | --- | --- | --- | --- |
| Power drop mid-erase/write of `DAC14933` (`0x060000` commit written last) | `BB`/`CBBB`/`COBB` intact; `0x060000..3F = 0xFF` | `0x00010258` fails -> resident KWP BL (`0x00009DFC`) | None | Reconnect K-Line `10,400` bps (`81 -> C1 DF 8F`), re-erase and reflash `DAC14933`. |
| Corrupt `DAC14933` committed (`0x060000..3F = 0x00`, headers valid) | App boots with corrupt calibration (`0x06FFFC` not boot-checked) | App may fault or WDG-loop | Low-Med | K-Line `10 85` if App responds; otherwise bench TPU3 Mode 1 (`9766+7808 Hz`) or BDM. |
| Power drop mid-erase/write of `COBB0202` (`0x010000..0x05FFFF`) | `BB` intact; CMF-A blk 2 (`CBBB` + `COBB` start) or `COBB` markers erased | `0x0000A364` or `0x00010258` fails -> `0x00009DFC` | None | Reconnect K-Line, re-erase `0x010000..0x05FFFF`, reflash `CBBB` + `COBB` (commit sentinels last). |
| Bad `COBB0202` code committed (`0x05FF80 = 0x00`, headers valid) | App faults before K-Line init | Bootloader passes validation -> crash loop | Medium | Bench TPU3 Mode 1 -> KWP BL, TPU3 Mode 2 -> RB-Werk BSL, or BDM. |
| PCB/ATF temp `>= +80.1 degC` (`raw >= 0x028A`) | Flash intact | `0x00003AD8` returns NRC `0x22` on `10 84`/`10 85` | None | Cool TCM below `+80 degC`. |
| PCB/ATF temp `>= +140.3 degC` (`raw >= 0x039F`) or shorted AN50 | `0x00009DFC` triggers QSPI WDG reset `0x00006F44` | Cannot remain in KWP BL | High (OBD blocked) | Cool/repair sensor; TPU3 Mode 2 (RB-Werk BSL) or BDM bypasses `0x00009DFC`. |
| Missing `VPP` rail (`CMFCTL & 0x20 == 0`) | `0x0000E0D8` returns `0x87` (NRC `0xFD`/`0xFE`) | Aborts before HV pulse | None | Verify ignition/power supply and bench harness. |
| Corrupted `BB020209` (`0x000000..0x00FFFF`) via BDM/BSL | Resident bootloader damaged | KWP BL unavailable (unreachable via KWP `31 02`/`34`) | Hard brick | BDM-only full flash restore (requires uncensored BDM). |
