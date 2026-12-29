# 31000-JK04D (`JK04D`)

448 KiB (`0x70000`) Bosch GS19 Motorola/Freescale `MPC555` TCM image reconstructed
from Nissan CONSULT-III Plus factory reprogramming update `3102062368.dat`
(`0x010000..0x06FFFF`, `384 KiB`, `sum16 = 0x1047`) spliced with the donor
`BB020209` bootloader (`0x000000..0x00FFFF`, `64 KiB`) from owned stock read
`31000-JK04C` (`1JK04C-20261227-stock.bin`).

`31000-JK04D` is an exact-code sibling of `31000-JK04C` for JDM Nissan Skyline
V36 250GT FOUR (`NV36`, VQ25HR, ATTESA E-TS AWD, 5AT `RE5R05A`, `3.9167:1`
final drive, CONSULT `BLNK_9_IK_V36150525.CSV` / `AT_IK2_SC005.ini`
supersession chain `31000-JK04C` -> `31000-JK04D`). Across the independently
verified `3102062368.dat` payload `[0x010000..0x070000)`, all `1,471` L0
entries (`1,446` non-thunk, `25` thunk: `12` in `CBBB0202`, `1,445` in
`COBB0202` Part 1 `[0x0107DC..0x04EE9C)`, and `14` in `COBB0202` Part 2
`[0x059380..0x05EC40)`) and all `65,536` bytes of `DAC14933`
(`0x060000..0x06FFFF`) are byte-identical to `31000-JK04C` (the remaining `382`
L0 entries in `[0x000000..0x010000)` come from the donor `JK04C` `BB020209`
prefix, which `.dat` omits). The complete delta across `[0x010000..0x070000)`
is `36` bytes inside `COBB0202` (`14` bytes in the Master Variant Table IDs,
`20` bytes in Garage-Shift Profile #8 cold fast-idle `P/N -> R`
RPM-to-line-pressure floor curve `0x058B54`, and `2` bytes in the `COBB0202`
`CRC-16/XMODEM`).

## Identity

- **Image:** `1JK04D-20261229-stock.bin` (`458,752` bytes)
- **Source:** Nissan CONSULT-III Plus `3102062368.dat` (`31000-JK04C` -> `31000-JK04D`)
- **Layout Role:** `L0 mpc555_jk04c exact-code sibling` (shared layout `jk04c`)
- **Bootloader Provenance:** Donor `31000-JK04C` `BB020209` `[0x000000..0x010000)`
  (`SHA-256` `aa618b21e3044f71b1b6f843e4391898351414c1352a319d4c1350a1b0fa4528`).
  For static analysis and definitions; **never flash raw** without preserving
  the target TCM's own `[0x000000..0x010000)` bootloader. Resident K-Line
  bootloader `SID 0x31 0x02` rejects erase requests overlapping
  `[0x000000..0x010000)` with `NRC 0x33` (so K-Line flashing only touches
  `[0x010000..0x070000)` or minimal CMF-B blocks `0x050000..0x05FFFF`),
  whereas BDM/BSL bench tools can erase and overwrite `BB020209`.
- **SHA-256:** `3aedd56b12da9f7ca1eb6fddc10f96ff20bde90ebe1b135848e732365ad4b90f`
- **MD5:** `d50c65f23423c44b771e4f9a26704bab`
- **Payload `[0x010000..0x070000)` SHA-256:** `36628baf4bc970b85c9e86df33e8beb408a445281c7faeb64c3f55c3c7a74fce` (`sum16 = 0x1047`)
- **Verified `.dat` Exact Code Ranges:**
  - `[0x010000..0x04EE9C)` (`CBBB0202` + `COBB0202` Code Part 1) SHA-256 `ad8b22fb8920295ac0d8b7811aacbcce5429b778a0a9ed7871750b751a3f32e7`
  - `[0x059380..0x05EC40)` (`COBB0202` Code Part 2) SHA-256 `d0ae177368241df7725ec015e73c026beed9ef7e77228f1bac348f2f04db9267`
  - Spliced `[0x000000..0x04EE9C)` (donor `BB020209` + `.dat` Part 1) SHA-256 `5fd7456075ce055bfa280305aab3ab5f48d51addb90a3c3852e2b1584374b2d6`
- **Partition tags & CRC-16/XMODEM:**
  - `BB020209` Bootloader (`0x000000..0x00FFFF`, donor `JK04C`): `0xD8FA` (`@0x00FFFC`)
  - `CBBB0202` Control Block (`0x010080..0x0107DB`): `0xC106` (`@0x0107D8`)
  - `COBB0202` Application (`0x0107DC..0x05FF7F`, Bosch `1270H00242`, ERCOSEK V3.0.11 OAK): `0xF646` (`@0x05FF7C`)
  - `DAC14933` Calibration (`0x060080..0x06FFFF`, Variant 1 `JK04DRX2502`, 4,816 B free `0xFF` at `0x06ED1C..0x06FFEB`): `0xAA62` (`@0x06FFFC`)

## Specifications

- [31000-JK04C vs 31000-JK04D (3102062368.dat) Diff Analysis](../../defs/analysis/tcm/JK04C-JK04D.diff.md)
- [RE5R05A 5AT TCM Analysis Overview](../../defs/analysis/tcm/README.md)
- [Architecture, RTOS, Hardware I/O, and 16-Block Map](../../defs/analysis/tcm/JK04C.architecture.md)
- [Calibrations, Physical Units, and Tuning Levers](../../defs/analysis/tcm/JK04C.calibrations.md)
- [Flashing, Security Access, Checksums, and Recovery](../../defs/analysis/tcm/JK04C.flashing.md)
