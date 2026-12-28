# 31000-JK04C (`JK04C`)

Stock 448 KiB (`0x70000`) internal flash image dumped via K-Line `SID 0x23`
(`ReadMemoryByAddress`, unauthenticated) from an owned JDM Nissan Skyline V36
250GT FOUR (`NV36`, VQ25HR, ATTESA E-TS AWD, 5AT `RE5R05A`, `3.9167:1` (`47/12`)
final drive) Bosch GS19 Motorola/Freescale `MPC555` TCM.

## Identity

- **Image:** `1JK04C-20261227-stock.bin` (`458,752` bytes)
- **SHA-256:** `cabd1d057fb8499b6d5b4796431db7b7f27e7de49be0171851501c48228a9304`
- **MD5:** `e5a43d590e4732ba5aa9528c6854e92b`
- **Layout:** `jk04c` (`[family.mpc555_jk04c]`, `module = "tcm"`, `mcu = "MPC555"`)
- **Partition tags & CRC-16/XMODEM:**
  - `BB020209` Bootloader (`0x000000..0x00FFFF`): `0xD8FA` (`@0x00FFFC`)
  - `CBBB0202` Control Block (`0x010080..0x0107DB`): `0xC106` (`@0x0107D8`)
  - `COBB0202` Application (`0x0107DC..0x05FF7F`, Bosch `1270H00242`, ERCOSEK V3.0.11 OAK): `0x85E6` (`@0x05FF7C`)
  - `DAC14933` Calibration (`0x060080..0x06FFFF`, `JK04CRX2339`, 4,816 B free `0xFF` at `0x06ED1C..0x06FFEB`): `0xAA62` (`@0x06FFFC`)

## Specifications

- [RE5R05A 5AT TCM Analysis Overview](../../defs/analysis/tcm/README.md)
- [Architecture, RTOS, Hardware I/O, and 16-Block Map](../../defs/analysis/tcm/JK04C.architecture.md)
- [Calibrations, Physical Units, and Tuning Levers](../../defs/analysis/tcm/JK04C.calibrations.md)
- [TouCAN A/B and K-Line KWP2000 Protocols](../../defs/analysis/tcm/JK04C.protocols.md)
- [Flashing, Security Access, Checksums, and Recovery](../../defs/analysis/tcm/JK04C.flashing.md)
