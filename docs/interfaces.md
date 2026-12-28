# Supported CAN and OBD interfaces

Physical vehicle transports and OS drivers are provided by
[`nulz studio`](https://github.com/nulz-org/studio). The `nulz.vq` plugin uses
them over 500 kbps CAN / ISO-TP (ISO 15765-2) for Hitachi ECUs and over K-Line
for RE5R05A 5AT TCMs.

For OS driver installation and transport configuration details, see the
[`nulz studio` Hardware Adapters & Drivers guide](https://github.com/nulz-org/studio/blob/master/docs/integrations.md#1-hardware-adapters--drivers).

## Vehicle buses

| Target | Bus & protocol | OBD-II pins | Capabilities in `nulz.vq` |
| --- | --- | --- | --- |
| **Hitachi CAN ECM** (SH7058 / SH7059) and CAN modules (7AT TCM, ABS/VDC, Meter, BCM, IPDM) | 500 kbps CAN / ISO-TP (`0x7E0`/`0x7E8` ECM) | Pins 6 (CAN-H) / 14 (CAN-L) | ROM read, write, and recovery; 4 KiB Serial EEPROM read/write; stock CAN and `0x22`/`0x2C` logging; multi-module DTCs; service functions (`0x30`/`0x31`/`0x32`/`0x3B`); CAN Telemetry v3 and Live Tuning (with patched ROM) |
| **RE5R05A 5AT TCM** (Bosch MPC555) | K-Line ISO 14230 / KWP2000 (target `0x18`, 10,400 bps Fast-Init; 38,400 bps standard high-speed) | Pin 7 (K-Line) | Read-only 448 KiB flash dump (verified on `31000-JK04C`) and K-Line diagnostics; see [TCM specifications](../defs/analysis/tcm/README.md) |

## Why hardware ISO-TP matters for ROM read/write speed

Hitachi SH7058/SH7059 ROM flashing and fast ROM reads transfer large multi-frame
ISO-TP payloads:

- **ROM writes** use Hitachi's low-ROM bootloader protocol, which responds with
  Flow Control `BS=1, STmin=0` (`30 01 00`) and requires a Flow Control
  handshake after every single Consecutive Frame.
- **ROM reads** (`10 FA` RAM-kernel multi-frame `0xA8 READ_MEM` up to 496 B per
  PDU, or fallback `10 FB -> SID 0x23`) also depend on sustained multi-frame
  ISO-TP pacing.

With **hardware ISO-TP** offload, the adapter MCU or J2534 firmware handles
`FF -> FC -> CF` framing directly at CAN wire speed. With **software ISO-TP**,
every frame and Flow Control handshake crosses USB to the host, making full
1–1.5 MiB ROM reads and especially writes dramatically slower.

For regular flashing, prefer an adapter with **hardware ISO-TP** (Scanmatik 2 /
2 Pro, J2534 PassThru, or `gs_usb` / candleLight with ISO-TP firmware). Raw CAN
adapters using software ISO-TP still work for flashing and remain well suited
for 500 kbps logging and Live Tuning.

## Supported adapters

| Adapter | Platforms | Hitachi CAN ECM | ISO-TP offload | RE5R05A 5AT TCM (K-Line) | Notes |
| --- | --- | :---: | :---: | :---: | --- |
| **Scanmatik 2 / 2 Pro** (`sm2`, native USB) | Windows, macOS, Linux | ✅ | **Hardware** | ✅ | Native USB via `libusb` (no J2534 driver needed on macOS/Linux), OBD pin-16 `VBATT` readout, switchable internal 120-ohm CAN termination. |
| **`gs_usb` / candleLight / CANable / Korlan** (`gs_usb`, native USB) | Windows, macOS, Linux | ✅ | **Hardware\*** / Software | – | \*Hardware ISO-TP (`GS_USB_BREQ_ISOTP_INFO`) on patched `candleLight` ISO-TP firmware; automatic software ISO-TP fallback on stock firmware. |
| **J2534 PassThru** (`j2534`) | Windows | ✅ | **Hardware** | ✅ | 64-bit native plus bundled 32-bit bridge (`ISO15765` offload). Supports Tactrix OpenPort 2.0, Scanmatik 2 / 2 Pro, DrewTech Mongoose, and other SAE J2534-1 interfaces (K-Line requires ISO 14230 support). |
| **PEAK PCAN-USB** (`python-can` `pcan`) | Windows, macOS, Linux | ✅ | Software | – | Requires PEAK PCAN-Basic (Windows), MacCAN `PCBUSB` (macOS), or Linux `peak_usb` / SocketCAN. Great for 500 kbps logging and Live Tuning; slower ROM reads/writes due to host-side ISO-TP. |
| **SocketCAN** (`python-can` `socketcan`) | Linux | ✅ | Software | – | Native kernel CAN interfaces (`can0`, etc.) configured at 500 kbps; host-side ISO-TP over raw CAN frames. |
| **SLCAN** (`python-can` `slcan`) | Windows, macOS, Linux | ✅ | Software | – | Lawicel serial-line CAN adapters; slowest option for multi-frame flashing and lower throughput than native USB adapters. |
| **Serial K-Line / FTDI VAG-KKL** (`serial-kline`) | Windows, macOS, Linux | – | – | ✅ | Direct UART/FTDI K-Line interface for RE5R05A 5AT TCM read and diagnostics. |

ELM327-style Bluetooth/Wi-Fi/USB dongles are not supported.

## Practical notes

- **Battery voltage during flashing:** connect a battery charger/maintainer
  when writing an ECU in-vehicle, or use a stable 12 V supply on the bench.
- **Bench CAN termination:** a standalone bench harness without vehicle modules
  requires a 120-ohm resistor across CAN-H and CAN-L (Scanmatik 2 / 2 Pro can
  enable internal termination on pins 6/14).
- **High-rate CAN Telemetry v3 and Live Tuning:** native USB CAN adapters
  (`sm2`, `gs_usb` / candleLight) and `PCAN-USB` handle sustained 500 kbps
  multi-frame telemetry and lockstep Live Tuning traffic cleanly.
- **External sensors:** `nulz studio` can log wideband O2 controllers (Innovate
  MTS serial, AEM UEGO serial, AEM X-Series CAN), NMEA-0183 GPS receivers, and
  UDP telemetry streams alongside ECU data.
