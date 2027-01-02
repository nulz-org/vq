# High-Speed Telemetry

Stream real-time engine calibration channels up to `~97.7 Hz` over CAN alongside all factory Nissan powertrain and chassis CAN frames, plus configure custom RAM **Dynamic Watch** signals directly in `nulz studio`.

![High-Speed Telemetry running VQ Default Preset in nulz studio](../assets/guides/high-speed-telemetry.png)

## Requirements and compatibility

- **High-Speed Telemetry stream (`0x6F0..0x6F8`)** is available in **Custom ROM Builder** for all qualified Hitachi SH7058 and SH7059 ECM layouts (hardware-verified in-vehicle on `7mfk` and on bench KOEO on `1me3b`; see the [support matrix](../../rom-images/support-matrix.md#feature-targets)).
- Works with any [supported CAN adapter](../interfaces.md). Native USB adapters (`Scanmatik 2 / 2 Pro`, `gs_usb` / candleLight, `PEAK PCAN-USB`) handle sustained 500 kbps logging cleanly.
- **Stock ECUs without custom patches** can still use factory CAN decoding, **ECU -> Diagnostic Polling** (`0x22`), and **Nissan NCS Dynamic Watch** (`0x2C`) over ISO-TP without flashing.

## Setup in `nulz studio`

1. Build and flash a custom ROM with **High-Speed Telemetry** (`CAN Telemetry v3` in Custom ROM Builder) enabled. Leave **Base CAN ID** at the default `0x6F0` unless you have verified a conflict on your vehicle bus.
2. In `nulz studio`, select the **VQ Default Preset** workspace (**File -> Manage Sessions...**). It provides 7 ready-to-use tabs: `Overview`, `Fuel`, `Ignition & Knock`, `CVTC & Throttle`, `Transmission & Torque`, `Pull & Dyno`, and `Dynamics`, plus bank-delta virtual channels and Road Dyno profiles.
3. Configure your CAN adapter in **ECU -> Adapter & Mode -> Connection Settings...** and click **ECU -> Connect** (`F5`).
4. To test the layout offline without a car, enable **ECU -> Adapter & Mode -> DEMO · Synthetic Source** and select the VQ HR synthetic drive cycle under **Demo Source**.

## Starting, stopping, and autostart

Use the **Nissan VQ HR** toolbar at the top of `nulz studio` (or the **ECU -> VQ CAN Telemetry** menu):

- **Start / Stop:** Click the **Stream** / **Stop** split button to send `START` or `STOP` to the ECU. (In **Passive CAN Mode (Listen-Only)** the button switches to `Read-Only` and does not transmit.)
- **Autostart on Key-On:** Click the dropdown arrow on the **Stream** button and toggle **Autostart on Key-On**. After confirmation, the ECU persists this setting in EEPROM so High-Speed Telemetry begins automatically whenever ignition turns on.
- **ROM defaults:** You can also set the default boot behavior in the ROM Editor under **CAN Telemetry / Configuration** (`Autostart Enable` and `Tick Divisor`, default `1` = full `~97.7 Hz` base rate).
- **Recording and replay:** Use **ECU -> Record** (or **Record CSV Log...** and **Pair Raw CAN Trace (TRC)**) to save sessions for offline replay (**File -> Open Recording...**).

## What is streamed

| Rate | Key channels |
| --- | --- |
| **`~97.7 Hz`** | Base fuel schedule (BFS), normalized load, APC timing command, final ignition timing, knock retard, knock latch/channel mask, total MAF, throttle target and angle, injection pulses, flow request, fuel-inhibit mask, rolling launch phase |
| **`~48.8 Hz`** | Measured AFR (Bank 1/2), A/F state factor, alpha-N flow, active Map Switching slot, per-channel knock margins, intake/exhaust CVTC targets, actuals, and duties, Bank 1/2 MAF, Bank 1/2 STFT |
| **`~12.2 Hz`** | Intake air temp, oil temp, battery voltage, rolling launch abort reason, Bank 1/2 LTFT, protocol health counters (`overrun`, `tx_abort`, `watch_state`) |
| **Stock Nissan CAN** | Decoded passively alongside the stream: RPM, wheel speeds, steering angle, brake pressure/switch, lateral G, yaw rate, gear, ATF temp, coolant temp, AWD clutch command, ASCD buttons, cluster state |

*(On VQ37VHR layouts without exhaust CVTC, the unavailable exhaust-cam fields report zero and are marked unavailable.)*

## Custom memory watches (Dynamic Watch)

![Dynamic Watch dialog in nulz studio with preset signals and byte budget](../assets/guides/dynamic-watch.png)

Open **Tools -> Dynamic Watch...** to stream arbitrary ECU RAM variables without rebuilding your ROM:

1. Choose a **Provider**:
   - **VQ HR CAN Telemetry v3 Dynamic Watch** (patched ROMs): streams up to `28 bytes` across `4` groups on `0x6F9` at dividers `/1`, `/2`, `/4`, or `/8`.
   - **Nissan NCS Dynamic Watch** (stock or patched ROMs): polls up to `62 bytes` over diagnostic `0x2C` Dynamic LIDs across supported layouts.
2. Select your **ECU Layout**, pick a built-in **Preset** (such as `Launch Control Regulator`, `Rotational Idle Debug`, `LTFT Learning & Trim Terms`, or `Dual-TB & Pedal Sensors`) and click **Apply Preset**, or check individual signals manually.
3. Verify the byte/group budget and update rate at the bottom, then click **Apply Watch**.
4. When recording logs with Dynamic Watch active, `nulz studio` saves a companion `.watch.json` sidecar so replays decode your custom channels automatically.

## Safety notes

- After flashing High-Speed Telemetry for the first time, record a short idle log and verify **Tools -> Protocol & Schema Info...** shows `schema_crc16 == 0x94E7`, zero `overrun` / `tx_abort` counts, and no CAN communication DTCs.
- Do not change **Base CAN ID** above `0x6F0` (addresses `0x700..0x7FF` are reserved for diagnostic ISO-TP traffic). Before using any non-default ID, log the bus passively to confirm no module transmits in the chosen 16-ID block.

## Technical reference

- [High-Speed Telemetry wire protocol and layout spec](../../patches/can_telemetry/can-telemetry.md)
- [Hardware verification status](../../rom-images/support-matrix.md#hardware-verification-status) and [hardware test results](../../patches/hardware-results.toml)
- [Plugin capabilities and watch catalog](../../tools/nulz_vq_plugin/README.md)
- [Supported CAN and OBD interfaces](../interfaces.md)
