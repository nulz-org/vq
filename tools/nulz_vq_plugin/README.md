# `nulz.vq` - Nissan VQ HR / Hitachi Platform Plugin

Self-contained external platform plugin (`id = "nulz.vq"`) implementing the
`nulz` Plugin API v1.6 contract (`nulz-studio-sdk` + `nulz-telemetry`) for
Nissan/Infiniti VQ25HR, VQ35HR, and VQ37VHR vehicles (Hitachi SH7058/SH7059
ECUs and RE5R05A Bosch MPC555 5AT TCMs).

## Capabilities

- **Protocols (`protocol`)**:
  - `vq-telemetry-v3` - High-rate CAN Telemetry v3 (`0x6F0..0x6F9`) plus stock
    Nissan powertrain/chassis CAN frames.
  - `nissan_ncs` - Nissan NCS / KWP2000 over ISO-TP CAN (`0x10 0xC0`, 72
    verified `0x22` DIDs, 38-channel default live polling with S3 `NRC 0x80`
    recovery and cooperative stop interruption, `0x21` LIDs with VIN
    CRC-16/X-25 verification, `0x2C` Dynamic LID fast-poll (`0xE0..0xEF`)
    across 9 SH7058/SH7059 layouts, capability discovery, LTV trim summary,
    `0x30` Active Tests, `0x31`/`0x32` Routine Control, `0x3B` Work Support
    incl. `3B 81` VIN write, `0x17`/`0x18`/`0x19`/`0x14` DTCs).
  - `nissan-tcm-kline` - Nissan RE5R05A Bosch MPC555 5AT TCM K-Line KWP2000 /
    DDL2 diagnostics (`target 0x18`, `0xA2 0x00` Read DTC with `0x18`/`0x17`
    fallback, `0x12` / `0x1401..0x140A` + `0x1501` freeze frame, DDL2
    `0x22` live polling preferring portable Nissan `0xAC`+`0x21 0x81..0x83`
    batching with verified-`JK04C/RX2339` Bosch `0x2C`+`0x21 0xF0` fallback,
    opt-in `0x21` LID reads, Nissan + Bosch `0x1A` ECU IDs, KWP2000 S3
    re-init recovery, preflight-guarded `0x14` DTC clear, and live-checked
    KOEO-gated Level 11/12 NVM resets).
  - `nissan-chassis-can` - FM-platform CAN chassis, drivetrain, body, comfort,
    lighting, and ADAS diagnostics (`PR_DiagOnCANSpecA`/`SpecB`/`PR_UDSOnCAN`,
    `0x10 0xC0` with UDS `0x10 0x03` / `0x3E 0x00` / `0x10 0x01` dialect
    fallback, `0x21 0x83`/`0x21 0x10`/`0x22 F187` ECU ID,
    `0x17`/`0x18`/`0x19` DTC read, `14 FF 00`/`14 FF FF`/`14 FF FF FF` DTC
    clear, live `0x22` bitmap/probe discovery & polling, and fail-closed
    `0x30`/`0x31`/`0x32`/`0x3B` capability-gated service actions) covering
    ALL MODE AWD (`0x748/0x768`), ABS/VDC/TCS (`0x740/0x760`), 7AT RE7R01A TCM
    (`0x7E1/0x7E9`), optional 4WAS Main/RAS (`0x753/0x773`), 4WAS Front
    (`0x701/0x721`), EPS/EHPS (`0x742/0x762`), HVAC (`0x744/0x764`), TPMS
    (`0x758/0x778`), Auto Drive Positioner (`0x74F/0x76F`), Intelligent Key
    (`0x74C/0x76C`), Adaptive Front-lighting / AFS (`0x75C/0x77C`), Sonar
    (`0x74E/0x76E`), Around View Monitor / AVM (`0x775/0x776`), Multi AV
    (`0x747/0x767`), ICC/ADAS (`0x75D/0x77D`), Laser/Radar (`0x723/0x735`),
    Precrash Seatbelt (`0x754/0x774`), and Convertible Roof (`0x74B/0x76B`).
  - `nissan-chassis-kline` - Early-V36 K-Line `PR_DDL2` (`ISO 14230`,
    `10400 baud`, `fast_init`) chassis & lighting diagnostics covering
    ALL MODE AWD (`target 0x22`, field-verified `41650-JK500`: `1A 80/81`,
    `SID 0xA3` DTCs, `22 <DID> 04 01` + `AC 81`/`21 81 04 01` batch polling,
    `30 00` capability bitmap, `30 02 <raw> 00`/`30 02 00 FF` ETS S/V),
    ABS/VDC/TCS (`target 0x28`, `47660-JK51A`, C3P EV 604 live DIDs and
    `0x30` sensor calibrations), and Head Lamp Levelizer (`target 0x71`,
    C3P EV 518/519 DTCs, `30 01` actuator test, and `3B 01 02 00 55`
    height-sensor initialization).
- **Telemetry Stream UI (`toolbar`, `status_pill`, `menu`)**:
  - Dedicated movable `Nissan VQ HR` plugin toolbar with a native Qt split
    button (`Stream` / `Stop` 1-click toggle plus right dropdown menu for
    NVM-confirmed Autostart on Key-On), plus `ECU -> VQ CAN Telemetry` submenu
    and `stream_start` / `stream_stop` audio cues via scoped `UiPluginContext`
    GUI-thread hooks.
  - Core loading (`register_core()`) stays 100% toolkit-free; Qt widgets live
    in `ui_stream.py` and are imported lazily inside `register_ui()`.
- **CAN Frame Decoder (`can_decoder`)**:
  - `nulz.vq.can_v3` - Schema-driven `0x6F0..0x6F8` telemetry, `0x6F9` Dynamic
    Watch, and stock Nissan CAN frame decoding (`0x002`, `0x160`, `0x174`,
    `0x176`, `0x177`, `0x180`, `0x182`, `0x1A5`, `0x1F9`, `0x239`, `0x245`,
    `0x280`, `0x284`, `0x285`, `0x2A0`, `0x2B4`, `0x2DE`, `0x354`, `0x35D`,
    `0x421`, `0x551`, `0x560`, `0x5C5`).
- **Synthetic Demo Source (`demo_source`)**:
  - `nulz.vq.can_v3_demo` (`VqDemoSourceProvider`) - RX-only deterministic
    32-second VQ HR drive cycle emitting valid `0x6F0..0x6F8` Telemetry v3
    frames (`schema_crc16 == 0x94E7`) and all 23 stock Nissan CAN frames
    through `VqCanFrameDecoder`, driving every widget, `fx:*` virtual, alert,
    and `VqEventRuleProvider` transition in `VQ Default Preset`.
- **ROM Checksums (`checksum`)**:
  - `hitachi-sh705x` - Authoritative Hitachi SH7058/SH7059 `sum16` +
    `runtime32` verification and recalculation.
  - `nissan-std` - RomRaider XML Nissan `std` / `alt` / `alt2` 32-bit SUM/XOR
    and SH705x dual `sum16` checksums.
  - `bosch-mpc555` - Bosch GS19 MPC555 RE5R05A 5AT TCM verification and
    recalculation across all 6 64-byte commit sentinels, 8 paired block
    descriptors (`BB`/`CBBB`/`COBB`/`DAC`), 4 full-block CRC-16/XMODEM footers
    (resident `BB` bootloader kept strictly read-only), and KWP2000
    `SID 0x31 0x01` `sum16` helpers.
- **ECU & TCM Flashers (`flash`)**:
  - `hitachi.can_native` - Bundled `hitachi_flasher` backend (`10 FB`/`0x23`
    ROM read, `10 85`/`34 81`/`34 82` write & low-ROM recovery with live ECU
    `key32@0x5FE0` cross-flash encryption, `_primed_baseline` precedence with
    live `probe_cal_only_eligible()` verification including per-layout `VQBH`
    anchors and legacy non-VQBH `Service 0x23` probes, declarative
    `evaluate_write_constraints()`, synthetic `.dat` donor-prefix safety guards,
    `10 FA` 4 KB ST M95320 EEPROM RAM-kernel, WDT reboot).
  - `nissan.tcm.re5r05a_mpc555` - Native RE5R05A Bosch GS19 MPC555 5AT TCM
    K-Line KWP2000 flasher (`448 KiB` flash + `26 KiB` SRAM `SID 0x23` read at
    `10400`/`38400` or custom 24-bit `0x06` `62500`/`100000`/`125000` bps with
    local rejection of `57600`/`115200`; pre-`10 85` KOEO/VSS/P-N/VBAT/`AN50`
    thermal preflight; commit-last independent 64 KiB `DAC14933` calibration
    write and opt-in 384 KiB non-BL write with plaintext `0x00` or Feistel
    `0xB443F44C` `0x02`, `SID 0x27` `09/0A` & `01/02`, `SID 0x31 0x01` `sum16`
    verification, mandatory pre-write backup, and resident bootloader recovery;
    `write_hardware_qualified=False` pending live hardware verification).
- **Live Tuning (`live_tuning`)**:
  - `vq.ramtune_v1` (`VqLiveTuningProvider`) - Dynamic RamTune (`vq_ramtune_v1`)
    real-time RAM calibration over CAN (`base+0x0F` control / `base+0x0E`
    response, default `0x6FF`/`0x6FE`) with lockstep transport, `LTCF` build
    fingerprint verification, atomic redirect pool & paired Dual-MAF/mirror
    slot management, direct scalar and active Map Switching limiter shadows,
    readback verification, Region 0/1/2/3 reconnect recovery, and fail-closed
    bus disconnect / ECU reset disarming.
- **Workspace & Dyno Presets (`preset`)**:
  - `VQ Default Preset` (`vq-default-preset`) 7-tab workspace layout
    (`Overview`, `Fuel`, `Ignition & Knock`, `CVTC & Throttle`,
    `Transmission & Torque`, `Pull & Dyno`, `Dynamics`), bank-average/delta
    virtuals (`fx:maf_avg`, `fx:maf_delta`, `fx:stft_delta`, `fx:afr_delta`,
    `fx:cvtc_in_delta`, `fx:cvtc_ex_delta`), channel descriptions, and short
    formula aliases.
  - Road Dyno profiles: `vq25hr_v36_5at` (V36 Skyline 250GT 5AT) and
    `vq37vhr_370z_6mt` (Nissan 370Z 6MT).
- **Event Rules (`event_rule`)**: Knock retard, MAP switch, and Rolling Launch
  phase transition detectors.
- **Axis Bindings (`axis_binding`)**:
  - Declarative QH0 Flow Quantity / Flow Potential live map-tracker rules.
- **Diagnostics & Service Functions (`diagnostics`, `service_action` on API v1.1+)**:
  - VQ HR / VHR diagnostic module targets (`diagnostic_targets()`) for the
    generic `nulz` DTC Manager (27 targets; Air Bag / SRS `0x752/0x772`
    excluded): ECM (`0x7E0/0x7E8`), 7AT/CAN TCM (`0x7E1/0x7E9`), ALL MODE AWD
    CAN (`0x748/0x768`), ABS/VDC/TCS CAN (`0x740/0x760`), Combination Meter
    (`0x743/0x763`), Combination Meter Early V36 (`0x75B/0x77B`), BCM
    (`0x745/0x765`), IPDM E/R (`0x74D/0x76D`), RE5R05A
    5AT TCM K-Line (`0x18`), ALL MODE AWD K-Line (`0x22`), ABS/VDC/TCS K-Line
    (`0x28`), optional 4WAS Main/RAS (`0x753/0x773`), 4WAS Front
    (`0x701/0x721`), EPS/EHPS (`0x742/0x762`), HVAC (`0x744/0x764`), TPMS
    (`0x758/0x778`), Auto Drive Positioner (`0x74F/0x76F`), Intelligent Key
    (`0x74C/0x76C`), AFS (`0x75C/0x77C`), Head Lamp Levelizer K-Line (`0x71`),
    Sonar (`0x74E/0x76E`), Around View Monitor (`0x775/0x776`), Multi AV
    (`0x747/0x767`), ICC/ADAS (`0x75D/0x77D`), Laser/Radar (`0x723/0x735`),
    Precrash Seatbelt (`0x754/0x774`), and Convertible Roof (`0x74B/0x76B`).
  - Target-scoped Nissan VQ HR / Hitachi / RE5R05A / RE7R01A / ATTESA E-TS /
    ABS / 4WAS / EPS / body / comfort / lighting / ADAS manufacturer DTC
    description catalog (`dtc_descriptions_for_target()`, 306/306 ECM + 26
    adjacent targets, sharing the Combination Meter DTC map across both
    `0x743/0x763` and early-V36 `0x75B/0x77B`).
  - Declarative `ServiceActionProvider` (`service_actions.py`,
    `service_actions_chassis.py`, `service_actions_body.py`,
    `service_actions_bcm_ipdm.py`, activated automatically on Plugin API v1.1+
    hosts) exposing 18 silicon-verified ECM Active Tests (`0x30`), Work Support
    Routines (`0x31`/`0x32`), and Write Work Support (`0x3B`, including `3B 81`
    VIN with CRC-16/X-25 LE), 2 KOEO/state-gated RE5R05A TCM K-Line `0x14` NVM
    reset actions (Level 11/12), 14 capability-bitmap-gated CAN & K-Line
    chassis/drivetrain actions, 32 fail-closed comfort/body/lighting actions
    (HVAC actuator/door tests, Door Motor Starting Position Reset & settings;
    TPMS lamp/flasher tests & bitmap-routed ID Registration; Auto Drive Pos
    seat/column motor tests, Easy Exit settings & UDS end-stop learning;
    Intelligent Key safe antenna/buzzer/indicator tests with key/NATS/ESCL/VIN
    excluded; AFS swivel/levelizer tests & SpecA/SpecB calibration adjustments;
    and K-Line Head Lamp Levelizer lamp test & height-sensor initialization),
    and 23 fail-closed FM-platform BCM (`0x745/0x765`, 19 lighting/indicator/
    chime/defogger tests) and IPDM E/R (`0x74D/0x76D`, 4 relay tests) SID
    `0x30` Active Tests with live multi-bank bitmap + variant-signature gating
    and multi-dialect stop fallbacks.
- **Bundled Data Pack, Stock ROM Definitions, Image Resolver, Patch Overlays & Custom ROM Builder (`rom_definition_source`, `rom_image_resolver`, `rom_overlay_provider`, `rom_builder`)**:
  - `data/pack.toml` declares the bundled data-pack metadata (`id`, `name`,
    `rom_defs_name`, `version`) and `[pack.assets]` paths alongside the strictly
    stock sharded `data/rom-defs/` bundle (including `code_layouts` code
    fingerprints, flat rectangular
    `1D`/`2D`/`3D`/`Switch` `31000-JK04C`/`31000-JK04D` TCM definitions tagged
    by `COBB0202` vs `DAC14933` partition; packed Q4/Q16 curves and 4D pointer
    cubes use `romcore.bosch_gs19_codecs` pending a packed-curve codec extension
    in `nulz_studio_sdk`) and the committed sharded `data/patch-pack/` bundle
    (`index.json` + `<layout_id>.json`) covering all 33 qualified ECM layouts
    (`6gg0c` deferred).
  - `nulz.vq.rom_resolver` (`VqRomImageResolver`) classifies raw ECU ROM images
    fail-closed via `vq_rom_builder.identify`: rejecting synthetic donor-prefix
    and unqualified `1UX0E` images before classification, matching exact
    `code_fingerprint_sha256` across `0x000000..0x006FFF` and
    `0x020000..flash_end`, detecting `VQBH`/`MSCF`/`LTCF` patched builds, and
    resolving `superseded` ROMs via `supersessions.romdef.json` (`required_key32`
    + `allowed_bootloader_sha256` -> target layout with mandatory full write
    `34 82`).
  - `nulz.vq.patch_overlays` (`VqRomDefinitionOverlayProvider`) resolves
    `VQ build-header` (`VQBH`) and `data/patch-pack/` (`index.json` + lazy
    `<layout_id>.json` shards) across all 33
    qualified ECM layouts (with legacy probe support), lazily
    materializing additive overlays (Map 1 renames, Map 2..5 slot tables with
    `compare_base_table_id`, `MSCF`/`MSPE` controls, `CAN_CFG` (`can_telemetry`)
    controls, Launch Control, Rotational Idle, and two-level `live_tuning`
    metadata) only when patch features are present; stock images return
    `match_kind="known_stock"` with no overlay and zero shard reads.
  - `nulz.vq.rom_builder` (`VqRomBuilderProvider`) implements the SDK 1.6
    `RomBuilderProvider` protocol completely stocklessly on top of
    `data/patch-pack/` and `vq_rom_builder/`: inspecting images fail-closed
    (`6gg0c`, synthetic donor prefixes, legacy non-VQBH patched images, and
    corrupt `VQBH` headers rejected), planning Flash/RAM budgets and per-feature
    fit hints across all 33 ready runtime layouts, building arbitrary valid
    feature subsets (with `enable_mspe`, `base_can_id`, and `lt_pool_size`
    options), rebuilding VQBH images with clean defaults
    (`supports_patch_settings_transfer = False`) or rolling back to stock
    under all 4 fail-closed `VQBH` rollback invariants, and upgrading
    `superseded` ROMs with cryptographically verified `target_base_image`
    low-ROM `[0x0000..0x8200)` splicing and full-write (`34 82`) constraints.
  - `nulz studio` resolves the sharded ROM definition source via
    `register_rom_definition_source()` and `data/pack.toml` (`rom_defs`);
    plugin identity (`id`, `name`, `version`) comes from `plugin.toml`
    (`PluginRecord.manifest`), and **Protocol & Schema Info** renders the
    active ROM definition pack name and version.
- **MCP Extension (`mcp_extension`)**: VQ HR platform prompt context plus
  optional read-only `vq_kb` and `vq_consult` proxy servers (activated only
  when a local `vq` repository checkout is configured via `NULZ_VQ_REPO_ROOT`
  or auto-discovered).

## Building the Release Archive

Run from the `vq` repository root:

```bash
# Local dev / studio-e2e build (uses the static 0.0.0 placeholder from plugin.toml)
uv run python -m tools.nulz_vq_plugin.build_plugin_zip --output dist/nulz-plugin-vq

# Stamped release build (injects SemVer into packaged plugin.toml and data/pack.toml)
uv run python -m tools.nulz_vq_plugin.build_plugin_zip --output dist/nulz-plugin-vq --version 1.25.0
```

For stdlib-only release environments without syncing the uv project, pass
`PYTHONPATH=tools/romcore/src`:

```bash
PYTHONPATH=tools/romcore/src uv run --no-project python -m tools.nulz_vq_plugin.build_plugin_zip --output dist/nulz-plugin-vq --version 1.25.0
```

This creates two deterministic release artifacts:

- `dist/nulz-plugin-vq/nulz-plugin-vq-v<version>.zip` - Self-contained plugin
  package bundling the Python plugin modules, relocatable `hitachi_flasher/`,
  relocatable `vq_protocols/` (`crc16.py`, `live_tuning_protocol.py`),
  relocatable `vq_rom_builder/` (Layer-0 SH-2E runtime builder primitives:
  `allocator.py`, `builder.py`, `codecs.py`, `errors.py`, `feature_graph.py`,
  `identify.py`, `mailbox.py`, `patch_pack.py`, `relocator.py`,
  `spec_loader.py`, `vqbh.py`, plus internal validators/helpers), and
  `data/` (`pack.toml`, `patch-pack/index.json`, `patch-pack/<layout_id>.json`,
  `can-telemetry-schema.json`,
  `vq-telemetry-def.json`, `can-telemetry-watch-catalog.json`,
  `vq-dtc-catalog.json`, `rom-defs/*.romdef.json`).
- `dist/nulz-plugin-vq/SHA256SUMS.txt` - Fail-closed SHA-256 manifest required
  by the `nulz` plugin catalog installer.

## Versioning and Publishing to GitHub Releases

Release versions are owned by SemVer git tags (`v*.*.*`), not tracked source
files:

- Tracked `tools/nulz_vq_plugin/plugin.toml` stays at `version = "0.0.0"`
  (enforced by `make source-check`), and `tools/nulz_vq_plugin/plugin.py` reads
  `VQ_PLUGIN_VERSION` from sibling `plugin.toml` at runtime. Do not edit
  `version` manually in feature PRs.
- To publish a release, run the `Release` GitHub Actions workflow
  (`.github/workflows/release.yml`) via `workflow_dispatch` (selecting `bump`:
  `rc` (default), `patch`, `minor`, or `major`, or an explicit `tag`) or push a
  canonical `v*.*.*` tag pointing to a `master` commit with a green `Verify`
  run.
- The workflow resolves the SemVer tag via `tools/ci/release_version.py`,
  stamps `<version>` into `nulz-plugin-vq-v<version>.zip` and
  `vq-defs-v<version>.zip`, generates `SHA256SUMS.txt` and release notes from
  the previous `v*.*.*` tag (falling back to the latest `build-*` tag for the
  first `v*` release), and publishes a GitHub Release (`prerelease=true` for
  `-rc.*` and other prerelease SemVer tags).
- When incrementing `api_version` in `tools/nulz_vq_plugin/plugin.toml` and
  `tools/nulz_vq_plugin/plugin.py`, update `release_api_versions` in
  `nulz-org/studio`'s `nulz/plugins/plugin-catalog.json` before tagging the
  new release so older `nulz studio` hosts keep resolving compatible versions.

## Installing in `nulz`

1. Open `nulz` and choose **Tools -> Plugins... -> Catalog**.
2. Select **Nissan VQ HR / Hitachi Platform (`nulz.vq`)** and click **Install**.
3. `nulz` resolves the latest compatible GitHub Release in `nulz-org/vq`,
   verifies `SHA256SUMS.txt` (fail-closed), runs `verify_plugin_contract()`,
   unpacks the plugin atomically, and loads it immediately without restarting.

## Configuration and Developer Overrides

The CAN Telemetry v3 / Live Tuning wire contract (`0x6F0..0x6F9`, response
`0x6FE`, control `0x6FF`) is fixed by the firmware and shown read-only in
**Protocol & Schema Info** alongside the active ROM definition pack and bundled
asset status. The plugin does not register an editable end-user Settings tab.

Developer-only local overrides are supported via environment variables (and
repository auto-discovery):

- `NULZ_VQ_DATA_PACK`: point to a custom data-pack directory or `pack.toml`
  overriding the bundled `data/` files.
- `NULZ_VQ_REPO_ROOT`: point to a local `vq` checkout to activate the read-only
  `vq_kb` and `vq_consult` MCP proxy servers.
