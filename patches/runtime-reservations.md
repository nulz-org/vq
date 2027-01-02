# Runtime Flash and RAM allocation policy

Flash and RAM placement across all supported layouts is defined declaratively
by two sources of truth:

- `kb/feature/runtime.toml` (projected to `patches/rom-address-profiles.toml`,
  `schema_version = 4`) declares each layout's `header_anchor_addr`,
  `free_rom_windows`, and `free_ram_windows`.
- `patches/features.toml` and each feature's `*-layout.toml` manifest declare
  the exact active RAM spans, optional future reserves, and active Flash write
  sets for `7mfk` (and standalone ROM manifests where declared).

`tools/rom_builder/allocator.py` validates N-window carving and deterministic
placement for every layout:

- Every Flash window must lie within `[0x008200..flash_size)` (strictly above
  the non-CAN-flashable boot sector `0x000000..0x0081FF`).
- Declared window `exclusions` (such as stock references inside the `jk78c`
  `cal_envelope` window) are carved out before placement and stock `0xFF`
  erasure checks.
- Separate post-discontinuity tail windows (`is_tail = true`, such as Gen D
  tails past the ROM-resident kernel `0x17E000..0x17F194` or tight SH7058 tails
  separated from `cal_envelope`) require explicit verification
  (`verified = true`) and opt-in allocation (`allow_tail_windows = true`).
  Single-window coalesced layouts use a single `primary` window
  (`is_tail = false`).
- Each layout's `VQBH` anchor slot `[header_anchor_addr..header_anchor_addr + 0x180)`
  must fit inside a carved verified Flash window and remain erased (`0xFF`) in
  the stock image.
- Every RAM window must lie within valid on-chip SH705x RAM bounds
  (`[0xFFFE8000..0xFFFFC000)`), and cross-feature active RAM spans declared in
  `patches/features.toml` manifests must be pairwise disjoint and contained
  within the `7mfk` `free_ram_windows`.

## Canonical `7mfk` feature RAM and reserve map

| Runtime | Active RAM (`*-layout.toml`) | Future RAM | Future ROM |
| --- | ---: | ---: | ---: |
| Map Switching | `0xFFFF5D00..0xFFFF5D3C`, `0xFFFF6000..0xFFFF6060` | none | none |
| Launch Control | `0xFFFF5D40..0xFFFF5D6C`, `0xFFFF6100..0xFFFF6120`, `0xFFFF6120..0xFFFF6140` | none | none |
| CAN telemetry | `0xFFFF5E00..0xFFFF5FA0` | `0xFFFF5FA0..0xFFFF6000` | `0x000D5400..0x000D6000` |
| Rotational Idle | `0xFFFF6200..0xFFFF6240` | `0xFFFF6240..0xFFFF6280` | `0x000D8D00..0x000D9000` |
| Live Tuning | `0xFFFF6280..0xFFFF6FC0` | `0xFFFF6FC0..0xFFFF7000` | `0x000DC000..0x000DC400` |

A feature may own several disjoint active RAM spans. Unassigned gaps within
`free_ram_windows` remain unowned and are not implicitly available to a patch.
Cross-feature validation in `patches/_build_rom_types.py`
(`validate_canonical_runtime_allocations`) verifies pairwise disjointness of
all feature active and future RAM spans, containment inside `7mfk`
`free_ram_windows`, Flash write floor `>= 0x008200`, and non-overlap of future
ROM reserves with active write sets, checksum fields, and the `VQBH` anchor
slot.

## Multi-layout N-window inventory

| Layout | `header_anchor_addr` | Verified Flash windows | Verified RAM windows |
| --- | ---: | --- | --- |
| `7mfk` | `0x000E1A00` | `primary` `0x000D2108..0x000FFF80` (excluding `0x000F4240..0x000F4244`, `0x000FB61C..0x000FB620`) | `primary` `0xFFFF5D00..0xFFFF7000`, `secondary` `0xFFFF0C00..0xFFFF1000` |
| `1me3b` | `0x0017FE00` | `primary` `0x00139DC4..0x0017FF80` (`0x0013FFEC`/`0x00140104` proven-safe constants) | `primary` `0xFFFF0C00..0xFFFF7000` |
| `1nd` | `0x0017FE00` | `primary` `0x0012C990..0x0017FF80` (excluding `0x001312D0..0x001312D4`, `0x00140104..0x00140108`) | `primary` `0xFFFF0C00..0xFFFF7000` |
| `1ek7a` | `0x0017FE00` | `primary` `0x0015B6B0..0x0017FF80` | `primary` `0xFFFF2100..0xFFFF7000` |
| `jk00c` | `0x000FFE00` | `primary` `0x000DE020..0x000FFF80` (excluding `0x000FB61C..0x000FB620`) | `primary` `0xFFFF6000..0xFFFF7000`, `secondary` `0xFFFF0C00..0xFFFF1000` |
| `jk00d` | `0x000FFE00` | `primary` `0x000DE75C..0x000FFF80` (excluding `0x000FB61C..0x000FB620`) | `primary` `0xFFFF6000..0xFFFF7000`, `secondary` `0xFFFF0C00..0xFFFF1000` |
| `jk78c` | `0x000FF400` | `cal_envelope` `0x0001CAAC..0x00020000` (excluding `0x0001E30C..0x0001E310`, `0x0001FE00..0x00020000`), `verified_tail` `0x000FEC00..0x000FFF80` | `primary` `0xFFFF0C00..0xFFFF1000`, `upper` `0xFFFF6600..0xFFFF7000` |

Every carved interval of every verified Flash window and each layout's `VQBH`
anchor slot is verified erased (`0xFF`) against all registered stock images by
`patches/rom_address_profiles.py`.
