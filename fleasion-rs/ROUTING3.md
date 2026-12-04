# ROUTING3 — do the scan's certificate flags work from a local ClientAppSettings.json?

Read from `src/fleasion/` (the behavioural spec) and `fleasion-rs/`, 2026-12-04. Candidates are the
flag names the binary scan reports (the report's `certificate flags` section).
## 1. The allowlist those names are checked against

- The only local-flag list this repo knows is the one it writes: `PRESET_FLAGS` (15) plus
  `EXTRA_FLAGS` (5) in `modifications/fflag_manager.py` = 20 names, mirroring Fishstrap's
  `FastFlagManager.cs`. Roblox accepts that set from a local file and ignores the rest.
- Those 20 are rendering, LOD, texture, grey-sky, voxelizer and grass flags. **None** contains `Cert`,
  `Ca`, `Pin`, `Verify`, `Ssl`, `Tls`, `Embedded`, `Trust` or `Curl`, and `DFFlagHttpUseEmbeddedCaCerts`
  is not one of them.
- So every candidate the scan reports is **expected to be ignored** from that file: the name is really
  registered in the Player, but the local file only honours the allowlist. The Experiments card labels
  those trials and defaults to the baseline-only run.
- `utils/fflag_resolution.py::expand_unprefixed_fflags` only rewrites a typed-in name to its
  `FFlag`/`DFFlag`/`DFInt` form using the binary scan; it does not widen the local allowlist.
## 2. How Python actually delivers flags: the proxy response, not the file

- `proxy/addons/custom_fflags.py::CustomFFlagModifier.modify_response_with_delivery` merges the active
  flags into every `/settings/application/` and `/settings-compressed/application/` response, on every
  platform. That path has no allowlist check: the flag travels inside the JSON Roblox's own settings
  service returned, so every registered name in it is applied.
- The local file is only a seed for flags Roblox reads before its first response
  (`prime_macos_client_settings`), and that is where the allowlist applies: the same flag works through
  the proxy and is dropped from the file.
## 3. The chicken-and-egg, and how Python breaks it

- `DFFlagHttpUseEmbeddedCaCerts` decides which trust store the HTTP stack uses, so delivering it in a
  ClientSettings response cannot help: that response arrives over the TLS connection the flag was meant
  to make trusted.
- Python breaks the loop on disk, before the Player starts: `prepare_custom_fflags_for_player_launch`
  (`proxy/master.py`) calls `prime_startup_flag_cache()` and `prepare_for_player_launch()`, and
  `macos_bootstrapper_bridge.py` re-asserts that file every 25 ms because AppleBlox rewrites it.
- `DFIntSecondsBetweenDynamicVariableReloading=0` (forced into every response) makes a changed set
  re-fetch at once instead of after 120 s, so the next launch or reload picks up the rest.
- Consequence: a trust flag only takes effect from the launch **after** its startup file was seeded. The
  Rust experiments rewrite that file every 250 ms during each launch for the same reason, so a trial that
  still reads `TlsVerificationFail` was too late for that launch, not ignored.
