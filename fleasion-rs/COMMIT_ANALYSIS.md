# Upstream commits of 2026-12-04, and what the Rust port took from them

Read from `fleasion/Fleasion` (the port is a Rust rewrite of `fleasion-rs/`).
Full hashes: `446a38f21eb00c57a86fbe48a860b0a30d868cf3`,
`2a379f11cb437a7248db44693e0f47c8a70c5135`,
`7b990d4073db0b89a0be001d86e246063de0bbc5`,
`215dc7ac3cd576dc8a2de421809286b06ba29ddd`,
`c3c5b022e528ad62084e2a4abbf9ee64dbfb3de9`,
`4a91c30e577aa5d67750bfe2dd1925686b2f16b9`,
`8c7679cb077b41043505b715916ff79258a7e92d`,
`ad6e0692911d85a785511a639c75f25deac23e21`,
`67cf9176d3b5bbdccca706e5b1041bbf6af0ed12`,
`f61d4058c66196f7553e4259c3ab427b0a635fa4`. Read as `.patch` diffs plus
`client_settings_cache.py`, `client_settings_long_poll.py` and `server.py` at
`f61d405`; nothing was read from the whole tree.

## 1. f61d405 — hold unchanged unconditional ClientSettings replies

`client_settings_cache.py` extracts `client_settings_validator_matches()` out of
`local_client_settings_reply()` (ETag list match, or `If-Modified-Since` date
compare); that half is behaviour-neutral. The behaviour change is in
`server.py:run_session_loop`: the old code long-polled only when
`local_client_settings_reply()` returned `has_body == False`, i.e. only for a
matching validator answered with `304`. An unconditional GET (Roblox's
`DFIntSecondsBetweenDynamicVariableReloading=0` poll every frame) got the cached
`200` immediately. The new condition is

    hold_unchanged = not changed_snapshot and (not has_validator or validator_matches)

so an unchanged cached `200` with no validator is held too. **Hold means delay,
then deliver**, inside `wait_for_client_settings_change()`: up to
`CLIENT_SETTINGS_MAX_HOLD_SECONDS` = 4.5 s (`server.py:1877`), ending early on a
settings-change signal, a delivery-generation restart or a closed connection;
on expiry it rechecks external settings edits and delivers. First fetches, stale
validators and pending override changes stay immediate
(`cache.should_fetch`, `requires_fresh_response`).

Scope: only the two `ClientSettings` hosts (`clientsettings.roblox.com`,
`clientsettingscdn.roblox.com`) and `/settings/application/` plus
`/settings-compressed/application/`, never the `PCClientBootstrapper` document.
Cached variants are GETs with no body and no `Authorization`/`Range`/`If-Range`,
keyed by host+path+`Origin`+SHA-256(cookie); 8 variants, 8 MiB, revalidate every
120 s, retry 5 s. `DFFlagHttpUseEmbeddedCaCerts` is not touched by this commit.

**Could it explain or fix `TlsVerificationFail`? No.** Roblox closes TCP within
~1 ms of the handshake with no request; the hold runs only after a complete
HTTP/1.1 request has been parsed and matched, so it never executes on that
connection. It changes request rate after a working interception, not its
establishment.

**Rust port: was missing entirely** — `server.rs` rewrote ClientSettings bodies
through the interceptor but had no snapshot cache, no local `304` and no hold.
Now implemented: `crates/proxy/src/client_settings_cache.rs` (key, cache,
validator matching, local reply, bounded hold) and `server.rs` wiring that serves
the cached variant, holds unchanged polls, re-renders on a flag change, and
stores each upstream representation; `ProxyConfig.custom_fflags` +
`client_settings_hold` carry it, and the GUI passes the same modifier the
interceptor uses. Tests ported from the commit's vectors: cached unconditional
poll held with no upstream hit, matching validator held then `304`, stale
validator answered at once with the body, cacheable/validator unit tests. Two
deliberate differences, because this port merges in `ResponseInterceptor` rather
than in the cache: a changed override is re-rendered from the stored upstream
body (same as Python) but a body that cannot be decoded is refetched instead of
served stale, and the wake-up is a 25 ms signature poll rather than a
GUI-pushed signal (Python's own fallback path for external edits).

## 2. 446a38f and the CI commits — managed Rosemary on macOS

The five CI commits (`ad6e069`, `4a91c30`, `c3c5b02`, `215dc7a`, `7b990d4`) add
`.github/workflows/rosemary-upstream-macos.yml`: it builds **unmodified**
`microlift/rosemary` at a pinned SHA for arm64 and x86_64, ad-hoc-signs it with
`com.apple.security.get-task-allow`, bundles `libMoltenVK.dylib`, records a
manifest plus SHA-256 sums, can reuse a previously verified architecture job,
and only publishes from a manually promoted candidate run (`Publish = true`).
`2a379f1` writes the signed pointer `rosemary-updates/latest.json`.

`446a38f` integrates that runtime. `macos_rosemary_installer.py` pins
`fleasion-rosemary-844e35720c76` (commit `844e35720c76`, generation
`47417225294`), archive SHA-256 per arch and manifest SHA-256 per arch, checks
the manifest fields (`arch`, `source_commit`, `upstream_base`,
`get_task_allow`, `metal_backend`), verifies every file hash and `codesign`,
then installs into the per-user runtime directory. `macos_rosemary_updates.py`
adds opt-in updates from an Ed25519-signed pointer on `main` (public key
embedded, monotonic `generation`, new commit-specific directory, reverified on
each start). The launch environment is `ROSEMARY_PREFIX`/
`ROSEMARY_PREFIX_HOME=host`, `ROSEMARY_OBJC=builtin`, `ROSEMARY_LIBC=builtin`,
`ROSEMARY_BUNDLED=1`, `ROSEMARY_METAL_BACKEND=native`, running
`run --native /Applications/Roblox.app`; the official Roblox updater handoff is
preserved. `libfleasion.keyscan` now reads TLS secrets from the **Rosemary
process Fleasion launched** with `task_for_pid()`/`mach_vm_read_overwrite`
(entitlement required), and `custom_fflags.py` no longer seeds macOS
`ClientSettings` files.

**Does the macOS path still need a CA?** Not for management or interception:
the managed transport is TLS **splice** with the recovered session keys, so it
neither installs a CA nor flips `DFFlagHttpUseEmbeddedCaCerts`; the legacy
certificate transport remains selectable. Custom FastFlags are still delivered
through the proxy response. For this port nothing changed: `rosemary.rs` still
pins `fleasion-rosemary-v1`/`7ea9941` and is not wired into the GUI, and no
keyscan was added (reading Roblox/Rosemary memory is outside this port's rules).

## 3. Can the new runtime run on macOS 10.15.8 Intel?

Downloaded `Rosemary-Fleasion-844e35720c76-macos-x86_64.tar.gz` from
`fleasion/Fleasion/releases/download/fleasion-rosemary-844e35720c76` (the
release moved off `Spencer0187/rosemary`): SHA-256
`8f511fa716193684cd4dcc6cbd74d652fc491d099cf5ecc9f06a6d8632bdf899` and manifest
`5f516e554c9384eebfc91ad1e0d7425ce0d58c71393fa9338f232b54d8412ac3`, both equal to
the committed pins; every file re-hashed against the manifest. Load commands
parsed with a small Mach-O reader (no `otool` on this Linux host):

- `Rosemary/bin/rosemary` (x86_64): `LC_VERSION_MIN_MACOSX minos 10.12.0 sdk 26.5.0`;
  links `/usr/lib/libcurl.4`, `libz.1`, `libobjc.A`, `Metal.framework`,
  `libiconv.2`, `libSystem.B` — **no** SDL3 dylib (linked statically) and **no**
  `libMoltenVK` load command.
- `Rosemary/lib/libMoltenVK.dylib`, both slices: `LC_BUILD_VERSION platform 1
  minos 12.0.0 sdk 26.5.0`.

Highest minimum in the bundle is **12.0.0**, above this Mac's 10.15.8. The main
binary itself dropped from 26.5 to 10.12 and native Metal is the default backend,
so the launcher path could load on 10.15 — but the bundled Vulkan fallback cannot
load there at all, and the commit calls native Metal passthrough "incomplete"
with Intel gameplay unvalidated. Runtime cost: ~50 MB unpacked, a per-user prefix
(MiniDarwin base) download, no root for the managed launch, entitlement-gated
memory reads. A 2012 13"/15" Intel HD 4000 with 8 GB meets Metal's 10.15 API
surface but not Rosemary's 12.0 fallback; it is unproven, not supported.

Per the brief's rule (highest minimum > 10.15 ⇒ implement no Rosemary code), no
Rosemary installer/launcher/update code was added, the pins are unchanged, and
the Proxy tab now states: "Roblox interception through Rosemary requires macOS
12.0 or later."

## Out of scope

`8c7679c` and `67cf917` fix Sober/Linux global-settings discovery only.
