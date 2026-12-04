# ROUTING2 — how Python intercepts Roblox on macOS, and whether it can on 10.15.8
Cited by file and function. Read from this repo, or parsed from the pinned Rosemary asset itself
(SHA-256 verified against `macos_rosemary_installer.PINNED_ARCHIVE_SHA256`). Unproven points are marked.
## 1. Trusted CA (MITM) or real-TLS splice?

Both exist; `ProxyMaster._use_splice_transport` (`src/fleasion/proxy/master.py:4526`) picks the
transport at proxy start: on macOS it is True only when `macos_rosemary_gate.MACOS_ROSEMARY_AVAILABLE`
and `config_manager.macos_rosemary_enabled`, so the default is the CA MITM listener and the opted-in
launch switches to splice. `FleasionProxy(tls_splice=...)` is built from it (`master.py:6565`), and
`_handle_client` then sends every CONNECT to `_serve_splice` (`proxy/server.py:2742`, `:2839`).

Splice is not MITM: `_serve_splice` opens the real connection, answers `200 Connection Established`,
relays the genuine ClientHello and the server flight untouched, and `SpliceConnection._application_record`
(`proxy/splice.py`) decrypts application records with secrets recovered from the client and
re-encrypts what it forwards — so Roblox verifies the genuine Roblox certificate. On darwin
`require_interception=True` (`server.py:_serve_splice`): a missing key closes the connection instead of
silently bypassing it. Keys come from `KeyProvider._read` (`proxy/splice_keys.py`), which on darwin is
`macos_rosemary_memory.scan_active` (`utils/macos_rosemary_memory.py`) — only a Fleasion-managed Rosemary.

For this Mac: the launch button is `ManagedRobloxLaunch.launch` (`gui/macos_rosemary_launch.py`, wired at
`gui/replacer_config.py:1592`) → `launch_managed` (`utils/macos_rosemary_launcher.py`), which sets
`macos_rosemary_enabled = True`. So Python's macOS launch path is splice-through-Rosemary; a native
`open` launch still uses the CA path, and `_splice_ca_patch_unneeded` (`master.py:4243`) returns **False**
on macOS, so CA patch and keychain trust are still applied there.
## 2. What Rosemary is and needs

Rosemary 0.5.0 (commit `7ea9941de8a0`, `macos_rosemary_installer.PINNED_BUILD`) is a macOS-userland
compatibility runtime that runs the Roblox bundle in-process: `launch_managed` runs
`<rosemary> run --native /Applications/Roblox.app` with `ROSEMARY_OBJC=builtin`, `ROSEMARY_LIBC=builtin`,
`ROSEMARY_BUNDLED=1`, `ROSEMARY_PREFIX`, `ROSEMARY_PREFIX_HOME=host`, `ROSEMARY_PREFIX_SETUP=download`
and `ROSEMARY_VULKAN_LIBRARY=<pinned libMoltenVK.dylib>` (`_rosemary_environment`).
Keys: `launch_with_private_memory` passes one AF_UNIX socketpair FD as `FLEASION_ROSEMARY_IPC_FD`;
`MemoryChannel` speaks `P` ping and `K` + 32-byte client_random, answered with five TLS 1.3 secrets
(32/48 bytes, rustls labels) or a 48-byte TLS 1.2 `CLIENT_RANDOM` master secret, or status 1
"scanner unavailable". The pinned binary contains `rosemary::fleasion_ipc::{start,serve}` and rejects a
standard descriptor; it produces those secrets from the TLS stack it supplies to the guest, so Python
never reads Roblox memory on macOS. Privileges: **none** of root, `task_for_pid`, SIP changes,
entitlements or re-signing — the installer verifies SHA-256 plus `codesign --verify --strict` on its own
pinned binary and writes under `CONFIG_DIR/runtimes/rosemary/`; `Roblox.app` is only read, and Roblox
must be closed. No macOS version check exists: `macos_rosemary_gate.MACOS_ROSEMARY_AVAILABLE = True` is
unconditional and the installer only calls `host_arch()`.
## 3. Does it work on macOS 10.15.8 Intel?

Re-checked on 2026-12-04 by downloading the pinned x86_64 archive and parsing its Mach-O load
commands directly. The archive's SHA-256 is `e1c3ce9b317f8cbede02b4af624bfce21286347b9e86905b3eb4a938ae97adb1`,
which matches `PINNED_ARCHIVE_SHA256["x86_64"]`, so this is exactly the build Fleasion installs.

- `bin/rosemary`: thin **x86_64**, `LC_VERSION_MIN_MACOSX **26.5.0**`. This corrects an earlier read of
  this file that said 10.12: the main executable itself declares macOS 26.5 as its minimum, and dyld
  refuses to load an image whose minimum OS is above the host. On 10.15.8 the runtime does not start at
  all, before any Roblox or Vulkan code runs.
- `lib/libMoltenVK.dylib` in the same archive: both slices `LC_BUILD_VERSION platform=macOS
  minos=**12.0.0** sdk=26.5`. `_rosemary_environment` always points `ROSEMARY_VULKAN_LIBRARY` at it, and
  Rosemary presents the guest through Metal→Vulkan (binary strings: "no Vulkan library found; install
  MoltenVK ... or set ROSEMARY_VULKAN_LIBRARY"; `usage.md`: "the presentation mode used by Vulkan in
  Rosemary's Metal translation"). Even if the launcher were swapped out, the renderer cannot load below
  12.0.
- `usage.md` also documents that `builtin` Objective-C is the cross-platform compatibility layer
  ("can only talk to cross platform reimplementations") and that a prefix downloads the MiniDarwin base;
  that base's minimum OS is still not declared anywhere in this repo or in the archive.
- **The managed-Rosemary path cannot work on macOS 10.15.8 Intel as shipped.** The blocker is the
  runtime's own minimum OS, not a FastFlag, a privilege, or Roblox's certificate checks.
- `ROSEMARY_OBJC=builtin`/`ROSEMARY_LIBC=builtin` are mandatory for interception ("managed Fleasion
  launch requires a prefix, builtin runtimes and IPC"), so the native-ObjC shortcut that might avoid the
  builtin AppKit/Vulkan stack is not available to Fleasion.
- `ROSEMARY_PREFIX_SETUP=download` also fetches a MiniDarwin base (`minidarwin-rootfs-x86_64-r17`) whose
  minimum OS is not declared anywhere in this repo: an unverified second risk.
## 4. Why not rely on a CA only?

Python did not drop the CA on macOS (`_splice_ca_patch_unneeded` → False for `IS_MACOS`); the managed
launch simply stops using it. Splice keeps Roblox's genuine chain and decrypts with the client's own
secrets, so a post-handshake check — pinning or anything else — sees the real Roblox certificate and has
nothing to reject. **No pin list or macOS pinned key is documented in this repo**; the only pinning
statement is Sober's bootstrap client (`utils/platform_linux.py:190`), not the macOS Player. The flag
involved is only `DFFlagHttpUseEmbeddedCaCerts` (embedded bundle vs keychain), and nothing here
disables pinning. Your log (handshake OK, then 0-1 ms close, no request, no alert) fits a
post-handshake client check, but its cause is not visible from this code.
## 5. What the Rust port needs, in order

1. Keep the CA listener for the native fallback; routing already works (handshakes complete).
2. A real-TLS splice transport (`proxy/splice.py`, `tls12_records.py`, `tls_records.py`): tunnel,
   verbatim handshake relay, TLS 1.3/1.2 record decrypt/encrypt from recovered secrets, and
   close-never-bypass when keys are missing on darwin.
3. Wire `platform_macos/src/rosemary.rs` (installer, `MemoryChannel`, env, prefix already ported) into
   the app: own the managed session, expose `secrets_for(client_random)` to the proxy.
4. Per-connection key lookup (10 s budget, `CLIENT_RANDOM`, traffic-secret labels) and TLS 1.2 key
   derivation.
5. GUI: consent, Rosemary launch button, `macos_rosemary_enabled` gate, no CA patch on that path.
6. Settle this Mac first: with MoltenVK 12.0 the runtime is unusable on 10.15.8, so either an upstream
   10.15-capable Vulkan/Metal path exists, or only the CA path is left — and then whether Roblox 0.749
   pins decides if it can work at all.

## 6. Verdict

**No. Python's macOS path (managed Rosemary with real-TLS splice) cannot work on macOS 10.15.8 Intel.**
The pinned `bin/rosemary` requires macOS 26.5 and its MoltenVK requires 12.0; both are below the host
and dyld rejects the image. This is not a permission problem: the Python path needs no root, no
`task_for_pid`, no SIP change, no re-signing and no modification of `Roblox.app`, and the Rust port of
the installer, `MemoryChannel` and env already exists in `platform_macos/src/rosemary.rs`. It simply
needs a newer macOS to run.

What porting the splice would take, and why it was not started:

- The splice transport itself (`proxy/splice.py`, `tls_records.py`, `tls12_records.py`) is portable
  pure logic; what it needs is the key source. Without a managed runtime there is no
  `FLEASION_ROSEMARY_IPC_FD` channel, and the only alternative key source is reading Roblox's memory,
  which needs `task_for_pid` (root or a signed `get-task-allow` helper) and is a separate STOP.
- Making the pinned runtime run on 10.15.8 would mean rebuilding Rosemary from source against a 10.15
  SDK with an older MoltenVK, re-applying the Fleasion IPC patch, and proving that its interpreter,
  ObjC shim and Metal translation behave on 10.15 at all. Nothing in this repo or the release declares
  that combination as supported, and it cannot be tested on this Linux VM.

### Partial options that still work on 10.15.8

- **CA path as it stands** (already shipped): `ssl/cacert.pem` + keychain trust + forced
  `DFFlagHttpUseEmbeddedCaCerts=False`, with the certificate self-test and audit. This is how every
  traffic-dependent feature can still work — *if* the client accepts our chain. The user's symptom
  (handshake completes, connection closes 0–1 ms later, no request) is consistent with a
  post-handshake client check, and no FastFlag that disables pinning is documented in this repo.
- **Everything that does not touch Roblox's TLS traffic**: FastFlag profiles, framerate cap, custom
  fonts, static FastFlag catalog, config/replacement editing, cache and export of assets already on
  disk, and now the certificate-flag/literal report (`ROBLOX_SECURITY_HEADER`).
- **A newer Mac (12+, ideally 26.5+) or a macOS 12+ VM** would let the pinned runtime load unchanged;
  the Rust installer and channel are already there for wiring at that point.
- A **client-side check that never involves Roblox's TLS** cannot be tested from this VM: the phase 2
  scan has no Roblox binary to read here, so no flag name could be confirmed and no flag was changed.
