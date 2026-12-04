# Fleasion Rust v0.1.14

## What's new in 0.1.14

- **The CA self-test no longer switches a healthy host off TLS 1.3.** The
  per-host TLS fallback treats a connection that completes the handshake and
  then closes without a single byte of plaintext as the client rejecting the
  certificate. The self-test does exactly that on purpose: it opens a `CONNECT`
  tunnel, checks the leaf the proxy presents and leaves without sending a
  request. Two of those per host were enough to pin all eight intercepted hosts
  to `TLS 1.2 only` on every run, so the log looked like Roblox had rejected
  eight certificates when nothing had rejected anything. The probe now sends
  `User-Agent: Fleasion self-test` (exported as
  `selftest::CONNECT_USER_AGENT`), and an intercepted session carrying that
  header is logged as a probe instead of being counted. A real client that
  leaves silently still counts, so the fallback keeps working for the case it
  was written for. Covered by a new loopback test: three probes leave the host
  on its configured version, and two genuine silent clients still switch it.

## What's new in 0.1.13

- **The macOS launch log now records the trust state before Roblox starts.**
  Right after the launch pass patches the bundle and before the Player is
  opened, the env-proxy launcher re-reads every
  `ClientSettings/ClientAppSettings.json` it wrote and every `ssl/cacert.pem` it
  manages. One `Pre-launch trust record:` line carries each path, the
  `DFFlagHttpUseEmbeddedCaCerts` value, whether the forced value survived, and
  whether the proxy CA fingerprint is present in each bundle, so the line can be
  copied straight out of the log. The launch button logs the same line for both
  routing modes, at warning level whenever a file is missing the flag or the CA.
  A `TlsVerificationFail` on `clientsettingscdn.roblox.com` can then be read
  against exactly what the Player saw before its first settings fetch.

## What's new in 0.1.12

- **The ClientSettings cache now settles after a FastFlag edit.** A snapshot
  re-rendered for a changed flag set is written back to the cache, and a fresh
  representation fetched after a held poll wakes is stored too. Before this,
  every later poll re-rendered the old snapshot and answered `200`, so a client
  that already had the new flags never received a `304` again; the re-render
  write-back uses `update_render`, which only replaces the snapshot it was built
  from, so a concurrent newer upstream response is never overwritten. Covered by
  a new loopback test: a held conditional poll wakes when `settings.json`
  changes, the refetch is served and cached, the next poll hands out the new
  validator, and that validator settles to `304` without another upstream hit.

## What changed from the new upstream commits

- **Unchanged ClientSettings polls are held instead of answered instantly.**
  Ported from upstream `f61d405`. The proxy now keeps a bounded local snapshot
  of the two `clientsettings` hosts (8 variants, 8 MiB, revalidated every
  120 s), answers a matching `If-None-Match`/`If-Modified-Since` locally with
  `304`, and holds an unchanged cached reply for up to 4.5 s, waking when the
  FastFlag set or the delivery generation changes. Roblox polls every frame
  because Fleasion always sends `DFIntSecondsBetweenDynamicVariableReloading=0`,
  so this removes thousands of upstream requests per minute. First fetches,
  stale validators and changed overrides are still answered immediately, and a
  query-string or `Origin`/`Cookie` variant is never served another's body.
- **Rosemary is not enabled on this Mac.** Upstream now ships a verified,
  task-inspectable Rosemary runtime built for macOS 10.12+ instead of 26.5.
  Measured from the pinned archive: `bin/rosemary` is
  `LC_VERSION_MIN_MACOSX 10.12.0`, but the bundled `libMoltenVK.dylib` is
  `LC_BUILD_VERSION minos 12.0.0`, which cannot load on 10.15.8, and native
  Metal passthrough is still called incomplete for Intel. The Proxy tab now
  says "Roblox interception through Rosemary requires macOS 12.0 or later" and
  no Rosemary installer, launcher or updater code was added.
- **The unresolved `TlsVerificationFail` is not affected.** The hold runs only
  after a complete request has been parsed, so it cannot change a connection
  Roblox closes right after the handshake.

## What's new in 0.1.10

- **The dashboard is rebuilt to match the Python UI.** Every tab now follows
  `src/fleasion/gui/` section for section: the Replacer, Scraper, Modifications,
  Subplace Joiner, Miscellaneous, Proxy and Settings tabs carry the same sections,
  labels, widget order, columns, context menus and dialogs, and the About window is
  Python's card. Controls whose feature the Rust build does not have are disabled
  and say "Not available in this build" on hover.
- **The theme is the Qt build's dark palette.** Window `#323232`, recessed surfaces
  `#242424`, group boxes `#272727` with a `#3a3a3a` hairline, text `#f0f0f0`,
  disabled text `#828282` and the `#308cc6` accent, on Qt's 6pt spacing grid with
  Fusion-like 4pt buttons and 13pt body text. No translucency or blur.
- **Nothing is clipped at the 860x560 minimum window.** The tab strip moves its
  certificate summary to a second line when the strip plus the summary would not
  fit, the Scraper's nine columns now sit in a horizontal scroll area instead of
  running off the right edge, and panels are sized from their content.

## Verification

- `cargo fmt --all` and `cargo check --workspace --all-targets --target
  x86_64-apple-darwin` are clean.
- `cargo test -p fleasion-gui --target x86_64-unknown-linux-gnu` passes (60 tests).
- No screen was available on the build machine, so the palette, the tab strip's
  two-line fallback and the Scraper scroll strip have been reviewed in code and by
  the compiler, not looked at.
