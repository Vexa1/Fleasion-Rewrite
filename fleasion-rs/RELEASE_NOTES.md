# Fleasion Rust v0.1.7

## What's new in 0.1.7

This release moves the start-up scan of the Roblox Player binary off the UI
thread, so starting the app and copying a diagnostic report no longer freeze.

- **The scan runs in the background.** After the window is shown, a dedicated
  thread with the background quality-of-service class reads the Player binary;
  before this it ran inside the start-up audit and inside "Copy diagnostic
  report", on whatever thread called them. The Log tab shows
  "Scanning Roblox binary..." with a spinner while it runs.
- **Only the string sections are read, in chunks.** `__TEXT,__cstring` and
  `__TEXT,__const` are read 4 MiB at a time instead of loading the whole
  executable, with a 20 s time limit and a 512 MiB byte limit; hitting either is
  logged and reported. A binary whose sections cannot be located falls back to
  the whole file within the same limits.
- **Results are cached.** The app cache now holds `roblox_security_scan.json`,
  keyed by binary path, file size, modification time and the Roblox version from
  the app bundle. An unchanged install is not scanned again; an update, a
  replaced binary or a touched file re-scans. The log records the file size, how
  long the scan took and whether the cache was used.
- **The report never waits.** "Copy diagnostic report" uses the cached or
  partial result: it writes "scan is still running" while the worker is busy and
  "scan is not available" with the reason otherwise.
- **One scan at a time, cancel on exit.** A second start is refused while a scan
  runs, and quitting cancels the worker between reads.
- **The section scan lists flag-shaped names rather than decoded registration
  records.** Names are collected from the text sections, so the report's record
  count reads 0 and the flag list comes from what the strings show; the old
  whole-binary structured decode remains available as
  `roblox_security::scan` for callers that can afford it.

## What's new in 0.1.6

This release makes the diagnostics say what this Player build actually contains,
and keeps every generated certificate inside its issuer's validity window.

- **The report now lists the Player's certificate FastFlags.** At start-up the
  app scans the installed
  `/Applications/Roblox.app/Contents/MacOS/RobloxPlayer` with the ported Mach-O
  static decoder and keeps every registration whose name contains `Cert`, `Ca`,
  `Tls`, `Ssl`, `Pin`, `Verify`, `Curl`, `Embedded`, `Trust` or `Http`. It states
  whether `DFFlagHttpUseEmbeddedCaCerts` exists in that build, and searches the
  same bytes for `cacert.pem`, `ssl/`, `pinned`, `PINNEDPUBLICKEY`, `pin-sha256`
  and similar, with hit counts and short contexts. The full list goes to the
  verbose log; the new "Roblox certificate flags" section carries it into
  "Copy diagnostic report".
- **A root is backdated a day and leaves stay inside it.** The CA's `notBefore`
  is now one day in the past instead of five minutes, and each leaf's validity
  is clamped to the CA's window, so a leaf can neither start before its issuer
  nor outlive it. Apple's 398-day rule is still respected (leaves ask for 397).
- **Splice routing is not ported.** The pinned Rosemary runtime declares macOS
  26.5 for its own binary and 12.0 for MoltenVK, so Python's managed
  Rosemary-plus-splice path cannot load on macOS 10.15.8. `ROUTING2.md` records
  the parsed evidence and the options that remain; no FastFlag was changed and
  no pinning experiment was possible, because the Player binary is not present
  on the build host.

## What's new in 0.1.5

This release fixes the two failure modes behind a `TlsVerificationFail` that
survived a certificate reset: leaves signed by a CA the bundles no longer held,
and self-tests that could not run on macOS's own tools.

- **The proxy reloads its CA after a reset.** The listener used to keep the CA
  it loaded at start, so "Reset certificates" replaced the CA on disk and in
  every `cacert.pem` while the proxy kept signing with the old key — rustls then
  reported `BadSignature` and curl `self signed certificate in certificate
  chain`. The signer now lives behind a lock and is swapped immediately after a
  reset or regeneration, with a fresh leaf cache; regenerating a CA also deletes
  the cached leaf files.
- **CA certificate and key are always a matched pair.** At load time the
  certificate's public key is compared with the private key's; a mismatch is
  logged with both fingerprints and both are regenerated.
- **Leaves are tied to their issuer.** Each cached leaf records the fingerprint
  of the CA that signed it (in memory and in a `.crt.issuer` sidecar) and is
  rejected if it was issued by another CA; every new leaf's authority key
  identifier and signature are verified against the CA before it is served.
- **Fingerprints at start and on every reset.** The log now shows the CA
  certificate, certificate public key, signing key, the CA in each
  `ssl/cacert.pem` and the CA in the login keychain, each marked match or
  mismatch, plus the issuer fingerprint of every leaf served.
- **The self-tests now actually run on macOS.** `openssl verify` no longer uses
  `-verify_hostname` (LibreSSL on 10.15 answers with its `usage:` text), the
  hostname is checked from the leaf's SAN, full tool output is logged, and
  `curl` checks all eight intercepted hosts trusting only the patched
  `cacert.pem`.
- **Real error text in the dashboard.** Every host/client cell shows the
  client's own error, not just PASS/FAIL/SKIP, and "Launch anyway" is labelled
  as likely to fail with `TlsVerificationFail`.
- **Automatic repair and re-check.** A single failing check resets the
  certificates once per run (skipped checks do not count), reloads the signer
  and re-runs the whole sweep, logging both results.

## What's new in 0.1.4

This release is the certificate side of the `HttpError: TlsVerificationFail`
launch failure: Fleasion now checks its own certificate the way Roblox does, and
can repair a broken install without reinstalling.

- **Live connection forensics.** Every intercepted connection logs how long it
  lived after the handshake, the bytes in each direction, who closed first and
  the first request head, so a client that rejects the certificate is visible as
  "closed 1 ms after the handshake, 0 bytes in".
- **Certificate audit against `certs.py`.** CA and leaf fields, extensions,
  criticality, key identifiers and lifetimes are printed in the report; leaves
  now span exactly 397 days from a one-day backdate because Apple's TLS policy
  rejects anything over 398. Stale leaves signed by a replaced CA are deleted.
- **Self-test before a launch.** rustls, `/usr/bin/openssl` and `/usr/bin/curl`
  verify all eight intercepted hosts through the real proxy certificate, shown as
  a PASS/FAIL/SKIP grid. Only the two ClientSettings hosts block a launch, and a
  "Launch anyway" button stays available.
- **Every macOS patch location is written and logged**, including the
  `Contents/MacOS/ClientSettings/ClientAppSettings.json` that AppleBlox rewrites,
  with a launch guard that puts the flags back during the first 30 seconds of a
  launch.
- **TLS behaviour now matches the Python proxy**: TLS 1.2 only on the
  client-facing side (Auto and TLS 1.3 only are selectable), ALPN `http/1.1`,
  no session tickets. A host that closes twice right after the handshake is
  retried with the other TLS version, and the version that works is logged.
- **Keychain trust is audited**: `security dump-trust-settings` (user domain),
  `security verify-cert` for the CA and a leaf, and duplicate or stale Fleasion
  CAs are removed before the current one is trusted. The admin and system
  domains stay untouched, exactly like the Python proxy.
- **Reset certificates.** One button removes every Fleasion CA from the login
  keychain and every `cacert.pem`, deletes the cached leaves, mints a fresh CA
  and re-installs it, then re-runs the self-tests. It also runs automatically
  (once) when the start-up self-test fails.

## What's new in 0.1.3

- **Diagnostic logs you can paste into a bug report.** Every line now carries a
  UTC timestamp with milliseconds, a level (`DEBUG`/`INFO`/`WARN`/`ERROR`) and a
  component tag (`launch`, `proxy`, `tls`, `cert`, `keychain`, `fflag`,
  `scraper`, `helper`), for example
  `2026-12-03 21:45:30.123 INFO  [tls] TLS handshake OK for clientsettings.roblox.com:443; TLSv1_3; cipher TLS13_AES_256_GCM_SHA384; 41 ms`.
- **Nothing secret is logged.** Cookies, `.ROBLOSECURITY`, auth tickets,
  `Authorization` headers, query tokens and passwords are replaced with
  `<redacted>`, and request query strings are never written out.
- **Copy diagnostic report.** One button copies version and build, macOS version
  (`sw_vers`), CPU arch, Roblox version and path, running Roblox processes
  (`pgrep -fl`), the proxy listen address and routing mode, the current settings
  and the last 300 log lines.
- **CA and launch forensics.** At startup and on every proxy start Fleasion logs
  the SHA-256 fingerprint of its CA, of the CA in every Roblox
  `ssl/cacert.pem`, and of the copy in the login keychain with `MATCH`/`MISMATCH`,
  the key type, size and validity dates, each file's path, size and modification
  time, the CA backup location, the `DFFlagHttpUseEmbeddedCaCerts` value and the
  file it was written to, and the `security verify-cert` result.
- **Launches are traced end to end.** The exact `open`/`launchctl` command
  (redacted), every proxy environment variable set, each step's exit status,
  every retry, the PID Roblox ended up with, and whether that process really has
  the proxy environment (`ps eww`).
- **Every proxy connection is traced.** Client address, CONNECT target,
  intercepted vs passed through, SNI, ALPN, TLS version and cipher, handshake
  duration, and on failure the exact TLS error including the client alert name
  (`unknown_ca`, `bad_certificate`, `certificate_unknown`, …). Intercepted
  requests log method, host, path, status, bytes and duration; asset batches log
  how many assets were found.
- **Every external command is logged** (`security`, `networksetup`, `open`,
  `launchctl`, `osascript`, `ps`, `pgrep`, `kill`) with arguments, exit code and
  the first 500 characters of stdout and stderr.
- **Verbose logging toggle** in Settings (on by default). Logging goes through a
  bounded channel to a background thread, so a slow disk never stalls the proxy.
- Session logs are still written to
  `~/Library/Application Support/Fleasion/logs/fleasion-<timestamp>.log`, newest
  five kept.

**Requirements:** macOS 10.15.7+ (x86_64 only).

**How it works:** Env Proxy mode; after the proxy is running, press **Launch Roblox** in the app.

**Certificate:** Fleasion trusts its certificate in the login keychain, so a password prompt appears on first start.

**First launch:** right-click the app and choose **Open** (the app is not notarized).

**Not tested on a real Mac yet.**
