# Fleasion Rust v0.1.3

## What's new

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
