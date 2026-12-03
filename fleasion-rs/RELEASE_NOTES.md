# Fleasion Rust v0.1.2

## What's new

- **Fixed `HttpError: TlsVerificationFail` on Launch Roblox.** The local CA and
  every leaf certificate are now RSA-2048 with `sha256WithRSAEncryption`, the
  same key type, subject, extensions, validity and SANs the Python build uses,
  so Roblox accepts the certificate in its own `ssl/cacert.pem` again.
- The CA in `ssl/cacert.pem` (bundle and installer copy) is always the CA the
  proxy signs with: stale Fleasion blocks are removed first, the current one is
  appended once, and the file is re-read so both SHA-256 fingerprints are
  compared and logged.
- A stale Fleasion CA is removed from the login keychain before the current one
  is trusted, and `security verify-cert` confirms the trust.
- Startup self-test: Fleasion completes a TLS handshake with its own proxy for
  `clientsettings.roblox.com` trusting only the certificate read back from
  Roblox's `cacert.pem`. If that fails, the reason is shown in the dashboard and
  Launch Roblox is blocked instead of failing inside Roblox.
- A new CA is only generated when none exists; the Roblox patch and keychain
  trust are then re-applied automatically.

**Requirements:** macOS 10.15.7+ (x86_64 only).

**How it works:** Env Proxy mode; after the proxy is running, press **Launch Roblox** in the app.

**Certificate:** Fleasion trusts its certificate in the login keychain, so a password prompt appears on first start.

**First launch:** right-click the app and choose **Open** (the app is not notarized).

**Not tested on a real Mac yet.**
