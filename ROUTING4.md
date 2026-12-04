# ROUTING4: DFFlagHttpUseEmbeddedCaCerts on Roblox 0.749.0.7491426 (macOS)
## The flag exists; the v0.1.11 "absent" scan was a false negative
Scanned official `mac/version-b1d67a8b6a484cff-RobloxPlayer.zip` for LIVE MacPlayer
0.749.0.7491426 (`RobloxPlayer`, 126,100,336 B, Mach-O x86_64; all 2,265,910 strings,
case-insensitive EmbeddedCa/EmbeddedCert/TrustStore/SystemCert/CertBundle/CertificateStore/CaCert).
- Literal `DFFlagHttpUseEmbeddedCaCerts`: 0 hits, which means nothing — binaries never store
  prefixed names (`DFFlag`/`FFlag`/`DFInt`/`FInt`/`DFString`/`FString` each occur once; prefixes
  are composed at runtime).
- Catalog entry `HttpUseEmbeddedCaCerts` at offset 110,695,772, beside "Failed to allocate
  embedded CA certificate store" and "Failed to load embedded CA certificates".
- Port decoder `fflag_static::scan_binary` with Roblox's live inventory: 4,930 flags from 17,191
  records, resolving `DFFlagHttpUseEmbeddedCaCerts`.
- Live `MacDesktopClient` settings (26,475 flags): `DFFlagHttpUseEmbeddedCaCerts = True`. No
  renamed successor; the only other cert-adjacent name is `FFlagWindowsInstallerForceUpdateCacert`.
## Pinning: no evidence
No `pin-sha256`/`HPKP`/`PublicKeyPins`/pinned-key strings (`pinnedKeys` = `RbxStorage::PinManager`,
`*_spki_*` = OpenSSL encoders). `TlsVerificationFail` is a plain HTTP error enum beside
`SslConnectFail`: ordinary certificate verification. A chain rejected after Finished (TLS 1.3:
server sees a finished handshake, no request follows) fits that, not proof of pins.
## Unexplained, untestable here
The client reads local settings (`LoadClientSettingsFromLocal group: "%s"`,
`flag_cache_backup.dat`, symbol `RBX::ClientAppSettings`) and ships `ssl/cacert.pem` (248,842 B)
and `CaCertPemPathGuard`. Unknown: whether that layer outranks the server document (True) before
the first fetch, and which store the failing handshake used. No macOS/Roblox in this VM.
## Downgrade: not realistic
Only the LIVE upload id is exposed and old builds are addressed by per-build hash, so they are
unreachable; the installer re-fetches LIVE. Fleasion pins no Roblox version (`roblox_dirs.py` has
0 version checks; the only `minimum_version` hits are TLS 1.2 in `proxy/master.py`).
## Verdict
Certificate interception is not ruled out on this build: the flag exists and is a real switch
published as True, so `False` still selects Roblox's file trust store. The 0-1 ms close is a
verification failure of our chain, or trust that never reached the process, not compiled-in
pinning. No code change or release: nothing here proves a fix, and a speculative one must not
ship. Next step needs the Mac: log `[FLog::ClientSettings] LoadClientSettingsFromLocal` and the
effective flag value before the first `settingsUrl` fetch.
