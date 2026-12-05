# ROUTING5 — why the managed macOS launch dies at ~5.2 s, and what was measured

Date: 2026-12-05. Baseline session: Player log
`0.749.0.7491426_20261204T235106Z_Player_ce14b_last.log`, exit at ~5.2 s.

## 1. The Player log answers the first question

```
23:51:06.703  Warning  settingsUrl: https://clientsettingscdn.roblox.com/v2/settings-compressed/application/MacDesktopClient/<hash>.dcz
23:51:06.764  Error    fetch flag exception: HttpError: TlsVerificationFail
23:51:06.764  Error    Failed to access version URL .../v2/client-version/MacPlayer, Http status code: 0
23:51:06.769  Error    fetch flag exception: HttpError: TlsVerificationFail
23:51:10.198  Warning  TelemetryBatchManager: pending request not found
```

`~/Library/Logs/DiagnosticReports/` holds no `RobloxPlayer` report for that time
(only `freebuff`, `bun`, `codebuff`). So this is **not a native crash and not a
signal**: the Player makes its first settings fetch, has the certificate
rejected, idles for ~4.4 s and exits. The eight zero-byte connections in
Fleasion are one cause, not eight — a client that rejects the chain completes the
TLS handshake and then sends nothing.

## 2. Variants tried in the Linux VM, and what each showed

| Variant | Result |
|---|---|
| TLS matrix, 14 client behaviours against Fleasion's exact context (`CERT_NONE`, min 1.2, max 1.2, ALPN `http/1.1`, own CA) | cipher suite, ALPN `h2` only / `h2,http/1.1` / none, no SNI, single AES-128-GCM suite, session resumption, cap 1.3 — **all delivered the request**. Only an untrusted CA, a SAN mismatch, or a client requiring TLS 1.3 produced "nothing arrived". |
| Certificate audit, all 8 `INTERCEPT_HOSTS`, Python's own cert code | default multi-host cert carries all 8 SANs; every host accepted by a strict TLS 1.2 client; per-host leaves correct |
| Python's real bundle writer (`_upsert_fleasion_ca_in_cacert`) over a 223 KB bundle | healthy: 114 certs, 1 current Fleasion block, `healthy: True`; `openssl verify -CAfile <bundle> -verify_hostname clientsettingscdn.roblox.com` **OK**, also OK against the bare CA |
| **Live wire probe** against the real `FleasionProxy` (explicit/env-proxy mode), CONNECT + strict-verified TLS for all 8 hosts | all 8 present `intercept-default` over TLS 1.2, SAN covers each host, chain **accepted**; `clientsettingscdn.roblox.com` answers `HTTP/1.1 200 OK`, `apis`/`gamejoin`/`thumbnails` 404, CDN hosts no response (no upstream configured) |
| CONNECT tunnel keep-alive, real proxy, two requests on one tunnel | request 2 answered; EOF only when the upstream closes → the ephemeralcounters broken pipe follows the Player dying, it does not cause it |
| `DFFlagHttpUseEmbeddedCaCerts` forcing (both values) | dead end before any launch: Roblox honours only its ~20-name local allowlist from `ClientAppSettings.json` and this name is not on it (`ROUTING3.md` §1), while delivering it in a settings *response* is circular — the response arrives over the connection that is failing. `tests/test_certificate_flags.py` pins the deliberate preserve-upstream policy. |

## 3. What this eliminates

Chain, hostname/SAN, signature, validity, ALPN, cipher suite, SNI, TLS 1.2 vs
1.3 ceiling for clients that accept 1.2, session resumption, the bundle Python
writes, and the live serving path are all measured healthy. The divergence is
therefore on the Player's side of verification: either it consults a trust store
that does not contain our root, or the store entry exists but the macOS trust
*setting* was never applied (a cert's presence in `login.keychain-db` is not the
same as a root trust setting `SecTrust` honours), or the Player does not read the
patched `ssl/cacert.pem` at all for this fetch.

## 4. What this VM could not do

The launch loop cannot run here, and no output should be read as one: this host
is Ubuntu (`Linux … x86_64`, `platform = linux`), with **no `/Applications`**,
no `Roblox.app`, no `RobloxPlayer`, no `~/Library`, and none of `security`,
`osascript`, `log`, `launchctl`, `sw_vers`. Launching the Player, capturing a
fresh Player log, `log show`, and a keychain trust install are all impossible in
this environment, so no warmup or trust fix could be validated by a real launch.

## 5. The decisive next steps on a Mac (each one discriminates)

1. **Warmup / passthrough to isolate trust.** Turn the custom-FastFlag feature
   off for one launch: `excluded_hosts.update(CUSTOM_FFLAGS_INTERCEPT_HOSTS)`
   then routes `clientsettings(.cdn)` through the tunnel instead of terminating
   TLS, so the Player sees the real Roblox chain. If `TlsVerificationFail`
   disappears, trust is the sole blocker and the fix is trust delivery; if it
   persists, the settings host was never the cause.
2. **Why macOS rejected it:**
   `log show --last 20m --predicate 'process == "RobloxPlayer"' --info | grep -iE "trust|anchor|certificat|tls"`
3. **Is the bundle itself trusted by a client?**
   `curl -sv --cacert /Applications/Roblox.app/Contents/Resources/ssl/cacert.pem --noproxy "" --proxy http://127.0.0.1:58443 https://clientsettingscdn.roblox.com/v2/client-version/MacPlayer`
4. **Store selection / trust setting:**
   `security find-certificate -a -c "Fleasion Proxy CA" -Z ~/Library/Keychains/login.keychain-db`,
   then a system-domain comparison:
   `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <proxy_ca>/ca.crt`
   If the Player works only after this, the defect is in
   `proxy/master.py::_install_ca_into_macos_login_keychain` (user domain only),
   not in any TLS configuration.
5. **Different `cacert.pem`:** confirm the patched file belongs to the bundle the
   managed launch actually runs (`/Applications/Roblox.app`, passed as `--native`
   by `macos_rosemary_launcher.launch_managed`), and check the AppleBlox/Froststrap
   snapshot copies are patched before the Player starts rather than after.

## 6. Static analysis of the real Player build (no Mac required)

Downloaded the exact build from `setup.rbxcdn.com/mac/version-b1d67a8b6a484cff-RobloxPlayer.zip`
(160 MB, `client-version/MacPlayer` confirms `0.749.0.7491426`) and scanned
`RobloxPlayer.app/Contents/MacOS/RobloxPlayer` (Mach-O x86_64, 126,100,336 B):

| Probe | Result |
|---|---|
| `SecTrustEvaluate`, `SecTrustEvaluateWithError`, `SecTrustSetAnchorCertificates`, `SecTrustCopyAnchorCertificates`, `SecTrustSettings*`, `kSecTrustSettingsResult`, `SecPolicyCreateSSL` | **0 occurrences each** — the Player never asks macOS to validate a chain |
| `Security.framework` | linked, but only for non-TLS services (`SecItemCopyMatching` ×2) |
| `SSL_CTX_load_verify_locations`, `X509_verify_cert` | present — BoringSSL validates against a **file** store |
| `BEGIN CERTIFICATE` literals inside the binary | **151** |
| certs in the shipped `Resources/ssl/cacert.pem` | **151**, and **all 151** first base64 lines appear inside the binary |
| log strings | `[DFLog::RbxTransportTls] Loading trusted CA certificate from {}`, `SSL_CTX_load_verify_locations: {}`, `Failed to allocate embedded CA certificate store`, `Failed to load embedded CA certificates` |

So the "embedded CA certs" of `DFFlagHttpUseEmbeddedCaCerts` are a **compiled copy of
the same 151-cert Mozilla bundle** that ships as `ssl/cacert.pem`. With the live
value `True`, the Player validates against the compiled copy; editing the file
changes something it does not read, and a keychain entry cannot matter at all
because no `SecTrust` call exists. That is exactly the observed
`TlsVerificationFail`, and it explains why every chain-level check on Fleasion's
side passes.

The Player's own log names the store it used: grep the baseline Player log for
`RbxTransportTls` / `Loading trusted CA certificate from` — that line is the
direct evidence of which CA file (if any) was loaded.

## 7. Variant implemented: launch warmup passthrough

`FLEASION_MACOS_LAUNCH_WARMUP_SECONDS` (default unset/0 = current behaviour).
When set, a managed macOS launch arms `ProxyMaster.begin_macos_launch_warmup()`
immediately before `launch_managed_process`. The window adds every
`INTERCEPT_HOSTS` entry to the proxy's exclusion set, so CONNECTs for those hosts
are **tunnelled** instead of TLS-terminated, then a timer restores the exact
pre-warmup exclusion set so later traffic is intercepted again. A re-arm keeps the
original baseline, so overlapping windows cannot leak an exclusion.

Files: `proxy/master.py` (`macos_launch_warmup_seconds`,
`begin_macos_launch_warmup`, `_end_macos_launch_warmup`,
`macos_launch_warmup_remaining`, timer cancel in `stop()`),
`utils/macos_rosemary_launcher.py` (arms it just before the guest starts),
`tests/test_macos_launch_warmup.py` (six tests: env parsing, arm/restore,
off-macOS refusal, zero window, re-arm baseline, timer expiry).

Runtime evidence from this VM against the live CDN, using the real proxy:

```
WARMUP (excluded, tunnelled): TLSv1.3 subject='corp.roblox.com' issuer='DigiCert Inc'
  -> HTTP/1.1 200 OK {"version":"0.749.0.7491426",...}
ARMED  (intercepted):         VERIFY FAILED: unable to get local issuer certificate
```

The second line is the Player's `TlsVerificationFail` reproduced locally: a client
whose trust store is the public roots rejects the intercepted leaf, and accepts
the genuine chain when the host is tunnelled.

What this does and does not fix: the warmup makes the first settings fetch
succeed, which is the fetch whose failure kills the launch. It does **not** make
the Player trust our leaf afterwards — while `DFFlagHttpUseEmbeddedCaCerts` keeps
its upstream value the Player validates against the compiled 151-cert store, so
any later intercepted connection (assetdelivery, gamejoin, CDNs) fails the same
way once the window ends. The durable options are therefore:

1. run the window long enough to cover asset loading, i.e. treat warmup as the
   product behaviour for the Player session, and
2. prefer the splice transport on macOS (`_use_splice_transport`, no CA at all) so
   nothing depends on the Player's trust store, or
3. find a way to make the Player read the file store at startup — the local
   `ClientAppSettings.json` allowlist question is still open.

## 8. Fix shape, once step 1 or 4 identifies the cause

- If trust delivery: install the root in a domain `SecTrust` honours (or verify
  and fail loudly before launch when the trust setting is not effective), and
  keep the bundle patch as the second path.
- If store selection: force the store that demonstrably contains our root, which
  cannot be done through `ClientAppSettings.json` — it needs the settings
  response, so the first fetch must already be trusted by another means.
