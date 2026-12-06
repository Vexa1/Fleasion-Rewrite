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

`FLEASION_MACOS_LAUNCH_WARMUP_SECONDS` (default 30 s on a managed macOS
launch; `0` restores cold interception; capped at 600 s; a malformed value falls
back to the default rather than silently disabling the window).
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

## 8. Variant implemented: trust-store switch delivered in the response

The Player selects its CA store from `DFFlagHttpUseEmbeddedCaCerts`, whose live
upstream value is `True`. A managed macOS launch therefore now delivers
`False` inside the ClientSettings document the proxy already rewrites, which is
the only channel Roblox applies without an allowlist (ROUTING3 §2).

Implementation:

- `proxy/addons/custom_fflags.py`: `EMBEDDED_CA_FLAG` /
  `EMBEDDED_CA_FLAG_VALUE`, `CustomFFlagModifier(force_ca_flag=...)`,
  `forced_flags()`, `delivers_flags()`. The forced flag is applied **after** the
  user's disabled-list filter, so a disabled entry cannot strip the switch and a
  user-supplied `True` cannot override it.
- `proxy/master.py`: passes `force_ca_flag=IS_MACOS`, so only a macOS proxy forces
  the switch; every other platform keeps the upstream value.
- `proxy/server.py`: the three delivery gates were `custom_fflag_modifier.is_enabled()`,
  i.e. the switch was only delivered when the user had enabled custom FastFlags.
  With FastFlags off (the default) the rewrite never ran. They now use
  `delivers_flags()`.

In-VM evidence, real proxy against the live CDN, `force_ca_flag=True`, custom
FastFlags **disabled**:

```
WARMUP  peer: TLSv1.3 issuer='DigiCert Inc'
WARMUP  status: HTTP/1.1 200 OK payload_bytes=1540346
WARMUP  DFFlagHttpUseEmbeddedCaCerts = 'True' (tunnel: unmodified upstream document)
ARMED   peer: TLSv1.2 issuer='Fleasion'
ARMED   status: HTTP/1.1 200 OK payload_bytes=1540347
ARMED   JSON parses, applicationSettings keys=26474
ARMED   DFFlagHttpUseEmbeddedCaCerts = 'False'
ARMED   delivered signature ok: True
```

The first three lines are the finding that decides the case: the tunnelled fetch
that the warmup lets through returns Roblox's document **verbatim**, with the flag
still `True`. Rewriting requires terminating TLS, and the warmup exists precisely
because terminating TLS is what the Player rejects. Delivery is therefore correct
(proven on the armed request: `False`, 26,474 settings intact, valid JSON) but it
cannot bootstrap itself: Roblox never receives it during the one window in which
it would be trusted. This closes ROUTING3 §3's chicken-and-egg question with a
measurement rather than an assumption — response delivery alone is **not** enough,
so the warmup window is the load-bearing part and is now on by default.

Consequence for the 5-second mark: the first settings fetch is the one that kills
the launch, and the tunnel now makes it succeed. Anything the Player fetches while
the window is open also succeeds over the genuine chain; once the window closes,
intercepted hosts fail again. A session that must keep loading assets for longer
than the window needs the splice transport (`_use_splice_transport`, no CA at all)
rather than a longer window.

## 9. Campaign variants and their observations

| # | Variant | Observation |
|---|---------|-------------|
| 1 | Cold interception (baseline, from the captured Fleasion log) | `HttpError: TlsVerificationFail` at 0.764 s and 0.769 s on `settings-compressed/application/MacDesktopClient`; `client-version` `Http status code: 0`; no Player crash report; process gone by ~5.2 s — a clean exit after the fatal settings fetch, not a crash |
| 2 | TLS matrix, 14 variants (cipher suites, ALPN order, no ALPN, no SNI, single suite, session resumption) | Every variant still delivered the request; the only ways to reproduce "nothing arrived" were an untrusted CA, an SAN mismatch, or a client with a TLS 1.3 floor — i.e. the zero-byte CONNECTs were client trust rejection, not handshake negotiation |
| 3 | CONNECT tunnel keep-alive | Second request on the same tunnel answered normally; EOF appeared only when the upstream closed, so the `ephemeralcounters` broken pipe follows the Player exiting, not an early proxy close |
| 4 | Live wire probe of all 8 `INTERCEPT_HOSTS` | All serve the `intercept-default` leaf over TLS 1.2 with SANs covered and `HTTP/1.1 200 OK` when the client trusts our CA |
| 5 | Player binary audit (0.749.0.7491426) | No `SecTrust*` / `SecPolicyCreateSSL` symbols; verifies via `SSL_CTX_load_verify_locations` + `X509_verify_cert`; 151 embedded `BEGIN CERTIFICATE` blocks identical to `Resources/ssl/cacert.pem` — keychain trust and bundle patches cannot affect the decision while the flag is `True` |
| 6 | Warmup only (env-gated, 6 tests) | Tunnelled settings fetch: TLS 1.3, `DigiCert Inc`, `HTTP/1.1 200 OK`; same proxy armed: `VERIFY FAILED: unable to get local issuer certificate` — the Player's failure reproduced locally |
| 7 | Warmup + response flag delivery (this change) | Armed request returns `DFFlagHttpUseEmbeddedCaCerts="False"` in valid JSON with 26,474 settings preserved; the tunnelled request returns the unmodified document with `"True"` |
| 8 | Delivery with custom FastFlags disabled | Flag was **not** applied: the response gates used `is_enabled()`. Fixed by `delivers_flags()`; after the fix the same run reports `'False'` and `signature ok: True` |

## 10. What is still needed on the Mac

One launch is the only missing datum, and it cannot be produced on this host
(`/Users`, `/Applications`, `~/Library`, `security`, `sw_vers` do not exist; the
kernel is Linux 7.0.0-38-generic). Run:

```
FLEASION_MACOS_LAUNCH_WARMUP_SECONDS=30 open -a Fleasion
```

and in the fresh Player log check `RbxTransportTls` / `Loading trusted CA
certificate from` for the store actually loaded, and that `TlsVerificationFail`
no longer appears at ~0.8 s.

Everything except launching the Player itself now runs on a real Mac; see §11.

## 11. The same investigation on a real Mac

This host cannot run any of it (`/Users`, `/Applications`, `~/Library`,
`security`, `sw_vers` are all absent; kernel `Linux 7.0.0-38-generic`), so the
campaign now carries its own Darwin harness:

- `.github/workflows/macos-trust-probe.yml` — runs on `macos-latest` through
  `workflow_dispatch`, a pull request touching the proxy, or a push that edits
  either file. It installs the pinned Python with `uv`, syncs the locked
dependencies (which builds `libfleasion` with Cargo), runs the probe, then runs
  the Darwin-sensitive test files one at a time and names any that fail.
- `.github/scripts/macos_trust_probe.py` — the probe itself: OS facts, keychain
  trust, the Player's rejection reproduced with a public-root client, the real
  proxy against the live CDN in warmup and armed states, and a Mach-O audit of
  the shipping Player.

Output from `macos-26-arm64` (macOS 26.7.2, arm64, Python 3.15.2), run 4:

```
platform: darwin
sw_vers: ProductVersion 26.7.2  BuildVersion 25G332
machine: arm64
security: /usr/bin/security   log: /usr/bin/log   codesign/otool/nm/lipo: present
system root certificates: 158
keychain trust verdict: ...certificate verification successful.
public-root client against our leaf: unable to get local issuer certificate
proxy listening on 127.0.0.1:49226
warmup tunnel: TLSv1.3 issuer='DigiCert Inc' -> HTTP/1.1 200 OK (1540346 bytes)
warmup body upstream value: DFFlagHttpUseEmbeddedCaCerts='True' (tunnel is opaque, so it cannot be rewritten)
armed intercept: TLSv1.2 issuer='Fleasion' -> HTTP/1.1 200 OK (1540347 bytes)
armed settings keys: 26474; DFFlagHttpUseEmbeddedCaCerts='False'
live MacPlayer version: 0.749.0.7491426 upload=version-b1d67a8b6a484cff
player archive: 160396112 bytes
binary: RobloxPlayer.app/Contents/MacOS/RobloxPlayer (126100336 bytes)
file: Mach-O 64-bit executable x86_64
codesign: Authority=Developer ID Application: Roblox Corporation (2CFABCH843), runtime
nm -u SecTrust: 0 reference(s)
nm -u SecPolicyCreateSSL: 0 reference(s)
nm -u SSL_CTX_load_verify_locations: 0 reference(s)
certificates compiled into the binary: 151
cacert.pem certificates: 151; identical to the compiled set: True
verdict: PASS
```

What this settles:

- Keychain trust of our CA **does** work on macOS (`certificate verification
  successful`), so the launch failure was never "the CA is not trusted".
- The compiled-store finding from §6 is confirmed on the shipping Mach-O with
  `nm`, not only by scanning strings on Linux: the Player imports no
  `SecTrust`/`SecPolicyCreateSSL`, and its embedded set is byte-identical to the
  151-certificate `cacert.pem` beside it.
- The §8 circularity reproduces on Darwin: the tunnelled first fetch returns the
  untouched document (`True`), and only an intercepted response carries `False`.

Still Mac-only: launching `RobloxPlayer` itself, which needs a logged-in GUI
session and an account. That is the one remaining hand-off in §10.

## 12. The shipping Player, launched on the runner (runs 6-10)

The hand-off in §10 is done: the workflow now launches
`RobloxPlayer.app/Contents/MacOS/RobloxPlayer` itself on `macos-latest`
(`macos-26-arm64`, macOS 26.7.2) under four variants, and uploads Roblox's own
`~/Library/Logs/Roblox` files, any `DiagnosticReports` entry, and the exit
status or signal for each attempt (`.github/scripts/macos_player_launch.py`,
artifact `player-output/`).

### 12.1 What went wrong first, and what it taught

| Run | Launch step | Result |
| --- | --- | --- |
| 6 (`4f12900`) | 15 s, all four variants | `PermissionError: [Errno 13] Permission denied` on the Player binary |
| 7 (`34ecc04`) | as above | same `EACCES`, before Roblox ran at all |
| 8 (`215af14`) | 98 s | four real launches, 20 s each, killed by our SIGTERM |

The first two failures were our own staging bug, not Roblox: `zipfile.extractall`
does not restore the execute bit (or symlinks) from the Mach-O bundle. Unpacking
with `ditto -x -k`, clearing quarantine and restoring `0o777` fixed it, and the
harness now records `codesign --verify --deep --strict` (which passes: the
extracted bundle is still `Developer ID Application: Roblox Corporation
(2CFABCH843)`).

So the answer to §10's open question is: **the Player does start on a GitHub
macOS runner.** It reaches `applicationDidFinishLaunching`, creates its own
Roblox log, spawns `RobloxCrashHandler`, and stays alive for the whole window.

### 12.2 What Roblox's own log says (runs 8-9, all armed variants)

`0.749.0.7491426_..._Player_<id>_last.log`, seven lines, complete:

```text
[FLog::Output] All use of Roblox services must comply with Roblox's Terms of Use, ...
2026-12-05T11:33:09.169Z,1.169040,aaa9e40,6 [FLog::Output] (AppDelegate) applicationDidFinishLaunching
... [FLog::UpdateController] UpdateController: versionQueryUrl: https://clientsettingscdn.roblox.com/v2/client-version/MacPlayer
... [FLog::UpdateController] MacUpdateController: updaterFullPath: .../RobloxPlayerInstaller.app/Contents/MacOS/RobloxPlayerInstaller
... [FLog::Output] settingsUrl: https://clientsettingscdn.roblox.com/v2/settings-compressed/application/MacDesktopClient/a2efd575....dcz
... [FLog::UpdateController] Update check thread started
... [FLog::UpdateController] Checking if updater exists at .../RobloxPlayerInstaller. Returning 1
```

Then nothing for the remaining 19-29 s, and no `DiagnosticReports` entry in any
variant. This is not the ~5 s crash from the user's Mac: on the runner the
process neither crashes nor exits, it stops logging immediately after starting
its first settings/version fetch.

### 12.3 The network evidence (run 10, `2364d05`)

Two things had to be fixed before the network question could even be asked:

- the proxy was being set on the **first** service `networksetup` lists, which is
  not necessarily the one carrying traffic; it is now applied to every service
  and read back with `scutil --proxy`, which shows `HTTPSEnable : 1`,
  `HTTPSProxy : 127.0.0.1`, `HTTPSPort : <our port>`;
- the harness now samples `lsof -nP -a -p <pid> -i` at 3/8/15/29 s, so "never
  dialled" is distinguishable from "dialled and abandoned".

With that in place, per variant (30 s window, `expired=True`, `returncode=-15`,
`signal=15` — our SIGTERM, not Roblox exiting):

| Variant | Effective system proxy | Sockets the Player holds | Roblox log |
| --- | --- | --- | --- |
| `baseline` (no proxy) | `HTTPEnable : 0 HTTPSEnable : 0` | none at 3/8/15/29 s | none written in the window |
| `cold` (intercept) | on, our port | 5 `ESTABLISHED` to the proxy at 15 s and 29 s | 7 lines, stalls at the version check |
| `warmup` (tunnel) | on, our port | 5 `ESTABLISHED` at 3/8/15/29 s | 7 lines, same stall |
| `warmup+flag` | on, our port | as `warmup` | 7 lines, same stall |

`baseline` never opens a socket at all, so on a runner with no logged-in user the
Player has nothing to fetch and writes no Player log; the moment a proxy is
configured it dials it, keeps the tunnels open for the whole window, and still
logs no completed request.

### 12.4 What this changes about the investigation

- The "~5 s crash" is not reproducible on the runner; what is reproducible is a
  Player that launches, arms its update/settings fetch, and then holds idle
  tunnels. Any hypothesis that requires a native crash needs the user's own
  `DiagnosticReports` entry (§1), not this runner.
- The certificate store is still unobservable: the Player never gets far enough
  to validate the intercepted hosts, because it never sends a request on the
  connections it opens. Fixing `DFFlagHttpUseEmbeddedCaCerts` in the response
  cannot matter until a request reaches the proxy.
- The remaining question is narrow and answerable with the same harness: does
  the Player send any bytes on those five tunnels (and if not, is it waiting on
  something a runner cannot provide, such as a window server or a signed-in
  session)?

### 12.5 The decisive run: cold dies on TlsVerificationFail, warmup loads the game

Run 13 (`1e9325c`, green) added `warmup+arm` (tunnel for 10 s, then intercept)
and fixed two harness defects: the launch ran on the proxy's own event loop, so
the accept handler never ran, and the tunnel-record list was copied while empty.

Roblox's own log, `cold` (intercepted from the first byte), 12 lines:

```text
[FLog::UpdateController] Failed to access version URL https://clientsettingscdn.roblox.com/v2/client-version/MacPlayer, Http status code: 0
[FLog::UpdateController] Update check thread: updateRequired FALSE
[FLog::Error] fetch flag exception: HttpError: TlsVerificationFail
Warning [FLog::Output] settingsUrl: https://clientsettingscdn.roblox.com/v2/settings-compressed/application/MacDesktopClient/a2efd575....dcz
[FLog::Error] fetch flag exception: HttpError: TlsVerificationFail
```

(`settingsUrl` is a `Warning` in Roblox 0.749, not an error; the log simply
carries those two lines adjacent.)

Then only the CrashHandler heartbeat until SIGTERM. So the process does not die
at ~5 s here: it stalls after the first settings fetch is rejected, and
`TlsVerificationFail` is Roblox's own name for the reason.

`warmup` (every intercepted host tunnelled for the window), same binary, same
proxy, 295 lines, and no crash:

```text
[FLog::Graphics] Future is bright shadows
[FLog::Graphics] Terrain TextureArray 512x512, arraySize: 37, mip: 10
[FLog::Graphics] SceneManager: resizing main targets to 1000x642
[DFLog::RbxStorage] RbxStorage::init [DONE] name: MultiCache(TelemetryCache(SqliteCache+...))
[FLog::CreatorWarning] HTTP error code: 401   (users.roblox.com, no signed-in session)
[DFLog::TurnApiClient] TurnApiClient: HTTP failure (err=0, status=401) - backing off
```

The Player initialises its renderer, its storage caches and its API clients, and
runs until the harness kills it at ~35 s (`returncode=-9`: it ignores SIGTERM, so
the second kill is SIGKILL). `warmup+flag` is the same (279 lines).

`warmup+arm` re-arms interception 10 s in, and the Player keeps running to the
same 35 s point, logging the new failures rather than dying:

```text
[DFLog::HttpTraceError] HttpResponse(#86 ...) error:11 message:HttpError: TlsVerificationFail url:{ "https://cont...
[DFLog::HttpTraceError] HttpResponse(#118 ...) error:11 message:HttpError: TlsVerificationFail url:{ "https://con...
```

### 12.6 Summary of what each variant does to the shipping Player

| Variant | Window | Roblox log | Survives ~5 s | Verdict |
| --- | --- | --- | --- | --- |
| `baseline` (no proxy) | 30 s | none | n/a | the Player writes nothing and opens nothing |
| `cold` (intercept) | 30 s | 12 lines | only in the sense that it hangs, never reaching the renderer | `TlsVerificationFail` on every fetch |
| `warmup` (tunnel) | 35 s | 295 lines | yes, to the full window | loads its renderer, storage and APIs through the proxy |
| `warmup+flag` (tunnel + fflag) | 35 s | 279 lines | yes | the response-carried flag changes nothing while tunnelled |
| `warmup+arm` (tunnel 10 s, then intercept) | 35 s | 290 lines | yes | stays up; new connections fail with `TlsVerificationFail` |

That is the answer to the original question: the certificate-store switch does
not rescue interception, because the switch itself is delivered on the very
fetch that interception breaks. A passthrough window is what lets the Player
get far enough to run at all, and re-arming afterwards keeps it alive.

### 12.7 The startup-settings attempt, and the connection evidence

Run 14 (`dec458a`) added `cold+settings`: the harness installs its CA into
`/Library/Keychains/System.keychain` (`sudo security add-trusted-cert -d -r
trustRoot`, reported as `CA trusted`), writes `DFFlagHttpUseEmbeddedCaCerts:
false` into both
`Contents/Resources/ClientSettings/ClientAppSettings.json` and
`Contents/MacOS/ClientSettings/ClientAppSettings.json` (reported as `written`),
and then intercepts from the first byte. Result, 1.45 s into the launch:

```text
[FLog::Error] fetch flag exception: HttpError: TlsVerificationFail
[FLog::Error] fetch flag exception: HttpError: TlsVerificationFail
```

A 12-line log, same as `cold`. So on this build the startup settings file did not
move the Player onto the system store: either this Player does not read those
paths, or the flag is read but the served chain is still rejected for another
reason. That experiment is a negative result, not a conclusion about which.

Run 15 (`cb387e8`), with the accepted-connection record fixed, settles what the
tunnels carry. These are the first bytes the proxy received, verbatim:

```text
[cold] connections accepted by the proxy: 19
[cold] tunnel from 127.0.0.1:49288: 123 bytes: 'CONNECT clientsettingscdn.roblox.com:443 HTTP/1.1 Host: clientsettingscdn.roblox.com:443 Proxy-Connection: Keep-Alive'
[cold] tunnel from 127.0.0.1:49280: 119 bytes: 'CONNECT accountsettings.roblox.com:443 HTTP/1.1 Host: accountsettings.roblox.com:443 Proxy-Connection: Keep-Alive'
[cold] tunnel from 127.0.0.1:49281: 97 bytes: 'CONNECT apis.roblox.com:443 HTTP/1.1 Host: apis.roblox.com:443 Proxy-Connection: Keep-Alive'
[cold] tunnel from 127.0.0.1:49286: 99 bytes: 'CONNECT users.roblox.com:443 HTTP/1.1 Host: users.roblox.com:443 Proxy-Connection: Keep-Alive'
[cold] tunnel from 127.0.0.1:49285: 101 bytes: 'CONNECT locale.roblox.com:443 HTTP/1.1 Host: locale.roblox.com:443 Proxy-Connection: Keep-Alive'
```

`[warmup] connections accepted by the proxy: 77`, the same hosts plus the
asset/CDN traffic that follows a successful settings fetch. So the earlier
"zero-byte connections" reading was a measurement artefact twice over: first the
harness blocked the proxy's event loop, then it copied an empty record list. What
the Player actually does is send a normal `CONNECT` per host and then a TLS
handshake; under interception that handshake is where it stops, with
`TlsVerificationFail`, and no HTTP request is ever sent.

The same run also produced the control that was missing until now: `baseline`
(no proxy at all) ran 35 s and wrote **276 lines**, reaching the renderer on the
runner's own session. The runner is therefore a valid environment for this
experiment: with no proxy the shipping Player runs to its UI, with interception
it stops at `TlsVerificationFail`, and with a passthrough window it runs just as
far as the control.

| Variant | Accepted CONNECTs | Player log | Outside a proxy |
| --- | --- | --- | --- |
| `baseline` | n/a (proxy off) | 276 lines | runs the renderer |
| `cold` | 19 | 12 lines | stops at `TlsVerificationFail` |
| `warmup` | 77 | 277 lines | runs the renderer through the tunnel |
| `cold+settings` | 19 | 12 lines | still `TlsVerificationFail` |

### 12.8 Where this leaves the original question

- The Player is not killed at ~5 s by the runner, by code signing, by quarantine
  or by the missing GUI: it reaches `applicationDidFinishLaunching` every time
  and, without interception, its renderer.
- What kills the intercepted session is TLS verification of our leaf on
  `clientsettingscdn.roblox.com`, named by Roblox as `TlsVerificationFail`, and
  repeated for `content`/`assetdelivery` traffic once those are reached.
- The trust-store flag cannot be delivered by the response that needs it, and
  this build did not pick it up from the startup settings files in the staged
  bundle. That is the open thread: the next discriminator is whether the Player
  reads `ClientAppSettings.json` at all on the runner (log
  `[FLog::ClientSettings] LoadClientSettingsFromLocal`), before trying any other
  flag name.

## 13. Does this build load file-delivered settings? The log says no

The section 12 conclusion left one question open: could the trust-store switch be
delivered by a file, so interception would work from the first byte? Runs 16 and
17 answer it from Roblox's own log, not by inference.

Run 17 (`b6e93ff`, green, seven variants, every one with a Player log and an exit
status in `player-output/`) added `cold+ca`: append our CA to the CA list the
Player ships in its own bundle, then intercept from the first byte.

| Variant | Roblox log | Settings-load lines | Result |
| --- | --- | --- | --- |
| `baseline` | (varies) | n/a | runs to the renderer without a proxy |
| `cold` | 12 lines | 0 | `fetch flag exception: HttpError: TlsVerificationFail` |
| `warmup` | 292 lines | 11 | runs to the renderer through the tunnel |
| `warmup+flag` | 279 lines | 11 | same, 90 accepted CONNECTs |
| `cold+settings` | 12 lines | 0 | CA trusted, 4 settings files written, still `TlsVerificationFail` |
| `cold+ca` | 12 lines | 0 | `cacert.pem: 151 -> 152 certificates`, still `TlsVerificationFail` |
| `warmup+arm` | 283 lines | 11 | stays up; post-arm fetches fail on TLS |

### 13.1 There is no local-settings load at all

In the complete startups (`warmup`, `warmup+flag`, `warmup+arm`, 279-292 lines,
the Player reaching its renderer), all eleven settings-related lines come from
`[FLog::FlagCache]` and name one mechanism:

```text
[FLog::TombstoneCache] [FlagCache] Tombstone 1, expiry 360, holdout false, channel '' (production), read from file: /var/folders/q2/p1t6rgxj5fj32g1dc7dmd49r0000gn/T/Roblox/cache/tombstone.dat
[DFLog::FlagCache] [FlagCache] writeFlagCache: Writing flag cache file to : /var/folders/q2/p1t6rgxj5fj32g1dc7dmd49r0000gn/T/Roblox/cache/flag_cache.dat
[DFLog::FlagCache] [FlagCache] writeFlagCache: Compressing flag cache data (input size: 1540346 bytes)
[DFLog::FlagCache] [FlagCache] writeFlagCache: Successfully wrote 427734 bytes to file: /var/folders/q2/p1t6rgxj5fj32g1dc7dmd49r0000gn/T/Roblox/cache/flag_cache.dat
```

`LoadClientSettingsFromLocal`, `GetClientSettingsFromLocal`,
`ClientAppSettings`, `EngineFolder` — **zero occurrences**, in a log long enough
to contain the whole startup. The 1,540,346-byte input is exactly the size of the
settings document the proxy serves, so this cache is the fetched document, held
in the per-boot temp folder and reused on the next start; it is not a
user-editable settings file.

So this build's settings path is: fetch over TLS, then cache. Nothing reads a
file we can write. That is why seeding four `ClientAppSettings.json` locations
changed nothing.

### 13.2 The bundle CA list is not consulted either

`cold+ca` appended our CA to `Contents/Resources/ssl/cacert.pem` (151 -> 152
certificates, reported in the run log) and still failed identically:

```text
Warning [FLog::Output] settingsUrl: https://clientsettingscdn.roblox.com/v2/settings-compressed/application/MacDesktopClient/a2efd575....dcz
Error [FLog::Error] fetch flag exception: HttpError: TlsVerificationFail
```

With section 6's finding that the binary carries 151 certificates compiled in and
byte-identical to that file, the consistent reading is that verification uses the
compiled set, and neither the resource file nor the keychain changes it.

### 13.3 What the log proves, and what it does not

Proven by Roblox's log across runs 16-17:

- the Player reaches `applicationDidFinishLaunching` and its renderer on the
  runner, and it keeps the tunnels it opens busy (up to 90 CONNECTs, all logged
  by the proxy);
- with interception from the first byte it never completes a request, and it
  names the reason every time: `HttpError: TlsVerificationFail`;
- it never attempts to load local settings (no log line exists to attempt), so a
  file-delivered trust-store switch cannot reach it;
- adding our CA to the bundle's CA list does not change that.

Not proven here, and still open:

- whether a forged or transplanted `flag_cache.dat` in
  `/var/folders/.../T/Roblox/cache/` could carry the flag before the first fetch
  (it has an 88-byte signature and compression type 1, so it would need to be
  produced, not hand-written);
- whether the user's own Mac session shows the same `TlsVerificationFail` path
  (its log is not reachable from this workspace; section 1 already recorded the
  crash report question).

Until one of those changes, interception on macOS cannot complete a handshake,
and the correct product behaviour is the passthrough window: with it the shipping
Player loads its renderer, storage and APIs through the proxy and runs past the
5-second mark, which is what `warmup` measures every run.

## 14. Per-host TLS outcomes: the handshake completes, the request never arrives

Runs 18 and 19 (`e125d2f`, green) record each accepted connection's `start_tls`
result and first request, group them by host, print one line per host, and write
`player-output/<variant>-tls-outcomes.json`. The same run prints the crash
handler's own lines under `[variant] ch:` instead of burying them in a body dump.

### 14.1 What each intercepted host does

Identical in `cold`, `cold+settings` and `cold+ca`, in two separate runs:

```text
[cold] host apis.roblox.com [intercepted]: 3 connect(s), 3 TLS completed, 0 TLS failed, 0 request(s)
[cold] host clientsettingscdn.roblox.com [intercepted]: 3 connect(s), 3 TLS completed, 0 TLS failed, 0 request(s)
[cold+settings] host clientsettingscdn.roblox.com [intercepted]: 3 connect(s), 3 TLS completed, 0 TLS failed, 0 request(s)
[cold+ca] host clientsettingscdn.roblox.com [intercepted]: 3 connect(s), 3 TLS completed, 0 TLS failed, 0 request(s)
```

Three things follow, and the first one contradicts this campaign's working
assumption:

1. the connection is not abandoned at the start of the handshake. Our
   `start_tls` returns successfully, so the Player sends its Finished and the
   server side of the handshake **completes**;
2. the Player then sends **no request at all** - the count is zero for every
   intercepted host in every variant, across two runs;
3. the three connects per host mirror the three `fetch flag exception` attempts,
   so the dial-then-drop pattern is a retry loop, not one slow failure.

An earlier reading of the same symptom ("zero-byte, no request arrived, so the
TLS configuration must be wrong") is therefore wrong in its premise: cipher
suites, ALPN order, tickets and 0-RTT cannot be the cause, because negotiation
already succeeded. What fails is *after* the handshake - the client closes
without ever writing an HTTP request, which is what a post-handshake
certificate-verification failure looks like in this stack (`TlsVerificationFail`
is logged 0.1-0.5 s after the handshake, matching).

### 14.2 The re-arm window intercepts an asset host, with the same result

`warmup+arm` tunnels for the first 10 s and then arms, so it is the only variant
where a host that was reached during a live session is intercepted afterwards:

```text
[warmup+arm] host contentdelivery.roblox.com [intercepted]: 1 connect(s), 1 TLS completed, 0 TLS failed, 0 request(s)
```

Run 18 additionally recorded `1 TLS failed (ConnectionResetError: [Errno 54]
Connection reset by peer)` on the same host, i.e. the Player reset the socket
rather than sending a TLS alert. Both observations say the client rejects the
connection on its own side.

Asset hosts in general (`assetdelivery.roblox.com`, `sc0*.rbxcdn.com`,
`fts.rbxcdn.com`) appear only as `[tunnelled]` rows, because they are reached
during the warmup window while interception is off, or after the Player has
already given up in `cold`. No variant has yet intercepted an asset fetch while
the Player is still loading assets, so "an asset host completes a request through
interception" remains unobserved rather than disproved.

### 14.3 The crash handler has nothing to say

Every variant writes a `*_CrashHandler_last.log`; all of its non-boilerplate
lines are crashpad plumbing:

```text
[cold]   ch: Info [FLog::CrashpadHandlerLog] Crashpad handler logging initialized
[cold]   ch: Info [FLog::CrashpadHandlerLog] ... Mac Client CrashHandler session UniqueId is: 2707...
[cold]   ch: Info [FLog::CrashpadHandlerLog] ... CrashpadCallback.cpp:83] Will not add to session state
```

No exception, no signal, no minidump reference, and `crash reports: none` for
every variant. The handler registers a session because the process ends while it
is running (our 30 s SIGTERM, `returncode=-15`, or SIGKILL after the tunnel
variants ignore SIGTERM, `returncode=-9`), not because it caught a crash. The
runner therefore has no native-crash evidence for the ~5 s exit the user saw on
their own Mac; that log still has to come from that machine.

## 15. Arming a single asset host after warmup: the asset answer

Run 23 (`898d038`, green, job `145696571740`, 13 launches) does what section 14
could not: it tunnels the whole boot, then terminates exactly one asset host while
the Player is still running, drops that host's open tunnels so the next fetch has
to reconnect, and retries the launch if the Player never dialled the host.

The arming gesture was verified off the runner first: with the proxy in warmup
mode a connection to `assetdelivery.roblox.com` is tunnelled (`tls: None`), and
after `set_intercept_hosts` + `set_intercept_excluded_hosts` + `close_tunnels_for`
the next connection to the same host is `mode: intercepted` with `tls: ok`, and
the stale tunnel is dropped (`dropped 1 open tunnel(s)`).

### 15.1 What each armed asset host did

| Variant | Armed host | Connects | TLS completed | Requests | Player log |
| --- | --- | --- | --- | --- | --- |
| `warmup+arm-assetdelivery` | `assetdelivery.roblox.com` | 3 (from 4.8 s) | 2 | **0** | `TlsVerificationFail` ×2 at 4.57 s / 4.59 s |
| `warmup+arm-sc0` | `sc0.rbxcdn.com` | 2 (from 11.9 s) | 2 | **0** | `TlsVerificationFail` at 12.95 s and 33.83 s |
| `warmup+arm-fts`, `-fts-early`, `-fts-early#2`, `-fts-early#3` | `fts.rbxcdn.com` | 0 in all four launches | 0 | 0 | host never dialled |

```text
[warmup+arm-assetdelivery] armed window: 2 new connection(s) to the armed host(s)
[warmup+arm-assetdelivery] host assetdelivery.roblox.com [intercepted]: 3 connect(s) from 4.8s, 2 TLS completed, 0 TLS failed, 0 request(s)
[warmup+arm-assetdelivery] armed host exercised: True
    ... error:11 message:HttpError: TlsVerificationFail url:{ "https://assetdelivery.r...
[warmup+arm-sc0] host sc0.rbxcdn.com [intercepted]: 2 connect(s) from 11.9s, 2 TLS completed, 0 TLS failed, 0 request(s)
[warmup+arm-sc0] armed host exercised: True
    ... error:11 message:HttpError: TlsVerificationFail url:{ "https://sc0.rbxcdn.com/...
```

So the answer is **no**: no asset host completes a request through the proxy.
Interception of an asset host is now exercised mid-session, the handshake
completes on our side, the Player sends no request, and it logs
`TlsVerificationFail` against that very URL. `assetdelivery` and `sc0.rbxcdn.com`
behave exactly like `clientsettingscdn`: handshake, then nothing.

### 15.2 Two harness defects, both fixed

1. **The fts window could not fire by timing.** `fts` is fetched once at
   ~3.6-10.6 s in the launches that fetch it at all, so a 5 s arm had nothing to
   catch. Arming at 1.5 s fixed the clock but not the outcome: in run 23 the only
   `fts` connection in the whole run is in `warmup` at 5.6 s (tunnelled), and all
   four fts-armed launches never dialled it. Adding launch retries (`launches: 3`)
   made that visible instead of silently reporting a miss.
2. **"Exercised" was measured at the wrong instant.** Interception is decided when
   the CONNECT line is read, not when the socket was accepted, so run 22 counted a
   hit as a miss (`sc0 [intercepted]: 2 connect(s) ... armed window: 0`). The flag
   now means "the proxy actually terminated a connection to the armed host", which
   is what run 23 reports.

### 15.3 Does the session last past ~5 s?

| Variant | Wall time | Ended by |
| --- | --- | --- |
| `baseline` | 30.30 s | our SIGTERM (`signal=15`) |
| `cold` | 30.05 s | our SIGTERM (`signal=15`) |
| `warmup`, `warmup+flag` | 35.40 s, 35.21 s | our SIGKILL (`signal=9`) |
| `warmup+arm*` (all four) | 35.19-35.48 s | our SIGKILL (`signal=9`) |

Every variant outlives 5 s by more than a factor of six, and none of them exits on
its own: the process is still running when the harness ends it. Arming one asset
host does not shorten the session, and `cold` - interception from the first byte -
also stays alive for 30 s. The ~5 s exit the user saw on their own Mac does not
reproduce on the runner in any variant, so it is still unexplained, and it cannot
be explained without that machine's Player log.

### 15.4 What is still not answerable here

- **Why the Player stops after the handshake.** We know it is not negotiation
  (section 14.1), and now we know it happens for asset hosts too, but the runner
  never shows the verification failure's detail; the Player only logs
  `HttpError: TlsVerificationFail`.
- **The ~5 s exit on the user's Mac.** Needs
  `~/Library/Logs/Roblox/0.749.0.7491426_20261204T235106Z_Player_ce14b_last.log`
  and any `DiagnosticReports` entry: neither is reachable from this workspace.
- **A session that actually joins a game.** Without a signed-in account the Player
  never loads a place, so "assets load through the proxy" can only be tested as
  "the asset HTTP request completes", which is what these variants measure.

## 16. Tunnel versus intercept: interception is what kills the asset fetches

Run 25 (`40ee989`, green, job `145707367815`) adds the comparison that section 15
could not make. The `tunnel` variant never terminates TLS for any host: every
CONNECT is a plain forward tunnel for the whole launch. Because the proxy cannot
read HTTP inside a tunnel, each connection now reports bytes in **both**
directions: bytes the Player sent (`up`, counted at the client reader) and bytes
returned to it (`down`, counted at the client writer). A request that was made and
answered therefore shows a large `up` and a large `down`.

The same run validates the certificate the interception path presents, with a
client that trusts only our CA and verifies the hostname (`cert-validation.json`),
plus a control that trusts the system roots and must fail.

### 16.1 The same hosts, both ways

| Host | `tunnel` (never terminated) | `warmup+arm-sc0` (terminated from 5 s) |
| --- | --- | --- |
| `assetdelivery.roblox.com` | 2 connects, up 5295 B, down 15289 B | (armed too late this run) |
| `sc0.rbxcdn.com` | 1 connect, up 2338 B, down **167530 B** | 2 connects, up **190 B**, down **124 B**, 2 TLS completed, 0 requests |
| `sc0ak.rbxcdn.com` | 1 connect, up 2224 B, down 112536 B | — |
| `sc0aws.rbxcdn.com` | 1 connect, up 2211 B, down 113598 B | — |
| `sc0gcp.rbxcdn.com` | 1 connect, up 2229 B, down 113801 B | — |
| `contentdelivery.roblox.com` | 1 connect, up 2533 B, down 168065 B | — |
| `clientsettingscdn.roblox.com` | 2 connects, up 4231 B, down 11977 B | — |

```text
[tunnel] host sc0.rbxcdn.com [tunnelled]: 1 connect(s) from 5.7s, up 2338 B, down 167530 B
[tunnel] host clientsettingscdn.roblox.com [tunnelled]: 2 connect(s) from 0.2s, up 4231 B, down 11977 B
[warmup+arm-sc0] host sc0.rbxcdn.com [intercepted]: 2 connect(s) from 4.0s, up 190 B, down 124 B, 2 TLS completed, 0 TLS failed, 0 request(s)
[warmup+arm-sc0] armed host exercised: True
```

The answer is unambiguous: **asset fetches flow over the tunnel and fail under
termination.** Through the tunnel `sc0.rbxcdn.com` returns 167 KB in one
connection; the same host under interception receives 190 bytes from the Player -
the handshake, nothing more - and returns 124 bytes (a close/alert). Nothing about
the destination changes between the two runs, only whether the proxy terminates
the TLS.

### 16.2 The certificate is not the problem

```text
[certs] assetdelivery.roblox.com: valid via our CA; SAN covers host: True; notAfter: Mar  9 14:30:20 2029 GMT; chain: 1
[certs] sc0.rbxcdn.com: valid via our CA; SAN covers host: True; notAfter: Mar  9 14:30:20 2029 GMT; chain: 1
[certs] clientsettingscdn.roblox.com: valid via our CA; SAN covers host: True; notAfter: Mar  9 14:30:20 2029 GMT; chain: 1
[certs] control with system roots, assetdelivery.roblox.com: failed: SSLCertVerificationError: ...
```

A stock `ssl` client with our CA as its only root, hostname checking on, validates
all three: SANs cover the requested names, the leaf is signed by our CA and valid
to 2029. The control proves the check is real - the same certificate fails against
the system roots. So the `TlsVerificationFail` is Roblox's own trust store, not a
malformed chain.

### 16.3 Three harness defects this work exposed

1. **Widening the certificate set widened interception.** Giving `sc0*` its own
   leaf also made it eligible for termination, so run 24's "tunnel" launch
   actually terminated `sc0.rbxcdn.com` (up 190 B, down 124 B, 2 TLS completed)
   while claiming to be passthrough. The exclusion list is now the certified set,
   which is what run 25 reports.
2. **`up` counted only the CONNECT line.** The tunnel relay reads in blocks, not
   lines, so a tee on `readline` saw 85 bytes for a request that was really 1787.
   Counting `read`/`readexactly`/`readuntil` as well fixed it; verified locally
   before the run.
3. **`sc0*` had no leaf naming it.** It was served the shared multi-host default,
   whose SANs listed only the original eight hosts, so an armed `sc0` would have
   been rejected for the name alone. Every arming target now gets a leaf with its
   own SAN, which is why section 16.2 can report a clean validation for it.

### 16.4 What this settles, and what it does not

Settled: interception itself breaks the connection. The Player completes the
handshake with a chain that validates for a standard client and then stops
sending; the identical request succeeds when the proxy only forwards bytes.

Not settled: why Roblox rejects a chain that a standard client accepts. Candidates
are its compiled-in store (section 6) and a post-handshake policy such as
certificate pinning or CT enforcement, which would explain a handshake that
completes and a request that never starts. Distinguishing them needs either the
Player's own detail line (it logs only `TlsVerificationFail`) or a probe against a
certificate from a public CA, which we cannot obtain for these hostnames.

Still user-side: the ~5 s exit on their Mac. Nothing in these runs explains it, and
no variant here reproduces it - every launch survives 30-35 s until the harness
ends it.

## 17. The no-interception path, and which store actually rejects us

Runs 26 (`1686b8e`, job `145803098845`) and 27 (`a25e3ee`, job `145807992585`), both
green, carry the prototype and the experiment that settles the trust question.

### 17.1 Replacements without terminating anything

`src/fleasion/proxy/cache_server.py` adds `AssetCacheServer`: a loopback plaintext
HTTP listener that serves `GET /asset/<type>/<id>` from a lookup (the cache of
Roblox's own assets) and lets a replacement table override any key. It answers
`X-Fleasion-Source: cache | replacement | miss`, `404` for a miss, `405` for a
method other than `GET`/`HEAD`, and `/healthz` for readiness. It speaks no TLS at
all, which is the point: section 16 measured that a terminated asset connection
carries no request, so the replacement bytes need a channel that never asks the
Player to trust a certificate.

Twelve unit tests cover it (`tests/test_asset_cache_server.py`): byte-identical
hits, replacement precedence, a counted miss, plain-HTTP health, `HEAD` length
without a body, and target parsing.

### 17.2 The round trip on the real Mac

The `tunnel+cache` variant keeps every host tunnelled, and once the Player has ended
it performs the same two-step the Player does - `thumbnails.roblox.com` names a CDN
URL, the CDN URL returns the image - both through the proxy's tunnel path:

```text
[cache] tunnel delivered 25342 B for asset 1818 from https://tr.rbxcdn.com/180DAY-f03681be4821905bc9ce0f17ffe885e8/150/150/Image/Png/noFilter sha256=6961757f2e832fac
[cache] cache stored 25342 B byte-identical: True
[cache] plaintext hit: status=200 source=cache 25342 B sha256=6961757f2e832fac matches tunnel copy: True
[cache] plaintext miss: status=404 source=miss
[cache] plaintext replacement: status=200 source=replacement 54 B body is the replacement: True
[cache] server stats: {"hits": 1, "misses": 1, "replacements": 1, "errors": 0, "bytes_served": 25396, ...}
```

The Player's own table for the same launch stays pure tunnel (the harness fetches
run after the Player ended and are excluded from it):

| Host | `tunnel+cache` |
| --- | --- |
| `sc0.rbxcdn.com` | 1 connect, up 2078 B, down 58531 B |
| `sc0aws.rbxcdn.com` | 1 connect, up 2072 B, down 59663 B |
| `sc0gcp.rbxcdn.com` | 1 connect, up 2088 B, down 60355 B |
| `assetdelivery.roblox.com` | 2 connects, up 5295 B, down 15280 B |
| `clientsettingscdn.roblox.com` | 2 connects, up 4181 B, down 29318 B |
| `apis.roblox.com` | 4 connects, up 17381 B, down 36602 B |

So the whole replacement chain now works with zero interception: assets arrive
through tunnels, are cached byte-identically, and come back out over plain HTTP
where a replacement can be substituted. One harness defect came out of it: asset
delivery refused anonymous requests (`409 User is not authorized to access
Asset`), which is why the prototype uses the thumbnail route.

### 17.3 Which store decides: not the file in the bundle

`tunnel+emptystore` replaces `Contents/Resources/ssl/cacert.pem` - all **151**
certificates - with nothing, and tunnels everything so the Player sees Roblox's own
certificates. The result is indistinguishable from the untouched tunnel run:

```text
[tunnel+emptystore] bundle CA store: cacert.pem: 151 -> 0 certificates
[tunnel+emptystore] host clientsettingscdn.roblox.com [tunnelled]: 2 connect(s), up 4199 B, down 14018 B
[tunnel]            host clientsettingscdn.roblox.com [tunnelled]: 2 connect(s), up 4199 B, down 14019 B
[tunnel+emptystore] host sc0.rbxcdn.com [tunnelled]: 1 connect(s), up 2219 B, down 112539 B
[tunnel]            host sc0.rbxcdn.com [tunnelled]: 1 connect(s), up 2357 B, down 166543 B
```

One byte of difference on the settings host, and the CDN keeps returning six-figure
bodies. The file is never read: the live `DFFlagHttpUseEmbeddedCaCerts` value is
`True`, so validation uses the compiled copy of the same 151 certificates (section
6). That is also why the earlier `cold+ca` append could never have worked - it
edited a file nobody loads.

### 17.4 Is it pinning, or Certificate Transparency?

Neither, on this build. The scan (`binary-scan.json`, printed as `[scan]` lines) and
the string context around each hit say what the machinery is:

| Token | What it actually is |
| --- | --- |
| `SSL_set_ct_validation_callback`, `ssl_validate_ct`, `SSL_CTX_enable_ct` | names in a symbol list next to `ssl_handshake_hash`, i.e. BoringSSL entry points that exist, not calls that happen |
| `crypto/ct/ct_log.c`, `CTLOG_STORE_load_file`, `.../openssl/tmp/macos/x86_64/ssl/ct_log_list.cnf` | the **bundled OpenSSL** (the libcurl stack) CT code, which reads a log-list file the bundle does not ship |
| `Certificate Transparency required, but no valid SCTs found` | OpenSSL's verify error table - the same table that produced `unable to get local issuer certificate` in section 16 |
| `acceptableCertPolicies` | `X509v3 Acceptable Certification Policies`, an extension-registry name, not a Roblox requirement |
| `ExternalTlsVerificationFail` | an analytics field name, listed beside `isExternalRequest` and `AfterQueued` |
| `rbxTransportCertHashCount`, `DebugRbxTransportUseCert`, `DebugRbxTransportCertOverride` | a per-connection telemetry counter and debug-only FFlag names from the flag registry |
| `PublicKeyPins`, `pinned_public_key`, `SSL_CTX_set_custom_verify`, `expect_ct` | **absent** |

Certificate Transparency needs a log list and an explicit opt-in; the only CT code
present belongs to the OpenSSL copy, its log-list file is not shipped, and CT is
anyway not applied to privately-anchored chains. Pinning needs either a pin table
or a custom verify callback, and there is neither. The `Certs in trust store:` text
is OpenSSL's own `X509_STORE_CTX_print_verify_cb` diagnostic.

### 17.5 The handshake completes, then nothing is sent

Every intercepted connection now reports its version and how many application bytes
followed the handshake:

```text
[cold]            host clientsettingscdn.roblox.com [intercepted]: 3 connect(s), up 369 B (app 0 B), down 186 B, 3 TLS completed (TLSv1.2), 0 TLS failed, 0 request(s)
[warmup+arm-sc0]  host sc0.rbxcdn.com [intercepted]: 2 connect(s), up 190 B (app 0 B), down 124 B, 2 TLS completed (TLSv1.2), 0 TLS failed, 0 request(s)
```

`up` is the CONNECT exchange only, `app 0 B` is what followed the upgrade, and the
version is TLS 1.2 - where a server-side handshake completes only after the client's
Finished. So the Player finishes a TLS handshake against our leaf and then sends no
application data at all. The refusal happens above the handshake, in Roblox's own
transport check, not as a BoringSSL alert during it.

### 17.6 What that leaves

Settled: the deciding input is the compiled CA store; CT and pinning are not
mechanisms this build uses; the file `Contents/Resources/ssl/cacert.pem` is inert;
and a full replacement round trip works over tunnels with no interception.

Open: a legitimate way to name a CA the Player will load. The strings hint at one -
`CaCertPemPathGuard`, `Loading trusted CA certificate from {}`, `CURLOPT_CAINFO_BLOB`
- but nothing measured so far sets it, and patching the binary is out of bounds. The
~5 s exit on the user's Mac is still unexplained; nothing here reproduces it (every
launch again survived to the harness limit, 30 s `signal=15` or 35 s `signal=9`).

## 18. The certificate-path strings are not settings, and both environment levers are inert

Run 28 (`6195e85`, job `145828753614`, green) tests the only two unpatched ways a
shipping client could be pointed at a CA we control: OpenSSL's documented
`SSL_CERT_FILE` / `SSL_CERT_DIR` overrides, and the literal
`Contents/Resources/cacert.pem` path the Player's own certs-path lookup names.

### 18.1 What the three strings actually are

Each one, read with its neighbours in the 126,100,336-byte binary:

| String | What surrounds it | What it is |
| --- | --- | --- |
| `CaCertPemPathGuard` | `Http::svidJwtMutex`, `LastCsrfTokenGuard`, `ReqSyncGuard`, `[DFLog::HttpTrace] Http initialization` | a guard/lock class name in the HTTP string table, not a flag |
| `[FLog::Error] Failed to get certs path: %s` | `Resources`, `cacert.pem`, `sc0.`, `contentstore` | the file store is looked up in the bundle's own resource dir; there is no setting that replaces the root |
| `CURLOPT_CAINFO` | the `HttpRequestCurl` / websocket block, beside `CURLOPT_SSL_VERIFYPEER` and `CURLOPT_SSL_VERIFYHOST` | the CA is passed to libcurl by code. **`CURLOPT_CAINFO_BLOB` is not a string in this build** |

No flag name containing `CaCert`, `CertPath`, `CertPem`, `TrustStore`, `CaBundle`
or `CURL_CA` exists in the catalog; the only cert-named flag is
`HttpUseEmbeddedCaCerts`, which selects between the compiled bundle and that
bundle-relative path. The environment names the binary does contain are all
OpenSSL's or libcurl's own - `SSL_CERT_FILE`, `SSL_CERT_DIR`, `SSLKEYLOGFILE`,
`OPENSSL_CONF`, `OPENSSL_CONF_INCLUDE`, `OPENSSL_MODULES`, `HTTP(S)_PROXY` - plus
Roblox's `RBX_*` diagnostics, none of which names a trust anchor. The
`RbxTransportTls` log line exists (66 occurrences) but this build's Player log
never emits it, so it cannot report which path a given launch used.

### 18.2 Both variants fail exactly like cold interception

```text
[cold+envstore] environment: {"SSL_CERT_FILE": "player-output/certs-0-1/ca.crt", "SSL_CERT_DIR": "player-output/envstore-cold+envstore"}
[cold+envstore] host clientsettingscdn.roblox.com [intercepted]: 3 connect(s) from 0.2s, up 369 B (app 0 B), down 186 B, 3 TLS completed (TLSv1.2), 0 TLS failed, 0 request(s)
[cold+envstore]   Error [FLog::Error] fetch flag exception: HttpError: TlsVerificationFail   (1.46 s)

[cold+resourcesca] bundle CA store: cacert.pem: 151 -> 152 certificates
[cold+resourcesca] Resources CA store: cacert.pem: 1 certificate(s), ours present: True
[cold+resourcesca] host clientsettingscdn.roblox.com [intercepted]: 3 connect(s) from 0.2s, up 369 B (app 0 B), down 186 B, 3 TLS completed (TLSv1.2), 0 TLS failed, 0 request(s)
[cold+resourcesca]   Error [FLog::Error] fetch flag exception: HttpError: TlsVerificationFail   (1.60 s)
```

Both produce the same 12-line Player log, the same three completed handshakes,
the same zero-byte application phase and the same `TlsVerificationFail` at the
first settings fetch. Giving OpenSSL a CA file changes nothing because the CA is
supplied to libcurl by the program (`CURLOPT_CAINFO`); writing our anchor at the
bundle-relative path changes nothing because the live flag keeps validation on
the compiled store. So there is **no measured setting, flag or environment
variable** that makes this Player trust a foreign CA, and none of the three
strings is a setting: the first is a lock, the second is a log line, the third is
the libcurl option the compiled blob is fed through.

The one pre-network channel left is the settings cache: `flag_cache.dat` in
`/var/folders/.../T/Roblox/cache` is read at startup, carries an 88-byte
signature plus a compression type, and logs `invalid_signature` when it
mismatches. Rewriting it would have to reproduce whatever check that signature
stands for; that is the only untested way to deliver `HttpUseEmbeddedCaCerts=False`
before the first fetch, and it is not a binary patch. Nothing beyond this run has
evidence for it.

### 18.3 The plaintext asset endpoint is now part of the app

`ProxyMaster` starts `AssetCacheServer` right after the proxy listener comes up
(loopback only, ephemeral port), logs `Asset cache endpoint: http://127.0.0.1:<port>
(loopback plain HTTP)`, exposes it as `asset_cache_url`, and stops it inside
`stop()` with the proxy. `tests/test_proxy_asset_cache_endpoint.py` exercises a
cache hit, a counted miss and the shutdown. The same run's prototype still passes
end to end (25342 B asset through the tunnel, byte-identical cache copy, plaintext
hit/miss/replacement).

What this does not do is put the Player on that endpoint. No setting or flag names
a replacement base URL: asset URLs come from Roblox's own services
(`assetdelivery`, the `sc0*` CDNs) and substituting one requires terminating the
TLS that section 16 measured as fatal. The endpoint is therefore available to the
app and to a caller that wants cached or replaced bytes over a channel with no
certificate decision, but **nothing measured makes the shipping Player reach it
by itself**.

## 19. The captured session's own log: what is reachable, and what it says

### 19.1 The full file is not reachable from any environment this campaign controls

Tried, in this order:

1. the workspace and git tree - `grep -rl 'ce14b|20261204T235106Z'` matches only
   this document, never a log file;
2. Freebuff artifact search across chats - no hit for the session id or the log name;
3. the same paths on the local host - `~/Library` does not exist and neither does
   `/Users/imransultani`; this host is Linux with its own home directory;
4. the GitHub Actions Mac - `.github/scripts/macos_player_launch.py` runs on
   `macos-latest`, whose home is `/Users/runner` and whose disk is a fresh runner.
   It never had the user's files, so "run it on the Mac" cannot read that Mac.

The only bytes of this log the campaign holds are the five quoted in section 1,
which were captured from the user's machine before this workspace existed. The
tail of the file - the part that would name the exit - has never been copied.

### 19.2 What those five lines support, and what they do not

The whole excerpt, in order:

```text
23:51:06.703  Warning  settingsUrl: https://clientsettingscdn.roblox.com/v2/settings-compressed/application/MacDesktopClient/<hash>.dcz
23:51:06.764  Error    fetch flag exception: HttpError: TlsVerificationFail
23:51:06.764  Error    Failed to access version URL .../v2/client-version/MacPlayer, Http status code: 0
23:51:06.769  Error    fetch flag exception: HttpError: TlsVerificationFail
23:51:10.198  Warning  TelemetryBatchManager: pending request not found
```

Read against the session record (process start around 23:51:06, gone by ~5.2 s,
so ~23:51:11.2):

- **Not a native crash or a signal.** `~/Library/Logs/DiagnosticReports/` held no
  `RobloxPlayer` entry for that window, only `freebuff`, `bun` and `codebuff`.
  macOS writes an `.ips` for an uncaught signal or crash; none exists.
- **No fault or shutdown marker in the captured lines.** There is no assertion, no
  unhandled exception, no watchdog line, no `Shutting down`/`applicationWillTerminate`
  and no Hyperion/byfron/bootstrapper line in the 0.7-4.2 s region.
- **The only cause it names is TLS.** The first settings fetch and the version
  check both fail with `HttpError: TlsVerificationFail` inside 70 ms of start.
- **The last logged event is `TelemetryBatchManager` at 4.198 s**, roughly one second
  before the process is recorded as gone. Nothing is written in that final second.

That supports a **no-fault-recorded** conclusion: an early, quiet exit after the
first settings fetch failed, not an orderly shutdown and not a crash. It does not
prove *why* the process chose to exit, because the file's tail is missing; the
line that would say (a fatal-init exit, a restart, an updater handoff) is exactly
the part that was never copied. The runner reproduces the same prefix every time
and never exits on its own, so the missing tail is the only remaining evidence.

### 19.3 The route to read it: one command on that Mac

`scripts/collect_player_evidence.py` (stdlib only, runs under the system
`python3`) copies the session's files, asks the unified log what the process did,
classifies the result and writes a zip:

```
python3 scripts/collect_player_evidence.py collect --session 20261204T235106Z
```

It reads `~/Library/Logs/Roblox/*20261204T235106Z*`, every Roblox-named report
under `~/Library/Logs/DiagnosticReports` and `/Library/Logs/DiagnosticReports`
including `Retired/`, `FleasionNT/logs/fleasion.log`, the `/Library/Logs`
`Fleasion.*` helpers and optionally a `player-output/` directory, then writes
`player-evidence-20261204T235106Z/` with `report.txt`, `analysis.json` (sizes and
sha256), `system-log.txt` and a zip of all of it. Its verdict is one of
`crash-report`, `fault-marker`, `clean-shutdown`, `no-fault-recorded` or `no-log`,
and the report prints the marker groups, the TLS/HTTP lines and the last 20 lines
verbatim. Applied to the five captured lines, it returns:

```text
VERDICT: no-fault-recorded
no crash report, no assertion/exception/watchdog/signal marker and no shutdown
line; the log ends at 4.198 s of process time. The exit itself is not logged in
this file
```

Five tests (`tests/test_player_forensics.py`) pin that verdict, the assertion and
shutdown paths, the `.ips` exception/signal read, and the collector's copy,
manifest and zip. The Darwin test step now runs that file too.

If the collector cannot be run, the minimum needed is that one log plus any
`RobloxPlayer-*.ips` from the same minute:

```
cp ~/Library/Logs/Roblox/0.749.0.7491426_20261204T235106Z_Player_ce14b_last.log ~/Desktop/
ls -la ~/Library/Logs/DiagnosticReports | grep -i roblox
```

Until those arrive, no further change can be driven by this evidence without
guessing, which is exactly what the campaign has stopped doing.

## 20. Two new channels: the Player's TLS key log, and its flag cache

Both come from strings in the shipping binary, and neither touches certificate
verification.

### 20.1 `SSLKEYLOGFILE`

`SSLKEYLOGFILE` appears in the bundled libcurl/OpenSSL string table (offset
110766556), between `QLOGDIR` and the OpenSSL context errors. curl's OpenSSL
backend reads that variable and installs a key-log callback, so a Player launched
with it set should write `CLIENT_RANDOM` (TLS 1.2) or the TLS 1.3 traffic secrets
for every HTTPS connection it makes — including the ones the proxy only tunnels.
Variant `tunnel+keylog` sets it, tunnels everything, and reports the file's line
count and key labels.

If labels appear, a tunnel becomes readable without any trust anchor: decrypt the
server's records with the logged secrets, rewrite the response and re-encrypt with
the same keys. That is the only route found so far that replaces assets without
the Player having to trust a CA at all. No labels means the callback is not
installed in this build and the route is dead.

### 20.2 Flag cache

The reader's own messages give the layout, in order: signature size (u32),
signature, compression type (u8), payload.

```
[DFLog::FlagCache] Reading flag cache, file size: {} bytes
[DFLog::FlagCache] Failed to read signature size from file: {}
[DFLog::FlagCache] Signature size {} exceeds file size {}
[DFLog::FlagCache] Failed to read compression type from file: {}
[DFLog::FlagCache] Unknown compression type {} in file: {}
[DFLog::FlagCache] Signature validated
[DFLog::FlagCache] Successfully parsed and verified cached settings
```

`patch_flag_cache` tries both byte orders, accepts a zlib, gzip or raw payload
only when it parses as the settings document, sets
`DFFlagHttpUseEmbeddedCaCerts=False`, and writes the header back verbatim —
signature included — so the launch measures whether the reader validates the
signature against the payload or merely carries it. Variant `cold+flagcache` runs
after a warmup launch has written a cache, seeds `Contents/Resources/cacert.pem`
with our CA (the store that flag selects), and then intercepts from the first
byte.

The Player log separates the outcomes: `Signature validated` with requests
arriving is the route open; an invalid-signature line is the route closed because
the cache is server-signed; no cache read at all means the path is not the one
the Player uses (the variant logs where it looked). `tests/test_macos_flag_cache.py`
pins the parser, the patch and the untouched unparsed file.

## 21. Measured: the key log is off, the cache is signed and read late, and a settings tunnel restores boot

Three runs on `cac3f54`, `88e65ed` and `ecdc241` (`macOS flag cache probe`, jobs
`145852006343`, `145855761328`, `145857425879`) close two channels and open one
configuration.

### 21.1 `SSLKEYLOGFILE` does nothing

`tunnel+keylog` set the variable and tunnelled 69 connections:

```
[tunnel+keylog] keylog: SSLKEYLOGFILE=player-output/keys-tunnel+keylog.log
[tunnel+keylog] keylog: no file at player-output/keys-tunnel+keylog.log
```

The string is in libcurl's table but this build never installs the key-log
callback, so the tunnel cannot be read with logged secrets. No certificate
verification logic was touched.

### 21.2 The cache format, and why it cannot help the first fetch

The file is `u32 signatureSize` (88, little-endian), an 88-character base64
signature, `u8 compression` (`1`), then a **zstd**-compressed JSON document:

```
[cold+flagcache] flag cache: flag_cache.dat: little-endian, signature 88 B 5a564a31...,
compression 1, zstd payload at +0, 26474 settings; DFFlagHttpUseEmbeddedCaCerts=False,
381837 B payload, 381930 B file (was 427734)
```

The writer logs the same fields (`Wrote signatureSize: 88`, `Wrote compression
type: 1`, `Compression complete ... ratio 3.60x`). The patch is real: 26,474
settings, flag set, header preserved. It still does not move the cold launch,
because the cache is consulted only once boot proceeds:

- cold launch with a failing settings fetch: log stops at 1.25–1.33 s with
  `fetch flag exception: HttpError: TlsVerificationFail` / `ConnectFail` and
  `settings-load lines: 0`; no cache activity is logged at all, and no cache read
  line appears even with a patched cache present.
- with the settings hosts tunnelled, the same binary logs
  `Tombstone 1 ... read from file` at **1.56 s**, writes the cache at 3.9 s, and
  makes its first asset request at **4.09 s**.

So the flag cache is written and read in the seconds *after* settings resolve; a
player whose first fetch fails never reaches it.

### 21.3 Tunnelling only the settings hosts restores the session

`cold+settingstunnel` keeps `clientsettingscdn.roblox.com` and
`ecsv2.roblox.com` on the tunnel for the whole launch and intercepts only the
rest:

```
[cold+settingstunnel] settings-load lines: 11
[cold+settingstunnel] duration=35.17s expired=True returncode=-9 signal=9
[cold+settingstunnel] host assetdelivery.roblox.com [intercepted]: ... 0 request(s)
[cold+settingstunnel] ... TlsVerificationFail ...
```

That is the first configuration in this campaign where the Player boots, loads
settings, and keeps asking for assets for 34 s on the intercepted path instead of
stalling at 1.3 s. It still cannot verify our leaf, so every asset request fails
with `SSL certificate OpenSSL verify result: unable to get local issuer
certificate (20)` and the request count stays at zero.

`cold+settingstunnel+cache` (same, plus the patched cache and our CA in the file
store) changes none of that: settings load, 35.26 s, three TLSv1.2 asset
handshakes, **0 requests**, same OpenSSL error, and no cache-read line. The
cache's trust-store switch therefore does not reach the asset connections.

Practical consequence for a user on a Mac: keeping the two settings hosts
tunnelled is what takes the session past the ~5 s freeze, because the freeze is
the first settings fetch failing, not a native crash. Asset replacement still
needs the compiled trust store satisfied.

## 22. The trust store is compiled, not a file the harness can seed

`cold+settingstunnel+allpaths` (run `47579268939`, job `145859721198`) writes our
CA to every path this build could resolve and leaves the settings hosts on the
tunnel so the boot reaches assets:

```
CA paths: .../Contents/Resources/ssl/cacert.pem (250003 B);
          .../Contents/Resources/cacert.pem (1164 B);
          .../Contents/Resources/ssl/certs/cert.pem (1164 B);
          .../Contents/Resources/ssl/certs/11adb33e.0 (1164 B);
          /Users/runner/_work/openssl/openssl/tmp/macos/x86_64/ssl/cert.pem (1164 B);
          /Users/runner/_work/openssl/openssl/tmp/macos/x86_64/ssl/certs/11adb33e.0 (1164 B);
          /_work/... FAILED: [Errno 30] Read-only file system
```

The launch still loads settings (`settings-load lines: 11`), accepts 124
connections and lives 35.3 s, but every intercepted asset handshake carries no
application bytes and the log repeats `TlsVerificationFail` 43 times:

```
host assetdelivery.roblox.com [intercepted]: 2 connect(s), up 230 B (app 0 B), down 124 B,
  2 TLS completed (TLSv1.2), 0 TLS failed, 0 request(s)
```

So the 151-certificate store is compiled into the binary: the bundle file, a
`Resources/cacert.pem` beside it, an OpenSSL hashed directory and the build-time
default paths all leave the decision unchanged. Only `DFFlagHttpUseEmbeddedCaCerts`
selects a different store, and that flag cannot be delivered before the first
verification because delivering it requires a TLS session that verification is
what rejects.

### 22.1 Settings served by Fleasion cannot arrive

`cold+settings` already serves a faithful 26,474-setting document with
`DFFlagHttpUseEmbeddedCaCerts="False"` (§17). With the settings host intercepted,
the Player's log shows three TLSv1.2 handshakes, `up 369 B (app 0 B)`,
`down 186 B` and `0 request(s)`, then `fetch flag exception: HttpError:
TlsVerificationFail` at 1.25 s and `settings-load lines: 0`. The client never
sends an HTTP request on the connection, so no payload, however faithful, is
ever read. That is the mechanism that blocks the flag-delivery direction, not the
document's shape.

## 23. Local trust channels: all three measured, all three inert

Runs `47579906485` and `47580787208`, all against the settings-tunnel baseline,
same harness, fresh launch each time. Numbers are per Player log section; lifetime
is the harness kill at the 35 s deadline (`returncode=-9`), not a crash.

| variant | assetdelivery requests | app bytes up | TlsVerificationFail | settings-load | lifetime |
| --- | --- | --- | --- | --- | --- |
| `cold+settingstunnel` (baseline) | 0 | 0 B | 42 | 11 | 35.31 s |
| `+localsettings` | 0 | 0 B | 44 | 12 | 35.23 s |
| `+curlca` | 0 | 0 B | 44 | 12 | 35.24 s |
| `+keychain` | 0 | 0 B | 44 | 11 | 35.25 s |
| `+localsettings+allpaths` | 0 | 0 B | 46 | 12 | 35.22 s |
| `+localsettings+curlca` | 0 | 0 B | 50 | 12 | 35.24 s |
| `+localsettingsfull` (all three) | 0 | 0 B | 42 | 12 | 35.26 s |

Every intercepted asset handshake still completes TLSv1.2 and is abandoned with
no application bytes, e.g.

```
host assetdelivery.roblox.com [intercepted]: 2 connect(s) from 3.0s,
  up 230 B (app 0 B), down 124 B, 2 TLS completed (TLSv1.2), 0 request(s)
```

### 23.1 The startup settings file is read, and only read

The bundle settings JSON is genuinely consumed before the first asset socket:

```
2026-12-05T23:02:10.247Z,1.247447 [FLog::Output] LoadClientSettingsFromLocal:
  "{"DFFlagHttpUseEmbeddedCaCerts": false}
```

That is 1.25 s in the first run and 1.56/1.85/2.22 s in the combos, against first
asset handshakes at 2.5–4.9 s, so the ordering premise holds: the document is
parsed at startup, echoed in the log, and the flag still changes nothing. The HTTP
verifier's CA set is not selectable through the local settings, the OpenSSL
environment (`SSL_CERT_FILE`, `SSL_CERT_DIR`, `CURL_CA_BUNDLE`, `CURL_CA_PATH`),
the keychain, or any file we wrote. The binary states why in its own string
table, where the flag name sits next to its failure modes:

```
HttpUseEmbeddedCaCerts
[DFLog::HttpTraceError] Failed to allocate embedded CA certificate store
[DFLog::HttpTraceError] Failed to load embedded CA certificates
```

The store is a compiled blob, allocated by the HTTP client itself; `false` does
not switch the verifier to a file or system store that anything local can seed.

## 24. The settings tunnel is the macOS launch default

The harness now runs one configuration, `cold+settingstunnel`: it tunnels
`clientsettingscdn.roblox.com` and `ecsv2.roblox.com` for the whole launch and
TLS-terminates every asset host, with `force_ca_flag=True`. Everything else went
with the variants that used it — the trust-store writers, the OpenSSL/curl
environment overrides, the keychain install, the flag-cache reader, the keylog,
the "arm one host" windows and the plaintext cache prototype.
`tests/test_macos_flag_cache.py` covered only the deleted cache reader, so it is
deleted too, and the flag-cache workflow is now the settings-tunnel workflow
(`cold+settingstunnel*3`, two primer launches and the measured one).

Could this be what Fleasion does by default? It is now. The macOS Env Proxy
route (the default: `proxy_mode` is `env`) starts with both
`CUSTOM_FFLAGS_INTERCEPT_HOSTS` in `_env_proxy_intercept_excluded_hosts`, so
`FleasionProxy._should_intercept_explicit_host` tunnels them, and the 30 s
launch warmup saves and restores that exclusion, so they stay tunnelled after
the window ends. That is the configuration that outlives the Player's first
settings fetch.

What had to be resolved first:

- FFlag rewriting only happens on a response the proxy terminates, so the
  exclusion is a function of whether a rewrite is in play.
  `ProxyMaster._apply_clientsettings_launch_route` keeps the hosts tunnelled only
  when neither custom FastFlags nor the forced embedded-CA flag ask for a
  rewrite, and `refresh_custom_fflag_interception` re-runs the same decision the
  moment the toggle changes (`_sync_clientsettings_passthrough`). Enabling custom
  FastFlags takes both hosts back into interception; disabling them returns them
  to the tunnel. This uses the existing `CUSTOM_FFLAGS_INTERCEPT_HOSTS` set, with
  `_set_clientsettings_passthrough` as the one place that adds or removes it
  (Linux's pinned Sober bootstrap already used the same mechanism).
- `force_ca_flag` used to be `IS_MACOS` for every session, which would have
  counted as "rewriting in play" forever and made the tunnel impossible. It now
  follows the custom-FastFlag toggle: off on a tunnelled default launch, where
  there is no settings response to carry it, and on again with the first custom
  FastFlag. The Hosts File route keeps intercepting the settings hosts whenever
  they are routed, so the flag still arrives there when FastFlags are enabled.
- The asset path does not improve. The baseline measured 0 assetdelivery
  requests, 0 application bytes and 42 `TlsVerificationFail` events (§23), so
  the session still never loads a game. Its 35 s is the harness deadline, not a
  working session.
- `ecsv2.roblox.com` is not in `INTERCEPT_HOSTS` at all, so in product terms the
  two settings hosts are `clientsettings.roblox.com` and
  `clientsettingscdn.roblox.com`; the harness exclusion of `ecsv2` was a no-op.
- The managed Hosts File route cannot honour a per-host exclusion: its handlers
  (`_handle_client`, `_handle_direct_splice`) decide from `_intercept_hosts`
  alone, and the connection has already reached loopback before the proxy sees
  it. `_apply_clientsettings_launch_route` therefore returns no exclusion there
  and logs that the settings tunnel applies to the Env Proxy route only; it does
  not pretend the tunnel is active.

The launch warmup still runs first: `launch_managed` arms
`begin_macos_launch_warmup`, which defaults to 30 s
(`FLEASION_MACOS_LAUNCH_WARMUP_SECONDS` overrides it) and covers the first
settings fetch. The difference is what happens after it: the settings hosts stay
tunnelled instead of being intercepted again. The harness stops at its deadline,
so what happens at a settings poll after 30 s is still unmeasured; the user's own
Player log is the evidence for that, not another probe variant.

Verdict, corrected: the settings tunnel is the macOS Env Proxy launch default.
The earlier verdict in this section — that it could only be a diagnostic because
excluding the settings hosts switched `CustomFFlagModifier` off — described the
state before the exclusion was tied to the rewrite request and no longer holds.
What the tunnel buys is survival past the first settings fetch, not assets: every
asset fetch still fails verification, so the mission's asset goal remains open.

### 24.1 Tests for both halves of the rule

`tests/test_macos_launch_warmup.py` covers the routing decision and the toggle
that reverses it:

- default Env Proxy launch: `_apply_clientsettings_launch_route(env_proxy_mode=True)`
  returns exactly `CUSTOM_FFLAGS_INTERCEPT_HOSTS`, both settings hosts included,
  and leaves the forced CA flag off;
- custom FastFlags enabled: the same call returns no exclusions and turns the
  forced CA flag on, so the hosts are intercepted and the rewrite can land;
- a modifier that was forced to deliver the embedded-CA flag on its own also
  takes the hosts back into interception, which is the second trigger the rule
  names;
- Hosts File route: no exclusion is reported, because that route cannot tunnel
  them;
- toggling custom FastFlags moves both hosts in and out of the exclusion set
  through `set_intercept_excluded_hosts`, and a toggle during the launch warmup
  changes what the warmup restores.

The existing launch-warmup and certificate-flag assertions still pass; the only
edits they needed were the renamed patch target of
`_set_clientsettings_passthrough`.

The pruned harness reproduced the baseline in run `47584179826` (job
`145875248632`, `cold+settingstunnel*3`): the first launch never dialled and was
killed at 30 s, then the two measured launches lasted 35.34 s and 35.14 s with 11
settings-load lines each, two tunnelled connections each to
`clientsettingscdn.roblox.com` and to `ecsv2.roblox.com`, and
`assetdelivery.roblox.com` still at 0 requests and 0 application bytes.
