# Fleasion Rust v0.1.9

## What's new in 0.1.9

- **Experiments card on the Proxy tab.** It runs the certificate FastFlag candidates
  the binary scan found, one flag set per launch, and records what each launch
  produced. Nothing about the proxy, the certificates or the normal Launch path
  changed; this is an extra card with its own button.
- **How a trial runs.** Fleasion quits Roblox, snapshots both
  `ClientAppSettings.json` files it patches, writes the base flags plus exactly one
  candidate flag, launches the Player through the same Env Proxy launcher the
  Launch button uses, waits up to 12 seconds while re-writing the set every 250 ms
  (the CA patch and the launch guard re-assert the base flags during a launch),
  then reads the newest `*_Player_*_last.log` and the proxy session log.
- **What it records.** Whether `TlsVerificationFail` appears, whether any request
  arrived on `clientsettingscdn.roblox.com`, and whether the Player was still
  running after 12 seconds. The files are restored byte for byte after every run and
  Roblox is quit between runs. The run stops at the first set that makes a request
  arrive or removes `TlsVerificationFail`, and the table and the copied diagnostic
  report say which one it was.
- **Safety.** The card carries Roblox's rule that custom FastFlags outside its
  allowlist can get an account banned, the run button needs an acknowledgement, and
  the first run needs a confirmation dialog. "Only allowlisted flags" is on by
  default, which runs the baseline (the flags Launch already writes) because none of
  the scanned certificate names is on Roblox's local allowlist — `ROUTING3.md`
  explains why, and why Python delivers flags through the ClientSettings response
  instead of the file.

## Verification

- `cargo fmt --all` and `cargo check --workspace --all-targets --target
  x86_64-apple-darwin` are clean.
- `cargo test -p fleasion-core -p fleasion-gui --target x86_64-unknown-linux-gnu`
  passes (204 + 53 tests), including the new candidate, allowlist, verdict and report
  tests.
- No experiment was run: this release was built and tested on Linux, so the
  launch/quit/wait loop, the log and CDN detection and the file restore have not
  been exercised against Roblox, and the card has not been rendered on a display.
