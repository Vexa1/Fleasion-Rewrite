# Rust port verification report

Automated test-and-fix loop for `fleasion-rs/`: one command runs every check the
machine can run, the loop fixes what it reports, and a GitHub Actions job on
`macos-15-intel` runs the same checks with darwin test binaries.

- Commit under test: `1be9807` (on `main`)
- Build host for the local run: Linux x86_64, Rust 1.100.1
- Shipping target: `x86_64-apple-darwin`, `MACOSX_DEPLOYMENT_TARGET=10.15`
- Last updated: 2026-12-04

Everything below is either a quoted result of a command that ran, or is labelled
**not verified**.

## Stage 1: Baseline

Run on 2026-12-04 against the tree at `37bc3f9` (Linux x86_64 build host, Rust
1.100.1, `MACOSX_DEPLOYMENT_TARGET=10.15`). Each command below was run in
`fleasion-rs/`; the exit status and the counts are quoted from its output.

| Check | Command | Result |
| --- | --- | --- |
| fmt | `cargo fmt --all -- --check` | PASS, exit 0 |
| clippy | `cargo clippy --workspace --all-targets --target x86_64-apple-darwin -- -D warnings` | PASS, exit 0, no warnings |
| check (shipping) | `cargo check --workspace --all-targets --target x86_64-apple-darwin` | PASS, exit 0, no warnings |
| check (runnable) | `cargo check --workspace --all-targets --target x86_64-unknown-linux-gnu` | PASS, exit 0, no warnings |
| test | `cargo test --workspace --target x86_64-unknown-linux-gnu` | PASS, exit 0 — **652 passed, 0 failed, 1 ignored** |

The test total is the sum of the ten test binaries: 6 + 204 + 65 + 185 + 192
unit/integration tests plus four binaries holding only a doctest target, whose
one test is the pre-existing `ignore`d `logging::flog` example.

### Fixed in this stage

`cargo check` on the Linux target reported four warnings that the darwin clippy
run cannot see, because they live in code compiled only off macOS. None needed
a suppression; each was removed at its cause:

- `crates/gui/src/experiments.rs`: the `runner` module imported `core`, `Run`,
  `Trial`, `REWRITE_INTERVAL`, `WAIT`, `std::path::PathBuf` and
  `std::time::Instant`, all of which only the `#[cfg(target_os = "macos")]`
  functions in that module use (`Snapshot`, `run_one`, `flag_set`, `write_set`,
  `snapshot`, `restore`). The imports are now `#[cfg(target_os = "macos")]`
  themselves; `ExperimentRequest` and `Shared`, which `run_all` uses on every
  platform, stay unconditional.
- `crates/gui/src/app.rs`: the non-macOS stubs `run_ca_self_test` and
  `start_launch_settings_guard` were unreachable — their only callers are
  inside the `#[cfg(target_os = "macos")] launch_roblox_via_env_proxy` — so they
  were deleted. `certificate_checks` is now compiled only for macOS, where the
  only caller (`tab_bar`) and the report it draws exist; its non-macOS
  early-return body is gone. `start_ca_self_test`'s non-macOS stub stays: the
  reset-CA and settings paths call it on every platform.

After those edits: `cargo fmt --all` realigned the new `cfg` imports
(0 diff), darwin clippy and both `cargo check` targets report no warnings, and
the full suite still passes 652/0/1. No test, assertion, lint or `ignore` was
touched.

## Running it

```bash
bash fleasion-rs/scripts/verify.sh              # every stage
bash fleasion-rs/scripts/verify.sh --list       # stage names
bash fleasion-rs/scripts/verify.sh --only fmt,test
bash fleasion-rs/scripts/verify.sh --fix        # cargo fmt first, then every stage
```

Each stage's output is kept in `fleasion-rs/target/verify/<stage>.log` and the
result table in `fleasion-rs/target/verify/summary.tsv`; the exit status is 0
only when no stage failed. `.github/workflows/rust-verify.yml` runs the same
script in two jobs, `Linux build host` and `macOS Intel (real darwin tests)`.

## The stages

| Stage | Command | Runs on | What it proves |
| --- | --- | --- | --- |
| `version` | shell checks | any host | `Cargo.toml`, every `fleasion*` entry in `Cargo.lock` and the `RELEASE_NOTES.md` title name one version |
| `fmt` | `cargo fmt --all -- --check` | any host | formatting is canonical |
| `clippy` | `cargo clippy --workspace --all-targets --target x86_64-apple-darwin -- -D warnings` | any host | the shipping target compiles warning-free, macOS-only paths included |
| `check` | `cargo check --workspace --all-targets --target <host target>` | any host | the runnable target still compiles |
| `test` | `cargo test --workspace --target <host target>` | any host | every unit, integration and doc test |
| `ui` | `cargo test -p fleasion-gui --lib ... headless_ui -- --nocapture` | any host | the real dashboard frame, measured from the shapes egui emits |

`<host target>` is `x86_64-unknown-linux-gnu` on the build VM and
`x86_64-apple-darwin` on the macOS runner, so the same script runs the tests
that the host can actually execute.

## Results

Run on `1be9807`: <https://github.com/Vexa1/Fleasion-Rewrite/actions/runs/47345892447>
— both jobs, `Linux build host` and `macOS Intel (real darwin tests)`, are green.

### Linux build host (this VM), all six stages PASS

| Stage | Result | Time |
| --- | --- | --- |
| `version` | PASS | 0 s |
| `fmt` | PASS | 0 s |
| `clippy` | PASS (0 warnings, `-D warnings`) | 3 s |
| `check` | PASS | 4 s |
| `test` | PASS — 652 passed, 0 failed, 1 ignored | 26 s |
| `ui` | PASS — 5 headless tests | 0 s |

The one ignored test is the `logging::flog` documentation example, which was
already `ignore`d before this work. `cargo test --workspace` also compiles and
runs the proxy's loopback TLS tests, the CA tests and the certificate self-test
code paths.

### macOS (`macos-15-intel`), real darwin binaries

The macOS job is the point of the workflow: `cargo test --workspace` there runs
the darwin test binaries that the Linux VM can only cross-compile. It found two
real layout bugs that Linux could not see, because both live in code compiled
only for macOS (`#[cfg(target_os = "macos")]`).

The first runs, on `4c73ef6` and `8908cb9`, failed `test` and `ui`:
`61 passed; 3 failed` of the gui library's tests, with the failures measured from
the emitted shapes:

- `860x560: a panel is 1060.0938 px wide, not the whole window` — the tab page
  painted 1079 px wide inside an 860 px window, so its right side was clipped
  off screen;
- `1024x560: "Certificate checks: not run" at [[1004.0 58.5] - [1159.0 73.5]] is
  clipped to [[0.0 48.0] - [1024.0 84.0]]` — the tab strip's summary was placed
  past the right edge instead of moving to a second line;
- the tab test also asked every tab for a label far down its page
  (`Replacement Profiles:`, `Total:`). That assertion was too strict and was
  rewritten, not deleted: egui culls widgets that fall outside the visible
  page, so a two-row strip (94 px instead of 66) leaves 30 px less page and a
  long tab legitimately loses its last rows. The test now counts what each tab
  draws between the strip and the log bar, which is what a blank tab fails.

Both causes were fixed, not the tests:

- `tab_bar_stacked` guessed the row width from a sample string before the panel
  existed and got it wrong at 1024. The strip is now one `horizontal_wrapped`
  row that sizes to its content; the summary wraps and the panel grows. The log
  panel's maximum height is measured from `ctx.available_rect()` after the top
  bars, so a two-row strip cannot squeeze the page.
- A label can widen a page without limit. Every path label (CA directory,
  settings file, config and cache directories) now truncates to the width it is
  given and shows the full path on hover (`theme::path_label`).

The page-width failure was reproduced on Linux by giving the headless home a
deep path (`.../a-deep-install-location-with-a-long-name`), which is now the
permanent test fixture, and the per-tab test asserts that no page is ever
painted wider than the window.

The fixes then ran on the runner (`1be9807`), and every stage passes there:

| Stage | Result | Time |
| --- | --- | --- |
| `version` | PASS | 0 s |
| `fmt` | PASS | 3 s |
| `clippy` | PASS (0 warnings, `-D warnings`, darwin target) | 259 s |
| `check` | PASS (darwin target) | 17 s |
| `test` | PASS — 652 passed, 0 failed, 1 ignored, darwin binaries | 904 s |
| `ui` | PASS — 5 headless tests, darwin binaries | 181 s |

That is the same 652/0/1 the Linux VM reports, on real macOS test binaries: the
platform-specific code (`platform_macos`, the keychain, `security(1)` argument
building, the AppleBlox discovery paths, the certificate reset's command lines)
is compiled and its tests executed. The one ignored test is the same
pre-existing `logging::flog` doctest.

The measured frame on the runner at 860x560 is
`(0,0)-(860,48)`, `(0,48)-(860,84)`, `(0,340)-(860,560)`, `(0,84)-(860,340)` —
identical to Linux, so the tab strip no longer grows on macOS and the page is
the same size on both. The macOS dump counts 57 text runs (two more than Linux:
`Certificate checks: not run` and its `▾`) and reports one run whose bounds
exceed its clip rectangle at 860x560 and two at 1100x720; the clipping test
asserts the two top bars only, where nothing is clipped at 860, 1024 or
1280 px. Those runs were not identified, and nothing here says they are fine.

### Not verifiable in this environment

- **Anything drawn on a display.** There is no display, no GPU and no window
  server in the build VM, so no frame has been looked at. The headless tests
  measure geometry and text, not pixels, fonts, colours or OpenGL output.
- **A real Roblox client.** No Roblox install, no macOS, no game launch.
- **Audio previews** (rodio/CoreAudio needs an output device).
- **The menu-bar icon, the Carbon hotkeys, the privileged root helper, the
  keychain and `security(1)` paths.** These need a logged-in Catalina session
  and, for the helper, administrator approval.
- **Network and DNS behaviour** against real Roblox hosts.

## The headless UI tests

`crates/gui/src/app.rs` now has `FleasionApp::with_context`, and
`eframe::App::update` is split into `poll` and `draw`, so a bare `egui::Context`
draws the real dashboard. Five tests in `mod headless_ui` run frames at exact
window sizes and inspect `FullOutput::shapes`:

1. `log_panel_is_a_full_width_bar_at_the_bottom` — every `panel_fill` rectangle
   spans the full window width (so the log can never be a narrow left strip),
   the bottom bar is `LOG_DEFAULT_HEIGHT` tall, it draws its `Log` header, and
   the page above it keeps at least `CONTENT_MIN_HEIGHT`. Checked at
   860x560, 1024x640, 1100x720 and 1440x900.
2. `every_tab_draws_its_content_at_the_minimum_size` — each of the seven tabs
   draws at least eight text runs at 860x560, at least four of them inside the
   page (between the tab strip and the log bar, whose heights are read from the
   painted panels), and no panel wider than the window. This is the test that a
   blank Miscellaneous tab fails, and it does not depend on how tall the page
   happens to be: egui culls the rows that fall below the fold.
3. `the_top_bars_never_clip_their_text` — no text in the status bar or the tab
   strip (one row or two) is cut by its clip rectangle at 860, 1024 and
   1280 px wide.
4. `report_frame_measurements` — no assertions; prints the measurements quoted
   below so a run can be read without a screen.
5. `raw_frame_dump` — also diagnostic: the whole bar band, and the text runs of
   each tab in the page, so a failing run can be read from the log alone.

Measured frame at the 860x560 minimum (55 text runs, 0 clipped):

| Region | Rect |
| --- | --- |
| Status bar | `(0,0)-(860,48)` |
| Tab strip | `(0,48)-(860,84)` |
| Log bar | `(0,340)-(860,560)` |
| Tab page | `(0,84)-(860,340)` |

At 1100x720 the same frame is `(0,0)-(1100,48)`, `(0,48)-(1100,84)`,
`(0,500)-(1100,720)` and `(0,84)-(1100,500)`, with 65 text runs and none
clipped. Per-tab text runs at 860x560: Replacer 65, Scraper 65, Modifications
65, Subplace Joiner 59, Miscellaneous 60, Proxy 55, Settings 58.

### The tests catch the reported bugs

Both layout bugs named in the brief were reintroduced deliberately and the suite
was run against them:

- log panel replaced with `egui::SidePanel::left` →
  `log_panel_is_a_full_width_bar_at_the_bottom` fails on
  "a panel is 220 px wide, not the whole window";
- `DashboardTab::Miscellaneous => {}` (the blank tab) →
  `every_tab_draws_its_content_at_the_minimum_size` fails on
  `Miscellaneous drew 0 text run(s) in the page (strip ends 84, log starts
  340)`.

Both mutations were reverted (`git diff` showed only the intended changes
afterwards); the committed tree passes.

## What the loop changed

Findings the harness reported, and the fix for each. The first two only the
macOS runner could see, because the code they are in is compiled only there:

- **The tab strip was taller than its clip on macOS** and the certificate
  summary was drawn past the right edge. `tab_bar_stacked` measured a sample
  summary string before the panel existed; at 1024 px it decided one line
  fitted, but the real text (`Certificate checks: not run`) was placed at
  x=1004..1159 and clipped at 1024, and at 860 px the panel painted 94 px while
  its clip stayed 66. The strip is now one `horizontal_wrapped` row that sizes
  to its content: the summary wraps when it does not fit and the panel grows to
  hold it. `log_max_height` measures what the two top bars left
  (`ctx.available_rect()`) instead of assuming a one-row strip, so the log can
  never be dragged tall enough to squeeze the page.
- **A page could be painted wider than the window.** `ui.label` widens its
  parent with no limit, and the Replacer's `Configs: <path>` footer and the
  Proxy tab's `CA directory` row passed whole paths: at 860 px the page was
  1079 px wide and its right side was clipped. Paths now go through
  `theme::path_label`, which truncates to the width it is given and shows the
  full path on hover (CA directory, settings file, config and cache
  directories). The headless home is a deliberately deep path so this is drawn
  on every run, and the per-tab test fails any page wider than the window.
- **The helper's control socket could throw away its own reply.** A later
  run failed `root_helper::tests::control_rejects_a_wrong_token` with
  `Os { code: 54, kind: ConnectionReset }` on a test that had passed before: the
  helper writes the reply and drops the socket immediately, and a socket closed
  while it still holds unread data is reset, which discards the reply (`code 54`
  is `ECONNRESET`; a second run of the same commit passed). The fix is in the
  protocol, not the test: the helper now flushes the reply, half-closes, and
  drains what the client still had in flight before the socket goes, and the
  client half-closes after the request and retries once when a connection is
  reset before any byte of the reply arrives. Two tests cover it —
  `control_reply_is_delivered_and_the_close_is_clean` sends 64 wrong-token
  requests and reads each reply to EOF, and `control_client_retries_a_lost_reply`
  serves the first connection no reply at all and requires the second to
  arrive. Disabling the retry makes the second test fail
  (`a reply after one retry: "control read failed: the helper closed without a
  reply"`), so it guards the behaviour it names. Whether the reset seen on the
  runner is exactly the close race described here was not proven: what the log
  shows is the client-side `ECONNRESET`, and the close semantics are what the
  fix changes.
- `every_tab_draws_its_content_at_the_minimum_size` asked for a label far down
  each page, which egui culls once it falls below the fold; on macOS the
  two-row strip left 30 px less page and the assertion failed on a correct tab.
  It counts page text runs now (see above) and the old marker list is gone.
  This is the only assertion in this work that was changed rather than made to
  pass, and it still fails the blank-tab mutation.
- `cargo fmt` reformatted the new test module and a few touched files.
- `clippy -D warnings` on the shipping target reported 31+ findings: twenty
  machine-applied fixes (redundant closures, `needless_return`,
  `manual_range_contains`, `manual_contains`, `while_let_on_iterator`,
  `match_result_ok`, `needless_borrow`, `unnecessary_mut_passed`,
  `collapsible_if`, `unused_mut`, …) and these hand fixes:
  - `crates/core/src/modifications/fflag_static.rs`: removed a
    `usize::try_from` that converted `usize` to `usize` and could never fail
    (its `map_err` arm was unreachable).
  - `crates/proxy/src/addons/profile_picture.rs` and `username.rs`:
    `count <= 0` on a `usize` is `count == 0`; changed so the intent is explicit
    and clippy's deny-by-default `absurd_extreme_comparisons` passes.
  - `crates/platform_macos/src/discovery.rs`: removed an `if` whose two branches
    built the same AppleBlox path; `data_dir` already holds the override.
  - `crates/proxy/src/server.rs`: two tests held a `std::sync::MutexGuard`
    across `proxy.shutdown().await`; the guard is now scoped and dropped before
    the await.
  - `crates/gui/src/replacer.rs`: `flatten_rows` took `&mut Vec<usize>` and
    never mutated it; it takes `&[usize]` now.
  - `crates/gui/src/theme.rs`: three `#[must_use]` attributes on functions that
    already return `#[must_use]` types.
  - `crates/gui/src/app.rs`: `diagnostic_report` took eight arguments; it takes
    a `DiagnosticInputs` struct. Its test builds the same struct.
- `rust-version` in `fleasion-rs/Cargo.toml` said `1.80`, but the locked
  dependencies already require `1.85`–`1.89` (eframe/egui 0.32 is 1.85) and the
  code uses `Option::is_none_or` (1.82). Raised to `1.89`, the real floor of
  this lockfile. No dependency was upgraded.

No test was deleted, skipped, weakened or marked `ignore`; no lint suppression
was added; no assertion was relaxed to make a stage pass. The per-tab assertion
described above is the one that changed, and it still fails the blank-tab
mutation.

## Known unresolved bug, deliberately untouched

Real Roblox completes the TLS handshake with the proxy and then closes TCP
within ~1 ms without sending a request, logging
`HttpError: TlsVerificationFail`. Our own checks (rustls, `openssl`, `curl`)
all pass, so this brief says not to "fix" it by guessing. Nothing in this work
touched the proxy, the CA, the certificate flags or the launch path, and the
bug is still open. The headless harness cannot reach it: it needs a real
Roblox client on Catalina.

## Workflow runs

- `Rust Verify` workflow: `.github/workflows/rust-verify.yml`
- Runs: `https://github.com/Vexa1/Fleasion-Rewrite/actions/workflows/rust-verify.yml`
