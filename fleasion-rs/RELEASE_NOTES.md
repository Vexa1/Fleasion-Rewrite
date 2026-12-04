# Fleasion Rust v0.1.10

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
