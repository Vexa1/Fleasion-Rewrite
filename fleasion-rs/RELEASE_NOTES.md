# Fleasion Rust v0.1.8

## What's new in 0.1.8

This release reworks the dashboard's layout, theme, cards and log panel. Nothing
about the proxy, certificates, launching, scraping or logging behaviour changed;
the same buttons and settings sit in new places.

- **Layout.** A compact top bar (title, status pill, Launch Roblox, Start/Stop
  and a settings button) and a tab strip with the certificate summary. The
  certificate check table moved into its own window, and failures stay pinned
  above the scrolling content. The log panel is resizable and remembers its
  height and collapsed state between runs.
- **One theme.** A single dark palette, spacing grid, font scale and a set of
  button and card helpers now live in `theme.rs`; every tab uses them instead of
  its own colours.
- **Proxy and Settings cards.** Routing, Intercept TLS version, Certificates and
  Roblox are cards, with the less-used controls in a collapsed Advanced section.
  Settings is grouped into General, Logging, Appearance, Cache and Startup cards
  with a one-line help under each setting.
- **Log panel.** Level and component filters, a search box, Show debug and Pause
  auto-scroll; Copy all logs, Copy last 200 lines, Copy diagnostic report, Save
  to file and Clear view; coloured monospace rows, virtualized with a fixed row
  height so thousands of entries stay smooth; clicking a row opens its full text.
  DEBUG and the periodic `pgrep`/`ps` polling lines are hidden by default and
  still included in every copy and file.
- **Other tabs.** Replacer, Scraper, Modifications, Miscellaneous and Subplace
  Joiner use the same cards and headings, with empty-state messages instead of
  blank areas. Tables have a header row, zebra striping and columns you can
  resize by dragging a separator.

## Verification

- `cargo fmt --all` and `cargo check --workspace --all-targets --target
  x86_64-apple-darwin` are clean, and `cargo test -p fleasion-gui` passes.
- The UI was compiled but not rendered on a display; the visual layout of the
  new cards, tables and filters has not been reviewed on a Mac.
