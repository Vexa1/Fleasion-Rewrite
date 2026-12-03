# Fleasion → pure Rust: full inventory

Source of truth: `Vexa1/Fleasion-Rewrite` @ `07d1495` (162k LOC Python, 266 test files). Target: `fleasion-rs`, macOS 10.15 x86_64, pure Rust, rustls, eframe/egui+glow.
Python reference lives in `src/fleasion/` and is never modified.

## 1. Features (one line each)

### Proxy / interception
- Env Proxy mode (default): local TLS proxy on `127.0.0.1:58443`; Roblox relaunched with `HTTP(S)_PROXY`/`ALL_PROXY` + `NO_PROXY=localhost,127.0.0.1,::1`; no hosts edit, no port 443, no root.
- Hosts File mode: `/etc/hosts` entries (`# Fleasion proxy entry`) redirect intercepted hosts to localhost and a direct TLS server listens on `443` (needs root helper).
- Intercepted hosts: `assetdelivery.roblox.com`, `fts.rbxcdn.com`, `contentdelivery.roblox.com`, `gamejoin.roblox.com`, `apis.roblox.com`, `thumbnails.roblox.com` (helper also allows `clientsettings*.roblox.com`).
- Own CA + per-host leaf certs in `proxy_ca/` (`ca.crt`, `ca.key`); CA must keep 30 days, leaf 7 days, leaf validity 825 days, 5 min clock skew, SAN/multi-host certs, key perms 0600.
- CA install into every Roblox install's `ssl/cacert.pem` (rewrite only our PEM block, verify before writing hosts entries) and force `DFFlagHttpUseEmbeddedCaCerts=False`.
- Upstream transports: `auto`, `direct_ip`, `system_proxy`, `http_connect` (Basic auth), `socks5` (auth); VPN caps `vpn_compat_max_assetdelivery_connections=16`, `vpn_compat_max_cdn_connections=32`.
- Wire-preserving passthrough mode (forward bytes/headers untouched when nothing is modified; never strip encoding without re-encoding).
- HTTP/1.1 and HTTP/2 feature engine (h2 bridge, 64 MiB body cap, flow-control windows); TLS 1.3/1.2 record crypto + splice of real handshakes with a key provider; keep-alive, chunked and close-delimited bodies.
- Replacement engine: modes `remove`/`id`/`cdn`/`local`; keys by asset ID or asset type; per-ID filters (`min_length`,`max_length`,`min_size`,`max_size`); precedence replace > remove, local > cdn > id, later enabled config wins.
- V1/V2/V3 asset batch request/response handling, lossless envelope conversion (`requestId`→asset), fail-closed on ambiguity.
- Direct asset endpoints `/v1/asset?id=`, `/v2/asset?id=`, `/v1|v2/assetId/<id>` (skip pinned `id=` variants).
- Addons: gamejoin request/response rewrite, subplace block/stall (blacklist + mode), reserved-server rejoin, follow-user, username spoofer (self/others, "verified", game-creator), profile-picture spoofer (local image → CDN route `/__fleasion__/pfp/`), `TexturePack` stripping.
- Custom FastFlags via ClientSettings rewrite (`/settings/application/`, `/settings-compressed/application/`, `PCClientBootstrapper`), 30 s upstream revalidate, forced `DFIntSecondsBetweenDynamicVariableReloading=0`, startup cache pre-fill so early flags apply.
- Auto-replace rules: `header`, `json_path`, `plain_text`, `query_param`, `regex` × request/response/both; import/export JSON.
- Proxy traffic tab: host/path/method/status/size/ms log, text search + row highlight, request/response preview, pause-and-edit/forward/drop per stage, replay, optional persistence (`proxy_traffic.json`), saved column widths.
- Cache-scraper addon: learns assets from batch requests then captures CDN bodies with URL, content type, SHA hash, size, timestamp; creator/name lookup via Roblox API with retries and session reuse.
- TexturePack capture: XML manifest → Color/Normal/Metalness/Roughness slots, highest-resolution KTX2 kept per slot.
- Original thumbnail/metadata fetch straight to remembered upstream IP (TLS SNI + hostname verify, never via the interceptor, bounded 128 KiB).

### Cache / assets
- Cache index `index.json` (`{version:"1.0", assets:{"<type>_<id>":{id,type,type_name,url,size,compressed,hash,cached_at,metadata,detected_type,raw_size}}}`), debounced writes, 256-entry LRU read cache.
- Asset files `Cache/<TypeName>/<id>.bin` + `.raw` sidecar (pre-conversion) + `TexturePack/slots/<id>_slot<N>.ktx2`.
- Cache viewer: group/filter by asset category and type (8 categories, 75 type names over IDs 1–80), search by ID/name/type/hash/URL, sortable + resizable columns, column visibility menu, creator/CDN columns hidden by default, saved layout.
- Previews: images (KTX/KTX2→PNG), OBJ/mesh viewer (OpenGL, orbit+FPS camera, wireframe, grid, vertex colors, auto-rotate), audio player, animation viewer (R15+R6 3D, speed, free camera), font viewer, JSON tree viewer, RBXM/RBXMX structure, TexturePack maps, hex dump fallback.
- Conversions: KTX/KTX2→PNG, DDS→PNG, ORM compositing, PNG→KTX2, `.mesh`↔OBJ (V2.00), CSG↔mesh (CSGMDL), SolidModel↔OBJ, RBXM↔RBXMX (binary+XML), R15↔R6 animation, rigged mesh GLB, place `.rbxl` export.
- Export formats: raw original, binary decompressed, converted (png/ogg/mp3/obj/rbxmx/xml), slot KTX2 files, whole-game dump; filename order from `export_naming` (name/id/hash) into `<CONFIG_DIR>/FleasionNT/Exports`; copy converted file to clipboard.

### Replacer / configuration
- Config profiles (`configs/*.json`): new/rename/duplicate/delete (last one protected), enable/disable, `last_config`, `enabled_configs`.
- Rule rows: profile (name, enabled, `replace_ids`, `mode`, `remove`, `with_id`, `cdn_url`, `local_path`, `filters`) plus collapsible groups; drag/drop, file drop, Browse.
- Config-relative asset paths `/Folder/file.obj` (≤10 nesting levels, resolved inside `configs/` before absolute paths).
- Import/export config JSON, clipboard copy-all, conflict checker mirroring proxy precedence, config-folder watcher for externally copied files, keybind column.
- PreJsons: download `CLOG.json` + per-game originals/replacements into `PreJsons/{originals,replacements}/`, thumbnail grid, load selected into Replacer.

### Modifications / FastFlags
- Eager file modifications into Roblox `Resources`: `target_path` ← local file / asset ID / bundled file; originals stashed in `ModOriginals/<stash-key>/`; reapply on launch, restore on exit; per-type preview (mesh/audio/font/image).
- Bundled assets `empty.mesh`, `empty.mp3`, `empty.ogg`, `empty.tex`; custom mod dialog; sky (6 faces + indoor), cursors, fonts, head variants, texture/CSG targets; Sober path mapping table.
- FastFlags tab: editor with folders, enable/disable set (`custom_fflag_disabled`), values normalized to strings, import/export JSON, named profiles (`FastFlagProfiles/*.json`, replace or merge), actions (flag sets, `custom_fflag_actions`), hotkeys, Roblox FastFlag browser (from ClientSettings releases, `fflag_browser.json`), ban-risk warning gate, live apply through proxy.
- Static flag work: PE/ELF/Mach-O(x86_64+arm64) scans cached in `fflag_scans/`, known-name resolution, Windows `flag_cache.dat` seeding, macOS `ClientSettings/ClientAppSettings.json` + bootstrapper re-assert, `GlobalBasicSettings_13.xml` framerate cap.
- Read-only guard (opt-in `lock_roblox_files_read_only`): chmod managed files + persist exact original modes in `read_only_modes.json`, with v1 migration flags.
- Fishstrap-allowlisted presets: MSAA, FRM quality, texture quality, mesh LOD, D3D11/Vulkan/OpenGL, grey sky, voxelizer pause, grass distances, alt-enter fullscreen, DPI scale.

### Application / UX
- Tray icon: left click toggles dashboard; menu = Dashboard, Configs, Delete Cache, Logs, Open Logs, About, Discord, Donate, Settings (scraper, appearance, export naming, convenience, scraped games), Exit; close-to-tray notice.
- Dashboard tabs: Replacer, Scraper/Cache, Proxy, Modifications, Miscellaneous, Subplace Joiner, Settings; Ctrl+K/Ctrl+P fuzzy command palette; collapsible sections; per-tab footers.
- Settings: 15 languages, appearance (Glass/light/dark, accents, opacity, custom accent), always-on-top, open dashboard on launch, clear-cache-on-launch, auto-delete-cache-on-exit, close env-proxied Roblox on exit, run on boot, desktop integration, proxy enable/mode/upstream/credentials, scraper blacklist, export naming, Roblox-login source + manual token import.
- Hotkeys: per-flag / per-action bindings, scan-code based, modifier-conflict resolution (Windows RegisterHotKey and Linux evdev backends only).
- Run on boot: macOS LaunchAgent `~/Library/LaunchAgents/com.fleasion.autostart.plist`; desktop integration `~/Applications/Fleasion.app` (managed marker file).
- Single instance (local socket + shared memory), restart handoff tokens, macOS reopen handler, app icon + accessory/regular activation policy, bridges for logs/errors.
- Cache clearing: close Roblox, delete `rbx-storage.db` (+GDK), Roblox `appData`/cache contents, per-install caches.
- GitHub release update check, first-run onboarding (timed ack), language picker, log viewer, About, Delete Cache window, error dialogs (proxy, permissions, hosts, Yama, admin required).
- Misc tab: account manager (encrypted `accounts.json` + `accounts.key`, Fernet), browser cookie import, Roblox auth-ticket launches (place/private/job/plain), rejoin + reserved-server join, follow user, subplace blacklist, R15↔R6 converter, username/profile-picture spoofing, multi-instance (Windows).
- Subplace Joiner: place search, subplace list with thumbnails, favorites/recents, name/ID filter, created/updated/place-ID sort, server list (players, ping sort, rate-limit retry), join.
- macOS launch path: Fleasion-managed Rosemary (`rosemary run --native Roblox.app`) — pinned runtime with SHA-256 + code-signature verification, isolated prefix + verified MiniDarwin base, proxy env injected, TLS secrets handed over a private memory channel; native `open --env` relaunch fallback; `RosemaryNoticeDialog` consent flow.
- macOS bootstrapper bridge: sync managed files/CA into Froststrap and AppleBlox restore snapshots, re-merge our FastFlags into `ClientSettings/ClientAppSettings.json` before AppleBlox launches.
- macOS root helper: `com.fleasion.proxy-helper` LaunchDaemon — 443 relay, hosts writes, CA patch, heartbeat lease 20 s, control port 58444, token file, `/Library/Logs/Fleasion.proxy-helper*.log`.

## 2. Python modules and their job

- `__main__.py`, `__init__.py`, `lazy_imports.py`, `version.py`, `startup_errors.py`: entry point, version read, PEP 810 lazy-import shim, fatal-startup dialog.
- `localization.py`, `translations/*.py` (ar,de,en,es,fil,fr,kk,nl,pl,pt,ru,tr,vi,zh): `tr()`/`tr_count()` lookup, ~2000 keys each.
- `app/core.py`: builds QApplication, tray, dashboard, proxy master, mod manager, shutdown guards. `app/cli.py`: 20+ hidden/visible flags. `app/compatibility.py`, `app/error_details.py`: typed error boundaries. `app/elevation.py`: admin check/relaunch. `app/process_control.py`: kill other instances. `app/qt_runtime.py`: OpenGL policy, SIGINT, Linux package probe. `app/repairs.py`: autostart/hosts/permission repairs. `app/restart.py`, `restart_handoff.py`: restart with token handoff. `app/single_instance.py`: state + command server. `app/startup_tasks.py`: background bootstrap work. `app/tray.py`: 1.4k-line tray + menus + theme sync. `app/roblox_launch.py`, `roblox_monitor.py`: launch/monitor/relaunch Roblox per client. `app/macos_reopen.py`, `linux_client_mismatch.py`: platform notices.
- `app/dialogs/{common,auth,hosts,permissions,proxy,startup,yama,macos_rosemary_notice}.py`: message boxes, login prompts, hosts/proxy/permission errors, first-run setup, Yama and Rosemary notices.
- `appearance/{catalog,choices,colors,palettes}.py`: theme/accent tables and Qt palettes.
- `cache/{cache_manager,types,cache_viewer}.py`: store/index/export assets; 6.3k-line viewer. `cache/{asset_type_filter,preview_loaders,gl_format,offscreen_gl_widget,fps_controls}.py`: filters, preview dispatch, GL format + offscreen FBO host, camera keys. `cache/{obj_viewer,mesh_processing,mesh_rig}.py`: mesh viewer, vertex/index processing, rig/GLB.
- `cache/{audio_player,animation_viewer,font_viewer,cache_json_viewer}.py`: per-type preview widgets. `cache/{rbxm_parser,rbxm_preview,roblox_document,roblox_class_names}.py`: RBXM/RBXMX parse/view/edit/export, ClassName table.
- `cache/tools/{ktx_to_png,image_to_ktx2,rgba_ktx2,orm_compositor}.py`: KTX↔PNG (libktx.dll on Windows, pure path elsewhere), ORM compositing. `cache/tools/solidmodel_converter/*`: SolidModel/CSG/Mesh V2 deserializer, OBJ export, CSGMDL writer, RBXM binary reader/writer/serializer/xml_writer, CLI.
- `cache/tools/animpreview/*`: R15/R6 rig OBJ parts + `.rbxmx` + harness.
- `config/{manager,types,rules,values,folder_watcher}.py`: 2.2k-line settings facade, rule TypedDicts, rule validation, value coercion, config-dir watcher.
- `gui/replacer_config.py`: 3.6k-line Replacer tab (profiles, rules, groups, keybinds). `gui/proxy_tab.py`, `proxy_tab_ui.py`, `proxy_gate.py`: traffic table, intercept editor, auto-replace rules; gate for proxy-dependent sections.
- `gui/settings_tab.py`: all settings sections. `gui/modifications_tab.py`: 6.4k-line mods + FastFlags UI. `gui/fflag_virtual_model.py`: huge-flag-list model. `gui/rando_stuff_tab.py`: 3.1k-line Misc tab (accounts, rejoin, spoofers, converter). `gui/subplace_joiner_tab.py`: 2.1k-line subplace browser.
- `gui/{delete_cache,logs,about,prejsons_dialog,json_viewer,rules_dialog_ui,conflicts,file_drop}.py`: auxiliary windows, PreJsons grid, JSON tree, rules editor, conflict report, drag-drop.
- `gui/{hotkey_config,hotkey_matching,hotkey_names}.py`, `gui/hotkeys/{types}.py`, `gui/windows_hotkeys.py`, `gui/linux_hotkeys.py`: binding model, conflict resolution, key-name tables, platform backends. `gui/macos_rosemary_launch.py`: macOS launch UI glue.
- `gui/glass/*` (20 modules), `gui/theme.py`, `gui/appearance_{controls,events}.py`, `gui/collapsible_section.py`, `gui/compact_combo.py`: Qt "liquid glass" styling, backdrop (flat/wallpaper/blur), chrome, tabs, sliders, scrollbars, item views, menus.
- `modifications/manager.py`: eager apply/stash/restore engine. `modifications/fflag_manager.py`: ClientAppSettings + presets + macOS bootstrapper. `modifications/fflag_profiles.py`: named profiles. `modifications/fflag_static.py`, `fflag_pe.py`, `fflag_elf_strings.py`, `fflag_elf_thunks.py`, `fflag_macho_arm64.py`, `fflag_macho_strings.py`, `fflag_macho_x86_strings.py`, `fflag_x86_initializers.py`, `fflag_windows_catalog.py`, `fflag_windows_values.py`, `utils/fflag_resolution.py`: read-only static flag discovery per binary format.
- `modifications/{global_settings_manager,font_utils,dds_to_png,macos_bootstrapper_bridge,platform_targets,stash_paths,types}.py`: XML framerate cap, font handling, DDS decode, Froststrap/AppleBlox bridge, target path maps, stash keys, shared TypedDicts.
- `prejsons/downloader.py`: CLOG preset download.
- `proxy/master.py`: 7k-line lifecycle (modes, hosts, CA, ports, errors, traffic API, FastFlag priming). `proxy/server.py`: 4.6k-line asyncio TLS server + feature engine. `proxy/upstream.py`: direct/system-proxy/HTTP CONNECT/SOCKS5 connectors. `proxy/{splice,splice_keys}.py`: real-handshake relay + key providers. `proxy/{tls_records,tls12_records,tls12_session}.py`: TLS record primitives and session-master-secret lookup. `proxy/{live_keys,rosemary_keys,sober_keys,android_community_keys}.py`: read-only secret recovery per platform.
- `proxy/{asset_delivery,asset_batch,asset_trace,original_thumbnail,roblox_metadata,client_settings_cache,env_lifecycle,h2_transport,windows_proxy,types}.py`: endpoint parsing, V3 envelope, diagnostics, direct thumbnail fetch, CDN metadata stripping, ClientSettings snapshot cache, Player lifecycle serialization, h2 bridge, Windows proxy plumbing, shared contracts.
- `proxy/addons/{cache_scraper,custom_fflags,texture_stripper,username_spoofer,profile_picture_spoofer}.py`: the five feature addons.
- `proxy/tls_backends/*`: provider contracts, registry, health evidence, `_stub`, and windows/sober/rosemary/android-community/macos providers (all inactive placeholders except stubs).
- `utils/paths.py`, `metadata.py`: all paths/constants, app metadata. `utils/logging.py`, `microprofiler.py`, `time_tracker.py`, `threading.py`, `gui_work.py`, `clipboard.py`, `plural.py`, `spring.py`, `json_types.py`, `http.py`, `zstd.py`: infrastructure helpers.
- `utils/{roblox_auth,secure_tokens,roblox_dirs,certs}.py`: cookie/token acquisition + encryption, Roblox install discovery, CA/leaf generation.
- `utils/{platform_macos,platform_windows,platform_linux}.py`, `windows.py`: per-OS process, launch, cache, path, proxy-env implementations behind one facade.
- `utils/{linux_clients,flatpak_cli,sober_*,nutmeg_proxy_override,quadra_proxy_override,stud_*,mocktail_launch_interceptor,cordial_launch_interceptor,community_flatpak_replay,yama_ptrace}.py`: Linux client registry, Flatpak control, Sober bootstrap keys/launch replay, proxy overrides, Yama/ptrace policy.
- `utils/{macos_proxy_helper,macos_rosemary_gate,installer,launcher,memory,update_monitor}.py`: helper install/IPC, feature gate, pinned runtime install, managed launch, private memory channel, updater detection.
- `utils/{autostart,desktop_integration,update_resolver,updater,verified_direct_https,replacement_filters,anim_converter,r15_to_r6,rig_data,proc_table,windows_firewall,windows_permissions,qt_diagnostics,community_flatpak_replay}.py`: autostart, launchers, update check, verified upstream HTTPS, filter math, animation conversion, process tables, diagnostics.
- `macos_proxy_helper_daemon.py`, `linux_proxy_helper_daemon.py`: standalone root helper daemons (hosts, 443 relay, CA patch, leases / Polkit, systemd guard).
- `widgets/*` (17 modules): cards, flow/grid layouts, dialogs icons, image previews, menu rows, scrollbars, text tones, spring animation. `scripts/*`: build/macOS packaging (dev only).

## 3. Python dependencies → Rust replacement

| Python | Used for | Rust |
| --- | --- | --- |
| pyside6 (Qt6) | whole GUI, tray, GL widgets | eframe/egui + egui_extras + glow; tray via `tray-icon`; native dialogs via `rfd` |
| pyopengl | mesh/animation viewers | `glow` GL calls inside eframe |
| numpy | mesh/vertex/image math | `glam`/`nalgebra` + `bytemuck` |
| pillow | image decode/encode, DDS/TEX | `image` + `ddsfile` |
| cryptography | CA/leaf certs, Fernet, AES | `rcgen`, `rustls`, `rustls-pemfile`, `x509-parser`, `fernet`, `aes-gcm`, `pbkdf2` |
| requests / urllib3 / certifi | HTTP + Roblox API | `reqwest` (rustls-tls, no openssl), `webpki-roots`, `tokio` |
| h2 | HTTP/2 engine | `h2` |
| cramjam (`compression.zstd`) | zstd/gzip/brotli/lz4 bodies | `zstd`, `flate2`, `lz4_flex` |
| orjson | JSON hot paths | `serde_json` |
| defusedxml | RBXMX, TexturePack XML, settings XML | `quick-xml` |
| tomlkit | config (rare) | `toml_edit` |
| DracoPy | Draco-compressed meshes | no pure-Rust decoder available — needs a decision when mesh import lands |
| sounddevice / soundfile | audio preview | `cpal` + `symphonia`/`lewton` + `rodio` |
| python-dateutil | RFC/ISO parsing | `time` + `jiff`(or chrono) |
| platformdirs | config dirs | hard-code macOS paths (see §4) |
| packaging | version compare | `semver` |
| colorama | build-script color | dropped (no scripts in Rust build) |
| browser-cookie3 | Roblox cookies from browsers | `cookie` + `keyring` (macOS Keychain) + `aes-cbc`/`pbkdf2` for Chrome cookies |
| pywin32 / win11toast | Windows-only | skipped on macOS |
| pyinstaller / uv | packaging | `cargo build --release`, `strip`, `.app` bundle script |
| stdlib: ssl, asyncio, sqlite3, hashlib, gzip, zlib, struct, ctypes | transport, DB, hashing | `rustls`+`tokio`, `rusqlite`(bundled), `sha2`/`blake2`/`md5`, `flate2`, `byteorder`, `libc`+`objc2` |

## 4. Config / data file formats and macOS locations

Base config dir `CONFIG_DIR = ~/Library/Application Support/FleasionNT/` (`FLEASION_USER_HOME` overrides home; `--fleasion-user-localappdata=` overrides base).

- `settings.json` — one flat JSON object, 60+ keys, defaults in `config/manager.py:452`: `strip_textures,enabled_configs,last_config,appearance_style,color_mode,accent_color,glass_opacity,custom_accent_color,language,audio_volume,always_on_top,open_dashboard_on_launch,first_time_setup_complete,auto_delete_cache_on_exit,clear_cache_on_launch,proxy_features_enabled,proxy_mode,linux_client,rosemary_*,env_proxy_migration_v1_complete,lock_roblox_files_read_only,read_only_lock_migration_v1_complete,close_env_proxy_roblox_on_exit,fflag_browser_source,custom_fflags_enabled,custom_fflags_warning_accepted,custom_fflags,custom_fflag_disabled,custom_fflag_keybinds,custom_fflag_folders,custom_fflag_disabled_folders,custom_fflag_folder_keybinds,custom_fflag_actions,linux_fflag_keybind_setup_prompted,macos_auth_source,upstream_*,wire_preserving_passthrough,vpn_compat_*,run_on_boot,desktop_integration,close_to_tray,close_scraped_games_menu_on_open,close_viewer_on_replace,show_replacer_notifications,multi_instance_launching,export_naming,scraper_column_visibility,scraper_column_widths,proxy_traffic_column_widths,proxy_traffic_preserve,auto_replace_rules,auto_replace_rules_column_widths,time_wasted_seconds,auto_convert_anim_rig,skip_non_player_anim_replace,scraper_blacklist,subplace_blacklist,subplace_blacklist_mode,profile_picture_entries,username_spoofer{...}`. Written atomically (temp file + fsync + rename), unreadable file → user chooses reset.
- `configs/<name>.json` — replacement profile: list of `{type:"profile"|"group", name, enabled, replace_ids:[int|str], mode:"remove"|"id"|"cdn"|"local", remove, with_id, cdn_url, local_path, filters{}}`; asset folders may nest 10 deep inside `configs/`; JSON configs only at root.
- `FastFlagProfiles/<name>.json` — `{name?, flags:{string:string}}` named flag sets.
- `Cache/index.json` + `Cache/<TypeName>/<id>.bin` + `.raw` + `Cache/TexturePack/slots/<id>_slot<N>.ktx2` (note: cache dir is `CONFIG_DIR/FleasionNT/Cache`, i.e. `.../FleasionNT/FleasionNT/Cache` on macOS — code wins over README).
- `Exports/` — exported assets, name from `export_naming`.
- `PreJsons/CLOG.json` source + `PreJsons/originals/<game>.json`, `PreJsons/replacements/<game>.json`.
- `proxy_ca/ca.crt`, `proxy_ca/ca.key` (+ per-host leaf certs), perms 0600.
- `proxy-helper.token` — shared secret for the root helper control port.
- `logs/fleasion.log` — app + proxy log (log buffer also feeds the Logs window).
- `proxy_traffic.json` — preserved traffic rows/requests/responses/highlight.
- `modifications.json` — `{entries:[{id, display_name, target_path, source_type, source_value, status, error_message, converted_cache_path}]}`.
- `ModOriginals/<stash-key>/…`, `ModCache/`, `read_only_modes.json` (original modes for the read-only guard).
- `roblox_dirs.json` — saved Roblox resource dirs; `fflag_browser.json`, `fflag_scans/` — flag catalog + scan caches.
- `accounts.json` + `accounts.key` — Roblox accounts; cookie values Fernet-encrypted (DPAPI additionally on Windows).
- `runtimes/rosemary/{prefix,…}` — managed Rosemary prefix (MiniDarwin base, `ROSEMARY_PREFIX_HOME=host`).
- macOS helper install: `/Library/PrivilegedHelperTools/com.fleasion.proxy-helper`, `/Library/LaunchDaemons/com.fleasion.proxy-helper.plist`, logs in `/Library/Logs/Fleasion.proxy-helper*.log`.
- Autostart/integration: `~/Library/LaunchAgents/com.fleasion.autostart.plist`, `~/Applications/Fleasion.app` (marker `.fleasion-managed-launcher`).
- Roblox side (macOS): `~/Library/Roblox/rbx-storage.db`, `~/Library/RobloxPCGDK/rbx-storage.db`, `~/Library/Logs/Roblox/*`, `Roblox.app/Contents/Resources/{ssl/cacert.pem, ClientSettings/ClientAppSettings.json, PlatformContent/...}`, `GlobalBasicSettings_13.xml`; Froststrap `~/Library/Application Support/Froststrap/{Versions,ModBackup}`, AppleBlox `~/Library/Application Support/AppleBlox/{config/roblox.json,cache/mods/Resources}`.

## 5. Windows-only / Linux-only — skippable on macOS

Windows-only: RegisterHotKey hotkeys; multi-instance singleton-event launching; DPAPI (`win32crypt`); win11toast; Task Scheduler + Run-key autostart; Start-menu `.lnk`; firewall rules; Store/GDK (Xbox) activation and `RobloxPCGDK`; Bloxstrap watcher; PE FastFlag scanning and `flag_cache.dat` seeding; elevated relaunch/firewall repair; reserved-port probing.
Linux-only: Sober Flatpak (plus Nightcap/Cordial/Mocktail/Stud/Rosemary-on-Linux clients), Flatpak CLI + launch replay, Nutmeg/Quadra proxy overrides, evdev hotkeys, Yama ptrace policy, Polkit helper install, system CA store install, XDG autostart/desktop entries, systemd hosts boot guard, `/proc/<pid>/mem` secret recovery.
macOS-only (must build): root proxy-helper LaunchDaemon (443 relay, hosts, CA patch, lease); managed Rosemary launch + private memory secret channel; Froststrap/AppleBlox bootstrapper bridge; LaunchAgent autostart; `~/Applications` app bundle; activation policy/icon; Mach-O flag scanning; `open --env` relaunch; browser-cookie/Keychain login import. Native ARM64 paths and GDK/Studio interception are irrelevant for x86_64 Catalina.
