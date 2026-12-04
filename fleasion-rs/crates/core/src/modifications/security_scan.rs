//! Background, cached inspection of the Player binary.
//!
//! [`super::roblox_security::scan`] reads the whole executable once, which is
//! fine for a one-off tool but freezes a UI thread on a build of several hundred
//! megabytes. This module owns the same question — which certificate/TLS
//! FastFlags and literals does this Player contain — but answers it off the UI
//! thread:
//!
//! - only the Mach-O text sections that hold strings are read, in fixed-size
//!   chunks, with a time limit, a byte limit and early stopping;
//! - the result is cached on disk under a key of binary path, size,
//!   modification time and Roblox version, so an unchanged build is not scanned
//!   again;
//! - the report reads whatever the scan has produced so far, so copying a
//!   diagnostic report never waits for it.
//!
//! One [`SecurityScanService`] runs at most one scan at a time and cancels it on
//! app exit.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::roblox_security::{
    self, LiteralHit, RobloxSecurityScan, MAX_REPORTED_FLAGS, SECURITY_LITERALS,
};

/// Time one scan may take before it reports what it has.
pub const SCAN_TIME_LIMIT: Duration = Duration::from_secs(20);
/// Bytes one scan may read before it reports what it has.
pub const SCAN_BYTE_LIMIT: u64 = 512 * 1024 * 1024;
/// File name of the cached result inside the app cache directory.
pub const CACHE_FILE_NAME: &str = "roblox_security_scan.json";
/// Shown while the scan runs, in the dashboard.
pub const RUNNING_LINE: &str = "Scanning Roblox binary...";
/// Written into a copied report while the scan still runs.
pub const REPORT_RUNNING_LINE: &str =
    "Roblox binary scan is still running; copy the report again in a moment.";
/// Written into a copied report when no scan result can be used.
pub const NOT_AVAILABLE_LINE: &str = "Roblox binary scan is not available.";

/// Bytes read from the binary per read.
const CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Bytes kept between chunks so no needle or name is cut in half.
const CARRY_BYTES: usize = 256;
/// Bytes of context kept either side of a literal hit.
const CONTEXT_BYTES: usize = 32;
/// Samples kept per literal.
const SAMPLES_PER_LITERAL: usize = 3;
/// Names kept before collection stops growing, so a hostile binary cannot
/// exhaust memory.
const NAME_LIMIT: usize = 5000;
/// Largest Mach-O load-command table that is read.
const MAX_LOAD_COMMANDS: u64 = 1024 * 1024;

/// Cache key: scanning is skipped only for this exact binary and version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanKey {
    /// Executable that was inspected.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// Modification time in nanoseconds since the Unix epoch.
    pub modified_ns: u64,
    /// Roblox version string, when it could be read.
    pub version: String,
}

impl ScanKey {
    /// Key of the binary at `path` for `version`.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the binary cannot be inspected.
    pub fn of(path: &Path, version: &str) -> std::io::Result<Self> {
        let metadata = fs::metadata(path)?;
        #[cfg(unix)]
        let modified_ns = {
            use std::os::unix::fs::MetadataExt as _;
            let seconds = metadata.mtime().max(0) as u64;
            seconds
                .saturating_mul(1_000_000_000)
                .saturating_add(metadata.mtime_nsec().max(0) as u64)
        };
        #[cfg(not(unix))]
        let modified_ns = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|elapsed| elapsed.as_nanos() as u64)
            .unwrap_or(0);
        Ok(Self {
            path: path.to_string_lossy().into_owned(),
            size: metadata.len(),
            modified_ns,
            version: version.to_owned(),
        })
    }
}

/// What one scan produced, with where it came from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedScan {
    /// Key the scan was produced for.
    pub key: ScanKey,
    /// The scan itself.
    pub scan: RobloxSecurityScan,
    /// How long the scan took, or how long it took when it was first run.
    pub duration_ms: u64,
    /// Whether this result was loaded from the cache.
    #[serde(default)]
    pub from_cache: bool,
    /// Why the scan stopped before it was finished, when it did.
    #[serde(default)]
    pub stopped_early: Option<String>,
}

impl CachedScan {
    /// One line naming the size, duration and provenance.
    #[must_use]
    pub fn summary_line(&self) -> String {
        format!(
            "Scan: {} bytes, {:.1} s, {}",
            self.scan.size,
            self.duration_ms as f64 / 1000.0,
            if self.from_cache {
                "cache hit (binary unchanged)"
            } else {
                "fresh scan"
            }
        )
    }

    /// The block a diagnostic report carries.
    #[must_use]
    pub fn report_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary_line()];
        if let Some(stopped) = &self.stopped_early {
            lines.push(format!("Scan stopped early: {stopped}"));
        }
        lines.extend(self.scan.report_lines());
        lines
    }
}

/// What a [`SecurityScanService`] is doing.
#[derive(Debug, Clone)]
pub enum ScanPhase {
    /// Created, no scan was started yet.
    NotStarted,
    /// A worker thread is reading the binary.
    Running {
        /// When the scan started.
        started: Instant,
    },
    /// A result exists, from the cache or from a completed scan.
    Done(Arc<CachedScan>),
    /// No result can be produced, with the reason.
    Unavailable(String),
    /// The scan was cancelled while it ran.
    Cancelled,
}

/// Where one scan reads from and where its result is cached.
#[derive(Debug, Clone)]
pub struct ScanTarget {
    /// Player executable.
    pub path: PathBuf,
    /// Installed Roblox version, part of the cache key.
    pub version: String,
    /// Cache file, usually [`default_cache_file`].
    pub cache_file: PathBuf,
}

/// The cache file inside the app cache directory.
#[must_use]
pub fn default_cache_file() -> PathBuf {
    crate::paths::app_cache_dir().join(CACHE_FILE_NAME)
}

struct State {
    phase: ScanPhase,
    worker: Option<JoinHandle<()>>,
}

/// Runs at most one background scan, hands out its state and cancels it.
pub struct SecurityScanService {
    state: Arc<Mutex<State>>,
    cancel: Arc<AtomicBool>,
}

impl Default for SecurityScanService {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityScanService {
    /// A service that has not scanned anything yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                phase: ScanPhase::NotStarted,
                worker: None,
            })),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Start the real scan for `target` unless one already ran or is running.
    ///
    /// Returns whether a worker was started.
    pub fn start(&self, target: ScanTarget) -> bool {
        self.start_with(target, scan_player)
    }

    /// Start `scan` on a worker thread unless one already ran or is running.
    ///
    /// The cache is consulted first, so `scan` runs only for a new key. The
    /// thread is named and lowered to the background scheduling class where the
    /// platform has one, and its result is cached for the next start.
    pub fn start_with<F>(&self, target: ScanTarget, scan: F) -> bool
    where
        F: FnOnce(&ScanKey, &AtomicBool) -> Result<(RobloxSecurityScan, Option<String>), String>
            + Send
            + 'static,
    {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !matches!(state.phase, ScanPhase::NotStarted) {
            return false;
        }
        state.phase = ScanPhase::Running {
            started: Instant::now(),
        };
        self.cancel.store(false, Ordering::SeqCst);

        let phase = Arc::clone(&self.state);
        let cancel = Arc::clone(&self.cancel);
        let spawned = std::thread::Builder::new()
            .name("roblox-security-scan".to_owned())
            .spawn(move || {
                lower_thread_priority();
                let result = run_job(&target, &cancel, scan);
                let next = match result {
                    Ok(cached) => {
                        crate::flog!(
                            info,
                            Cert,
                            "Roblox security scan: {} bytes in {} ms ({})",
                            cached.scan.size,
                            cached.duration_ms,
                            if cached.from_cache {
                                "cache hit"
                            } else {
                                "fresh scan"
                            }
                        );
                        if let Some(stopped) = &cached.stopped_early {
                            crate::flog!(
                                warn,
                                Cert,
                                "Roblox security scan stopped early: {stopped}"
                            );
                        }
                        cached.scan.log();
                        ScanPhase::Done(Arc::new(cached))
                    }
                    Err(_) if cancel.load(Ordering::SeqCst) => {
                        crate::flog!(info, Cert, "Roblox security scan was cancelled");
                        ScanPhase::Cancelled
                    }
                    Err(error) => {
                        crate::flog!(warn, Cert, "Roblox security scan failed: {error}");
                        ScanPhase::Unavailable(error)
                    }
                };
                let mut state = match phase.lock() {
                    Ok(state) => state,
                    Err(poisoned) => poisoned.into_inner(),
                };
                state.phase = next;
            });
        match spawned {
            Ok(worker) => {
                state.worker = Some(worker);
                true
            }
            Err(error) => {
                state.phase = ScanPhase::Unavailable(format!("the scan thread failed: {error}"));
                false
            }
        }
    }

    /// Record that no scan can run, for example when Roblox is not installed.
    pub fn mark_unavailable(&self, reason: impl Into<String>) {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if matches!(state.phase, ScanPhase::NotStarted) {
            state.phase = ScanPhase::Unavailable(reason.into());
        }
    }

    /// Ask the worker to stop; it stops between reads, not mid-read.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// Current phase, without waiting for the scan.
    #[must_use]
    pub fn phase(&self) -> ScanPhase {
        match self.state.lock() {
            Ok(state) => state.phase.clone(),
            Err(poisoned) => poisoned.into_inner().phase.clone(),
        }
    }

    /// Whether a scan is running right now.
    #[must_use]
    pub fn is_running(&self) -> bool {
        matches!(self.phase(), ScanPhase::Running { .. })
    }

    /// How many certificate/TLS names the scan resolved, without copying them.
    #[must_use]
    pub fn flag_count(&self) -> usize {
        match self.phase() {
            ScanPhase::Done(scan) => scan.scan.flags.len(),
            _ => 0,
        }
    }

    /// Certificate/TLS flag names the finished scan resolved, empty otherwise.
    ///
    /// The experiments plan is built from exactly these names, so a flag the
    /// binary does not register can never be trialled.
    #[must_use]
    pub fn flags(&self) -> Vec<String> {
        match self.phase() {
            ScanPhase::Done(scan) => scan.scan.flags.clone(),
            _ => Vec::new(),
        }
    }

    /// One line for the dashboard, empty before the scan starts.
    #[must_use]
    pub fn status_line(&self) -> String {
        match self.phase() {
            ScanPhase::NotStarted => String::new(),
            ScanPhase::Running { started } => format!(
                "{} ({:.1} s)",
                RUNNING_LINE,
                started.elapsed().as_secs_f64()
            ),
            ScanPhase::Done(scan) => format!(
                "Roblox binary scanned: {} bytes in {:.1} s ({})",
                scan.scan.size,
                scan.duration_ms as f64 / 1000.0,
                if scan.from_cache { "cached" } else { "fresh" }
            ),
            ScanPhase::Unavailable(reason) => format!("Roblox binary scan not available: {reason}"),
            ScanPhase::Cancelled => "Roblox binary scan was cancelled.".to_owned(),
        }
    }

    /// Lines for the dashboard block, including the running placeholder.
    #[must_use]
    pub fn ui_lines(&self) -> Vec<String> {
        match self.phase() {
            ScanPhase::Running { .. } => vec![RUNNING_LINE.to_owned()],
            ScanPhase::Done(scan) => scan.report_lines(),
            _ => {
                let line = self.status_line();
                if line.is_empty() {
                    Vec::new()
                } else {
                    vec![line]
                }
            }
        }
    }

    /// Lines for a copied diagnostic report; never waits for the scan.
    #[must_use]
    pub fn report_lines(&self) -> Vec<String> {
        match self.phase() {
            ScanPhase::Running { .. } => vec![REPORT_RUNNING_LINE.to_owned()],
            ScanPhase::Done(scan) => scan.report_lines(),
            ScanPhase::Unavailable(reason) => {
                vec![format!("{NOT_AVAILABLE_LINE} ({reason})")]
            }
            ScanPhase::Cancelled => vec![format!("{NOT_AVAILABLE_LINE} (the scan was cancelled)")],
            ScanPhase::NotStarted => {
                vec![format!("{NOT_AVAILABLE_LINE} (the scan has not started)")]
            }
        }
    }

    /// Join the worker once it has finished, for tests and clean exits.
    pub fn wait(&self) {
        let worker = {
            let mut state = match self.state.lock() {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
            state.worker.take()
        };
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }
}

impl Drop for SecurityScanService {
    fn drop(&mut self) {
        self.cancel();
        self.wait();
    }
}

/// Consult the cache, otherwise run `scan`, then store a fresh result.
fn run_job<F>(target: &ScanTarget, cancel: &AtomicBool, scan: F) -> Result<CachedScan, String>
where
    F: FnOnce(&ScanKey, &AtomicBool) -> Result<(RobloxSecurityScan, Option<String>), String>,
{
    let key = ScanKey::of(&target.path, &target.version).map_err(|error| error.to_string())?;
    if let Some(mut cached) = load_cached(&target.cache_file, &key) {
        cached.from_cache = true;
        return Ok(cached);
    }
    let started = Instant::now();
    let (scan, stopped_early) = scan(&key, cancel)?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if let Err(error) = store_cached(&target.cache_file, &key, &scan, duration_ms) {
        // A result that cannot be cached is still a result
        crate::flog!(
            warn,
            Cert,
            "Roblox security scan could not be cached at {}: {error}",
            target.cache_file.display()
        );
    }
    Ok(CachedScan {
        key,
        scan,
        duration_ms,
        from_cache: false,
        stopped_early,
    })
}

fn load_cached(cache_file: &Path, key: &ScanKey) -> Option<CachedScan> {
    let text = fs::read_to_string(cache_file).ok()?;
    let cached: CachedScan = serde_json::from_str(&text).ok()?;
    (cached.key == *key).then_some(cached)
}

fn store_cached(
    cache_file: &Path,
    key: &ScanKey,
    scan: &RobloxSecurityScan,
    duration_ms: u64,
) -> Result<(), String> {
    let cached = CachedScan {
        key: key.clone(),
        scan: scan.clone(),
        duration_ms,
        from_cache: false,
        stopped_early: None,
    };
    let text = serde_json::to_string(&cached).map_err(|error| error.to_string())?;
    if let Some(parent) = cache_file.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    fs::write(cache_file, text).map_err(|error| error.to_string())
}

/// A byte range of the file that can hold strings.
#[derive(Debug, Clone, Copy)]
struct Region {
    offset: u64,
    size: u64,
}

/// Scan `path` for the certificate flags and literals the report needs.
///
/// Reads only `__TEXT,__cstring` and `__TEXT,__const` (or the whole file when
/// those cannot be located), checks the cancellation flag between reads, and
/// stops at [`SCAN_TIME_LIMIT`] or [`SCAN_BYTE_LIMIT`].
pub fn scan_player(
    key: &ScanKey,
    cancel: &AtomicBool,
) -> Result<(RobloxSecurityScan, Option<String>), String> {
    let path = Path::new(&key.path);
    let mut file = File::open(path)
        .map_err(|error| format!("the Player binary could not be opened: {error}"))?;
    let size = key.size;
    if size < 64 {
        return Err("the Player binary is too small to be a Mach-O executable".to_owned());
    }
    if size > super::fflag_static::MAX_BINARY_SIZE {
        return Err(format!(
            "the Player binary is {size} bytes, outside the {} byte scan limit",
            super::fflag_static::MAX_BINARY_SIZE
        ));
    }

    let regions =
        text_regions(&mut file, size).unwrap_or_else(|_| vec![Region { offset: 0, size }]);
    let deadline = Instant::now() + SCAN_TIME_LIMIT;
    let mut collector = Collector::new(cancel);
    let mut bytes = 0_u64;
    let mut stopped_early = None;

    for region in regions {
        if collector.finished() {
            break;
        }
        if bytes >= SCAN_BYTE_LIMIT {
            stopped_early = Some(format!(
                "the {} MiB byte limit was reached",
                SCAN_BYTE_LIMIT / (1024 * 1024)
            ));
            break;
        }
        match scan_region(
            &mut file,
            region,
            size,
            &deadline,
            &mut bytes,
            &mut collector,
        )? {
            RegionOutcome::Complete => {}
            RegionOutcome::TimeLimit => {
                stopped_early = Some(format!(
                    "the {} s time limit was reached",
                    SCAN_TIME_LIMIT.as_secs()
                ));
                break;
            }
            RegionOutcome::ByteLimit => {
                stopped_early = Some(format!(
                    "the {} MiB byte limit was reached",
                    SCAN_BYTE_LIMIT / (1024 * 1024)
                ));
                break;
            }
            RegionOutcome::FoundEverything => break,
        }
    }

    let mut flags: Vec<String> = collector
        .names
        .iter()
        .filter(|name| roblox_security::is_security_flag(name))
        .cloned()
        .collect();
    flags.sort();
    flags.dedup();
    flags.truncate(MAX_REPORTED_FLAGS);
    let has_embedded_ca_flag = collector
        .names
        .iter()
        .any(|name| name.contains("EmbeddedCaCerts"));
    let scan = RobloxSecurityScan {
        source: path.to_string_lossy().into_owned(),
        size,
        records: 0,
        flags,
        has_embedded_ca_flag,
        literals: collector.literals(),
        decoder_error: None,
    };
    Ok((scan, stopped_early))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegionOutcome {
    Complete,
    TimeLimit,
    ByteLimit,
    FoundEverything,
}

fn scan_region(
    file: &mut File,
    region: Region,
    file_size: u64,
    deadline: &Instant,
    bytes: &mut u64,
    collector: &mut Collector<'_>,
) -> Result<RegionOutcome, String> {
    let end = region.offset.saturating_add(region.size).min(file_size);
    if region.offset >= end {
        return Ok(RegionOutcome::Complete);
    }
    file.seek(SeekFrom::Start(region.offset))
        .map_err(|error| error.to_string())?;
    let mut buffer = vec![0_u8; CHUNK_BYTES];
    let mut carry: Vec<u8> = Vec::new();
    let mut base = region.offset;
    let mut position = region.offset;

    while position < end {
        if collector.cancel.load(Ordering::Relaxed) {
            return Err("cancelled".to_owned());
        }
        if Instant::now() >= *deadline {
            return Ok(RegionOutcome::TimeLimit);
        }
        if *bytes >= SCAN_BYTE_LIMIT {
            return Ok(RegionOutcome::ByteLimit);
        }
        let want = usize::try_from((end - position).min(CHUNK_BYTES as u64)).unwrap_or(CHUNK_BYTES);
        let read = file
            .read(&mut buffer[..want])
            .map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        *bytes = bytes.saturating_add(read as u64);
        position += read as u64;
        let final_window = position >= end;

        let mut window = Vec::with_capacity(carry.len() + read);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&buffer[..read]);
        collector.scan_window(&window, carry.len(), base, final_window);

        let keep = CARRY_BYTES.min(window.len());
        base = base.saturating_add((window.len() - keep) as u64);
        carry.clear();
        carry.extend_from_slice(&window[window.len() - keep..]);

        if collector.finished() {
            return Ok(RegionOutcome::FoundEverything);
        }
    }
    Ok(RegionOutcome::Complete)
}

/// Mach-O text sections that hold strings, or the whole file as a fallback.
fn text_regions(file: &mut File, size: u64) -> Result<Vec<Region>, String> {
    let mut header = [0_u8; 32];
    file.seek(SeekFrom::Start(0))
        .map_err(|error| error.to_string())?;
    file.read_exact(&mut header)
        .map_err(|error| error.to_string())?;
    if header[..4] != [0xcf, 0xfa, 0xed, 0xfe] {
        return Err("not a thin little-endian 64-bit Mach-O".to_owned());
    }
    let ncmds = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
    let sizeofcmds = u32::from_le_bytes([header[20], header[21], header[22], header[23]]);
    if u64::from(sizeofcmds) > MAX_LOAD_COMMANDS || 32 + u64::from(sizeofcmds) > size {
        return Err("invalid Mach-O load commands".to_owned());
    }
    let mut commands = vec![0_u8; sizeofcmds as usize];
    file.read_exact(&mut commands)
        .map_err(|error| error.to_string())?;

    let mut sections = Vec::new();
    let mut text_segment = None;
    let mut position = 0_usize;
    for _ in 0..ncmds {
        if position + 8 > commands.len() {
            break;
        }
        let command = u32::from_le_bytes(commands[position..position + 4].try_into().unwrap());
        let command_size =
            u32::from_le_bytes(commands[position + 4..position + 8].try_into().unwrap()) as usize;
        if command_size < 8 || position + command_size > commands.len() {
            break;
        }
        if command == 0x19 && command_size >= 72 {
            let name = fixed_text(&commands[position + 8..position + 24]);
            let segment_offset = u64_at(&commands, position + 40);
            let segment_size = u64_at(&commands, position + 48);
            if name == "__TEXT" {
                text_segment = Some(Region {
                    offset: segment_offset,
                    size: segment_size,
                });
            }
            let section_count =
                u32::from_le_bytes(commands[position + 64..position + 68].try_into().unwrap())
                    as usize;
            for index in 0..section_count {
                let at = position + 72 + index * 80;
                if at + 80 > position + command_size {
                    break;
                }
                let section = fixed_text(&commands[at..at + 16]);
                let segment = fixed_text(&commands[at + 16..at + 32]);
                let offset = u64::from(u32::from_le_bytes(
                    commands[at + 48..at + 52].try_into().unwrap(),
                ));
                let section_size = u64_at(&commands, at + 40);
                if segment == "__TEXT"
                    && matches!(section.as_str(), "__cstring" | "__const")
                    && offset < size
                    && section_size > 0
                {
                    sections.push(Region {
                        offset,
                        size: section_size.min(size - offset),
                    });
                }
            }
        }
        position += command_size;
    }
    if !sections.is_empty() {
        return Ok(sections);
    }
    match text_segment {
        Some(region) if region.offset < size => Ok(vec![Region {
            offset: region.offset,
            size: region.size.min(size - region.offset),
        }]),
        _ => Err("no __TEXT section was found".to_owned()),
    }
}

fn fixed_text(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_owned()
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    bytes
        .get(offset..offset + 8)
        .and_then(|window| window.try_into().ok())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

/// Counts literals and collects flag-shaped names across chunk windows.
struct Collector<'a> {
    cancel: &'a AtomicBool,
    counts: Vec<usize>,
    samples: Vec<Vec<String>>,
    last_abs: Vec<Option<u64>>,
    names: BTreeSet<String>,
}

impl<'a> Collector<'a> {
    fn new(cancel: &'a AtomicBool) -> Self {
        Self {
            cancel,
            counts: vec![0; SECURITY_LITERALS.len()],
            samples: vec![Vec::new(); SECURITY_LITERALS.len()],
            last_abs: vec![None; SECURITY_LITERALS.len()],
            names: BTreeSet::new(),
        }
    }

    /// One window of bytes, with `overlap` the bytes carried from the previous
    /// window and `base` the window's absolute offset in the file.
    fn scan_window(&mut self, window: &[u8], overlap: usize, base: u64, final_window: bool) {
        for (index, needle) in SECURITY_LITERALS.iter().enumerate() {
            let needle = needle.as_bytes();
            if window.len() < needle.len() {
                continue;
            }
            let mut at = 0;
            while at + needle.len() <= window.len() {
                if window[at..at + needle.len()].eq_ignore_ascii_case(needle) {
                    // A hit that ends inside the carried bytes was already counted
                    let absolute = base.saturating_add(at as u64);
                    if at + needle.len() > overlap
                        && self.last_abs[index].is_none_or(|last| absolute > last)
                    {
                        if self.samples[index].len() < SAMPLES_PER_LITERAL {
                            let begin = at.saturating_sub(CONTEXT_BYTES);
                            let end = (at + needle.len() + CONTEXT_BYTES).min(window.len());
                            self.samples[index].push(printable(&window[begin..end]));
                        }
                        self.counts[index] += 1;
                        self.last_abs[index] = Some(absolute);
                    }
                    at += needle.len();
                } else {
                    at += 1;
                }
            }
        }

        let mut start = None;
        for (index, byte) in window.iter().enumerate() {
            let is_name = byte.is_ascii_alphanumeric() || *byte == b'_';
            match (is_name, start) {
                (true, None) => start = Some(index),
                (false, Some(begin)) => {
                    self.name(&window[begin..index]);
                    start = None;
                }
                _ => {}
            }
        }
        if final_window {
            if let Some(begin) = start {
                self.name(&window[begin..]);
            }
        }
    }

    fn name(&mut self, token: &[u8]) {
        if self.names.len() >= NAME_LIMIT {
            return;
        }
        if !(8..=96).contains(&token.len()) {
            return;
        }
        let Ok(name) = std::str::from_utf8(token) else {
            return;
        };
        if (name.starts_with("DFFlag") || name.starts_with("FFlag"))
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            self.names.insert(name.to_owned());
        }
    }

    /// Whether every literal of interest has at least one hit.
    fn finished(&self) -> bool {
        self.counts.iter().all(|count| *count > 0) && !self.names.is_empty()
    }

    fn literals(&self) -> Vec<LiteralHit> {
        let mut hits = Vec::new();
        for (index, needle) in SECURITY_LITERALS.iter().enumerate() {
            if self.counts[index] == 0 {
                continue;
            }
            hits.push(LiteralHit {
                needle: (*needle).to_owned(),
                count: self.counts[index],
                samples: self.samples[index].clone(),
            });
        }
        hits
    }
}

fn printable(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Run the scan thread below interactive work.
///
/// macOS has a per-thread quality-of-service class; `QOS_CLASS_UTILITY` keeps a
/// long scan from competing with drawing and the proxy. Other platforms keep
/// the default priority and rely on chunked reads between yield points.
fn lower_thread_priority() {
    #[cfg(target_os = "macos")]
    {
        const QOS_CLASS_UTILITY: u32 = 0x11;
        extern "C" {
            fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
        }
        // SAFETY: this only changes the scheduling class of the current thread
        let _ = unsafe { pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn target(dir: &Path, version: &str) -> ScanTarget {
        let path = dir.join("RobloxPlayer");
        fs::write(&path, b"not a Mach-O executable").expect("write");
        ScanTarget {
            path,
            version: version.to_owned(),
            cache_file: dir.join(CACHE_FILE_NAME),
        }
    }

    #[test]
    fn report_returns_immediately_while_the_scan_runs() {
        let dir = tempfile::tempdir().expect("temp");
        let service = SecurityScanService::new();
        let (release, blocked) = mpsc::channel::<()>();
        let started = service.start_with(target(dir.path(), "1.0"), move |_key, cancel| {
            let _ = blocked.recv_timeout(Duration::from_secs(10));
            Err(if cancel.load(Ordering::Relaxed) {
                "cancelled".to_owned()
            } else {
                "released".to_owned()
            })
        });
        assert!(started, "the first scan starts");
        assert!(
            !service.start_with(target(dir.path(), "1.0"), |_key, _cancel| {
                Err("a second scan must not run".to_owned())
            }),
            "a second scan is refused while one runs"
        );
        assert!(service.is_running());

        let before = Instant::now();
        let report = service.report_lines();
        let elapsed = before.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "the report waited {elapsed:?} for the scan"
        );
        assert!(report.join(" ").contains("still running"), "got {report:?}");
        let ui = service.ui_lines();
        assert_eq!(ui, vec![RUNNING_LINE.to_owned()]);

        release.send(()).expect("release");
        service.wait();
    }

    #[test]
    fn cache_is_reused_when_the_key_is_unchanged() {
        let dir = tempfile::tempdir().expect("temp");
        let target = target(dir.path(), "0.749.0.7491426");
        let key = ScanKey::of(&target.path, &target.version).expect("key");
        let seeded = RobloxSecurityScan {
            source: key.path.clone(),
            size: key.size,
            records: 0,
            flags: vec!["DFFlagHttpUseEmbeddedCaCerts".to_owned()],
            has_embedded_ca_flag: true,
            literals: Vec::new(),
            decoder_error: None,
        };
        store_cached(&target.cache_file, &key, &seeded, 1234).expect("cache");

        let service = SecurityScanService::new();
        assert!(service.start_with(target, |_key, _cancel| {
            Err("the scanner must not run for an unchanged key".to_owned())
        }));
        service.wait();

        let ScanPhase::Done(cached) = service.phase() else {
            panic!("the cache was not used: {:?}", service.phase());
        };
        assert!(cached.from_cache);
        assert!(cached.scan.has_embedded_ca_flag);
        assert!(service.report_lines().join("\n").contains("cache hit"));
    }

    #[test]
    fn changed_binary_or_version_scans_again() {
        let dir = tempfile::tempdir().expect("temp");
        let target = target(dir.path(), "0.749.0.7491426");
        let stale = ScanKey::of(&target.path, "0.748.0.0").expect("key");
        let seeded = RobloxSecurityScan {
            source: stale.path.clone(),
            size: stale.size,
            records: 0,
            flags: Vec::new(),
            has_embedded_ca_flag: false,
            literals: Vec::new(),
            decoder_error: None,
        };
        store_cached(&target.cache_file, &stale, &seeded, 1).expect("cache");

        let service = SecurityScanService::new();
        assert!(service.start_with(target, |_key, _cancel| {
            Err("the scan ran because the key changed".to_owned())
        }));
        service.wait();
        assert!(
            matches!(service.phase(), ScanPhase::Unavailable(_)),
            "a different key must not use the cache"
        );
    }

    #[test]
    fn a_missing_binary_is_unavailable_not_a_panic() {
        let key = ScanKey {
            path: "/nonexistent/RobloxPlayer".to_owned(),
            size: 0,
            modified_ns: 0,
            version: "0".to_owned(),
        };
        let cancel = AtomicBool::new(false);
        let result = scan_player(&key, &cancel);
        assert!(result.is_err());
    }
}
