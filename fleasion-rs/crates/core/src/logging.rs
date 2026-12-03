//! Structured diagnostic logging shared by every Fleasion crate.
//!
//! Every line carries a UTC timestamp with milliseconds, a level and a
//! component tag, so a copied log can be read without the rest of the app:
//!
//! ```text
//! 2026-12-03 21:45:30.123 INFO  [proxy] Connection from 127.0.0.1:52344
//! ```
//!
//! Messages are sent over a bounded channel with `try_send`, so a slow consumer
//! can never block the proxy; records are dropped (and counted) instead. Every
//! message is redacted before it leaves the caller: cookies, auth tickets,
//! tokens and passwords are replaced with `<redacted>`.
//!
//! Crates log through [`logger`], the process-wide handle installed once by the
//! dashboard, or through the [`flog`] macros which skip formatting entirely for
//! `debug` lines while verbose logging is off.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Text that replaces anything secret.
pub const REDACTED: &str = "<redacted>";

/// How many records may wait for the consumer before new ones are dropped.
const CHANNEL_CAPACITY: usize = 8_192;

/// Longer messages are cut here so one line cannot flood the panel.
const MAX_MESSAGE_CHARS: usize = 4_000;

/// Severity of a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Verbose instrumentation, suppressed unless verbose logging is on.
    Debug,
    /// Normal operation.
    Info,
    /// Something recoverable went wrong.
    Warn,
    /// Something failed.
    Error,
}

impl Level {
    /// Fixed-width label used in every line.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    /// Parse a label back, case-insensitively.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// Which part of the application a line comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    /// Dashboard plumbing that fits no other tag.
    App,
    /// Roblox launch: commands, environment, PIDs.
    Launch,
    /// The local proxy listener and its connections.
    Proxy,
    /// TLS handshakes and their failures.
    Tls,
    /// CA generation, bundles, fingerprints.
    Cert,
    /// Login-keychain operations.
    Keychain,
    /// FastFlag files and the embedded-CA flag.
    Fflag,
    /// Asset scraping.
    Scraper,
    /// Privileged helper and external command plumbing.
    Helper,
}

impl Component {
    /// Tag written into the line.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Launch => "launch",
            Self::Proxy => "proxy",
            Self::Tls => "tls",
            Self::Cert => "cert",
            Self::Keychain => "keychain",
            Self::Fflag => "fflag",
            Self::Scraper => "scraper",
            Self::Helper => "helper",
        }
    }

    /// Every tag, for the settings description and tests.
    #[must_use]
    pub fn all() -> [Self; 9] {
        [
            Self::App,
            Self::Launch,
            Self::Proxy,
            Self::Tls,
            Self::Cert,
            Self::Keychain,
            Self::Fflag,
            Self::Scraper,
            Self::Helper,
        ]
    }
}

/// One log line, already redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// When the line was produced.
    pub at: SystemTime,
    /// Severity.
    pub level: Level,
    /// Originating component.
    pub component: Component,
    /// Redacted message.
    pub message: String,
}

impl Record {
    /// Build a record, redacting and truncating the message.
    #[must_use]
    pub fn new(level: Level, component: Component, message: impl Into<String>) -> Self {
        let message = truncate(redact(&message.into()));
        Self {
            at: SystemTime::now(),
            level,
            component,
            message,
        }
    }

    /// `HH:MM:SS.mmm` in UTC, for compact panel lines.
    #[must_use]
    pub fn timestamp_ms(&self) -> String {
        let parts = utc_parts(self.at);
        format!(
            "{:02}:{:02}:{:02}.{:03}",
            parts.hour, parts.minute, parts.second, parts.millis
        )
    }

    /// `YYYY-MM-DD HH:MM:SS.mmm` in UTC, for anything handed to a person.
    #[must_use]
    pub fn timestamp_utc_ms(&self) -> String {
        utc_parts(self.at).format_ms()
    }

    /// Full line: `2026-12-03 21:45:30.123 INFO  [proxy] message`.
    #[must_use]
    pub fn format(&self) -> String {
        format!(
            "{} {:<5} [{}] {}",
            self.timestamp_utc_ms(),
            self.level.label(),
            self.component.label(),
            self.message
        )
    }
}

/// A handle to the process-wide logger; cheap to clone.
#[derive(Debug, Clone)]
pub struct Logger {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    sender: SyncSender<Record>,
    verbose: AtomicBool,
    dropped: AtomicU64,
}

impl Logger {
    /// Build a logger and the receiving end of its channel.
    #[must_use]
    pub fn channel(verbose: bool) -> (Self, Receiver<Record>) {
        let (sender, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
        (
            Self {
                inner: Arc::new(Inner {
                    sender,
                    verbose: AtomicBool::new(verbose),
                    dropped: AtomicU64::new(0),
                }),
            },
            receiver,
        )
    }

    /// A logger that keeps nothing: what tests and headless paths get.
    #[must_use]
    pub fn disabled() -> Self {
        let (sender, receiver) = mpsc::sync_channel(1);
        drop(receiver);
        Self {
            inner: Arc::new(Inner {
                sender,
                verbose: AtomicBool::new(false),
                dropped: AtomicU64::new(0),
            }),
        }
    }

    /// Turn verbose (debug) lines on or off at runtime.
    pub fn set_verbose(&self, verbose: bool) {
        self.inner.verbose.store(verbose, Ordering::Relaxed);
    }

    /// Whether debug lines are currently kept.
    #[must_use]
    pub fn verbose(&self) -> bool {
        self.inner.verbose.load(Ordering::Relaxed)
    }

    /// How many records were dropped because the consumer fell behind.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    /// Queue one record. Never blocks: a full channel drops the record.
    pub fn record(&self, level: Level, component: Component, message: impl Into<String>) {
        if level == Level::Debug && !self.verbose() {
            return;
        }
        let record = Record::new(level, component, message);
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
            self.inner.sender.try_send(record)
        {
            self.inner.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A debug line, formatted only when verbose logging is on.
    pub fn debug(&self, component: Component, message: impl Into<String>) {
        if self.verbose() {
            self.record(Level::Debug, component, message);
        }
    }

    /// An informational line.
    pub fn info(&self, component: Component, message: impl Into<String>) {
        self.record(Level::Info, component, message);
    }

    /// A warning.
    pub fn warn(&self, component: Component, message: impl Into<String>) {
        self.record(Level::Warn, component, message);
    }

    /// An error.
    pub fn error(&self, component: Component, message: impl Into<String>) {
        self.record(Level::Error, component, message);
    }
}

static GLOBAL: OnceLock<Logger> = OnceLock::new();

/// Install the process-wide logger. Only the first call wins.
pub fn install(logger: Logger) -> bool {
    GLOBAL.set(logger).is_ok()
}

/// The process-wide logger, discarding records when none was installed.
#[must_use]
pub fn logger() -> &'static Logger {
    GLOBAL.get_or_init(Logger::disabled)
}

/// Toggle verbose logging on the process-wide logger.
pub fn set_verbose(verbose: bool) {
    logger().set_verbose(verbose);
}

/// Whether verbose logging is on.
#[must_use]
pub fn is_verbose() -> bool {
    logger().verbose()
}

/// Spawn the consumer thread and return the logger that feeds it.
///
/// Records are handed to `handler` on a dedicated thread, which keeps file
/// writes and UI wake-ups off the proxy's threads.
pub fn spawn_consumer<F>(verbose: bool, mut handler: F) -> Logger
where
    F: FnMut(Record) + Send + 'static,
{
    let (logger, receiver) = Logger::channel(verbose);
    let spawned = std::thread::Builder::new()
        .name("fleasion-logs".to_owned())
        .spawn(move || {
            for record in receiver {
                handler(record);
            }
        });
    if spawned.is_err() {
        return Logger::disabled();
    }
    logger
}

/// Log with a component tag, skipping formatting while verbose logging is off.
///
/// ```ignore
/// fleasion_core::flog!(info, Cert, "Bundle at {} has {} certificates", path.display(), count);
/// fleasion_core::flog!(debug, Proxy, "Connection from {client}");
/// ```
#[macro_export]
macro_rules! flog {
    (debug, $component:ident, $($arg:tt)*) => {{
        let logger = $crate::logging::logger();
        if logger.verbose() {
            logger.record(
                $crate::logging::Level::Debug,
                $crate::logging::Component::$component,
                format!($($arg)*),
            );
        }
    }};
    (info, $component:ident, $($arg:tt)*) => {{
        $crate::logging::logger().record(
            $crate::logging::Level::Info,
            $crate::logging::Component::$component,
            format!($($arg)*),
        );
    }};
    (warn, $component:ident, $($arg:tt)*) => {{
        $crate::logging::logger().record(
            $crate::logging::Level::Warn,
            $crate::logging::Component::$component,
            format!($($arg)*),
        );
    }};
    (error, $component:ident, $($arg:tt)*) => {{
        $crate::logging::logger().record(
            $crate::logging::Level::Error,
            $crate::logging::Component::$component,
            format!($($arg)*),
        );
    }};
}

/// Broken-down UTC time for one instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcParts {
    /// Calendar year.
    pub year: i64,
    /// Month, `1..=12`.
    pub month: u32,
    /// Day of month, `1..=31`.
    pub day: u32,
    /// Hour, `0..=23`.
    pub hour: u32,
    /// Minute, `0..=59`.
    pub minute: u32,
    /// Second, `0..=59`.
    pub second: u32,
    /// Millisecond, `0..=999`.
    pub millis: u32,
}

impl UtcParts {
    /// `YYYY-MM-DD HH:MM:SS.mmm`.
    #[must_use]
    pub fn format_ms(&self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
            self.year, self.month, self.day, self.hour, self.minute, self.second, self.millis
        )
    }
}

/// Split an instant into UTC calendar fields.
#[must_use]
pub fn utc_parts(at: SystemTime) -> UtcParts {
    let duration = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = duration.as_secs() as i64;
    let millis = duration.subsec_millis();
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let of_day = seconds.rem_euclid(86_400);
    UtcParts {
        year,
        month,
        day,
        hour: (of_day / 3_600) as u32,
        minute: ((of_day % 3_600) / 60) as u32,
        second: (of_day % 60) as u32,
        millis,
    }
}

/// `YYYYMMDD-HHMMSS` in UTC, for file names that sort chronologically.
#[must_use]
pub fn file_stamp(at: SystemTime) -> String {
    let parts = utc_parts(at);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        parts.year, parts.month, parts.day, parts.hour, parts.minute, parts.second
    )
}

/// Days since the Unix epoch to a civil `(year, month, day)` in UTC.
///
/// Howard Hinnant's `civil_from_days`, valid for every date this app can see.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097; // [0, 146096]
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Header names whose whole value is secret.
const SECRET_HEADERS: [&str; 7] = [
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "rbx-authentication-ticket",
    "x-csrf-token",
    "x-api-key",
];

/// Names whose `name=value` or `name: value` pairs are secret.
const SECRET_NAMES: [&str; 22] = [
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "auth_ticket",
    "authticket",
    "rbx-authentication-ticket",
    "x-csrf-token",
    "csrf_token",
    "cookie",
    "set-cookie",
    ".roblosecurity",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api_key",
    "apikey",
    "session_id",
];

/// Replace cookies, auth tickets, tokens and passwords with `<redacted>`.
///
/// Works on header lines (`Cookie: …`, `Authorization: …`), query strings
/// (`?token=…`), form or JSON pairs (`"password": "…"`) and `Bearer …` values.
#[must_use]
pub fn redact(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut first = true;
    for segment in text.split('\n') {
        if !first {
            output.push('\n');
        }
        first = false;
        let carried_return = segment.ends_with('\r');
        let line = segment.strip_suffix('\r').unwrap_or(segment);
        if let Some(header) = secret_header(line) {
            output.push_str(header);
            output.push_str(": ");
            output.push_str(REDACTED);
        } else {
            output.push_str(&scrub_values(line));
        }
        if carried_return {
            output.push('\r');
        }
    }
    output
}

/// The header name when the whole line is a secret header.
fn secret_header(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let (name, _) = trimmed.split_once(':')?;
    let name = name.trim();
    if SECRET_HEADERS
        .iter()
        .any(|secret| name.eq_ignore_ascii_case(secret))
    {
        Some(name)
    } else {
        None
    }
}

/// A byte that continues an identifier, so `token` does not match inside
/// `access_token`.
fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

/// A byte that ends an unquoted value.
fn is_value_end(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t'
            | b'&'
            | b';'
            | b','
            | b'"'
            | b'\''
            | b'}'
            | b']'
            | b')'
            | b'>'
            | b'\r'
            | b'\n'
    )
}

/// Replace every secret `name=value` / `name: value` / `Bearer …` value.
fn scrub_values(line: &str) -> String {
    if line.is_empty() {
        return String::new();
    }
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let mut output = String::with_capacity(line.len());
    let mut index = 0;

    while index < line.len() {
        if !line.is_char_boundary(index) {
            index += 1;
            continue;
        }
        if lower[index..].starts_with("bearer ") {
            output.push_str(&line[index..index + "bearer ".len()]);
            let mut end = index + "bearer ".len();
            while end < line.len() && !is_value_end(bytes[end]) {
                end += 1;
            }
            if end > index + "bearer ".len() {
                output.push_str(REDACTED);
            }
            index = end;
            continue;
        }

        let mut matched = false;
        for name in SECRET_NAMES {
            if !lower[index..].starts_with(name) {
                continue;
            }
            if index > 0 && is_word(bytes[index - 1]) {
                continue;
            }
            let mut separator_at = index + name.len();
            // JSON style `"name": "value"` closes the quote before the colon
            if separator_at < line.len() && bytes[separator_at] == b'"' {
                separator_at += 1;
            }
            while separator_at < line.len() && bytes[separator_at] == b' ' {
                separator_at += 1;
            }
            if separator_at >= line.len() {
                continue;
            }
            if !matches!(bytes[separator_at], b'=' | b':') {
                continue;
            }
            output.push_str(&line[index..=separator_at]);
            let mut value_start = separator_at + 1;
            while value_start < line.len() && bytes[value_start] == b' ' {
                value_start += 1;
            }
            output.push_str(&line[separator_at + 1..value_start]);
            let quoted = value_start < line.len() && bytes[value_start] == b'"';
            if quoted {
                output.push('"');
            }
            let value_end = if quoted {
                let mut end = value_start + 1;
                while end < line.len() && bytes[end] != b'"' {
                    end += 1;
                }
                end
            } else {
                let mut end = value_start;
                while end < line.len() && !is_value_end(bytes[end]) {
                    end += 1;
                }
                end
            };
            let value_empty = if quoted {
                value_end == value_start + 1
            } else {
                value_end == value_start
            };
            if !value_empty {
                output.push_str(REDACTED);
            }
            index = value_end;
            matched = true;
            break;
        }
        if matched {
            continue;
        }

        let next = line[index..]
            .chars()
            .next()
            .map_or(index + 1, |character| index + character.len_utf8());
        output.push_str(&line[index..next]);
        index = next;
    }
    output
}

/// Cut a message that is too long to be useful in a copied log.
fn truncate(message: String) -> String {
    if message.chars().count() <= MAX_MESSAGE_CHARS {
        return message;
    }
    let kept: String = message.chars().take(MAX_MESSAGE_CHARS).collect();
    format!("{kept}… (truncated)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn timestamps_have_milliseconds_and_are_utc() {
        let at = UNIX_EPOCH + Duration::from_millis(1_234);
        let parts = utc_parts(at);
        assert_eq!(parts.format_ms(), "1970-01-01 00:00:01.234");
        assert_eq!(file_stamp(at), "19700101-000001");
    }

    #[test]
    fn records_format_with_level_and_component() {
        let record = Record {
            at: UNIX_EPOCH + Duration::from_millis(500),
            level: Level::Warn,
            component: Component::Cert,
            message: "Bundle is stale".to_owned(),
        };
        assert_eq!(
            record.format(),
            "1970-01-01 00:00:00.500 WARN  [cert] Bundle is stale"
        );
        assert_eq!(record.timestamp_ms(), "00:00:00.500");
    }

    #[test]
    fn every_component_has_a_distinct_tag() {
        let mut tags: Vec<&str> = Component::all().iter().map(|item| item.label()).collect();
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(tags.len(), Component::all().len());
        assert_eq!(Component::Tls.label(), "tls");
        assert_eq!(Level::parse("ERROR"), Some(Level::Error));
        assert_eq!(Level::parse("nope"), None);
    }

    #[test]
    fn cookie_and_authorization_headers_are_redacted() {
        assert_eq!(
            redact("Cookie: .ROBLOSECURITY=SECRET_VALUE"),
            "Cookie: <redacted>"
        );
        assert_eq!(
            redact("Set-Cookie: .ROBLOSECURITY=abc; Path=/"),
            "Set-Cookie: <redacted>"
        );
        assert_eq!(
            redact("Authorization: Bearer abc.def"),
            "Authorization: <redacted>"
        );
        assert_eq!(
            redact("RBX-Authentication-Ticket: TICKET123"),
            "RBX-Authentication-Ticket: <redacted>"
        );
    }

    #[test]
    fn query_pairs_and_json_fields_are_redacted() {
        assert_eq!(
            redact("GET /v1/auth?token=SECRET&placeId=42"),
            "GET /v1/auth?token=<redacted>&placeId=42"
        );
        assert_eq!(
            redact(r#"{"password": "hunter2", "user": "bob"}"#),
            r#"{"password": "<redacted>", "user": "bob"}"#
        );
        assert_eq!(
            redact("authTicket=ABC123; other=1"),
            "authTicket=<redacted>; other=1"
        );
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        let line = "proxy listening on 127.0.0.1:51234 (intercept, 12 headers)";
        assert_eq!(redact(line), line);
        assert_eq!(redact(""), "");
        assert_eq!(redact("two\nlines\n"), "two\nlines\n");
    }

    #[test]
    fn access_tokens_do_not_leave_partial_names() {
        assert_eq!(
            redact("?access_token=ABC&refresh_token=DEF"),
            "?access_token=<redacted>&refresh_token=<redacted>"
        );
        // "token" is inside "access_token", so the longer name must win first
        assert!(!redact("access_token=ABC").contains("ABC"));
    }

    #[test]
    fn records_are_cut_when_absurdly_long() {
        let record = Record::new(
            Level::Info,
            Component::App,
            "x".repeat(MAX_MESSAGE_CHARS + 10),
        );
        assert!(record.message.ends_with("… (truncated)"));
        assert_eq!(
            record.message.chars().count(),
            MAX_MESSAGE_CHARS + "… (truncated)".chars().count()
        );
    }

    #[test]
    fn debug_records_are_dropped_until_verbose_is_on() {
        let (logger, receiver) = Logger::channel(false);
        logger.record(Level::Debug, Component::Proxy, "hidden");
        logger.record(Level::Info, Component::Proxy, "shown");
        let first = receiver.try_recv().expect("info record");
        assert_eq!(first.level, Level::Info);
        assert!(receiver.try_recv().is_err());

        logger.set_verbose(true);
        logger.debug(Component::Tls, "now visible");
        assert_eq!(receiver.try_recv().expect("debug").level, Level::Debug);
    }

    #[test]
    fn a_full_channel_drops_records_instead_of_blocking() {
        let (logger, receiver) = Logger::channel(false);
        for _ in 0..CHANNEL_CAPACITY + 16 {
            logger.info(Component::Proxy, "flood");
        }
        assert!(logger.dropped() > 0, "overflow must be counted");
        drop(receiver);
        logger.info(Component::Proxy, "after close");
        assert!(logger.dropped() >= 2);
    }

    #[test]
    fn the_global_logger_is_installable_once() {
        let (candidate, receiver) = Logger::channel(true);
        let installed = install(candidate);
        if installed {
            assert!(is_verbose());
            set_verbose(false);
            logger().info(Component::App, "via global");
            assert_eq!(
                receiver.try_recv().expect("record").component,
                Component::App
            );
            set_verbose(true);
        }
    }

    #[test]
    fn consumer_thread_receives_records() {
        let (sender, receiver) = mpsc::channel();
        let logger = spawn_consumer(true, move |record| {
            let _ = sender.send(record.format());
        });
        logger.info(Component::Launch, "launching");
        logger.debug(Component::Launch, "debug line");
        let first = receiver.recv().expect("first");
        assert!(first.contains("INFO  [launch] launching"), "got {first}");
        let second = receiver.recv().expect("second");
        assert!(second.contains("DEBUG [launch] debug line"), "got {second}");
    }
}
