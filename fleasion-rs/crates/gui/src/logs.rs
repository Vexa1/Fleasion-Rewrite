//! Session log file, copied-text helpers and rotation.
//!
//! Every dashboard log line is appended to
//! `~/Library/Application Support/Fleasion/logs/fleasion-<timestamp>.log` as it
//! happens, so a crash or a bug report keeps the full history even though the
//! in-memory panel is bounded. Only the newest [`KEEP_FILES`] files are kept;
//! older ones are deleted when a session starts or a copy is saved.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub use fleasion_core::logging::file_stamp;
use fleasion_core::logging::Record;

use crate::app::{LogEntry, LogLevel};

/// How many session log files are kept on disk.
pub const KEEP_FILES: usize = 5;
/// Prefix shared by the session log files.
pub const FILE_PREFIX: &str = "fleasion-";

/// Append-only writer for the running session's log file.
#[derive(Debug)]
pub struct LogSink {
    file: Option<File>,
    path: Option<PathBuf>,
    error: Option<String>,
}

impl LogSink {
    /// Open (or create) this session's log file in `dir` and rotate old ones.
    #[must_use]
    pub fn open(dir: &Path) -> Self {
        match Self::try_open(dir) {
            Ok(sink) => sink,
            Err(error) => Self {
                file: None,
                path: None,
                error: Some(format!(
                    "Could not open the session log in {}: {error}",
                    dir.display()
                )),
            },
        }
    }

    fn try_open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join(format!(
            "{FILE_PREFIX}{}.log",
            file_stamp(SystemTime::now())
        ));
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        rotate(dir);
        Ok(Self {
            file: Some(file),
            path: Some(path),
            error: None,
        })
    }

    /// Path of the running session's log file, when it could be opened.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Why the log file could not be opened, when it could not.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Append one record in its full `timestamp LEVEL [component]` form.
    pub fn write_record(&mut self, record: &Record) {
        self.write_line(&record.format());
    }

    /// Append one already formatted entry.
    pub fn write_entry(&mut self, entry: &LogEntry) {
        self.write_line(&format_entry(entry));
    }

    /// Append one already formatted line and flush it to disk.
    pub fn write_line(&mut self, line: &str) {
        if let Some(file) = self.file.as_mut() {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }
}

/// One panel entry as a plain-text line: `HH:MM:SS.mmm LEVEL [component] message`.
#[must_use]
pub fn format_entry(entry: &LogEntry) -> String {
    format!(
        "{} {:<5} [{}] {}",
        entry.clock,
        level_label(entry.level),
        entry.component.label(),
        entry.message
    )
}

/// Stable label for a level, used in copied text and the log file.
#[must_use]
pub fn level_label(level: LogLevel) -> &'static str {
    level.label()
}

/// Join entries into one text block, one line each.
#[must_use]
pub fn collect_text<'a>(entries: impl Iterator<Item = &'a LogEntry>) -> String {
    let mut text = String::new();
    for entry in entries {
        text.push_str(&format_entry(entry));
        text.push('\n');
    }
    text
}

/// The last `count` lines of `text`, keeping the newest ones.
#[must_use]
pub fn last_lines(text: &str, count: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(count);
    let mut tail = lines[start..].join("\n");
    if !tail.is_empty() {
        tail.push('\n');
    }
    tail
}

/// Write `text` to a new timestamped log file in `dir`, then rotate.
///
/// Returns the path that was written.
pub fn save_text(dir: &Path, text: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let path = dir.join(format!(
        "{FILE_PREFIX}{}.log",
        file_stamp(SystemTime::now())
    ));
    {
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        file.write_all(text.as_bytes())?;
        file.flush()?;
    }
    rotate(dir);
    Ok(path)
}

/// Delete the oldest session logs once more than [`KEEP_FILES`] exist.
pub fn rotate(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut logs: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(FILE_PREFIX) && name.ends_with(".log"))
        })
        .collect();
    logs.sort();
    while logs.len() > KEEP_FILES {
        let oldest = logs.remove(0);
        let _ = fs::remove_file(oldest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleasion_core::logging::Component;
    use std::time::{Duration, UNIX_EPOCH};

    fn entry(clock: &str, level: LogLevel, message: &str) -> LogEntry {
        LogEntry {
            clock: clock.to_owned(),
            level,
            component: Component::Proxy,
            message: message.to_owned(),
        }
    }

    #[test]
    fn entries_are_formatted_with_levels_and_components() {
        let text = format_entry(&entry("12:00:01.250", LogLevel::Warn, "careful"));
        assert_eq!(text, "12:00:01.250 WARN  [proxy] careful");
        assert_eq!(level_label(LogLevel::Error), "ERROR");
        assert_eq!(level_label(LogLevel::Debug), "DEBUG");
    }

    #[test]
    fn collected_text_has_one_line_per_entry() {
        let entries = [
            entry("12:00:00.000", LogLevel::Info, "one"),
            entry("12:00:01.000", LogLevel::Error, "two"),
        ];
        let text = collect_text(entries.iter());
        assert_eq!(
            text,
            "12:00:00.000 INFO  [proxy] one\n12:00:01.000 ERROR [proxy] two\n"
        );
    }

    #[test]
    fn last_lines_keeps_the_newest_entries() {
        let text = "a\nb\nc\nd\n";
        assert_eq!(last_lines(text, 2), "c\nd\n");
        assert_eq!(last_lines(text, 10), "a\nb\nc\nd\n");
        assert_eq!(last_lines("", 3), "");
    }

    #[test]
    fn stamps_are_utc_and_sortable() {
        assert_eq!(
            file_stamp(UNIX_EPOCH),
            "19700101-000000",
            "epoch must format as 1970-01-01"
        );
        let later = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert_eq!(file_stamp(later), "20270115-080000");
    }

    #[test]
    fn session_file_receives_lines_and_rotation_keeps_five() {
        let dir = tempfile::tempdir().expect("temp");
        let logs_dir = dir.path().join("logs");
        // Pre-seed more files than the limit, plus an unrelated file.
        fs::create_dir_all(&logs_dir).expect("logs");
        for day in 1..=7 {
            fs::write(
                logs_dir.join(format!("fleasion-2026010{day}-000000.log")),
                "old",
            )
            .expect("seed");
        }
        fs::write(logs_dir.join("notes.txt"), "keep me").expect("seed notes");

        let mut sink = LogSink::open(&logs_dir);
        assert!(sink.error().is_none(), "{:?}", sink.error());
        let record = Record::new(LogLevel::Info, Component::Scraper, "hello");
        sink.write_record(&record);
        sink.write_entry(&entry("12:00:00.000", LogLevel::Info, "entry"));
        sink.write_line("raw line");

        let path = sink.path().expect("path").to_path_buf();
        let text = fs::read_to_string(&path).expect("read session log");
        assert!(text.contains("INFO  [scraper] hello"));
        assert!(text.contains("12:00:00.000 INFO  [proxy] entry"));
        assert!(text.contains("raw line"));

        let remaining: Vec<String> = fs::read_dir(&logs_dir)
            .expect("read")
            .flatten()
            .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
            .filter(|name| name.starts_with(FILE_PREFIX))
            .collect();
        assert_eq!(remaining.len(), KEEP_FILES, "files: {remaining:?}");
        assert!(logs_dir.join("notes.txt").exists(), "unrelated files stay");
    }

    #[test]
    fn saved_text_is_a_new_file_with_rotated_history() {
        let dir = tempfile::tempdir().expect("temp");
        let path = save_text(dir.path(), "first line\nsecond line\n").expect("save");
        assert!(path.starts_with(dir.path()));
        assert_eq!(
            fs::read_to_string(&path).expect("read"),
            "first line\nsecond line\n"
        );
    }
}
