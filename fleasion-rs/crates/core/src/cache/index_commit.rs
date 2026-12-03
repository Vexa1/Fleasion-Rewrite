//! Coalesced `index.json` writes.
//!
//! Python schedules an index save 500 ms after a mutation with
//! `threading.Timer`, cancelling the previous timer, so a scraping burst
//! produces one write instead of thousands (`_schedule_index_commit` /
//! `_flush_index`). This is the same policy with a worker thread: `schedule`
//! replaces the pending snapshot and deadline, the worker waits for the quiet
//! period, and explicit flushes write immediately.
//!
//! Every write goes through one lock and replaces the target by rename, so a
//! scheduled write, an explicit [`DebouncedIndexWriter::flush`] and a
//! [`DebouncedIndexWriter::save`] racing on shutdown cannot interleave bytes.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::storage::StorageError;

/// Python's debounce interval (`threading.Timer(0.5, self._flush_index)`).
pub const INDEX_COMMIT_DELAY: Duration = Duration::from_millis(500);

#[derive(Default)]
struct State {
    pending: Option<Vec<u8>>,
    deadline: Option<Instant>,
    worker_running: bool,
    shutdown: bool,
    generation: u64,
}

/// Debounced writer for one JSON file.
pub struct DebouncedIndexWriter {
    path: PathBuf,
    state: Mutex<State>,
    signal: Condvar,
    write_lock: Mutex<()>,
    worker: Mutex<Option<JoinHandle<()>>>,
    writes: AtomicU64,
    delay: Duration,
}

impl fmt::Debug for DebouncedIndexWriter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DebouncedIndexWriter")
            .field("path", &self.path)
            .field("writes", &self.writes.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl DebouncedIndexWriter {
    /// Writer for `path` using the Python 500 ms delay.
    #[must_use]
    pub fn new(path: PathBuf) -> Arc<Self> {
        Self::with_delay(path, INDEX_COMMIT_DELAY)
    }

    /// Writer with a custom quiet period (tests use a short one).
    #[must_use]
    pub fn with_delay(path: PathBuf, delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            path,
            state: Mutex::new(State::default()),
            signal: Condvar::new(),
            write_lock: Mutex::new(()),
            worker: Mutex::new(None),
            writes: AtomicU64::new(0),
            delay,
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Number of completed disk writes (tests and diagnostics).
    #[must_use]
    pub fn write_count(&self) -> u64 {
        self.writes.load(Ordering::SeqCst)
    }

    /// Whether a snapshot is waiting for its quiet period.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.lock_state().pending.is_some()
    }

    /// Queue the current index, restarting the 500 ms quiet period.
    pub fn schedule(self: &Arc<Self>, value: &Value) -> Result<(), StorageError> {
        let bytes = serde_json::to_vec_pretty(value)?;
        let mut state = self.lock_state();
        state.generation = state.generation.wrapping_add(1);
        state.pending = Some(bytes);
        state.deadline = Some(Instant::now() + self.delay);
        // A worker that already wrote (or was flushed) may be parked with no
        // deadline; wake it so this snapshot gets its own quiet period.
        self.signal.notify_all();
        if !state.worker_running && !state.shutdown {
            state.worker_running = true;
            drop(state);
            self.spawn_worker();
        }
        Ok(())
    }

    fn spawn_worker(self: &Arc<Self>) {
        let writer = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("fleasion-index-writer".to_owned())
            .spawn(move || writer.run());
        if let Ok(handle) = handle {
            if let Ok(mut worker) = self.worker.lock() {
                *worker = Some(handle);
            }
        } else {
            // Without a thread the pending snapshot stays queued; an explicit
            // flush or drop still writes it, so no data is lost.
            let mut state = self.lock_state();
            state.worker_running = false;
        }
    }

    fn run(self: Arc<Self>) {
        loop {
            let (bytes, generation) = {
                let mut state = self.lock_state();
                loop {
                    if state.shutdown && state.pending.is_none() {
                        state.worker_running = false;
                        return;
                    }
                    match state.deadline {
                        Some(deadline) => {
                            let now = Instant::now();
                            if now < deadline {
                                let (guard, _) = self
                                    .signal
                                    .wait_timeout(state, deadline - now)
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                state = guard;
                                continue;
                            }
                            state.deadline = None;
                            match state.pending.take() {
                                Some(bytes) => break (bytes, state.generation),
                                None => continue,
                            }
                        }
                        None => {
                            state = self
                                .signal
                                .wait(state)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                    }
                }
            };

            self.write_bytes(&bytes, Some(generation));
            let mut state = self.lock_state();
            if state.pending.is_none() {
                state.worker_running = false;
                return;
            }
        }
    }

    /// Write under the write lock, skipping a snapshot a newer save replaced.
    fn write_bytes(&self, bytes: &[u8], generation: Option<u64>) {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(generation) = generation {
            if self.lock_state().generation != generation {
                return;
            }
        }
        let _ = write_atomically(&self.path, bytes);
        self.writes.fetch_add(1, Ordering::SeqCst);
    }

    /// Write a pending snapshot now (Python `_flush_index`).
    pub fn flush(&self) -> Result<(), StorageError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = {
            let mut state = self.lock_state();
            state.deadline = None;
            state.generation = state.generation.wrapping_add(1);
            state.pending.take()
        };
        match pending {
            Some(bytes) => {
                write_atomically(&self.path, &bytes)?;
                self.writes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Write `value` now, discarding any queued snapshot (Python `save_index`).
    pub fn save(&self, value: &Value) -> Result<(), StorageError> {
        let bytes = serde_json::to_vec_pretty(value)?;
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        {
            let mut state = self.lock_state();
            // Invalidate a snapshot the worker may already be holding.
            state.generation = state.generation.wrapping_add(1);
            state.pending = None;
            state.deadline = None;
        }
        write_atomically(&self.path, &bytes)?;
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Flush the queued snapshot and stop the worker.
    pub fn shutdown(&self) {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = {
            let mut state = self.lock_state();
            state.deadline = None;
            state.generation = state.generation.wrapping_add(1);
            let pending = state.pending.take();
            state.shutdown = true;
            self.signal.notify_all();
            pending
        };
        if let Some(bytes) = pending {
            let _ = write_atomically(&self.path, &bytes);
            self.writes.fetch_add(1, Ordering::SeqCst);
        }
        drop(_guard);
        let handle = self.worker.lock().ok().and_then(|mut worker| worker.take());
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

impl Drop for DebouncedIndexWriter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let temporary = temporary_path(path);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
    }
    match fs::rename(&temporary, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(StorageError::Io(error))
        }
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "json".to_owned());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or(0);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!(".{name}.{}.{nanos}.tmp", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn writer(dir: &tempfile::TempDir, delay: Duration) -> (PathBuf, Arc<DebouncedIndexWriter>) {
        let path = dir.path().join("index.json");
        (path.clone(), DebouncedIndexWriter::with_delay(path, delay))
    }

    #[test]
    fn coalesces_a_burst_into_one_write() {
        let dir = tempfile::tempdir().unwrap();
        let (path, writer) = writer(&dir, Duration::from_millis(120));
        for index in 0..8 {
            writer.schedule(&json!({ "value": index })).unwrap();
        }
        assert!(!path.exists(), "nothing is written during the quiet period");
        let deadline = Instant::now() + Duration::from_secs(3);
        while !path.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(path.exists(), "worker flushed the pending snapshot");
        assert_eq!(writer.write_count(), 1, "burst coalesced into one write");
        let value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(value["value"], 7);
        writer.shutdown();
    }

    #[test]
    fn explicit_flush_writes_immediately_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let (path, writer) = writer(&dir, Duration::from_secs(30));
        writer.schedule(&json!({ "a": 1 })).unwrap();
        writer.flush().unwrap();
        assert!(path.exists());
        let count = writer.write_count();
        writer.flush().unwrap();
        assert_eq!(writer.write_count(), count, "nothing queued to flush");
        assert!(!writer.has_pending());
        writer.shutdown();
    }

    #[test]
    fn save_writes_even_with_nothing_queued() {
        let dir = tempfile::tempdir().unwrap();
        let (path, writer) = writer(&dir, Duration::from_secs(30));
        writer.save(&json!({ "version": "1.0" })).unwrap();
        assert_eq!(
            fs::read(&path).unwrap(),
            serde_json::to_vec_pretty(&json!({ "version": "1.0" })).unwrap()
        );
        writer.shutdown();
    }

    #[test]
    fn scheduling_after_a_flush_wakes_a_parked_worker() {
        let dir = tempfile::tempdir().unwrap();
        let (path, writer) = writer(&dir, Duration::from_millis(60));
        writer.schedule(&json!({ "first": true })).unwrap();
        writer.flush().unwrap();
        writer.schedule(&json!({ "second": true })).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(bytes) = fs::read(&path) {
                if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                    if value["second"] == true {
                        break;
                    }
                }
            }
            assert!(
                Instant::now() < deadline,
                "second snapshot was never written"
            );
            thread::sleep(Duration::from_millis(10));
        }
        writer.shutdown();
    }

    #[test]
    fn concurrent_scheduling_and_explicit_saves_leave_valid_json() {
        let dir = tempfile::tempdir().unwrap();
        let (path, writer) = writer(&dir, Duration::from_millis(40));
        let mut threads = Vec::new();
        for worker in 0..6 {
            let writer = Arc::clone(&writer);
            threads.push(thread::spawn(move || {
                for item in 0..25 {
                    writer
                        .schedule(&json!({ "worker": worker, "item": item }))
                        .unwrap();
                    if item % 5 == 0 {
                        writer.save(&json!({ "saved": worker })).unwrap();
                    }
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        writer.flush().unwrap();
        writer.shutdown();
        let value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(
            value.get("saved").is_some() || value.get("worker").is_some(),
            "file holds one of the snapshots: {value}"
        );
        assert!(writer.write_count() >= 1);
    }

    #[test]
    fn shutdown_flushes_a_pending_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let (path, writer) = writer(&dir, Duration::from_secs(30));
        writer.schedule(&json!({ "queued": true })).unwrap();
        writer.shutdown();
        let value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(value["queued"], true);
        assert_eq!(writer.write_count(), 1);
    }
}
