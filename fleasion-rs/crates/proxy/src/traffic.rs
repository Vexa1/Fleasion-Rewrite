//! Proxy traffic log and request/response interception.
//!
//! Ports the non-GUI half of the Proxy tab: the bounded request log
//! (`FleasionProxy._record_request` / `get_request_log`), the per-direction
//! preview capture cap, human-readable preview formatting, edited-message
//! rebuild, held request/response decisions (forward/drop), and the
//! `proxy_traffic.json` preserve format.
//!
//! Rows are keyed by an increasing id; live rows start at 0 and preserved rows
//! are loaded with negative ids so the two ranges cannot collide.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::body_codec::Encoding;

/// Per-direction preview capture cap (512 KiB, as in Python).
pub const PREVIEW_CAPTURE_CAP: usize = 512 * 1024;
/// Maximum live rows kept before the oldest are dropped.
pub const DEFAULT_MAX_ENTRIES: usize = 4000;

/// Which half of an exchange is held for a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    /// The request is paused before it is forwarded upstream.
    Request,
    /// The response is paused before it is written to the client.
    Response,
}

impl Stage {
    /// Wire name used by the GUI and persisted previews.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }

    /// Parse a stage name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "request" => Some(Self::Request),
            "response" => Some(Self::Response),
            _ => None,
        }
    }
}

/// What the operator chose to do with a held message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingAction {
    /// Send it on, possibly edited.
    Forward,
    /// Drop it and close the exchange.
    Drop,
}

/// One logged request or tunnel.
#[derive(Debug, Clone, PartialEq)]
pub struct TrafficEntry {
    /// Row id (live: >= 0, preserved: < 0).
    pub id: i64,
    /// Unix timestamp in seconds (fractional).
    pub time: f64,
    /// CONNECT target or request host.
    pub host: String,
    /// Target port.
    pub port: u16,
    /// Request method (`CONNECT` for tunnels).
    pub method: String,
    /// Request path.
    pub path: String,
    /// Whether the connection was TLS-terminated.
    pub intercepted: bool,
    /// HTTP status, when one was read.
    pub status: Option<u16>,
    /// Response size in bytes.
    pub size: u64,
    /// Round-trip time in milliseconds.
    pub ms: Option<u64>,
    /// Captured request bytes (header + body, capped).
    pub request_raw: Option<Vec<u8>>,
    /// Captured response bytes (header + body, capped).
    pub response_raw: Option<Vec<u8>>,
    /// Stage currently held open, if any.
    pub pending_stage: Option<Stage>,
    /// Whether this row held a request or response at any point.
    pub was_intercepted: bool,
    /// The request was dropped.
    pub dropped_request: bool,
    /// The response was dropped.
    pub dropped_response: bool,
}

impl TrafficEntry {
    fn new(id: i64, host: &str, port: u16, method: &str, path: &str, intercepted: bool) -> Self {
        Self {
            id,
            time: unix_time(),
            host: host.to_owned(),
            port,
            method: method.to_owned(),
            path: path.to_owned(),
            intercepted,
            status: None,
            size: 0,
            ms: None,
            request_raw: None,
            response_raw: None,
            pending_stage: None,
            was_intercepted: false,
            dropped_request: false,
            dropped_response: false,
        }
    }

    /// Display status: the code, `TUNNEL` for opaque CONNECTs, or `-`.
    #[must_use]
    pub fn status_label(&self) -> String {
        match self.status {
            Some(status) => status.to_string(),
            None if self.method == "CONNECT" => "TUNNEL".to_owned(),
            None => "-".to_owned(),
        }
    }

    /// Host/path/method/status substring search used by the traffic filter.
    #[must_use]
    pub fn matches(&self, needle: &str) -> bool {
        let needle = needle.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return true;
        }
        self.host.to_ascii_lowercase().contains(&needle)
            || self.path.to_ascii_lowercase().contains(&needle)
            || self.method.to_ascii_lowercase().contains(&needle)
            || self.status_label().to_ascii_lowercase().contains(&needle)
    }
}

/// Bounded request log.
#[derive(Debug)]
pub struct TrafficLog {
    entries: Vec<TrafficEntry>,
    next_id: i64,
    max_entries: usize,
}

impl Default for TrafficLog {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ENTRIES)
    }
}

impl TrafficLog {
    /// Log keeping at most `max_entries` rows.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            next_id: 0,
            max_entries: max_entries.max(1),
        }
    }

    /// Append a new row and return its id.
    pub fn record(
        &mut self,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
        intercepted: bool,
    ) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        self.entries
            .push(TrafficEntry::new(id, host, port, method, path, intercepted));
        let overflow = self.entries.len().saturating_sub(self.max_entries);
        if overflow > 0 {
            self.entries.drain(..overflow);
        }
        id
    }

    /// Every row, oldest first.
    #[must_use]
    pub fn snapshot(&self) -> Vec<TrafficEntry> {
        self.entries.clone()
    }

    /// Number of rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the log is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// One row by id.
    #[must_use]
    pub fn get(&self, id: i64) -> Option<&TrafficEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    /// Mutate one row in place.
    pub fn update<F: FnOnce(&mut TrafficEntry)>(&mut self, id: i64, update: F) -> bool {
        match self.entries.iter_mut().find(|entry| entry.id == id) {
            Some(entry) => {
                update(entry);
                true
            }
            None => false,
        }
    }

    /// Row ids matching a search string.
    #[must_use]
    pub fn search(&self, needle: &str) -> Vec<i64> {
        self.entries
            .iter()
            .filter(|entry| entry.matches(needle))
            .map(|entry| entry.id)
            .collect()
    }

    /// Drop every row (the next live id still increases, as in Python).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Capture a request preview (header plus as much body as the cap allows).
    pub fn capture_request(&mut self, id: i64, header: &[u8], body: &[u8]) -> bool {
        let raw = capture_preview(header, body);
        self.update(id, |entry| entry.request_raw = Some(raw))
    }

    /// Capture a response preview.
    pub fn capture_response(&mut self, id: i64, raw: &[u8]) -> bool {
        let raw: Vec<u8> = raw.iter().take(PREVIEW_CAPTURE_CAP).copied().collect();
        self.update(id, |entry| entry.response_raw = Some(raw))
    }

    /// Serialise the rows that survive a restart (`proxy_traffic.json`).
    #[must_use]
    pub fn to_preserved_value(&self) -> Value {
        let entries: Vec<Value> = self
            .entries
            .iter()
            .map(|entry| {
                json!({
                    "time": entry.time,
                    "host": entry.host,
                    "port": entry.port,
                    "method": entry.method,
                    "path": entry.path,
                    "intercepted": entry.intercepted,
                    "status": entry.status,
                    "size": entry.size,
                    "ms": entry.ms,
                    "was_intercepted": entry.was_intercepted,
                    "dropped_request": entry.dropped_request,
                    "dropped_response": entry.dropped_response,
                    "request_raw": entry.request_raw.as_ref().map(|raw| base64_encode(raw)),
                    "response_raw": entry.response_raw.as_ref().map(|raw| base64_encode(raw)),
                })
            })
            .collect();
        json!({ "entries": entries })
    }

    /// Load preserved rows, assigning Python's negative synthetic ids.
    #[must_use]
    pub fn from_preserved_value(value: &Value) -> Vec<TrafficEntry> {
        let Some(entries) = value.get("entries").and_then(Value::as_array) else {
            return Vec::new();
        };
        let total = i64::try_from(entries.len()).unwrap_or(0);
        entries
            .iter()
            .enumerate()
            .filter_map(|(offset, value)| {
                let object = value.as_object()?;
                let synthetic_id = -(total - i64::try_from(offset).unwrap_or(0));
                let text = |key: &str| {
                    object
                        .get(key)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                Some(TrafficEntry {
                    id: synthetic_id,
                    time: object.get("time").and_then(Value::as_f64).unwrap_or(0.0),
                    host: text("host"),
                    port: object
                        .get("port")
                        .and_then(Value::as_u64)
                        .and_then(|port| u16::try_from(port).ok())
                        .unwrap_or(0),
                    method: text("method"),
                    path: text("path"),
                    intercepted: object
                        .get("intercepted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    status: object
                        .get("status")
                        .and_then(Value::as_u64)
                        .and_then(|status| u16::try_from(status).ok()),
                    size: object.get("size").and_then(Value::as_u64).unwrap_or(0),
                    ms: object.get("ms").and_then(Value::as_u64),
                    request_raw: object
                        .get("request_raw")
                        .and_then(Value::as_str)
                        .and_then(base64_decode),
                    response_raw: object
                        .get("response_raw")
                        .and_then(Value::as_str)
                        .and_then(base64_decode),
                    pending_stage: None,
                    was_intercepted: object
                        .get("was_intercepted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    dropped_request: object
                        .get("dropped_request")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    dropped_response: object
                        .get("dropped_response")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                })
            })
            .collect()
    }

    /// Write the preserved rows to disk.
    pub fn save_preserved(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec(&self.to_preserved_value())
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        std::fs::write(path, bytes)
    }

    /// Read preserved rows, ignoring a missing or unreadable file.
    #[must_use]
    pub fn load_preserved(path: &Path) -> Vec<TrafficEntry> {
        let Ok(bytes) = std::fs::read(path) else {
            return Vec::new();
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            return Vec::new();
        };
        Self::from_preserved_value(&value)
    }
}

fn capture_preview(header: &[u8], body: &[u8]) -> Vec<u8> {
    if header.len() >= PREVIEW_CAPTURE_CAP {
        return header[..PREVIEW_CAPTURE_CAP].to_vec();
    }
    let remaining = PREVIEW_CAPTURE_CAP - header.len();
    let mut preview = header.to_vec();
    preview.extend_from_slice(&body[..body.len().min(remaining)]);
    preview
}

fn base64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn base64_decode(value: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(value).ok()
}

fn unix_time() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .unwrap_or(0.0)
}

/// Format a byte count the way the Proxy tab shows sizes.
#[must_use]
pub fn format_size(value: u64) -> String {
    if value == 0 {
        return "0 B".to_owned();
    }
    let mut size = value as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if size < 1024.0 || unit == "GB" {
            return if unit == "B" {
                format!("{value} B")
            } else {
                format!("{size:.1} {unit}")
            };
        }
        size /= 1024.0;
    }
    format!("{value} B")
}

fn header_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn dechunk(body: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut index = 0;
    loop {
        if index >= body.len() {
            return None;
        }
        let line_end = body[index..]
            .windows(2)
            .position(|window| window == b"\r\n")?
            + index;
        let size_text = std::str::from_utf8(&body[index..line_end]).ok()?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        index = line_end + 2;
        if size == 0 {
            return Some(output);
        }
        let end = index.checked_add(size)?;
        if end > body.len() {
            return None;
        }
        output.extend_from_slice(&body[index..end]);
        index = end;
        if body.get(index..index + 2) != Some(b"\r\n") {
            return None;
        }
        index += 2;
    }
}

fn looks_binary(text: &str) -> bool {
    if text.contains('\0') {
        return true;
    }
    let sample: String = text.chars().take(2048).collect();
    if sample.is_empty() {
        return false;
    }
    let printable = sample
        .chars()
        .filter(|character| {
            matches!(character, '\t' | '\r' | '\n')
                || (' '..='~').contains(character)
                || u32::from(*character) > 159
        })
        .count();
    (printable as f64 / sample.chars().count() as f64) < 0.85
}

/// Pretty-print a body for the request/response preview.
fn pretty_body_text(body: &[u8]) -> String {
    if body.is_empty() {
        return String::new();
    }
    if let Ok(value) = serde_json::from_slice::<Value>(body) {
        if let Ok(pretty) = serde_json::to_string_pretty(&value) {
            return pretty;
        }
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return format!("<binary body, {} bytes>", body.len());
    };
    if looks_binary(text) {
        return format!("<binary body, {} bytes>", body.len());
    }
    text.to_owned()
}

/// Re-parse a captured raw HTTP message into editable preview text.
///
/// The header block is shown as received; the body is dechunked,
/// decompressed and pretty-printed when it is JSON.
#[must_use]
pub fn format_raw_http(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let (header_bytes, body_bytes) = split_message(raw);
    let header = String::from_utf8_lossy(header_bytes).into_owned();
    let mut body = body_bytes.to_vec();

    if header_value(&header, "transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        if let Some(decoded) = dechunk(&body) {
            body = decoded;
        }
    }
    if let Some(encoding) =
        header_value(&header, "content-encoding").and_then(Encoding::from_content_encoding)
    {
        if let Ok(decoded) = encoding.decode(&body) {
            body = decoded;
        }
    }
    let text = pretty_body_text(&body);
    if text.is_empty() {
        header.trim_end().to_owned()
    } else {
        format!("{}\n\n{}", header.trim_end(), text)
    }
}

fn split_message(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(index) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
        return (&raw[..index + 4], &raw[index + 4..]);
    }
    if let Some(index) = raw.windows(2).position(|window| window == b"\n\n") {
        return (&raw[..index + 2], &raw[index + 2..]);
    }
    (raw, &[])
}

/// Turn hand-edited preview text back into self-consistent HTTP wire bytes.
///
/// Header lines are rejoined with `\r\n`; `Content-Length`,
/// `Transfer-Encoding` and `Content-Encoding` are dropped and a correct
/// `content-length` is recomputed for the edited (uncompressed) body.
#[must_use]
pub fn rebuild_edited_message(text: &str) -> Vec<u8> {
    let (header_block, body_text) = match text.split_once("\n\n") {
        Some((header, body)) => (header, body),
        None => (text, ""),
    };
    let mut lines = header_block.lines();
    let first_line = lines.next().unwrap_or_default().trim_end_matches('\r');
    let mut output: Vec<u8> = Vec::new();
    output.extend_from_slice(first_line.as_bytes());

    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if matches!(
            key.trim().to_ascii_lowercase().as_str(),
            "content-length" | "transfer-encoding" | "content-encoding"
        ) {
            continue;
        }
        output.extend_from_slice(b"\r\n");
        output.extend_from_slice(format!("{}: {}", key.trim(), value.trim()).as_bytes());
    }
    output.extend_from_slice(b"\r\ncontent-length: ");
    output.extend_from_slice(body_text.len().to_string().as_bytes());
    output.extend_from_slice(b"\r\n\r\n");
    output.extend_from_slice(body_text.as_bytes());
    output
}

/// A message held open awaiting a forward/drop decision.
#[derive(Debug)]
pub struct PendingIntercept {
    /// Row this belongs to.
    pub entry_id: i64,
    /// Held stage.
    pub stage: Stage,
    data: Mutex<Vec<u8>>,
    action: Mutex<Option<PendingAction>>,
    notify: Notify,
}

impl PendingIntercept {
    /// Current (possibly already edited) wire bytes.
    #[must_use]
    pub fn data(&self) -> Vec<u8> {
        self.data
            .lock()
            .map(|data| data.clone())
            .unwrap_or_default()
    }
}

/// Session gate that decides which traffic pauses for editing.
#[derive(Debug, Default)]
pub struct InterceptGate {
    match_text: Mutex<String>,
    pending: Mutex<HashMap<(i64, Stage), Arc<PendingIntercept>>>,
}

impl InterceptGate {
    /// Set the host/path substring that arms interception (empty disarms it).
    pub fn set_match(&self, text: &str) {
        if let Ok(mut match_text) = self.match_text.lock() {
            *match_text = text.trim().to_ascii_lowercase();
        }
    }

    /// Current interception filter.
    #[must_use]
    pub fn match_text(&self) -> String {
        self.match_text
            .lock()
            .map(|text| text.clone())
            .unwrap_or_default()
    }

    /// Whether this host/path pauses for a decision.
    #[must_use]
    pub fn matches(&self, host: &str, path: &str) -> bool {
        let text = self.match_text();
        if text.is_empty() {
            return false;
        }
        host.to_ascii_lowercase().contains(&text) || path.to_ascii_lowercase().contains(&text)
    }

    /// Hold a request or response open.
    #[must_use]
    pub fn create_pending(
        &self,
        entry_id: i64,
        stage: Stage,
        data: Vec<u8>,
    ) -> Arc<PendingIntercept> {
        let pending = Arc::new(PendingIntercept {
            entry_id,
            stage,
            data: Mutex::new(data),
            action: Mutex::new(None),
            notify: Notify::new(),
        });
        if let Ok(mut map) = self.pending.lock() {
            map.insert((entry_id, stage), Arc::clone(&pending));
        }
        pending
    }

    /// Drop a held message from the gate (after a decision or disconnect).
    pub fn resolve(&self, entry_id: i64, stage: Stage) {
        if let Ok(mut map) = self.pending.lock() {
            map.remove(&(entry_id, stage));
        }
    }

    /// Current editable bytes for a held message.
    #[must_use]
    pub fn get_pending_data(&self, entry_id: i64, stage: Stage) -> Option<Vec<u8>> {
        self.pending
            .lock()
            .ok()
            .and_then(|map| map.get(&(entry_id, stage)).cloned())
            .map(|pending| pending.data())
    }

    /// Held `(entry_id, stage)` pairs.
    #[must_use]
    pub fn pending_keys(&self) -> Vec<(i64, Stage)> {
        self.pending
            .lock()
            .map(|map| {
                let mut keys: Vec<(i64, Stage)> = map.keys().copied().collect();
                keys.sort_by_key(|(id, stage)| (*id, stage.as_str()));
                keys
            })
            .unwrap_or_default()
    }

    /// Decide a held message.
    ///
    /// `edited_text` is the hand-edited preview; `None` forwards/drops the
    /// bytes already held. Returns `false` when the message is no longer held.
    pub fn submit(
        &self,
        entry_id: i64,
        stage: Stage,
        action: PendingAction,
        edited_text: Option<&str>,
    ) -> bool {
        let pending = {
            let Ok(map) = self.pending.lock() else {
                return false;
            };
            map.get(&(entry_id, stage)).cloned()
        };
        let Some(pending) = pending else {
            return false;
        };
        if let Some(text) = edited_text {
            if let Ok(mut data) = pending.data.lock() {
                *data = rebuild_edited_message(text);
            }
        }
        if let Ok(mut slot) = pending.action.lock() {
            *slot = Some(action);
        }
        pending.notify.notify_one();
        true
    }

    /// Wait for the forward/drop decision and return the final bytes.
    pub async fn wait_decision(&self, pending: &PendingIntercept) -> (PendingAction, Vec<u8>) {
        loop {
            if let Ok(action) = pending.action.lock() {
                if let Some(action) = *action {
                    return (action, pending.data());
                }
            }
            pending.notify.notified().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_records_ids_and_enforces_the_cap() {
        let mut log = TrafficLog::new(3);
        assert_eq!(log.record("a", 443, "GET", "/1", false), 0);
        assert_eq!(log.record("b", 443, "GET", "/2", true), 1);
        log.record("c", 443, "GET", "/3", true);
        log.record("d", 443, "GET", "/4", true);
        assert_eq!(log.len(), 3);
        assert!(log.get(0).is_none(), "oldest row evicted");
        assert_eq!(log.get(3).map(|entry| entry.host.as_str()), Some("d"));
        assert_eq!(log.record("e", 443, "GET", "/5", true), 4);
        log.clear();
        assert!(log.is_empty());
    }

    #[test]
    fn rows_search_status_and_size_labels() {
        let mut log = TrafficLog::default();
        let id = log.record(
            "assetdelivery.roblox.com",
            443,
            "GET",
            "/v1/asset?id=1",
            true,
        );
        log.update(id, |entry| {
            entry.status = Some(200);
            entry.size = 2048;
            entry.ms = Some(42);
        });
        assert_eq!(log.search("ASSETDELIVERY"), vec![id]);
        assert_eq!(log.search("200"), vec![id]);
        assert!(log.search("missing").is_empty());
        let entry = log.get(id).unwrap();
        assert_eq!(entry.status_label(), "200");
        assert_eq!(format_size(entry.size), "2.0 KB");
        assert_eq!(format_size(0), "0 B");

        let tunnel = log.record("example.com", 443, "CONNECT", "example.com:443", false);
        assert_eq!(log.get(tunnel).unwrap().status_label(), "TUNNEL");
    }

    #[test]
    fn previews_are_capped_per_direction() {
        let mut log = TrafficLog::default();
        let id = log.record("h", 443, "GET", "/", true);
        let big = vec![b'x'; PREVIEW_CAPTURE_CAP + 10];
        assert!(log.capture_request(id, b"GET / HTTP/1.1\r\n\r\n", &big));
        assert_eq!(
            log.get(id).unwrap().request_raw.as_ref().unwrap().len(),
            PREVIEW_CAPTURE_CAP
        );
        assert!(log.capture_response(id, &big));
        assert_eq!(
            log.get(id).unwrap().response_raw.as_ref().unwrap().len(),
            PREVIEW_CAPTURE_CAP
        );
    }

    #[test]
    fn preview_formats_json_and_decompressed_bodies() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}";
        let preview = format_raw_http(raw);
        assert!(preview.contains("HTTP/1.1 200 OK"));
        assert!(preview.contains("\"a\": 1"));

        let body = b"{\"status\":\"ok\"}";
        let encoded = Encoding::Gzip.encode(body).unwrap();
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
        raw.extend_from_slice(&encoded);
        let preview = format_raw_http(&raw);
        assert!(preview.contains("\"status\": \"ok\""));

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n3\r\n123\r\n0\r\n\r\n";
        assert!(format_raw_http(chunked).contains("test123"));
    }

    #[test]
    fn edited_messages_are_rebuilt_with_a_fresh_content_length() {
        let rebuilt = rebuild_edited_message(
            "POST /x HTTP/1.1\nHost: example.com\nContent-Length: 99\nTransfer-Encoding: chunked\n\nhello",
        );
        let text = String::from_utf8(rebuilt).unwrap();
        assert!(text.starts_with("POST /x HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(!text.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(text.contains("content-length: 5\r\n\r\nhello"));
    }

    #[test]
    fn preserved_rows_round_trip_with_negative_ids() {
        let mut log = TrafficLog::default();
        let id = log.record("h", 443, "GET", "/x", true);
        log.capture_request(id, b"GET /x HTTP/1.1\r\n\r\n", b"");
        log.capture_response(id, b"HTTP/1.1 200 OK\r\n\r\nok");
        log.update(id, |entry| {
            entry.status = Some(200);
            entry.dropped_response = true;
        });

        let value = log.to_preserved_value();
        let loaded = TrafficLog::from_preserved_value(&value);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, -1);
        assert_eq!(loaded[0].host, "h");
        assert_eq!(loaded[0].status, Some(200));
        assert!(loaded[0].dropped_response);
        assert_eq!(
            loaded[0].request_raw.as_deref(),
            Some(&b"GET /x HTTP/1.1\r\n\r\n"[..])
        );
        assert!(loaded[0].pending_stage.is_none());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy_traffic.json");
        log.save_preserved(&path).unwrap();
        assert_eq!(TrafficLog::load_preserved(&path).len(), 1);
        assert!(TrafficLog::load_preserved(&dir.path().join("missing.json")).is_empty());
    }

    #[tokio::test]
    async fn held_messages_wait_for_forward_or_drop() {
        let gate = InterceptGate::default();
        gate.set_match("assetdelivery");
        assert!(gate.matches("assetdelivery.roblox.com", "/v1/asset?id=1"));
        assert!(!gate.matches("apis.roblox.com", "/v1/thumbnails"));

        let pending = gate.create_pending(7, Stage::Request, b"GET / HTTP/1.1\r\n\r\n".to_vec());
        assert_eq!(gate.pending_keys(), vec![(7, Stage::Request)]);
        assert_eq!(
            gate.get_pending_data(7, Stage::Request).as_deref(),
            Some(&b"GET / HTTP/1.1\r\n\r\n"[..])
        );

        assert!(gate.submit(
            7,
            Stage::Request,
            PendingAction::Forward,
            Some("GET /new HTTP/1.1\n\n")
        ));
        let (action, data) = gate.wait_decision(&pending).await;
        assert_eq!(action, PendingAction::Forward);
        let text = String::from_utf8(data).unwrap();
        assert!(text.starts_with("GET /new HTTP/1.1\r\ncontent-length: 0\r\n\r\n"));
        gate.resolve(7, Stage::Request);
        assert!(gate.pending_keys().is_empty());
        assert!(!gate.submit(7, Stage::Request, PendingAction::Drop, None));
    }

    #[tokio::test]
    async fn drop_keeps_the_held_bytes() {
        let gate = InterceptGate::default();
        let pending =
            gate.create_pending(1, Stage::Response, b"HTTP/1.1 200 OK\r\n\r\nbody".to_vec());
        assert!(gate.submit(1, Stage::Response, PendingAction::Drop, None));
        let (action, data) = gate.wait_decision(&pending).await;
        assert_eq!(action, PendingAction::Drop);
        assert_eq!(data, b"HTTP/1.1 200 OK\r\n\r\nbody".to_vec());
    }
}
