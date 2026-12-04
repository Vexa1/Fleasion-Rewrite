//! JSON storage primitives, ported from `config/manager.py` and
//! `utils/json_types.py`.
//!
//! Files are written the same way Python writes them: a temporary file in the
//! destination directory, flushed to disk, then renamed over the target. JSON is
//! pretty-printed with two spaces and no trailing newline, so a settings file
//! rewritten by the port keeps the layout existing tools expect.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

/// A JSON object with insertion order preserved.
pub type JsonObject = Map<String, Value>;

/// Failures that can happen while reading or writing Fleasion's JSON files.
#[derive(Debug)]
pub enum StorageError {
    /// The file could not be read, written or renamed.
    Io(io::Error),
    /// The bytes are not valid JSON after every supported encoding was tried.
    Json(serde_json::Error),
    /// The text could not be decoded with any supported legacy encoding.
    Encoding(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "I/O error: {error}"),
            Self::Json(error) => write!(formatter, "invalid JSON: {error}"),
            Self::Encoding(message) => write!(formatter, "unreadable text: {message}"),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            Self::Encoding(_) => None,
        }
    }
}

impl From<io::Error> for StorageError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for StorageError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

/// Result of decoding a file, with whether a legacy encoding had to be used.
#[derive(Debug)]
pub struct DecodedJson {
    /// Parsed JSON value.
    pub value: Value,
    /// True when the file was not plain UTF-8 and was re-encoded in memory.
    pub recovered: bool,
}

/// Encodings tried after strict UTF-8, in the order Python uses.
const FALLBACK_ENCODINGS: [&str; 8] = [
    "utf-8-sig",
    "utf-16",
    "utf-16-le",
    "utf-16-be",
    "utf-32",
    "utf-32-le",
    "utf-32-be",
    "cp1252",
];

/// Decode JSON bytes, recovering legacy non-UTF-8 files when possible.
pub fn decode_json_bytes(raw: &[u8]) -> Result<DecodedJson, StorageError> {
    let strict_error = match serde_json::from_slice::<Value>(raw) {
        Ok(value) => {
            return Ok(DecodedJson {
                value,
                recovered: false,
            })
        }
        Err(error) => StorageError::Json(error),
    };

    for encoding in FALLBACK_ENCODINGS {
        let Some(text) = decode_text(raw, encoding) else {
            continue;
        };
        match serde_json::from_str::<Value>(&text) {
            Ok(value) => {
                return Ok(DecodedJson {
                    value,
                    recovered: true,
                })
            }
            Err(_) => continue,
        }
    }

    Err(strict_error)
}

fn decode_text(raw: &[u8], encoding: &str) -> Option<String> {
    match encoding {
        "utf-8-sig" => {
            let body = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
            std::str::from_utf8(body).ok().map(ToOwned::to_owned)
        }
        "utf-16" => {
            if let Some(body) = raw.strip_prefix(&[0xFF, 0xFE]) {
                decode_utf16(body, true)
            } else if let Some(body) = raw.strip_prefix(&[0xFE, 0xFF]) {
                decode_utf16(body, false)
            } else {
                None
            }
        }
        "utf-16-le" => decode_utf16(raw, true),
        "utf-16-be" => decode_utf16(raw, false),
        "utf-32" => {
            if let Some(body) = raw.strip_prefix(&[0xFF, 0xFE, 0x00, 0x00]) {
                decode_utf32(body, true)
            } else if let Some(body) = raw.strip_prefix(&[0x00, 0x00, 0xFE, 0xFF]) {
                decode_utf32(body, false)
            } else {
                None
            }
        }
        "utf-32-le" => decode_utf32(raw, true),
        "utf-32-be" => decode_utf32(raw, false),
        "cp1252" => {
            let (text, _, had_errors) = encoding_rs::WINDOWS_1252.decode(raw);
            if had_errors {
                None
            } else {
                Some(text.into_owned())
            }
        }
        _ => None,
    }
}

fn decode_utf16(raw: &[u8], little_endian: bool) -> Option<String> {
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16(&units).ok()
}

fn decode_utf32(raw: &[u8], little_endian: bool) -> Option<String> {
    if !raw.len().is_multiple_of(4) {
        return None;
    }
    let mut text = String::with_capacity(raw.len() / 2);
    for chunk in raw.as_chunks::<4>().0 {
        let code = if little_endian {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        };
        text.push(char::from_u32(code)?);
    }
    Some(text)
}

/// Read a JSON file, normalising legacy encodings back to UTF-8 on disk.
pub fn read_json_file(path: &Path) -> Result<Value, StorageError> {
    let raw = fs::read(path)?;
    let decoded = decode_json_bytes(&raw)?;
    if decoded.recovered {
        let _ = clear_read_only(path);
        let _ = write_json(path, &decoded.value);
    }
    Ok(decoded.value)
}

/// Write JSON atomically with two-space indentation, replacing the target.
pub fn write_json(path: &Path, value: &Value) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let bytes = serde_json::to_vec_pretty(value)?;
    let temporary = temporary_path(path);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&bytes)?;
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

/// Clear a read-only mode bit so an existing file can be replaced.
pub fn clear_read_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if !path.exists() {
        return Ok(());
    }
    let metadata = fs::metadata(path)?;
    let mut permissions = metadata.permissions();
    let mode = permissions.mode();
    if mode & 0o200 == 0 {
        permissions.set_mode(mode | 0o200);
        fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

/// Copy an unreadable file aside so no user data is lost.
pub fn backup_invalid_file(path: &Path) -> io::Result<PathBuf> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let name = path
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "settings.json".to_owned());
    let backup = path.with_file_name(format!("{name}.invalid-{stamp}.bak"));
    fs::copy(path, &backup)?;
    Ok(backup)
}

/// Heuristic check for a text encoding whose NUL placement looks like UTF-16/32.
#[must_use]
pub fn looks_like_utf16_or_utf32(raw: &[u8]) -> bool {
    let sample = &raw[..raw.len().min(8192)];
    if sample.is_empty() || !sample.contains(&0) {
        return false;
    }
    if sample.starts_with(&[0xFF, 0xFE])
        || sample.starts_with(&[0xFE, 0xFF])
        || sample.starts_with(&[0xFF, 0xFE, 0x00, 0x00])
        || sample.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return true;
    }

    let nul_positions: Vec<usize> = sample
        .iter()
        .enumerate()
        .filter_map(|(index, value)| (*value == 0).then_some(index))
        .collect();
    if nul_positions.len() < 2.max(sample.len() / 8) {
        return false;
    }
    let even = nul_positions.iter().filter(|index| *index % 2 == 0).count();
    let odd = nul_positions.len() - even;
    let dominant = even.max(odd) as f64;
    dominant >= nul_positions.len() as f64 * 0.8
}

/// Conservative binary detection, used to tell binary files from broken JSON.
#[must_use]
pub fn is_probably_binary(raw: &[u8]) -> bool {
    if raw.is_empty() || looks_like_utf16_or_utf32(raw) {
        return false;
    }

    let sample = &raw[..raw.len().min(8192)];
    if sample.contains(&0) {
        return true;
    }
    if std::str::from_utf8(sample).is_ok() {
        return false;
    }

    const CONTROL_BYTE_LIMIT: u8 = 0x20;
    const DELETE_BYTE: u8 = 0x7F;
    const TEXT_CONTROL_BYTES: [u8; 4] = [0x09, 0x0A, 0x0C, 0x0D];
    let text = String::from_utf8_lossy(sample);
    let mut control_count = 0usize;
    let mut replacement_count = 0usize;
    for unit in text.chars() {
        if unit == '\u{FFFD}' {
            replacement_count += 1;
            continue;
        }
        let byte = u8::try_from(u32::from(unit)).unwrap_or(0x20);
        if (byte < CONTROL_BYTE_LIMIT && !TEXT_CONTROL_BYTES.contains(&byte)) || byte == DELETE_BYTE
        {
            control_count += 1;
        }
    }
    let units = text.chars().count().max(1);
    let controls = control_count as f64 / units as f64;
    let replacements = replacement_count as f64 / units as f64;
    controls > 0.1 || replacements > 0.3
}

/// Copy a JSON value into a mutable object, if it is one.
#[must_use]
pub fn as_object(value: &Value) -> Option<&JsonObject> {
    value.as_object()
}

/// Clone a JSON value into an object, if it is one.
#[must_use]
pub fn to_object(value: &Value) -> Option<JsonObject> {
    value.as_object().cloned()
}

// Value coercion ported from `config/values.py`.

/// Boolean setting, falling back when the stored value has another type.
#[must_use]
pub fn bool_value(value: Option<&Value>, default: bool) -> bool {
    value.and_then(Value::as_bool).unwrap_or(default)
}

/// Integer setting, ignoring booleans and floats.
#[must_use]
pub fn int_value(value: Option<&Value>, default: i64) -> i64 {
    value
        .and_then(|value| {
            if value.is_boolean() {
                None
            } else {
                value.as_i64()
            }
        })
        .unwrap_or(default)
}

/// String setting, falling back when the stored value is not a string.
#[must_use]
pub fn str_value<'a>(value: Option<&'a Value>, default: &'a str) -> &'a str {
    value.and_then(Value::as_str).unwrap_or(default)
}

/// List of strings, dropping non-string items.
#[must_use]
pub fn string_list(value: Option<&Value>, default: &[&str]) -> Vec<String> {
    match value.and_then(Value::as_array) {
        Some(items) => items
            .iter()
            .filter_map(|item| item.as_str().map(ToOwned::to_owned))
            .collect(),
        None => default.iter().map(|item| (*item).to_owned()).collect(),
    }
}

/// Parse an integer the way Python's `int()`-based helper does.
#[must_use]
pub fn parse_int(value: Option<&Value>, default: i64) -> i64 {
    let Some(value) = value else {
        return default;
    };
    if value.is_boolean() {
        return default;
    }
    if let Some(number) = value.as_i64() {
        return number;
    }
    if let Some(number) = value.as_f64() {
        return number as i64;
    }
    value
        .as_str()
        .and_then(|text| text.trim().parse::<i64>().ok())
        .unwrap_or(default)
}

/// FastFlag string form: `True`/`False` for booleans, plain text for numbers.
#[must_use]
pub fn flag_string(value: &Value) -> Option<String> {
    match value {
        Value::Bool(flag) => Some(if *flag { "True" } else { "False" }.to_owned()),
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// A throwaway directory for tests, removed on drop.
#[cfg(test)]
pub(crate) mod tempdir {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    pub(crate) struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        pub(crate) fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fleasion-{label}-{}-{nanos}-{unique}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        backup_invalid_file, decode_json_bytes, is_probably_binary, read_json_file,
        tempdir::TempDir, write_json,
    };

    #[test]
    fn wrong_json_is_an_error_not_a_panic() {
        assert!(decode_json_bytes(b"{ not json").is_err());
        assert!(decode_json_bytes(&[]).is_err());
    }

    #[test]
    fn utf16_config_is_recovered_and_rewritten_as_utf8() {
        let dir = TempDir::new("utf16");
        let path = dir.path().join("Config.json");
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "{\"replacement_rules\": []}".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&path, &bytes).expect("write fixture");

        let value = read_json_file(&path).expect("recover utf16");
        assert!(value.get("replacement_rules").is_some());

        let rewritten = std::fs::read(&path).expect("reread");
        assert_eq!(rewritten.first(), Some(&b'{'));
        assert!(!decode_json_bytes(&rewritten).expect("utf8 now").recovered);
    }

    #[test]
    fn atomic_write_uses_two_space_indent_without_trailing_newline() {
        let dir = TempDir::new("write");
        let path = dir.path().join("settings.json");
        let value = serde_json::json!({"outer": {"inner": 1}, "list": [1, 2]});
        write_json(&path, &value).expect("write");

        let text = std::fs::read_to_string(&path).expect("read");
        assert_eq!(
            text,
            "{\n  \"outer\": {\n    \"inner\": 1\n  },\n  \"list\": [\n    1,\n    2\n  ]\n}"
        );
        assert!(!text.ends_with('\n'));
    }

    #[test]
    fn binary_detection_distinguishes_bytes_from_broken_text() {
        assert!(is_probably_binary(&[0x89, b'P', b'N', b'G', 0x00, 0x1A]));
        assert!(!is_probably_binary(b"{ broken but text"));
        assert!(!is_probably_binary("Ünïcødé config".as_bytes()));
    }

    #[test]
    fn invalid_file_backup_keeps_the_original_bytes() {
        let dir = TempDir::new("backup");
        let path = dir.path().join("settings.json");
        std::fs::write(&path, b"not json at all").expect("seed");
        let backup = backup_invalid_file(&path).expect("backup");
        assert_eq!(
            std::fs::read(&backup).expect("read backup"),
            b"not json at all"
        );
        assert!(path.exists());
        assert!(backup
            .file_name()
            .expect("name")
            .to_string_lossy()
            .contains(".invalid-"));
    }
}
