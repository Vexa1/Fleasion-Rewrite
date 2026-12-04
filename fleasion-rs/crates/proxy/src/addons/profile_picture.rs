//! Profile-picture spoofing for Roblox avatar thumbnails.
//!
//! Ports `proxy/addons/profile_picture_spoofer.py`. Player avatar pictures come
//! from `thumbnails.roblox.com` responses shaped like
//! `{"targetId": 123, "state": "Completed", "imageUrl": "https://…"}`. This
//! addon rewrites `imageUrl`/`state` for configured player ids.
//!
//! Entries point at a remote URL or a local file. Roblox no longer trusts
//! custom certificates, so a local file cannot be served from a separate HTTPS
//! server. Instead the file is registered under a proxy-owned CDN route
//! (`https://fts.rbxcdn.com/__fleasion__/pfp/<token>.<ext>`); the proxy answers
//! that request from disk via [`ProfilePictureSpoofer::lookup_local_image`].
//!
//! Registrations are bounded (1024 routes) and only evict routes that have had
//! a 120 s grace period to be fetched, matching Python's `_routes` map.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use url::Url;

/// Host that serves avatar thumbnail metadata.
pub const THUMBNAILS_HOST: &str = "thumbnails.roblox.com";

/// Target value meaning "the logged-in account".
pub const SELF_TARGET: &str = "__self__";

/// Aliases accepted for [`SELF_TARGET`].
pub const SELF_ALIASES: [&str; 3] = [SELF_TARGET, "me", "self"];

/// Thumbnail batch endpoint fragment.
pub const BATCH_PATH_FRAGMENT: &str = "/v1/batch";

/// Endpoints whose entries are all avatar pictures for `targetId`.
pub const AVATAR_PATH_FRAGMENTS: [&str; 2] = ["/v1/users/avatar-headshot", "/v1/users/avatar-bust"];

/// CDN host used for proxy-owned local pictures.
pub const PFP_ROUTE_HOST: &str = "fts.rbxcdn.com";

/// Path prefix used for proxy-owned local pictures.
pub const PFP_ROUTE_PREFIX: &str = "/__fleasion__/pfp/";

/// Maximum number of live local-picture routes.
pub const PFP_ROUTE_LIMIT: usize = 1024;

/// Minimum age before an unused route may be evicted.
pub const PFP_ROUTE_GRACE: Duration = Duration::from_secs(120);

/// Largest local picture accepted.
pub const PFP_MAX_IMAGE_BYTES: u64 = 10 * 1024 * 1024;

/// Image extensions accepted for local pictures.
pub const PFP_IMAGE_EXTENSIONS: [&str; 5] = [".png", ".jpg", ".jpeg", ".gif", ".webp"];

/// One configured profile-picture entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfpEntry {
    /// Whether this entry is applied.
    pub enabled: bool,
    /// A user id or [`SELF_TARGET`].
    pub target: String,
    /// An http(s) URL or a local path.
    pub image_url: String,
}

impl PfpEntry {
    /// Serialise in the settings key order.
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "target": self.target,
            "image_url": self.image_url,
        })
    }
}

/// Failure while registering a local picture.
#[derive(Debug)]
pub enum PfpError {
    /// The file is not a regular file, has an unsupported extension or is too
    /// large.
    Unsupported,
    /// The route table is full and all routes are still inside their grace
    /// period.
    Capacity,
    /// The file could not be inspected.
    Io(std::io::Error),
}

impl fmt::Display for PfpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => formatter
                .write_str("Profile picture must be a supported image file no larger than 10 MiB"),
            Self::Capacity => {
                formatter.write_str("Profile picture CDN route capacity is temporarily full")
            }
            Self::Io(error) => write!(formatter, "cannot read profile picture: {error}"),
        }
    }
}

impl std::error::Error for PfpError {}

impl From<std::io::Error> for PfpError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Whether an image string is an http(s) URL rather than a local path.
#[must_use]
pub fn is_remote_image_url(value: &str) -> bool {
    value.to_ascii_lowercase().starts_with("http://")
        || value.to_ascii_lowercase().starts_with("https://")
}

/// Normalise a target: `__self__` for "me" aliases, digits for a user id, else
/// an empty string.
#[must_use]
pub fn normalize_target(raw: &str) -> String {
    let text = raw.trim();
    if SELF_ALIASES
        .iter()
        .any(|alias| text.eq_ignore_ascii_case(alias))
    {
        return SELF_TARGET.to_owned();
    }
    if !text.is_empty() && text.chars().all(|character| character.is_ascii_digit()) {
        text.to_owned()
    } else {
        String::new()
    }
}

/// Validate a stored/imported entry list.
#[must_use]
pub fn normalize_entries(raw: Option<&Value>) -> Vec<PfpEntry> {
    let Some(items) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for item in items {
        let Some(object) = item.as_object() else {
            continue;
        };
        let target = normalize_target(&value_text(object.get("target")));
        let image_url = value_text(object.get("image_url"));
        let image_url = image_url.trim();
        if target.is_empty() || image_url.is_empty() {
            continue;
        }
        entries.push(PfpEntry {
            enabled: object
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            target,
            image_url: image_url.to_owned(),
        });
    }
    entries
}

fn value_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

/// Undo the common ways a pasted local path arrives unusable.
///
/// Removes matching surrounding quotes (Windows Explorer's "Copy as path"), a
/// `file://` prefix and incidental whitespace, and strips the leading slash
/// before a Windows drive letter.
#[must_use]
pub fn clean_local_path(raw: &str) -> String {
    let mut cleaned = raw.trim().to_owned();
    if cleaned.len() >= 2 {
        let quoted = (cleaned.starts_with('"') && cleaned.ends_with('"'))
            || (cleaned.starts_with('\'') && cleaned.ends_with('\''));
        if quoted {
            cleaned = cleaned[1..cleaned.len() - 1].trim().to_owned();
        }
    }
    if cleaned.to_ascii_lowercase().starts_with("file://") {
        if let Ok(url) = Url::parse(&cleaned) {
            cleaned = percent_decode(url.path());
        }
        let bytes = cleaned.as_bytes();
        if bytes.len() >= 3 && bytes[0] == b'/' && bytes[2] == b':' {
            cleaned = cleaned[1..].to_owned();
        }
    }
    cleaned
}

/// Percent-decode a URL path the way Python's `unquote` does.
fn percent_decode(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = &bytes[index + 1..index + 3];
            if let Ok(text) = std::str::from_utf8(hex) {
                if let Ok(value) = u8::from_str_radix(text, 16) {
                    output.push(value);
                    index += 3;
                    continue;
                }
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

/// Whether `host`/`path` is a proxy-owned local picture URL.
#[must_use]
pub fn is_pfp_route(host: &str, path: &str) -> bool {
    host.eq_ignore_ascii_case(PFP_ROUTE_HOST)
        && path
            .split_once('?')
            .map_or(path, |(base, _)| base)
            .starts_with(PFP_ROUTE_PREFIX)
}

/// Bounded registry of local pictures exposed as CDN routes.
#[derive(Debug)]
pub struct LocalImageRoutes {
    routes: HashMap<String, (PathBuf, Instant)>,
    order: VecDeque<String>,
    limit: usize,
    grace: Duration,
}

impl Default for LocalImageRoutes {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalImageRoutes {
    /// Registry with Python's 1024-route/120 s limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(PFP_ROUTE_LIMIT, PFP_ROUTE_GRACE)
    }

    /// Registry with explicit limits (tests use short grace periods).
    #[must_use]
    pub fn with_limits(limit: usize, grace: Duration) -> Self {
        Self {
            routes: HashMap::new(),
            order: VecDeque::new(),
            limit: limit.max(1),
            grace,
        }
    }

    /// Number of live routes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Whether no routes are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Expose `path` under a proxy-owned CDN URL and return that URL.
    ///
    /// The file's mtime is part of the token, so editing it yields a new URL
    /// and the client cannot keep showing a stale cached copy.
    pub fn register(&mut self, path: &Path) -> Result<String, PfpError> {
        let resolved = std::fs::canonicalize(path).map_err(PfpError::Io)?;
        let metadata = std::fs::metadata(&resolved).map_err(PfpError::Io)?;
        let suffix = resolved
            .extension()
            .and_then(|extension| extension.to_str())
            .map(|extension| format!(".{}", extension.to_ascii_lowercase()))
            .unwrap_or_default();
        if !metadata.is_file()
            || metadata.len() > PFP_MAX_IMAGE_BYTES
            || !PFP_IMAGE_EXTENSIONS.contains(&suffix.as_str())
        {
            return Err(PfpError::Unsupported);
        }
        let mtime = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |elapsed| elapsed.as_nanos());
        let token = {
            let mut hasher = Sha256::new();
            hasher.update(format!("{}|{mtime}", resolved.display()).as_bytes());
            hasher.finalize()
        };
        let token = hex_prefix(&token, 16);
        let route = format!("{PFP_ROUTE_PREFIX}{token}{suffix}");

        let now = Instant::now();
        if !self.routes.contains_key(&route) {
            while self.routes.len() >= self.limit {
                let Some(oldest) = self.order.front().cloned() else {
                    break;
                };
                let touched = self
                    .routes
                    .get(&oldest)
                    .map_or(now, |(_, touched)| *touched);
                if now.saturating_duration_since(touched) < self.grace {
                    return Err(PfpError::Capacity);
                }
                self.routes.remove(&oldest);
                self.order.pop_front();
            }
        } else {
            self.order.retain(|existing| existing != &route);
        }
        self.routes.insert(route.clone(), (resolved, now));
        self.order.push_back(route.clone());
        Ok(format!("https://{PFP_ROUTE_HOST}{route}"))
    }

    /// Resolve a proxy-owned URL back to its file on disk.
    #[must_use]
    pub fn lookup(&mut self, host: &str, path: &str) -> Option<PathBuf> {
        if !is_pfp_route(host, path) {
            return None;
        }
        let route = path.split_once('?').map_or(path, |(base, _)| base);
        let now = Instant::now();
        let file = {
            let (file, touched) = self.routes.get_mut(route)?;
            *touched = now;
            file.clone()
        };
        self.order.retain(|existing| existing != route);
        self.order.push_back(route.to_owned());
        let metadata = std::fs::metadata(&file).ok()?;
        (metadata.len() <= PFP_MAX_IMAGE_BYTES).then_some(file)
    }

    /// Forget every route (`clear_local_images`).
    pub fn clear(&mut self) {
        self.routes.clear();
        self.order.clear();
    }
}

fn hex_prefix(bytes: &[u8], characters: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(characters);
    for byte in bytes {
        if output.len() >= characters {
            break;
        }
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        if output.len() >= characters {
            break;
        }
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

/// Thumbnail response rewriter.
#[derive(Debug)]
pub struct ProfilePictureSpoofer {
    entries: Vec<PfpEntry>,
    current_user_id: Option<String>,
    routes: LocalImageRoutes,
}

impl Default for ProfilePictureSpoofer {
    fn default() -> Self {
        Self::new()
    }
}

impl ProfilePictureSpoofer {
    /// Empty spoofer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            current_user_id: None,
            routes: LocalImageRoutes::new(),
        }
    }

    /// Spoofer loaded from stored entries (the `profile_picture_entries`
    /// setting).
    #[must_use]
    pub fn from_config(value: Option<&Value>) -> Self {
        Self {
            entries: normalize_entries(value),
            current_user_id: None,
            routes: LocalImageRoutes::new(),
        }
    }

    /// Replace the configured entries (GUI snapshot).
    pub fn set_entries(&mut self, entries: Vec<PfpEntry>) {
        self.entries = entries;
    }

    /// Current entries.
    #[must_use]
    pub fn entries(&self) -> &[PfpEntry] {
        &self.entries
    }

    /// Whether any entry is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.entries.iter().any(|entry| entry.enabled)
    }

    /// Selected Account Manager identity.
    #[must_use]
    pub fn current_user_id(&self) -> Option<&str> {
        self.current_user_id.as_deref()
    }

    /// Set the selected Account Manager identity.
    pub fn set_current_user(&mut self, user_id: Option<&str>) {
        self.current_user_id = user_id.filter(|value| !value.is_empty()).map(str::to_owned);
    }

    /// Adopt the startup identity only when no explicit selection exists.
    pub fn adopt_initial_account(&mut self, user_id: Option<&str>) {
        if self.current_user_id.is_none() {
            self.set_current_user(user_id);
        }
    }

    /// Drop identity state and every local route (`shutdown`).
    pub fn shutdown(&mut self) {
        self.current_user_id = None;
        self.routes.clear();
    }

    /// Local route registry.
    #[must_use]
    pub fn routes(&self) -> &LocalImageRoutes {
        &self.routes
    }

    /// Register a local picture and return its proxy-owned CDN URL.
    pub fn register_local_image(&mut self, path: &Path) -> Result<String, PfpError> {
        self.routes.register(path)
    }

    /// Resolve a proxy-owned local-picture request to a file.
    #[must_use]
    pub fn lookup_local_image(&mut self, host: &str, path: &str) -> Option<PathBuf> {
        self.routes.lookup(host, path)
    }

    /// Rewrite one thumbnail response body.
    ///
    /// `request_url` and `request_body` are the request that produced `body`;
    /// the `/v1/batch` body is needed to tell avatar thumbnails apart from
    /// asset/place thumbnails. Returns `None` when nothing changed.
    #[must_use]
    pub fn apply_response(
        &mut self,
        request_url: &str,
        request_body: &[u8],
        response_body: &[u8],
    ) -> Option<Vec<u8>> {
        if response_body.is_empty() || !self.is_enabled() {
            return None;
        }
        let url = Url::parse(request_url).ok()?;
        if url.scheme() != "https" || url.host_str() != Some(THUMBNAILS_HOST) {
            return None;
        }
        let path = url.path();
        let batch = path.starts_with(BATCH_PATH_FRAGMENT);
        if !batch
            && !AVATAR_PATH_FRAGMENTS
                .iter()
                .any(|fragment| path.starts_with(fragment))
        {
            return None;
        }
        let value: Value = serde_json::from_slice(response_body).ok()?;
        let mut payload = value.as_object()?.clone();
        if self.rewrite_payload(&mut payload, path, batch, request_body) == 0 {
            return None;
        }
        serde_json::to_vec(&Value::Object(payload)).ok()
    }

    /// Rewrite `payload.data` in place and return the change count.
    fn rewrite_payload(
        &mut self,
        payload: &mut Map<String, Value>,
        _path: &str,
        batch: bool,
        request_body: &[u8],
    ) -> u32 {
        let request_entries = if batch {
            request_entries(request_body)
        } else {
            HashMap::new()
        };
        let Some(Value::Array(data)) = payload.get("data") else {
            return 0;
        };
        let mut requested_ids: Vec<String> = Vec::new();
        for item in data.iter() {
            let Some(entry) = item.as_object() else {
                continue;
            };
            if !is_avatar_entry(entry, batch, &request_entries) {
                continue;
            }
            let target = entry_target(entry, &request_entries);
            if !target.is_empty() && !requested_ids.contains(&target) {
                requested_ids.push(target);
            }
        }
        if requested_ids.is_empty() {
            return 0;
        }
        let replacements = self.resolve_replacements(&requested_ids);
        if replacements.is_empty() {
            return 0;
        }
        let Some(Value::Array(data)) = payload.get_mut("data") else {
            return 0;
        };
        let mut changed = 0;
        for item in data.iter_mut() {
            let Some(entry) = item.as_object_mut() else {
                continue;
            };
            if !is_avatar_entry(entry, batch, &request_entries) {
                continue;
            }
            let target = entry_target(entry, &request_entries);
            let Some(new_url) = replacements.get(&target) else {
                continue;
            };
            entry.insert("imageUrl".to_owned(), Value::String(new_url.clone()));
            entry.insert("state".to_owned(), Value::String("Completed".to_owned()));
            changed += 1;
        }
        changed
    }

    /// Resolve configured entries for the ids present in this response.
    ///
    /// Only requested ids are resolved so importing a large configuration does
    /// not register (and evict) routes the client never asked for.
    fn resolve_replacements(&mut self, requested_ids: &[String]) -> HashMap<String, String> {
        let entries: Vec<PfpEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.enabled)
            .cloned()
            .collect();
        let self_id = if entries.iter().any(|entry| entry.target == SELF_TARGET) {
            self.current_user_id.clone()
        } else {
            None
        };
        let mut replacements = HashMap::new();
        for entry in entries {
            let target = if entry.target == SELF_TARGET {
                self_id.clone().unwrap_or_default()
            } else {
                entry.target.clone()
            };
            if target.is_empty()
                || !requested_ids.contains(&target)
                || replacements.contains_key(&target)
            {
                continue;
            }
            let Some(url) = self.resolve_image_url(&entry.image_url) else {
                continue;
            };
            replacements.insert(target, url);
        }
        replacements
    }

    fn resolve_image_url(&mut self, raw: &str) -> Option<String> {
        if is_remote_image_url(raw) {
            return Some(raw.to_owned());
        }
        let cleaned = clean_local_path(raw);
        let path = PathBuf::from(&cleaned);
        if !path.is_file() {
            return None;
        }
        self.register_local_image(&path).ok()
    }
}

fn request_entries(body: &[u8]) -> HashMap<String, (String, String)> {
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(body) else {
        return HashMap::new();
    };
    let mut entries = HashMap::new();
    for item in items {
        let Some(object) = item.as_object() else {
            continue;
        };
        entries.insert(
            value_text(object.get("requestId")),
            (
                value_text(object.get("type")),
                value_text(object.get("targetId")),
            ),
        );
    }
    entries
}

fn is_avatar_type(text: &str) -> bool {
    let normalized = text.to_ascii_lowercase().replace(['-', '_'], "");
    normalized.contains("headshot") || normalized.contains("bust")
}

fn is_avatar_entry(
    entry: &Map<String, Value>,
    batch: bool,
    request_entries: &HashMap<String, (String, String)>,
) -> bool {
    if !batch {
        return true;
    }
    let request_id = value_text(entry.get("requestId"));
    if let Some((thumbnail_type, _)) = request_entries.get(&request_id) {
        if !thumbnail_type.is_empty() {
            return is_avatar_type(thumbnail_type);
        }
    }
    is_avatar_type(&request_id)
}

fn entry_target(
    entry: &Map<String, Value>,
    request_entries: &HashMap<String, (String, String)>,
) -> String {
    let direct = value_text(entry.get("targetId"));
    if !direct.is_empty() && direct != "0" {
        return direct;
    }
    request_entries
        .get(&value_text(entry.get("requestId")))
        .map(|(_, target)| target.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::SystemTime;

    fn write_png(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn targets_accept_self_aliases_and_digits_only() {
        assert_eq!(normalize_target("__self__"), SELF_TARGET);
        assert_eq!(normalize_target(" ME "), SELF_TARGET);
        assert_eq!(normalize_target("Self"), SELF_TARGET);
        assert_eq!(normalize_target("12345"), "12345");
        assert_eq!(normalize_target("12a"), "");
        assert_eq!(normalize_target(""), "");
        assert_eq!(normalize_target("-1"), "");
    }

    #[test]
    fn entries_drop_unusable_items_and_default_enabled() {
        let value = json!([
            {"target": "me", "image_url": " https://example.com/a.png "},
            {"target": "42", "image_url": "https://example.com/b.png", "enabled": false},
            {"target": "", "image_url": "https://example.com/c.png"},
            {"target": "7", "image_url": ""},
            "not an object",
        ]);
        let entries = normalize_entries(Some(&value));
        assert_eq!(entries.len(), 2);
        assert!(entries[0].enabled);
        assert_eq!(entries[0].target, SELF_TARGET);
        assert_eq!(entries[0].image_url, "https://example.com/a.png");
        assert!(!entries[1].enabled);
        assert!(normalize_entries(None).is_empty());
    }

    #[test]
    fn local_paths_are_cleaned() {
        assert_eq!(
            clean_local_path("  \"C:\\pics\\me.png\"  "),
            "C:\\pics\\me.png"
        );
        assert_eq!(clean_local_path("'/tmp/me.png'"), "/tmp/me.png");
        assert_eq!(
            clean_local_path("file:///tmp/me%20now.png"),
            "/tmp/me now.png"
        );
        assert_eq!(clean_local_path("file:///C:/pics/me.png"), "C:/pics/me.png");
        assert_eq!(clean_local_path("/tmp/plain.png"), "/tmp/plain.png");
    }

    #[test]
    fn remote_url_check_is_case_insensitive() {
        assert!(is_remote_image_url("HTTPS://cdn.example/x.png"));
        assert!(is_remote_image_url("http://cdn.example/x.png"));
        assert!(!is_remote_image_url("/tmp/x.png"));
        assert!(!is_remote_image_url("ftp://cdn/x.png"));
    }

    #[test]
    fn avatar_types_ignore_separators_and_case() {
        assert!(is_avatar_type("AvatarHeadShot"));
        assert!(is_avatar_type("avatar-bust"));
        assert!(is_avatar_type("AVATAR_HEADSHOT"));
        assert!(!is_avatar_type("Asset"));
        assert!(!is_avatar_type("Place"));
    }

    #[test]
    fn local_images_register_and_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_png(dir.path(), "me.png", b"png");
        let mut routes = LocalImageRoutes::new();
        let url = routes.register(&path).unwrap();
        assert!(url.starts_with("https://fts.rbxcdn.com/__fleasion__/pfp/"));
        assert!(url.ends_with(".png"));

        let route = url.trim_start_matches("https://fts.rbxcdn.com");
        assert!(is_pfp_route(PFP_ROUTE_HOST, route));
        assert!(!is_pfp_route("example.com", route));
        assert_eq!(
            routes.lookup(PFP_ROUTE_HOST, route),
            Some(fs::canonicalize(&path).unwrap())
        );
        assert_eq!(
            routes.lookup(PFP_ROUTE_HOST, "/__fleasion__/pfp/missing.png"),
            None
        );
        assert_eq!(routes.lookup("example.com", route), None);
    }

    #[test]
    fn edited_files_get_a_new_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_png(dir.path(), "me.png", b"one");
        let mut routes = LocalImageRoutes::new();
        let first = routes.register(&path).unwrap();
        fs::write(&path, b"two").unwrap();
        let file = fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(SystemTime::now() + Duration::from_secs(5))
            .unwrap();
        let second = routes.register(&path).unwrap();
        assert_ne!(first, second);
        assert_eq!(routes.len(), 2);
    }

    #[test]
    fn registration_rejects_unsupported_files() {
        let dir = tempfile::tempdir().unwrap();
        let text = dir.path().join("me.txt");
        fs::write(&text, b"x").unwrap();
        let mut routes = LocalImageRoutes::new();
        assert!(matches!(routes.register(&text), Err(PfpError::Unsupported)));
        assert!(matches!(
            routes.register(&dir.path().join("missing.png")),
            Err(PfpError::Io(_))
        ));
        assert_eq!(PFP_MAX_IMAGE_BYTES, 10 * 1024 * 1024);
    }

    #[test]
    fn capacity_waits_for_the_grace_period_before_evicting() {
        let dir = tempfile::tempdir().unwrap();
        let a = write_png(dir.path(), "a.png", b"a");
        let b = write_png(dir.path(), "b.png", b"b");
        let c = write_png(dir.path(), "c.png", b"c");

        let mut waiting = LocalImageRoutes::with_limits(2, Duration::from_secs(120));
        waiting.register(&a).unwrap();
        waiting.register(&b).unwrap();
        assert!(matches!(waiting.register(&c), Err(PfpError::Capacity)));

        let mut evicting = LocalImageRoutes::with_limits(2, Duration::ZERO);
        evicting.register(&a).unwrap();
        evicting.register(&b).unwrap();
        evicting.register(&c).unwrap();
        assert_eq!(evicting.len(), 2);
    }

    #[test]
    fn headshot_responses_are_rewritten_and_state_completed() {
        let mut spoofer = ProfilePictureSpoofer::from_config(Some(&json!([
            {"target": "42", "image_url": "https://cdn.example/custom.png"}
        ])));
        let response = br#"{"data":[{"targetId":42,"state":"Pending","imageUrl":"https://tr.rbxcdn.com/old"}]}"#;
        let rewritten = spoofer
            .apply_response(
                "https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=42&size=150x150&format=Png",
                b"",
                response,
            )
            .expect("rewritten");
        let value: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(
            value["data"][0]["imageUrl"],
            "https://cdn.example/custom.png"
        );
        assert_eq!(value["data"][0]["state"], "Completed");
    }

    #[test]
    fn unrelated_hosts_paths_and_disabled_entries_are_ignored() {
        let mut spoofer = ProfilePictureSpoofer::from_config(Some(&json!([
            {"target": "42", "image_url": "https://cdn.example/custom.png"}
        ])));
        let response = br#"{"data":[{"targetId":42,"imageUrl":"https://tr.rbxcdn.com/old"}]}"#;
        assert!(spoofer
            .apply_response(
                "https://apis.roblox.com/v1/users/avatar-headshot",
                b"",
                response
            )
            .is_none());
        assert!(spoofer
            .apply_response("https://thumbnails.roblox.com/v1/assets", b"", response)
            .is_none());
        assert!(spoofer
            .apply_response(
                "https://thumbnails.roblox.com/v1/users/avatar-headshot",
                b"",
                b"{}"
            )
            .is_none());

        let mut disabled = ProfilePictureSpoofer::from_config(Some(&json!([
            {"target": "42", "image_url": "https://cdn.example/custom.png", "enabled": false}
        ])));
        assert!(!disabled.is_enabled());
        assert!(disabled
            .apply_response(
                "https://thumbnails.roblox.com/v1/users/avatar-headshot",
                b"",
                response
            )
            .is_none());
    }

    #[test]
    fn batch_responses_only_rewrite_avatar_entries() {
        let mut spoofer = ProfilePictureSpoofer::from_config(Some(&json!([
            {"target": "42", "image_url": "https://cdn.example/custom.png"},
            {"target": "77", "image_url": "https://cdn.example/place.png"}
        ])));
        let request = br#"[
            {"requestId":"avatar","type":"AvatarHeadShot","targetId":42},
            {"requestId":"place","type":"Place","targetId":77}
        ]"#;
        let response = br#"{"data":[
            {"requestId":"avatar","targetId":42,"imageUrl":"https://tr.rbxcdn.com/a"},
            {"requestId":"place","targetId":77,"imageUrl":"https://tr.rbxcdn.com/p"}
        ]}"#;
        let rewritten = spoofer
            .apply_response("https://thumbnails.roblox.com/v1/batch", request, response)
            .expect("rewritten");
        let value: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(
            value["data"][0]["imageUrl"],
            "https://cdn.example/custom.png"
        );
        assert_eq!(value["data"][1]["imageUrl"], "https://tr.rbxcdn.com/p");
    }

    #[test]
    fn self_target_requires_a_resolved_identity() {
        let mut spoofer = ProfilePictureSpoofer::from_config(Some(&json!([
            {"target": "me", "image_url": "https://cdn.example/self.png"}
        ])));
        let response = br#"{"data":[{"targetId":123,"imageUrl":"https://tr.rbxcdn.com/old"}]}"#;
        let url = "https://thumbnails.roblox.com/v1/users/avatar-bust?userIds=123";
        assert!(spoofer.apply_response(url, b"", response).is_none());
        spoofer.set_current_user(Some("123"));
        let rewritten = spoofer
            .apply_response(url, b"", response)
            .expect("rewritten");
        let value: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(value["data"][0]["imageUrl"], "https://cdn.example/self.png");
    }

    #[test]
    fn local_entries_become_routes_only_for_requested_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_png(dir.path(), "me.png", b"png");
        let mut spoofer = ProfilePictureSpoofer::from_config(Some(&json!([
            {"target": "42", "image_url": path.to_string_lossy()},
            {"target": "43", "image_url": path.to_string_lossy()}
        ])));
        let response = br#"{"data":[{"targetId":42,"imageUrl":"https://tr.rbxcdn.com/old"}]}"#;
        let rewritten = spoofer
            .apply_response(
                "https://thumbnails.roblox.com/v1/users/avatar-headshot",
                b"",
                response,
            )
            .expect("rewritten");
        let value: Value = serde_json::from_slice(&rewritten).unwrap();
        let image = value["data"][0]["imageUrl"].as_str().unwrap();
        assert!(image.starts_with("https://fts.rbxcdn.com/__fleasion__/pfp/"));
        assert_eq!(
            spoofer.routes().len(),
            1,
            "only the requested id is registered"
        );

        let route = image.trim_start_matches("https://fts.rbxcdn.com");
        assert_eq!(
            spoofer.lookup_local_image(PFP_ROUTE_HOST, route),
            Some(fs::canonicalize(&path).unwrap())
        );
    }

    #[test]
    fn missing_local_files_are_skipped_without_changing_the_body() {
        let mut spoofer = ProfilePictureSpoofer::from_config(Some(&json!([
            {"target": "42", "image_url": "/definitely/missing/picture.png"}
        ])));
        let response = br#"{"data":[{"targetId":42,"imageUrl":"https://tr.rbxcdn.com/old"}]}"#;
        assert!(spoofer
            .apply_response(
                "https://thumbnails.roblox.com/v1/users/avatar-headshot",
                b"",
                response
            )
            .is_none());
    }

    #[test]
    fn shutdown_clears_identity_and_routes() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_png(dir.path(), "me.png", b"png");
        let mut spoofer = ProfilePictureSpoofer::from_config(Some(&json!([
            {"target": "me", "image_url": path.to_string_lossy()}
        ])));
        spoofer.set_current_user(Some("7"));
        spoofer.adopt_initial_account(Some("8"));
        assert_eq!(spoofer.current_user_id(), Some("7"));
        spoofer.register_local_image(&path).unwrap();
        assert_eq!(spoofer.routes().len(), 1);
        spoofer.shutdown();
        assert_eq!(spoofer.current_user_id(), None);
        assert!(spoofer.routes().is_empty());
    }
}
