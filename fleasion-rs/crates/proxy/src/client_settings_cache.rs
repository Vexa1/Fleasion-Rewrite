//! Proxy-local ClientSettings snapshots and bounded long-polling.
//!
//! Ports `proxy/client_settings_cache.py` and `proxy/client_settings_long_poll.py`
//! as changed by upstream `f61d405` ("hold unchanged unconditional ClientSettings
//! replies"). Roblox polls ClientSettings every frame because Fleasion always
//! appends `DFIntSecondsBetweenDynamicVariableReloading=0`; without a local
//! snapshot each poll is a fresh request to `clientsettingscdn`.
//!
//! The rules this module implements:
//!
//! * only ordinary, public `GET`s are cached (no body, no `Authorization`,
//!   `Range` or `If-Range`, and only for the exact `Origin`/`Cookie` variant);
//! * a cached, unchanged response is **held** (not withheld) for at most
//!   [`MAX_HOLD`], waking early when the flag set or the delivery generation
//!   changes, so an unconditional HTTP 200 costs one request per hold window;
//! * a request whose validator still matches the cached representation is
//!   answered locally with `304` (or the stored signed `304`);
//! * a stale validator, a first fetch and any pending override change are
//!   answered immediately from upstream.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use http::header::{
    CACHE_CONTROL, CONTENT_ENCODING, COOKIE, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED,
    ORIGIN, VARY,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use sha2::{Digest, Sha256};

/// How often a cached variant is revalidated against Roblox.
pub const UPSTREAM_REVALIDATE: Duration = Duration::from_secs(120);
/// Minimum spacing between failed upstream attempts for one variant.
pub const UPSTREAM_RETRY: Duration = Duration::from_secs(5);
/// Largest document that may be cached.
pub const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
/// Number of cached variants kept before the oldest is evicted.
pub const MAX_SNAPSHOTS: usize = 8;
/// Longest a single response may be held, matching upstream's safety margin.
pub const MAX_HOLD: Duration = Duration::from_millis(4500);
/// How often a held request checks for an external settings edit.
pub const HOLD_POLL: Duration = Duration::from_millis(25);

/// One sorted `(flag, value)` set, as delivered to the client.
pub type FlagSignature = Vec<(String, String)>;

/// Why a held response became ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldOutcome {
    /// The hold window ended with no change.
    Expired,
    /// The flag set changed; the caller must fetch a fresh representation.
    Changed,
    /// A new Player generation started; the caller should refetch.
    Restarted,
}

/// Cache identity of one ClientSettings variant.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    host: String,
    path: String,
    origin: Vec<u8>,
    cookie: Vec<u8>,
}

impl CacheKey {
    /// Build the key for a cacheable request, or `None` for one that must not
    /// be cached.
    ///
    /// ClientSettings responses vary only on `Origin`; the cookie is hashed so
    /// credentials are never retained, and headers outside that `Vary` set
    /// (`User-Agent`, `Accept-Encoding`) cannot create extra variants.
    #[must_use]
    pub fn new(
        host: &str,
        path: &str,
        method: &Method,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Option<Self> {
        if method != Method::GET || !body.is_empty() {
            return None;
        }
        for name in ["authorization", "range", "if-range"] {
            if headers.contains_key(name) {
                return None;
            }
        }
        let cookie = headers
            .get(COOKIE)
            .map(|value| Sha256::digest(value.as_bytes()).to_vec())
            .unwrap_or_default();
        Some(Self {
            host: host.to_owned(),
            path: path.to_owned(),
            origin: headers
                .get(ORIGIN)
                .map(|value| value.as_bytes().to_vec())
                .unwrap_or_default(),
            cookie,
        })
    }

    /// Path this variant was requested from.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

/// One validated upstream document plus the response last delivered for it.
#[derive(Clone, Debug)]
pub struct Snapshot {
    /// Status of the upstream representation (always 200).
    pub status: StatusCode,
    /// Upstream headers, minus hop-by-hop fields.
    pub headers: HeaderMap,
    /// Upstream body before local rewriting.
    pub upstream_body: Vec<u8>,
    /// Client-facing headers (local ETag and cache policy included).
    pub delivered_headers: HeaderMap,
    /// Client-facing body.
    pub delivered_body: Vec<u8>,
    /// Local ETag of the delivered representation.
    pub etag: String,
    /// Override set the delivered body carries.
    pub signature: FlagSignature,
    /// Delivery generation the body was built for.
    pub generation: u64,
    /// When this variant was last revalidated with Roblox.
    pub checked_at: Instant,
    /// Headers of an upstream `304`, when one was seen.
    pub upstream_304: Option<HeaderMap>,
}

/// Whether a response may be stored as a snapshot.
#[must_use]
pub fn may_cache(status: StatusCode, headers: &HeaderMap, body: &[u8]) -> bool {
    if status != StatusCode::OK || body.is_empty() || body.len() > MAX_SNAPSHOT_BYTES {
        return false;
    }
    if headers.contains_key("set-cookie") || headers.contains_key("www-authenticate") {
        return false;
    }
    let directives = header_text(headers, CACHE_CONTROL);
    if directives.contains("private") || directives.contains("no-store") {
        return false;
    }
    let vary = header_text(headers, VARY);
    vary.is_empty()
        || vary
            .split(',')
            .all(|token| matches!(token.trim(), "origin" | "cookie"))
}

fn header_text(headers: &HeaderMap, name: HeaderName) -> String {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_lowercase()
}

/// Whether the request validates the cached representation.
#[must_use]
pub fn validator_matches(snapshot: &Snapshot, request: &HeaderMap) -> bool {
    if let Some(validators) = request
        .get(IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
    {
        return validators == snapshot.etag
            || validators.split(',').any(|tag| tag.trim() == snapshot.etag);
    }
    let (Some(modified_since), true) = (
        request
            .get(IF_MODIFIED_SINCE)
            .and_then(|value| value.to_str().ok()),
        !request.contains_key(IF_NONE_MATCH),
    ) else {
        return false;
    };
    let Some(last_modified) = snapshot
        .headers
        .get(LAST_MODIFIED)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    match (
        parse_http_date(modified_since),
        parse_http_date(last_modified),
    ) {
        (Some(client), Some(server)) => server <= client,
        _ => false,
    }
}

/// Build the client-facing headers for a locally delivered representation.
///
/// Upstream's signing metadata is preserved except `X-Signature-Ed25519`, which
/// covers the upstream bytes and not the merged body, exactly as upstream's
/// `make_local_client_settings_response` does.
#[must_use]
pub fn make_local_headers(
    body: &[u8],
    encoding: Option<&str>,
    headers: &HeaderMap,
) -> (String, HeaderMap) {
    let mut hasher = Sha256::new();
    hasher.update(encoding.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(body);
    let etag = format!("\"fleasion-{:x}\"", hasher.finalize());

    const EXCLUDED: [&str; 13] = [
        "content-length",
        "transfer-encoding",
        "content-encoding",
        "etag",
        "content-md5",
        "x-signature-ed25519",
        "connection",
        "cache-control",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "keep-alive",
        "te",
    ];
    let mut delivered = HeaderMap::new();
    for (name, value) in headers {
        if EXCLUDED.contains(&name.as_str()) {
            continue;
        }
        delivered.insert(name.clone(), value.clone());
    }
    if let Some(encoding) = encoding {
        if let Ok(value) = HeaderValue::from_str(encoding) {
            delivered.insert(CONTENT_ENCODING, value);
        }
    }
    if let Ok(value) = HeaderValue::from_str(&etag) {
        delivered.insert(ETAG, value);
    }
    delivered.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    (etag, delivered)
}

impl Snapshot {
    /// Answer a cached variant locally.
    ///
    /// Returns the status, headers and body. A matching validator gets `304`
    /// unless a freshly changed override forces the full representation.
    #[must_use]
    pub fn local_reply(
        &self,
        request: &HeaderMap,
        force_body: bool,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        if force_body {
            return (
                self.status,
                self.delivered_headers.clone(),
                self.delivered_body.clone(),
            );
        }
        if !validator_matches(self, request) {
            return (
                self.status,
                self.delivered_headers.clone(),
                self.delivered_body.clone(),
            );
        }
        let has_entity_tag = request.contains_key(IF_NONE_MATCH);
        // Preserve authentic upstream signing metadata: never invent signature
        // bytes for a 304 the upstream representation did not carry.
        if !has_entity_tag {
            if let Some(headers) = &self.upstream_304 {
                return (StatusCode::NOT_MODIFIED, headers.clone(), Vec::new());
            }
            if !self.headers.contains_key("x-signature-ed25519") {
                return (
                    self.status,
                    self.delivered_headers.clone(),
                    self.delivered_body.clone(),
                );
            }
        }
        let mut headers = HeaderMap::new();
        if let Ok(value) = HeaderValue::from_str(&self.etag) {
            headers.insert(ETAG, value);
        }
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        for name in [
            LAST_MODIFIED,
            VARY,
            HeaderName::from_static("x-signature-ed25519"),
        ] {
            if let Some(value) = self.headers.get(&name) {
                headers.insert(name, value.clone());
            }
        }
        (StatusCode::NOT_MODIFIED, headers, Vec::new())
    }
}

/// Whether a cached, unchanged reply must be held before delivery.
///
/// This is the rule upstream `f61d405` adds: a request with no validator at all
/// (Roblox's zero-interval unconditional poll) is held just like a matching
/// conditional one. A stale validator and a changed override are never held.
#[must_use]
pub fn hold_unchanged(changed: bool, has_validator: bool, validator_matches: bool) -> bool {
    !changed && (!has_validator || validator_matches)
}

#[derive(Debug, Default)]
struct CacheState {
    snapshots: HashMap<CacheKey, Snapshot>,
    retry_at: HashMap<CacheKey, Instant>,
}

/// Bounded snapshot store: Roblox is revalidated periodically, not per frame.
#[derive(Debug, Default)]
pub struct LocalCache {
    state: Mutex<CacheState>,
}

impl LocalCache {
    /// The stored variant for this generation, if any.
    #[must_use]
    pub fn snapshot(&self, key: &CacheKey, generation: u64) -> Option<Snapshot> {
        let state = self.lock();
        state
            .snapshots
            .get(key)
            .filter(|snapshot| snapshot.generation == generation)
            .cloned()
    }

    /// Whether the variant must be fetched from upstream.
    #[must_use]
    pub fn should_fetch(&self, key: &CacheKey, generation: u64, need_upstream_304: bool) -> bool {
        let state = self.lock();
        let Some(snapshot) = state
            .snapshots
            .get(key)
            .filter(|snapshot| snapshot.generation == generation)
        else {
            return true;
        };
        if need_upstream_304
            && snapshot.upstream_304.is_none()
            && !snapshot.headers.contains_key("x-signature-ed25519")
        {
            return true;
        }
        let now = Instant::now();
        now.duration_since(snapshot.checked_at) >= UPSTREAM_REVALIDATE
            && state.retry_at.get(key).is_none_or(|retry| now >= *retry)
    }

    /// Record that an upstream attempt is starting.
    pub fn note_fetch_attempt(&self, key: &CacheKey) {
        let mut state = self.lock();
        if state.snapshots.contains_key(key) {
            state
                .retry_at
                .insert(key.clone(), Instant::now() + UPSTREAM_RETRY);
        }
    }

    /// Record an upstream `304` response.
    pub fn note_not_modified(&self, key: &CacheKey, generation: u64, headers: Option<HeaderMap>) {
        let mut state = self.lock();
        if let Some(snapshot) = state
            .snapshots
            .get_mut(key)
            .filter(|snapshot| snapshot.generation == generation)
        {
            snapshot.checked_at = Instant::now();
            if headers.is_some() {
                snapshot.upstream_304 = headers;
            }
        }
        state.retry_at.remove(key);
    }

    /// Store a validated snapshot, evicting the oldest variant when full.
    pub fn store(&self, key: CacheKey, snapshot: Snapshot) {
        let mut state = self.lock();
        if !state.snapshots.contains_key(&key) && state.snapshots.len() >= MAX_SNAPSHOTS {
            if let Some(oldest) = state
                .snapshots
                .iter()
                .min_by_key(|(_, snapshot)| snapshot.checked_at)
                .map(|(key, _)| key.clone())
            {
                state.snapshots.remove(&oldest);
                state.retry_at.remove(&oldest);
            }
        }
        state.snapshots.insert(key.clone(), snapshot);
        state.retry_at.remove(&key);
    }

    /// Replace a snapshot only when no newer render won the race.
    pub fn update_render(&self, key: &CacheKey, expected_etag: &str, updated: Snapshot) {
        let mut state = self.lock();
        if state
            .snapshots
            .get(key)
            .is_some_and(|snapshot| snapshot.etag == expected_etag)
        {
            state.snapshots.insert(key.clone(), updated);
        }
    }

    /// Drop every variant (a CA reload or a settings reset).
    pub fn clear(&self) {
        let mut state = self.lock();
        state.snapshots.clear();
        state.retry_at.clear();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CacheState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Parse an RFC 1123 HTTP date into seconds since the Unix epoch.
///
/// Only the fixed `Sun, 06 Nov 1994 08:49:37 GMT` shape HTTP uses is accepted;
/// anything else is invalid, which makes a conditional request stale.
fn parse_http_date(value: &str) -> Option<i64> {
    let mut parts = value.split_whitespace();
    let _weekday = parts.next()?;
    let day: i64 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let mut clock = parts.next()?.split(':');
    let hour: i64 = clock.next()?.parse().ok()?;
    let minute: i64 = clock.next()?.parse().ok()?;
    let second: i64 = clock.next()?.parse().ok()?;
    let zone = parts.next()?;
    if !matches!(zone, "GMT" | "UTC" | "Z") || !(1..=31).contains(&day) {
        return None;
    }
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    fn snapshot(etag: &str, upstream: HeaderMap) -> Snapshot {
        let delivered_headers = headers(&[("etag", etag), ("cache-control", "no-cache")]);
        Snapshot {
            status: StatusCode::OK,
            headers: upstream,
            upstream_body: b"{\"applicationSettings\":{}}".to_vec(),
            delivered_headers,
            delivered_body: b"{\"applicationSettings\":{}}".to_vec(),
            etag: etag.to_owned(),
            signature: Vec::new(),
            generation: 1,
            checked_at: Instant::now(),
            upstream_304: None,
        }
    }

    #[test]
    fn only_plain_public_gets_are_cacheable() {
        let empty = HeaderMap::new();
        assert!(CacheKey::new("h", "/p", &Method::GET, &empty, b"").is_some());
        assert!(CacheKey::new("h", "/p", &Method::POST, &empty, b"").is_none());
        assert!(CacheKey::new("h", "/p", &Method::GET, &empty, b"body").is_none());
        assert!(CacheKey::new(
            "h",
            "/p",
            &Method::GET,
            &headers(&[("authorization", "x")]),
            b""
        )
        .is_none());
        // Headers outside the Vary set do not create variants.
        let first = CacheKey::new(
            "h",
            "/p",
            &Method::GET,
            &headers(&[("user-agent", "a")]),
            b"",
        );
        let second = CacheKey::new(
            "h",
            "/p",
            &Method::GET,
            &headers(&[("user-agent", "b")]),
            b"",
        );
        assert_eq!(first, second);
    }

    #[test]
    fn private_or_unknown_vary_responses_are_not_cached() {
        let body = b"{}";
        assert!(may_cache(StatusCode::OK, &HeaderMap::new(), body));
        assert!(!may_cache(
            StatusCode::OK,
            &headers(&[("cache-control", "private")]),
            body
        ));
        assert!(!may_cache(
            StatusCode::OK,
            &headers(&[("cache-control", "no-store")]),
            body
        ));
        assert!(!may_cache(
            StatusCode::OK,
            &headers(&[("vary", "accept-encoding")]),
            body
        ));
        assert!(!may_cache(
            StatusCode::OK,
            &headers(&[("set-cookie", "a=b")]),
            body
        ));
        assert!(!may_cache(StatusCode::BAD_GATEWAY, &HeaderMap::new(), body));
        assert!(!may_cache(StatusCode::OK, &HeaderMap::new(), b""));
    }

    #[test]
    fn a_matching_validator_gets_a_304_and_a_stale_one_the_body() {
        let upstream = headers(&[("last-modified", "Wed, 03 Dec 2025 10:00:00 GMT")]);
        let snapshot = snapshot("\"fleasion-abc\"", upstream);

        let (status, _, body) = snapshot.local_reply(&HeaderMap::new(), false);
        assert_eq!(
            (status, body.len()),
            (StatusCode::OK, snapshot.delivered_body.len())
        );

        let (status, headers_out, body) =
            snapshot.local_reply(&headers(&[("if-none-match", "\"fleasion-abc\"")]), false);
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        assert_eq!(headers_out.get(ETAG).unwrap(), "\"fleasion-abc\"");

        let (status, _, body) = snapshot.local_reply(
            &headers(&[("if-none-match", "\"fleasion-abc\", \"other\"")]),
            false,
        );
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());

        let (status, _, body) =
            snapshot.local_reply(&headers(&[("if-none-match", "\"stale\"")]), false);
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, snapshot.delivered_body);

        // A changed override must deliver the body even with a matching validator.
        let (status, _, body) =
            snapshot.local_reply(&headers(&[("if-none-match", "\"fleasion-abc\"")]), true);
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, snapshot.delivered_body);
    }

    #[test]
    fn last_modified_validators_are_compared_by_date() {
        let upstream = headers(&[("last-modified", "Wed, 03 Dec 2025 10:00:00 GMT")]);
        let snapshot = snapshot("\"fleasion-abc\"", upstream);
        let newer = headers(&[("if-modified-since", "Thu, 04 Dec 2025 10:00:00 GMT")]);
        let older = headers(&[("if-modified-since", "Tue, 02 Dec 2025 10:00:00 GMT")]);
        assert!(validator_matches(&snapshot, &newer));
        assert!(!validator_matches(&snapshot, &older));
        // A signed upstream 200 without a signature header and without an
        // entity tag gets the full body, never an invented 304.
        let (status, _, _) = snapshot.local_reply(&newer, false);
        assert_eq!(status, StatusCode::OK);
    }

    #[test]
    fn a_stored_upstream_304_is_replayed_for_last_modified_requests() {
        let mut snapshot = snapshot(
            "\"fleasion-abc\"",
            headers(&[("last-modified", "Wed, 03 Dec 2025 10:00:00 GMT")]),
        );
        snapshot.upstream_304 = Some(headers(&[("x-signature-ed25519", "signed")]));
        let (status, headers_out, body) = snapshot.local_reply(
            &headers(&[("if-modified-since", "Thu, 04 Dec 2025 10:00:00 GMT")]),
            false,
        );
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        assert_eq!(headers_out.get("x-signature-ed25519").unwrap(), "signed");
    }

    #[test]
    fn unchanged_unconditional_polls_are_held_but_stale_validators_are_not() {
        assert!(hold_unchanged(false, false, false));
        assert!(hold_unchanged(false, true, true));
        assert!(!hold_unchanged(false, true, false));
        assert!(!hold_unchanged(true, false, false));
        assert!(!hold_unchanged(true, true, true));
    }

    #[test]
    fn the_cache_holds_at_most_eight_variants() {
        let cache = LocalCache::default();
        let empty = HeaderMap::new();
        for index in 0..(MAX_SNAPSHOTS + 2) {
            let key = CacheKey::new("h", &format!("/p{index}"), &Method::GET, &empty, b"").unwrap();
            let mut value = snapshot("\"fleasion-x\"", HeaderMap::new());
            value.checked_at = Instant::now() - Duration::from_secs(120 - index as u64);
            cache.store(key, value);
        }
        assert_eq!(cache.lock().snapshots.len(), MAX_SNAPSHOTS);
    }

    #[test]
    fn a_rendered_snapshot_replaces_only_the_one_it_was_built_from() {
        let cache = LocalCache::default();
        let empty = HeaderMap::new();
        let key = CacheKey::new("h", "/p", &Method::GET, &empty, b"").unwrap();
        cache.store(key.clone(), snapshot("\"a\"", HeaderMap::new()));

        let mut replacement = snapshot("\"b\"", HeaderMap::new());
        replacement.delivered_body = b"{\"applicationSettings\":{\"F\":\"2\"}}".to_vec();
        cache.update_render(&key, "\"a\"", replacement);
        assert_eq!(cache.snapshot(&key, 1).expect("stored").etag, "\"b\"");

        // A render built from the replaced representation must not win over the
        // newer one that is already stored.
        let mut stale = snapshot("\"c\"", HeaderMap::new());
        stale.delivered_body = b"{\"applicationSettings\":{\"F\":\"3\"}}".to_vec();
        cache.update_render(&key, "\"a\"", stale);
        let stored = cache.snapshot(&key, 1).expect("stored");
        assert_eq!(stored.etag, "\"b\"");
        assert_eq!(stored.delivered_body, replacement_body());
    }

    fn replacement_body() -> Vec<u8> {
        b"{\"applicationSettings\":{\"F\":\"2\"}}".to_vec()
    }

    #[test]
    fn a_new_generation_misses_the_cache() {
        let cache = LocalCache::default();
        let empty = HeaderMap::new();
        let key = CacheKey::new(
            "clientsettingscdn.roblox.com",
            "/v2/settings/application/x",
            &Method::GET,
            &empty,
            b"",
        )
        .unwrap();
        cache.store(key.clone(), snapshot("\"fleasion-x\"", HeaderMap::new()));
        assert!(cache.snapshot(&key, 1).is_some());
        assert!(cache.snapshot(&key, 2).is_none());
        assert!(cache.should_fetch(&key, 2, false));
        assert!(!cache.should_fetch(&key, 1, false));
    }

    #[test]
    fn local_headers_carry_a_strong_etag_and_drop_the_upstream_signature() {
        let upstream = headers(&[
            ("content-type", "application/json"),
            ("content-length", "2"),
            ("content-encoding", "gzip"),
            ("x-signature-ed25519", "signed-upstream-bytes"),
            ("last-modified", "Wed, 03 Dec 2025 10:00:00 GMT"),
        ]);
        let (etag, delivered) = make_local_headers(b"{}", Some("gzip"), &upstream);
        assert!(etag.starts_with("\"fleasion-"));
        assert_eq!(delivered.get(ETAG).unwrap(), etag.as_str());
        assert_eq!(delivered.get(CACHE_CONTROL).unwrap(), "no-cache");
        assert_eq!(delivered.get(CONTENT_ENCODING).unwrap(), "gzip");
        assert_eq!(delivered.get("content-type").unwrap(), "application/json");
        assert!(delivered.get("x-signature-ed25519").is_none());
        assert!(delivered.get("content-length").is_none());
    }

    #[test]
    fn http_dates_parse_only_the_http_shape() {
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Wed, 03 Dec 2025 10:00:00 GMT"),
            Some(1_764_756_000)
        );
        assert_eq!(parse_http_date("03 Dec 2025 10:00:00 GMT"), None);
        assert_eq!(parse_http_date("Wed, 03 Foo 2025 10:00:00 GMT"), None);
    }
}
