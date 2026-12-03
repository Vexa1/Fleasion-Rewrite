//! Endpoint and batch-helper port of `src/fleasion/proxy/asset_delivery.py`.
//!
//! Only the parsing helpers are needed by the addons; the request/response
//! plumbing that used them lives in `server.py` and is covered by the proxy
//! server module.

use serde_json::{Map, Value};

/// Split a query string into `(key, value)` pairs the way `parse_qs` does.
///
/// Percent escapes are decoded, `+` is a space, blank values are kept and
/// repeated keys stay separate, so `id=1&id=2` yields two entries.
pub fn query_pairs(query: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        pairs.push((percent_decode(key), percent_decode(value)));
    }
    pairs
}

/// Decode `%XX` escapes and `+`.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = &text[index + 1..index + 3];
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `urlsplit(path).path`: everything before `?` and `#`.
#[must_use]
pub fn url_path(path: &str) -> &str {
    let path = path.split('#').next().unwrap_or(path);
    path.split('?').next().unwrap_or(path)
}

/// Query string of a path, without the leading `?`.
#[must_use]
pub fn url_query(path: &str) -> &str {
    let without_fragment = path.split('#').next().unwrap_or(path);
    match without_fragment.split_once('?') {
        Some((_, query)) => query,
        None => "",
    }
}

/// Strip the `?query` from a URL (Python: `url.split('?', 1)[0]`).
#[must_use]
pub fn strip_query(url: &str) -> &str {
    url.split('?').next().unwrap_or(url)
}

/// Recognise V1/V2/V3 batch endpoints without substring matching.
#[must_use]
pub fn is_asset_batch_path(path: &str) -> bool {
    let parsed = url_path(path).trim_end_matches('/');
    matches!(
        parsed,
        "/v1/assets/batch" | "/v2/assets/batch" | "/v3/assets/batch"
    )
}

/// `/v[12]/assetId/<digits>` with an optional trailing slash.
fn direct_asset_id_path(parsed_path: &str) -> Option<&str> {
    let rest = parsed_path
        .strip_prefix("/v1/assetId/")
        .or_else(|| parsed_path.strip_prefix("/v2/assetId/"))?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()) {
        Some(rest)
    } else {
        None
    }
}

/// Recognise direct asset endpoints, excluding pinned versions.
#[must_use]
pub fn is_direct_asset_path(path: &str) -> bool {
    let parsed_path = url_path(path);
    let trimmed = parsed_path.trim_end_matches('/');
    trimmed == "/v1/asset" || trimmed == "/v2/asset" || direct_asset_id_path(parsed_path).is_some()
}

/// One unambiguous numeric asset ID from a direct endpoint, if present.
///
/// `/vN/assetId/<id>` must not also carry an `id=` query parameter, and
/// `/vN/asset?id=<id>` must carry exactly one ASCII-digit value.
#[must_use]
pub fn direct_asset_id(path: &str) -> Option<String> {
    let parsed_path = url_path(path);
    if let Some(id) = direct_asset_id_path(parsed_path) {
        let query = query_pairs(url_query(path));
        if query.iter().any(|(key, _)| key == "id") {
            return None;
        }
        return Some(id.to_owned());
    }
    let trimmed = parsed_path.trim_end_matches('/');
    if trimmed != "/v1/asset" && trimmed != "/v2/asset" {
        return None;
    }
    let values: Vec<String> = query_pairs(url_query(path))
        .into_iter()
        .filter_map(|(key, value)| (key == "id").then_some(value))
        .collect();
    if values.len() != 1 {
        return None;
    }
    let value = &values[0];
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(value.clone())
}

/// URLs from V1 `location` or V2 `locations`, deduplicated in order.
#[must_use]
pub fn batch_locations(item: &Map<String, Value>) -> Vec<String> {
    if let Some(Value::String(singular)) = item.get("location") {
        if !singular.is_empty() {
            return vec![singular.clone()];
        }
    }
    let Some(Value::Array(plural)) = item.get("locations") else {
        return Vec::new();
    };
    let mut urls: Vec<String> = Vec::new();
    for raw_entry in plural {
        let Some(entry) = raw_entry.as_object() else {
            continue;
        };
        let Some(Value::String(url)) = entry.get("location") else {
            continue;
        };
        if !url.is_empty() && !urls.iter().any(|seen| seen == url) {
            urls.push(url.clone());
        }
    }
    urls
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn batch_paths_are_exact() {
        assert!(is_asset_batch_path("/v1/assets/batch"));
        assert!(is_asset_batch_path("/v2/assets/batch?x=1"));
        assert!(is_asset_batch_path("/v3/assets/batch/"));
        assert!(!is_asset_batch_path("/v1/assets/batchy"));
    }

    #[test]
    fn direct_id_requires_no_pinned_query() {
        assert_eq!(direct_asset_id("/v1/asset/?id=123").as_deref(), Some("123"));
        assert_eq!(direct_asset_id("/v2/assetId/456").as_deref(), Some("456"));
        assert_eq!(direct_asset_id("/v2/assetId/456/").as_deref(), Some("456"));
        assert_eq!(direct_asset_id("/v1/assetId/456?id=7"), None);
        assert_eq!(direct_asset_id("/v1/asset/?id=12&id=13"), None);
        assert_eq!(direct_asset_id("/v1/asset/?version=2"), None);
        assert_eq!(direct_asset_id("/v1/asset/"), None);
    }

    #[test]
    fn direct_paths_cover_both_shapes() {
        assert!(is_direct_asset_path("/v1/asset/"));
        assert!(is_direct_asset_path("/v2/assetId/9"));
        assert!(!is_direct_asset_path("/v2/assets/batch"));
        assert!(!is_direct_asset_path("/v1/assetId/x"));
    }

    #[test]
    fn locations_prefer_singular_then_dedupe_plural() {
        let singular = json!({"location": "https://a/1"})
            .as_object()
            .cloned()
            .unwrap();
        assert_eq!(batch_locations(&singular), vec!["https://a/1".to_owned()]);

        let plural = json!({"locations": [
            {"location": "https://a/1"},
            {"location": "https://a/1"},
            {"location": ""},
            {"other": 1},
            "bare",
            {"location": "https://a/2"}
        ]})
        .as_object()
        .cloned()
        .unwrap();
        assert_eq!(
            batch_locations(&plural),
            vec!["https://a/1".to_owned(), "https://a/2".to_owned()]
        );
    }

    #[test]
    fn query_pairs_keep_blanks_and_repeats() {
        let pairs = query_pairs("id=1&id=2&blank=&a+b=c%20d");
        assert_eq!(
            pairs,
            vec![
                ("id".to_owned(), "1".to_owned()),
                ("id".to_owned(), "2".to_owned()),
                ("blank".to_owned(), String::new()),
                ("a b".to_owned(), "c d".to_owned()),
            ]
        );
    }
}
