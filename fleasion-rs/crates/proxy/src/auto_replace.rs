//! Auto Replace rules for proxied requests and responses.
//!
//! Ports the rule engine from `proxy/server.py`: plain-text, regex and
//! JSON-path body edits; header edits; and query-parameter edits. Rules are
//! applied in stored order, each transforming the previous output. Host/path
//! filters support the `!=needle` negation prefix. A broken rule (bad regex,
//! invalid JSON, path that no longer resolves) is skipped and never breaks the
//! traffic or the remaining rules.
//!
//! Rule shape, as stored under the `auto_replace_rules` setting:
//! `{enabled, direction, host_filter, path_filter, type, match, replacement}`.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};
use url::form_urlencoded;

/// One Auto Replace rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoReplaceRule {
    /// Whether the rule runs at all.
    pub enabled: bool,
    /// `both`, `request` or `response`.
    pub direction: String,
    /// Case-insensitive substring filter on the host (`!=` negates).
    pub host_filter: String,
    /// Case-insensitive substring filter on the path (`!=` negates).
    pub path_filter: String,
    /// `plain`, `regex`, `json_path`, `header` or `query_param`.
    pub kind: String,
    /// Text, regex, JSON path, header name or query parameter name.
    pub match_text: String,
    /// Replacement text (or header/query value).
    pub replacement: String,
}

/// Body rule kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyRuleKind {
    /// Byte/string replacement.
    Plain,
    /// Regular expression substitution.
    Regex,
    /// Write one typed value at a dot/bracket JSON path.
    JsonPath,
}

impl AutoReplaceRule {
    /// Build a rule with Python's defaults.
    #[must_use]
    pub fn new(kind: &str, match_text: &str, replacement: &str) -> Self {
        Self {
            enabled: true,
            direction: "both".to_owned(),
            host_filter: String::new(),
            path_filter: String::new(),
            kind: kind.to_owned(),
            match_text: match_text.to_owned(),
            replacement: replacement.to_owned(),
        }
    }

    /// Parse one rule from stored JSON; malformed fields use Python defaults.
    #[must_use]
    pub fn from_value(value: &Value) -> Self {
        let object = value.as_object();
        let text = |key: &str| {
            object
                .and_then(|map| map.get(key))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        Self {
            enabled: object
                .and_then(|map| map.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(true),
            direction: {
                let direction = text("direction");
                if direction.is_empty() {
                    "both".to_owned()
                } else {
                    direction
                }
            },
            host_filter: text("host_filter"),
            path_filter: text("path_filter"),
            kind: {
                let kind = text("type");
                if kind.is_empty() {
                    "plain".to_owned()
                } else {
                    kind
                }
            },
            match_text: text("match"),
            replacement: text("replacement"),
        }
    }

    /// Serialise in the key order the Python rule editor writes.
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "direction": self.direction,
            "host_filter": self.host_filter,
            "path_filter": self.path_filter,
            "type": self.kind,
            "match": self.match_text,
            "replacement": self.replacement,
        })
    }

    fn body_kind(&self) -> Option<BodyRuleKind> {
        match self.kind.as_str() {
            "regex" => Some(BodyRuleKind::Regex),
            "json_path" => Some(BodyRuleKind::JsonPath),
            "plain" => Some(BodyRuleKind::Plain),
            _ => None,
        }
    }
}

/// Parse the stored rule list (`auto_replace_rules`).
#[must_use]
pub fn rules_from_value(value: Option<&Value>) -> Vec<AutoReplaceRule> {
    value
        .and_then(Value::as_array)
        .map(|items| items.iter().map(AutoReplaceRule::from_value).collect())
        .unwrap_or_default()
}

/// Serialise rules for export / the settings file.
#[must_use]
pub fn rules_to_value(rules: &[AutoReplaceRule]) -> Value {
    Value::Array(rules.iter().map(AutoReplaceRule::to_value).collect())
}

/// Host/path filter match. Empty is unrestricted; `!=needle` negates.
#[must_use]
pub fn filter_matches(value: &str, filter: &str) -> bool {
    let filter = filter.trim();
    if filter.is_empty() {
        return true;
    }
    let (negate, needle) = match filter.strip_prefix("!=") {
        Some(rest) => (true, rest.trim()),
        None => (false, filter),
    };
    if needle.is_empty() {
        return true;
    }
    let contains = value
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase());
    if negate {
        !contains
    } else {
        contains
    }
}

/// Whether a rule is enabled, matches the direction and passes both filters.
#[must_use]
pub fn rule_applies(rule: &AutoReplaceRule, direction: &str, host: &str, path: &str) -> bool {
    if !rule.enabled {
        return false;
    }
    if rule.direction != "both" && rule.direction != direction {
        return false;
    }
    if !filter_matches(host, &rule.host_filter) || !filter_matches(path, &rule.path_filter) {
        return false;
    }
    !rule.match_text.is_empty()
}

/// Apply the body-affecting rules to a decoded body.
#[must_use]
pub fn apply_body_rules(
    rules: &[AutoReplaceRule],
    direction: &str,
    host: &str,
    path: &str,
    body: &[u8],
) -> (Vec<u8>, bool) {
    if rules.is_empty() || body.is_empty() {
        return (body.to_vec(), false);
    }
    let mut changed = false;
    let mut result = body.to_vec();
    for rule in rules {
        let Some(kind) = rule.body_kind() else {
            continue;
        };
        if !rule_applies(rule, direction, host, path) {
            continue;
        }
        let Some(next) = apply_body_rule(kind, &rule.match_text, &rule.replacement, &result) else {
            continue;
        };
        if next != result {
            changed = true;
            result = next;
        }
    }
    (result, changed)
}

fn apply_body_rule(
    kind: BodyRuleKind,
    match_text: &str,
    replacement: &str,
    body: &[u8],
) -> Option<Vec<u8>> {
    match kind {
        BodyRuleKind::Plain => {
            let needle = match_text.as_bytes();
            if needle.is_empty() {
                return None;
            }
            let mut output = Vec::with_capacity(body.len());
            let mut index = 0;
            while index < body.len() {
                if body[index..].starts_with(needle) {
                    output.extend_from_slice(replacement.as_bytes());
                    index += needle.len();
                } else {
                    output.push(body[index]);
                    index += 1;
                }
            }
            Some(output)
        }
        BodyRuleKind::Regex => {
            let regex = Regex::new(match_text).ok()?;
            let text = String::from_utf8_lossy(body);
            let replacement = translate_regex_replacement(replacement);
            Some(
                regex
                    .replace_all(&text, replacement.as_str())
                    .into_owned()
                    .into_bytes(),
            )
        }
        BodyRuleKind::JsonPath => apply_json_path(body, match_text, replacement),
    }
}

/// Bridge Python's `re.sub` replacement syntax to the `regex` crate.
///
/// Python uses `\1` / `\g<1>` for groups and treats `$` literally; the Rust
/// crate uses `${1}` and treats `$` as a group reference.
fn translate_regex_replacement(replacement: &str) -> String {
    let mut translated = String::with_capacity(replacement.len());
    let mut chars = replacement.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\\' => match chars.peek().copied() {
                Some(next) if next.is_ascii_digit() => {
                    let mut number = String::new();
                    while let Some(digit) = chars.peek().copied().filter(char::is_ascii_digit) {
                        number.push(digit);
                        chars.next();
                    }
                    translated.push_str("${");
                    translated.push_str(&number);
                    translated.push('}');
                }
                Some('g') => {
                    chars.next();
                    let mut number = String::new();
                    if chars.peek() == Some(&'<') {
                        chars.next();
                        while let Some(digit) = chars.peek().copied().filter(char::is_ascii_digit) {
                            number.push(digit);
                            chars.next();
                        }
                        if chars.peek() == Some(&'>') {
                            chars.next();
                        }
                    }
                    translated.push_str("${");
                    translated.push_str(&number);
                    translated.push('}');
                }
                Some(other) => {
                    translated.push('\\');
                    translated.push(other);
                    chars.next();
                }
                None => translated.push('\\'),
            },
            '$' => translated.push_str("$$"),
            other => translated.push(other),
        }
    }
    translated
}

fn path_tokens(path: &str) -> Vec<String> {
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    let regex = TOKEN.get_or_init(|| Regex::new(r"[^\.\[\]]+|\[\d+\]").expect("json path token"));
    regex
        .find_iter(path)
        .map(|found| found.as_str().to_owned())
        .collect()
}

fn coerce_replacement_value(replacement: &str) -> Value {
    let stripped = replacement.trim();
    if let Some(number) = stripped.strip_prefix('-') {
        if !number.is_empty() && number.chars().all(|character| character.is_ascii_digit()) {
            return Value::from(-number.parse::<i64>().unwrap_or_default());
        }
    }
    if !stripped.is_empty() && stripped.chars().all(|character| character.is_ascii_digit()) {
        if let Ok(value) = stripped.parse::<i64>() {
            return Value::from(value);
        }
    }
    if let Some((whole, fraction)) = stripped.split_once('.') {
        let signed = whole.strip_prefix('-').unwrap_or(whole);
        if !signed.is_empty()
            && !fraction.is_empty()
            && signed.chars().all(|character| character.is_ascii_digit())
            && fraction.chars().all(|character| character.is_ascii_digit())
        {
            if let Ok(value) = stripped.parse::<f64>() {
                return Value::from(value);
            }
        }
    }
    match stripped.to_ascii_lowercase().as_str() {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        "null" => Value::Null,
        _ => Value::String(replacement.to_owned()),
    }
}

fn apply_json_path(body: &[u8], path: &str, replacement: &str) -> Option<Vec<u8>> {
    let mut data: Value = serde_json::from_slice(body).ok()?;
    let tokens = path_tokens(path);
    let (last, parents) = tokens.split_last()?;

    let mut container = &mut data;
    for token in parents {
        container = child_mut(container, token)?;
    }
    let value = coerce_replacement_value(replacement);
    set_child(container, last, value)?;
    serde_json::to_vec(&data).ok()
}

fn child_mut<'a>(container: &'a mut Value, token: &str) -> Option<&'a mut Value> {
    if let Some(index) = array_index(token) {
        return container.as_array_mut()?.get_mut(index);
    }
    container.as_object_mut()?.get_mut(token)
}

fn set_child(container: &mut Value, token: &str, value: Value) -> Option<()> {
    if let Some(index) = array_index(token) {
        let items = container.as_array_mut()?;
        if index >= items.len() {
            return None;
        }
        items[index] = value;
        return Some(());
    }
    container.as_object_mut()?.insert(token.to_owned(), value);
    Some(())
}

fn array_index(token: &str) -> Option<usize> {
    token
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|digits| digits.parse().ok())
}

/// Apply `header` rules to request/response headers.
///
/// Header names match case-insensitively; a missing header is added.
pub fn apply_header_rules(
    rules: &[AutoReplaceRule],
    direction: &str,
    host: &str,
    path: &str,
    headers: &mut http::HeaderMap,
) -> bool {
    let mut changed = false;
    for rule in rules {
        if rule.kind != "header" || !rule_applies(rule, direction, host, path) {
            continue;
        }
        let name = rule.match_text.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        let Ok(name) = http::HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        let Ok(value) = http::HeaderValue::from_str(&rule.replacement) else {
            continue;
        };
        if headers.get(&name) == Some(&value) {
            continue;
        }
        headers.insert(name, value);
        changed = true;
    }
    changed
}

/// Apply `query_param` rules to a request path (`/path?query#fragment`).
#[must_use]
pub fn apply_query_rules(rules: &[AutoReplaceRule], host: &str, path: &str) -> (String, bool) {
    let mut changed = false;
    let mut result = path.to_owned();
    for rule in rules {
        if rule.kind != "query_param" || !rule_applies(rule, "request", host, &result) {
            continue;
        }
        let name = rule.match_text.trim();
        if name.is_empty() {
            continue;
        }
        let (before_fragment, fragment) = match result.split_once('#') {
            Some((head, fragment)) => (head.to_owned(), Some(fragment.to_owned())),
            None => (result.clone(), None),
        };
        let (base, query) = match before_fragment.split_once('?') {
            Some((base, query)) => (base.to_owned(), query.to_owned()),
            None => (before_fragment.clone(), String::new()),
        };
        let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        let mut found = false;
        let mut updated: Vec<(String, String)> = Vec::with_capacity(pairs.len() + 1);
        for (key, value) in &pairs {
            if key == name {
                updated.push((key.clone(), rule.replacement.clone()));
                found = true;
            } else {
                updated.push((key.clone(), value.clone()));
            }
        }
        if !found {
            updated.push((name.to_owned(), rule.replacement.clone()));
        }
        if updated == pairs {
            continue;
        }
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        for (key, value) in &updated {
            serializer.append_pair(key, value);
        }
        let encoded = serializer.finish();
        result = format!("{base}?{encoded}");
        if let Some(fragment) = fragment {
            result.push('#');
            result.push_str(&fragment);
        }
        changed = true;
    }
    (result, changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(kind: &str, match_text: &str, replacement: &str) -> AutoReplaceRule {
        AutoReplaceRule::new(kind, match_text, replacement)
    }

    #[test]
    fn filters_support_substrings_and_negation() {
        assert!(filter_matches("api.roblox.com", ""));
        assert!(filter_matches("API.roblox.com", "roblox"));
        assert!(!filter_matches("api.roblox.com", "cdn"));
        assert!(filter_matches("api.roblox.com", "!=cdn"));
        assert!(!filter_matches("cdn.rbxcdn.com", "!=rbxcdn"));
        assert!(filter_matches("anything", "!="));
    }

    #[test]
    fn rules_respect_direction_filters_and_enabled() {
        let mut rule = rule("plain", "a", "b");
        rule.direction = "request".to_owned();
        rule.host_filter = "roblox".to_owned();
        assert!(rule_applies(&rule, "request", "api.roblox.com", "/x"));
        assert!(!rule_applies(&rule, "response", "api.roblox.com", "/x"));
        assert!(!rule_applies(&rule, "request", "example.com", "/x"));
        rule.enabled = false;
        assert!(!rule_applies(&rule, "request", "api.roblox.com", "/x"));
    }

    #[test]
    fn plain_rules_replace_all_occurrences_in_order() {
        let rules = vec![rule("plain", "cat", "dog"), rule("plain", "dog", "fox")];
        let (body, changed) = apply_body_rules(&rules, "response", "h", "/p", b"cat cat catalog");
        assert!(changed);
        assert_eq!(body, b"fox fox foxalog");
    }

    #[test]
    fn empty_bodies_are_unchanged() {
        let rules = vec![rule("plain", "a", "b")];
        let (body, changed) = apply_body_rules(&rules, "request", "h", "/p", b"");
        assert!(!changed);
        assert!(body.is_empty());
    }

    #[test]
    fn regex_rules_use_python_group_syntax() {
        let rules = vec![rule("regex", r"id=(\d+)", "id=\\1\\1")];
        let (body, changed) = apply_body_rules(&rules, "response", "h", "/p", b"id=42");
        assert!(changed);
        assert_eq!(body, b"id=4242");

        let broken = vec![rule("regex", "(", "x")];
        let (body, changed) = apply_body_rules(&broken, "response", "h", "/p", b"keep");
        assert!(!changed);
        assert_eq!(body, b"keep");
    }

    #[test]
    fn json_path_rules_write_typed_values() {
        let rules = vec![
            rule("json_path", "data[0].id", "123"),
            rule("json_path", "enabled", "false"),
            rule("json_path", "label", "done"),
        ];
        let input = br#"{"data":[{"id":1}],"enabled":true,"label":42}"#;
        let (body, changed) = apply_body_rules(&rules, "response", "h", "/p", input);
        assert!(changed);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["data"][0]["id"], 123);
        assert_eq!(parsed["enabled"], false);
        assert_eq!(parsed["label"], "done");

        let missing = vec![rule("json_path", "nope.deep", "1")];
        let (body, changed) = apply_body_rules(&missing, "response", "h", "/p", input);
        assert!(!changed);
        assert_eq!(body, input);
    }

    #[test]
    fn header_rules_add_and_replace_case_insensitively() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-test", http::HeaderValue::from_static("old"));
        let rules = vec![
            rule("header", "X-Test", "new"),
            rule("header", "x-added", "1"),
        ];
        assert!(apply_header_rules(
            &rules,
            "request",
            "h",
            "/p",
            &mut headers
        ));
        assert_eq!(headers.get("x-test").unwrap(), "new");
        assert_eq!(headers.get("x-added").unwrap(), "1");
        assert!(!apply_header_rules(
            &rules,
            "request",
            "h",
            "/p",
            &mut headers
        ));
    }

    #[test]
    fn query_rules_add_and_replace_parameters() {
        let rules = vec![
            rule("query_param", "a", "9"),
            rule("query_param", "new", "x y"),
        ];
        let (path, changed) = apply_query_rules(&rules, "api.roblox.com", "/v1?x=1&a=2#frag");
        assert!(changed);
        assert_eq!(path, "/v1?x=1&a=9&new=x+y#frag");

        let (same, changed) =
            apply_query_rules(&rules, "api.roblox.com", "/v1?x=1&a=9&new=x+y#frag");
        assert!(!changed);
        assert_eq!(same, "/v1?x=1&a=9&new=x+y#frag");
    }

    #[test]
    fn rules_round_trip_through_json() {
        let mut original = rule("json_path", "a.b", "1");
        original.enabled = false;
        original.direction = "request".to_owned();
        original.host_filter = "roblox".to_owned();
        original.path_filter = "!=cdn".to_owned();
        let value = rules_to_value(&[original.clone()]);
        let parsed = rules_from_value(Some(&value));
        assert_eq!(parsed, vec![original]);

        let stored = json!({"auto_replace_rules": [{"type": "regex", "match": "a"}]});
        let rules = rules_from_value(stored.get("auto_replace_rules"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].replacement, "");
        assert!(rules[0].enabled);
    }
}
