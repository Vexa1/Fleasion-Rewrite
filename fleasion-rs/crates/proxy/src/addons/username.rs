//! Username spoofing for profile and gamejoin responses.
//!
//! Ports `proxy/addons/username_spoofer.py`. Roblox Player reads player names
//! from `thumbnails`-independent profile payloads (`/v1/user/profiles/get-profiles`)
//! and game metadata from the `gamejoin` join responses. Rewriting those JSON
//! bodies changes the name/badge the client displays without touching any
//! assets.
//!
//! The spoofer is split into pure transforms so the proxy can apply it after a
//! response body is decompressed and re-encode it afterwards:
//!
//! * [`UsernameSpoofer::apply_response`] dispatches on the request URL like
//!   Python's `response()` (gamejoin first, then profile).
//! * [`UsernameSpoofer::rewrite_profile_payload`] and
//!   [`UsernameSpoofer::rewrite_gamejoin_payload`] expose the individual
//!   transforms.
//!
//! The authenticated user id that Python fetches from
//! `/v1/users/authenticated` is supplied through
//! [`UsernameSpoofer::set_current_user`]; the caller owns that network lookup
//! (Account Manager already resolves it).

use serde_json::{json, Map, Value};

/// Endpoint fragment of the profile response.
pub const PROFILE_ENDPOINT_FRAGMENT: &str = "/v1/user/profiles/get-profiles";

/// Endpoint fragments of the join responses carrying creator metadata.
pub const GAMEJOIN_ENDPOINT_FRAGMENTS: [&str; 3] = [
    "/v1/join-game",
    "/v1/join-game-instance",
    "/v1/join-reserved-game",
];

/// Zero-width sentinel used for an intentionally blank name.
pub const EMPTY_NAME_SENTINEL: &str = "\u{200b}";

/// Profile name fields Python overwrites.
pub const NAME_KEYS: [&str; 7] = [
    "username",
    "displayName",
    "combinedName",
    "inExperienceCombinedName",
    "contactName",
    "platformName",
    "alias",
];

/// Runtime spoofer state (`username_spoofer` in `settings.json`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsernameSpooferState {
    /// Whether the GUI is allowed to persist this state.
    pub save_settings: bool,
    /// Replacement name for other players.
    pub others_name: String,
    /// Apply the other-player name in game.
    pub others_apply_ingame: bool,
    /// Show the verified badge on other players.
    pub others_verified: bool,
    /// Replacement name for the local account.
    pub self_name: String,
    /// Apply the local-account name in game.
    pub self_apply_ingame: bool,
    /// Show the verified badge on the local account.
    pub self_verified: bool,
    /// Make the local account the creator of joined games.
    pub self_game_creator: bool,
}

impl UsernameSpooferState {
    /// Whether any behaviour is switched on.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.others_apply_ingame
            || self.others_verified
            || self.self_apply_ingame
            || self.self_verified
            || self.self_game_creator
    }

    /// Parse from the stored config object, mirroring `_load_state_from_config`.
    ///
    /// A missing `save_settings` means the persisted values are ignored and the
    /// spoofer starts disabled, exactly like Python.
    #[must_use]
    pub fn from_value(value: Option<&Value>) -> Self {
        let Some(object) = value.and_then(Value::as_object) else {
            return Self::default();
        };
        let save_settings = boolean(object, "save_settings", false);
        if !save_settings {
            return Self::default();
        }
        Self {
            save_settings,
            others_name: text(object, "others_name", ""),
            others_apply_ingame: boolean(object, "others_apply_ingame", false),
            others_verified: boolean(object, "others_verified", false),
            self_name: text(object, "self_name", ""),
            self_apply_ingame: boolean(object, "self_apply_ingame", false),
            self_verified: boolean(object, "self_verified", false),
            self_game_creator: boolean(object, "self_game_creator", false),
        }
    }

    /// Serialise in the settings key order.
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "save_settings": self.save_settings,
            "others_name": self.others_name,
            "others_apply_ingame": self.others_apply_ingame,
            "others_verified": self.others_verified,
            "self_name": self.self_name,
            "self_apply_ingame": self.self_apply_ingame,
            "self_verified": self.self_verified,
            "self_game_creator": self.self_game_creator,
        })
    }
}

fn boolean(object: &Map<String, Value>, key: &str, fallback: bool) -> bool {
    object.get(key).and_then(Value::as_bool).unwrap_or(fallback)
}

fn text(object: &Map<String, Value>, key: &str, fallback: &str) -> String {
    object.get(key).map_or_else(
        || fallback.to_owned(),
        |value| match value {
            Value::String(text) => text.clone(),
            Value::Null => fallback.to_owned(),
            other => other.to_string(),
        },
    )
}

/// Central username spoofer state.
#[derive(Debug, Clone, Default)]
pub struct UsernameSpoofer {
    state: UsernameSpooferState,
    current_user_id: Option<String>,
    current_username: String,
}

impl UsernameSpoofer {
    /// Spoofer with the default (disabled) state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Spoofer loaded from a stored `username_spoofer` object.
    #[must_use]
    pub fn from_config(value: Option<&Value>) -> Self {
        Self {
            state: UsernameSpooferState::from_value(value),
            current_user_id: None,
            current_username: String::new(),
        }
    }

    /// Replace the runtime state.
    pub fn set_state(&mut self, state: UsernameSpooferState) {
        self.state = state;
    }

    /// Current state.
    #[must_use]
    pub fn state(&self) -> &UsernameSpooferState {
        &self.state
    }

    /// Whether any spoofing is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.state.enabled()
    }

    /// Set the local account identity used for "self" rewrites.
    ///
    /// `user_id` is the id resolved by Account Manager; the profile fallback
    /// comparison uses `username` when the id is unknown.
    pub fn set_current_user(&mut self, user_id: Option<&str>, username: &str) {
        self.current_user_id = user_id.map(str::to_owned);
        self.current_username = username.to_owned();
    }

    /// Current local account id.
    #[must_use]
    pub fn current_user_id(&self) -> Option<&str> {
        self.current_user_id.as_deref()
    }

    /// Apply the enabled rewrites to one response body.
    ///
    /// `request_url` is the absolute URL Roblox requested. Returns `None` when
    /// the URL is unrelated, nothing changed or the body is not valid JSON.
    /// Gamejoin responses are tried first, matching Python.
    #[must_use]
    pub fn apply_response(&self, request_url: &str, body: &[u8]) -> Option<Vec<u8>> {
        if body.is_empty() {
            return None;
        }
        if self.state.self_game_creator
            && GAMEJOIN_ENDPOINT_FRAGMENTS
                .iter()
                .any(|fragment| request_url.contains(fragment))
        {
            if let Some(rewritten) = self.rewrite_gamejoin_body(body) {
                return Some(rewritten);
            }
            return None;
        }
        if !request_url.contains(PROFILE_ENDPOINT_FRAGMENT) {
            return None;
        }
        if !(self.state.others_apply_ingame
            || self.state.others_verified
            || self.state.self_apply_ingame
            || self.state.self_verified)
        {
            return None;
        }
        self.rewrite_profile_body(body)
    }

    /// Rewrite a profile payload with the current identity and state.
    #[must_use]
    pub fn rewrite_profile_body(&self, body: &[u8]) -> Option<Vec<u8>> {
        let value: Value = serde_json::from_slice(body).ok()?;
        let mut payload = value.as_object()?.clone();
        let changed = self.rewrite_profile_payload(
            &mut payload,
            &self.state,
            self.current_user_id.as_deref(),
            &self.current_username,
        );
        if changed <= 0 {
            return None;
        }
        to_compact_json(&Value::Object(payload))
    }

    /// Rewrite a gamejoin payload so the local account looks like the creator.
    ///
    /// Python resolves the authenticated id from the Roblox cookie; here the
    /// caller supplies it through [`Self::set_current_user`]. Without an id no
    /// rewrite happens, matching Python's `None` path.
    #[must_use]
    pub fn rewrite_gamejoin_body(&self, body: &[u8]) -> Option<Vec<u8>> {
        if !self.state.self_game_creator {
            return None;
        }
        let user_id = self
            .current_user_id
            .as_deref()
            .and_then(|text| text.parse::<u64>().ok())?;
        let value: Value = serde_json::from_slice(body).ok()?;
        let payload = value.as_object()?.clone();
        let mut object = Value::Object(payload);
        let changed = set_game_creator_fields(&mut object, user_id);
        if changed == 0 {
            return None;
        }
        to_compact_json(&object)
    }

    /// Rewrite `profileDetails` entries in place and return the change count.
    #[must_use]
    pub fn rewrite_profile_payload(
        &self,
        payload: &mut Map<String, Value>,
        state: &UsernameSpooferState,
        current_user_id: Option<&str>,
        current_username: &str,
    ) -> i64 {
        let Some(Value::Array(profiles)) = payload.get_mut("profileDetails") else {
            return 0;
        };
        let mut changed = 0i64;
        for profile in profiles {
            let Some(profile) = profile.as_object_mut() else {
                continue;
            };
            if is_own_profile(profile, current_user_id, current_username) {
                if state.self_apply_ingame {
                    changed += i64::from(set_name_fields(profile, &state.self_name));
                }
                if state.self_verified && profile.get("isVerified") != Some(&Value::Bool(true)) {
                    profile.insert("isVerified".to_owned(), Value::Bool(true));
                    changed += 1;
                }
            } else if state.others_apply_ingame {
                changed += i64::from(set_name_fields(profile, &state.others_name));
                if state.others_verified && profile.get("isVerified") != Some(&Value::Bool(true)) {
                    profile.insert("isVerified".to_owned(), Value::Bool(true));
                    changed += 1;
                }
            } else if state.others_verified && profile.get("isVerified") != Some(&Value::Bool(true))
            {
                profile.insert("isVerified".to_owned(), Value::Bool(true));
                changed += 1;
            }
        }
        changed
    }
}

fn to_compact_json(value: &Value) -> Option<Vec<u8>> {
    serde_json::to_vec(value).ok()
}

fn is_own_profile(
    profile: &Map<String, Value>,
    current_user_id: Option<&str>,
    current_username: &str,
) -> bool {
    if let (Some(current_user_id), Some(profile_user_id)) = (current_user_id, profile.get("userId"))
    {
        if !current_user_id.is_empty() {
            return value_as_text(profile_user_id) == current_user_id;
        }
    }
    let Some(names) = profile.get("names").and_then(Value::as_object) else {
        return false;
    };
    if current_username.is_empty() {
        return false;
    }
    names
        .get("username")
        .map(value_as_text)
        .is_some_and(|name| name == current_username)
}

fn value_as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn effective_name(name: &str) -> &str {
    if name.is_empty() {
        EMPTY_NAME_SENTINEL
    } else {
        name
    }
}

fn set_name_fields(profile: &mut Map<String, Value>, name: &str) -> u32 {
    if !profile.get("names").is_some_and(Value::is_object) {
        profile.insert("names".to_owned(), Value::Object(Map::new()));
    }
    let Some(names) = profile.get_mut("names").and_then(Value::as_object_mut) else {
        return 0;
    };
    let effective = effective_name(name);
    let mut changed = 0;
    for key in NAME_KEYS {
        if names.get(key).map(value_as_text).as_deref() != Some(effective) {
            names.insert(key.to_owned(), Value::String(effective.to_owned()));
            changed += 1;
        }
    }
    changed
}

/// Engine enum value or web API value for a user creator, per field style.
fn creator_type_user_value(current: Option<&Value>, key: &str) -> Value {
    match current {
        Some(Value::String(text)) => {
            if text.starts_with("Enum.CreatorType.") {
                Value::String("Enum.CreatorType.User".to_owned())
            } else {
                Value::String("User".to_owned())
            }
        }
        Some(Value::Bool(_)) => Value::String("User".to_owned()),
        Some(Value::Number(_)) => Value::from(if key == "CreatorType" { 0 } else { 1 }),
        _ => Value::String("User".to_owned()),
    }
}

fn set_creator_pair(
    value: &mut Map<String, Value>,
    creator_id_key: &str,
    creator_type_key: &str,
    user_id: u64,
) -> u32 {
    if !value.contains_key(creator_id_key) && !value.contains_key(creator_type_key) {
        return 0;
    }
    let mut changed = 0;
    if value.contains_key(creator_id_key)
        && value.get(creator_id_key).and_then(Value::as_u64) != Some(user_id)
    {
        value.insert(creator_id_key.to_owned(), Value::from(user_id));
        changed += 1;
    }
    if let Some(current) = value.get(creator_type_key).cloned() {
        let user_type = creator_type_user_value(Some(&current), creator_type_key);
        if current != user_type {
            value.insert(creator_type_key.to_owned(), user_type);
            changed += 1;
        }
    }
    changed
}

/// Rewrite every creator id/type pair anywhere in the payload.
///
/// Python walks lists and objects recursively after touching the pairs on the
/// current object; the recursion includes the fields just written.
#[must_use]
pub fn set_game_creator_fields(value: &mut Value, user_id: u64) -> u32 {
    match value {
        Value::Array(items) => items
            .iter_mut()
            .map(|item| set_game_creator_fields(item, user_id))
            .sum(),
        Value::Object(object) => {
            let mut changed = 0;
            for (creator_id_key, creator_type_key) in [
                ("CreatorId", "CreatorType"),
                ("CreatorId", "CreatorTypeEnum"),
                ("CreatorTargetId", "CreatorType"),
                ("CreatorTargetId", "CreatorTypeEnum"),
                ("creatorId", "creatorType"),
                ("creatorTargetId", "creatorType"),
            ] {
                changed += set_creator_pair(object, creator_id_key, creator_type_key, user_id);
            }
            for child in object.values_mut() {
                changed += set_game_creator_fields(child, user_id);
            }
            changed
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spoofer(state: UsernameSpooferState) -> UsernameSpoofer {
        let mut spoofer = UsernameSpoofer::new();
        spoofer.set_state(state);
        spoofer.set_current_user(Some("123"), "Main");
        spoofer
    }

    #[test]
    fn config_requires_save_settings_and_defaults_every_field() {
        let disabled = UsernameSpooferState::from_value(Some(&json!({
            "self_apply_ingame": true,
            "self_name": "Ignored",
        })));
        assert_eq!(disabled, UsernameSpooferState::default());

        let loaded = UsernameSpooferState::from_value(Some(&json!({
            "save_settings": true,
            "self_name": "Me",
            "self_apply_ingame": true,
            "self_verified": true,
            "self_game_creator": true,
            "others_name": "Them",
        })));
        assert!(loaded.save_settings);
        assert_eq!(loaded.self_name, "Me");
        assert!(loaded.self_apply_ingame);
        assert!(loaded.self_verified);
        assert!(loaded.self_game_creator);
        assert_eq!(loaded.others_name, "Them");
        assert!(!loaded.others_apply_ingame);
        assert!(loaded.enabled());
    }

    #[test]
    fn profile_rewrites_self_names_and_badge() {
        let s = spoofer(UsernameSpooferState {
            self_name: "New".to_owned(),
            self_apply_ingame: true,
            self_verified: true,
            ..UsernameSpooferState::default()
        });
        let body = br#"{"profileDetails":[{"userId":123,"isVerified":false,"names":{"username":"Main"}}]}"#;
        let rewritten = s
            .apply_response(
                "https://apis.roblox.com/v1/user/profiles/get-profiles",
                body,
            )
            .expect("rewritten");
        let value: Value = serde_json::from_slice(&rewritten).unwrap();
        let profile = &value["profileDetails"][0];
        assert_eq!(profile["names"]["username"], "New");
        assert_eq!(profile["names"]["alias"], "New");
        assert_eq!(profile["isVerified"], true);
    }

    #[test]
    fn blank_names_use_the_zero_width_sentinel() {
        let s = spoofer(UsernameSpooferState {
            self_name: String::new(),
            self_apply_ingame: true,
            ..UsernameSpooferState::default()
        });
        let body = br#"{"profileDetails":[{"userId":123,"names":{"username":"Main"}}]}"#;
        let rewritten = s.rewrite_profile_body(body).unwrap();
        let value: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(
            value["profileDetails"][0]["names"]["username"],
            EMPTY_NAME_SENTINEL
        );
    }

    #[test]
    fn other_players_only_get_the_configured_fields() {
        let s = spoofer(UsernameSpooferState {
            others_verified: true,
            ..UsernameSpooferState::default()
        });
        let body =
            br#"{"profileDetails":[{"userId":999,"names":{"username":"Other"}},{"userId":123,"names":{"username":"Main"}}]}"#;
        let rewritten = s.rewrite_profile_body(body).unwrap();
        let value: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(value["profileDetails"][0]["isVerified"], true);
        assert_eq!(value["profileDetails"][0]["names"]["username"], "Other");
        assert!(value["profileDetails"][1].get("isVerified").is_none());
    }

    #[test]
    fn unknown_ids_fall_back_to_the_username_comparison() {
        let mut s = spoofer(UsernameSpooferState {
            self_apply_ingame: true,
            self_name: "New".to_owned(),
            ..UsernameSpooferState::default()
        });
        s.set_current_user(None, "Main");
        let body = br#"{"profileDetails":[{"userId":5,"names":{"username":"Main"}}]}"#;
        let rewritten = s.rewrite_profile_body(body).unwrap();
        let value: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(value["profileDetails"][0]["names"]["username"], "New");
    }

    #[test]
    fn unchanged_or_unrelated_payloads_return_none() {
        let s = spoofer(UsernameSpooferState {
            self_verified: true,
            ..UsernameSpooferState::default()
        });
        let already = br#"{"profileDetails":[{"userId":123,"isVerified":true}]}"#;
        assert!(s.rewrite_profile_body(already).is_none());
        let unrelated = br#"{"data":[]}"#;
        assert!(s
            .apply_response("https://apis.roblox.com/other", unrelated)
            .is_none());
        assert!(s.rewrite_profile_body(b"not json").is_none());
    }

    #[test]
    fn gamejoin_creator_pairs_use_engine_and_web_value_styles() {
        let s = spoofer(UsernameSpooferState {
            self_game_creator: true,
            ..UsernameSpooferState::default()
        });
        let body = br#"{"game":{"CreatorId":9,"CreatorType":"Enum.CreatorType.Group","nested":[{"creatorId":8,"creatorType":"Group"},{"CreatorTargetId":7,"CreatorTypeEnum":"Group"}]}}"#;
        let rewritten = s
            .apply_response("https://gamejoin.roblox.com/v1/join-game-instance", body)
            .expect("gamejoin rewrite");
        let value: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(value["game"]["CreatorId"], 123);
        assert_eq!(value["game"]["CreatorType"], "Enum.CreatorType.User");
        assert_eq!(value["game"]["nested"][0]["creatorId"], 123);
        assert_eq!(value["game"]["nested"][0]["creatorType"], "User");
        assert_eq!(value["game"]["nested"][1]["CreatorTargetId"], 123);
        // A textual creator type always becomes the web API's "User" value;
        // only numeric creator types use the 0/1 engine mapping
        assert_eq!(value["game"]["nested"][1]["CreatorTypeEnum"], "User");
    }

    #[test]
    fn gamejoin_requires_an_authenticated_id() {
        let mut s = spoofer(UsernameSpooferState {
            self_game_creator: true,
            ..UsernameSpooferState::default()
        });
        s.set_current_user(None, "Main");
        let body = br#"{"CreatorId":9,"CreatorType":1}"#;
        assert!(s.rewrite_gamejoin_body(body).is_none());
    }

    #[test]
    fn gamejoin_without_creator_fields_is_left_alone() {
        let s = spoofer(UsernameSpooferState {
            self_game_creator: true,
            ..UsernameSpooferState::default()
        });
        assert!(s.rewrite_gamejoin_body(br#"{"status":"ok"}"#).is_none());
    }

    #[test]
    fn numeric_creator_types_zero_for_engine_and_one_for_web() {
        assert_eq!(
            creator_type_user_value(Some(&json!(1)), "CreatorType"),
            json!(0)
        );
        assert_eq!(
            creator_type_user_value(Some(&json!(2)), "creatorType"),
            json!(1)
        );
        assert_eq!(
            creator_type_user_value(Some(&json!(true)), "creatorType"),
            json!("User")
        );
        assert_eq!(creator_type_user_value(None, "CreatorType"), json!("User"));
    }
}
