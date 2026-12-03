//! Encrypted account storage and Roblox auth-ticket launches.
//!
//! Ports the non-GUI half of the account manager in
//! `gui/rando_stuff_tab.py` plus `utils/secure_tokens.py`:
//!
//! * `accounts.json` is a JSON array of `{username, cookie}` where `cookie` is
//!   an encrypted token (`fernet:<token>`), and `accounts.key` is the local
//!   Fernet key. The file format is byte-compatible with Python's
//!   `cryptography.fernet.Fernet` so both builds can read each other's stores.
//! * Key/user/browser imports, per-account validation, ordering and the
//!   deliberately selected account follow the Python rules.
//! * Launch URI composition mirrors `_build_roblox_player_uri`,
//!   `_build_place_launcher_url` and the place/private-server/job/follow/app
//!   builders, including Roblox's exact parameter order and encoding.
//!
//! No plaintext fallback exists: if the key cannot be created or a token fails
//! authentication, decryption returns no cookie.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use crate::paths::{accounts_file, accounts_key_file};
use crate::storage::write_json;

/// Prefix the Python store writes for Fernet-encrypted cookies.
pub const FERNET_PREFIX: &str = "fernet:";
/// Prefix Python writes on Windows DPAPI stores.
pub const DPAPI_PREFIX: &str = "dpapi:";
/// Fernet token version byte.
const TOKEN_VERSION: u8 = 0x80;
/// Fernet key length in bytes (16 signing + 16 encryption).
const KEY_LENGTH: usize = 32;
/// Minimum token length: version + timestamp + IV + one block + HMAC.
const MIN_TOKEN_LENGTH: usize = 1 + 8 + 16 + 16 + 32;

/// Roblox authenticated-user endpoint.
pub const AUTHENTICATED_USER_URL: &str = "https://users.roblox.com/v1/users/authenticated";
/// Roblox authentication-ticket endpoint.
pub const AUTH_TICKET_URL: &str = "https://auth.roblox.com/v1/authentication-ticket";

/// Errors from the account store and its crypto.
#[derive(Debug)]
pub enum AccountsError {
    /// A filesystem operation failed.
    Io(std::io::Error),
    /// The key file does not hold a valid Fernet key.
    InvalidKey,
    /// A token failed authentication or decoding.
    InvalidToken,
    /// The account data could not be encoded.
    Json(serde_json::Error),
    /// The JSON storage layer rejected the write.
    Storage(String),
    /// The requested account index does not exist.
    MissingAccount,
}

impl fmt::Display for AccountsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "account storage I/O failed: {error}"),
            Self::InvalidKey => write!(formatter, "account key is not a valid Fernet key"),
            Self::InvalidToken => write!(formatter, "account token failed authentication"),
            Self::Json(error) => write!(formatter, "account JSON failed: {error}"),
            Self::Storage(message) => write!(formatter, "account storage failed: {message}"),
            Self::MissingAccount => write!(formatter, "account index out of range"),
        }
    }
}

impl std::error::Error for AccountsError {}

impl From<std::io::Error> for AccountsError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for AccountsError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

/// A Fernet key: 32 random bytes, base64url-encoded on disk.
#[derive(Clone, PartialEq, Eq)]
pub struct FernetKey {
    bytes: [u8; KEY_LENGTH],
}

impl fmt::Debug for FernetKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FernetKey(<redacted>)")
    }
}

impl FernetKey {
    /// Parse an encoded key (base64url, with or without padding).
    pub fn from_encoded(encoded: &str) -> Result<Self, AccountsError> {
        let trimmed = encoded.trim();
        let decoded = URL_SAFE
            .decode(trimmed)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
            .map_err(|_| AccountsError::InvalidKey)?;
        let bytes: [u8; KEY_LENGTH] = decoded.try_into().map_err(|_| AccountsError::InvalidKey)?;
        Ok(Self { bytes })
    }

    /// Generate a fresh random key from the operating system.
    pub fn generate() -> Result<Self, AccountsError> {
        let mut bytes = [0u8; KEY_LENGTH];
        File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        Ok(Self { bytes })
    }

    /// Read `path`, creating a 0600 key file when it is absent.
    pub fn load_or_create(path: &Path) -> Result<Self, AccountsError> {
        if path.exists() {
            return Self::from_encoded(&fs::read_to_string(path)?);
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let key = Self::generate()?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(key.encoded().as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(key)
    }

    /// Read an existing key without creating one.
    pub fn load(path: &Path) -> Result<Self, AccountsError> {
        Self::from_encoded(&fs::read_to_string(path)?)
    }

    /// Base64url encoding used by the key file.
    #[must_use]
    pub fn encoded(&self) -> String {
        URL_SAFE.encode(self.bytes)
    }

    fn signing_key(&self) -> &[u8] {
        &self.bytes[..16]
    }

    fn encryption_key(&self) -> &[u8] {
        &self.bytes[16..]
    }

    /// Encrypt UTF-8 text into a Fernet token (version, timestamp, IV,
    /// AES-128-CBC ciphertext, HMAC-SHA256), base64url-encoded.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, AccountsError> {
        let mut iv = [0u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut iv)?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);

        let ciphertext = cbc::Encryptor::<aes::Aes128>::new_from_slices(self.encryption_key(), &iv)
            .map_err(|_| AccountsError::InvalidKey)?
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());

        let mut token = Vec::with_capacity(MIN_TOKEN_LENGTH + ciphertext.len());
        token.push(TOKEN_VERSION);
        token.extend_from_slice(&timestamp.to_be_bytes());
        token.extend_from_slice(&iv);
        token.extend_from_slice(&ciphertext);
        let signature = self.signature(&token)?;
        token.extend_from_slice(&signature);
        Ok(URL_SAFE.encode(token))
    }

    /// Verify and decrypt a Fernet token.
    pub fn decrypt(&self, token: &str) -> Result<String, AccountsError> {
        let decoded = URL_SAFE
            .decode(token.trim())
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(token.trim()))
            .map_err(|_| AccountsError::InvalidToken)?;
        if decoded.len() < MIN_TOKEN_LENGTH || decoded[0] != TOKEN_VERSION {
            return Err(AccountsError::InvalidToken);
        }
        let signature_start = decoded.len() - 32;
        let (signed, signature) = decoded.split_at(signature_start);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.signing_key())
            .map_err(|_| AccountsError::InvalidKey)?;
        mac.update(signed);
        mac.verify_slice(signature)
            .map_err(|_| AccountsError::InvalidToken)?;

        let iv = &signed[9..25];
        let ciphertext = &signed[25..];
        let mut buffer = ciphertext.to_vec();
        let plaintext = cbc::Decryptor::<aes::Aes128>::new_from_slices(self.encryption_key(), iv)
            .map_err(|_| AccountsError::InvalidKey)?
            .decrypt_padded_vec_mut::<Pkcs7>(&mut buffer)
            .map_err(|_| AccountsError::InvalidToken)?;
        String::from_utf8(plaintext).map_err(|_| AccountsError::InvalidToken)
    }

    fn signature(&self, signed: &[u8]) -> Result<[u8; 32], AccountsError> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.signing_key())
            .map_err(|_| AccountsError::InvalidKey)?;
        mac.update(signed);
        let bytes = mac.finalize().into_bytes();
        let mut signature = [0u8; 32];
        signature.copy_from_slice(&bytes);
        Ok(signature)
    }
}

/// Encrypt a cookie for `accounts.json`, creating the key file when needed.
pub fn encrypt_token(token: &str, key_file: &Path) -> Result<String, AccountsError> {
    let key = FernetKey::load_or_create(key_file)?;
    let encrypted = key.encrypt(token)?;
    Ok(format!("{FERNET_PREFIX}{encrypted}"))
}

/// Decrypt a stored cookie. `None` means no usable local backend/token.
///
/// Mirrors Python on macOS: `dpapi:` tokens and unprefixed legacy values have
/// no backend here and therefore decrypt to `None` instead of plaintext.
#[must_use]
pub fn decrypt_token(stored: &str, key_file: &Path) -> Option<String> {
    let token = stored.trim();
    let encoded = token.strip_prefix(FERNET_PREFIX)?;
    let key = FernetKey::load(key_file).ok()?;
    key.decrypt(encoded).ok()
}

/// One entry of `accounts.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// Roblox username shown in the account list.
    pub username: String,
    /// Encrypted cookie (`fernet:<token>`) exactly as stored on disk.
    pub cookie: String,
}

impl Account {
    /// Account with trimmed fields as validated by the store.
    #[must_use]
    pub fn new(username: &str, stored_cookie: &str) -> Self {
        Self {
            username: username.to_owned(),
            cookie: stored_cookie.to_owned(),
        }
    }
}

/// Result of importing a browser/manual login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportOutcome {
    /// Appended at this index.
    Added(usize),
    /// Replaced the existing entry with the same username.
    Replaced(usize),
}

/// A login discovered outside Fleasion (browser cookie store, manual export).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserLogin {
    /// Plain `.ROBLOSECURITY` value.
    pub cookie: String,
    /// Human-readable source (`Chrome`, `Safari`, `manual`, ...).
    pub source: String,
}

impl BrowserLogin {
    /// Validate the cookie shape and keep the trimmed value.
    pub fn new(cookie: &str, source: &str) -> Result<Self, AccountsError> {
        let cookie = normalize_cookie(cookie).ok_or(AccountsError::InvalidToken)?;
        Ok(Self {
            cookie,
            source: source.trim().to_owned(),
        })
    }
}

/// Trim whitespace/newlines and reject empty or non-ASCII cookies.
#[must_use]
pub fn normalize_cookie(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() || trimmed.len() > 16_384 {
        return None;
    }
    if trimmed.chars().any(|character| character.is_whitespace()) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Whether a value looks like a `.ROBLOSECURITY` cookie or warning blob.
///
/// Roblox exports are either the raw value or
/// `_|WARNING:-DO-NOT-SHARE-THIS...|_` followed by base64 data. Both are
/// accepted; empty and whitespace-containing values are not.
#[must_use]
pub fn cookie_shape_valid(cookie: &str) -> bool {
    normalize_cookie(cookie).is_some_and(|value| value.len() >= 16)
}

/// Usernames must be non-empty, single-line and at most 64 characters.
#[must_use]
pub fn username_valid(username: &str) -> bool {
    let trimmed = username.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 64
        && !trimmed.chars().any(|character| character.is_control())
}

/// Encrypted account list backed by `accounts.json` and `accounts.key`.
#[derive(Debug)]
pub struct AccountStore {
    path: PathBuf,
    key_path: PathBuf,
    accounts: Vec<Account>,
    key: Option<FernetKey>,
    corrupt: bool,
    load_error: Option<String>,
    selected: Option<usize>,
}

impl AccountStore {
    /// Store at the platform `accounts.json` / `accounts.key` paths.
    #[must_use]
    pub fn load() -> Self {
        Self::at(accounts_file(), accounts_key_file())
    }

    /// Store at explicit paths (tests, portable installs).
    #[must_use]
    pub fn at(path: PathBuf, key_path: PathBuf) -> Self {
        let mut store = Self {
            path,
            key_path,
            accounts: Vec::new(),
            key: None,
            corrupt: false,
            load_error: None,
            selected: None,
        };
        store.reload();
        store
    }

    /// Re-read the file.
    ///
    /// Python ignores `OSError`, `UnicodeError` and `JSONDecodeError` and
    /// treats the list as empty without modifying the file; a later save
    /// rewrites it. The same file is left in place here and `corrupt()` reports
    /// the condition so the UI can warn.
    pub fn reload(&mut self) {
        self.accounts.clear();
        self.corrupt = false;
        self.load_error = None;
        self.selected = None;
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                self.corrupt = true;
                self.load_error = Some(error.to_string());
                return;
            }
        };
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(error) => {
                self.corrupt = true;
                self.load_error = Some(error.to_string());
                return;
            }
        };
        let value: Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                self.corrupt = true;
                self.load_error = Some(error.to_string());
                return;
            }
        };
        let Some(items) = value.as_array() else {
            self.corrupt = true;
            self.load_error = Some("accounts.json is not an array".to_owned());
            return;
        };
        for item in items {
            let Some(object) = item.as_object() else {
                self.corrupt = true;
                continue;
            };
            let username = object
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let cookie = object
                .get("cookie")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if username.is_empty() && cookie.is_empty() {
                self.corrupt = true;
                continue;
            }
            self.accounts.push(Account { username, cookie });
        }
    }

    /// Path of the account list.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Path of the Fernet key.
    #[must_use]
    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    /// Loaded accounts in display order.
    #[must_use]
    pub fn accounts(&self) -> &[Account] {
        &self.accounts
    }

    /// Number of stored accounts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    /// Whether the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    /// Whether the file was unreadable, not JSON, or contained unusable rows.
    #[must_use]
    pub fn corrupt(&self) -> bool {
        self.corrupt
    }

    /// Parser/IO detail for the last load failure.
    #[must_use]
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// Encrypt a plaintext cookie with the local key, creating it if needed.
    pub fn encrypt_cookie(&mut self, plaintext: &str) -> Result<String, AccountsError> {
        let key = match &self.key {
            Some(key) => key.clone(),
            None => {
                let key = FernetKey::load_or_create(&self.key_path)?;
                self.key = Some(key.clone());
                key
            }
        };
        Ok(format!("{FERNET_PREFIX}{}", key.encrypt(plaintext)?))
    }

    /// Decrypt one stored entry; `None` for unsupported or tampered tokens.
    #[must_use]
    pub fn decrypt_cookie(&self, account: &Account) -> Option<String> {
        decrypt_token(&account.cookie, &self.key_path)
    }

    /// Decrypt the account at `index`.
    #[must_use]
    pub fn cookie_at(&self, index: usize) -> Option<String> {
        self.accounts
            .get(index)
            .and_then(|account| self.decrypt_cookie(account))
    }

    /// Append a new account (Python's Add Account allows duplicates).
    pub fn add(&mut self, username: &str, cookie: &str) -> Result<usize, AccountsError> {
        let username = validated_username(username)?;
        let cookie = normalize_cookie(cookie).ok_or(AccountsError::InvalidToken)?;
        let stored = self.encrypt_cookie(&cookie)?;
        self.accounts.push(Account::new(&username, &stored));
        Ok(self.accounts.len() - 1)
    }

    /// Update an existing entry in place (Python's Change Cookie).
    pub fn update(
        &mut self,
        index: usize,
        username: &str,
        cookie: &str,
    ) -> Result<(), AccountsError> {
        let username = validated_username(username)?;
        let cookie = normalize_cookie(cookie).ok_or(AccountsError::InvalidToken)?;
        if index >= self.accounts.len() {
            return Err(AccountsError::MissingAccount);
        }
        let stored = self.encrypt_cookie(&cookie)?;
        self.accounts[index] = Account::new(&username, &stored);
        Ok(())
    }

    /// Import a browser/manual login, replacing the same username in place.
    pub fn import_login(
        &mut self,
        username: &str,
        login: &BrowserLogin,
    ) -> Result<ImportOutcome, AccountsError> {
        let username = validated_username(username)?;
        let stored = self.encrypt_cookie(&login.cookie)?;
        if let Some(index) = self
            .accounts
            .iter()
            .position(|account| account.username == username)
        {
            self.accounts[index] = Account::new(&username, &stored);
            return Ok(ImportOutcome::Replaced(index));
        }
        self.accounts.push(Account::new(&username, &stored));
        Ok(ImportOutcome::Added(self.accounts.len() - 1))
    }

    /// Remove one entry (Python's Remove).
    pub fn remove(&mut self, index: usize) -> Result<Account, AccountsError> {
        if index >= self.accounts.len() {
            return Err(AccountsError::MissingAccount);
        }
        let account = self.accounts.remove(index);
        if self.selected.is_some_and(|selected| selected == index) {
            self.selected = None;
        } else if let Some(selected) = self.selected {
            if selected > index {
                self.selected = Some(selected - 1);
            }
        }
        Ok(account)
    }

    /// Move an entry to another position (drag-and-drop ordering).
    pub fn move_account(&mut self, from: usize, to: usize) -> Result<(), AccountsError> {
        if from >= self.accounts.len() || to >= self.accounts.len() {
            return Err(AccountsError::MissingAccount);
        }
        if from == to {
            return Ok(());
        }
        let account = self.accounts.remove(from);
        self.accounts.insert(to, account);
        self.selected = match self.selected {
            Some(selected) if selected == from => Some(to),
            Some(selected) => Some(remap_index(selected, from, to)),
            None => None,
        };
        Ok(())
    }

    /// Mark the deliberately selected account; selection is session state and
    /// is not persisted (Python keeps `_last_switched_account` in memory).
    pub fn select(&mut self, index: usize) -> Result<(), AccountsError> {
        if index >= self.accounts.len() {
            return Err(AccountsError::MissingAccount);
        }
        self.selected = Some(index);
        Ok(())
    }

    /// Clear the deliberate selection.
    pub fn clear_selection(&mut self) {
        self.selected = None;
    }

    /// Selected account index.
    #[must_use]
    pub fn selected_index(&self) -> Option<usize> {
        self.selected
    }

    /// Selected account, when still present.
    #[must_use]
    pub fn selected_account(&self) -> Option<&Account> {
        self.selected.and_then(|index| self.accounts.get(index))
    }

    /// Persist the list atomically with owner-only permissions.
    pub fn save(&self) -> Result<(), AccountsError> {
        let value = serde_json::to_value(&self.accounts)?;
        write_json(&self.path, &value)
            .map_err(|error| AccountsError::Storage(error.to_string()))?;
        fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
}

fn remap_index(index: usize, from: usize, to: usize) -> usize {
    if from < to && index > from && index <= to {
        index - 1
    } else if to < from && index >= to && index < from {
        index + 1
    } else {
        index
    }
}

fn validated_username(username: &str) -> Result<String, AccountsError> {
    if !username_valid(username) {
        return Err(AccountsError::InvalidToken);
    }
    Ok(username.trim().to_owned())
}

/// A Roblox account returned by the authenticated-user endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedUser {
    /// Numeric user ID.
    pub id: i64,
    /// Account name.
    pub name: String,
    /// Display name, when present.
    pub display_name: String,
}

/// Offline/online cookie validation result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CookieValidation {
    /// Roblox accepted the cookie.
    Valid(AuthenticatedUser),
    /// Roblox rejected the cookie (401/403).
    Invalid,
    /// The check could not be completed (network, unexpected status).
    Inconclusive(String),
}

/// Errors from the auth-ticket HTTP client.
#[derive(Debug)]
pub enum AuthError {
    /// The HTTP client could not be built.
    Client(String),
    /// The request failed at the transport level.
    Http(String),
    /// Roblox returned an unexpected status.
    Status(u16),
    /// The expected response header/body was missing.
    Missing(&'static str),
    /// The response JSON did not have the expected shape.
    Json,
}

impl fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(message) => write!(formatter, "auth client failed: {message}"),
            Self::Http(message) => write!(formatter, "auth request failed: {message}"),
            Self::Status(status) => write!(formatter, "Roblox returned HTTP {status}"),
            Self::Missing(item) => write!(formatter, "Roblox response omitted {item}"),
            Self::Json => formatter.write_str("unexpected Roblox JSON"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Blocking Roblox auth client that never goes through a system proxy.
pub struct AuthClient {
    client: reqwest::blocking::Client,
    cookie: String,
}

impl AuthClient {
    /// Build a client for one cookie (10 s timeout, no proxies, rustls only).
    pub fn new(cookie: &str) -> Result<Self, AuthError> {
        let cookie = normalize_cookie(cookie).ok_or(AuthError::Missing("a valid cookie"))?;
        crate::cache::names::install_crypto_provider();
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .map_err(|error| AuthError::Client(error.to_string()))?;
        Ok(Self { client, cookie })
    }

    /// The cookie this client uses.
    #[must_use]
    pub fn cookie(&self) -> &str {
        &self.cookie
    }

    fn cookie_header(&self) -> String {
        format!(".ROBLOSECURITY={}", self.cookie)
    }

    /// `GET /v1/users/authenticated`, Python's account validation call.
    pub fn authenticated_user(&self) -> Result<AuthenticatedUser, AuthError> {
        let response = self
            .client
            .get(AUTHENTICATED_USER_URL)
            .header(reqwest::header::COOKIE, self.cookie_header())
            .send()
            .map_err(|error| AuthError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(AuthError::Status(status));
        }
        let value: Value = response.json().map_err(|_| AuthError::Json)?;
        let id = value
            .get("id")
            .and_then(Value::as_i64)
            .ok_or(AuthError::Json)?;
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .ok_or(AuthError::Json)?
            .to_owned();
        let display_name = value
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or(&name)
            .to_owned();
        Ok(AuthenticatedUser {
            id,
            name,
            display_name,
        })
    }

    /// Validate a cookie for import (Python's `validate_roblosecurity_for_import`).
    pub fn validate(&self) -> CookieValidation {
        match self.authenticated_user() {
            Ok(user) => CookieValidation::Valid(user),
            Err(AuthError::Status(401 | 403)) => CookieValidation::Invalid,
            Err(error) => CookieValidation::Inconclusive(error.to_string()),
        }
    }

    /// `POST /v1/authentication-ticket`, retrying once with the CSRF token.
    pub fn fetch_auth_ticket(&self) -> Result<String, AuthError> {
        let request = |csrf: Option<&str>| {
            let mut builder = self
                .client
                .post(AUTH_TICKET_URL)
                .header(reqwest::header::COOKIE, self.cookie_header())
                .header(reqwest::header::REFERER, "https://www.roblox.com")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .json(&serde_json::json!({}));
            if let Some(token) = csrf {
                builder = builder.header("X-CSRF-TOKEN", token);
            }
            builder.send()
        };

        let mut response = request(None).map_err(|error| AuthError::Http(error.to_string()))?;
        if response.status().as_u16() == 403 {
            let csrf = response
                .headers()
                .get("x-csrf-token")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            if let Some(csrf) = csrf {
                response =
                    request(Some(&csrf)).map_err(|error| AuthError::Http(error.to_string()))?;
            }
        }
        if response.status().as_u16() != 200 {
            return Err(AuthError::Status(response.status().as_u16()));
        }
        response
            .headers()
            .get("rbx-authentication-ticket")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
            .ok_or(AuthError::Missing("RBX-Authentication-Ticket"))
    }
}

/// Launch modes understood by `roblox-player:` URIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchMode {
    /// Normal game launch (`launchmode:play`).
    Play,
    /// Client-only launch (`launchmode:app`).
    App,
}

impl LaunchMode {
    /// Value written after `launchmode:`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Play => "play",
            Self::App => "app",
        }
    }
}

/// Roblox `PlaceLauncher.ashx` request kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceRequest {
    /// Join any server for a place.
    Game,
    /// Join a specific server (`gameId`).
    GameJob,
    /// Join a private server (`accessCode`/`linkCode`).
    PrivateGame,
    /// Follow a user into their current server.
    FollowUser,
}

impl PlaceRequest {
    /// Value written as the `request` parameter.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Game => "RequestGame",
            Self::GameJob => "RequestGameJob",
            Self::PrivateGame => "RequestPrivateGame",
            Self::FollowUser => "RequestFollowUser",
        }
    }
}

/// Stable identifiers used in launch URLs; tests can pin them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchIds {
    /// `browserTrackerId`.
    pub tracker_id: u64,
    /// `joinAttemptId` (UUID v4).
    pub join_attempt_id: String,
    /// `launchtime` in milliseconds.
    pub launch_time_ms: i64,
}

impl LaunchIds {
    /// Identifiers with explicit values.
    #[must_use]
    pub fn new(tracker_id: u64, join_attempt_id: &str, launch_time_ms: i64) -> Self {
        Self {
            tracker_id,
            join_attempt_id: join_attempt_id.to_owned(),
            launch_time_ms,
        }
    }

    /// Random tracker/UUID plus the current launch time, as Python generates.
    pub fn generate() -> Result<Self, AccountsError> {
        let mut random = [0u8; 26];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let mut tracker_bytes = [0u8; 8];
        tracker_bytes.copy_from_slice(&random[..8]);
        let tracker = 10_000_000_000 + u64::from_be_bytes(tracker_bytes) % 90_000_000_000;
        Ok(Self {
            tracker_id: tracker,
            join_attempt_id: uuid_v4(&random[8..24]),
            launch_time_ms: now_millis(),
        })
    }
}

fn uuid_v4(bytes: &[u8]) -> String {
    let mut value = [0u8; 16];
    for (index, byte) in bytes.iter().take(16).enumerate() {
        value[index] = *byte;
    }
    value[6] = (value[6] & 0x0f) | 0x40;
    value[8] = (value[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        value[0],
        value[1],
        value[2],
        value[3],
        value[4],
        value[5],
        value[6],
        value[7],
        value[8],
        value[9],
        value[10],
        value[11],
        value[12],
        value[13],
        value[14],
        value[15],
    )
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// `roblox-player:` URI pieces for one launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlayerUriOptions {
    /// Play or app launch.
    pub mode: LaunchMode,
    /// Pre-encoded `placelauncherurl` value (empty omits the field).
    pub place_launcher_url: String,
    /// Optional `browsertrackerid`.
    pub tracker_id: Option<u64>,
    /// `launchtime` in milliseconds.
    pub launch_time_ms: i64,
}

/// Build the URI exactly like Python's `_build_roblox_player_uri`.
#[must_use]
pub fn build_roblox_player_uri(ticket: &str, options: &PlayerUriOptions) -> String {
    let mut parts = vec![
        "roblox-player:1".to_owned(),
        format!("launchmode:{}", options.mode.as_str()),
        format!("gameinfo:{ticket}"),
        format!("launchtime:{}", options.launch_time_ms),
    ];
    if !options.place_launcher_url.is_empty() {
        parts.push(format!(
            "placelauncherurl:{}",
            percent_encode(&options.place_launcher_url, false)
        ));
    }
    if let Some(tracker) = options.tracker_id {
        parts.push(format!("browsertrackerid:{tracker}"));
    }
    parts.extend([
        "robloxLocale:en_us".to_owned(),
        "gameLocale:en_us".to_owned(),
        "channel:".to_owned(),
        "LaunchExp:InApp".to_owned(),
    ]);
    parts.join("+")
}

/// Build `https://www.roblox.com/Game/PlaceLauncher.ashx?...` with Python's
/// parameter order and `urlencode` encoding.
#[must_use]
pub fn build_place_launcher_url(
    place_id: &str,
    request: PlaceRequest,
    ids: &LaunchIds,
    job_id: &str,
    access_code: &str,
    link_code: &str,
) -> String {
    let mut params: Vec<(&str, String)> = vec![
        ("request", request.as_str().to_owned()),
        ("browserTrackerId", ids.tracker_id.to_string()),
        ("placeId", place_id.to_owned()),
        ("joinAttemptId", ids.join_attempt_id.clone()),
    ];
    if !job_id.is_empty() {
        params.push(("gameId", job_id.to_owned()));
    }
    if !access_code.is_empty() {
        params.push(("accessCode", access_code.to_owned()));
    }
    if !link_code.is_empty() {
        params.push(("linkCode", link_code.to_owned()));
    }
    let query: Vec<String> = params
        .into_iter()
        .map(|(key, value)| format!("{}={}", form_encode(key), form_encode(&value)))
        .collect();
    format!(
        "https://www.roblox.com/Game/PlaceLauncher.ashx?{}",
        query.join("&")
    )
}

/// Launch URI for a place, optionally joining a specific server.
#[must_use]
pub fn build_place_launch_uri(
    ticket: &str,
    place_id: &str,
    job_id: &str,
    ids: &LaunchIds,
) -> String {
    let request = if job_id.is_empty() {
        PlaceRequest::Game
    } else {
        PlaceRequest::GameJob
    };
    let launcher = build_place_launcher_url(place_id, request, ids, job_id, "", "");
    build_roblox_player_uri(
        ticket,
        &PlayerUriOptions {
            mode: LaunchMode::Play,
            place_launcher_url: launcher,
            tracker_id: Some(ids.tracker_id),
            launch_time_ms: ids.launch_time_ms,
        },
    )
}

/// Launch URI for a private server (`accessCode` and `linkCode`).
#[must_use]
pub fn build_private_server_launch_uri(
    ticket: &str,
    place_id: &str,
    access_code: &str,
    link_code: &str,
    ids: &LaunchIds,
) -> String {
    let launcher = build_place_launcher_url(
        place_id,
        PlaceRequest::PrivateGame,
        ids,
        "",
        access_code,
        link_code,
    );
    build_roblox_player_uri(
        ticket,
        &PlayerUriOptions {
            mode: LaunchMode::Play,
            place_launcher_url: launcher,
            tracker_id: Some(ids.tracker_id),
            launch_time_ms: ids.launch_time_ms,
        },
    )
}

/// Launch URI that follows `user_id` into their current server.
#[must_use]
pub fn build_follow_launch_uri(ticket: &str, user_id: u64, ids: &LaunchIds) -> String {
    let launcher = format!(
        "https://www.roblox.com/Game/PlaceLauncher.ashx?request=RequestFollowUser&browserTrackerId={}&userId={}&joinAttemptId={}&joinAttemptOrigin=followUser",
        ids.tracker_id,
        user_id,
        form_encode(&ids.join_attempt_id)
    );
    build_roblox_player_uri(
        ticket,
        &PlayerUriOptions {
            mode: LaunchMode::Play,
            place_launcher_url: launcher,
            tracker_id: Some(ids.tracker_id),
            launch_time_ms: ids.launch_time_ms,
        },
    )
}

/// Client-only launch URI (no place).
#[must_use]
pub fn build_app_launch_uri(ticket: &str, launch_time_ms: i64) -> String {
    build_roblox_player_uri(
        ticket,
        &PlayerUriOptions {
            mode: LaunchMode::App,
            place_launcher_url: String::new(),
            tracker_id: None,
            launch_time_ms,
        },
    )
}

/// Replace only the expiring `gameinfo:` ticket while keeping every other
/// field (Python's `refresh_authenticated_launch_uri`).
pub fn refresh_authenticated_launch_uri(uri: &str, ticket: &str) -> Result<String, &'static str> {
    let marker = "+gameinfo:";
    let start = uri
        .find(marker)
        .ok_or("invalid authenticated Roblox launch request")?
        + marker.len();
    let end = uri[start..]
        .find('+')
        .map(|offset| start + offset)
        .ok_or("invalid authenticated Roblox launch request")?;
    if ticket.is_empty() {
        return Err("empty auth ticket");
    }
    Ok(format!("{}{}{}", &uri[..start], ticket, &uri[end..]))
}

/// Parse a game link or plain ID into `(place_id, link_code)`.
///
/// Accepts `1818`, `https://www.roblox.com/games/1818/Name` and private-server
/// links carrying `privateServerLinkCode`.
#[must_use]
pub fn parse_game_link(link: &str) -> (Option<String>, Option<String>) {
    let link = link.trim();
    if link.is_empty() {
        return (None, None);
    }
    if link.chars().all(|character| character.is_ascii_digit()) {
        return (Some(link.to_owned()), None);
    }
    let Ok(parsed) = url::Url::parse(link) else {
        return (None, None);
    };
    let link_code = parsed
        .query_pairs()
        .find(|(key, _)| key == "privateServerLinkCode")
        .map(|(_, value)| value.into_owned());
    let parts: Vec<&str> = parsed
        .path_segments()
        .map(|segments| segments.filter(|part| !part.is_empty()).collect())
        .unwrap_or_default();
    if let Some(index) = parts.iter().position(|part| *part == "games") {
        if let Some(place) = parts.get(index + 1) {
            if !place.is_empty() && place.chars().all(|character| character.is_ascii_digit()) {
                return (Some((*place).to_owned()), link_code);
            }
        }
    }
    (None, None)
}

/// Return the UUID inside a job-id string, dropping `JoinGame=…` prefixes.
///
/// Python returns the raw input when no UUID is present unless the value looks
/// like a `JoinPlace/JoinGame/JoinPrivateGame` expression, which yields empty.
#[must_use]
pub fn extract_job_id(raw: &str) -> String {
    let raw = raw.trim();
    if let Some(uuid) = find_uuid(raw) {
        return uuid;
    }
    let lowered = raw.to_ascii_lowercase();
    if ["joinplace", "joingame", "joinprivategame"]
        .iter()
        .any(|needle| lowered.contains(needle))
        && (lowered.contains('=') || lowered.contains(':'))
    {
        return String::new();
    }
    raw.to_owned()
}

fn find_uuid(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if !text.is_ascii() || bytes.len() < 36 {
        return None;
    }
    for start in 0..=bytes.len() - 36 {
        let candidate = &text[start..start + 36];
        if is_uuid(candidate) {
            return Some(candidate.to_owned());
        }
    }
    None
}

fn is_uuid(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return false;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Percent-encode a value for a `roblox-player:` field.
///
/// `space_as_plus` selects `urlencode` semantics (query values) versus
/// `quote(..., safe='')` semantics (the whole launcher URL).
#[must_use]
pub fn percent_encode(value: &str, space_as_plus: bool) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(*byte));
            }
            b' ' if space_as_plus => encoded.push('+'),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn form_encode(value: &str) -> String {
    percent_encode(value, true)
}

/// Every `placeId` mentioned in launch inputs, de-duplicated in order.
#[must_use]
pub fn launch_place_candidates(link: &str, subplace: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut places = Vec::new();
    for value in [parse_game_link(link).0, parse_game_link(subplace).0] {
        if let Some(place) = value {
            if seen.insert(place.clone()) {
                places.push(place);
            }
        }
    }
    places
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    fn fixed_ids() -> LaunchIds {
        LaunchIds::new(
            12_345_678_901,
            "11111111-2222-4333-8444-555555555555",
            1_700_000_000_000,
        )
    }

    #[test]
    fn fernet_round_trips_and_rejects_tampering() {
        let key = FernetKey::generate().unwrap();
        let token = key.encrypt("cookie value").unwrap();
        assert_eq!(key.decrypt(&token).unwrap(), "cookie value");

        let mut tampered = token.clone().into_bytes();
        let position = tampered.len() / 2;
        tampered[position] = if tampered[position] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(matches!(
            key.decrypt(&tampered),
            Err(AccountsError::InvalidToken)
        ));

        let other = FernetKey::generate().unwrap();
        assert!(matches!(
            other.decrypt(&token),
            Err(AccountsError::InvalidToken)
        ));
    }

    #[test]
    fn fernet_rejects_bad_versions_and_truncation() {
        let key = FernetKey::generate().unwrap();
        let token = key.encrypt("x").unwrap();
        let decoded = URL_SAFE.decode(token).unwrap();
        let mut wrong = decoded.clone();
        wrong[0] = 0x81;
        assert!(key.decrypt(&URL_SAFE.encode(wrong)).is_err());
        assert!(key.decrypt(&URL_SAFE.encode(&decoded[..20])).is_err());
        assert!(key.decrypt("not base64 !!").is_err());
    }

    #[test]
    fn key_file_is_created_owner_only_and_reused() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("keys/accounts.key");
        let key = FernetKey::load_or_create(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let reloaded = FernetKey::load_or_create(&path).unwrap();
        assert_eq!(key, reloaded);
    }

    #[test]
    fn store_persists_encrypted_cookies_with_private_permissions() {
        let dir = tempdir().unwrap();
        let mut store = AccountStore::at(
            dir.path().join("accounts.json"),
            dir.path().join("accounts.key"),
        );
        store
            .add("alice", "_|WARNING:-DO-NOT-SHARE-abc123")
            .unwrap();
        store.add("bob", "second-cookie-value-123456").unwrap();
        store.save().unwrap();

        let raw = fs::read_to_string(store.path()).unwrap();
        assert!(!raw.contains("abc123"));
        assert!(raw.contains("fernet:"));
        assert_eq!(
            fs::metadata(store.path()).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let mut loaded = AccountStore::at(
            dir.path().join("accounts.json"),
            dir.path().join("accounts.key"),
        );
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.accounts()[0].username, "alice");
        assert_eq!(
            loaded.cookie_at(0).as_deref(),
            Some("_|WARNING:-DO-NOT-SHARE-abc123")
        );
        loaded.select(1).unwrap();
        assert_eq!(loaded.selected_account().unwrap().username, "bob");
    }

    #[test]
    fn corrupt_store_is_treated_as_empty_and_recovered_on_save() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("accounts.json");
        fs::write(&path, "{not json").unwrap();
        let mut store = AccountStore::at(path.clone(), dir.path().join("accounts.key"));
        assert!(store.is_empty());
        assert!(store.corrupt());
        assert!(store.load_error().is_some());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{not json");

        store.add("carol", "cookie-value-123456").unwrap();
        store.save().unwrap();
        let recovered = AccountStore::at(path, dir.path().join("accounts.key"));
        assert!(!recovered.corrupt());
        assert_eq!(recovered.len(), 1);
    }

    #[test]
    fn import_replaces_same_username_and_appends_new_ones() {
        let dir = tempdir().unwrap();
        let mut store = AccountStore::at(
            dir.path().join("accounts.json"),
            dir.path().join("accounts.key"),
        );
        let first = BrowserLogin::new("cookie-one-1234567890", "Chrome").unwrap();
        assert_eq!(
            store.import_login("dave", &first).unwrap(),
            ImportOutcome::Added(0)
        );
        let replacement = BrowserLogin::new("cookie-two-1234567890", "Safari").unwrap();
        assert_eq!(
            store.import_login("dave", &replacement).unwrap(),
            ImportOutcome::Replaced(0)
        );
        assert_eq!(store.len(), 1);
        assert_eq!(store.cookie_at(0).as_deref(), Some("cookie-two-1234567890"));
    }

    #[test]
    fn remove_reorder_and_selection_follow_the_list() {
        let dir = tempdir().unwrap();
        let mut store = AccountStore::at(
            dir.path().join("accounts.json"),
            dir.path().join("accounts.key"),
        );
        store.add("a", "cookie-a-1234567890").unwrap();
        store.add("b", "cookie-b-1234567890").unwrap();
        store.add("c", "cookie-c-1234567890").unwrap();
        store.select(1).unwrap();
        store.move_account(1, 2).unwrap();
        assert_eq!(store.selected_index(), Some(2));
        let names: Vec<&str> = store
            .accounts()
            .iter()
            .map(|a| a.username.as_str())
            .collect();
        assert_eq!(names, vec!["a", "c", "b"]);
        store.remove(0).unwrap();
        assert_eq!(store.selected_index(), Some(1));
        assert_eq!(store.selected_account().unwrap().username, "b");
        assert!(store.remove(9).is_err());
    }

    #[test]
    fn validation_rejects_empty_and_multiline_values() {
        assert!(cookie_shape_valid("_|WARNING:-DO-NOT-SHARE-value"));
        assert!(!cookie_shape_valid("   "));
        assert!(!cookie_shape_valid("short"));
        assert!(username_valid("alice"));
        assert!(!username_valid(" bad\nname "));
        assert!(!username_valid(""));
        assert_eq!(normalize_cookie(" abc "), Some("abc".to_owned()));
        assert_eq!(normalize_cookie("a b"), None);
        assert!(BrowserLogin::new("", "Chrome").is_err());
    }

    #[test]
    fn game_links_parse_like_python() {
        assert_eq!(parse_game_link("1818"), (Some("1818".to_owned()), None));
        assert_eq!(
            parse_game_link("https://www.roblox.com/games/1818/Classic-Crossroads"),
            (Some("1818".to_owned()), None)
        );
        assert_eq!(
            parse_game_link("https://www.roblox.com/games/1818/Name?privateServerLinkCode=ABC123"),
            (Some("1818".to_owned()), Some("ABC123".to_owned()))
        );
        assert_eq!(parse_game_link("not a link"), (None, None));
        assert_eq!(parse_game_link(""), (None, None));
    }

    #[test]
    fn job_ids_extract_uuids_and_drop_join_prefixes() {
        let uuid = "11111111-2222-4333-8444-555555555555";
        assert_eq!(extract_job_id(uuid), uuid);
        assert_eq!(extract_job_id(&format!("JoinGame={uuid} ")), uuid);
        assert_eq!(extract_job_id("JoinPrivateGame=abc"), "");
        assert_eq!(extract_job_id("custom-job"), "custom-job");
        assert_eq!(extract_job_id("  "), "");
    }

    #[test]
    fn player_uri_matches_python_field_order() {
        let uri = build_place_launch_uri("TICKET", "1818", "", &fixed_ids());
        let expected_launcher = "https%3A%2F%2Fwww.roblox.com%2FGame%2FPlaceLauncher.ashx%3Frequest%3DRequestGame%26browserTrackerId%3D12345678901%26placeId%3D1818%26joinAttemptId%3D11111111-2222-4333-8444-555555555555";
        let expected = format!(
            "roblox-player:1+launchmode:play+gameinfo:TICKET+launchtime:1700000000000+placelauncherurl:{expected_launcher}+browsertrackerid:12345678901+robloxLocale:en_us+gameLocale:en_us+channel:+LaunchExp:InApp"
        );
        assert_eq!(uri, expected);

        let job = build_place_launch_uri(
            "TICKET",
            "1818",
            "11111111-2222-4333-8444-555555555555",
            &fixed_ids(),
        );
        assert!(job.contains("request%3DRequestGameJob"));
        assert!(job.contains("gameId%3D11111111-2222-4333-8444-555555555555"));
    }

    #[test]
    fn private_server_uri_carries_access_and_link_codes() {
        let uri = build_private_server_launch_uri("T", "42", "ACCESS", "LINK", &fixed_ids());
        assert!(uri.contains("request%3DRequestPrivateGame"));
        assert!(uri.contains("accessCode%3DACCESS"));
        assert!(uri.contains("linkCode%3DLINK"));
        assert!(uri.contains("launchmode:play"));
    }

    #[test]
    fn follow_and_app_uris_match_python_shapes() {
        let follow = build_follow_launch_uri("T", 99, &fixed_ids());
        assert!(follow.contains(
            "request%3DRequestFollowUser%26browserTrackerId%3D12345678901%26userId%3D99"
        ));
        assert!(follow.contains("joinAttemptOrigin%3DfollowUser"));
        assert!(follow.ends_with("channel:+LaunchExp:InApp"));

        let app = build_app_launch_uri("T", 5);
        assert_eq!(
            app,
            "roblox-player:1+launchmode:app+gameinfo:T+launchtime:5+robloxLocale:en_us+gameLocale:en_us+channel:+LaunchExp:InApp"
        );
    }

    #[test]
    fn refreshing_replaces_only_the_ticket() {
        let uri = build_place_launch_uri("OLD", "1", "", &fixed_ids());
        let refreshed = refresh_authenticated_launch_uri(&uri, "NEW").unwrap();
        assert!(refreshed.contains("+gameinfo:NEW+"));
        assert!(!refreshed.contains("OLD"));
        assert_eq!(
            refresh_authenticated_launch_uri(&uri, "NEW")
                .unwrap()
                .matches("gameinfo:")
                .count(),
            1
        );
        assert!(
            refresh_authenticated_launch_uri("roblox-player:1+launchmode:play", "NEW").is_err()
        );
        assert!(refresh_authenticated_launch_uri(&uri, "").is_err());
    }

    #[test]
    fn generated_ids_have_python_ranges_and_uuid_shape() {
        let ids = LaunchIds::generate().unwrap();
        assert!((10_000_000_000..100_000_000_000).contains(&ids.tracker_id));
        assert!(is_uuid(&ids.join_attempt_id));
        assert_eq!(is_uuid("not-a-uuid"), false);
    }

    #[test]
    fn launch_place_candidates_prefer_the_subplace() {
        let places = launch_place_candidates(
            "https://www.roblox.com/games/10/Root",
            "https://www.roblox.com/games/20/Sub",
        );
        assert_eq!(places, vec!["10".to_owned(), "20".to_owned()]);
    }
}
