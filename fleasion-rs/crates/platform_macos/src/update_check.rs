//! GitHub release update resolution.
//!
//! Ported from `utils/update_resolver.py`: resolve the highest published
//! release newer than the installed version, following the installed update
//! channel (a pre-release build checks the full release list, a stable build
//! only the latest full release). Network failures and malformed responses are
//! not errors: the check simply finds nothing, as Python's `check` does.
//!
//! The GUI dialog and the browser launch live in `utils/updater.py` and are
//! presentation-only; this module stops at the resolved candidate.

use std::cmp::Ordering;
use std::fmt;
use std::time::Duration;

use serde_json::Value;

/// GitHub API origin.
pub const GITHUB_API_ORIGIN: &str = "https://api.github.com";

/// Page size used when the installed build follows pre-releases.
pub const PRERELEASE_PAGE_SIZE: usize = 10;

/// Default request timeout (`UpdateResolver(timeout=10)`).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// A parsed release version (the PEP 440 subset GitHub tags use).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    epoch: u64,
    release: Vec<u64>,
    pre: Option<(PreKind, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
}

/// Pre-release kind, ordered alpha < beta < rc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PreKind {
    /// `a` / `alpha`.
    Alpha,
    /// `b` / `beta`.
    Beta,
    /// `rc` / `c` / `pre` / `preview`.
    Rc,
}

impl Version {
    /// Parse a release tag such as `v2.4.2`, `2.4.2b1` or `2.5.0-rc.2`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let text = value.trim();
        let text = match text.strip_prefix(['v', 'V']) {
            Some(rest) if rest.starts_with(|character: char| character.is_ascii_digit()) => rest,
            _ => text,
        };
        if text.is_empty() {
            return None;
        }
        let (epoch, rest) = match text.split_once('!') {
            Some((epoch, rest)) => (epoch.parse::<u64>().ok()?, rest),
            None => (0, text),
        };
        let numeric_end = rest
            .find(|character: char| !character.is_ascii_digit() && character != '.')
            .unwrap_or(rest.len());
        let release_text = &rest[..numeric_end];
        if release_text.is_empty() {
            return None;
        }
        let mut release = Vec::new();
        for part in release_text.split('.') {
            if part.is_empty() {
                continue;
            }
            release.push(part.parse::<u64>().ok()?);
        }
        if release.is_empty() {
            return None;
        }

        let mut version = Self {
            epoch,
            release,
            pre: None,
            post: None,
            dev: None,
        };
        let lower = rest[numeric_end..].to_ascii_lowercase();
        let mut position = 0;
        while position < lower.len() {
            while position < lower.len() && matches!(lower.as_bytes()[position], b'.' | b'-' | b'_')
            {
                position += 1;
            }
            if position >= lower.len() {
                break;
            }
            if lower.as_bytes()[position] == b'+' {
                let local = &lower[position + 1..];
                if local.is_empty()
                    || !local.chars().all(|character| {
                        character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
                    })
                {
                    return None;
                }
                break;
            }
            let tail = &lower[position..];
            let (kind, prefix, post, dev) = if tail.starts_with("preview") {
                (Some(PreKind::Rc), "preview".len(), false, false)
            } else if tail.starts_with("alpha") {
                (Some(PreKind::Alpha), "alpha".len(), false, false)
            } else if tail.starts_with("beta") {
                (Some(PreKind::Beta), "beta".len(), false, false)
            } else if tail.starts_with("post") {
                (None, "post".len(), true, false)
            } else if tail.starts_with("rev") {
                (None, "rev".len(), true, false)
            } else if tail.starts_with("dev") {
                (None, "dev".len(), false, true)
            } else if tail.starts_with("pre") {
                (Some(PreKind::Rc), "pre".len(), false, false)
            } else if tail.starts_with("rc") {
                (Some(PreKind::Rc), "rc".len(), false, false)
            } else if tail.starts_with('a') {
                (Some(PreKind::Alpha), 1, false, false)
            } else if tail.starts_with('b') {
                (Some(PreKind::Beta), 1, false, false)
            } else if tail.starts_with('c') {
                (Some(PreKind::Rc), 1, false, false)
            } else {
                return None;
            };
            position += prefix;
            while position < lower.len() && matches!(lower.as_bytes()[position], b'.' | b'-' | b'_')
            {
                position += 1;
            }
            let digits_start = position;
            while position < lower.len() && lower.as_bytes()[position].is_ascii_digit() {
                position += 1;
            }
            let number = if position > digits_start {
                lower[digits_start..position].parse::<u64>().ok()?
            } else {
                0
            };
            if post {
                version.post = Some(number);
            } else if dev {
                version.dev = Some(number);
            } else {
                version.pre = kind.map(|kind| (kind, number));
            }
        }
        Some(version)
    }

    /// Whether this version is a pre-release or development build.
    #[must_use]
    pub fn is_prerelease(&self) -> bool {
        self.pre.is_some() || self.dev.is_some()
    }

    /// Numeric release components.
    #[must_use]
    pub fn release(&self) -> &[u64] {
        &self.release
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.epoch != 0 {
            write!(formatter, "{}!", self.epoch)?;
        }
        let release: Vec<String> = self.release.iter().map(u64::to_string).collect();
        write!(formatter, "{}", release.join("."))?;
        if let Some((kind, number)) = self.pre {
            let label = match kind {
                PreKind::Alpha => "a",
                PreKind::Beta => "b",
                PreKind::Rc => "rc",
            };
            write!(formatter, "{label}{number}")?;
        }
        if let Some(number) = self.post {
            write!(formatter, ".post{number}")?;
        }
        if let Some(number) = self.dev {
            write!(formatter, ".dev{number}")?;
        }
        Ok(())
    }
}

fn compare_release(left: &[u64], right: &[u64]) -> Ordering {
    let length = left.len().max(right.len());
    for index in 0..length {
        let left = left.get(index).copied().unwrap_or(0);
        let right = right.get(index).copied().unwrap_or(0);
        match left.cmp(&right) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| compare_release(&self.release, &other.release))
            .then_with(|| match (self.pre, other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some((left_kind, left)), Some((right_kind, right))) => {
                    left_kind.cmp(&right_kind).then(left.cmp(&right))
                }
            })
            .then_with(|| match (self.post, other.post) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
                (Some(left), Some(right)) => left.cmp(&right),
            })
            .then_with(|| match (self.dev, other.dev) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(left), Some(right)) => left.cmp(&right),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// An eligible update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseCandidate {
    /// Normalised candidate version.
    pub version: Version,
    /// GitHub tag exactly as published.
    pub tag: String,
    /// Release page to open.
    pub html_url: String,
}

/// Resolver failures that are not network-related.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// The repository URL is not `https://github.com/<owner>/<repo>`.
    InvalidRepositoryUrl(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRepositoryUrl(url) => {
                write!(formatter, "unsupported GitHub repository URL: {url}")
            }
        }
    }
}

impl std::error::Error for UpdateError {}

/// Resolve updates for one installed version and repository.
#[derive(Debug, Clone)]
pub struct UpdateResolver {
    current_version: String,
    repository_url: String,
    timeout: Duration,
}

impl UpdateResolver {
    /// Resolver with Python's 10 s timeout.
    #[must_use]
    pub fn new(current_version: &str, repository_url: &str) -> Self {
        Self {
            current_version: current_version.trim().to_owned(),
            repository_url: repository_url.trim_end_matches('/').to_owned(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Resolver with an explicit request timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Installed version, or `None` when it is not parseable.
    #[must_use]
    pub fn parsed_current_version(&self) -> Option<Version> {
        Version::parse(&self.current_version)
    }

    /// Validated `owner/repository` slug.
    pub fn repository_slug(&self) -> Result<String, UpdateError> {
        let Some(rest) = self.repository_url.strip_prefix("https://github.com/") else {
            return Err(UpdateError::InvalidRepositoryUrl(
                self.repository_url.clone(),
            ));
        };
        let rest = rest.trim_matches('/');
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 2 {
            return Err(UpdateError::InvalidRepositoryUrl(
                self.repository_url.clone(),
            ));
        }
        let owner = parts[0].trim();
        let repository = parts[1].trim().trim_end_matches(".git");
        if owner.is_empty() || repository.is_empty() {
            return Err(UpdateError::InvalidRepositoryUrl(
                self.repository_url.clone(),
            ));
        }
        Ok(format!("{owner}/{repository}"))
    }

    /// Browser URL of the latest full release.
    pub fn releases_page(&self) -> Result<String, UpdateError> {
        Ok(format!(
            "https://github.com/{}/releases/latest",
            self.repository_slug()?
        ))
    }

    /// API endpoint for the latest full release.
    pub fn latest_release_api(&self) -> Result<String, UpdateError> {
        Ok(format!(
            "{GITHUB_API_ORIGIN}/repos/{}/releases/latest",
            self.repository_slug()?
        ))
    }

    /// API endpoint for the full release list.
    pub fn releases_api(&self) -> Result<String, UpdateError> {
        Ok(format!(
            "{GITHUB_API_ORIGIN}/repos/{}/releases",
            self.repository_slug()?
        ))
    }

    /// Whether the installed version follows published pre-releases.
    #[must_use]
    pub fn prerelease_channel(&self) -> bool {
        self.parsed_current_version()
            .is_some_and(|version| version.is_prerelease())
    }

    /// Endpoint needed by the current channel.
    pub fn release_api(&self) -> Result<String, UpdateError> {
        if self.prerelease_channel() {
            self.releases_api()
        } else {
            self.latest_release_api()
        }
    }

    /// Presentation form of a tag (`v2.5.0` becomes `2.5.0`).
    #[must_use]
    pub fn display_version(tag: &str) -> String {
        Version::parse(tag).map_or_else(|| tag.trim().to_owned(), |version| version.to_string())
    }

    /// Select the highest eligible release from GitHub JSON.
    #[must_use]
    pub fn select_update(&self, release_data: &Value) -> Option<ReleaseCandidate> {
        self.select_update_with_ignored(release_data, None)
    }

    /// Select the highest eligible release, skipping an ignored tag.
    #[must_use]
    pub fn select_update_with_ignored(
        &self,
        release_data: &Value,
        ignored_tag: Option<&str>,
    ) -> Option<ReleaseCandidate> {
        let current = self.parsed_current_version()?;
        let releases: Vec<&Value> = match release_data {
            Value::Object(_) => vec![release_data],
            Value::Array(items) => items.iter().collect(),
            _ => return None,
        };
        let ignored = ignored_tag.map(str::trim).filter(|tag| !tag.is_empty());
        let mut best: Option<ReleaseCandidate> = None;
        for release in releases {
            let Some(candidate) = self.release_candidate(&current, release) else {
                continue;
            };
            if ignored.is_some_and(|tag| tag == candidate.tag) {
                continue;
            }
            if best
                .as_ref()
                .is_none_or(|existing| candidate.version > existing.version)
            {
                best = Some(candidate);
            }
        }
        best
    }

    fn release_candidate(&self, current: &Version, release: &Value) -> Option<ReleaseCandidate> {
        let object = release.as_object()?;
        if object.get("draft").and_then(Value::as_bool) == Some(true) {
            return None;
        }
        if !self.prerelease_channel()
            && object.get("prerelease").and_then(Value::as_bool) == Some(true)
        {
            return None;
        }
        let tag = object.get("tag_name")?.as_str()?;
        let candidate = Version::parse(tag)?;
        if candidate <= *current {
            return None;
        }
        let html_url = object
            .get("html_url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_owned();
        Some(ReleaseCandidate {
            version: candidate,
            tag: tag.to_owned(),
            html_url: if html_url.is_empty() {
                self.releases_page().ok()?
            } else {
                html_url
            },
        })
    }

    /// Fetch GitHub releases and resolve an available update.
    ///
    /// Network, status and JSON failures return `None`, like Python's broad
    /// `except requests.RequestException, ValueError`.
    #[must_use]
    pub fn check(&self) -> Option<ReleaseCandidate> {
        self.check_with_ignored(None)
    }

    /// `check` that skips a tag the user chose to ignore.
    #[must_use]
    pub fn check_with_ignored(&self, ignored_tag: Option<&str>) -> Option<ReleaseCandidate> {
        let api = self.release_api().ok()?;
        install_crypto_provider();
        let client = reqwest::blocking::Client::builder()
            .timeout(self.timeout)
            .no_proxy()
            .build()
            .ok()?;
        let mut request = client
            .get(api)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "Fleasion");
        if self.prerelease_channel() {
            request = request.query(&[("per_page", PRERELEASE_PAGE_SIZE)]);
        }
        let response = request.send().ok()?;
        if !response.status().is_success() {
            return None;
        }
        let data: Value = response.json().ok()?;
        self.select_update_with_ignored(&data, ignored_tag)
    }
}

/// Install the pure-Rust TLS provider once, as `reqwest` is built without one.
fn install_crypto_provider() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = rustls_provider_rustcrypto_pq::provider().install_default();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn versions_parse_and_order_like_packaging() {
        let stable = Version::parse("2.4.2").expect("stable");
        assert!(Version::parse("2.4.2b1").unwrap() < stable);
        assert!(Version::parse("2.4.2rc1").unwrap() < stable);
        assert!(Version::parse("2.4.2a1").unwrap() < Version::parse("2.4.2b1").unwrap());
        assert!(Version::parse("2.4.2.post1").unwrap() > stable);
        assert!(Version::parse("2.4.3.dev1").unwrap() < Version::parse("2.4.3").unwrap());
        assert_eq!(
            Version::parse("v2.5.0").unwrap(),
            Version::parse("2.5.0").unwrap()
        );
        assert_eq!(Version::parse("2.4.2b1").unwrap().to_string(), "2.4.2b1");
        assert_eq!(
            Version::parse("2.4.2-rc.2").unwrap().to_string(),
            "2.4.2rc2"
        );
        assert_eq!(Version::parse("2.5").unwrap().release(), &[2, 5]);
        assert!(Version::parse("not-a-version").is_none());
        assert!(Version::parse("2.4.x").is_none());
        assert!(Version::parse("").is_none());
    }

    #[test]
    fn repository_urls_are_validated() {
        let resolver = UpdateResolver::new("2.4.2", "https://github.com/fleasion/Fleasion");
        assert_eq!(resolver.repository_slug().unwrap(), "fleasion/Fleasion");
        assert_eq!(
            resolver.latest_release_api().unwrap(),
            "https://api.github.com/repos/fleasion/Fleasion/releases/latest"
        );
        assert_eq!(
            resolver.releases_api().unwrap(),
            "https://api.github.com/repos/fleasion/Fleasion/releases"
        );
        assert_eq!(
            resolver.releases_page().unwrap(),
            "https://github.com/fleasion/Fleasion/releases/latest"
        );
        assert_eq!(
            UpdateResolver::new("2.4.2", "https://github.com/fleasion/Fleasion.git/")
                .repository_slug()
                .unwrap(),
            "fleasion/Fleasion"
        );
        assert!(UpdateResolver::new("2.4.2", "http://github.com/a/b")
            .repository_slug()
            .is_err());
        assert!(UpdateResolver::new("2.4.2", "https://gitlab.com/a/b")
            .repository_slug()
            .is_err());
        assert!(UpdateResolver::new("2.4.2", "https://github.com/a")
            .repository_slug()
            .is_err());
        assert!(UpdateResolver::new("2.4.2", "https://github.com/a/b/c")
            .repository_slug()
            .is_err());
    }

    #[test]
    fn stable_channel_ignores_drafts_and_prereleases() {
        let resolver = UpdateResolver::new("2.4.2", "https://github.com/fleasion/Fleasion");
        assert!(!resolver.prerelease_channel());
        let releases = json!([
            {"tag_name": "v2.5.0", "draft": true, "html_url": "https://x/draft"},
            {"tag_name": "v2.6.0", "prerelease": true, "html_url": "https://x/pre"},
            {"tag_name": "v2.4.1", "html_url": "https://x/old"},
            {"tag_name": "v2.4.3", "html_url": "https://x/new"}
        ]);
        let selected = resolver.select_update(&releases).expect("candidate");
        assert_eq!(selected.tag, "v2.4.3");
        assert_eq!(selected.html_url, "https://x/new");

        let only_bad = json!([{"tag_name": "v2.4.4"}]);
        assert_eq!(
            resolver.select_update(&only_bad).unwrap().html_url,
            "https://github.com/fleasion/Fleasion/releases/latest"
        );
        assert!(resolver.select_update(&json!({})).is_none());
        assert!(resolver.select_update(&json!("nope")).is_none());
    }

    #[test]
    fn prerelease_channel_accepts_highest_beta() {
        let resolver = UpdateResolver::new("2.4.2b1", "https://github.com/fleasion/Fleasion");
        assert!(resolver.prerelease_channel());
        assert!(resolver.release_api().unwrap().ends_with("/releases"));
        let releases = json!([
            {"tag_name": "2.5.0b2", "prerelease": true, "html_url": "https://x/b2"},
            {"tag_name": "2.5.0", "html_url": "https://x/stable"},
            {"tag_name": "2.5.0b1", "prerelease": true, "html_url": "https://x/b1"}
        ]);
        let selected = resolver.select_update(&releases).expect("candidate");
        assert_eq!(selected.tag, "2.5.0");
        assert_eq!(selected.version.to_string(), "2.5.0");
    }

    #[test]
    fn invalid_current_version_never_finds_an_update() {
        let resolver = UpdateResolver::new("garbage", "https://github.com/a/b");
        assert!(resolver.parsed_current_version().is_none());
        assert!(!resolver.prerelease_channel());
        assert!(resolver
            .select_update(&json!([{"tag_name": "9.9.9"}]))
            .is_none());
    }

    #[test]
    fn ignored_tags_are_skipped() {
        let resolver = UpdateResolver::new("1.0.0", "https://github.com/a/b");
        let releases = json!([
            {"tag_name": "2.0.0", "html_url": "https://x/2"},
            {"tag_name": "1.5.0", "html_url": "https://x/1.5"}
        ]);
        assert_eq!(
            resolver
                .select_update_with_ignored(&releases, Some("2.0.0"))
                .unwrap()
                .tag,
            "1.5.0"
        );
        assert_eq!(UpdateResolver::display_version("v1.5.0"), "1.5.0");
        assert_eq!(UpdateResolver::display_version("weird"), "weird");
    }
}
