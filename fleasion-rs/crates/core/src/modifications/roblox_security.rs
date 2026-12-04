//! FastFlag and literal inspection of the installed Player for certificate work.
//!
//! The static decoder in [`super::fflag_static`] already recovers registration
//! names from the read-only Player binary. This module filters those names down
//! to the ones that can affect certificate handling, and searches the same bytes
//! for the literal strings a TLS stack uses, so a diagnostic report can show
//! what the client actually contains instead of what it is assumed to contain.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::fflag_static::{self, ClientBinary};

/// Substrings that make a registration name relevant to certificate handling.
///
/// They are matched case-sensitively against the qualified name, so `Ca` also
/// matches names such as `...Camera...`; the list is deliberately wide because a
/// missed flag is worse than a noisy report.
pub const SECURITY_FLAG_TERMS: [&str; 10] = [
    "Cert", "Ca", "Tls", "Ssl", "Pin", "Verify", "Curl", "Embedded", "Trust", "Http",
];

/// Literal strings a TLS stack or pinning check leaves in a binary.
pub const SECURITY_LITERALS: [&str; 14] = [
    "cacert.pem",
    "ssl/",
    "pinned",
    "PINNEDPUBLICKEY",
    "pin-sha256",
    "PublicKeyPins",
    "PinnedPublicKey",
    "ssl/cacert",
    "CertVerify",
    "X509_verify_cert",
    "SSL_get_verify_result",
    "HPKP",
    "subjectPublicKeyInfo",
    "SSL_CTX_set_verify",
];

/// Bytes of context kept either side of a literal hit.
const CONTEXT_BYTES: usize = 32;
/// Samples kept per literal.
const SAMPLES_PER_LITERAL: usize = 3;
/// Flag lines written into a report before the rest are only counted.
pub const MAX_REPORTED_FLAGS: usize = 400;

/// One literal search result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiteralHit {
    /// Needle that was searched for.
    pub needle: String,
    /// How often it occurs (case-insensitively).
    pub count: usize,
    /// Up to [`SAMPLES_PER_LITERAL`] printable contexts.
    pub samples: Vec<String>,
}

/// What one Player binary contains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobloxSecurityScan {
    /// Executable that was inspected.
    pub source: String,
    /// Size of the file in bytes.
    pub size: u64,
    /// Registration records the static decoder resolved.
    pub records: usize,
    /// Qualified flags whose name matches [`SECURITY_FLAG_TERMS`].
    pub flags: Vec<String>,
    /// Whether at least one flag contains `EmbeddedCaCerts`.
    pub has_embedded_ca_flag: bool,
    /// Literal search results with at least one hit.
    pub literals: Vec<LiteralHit>,
    /// Why the static decoder could not run, when it could not.
    pub decoder_error: Option<String>,
}

/// Whether a qualified flag name is related to certificate handling.
#[must_use]
pub fn is_security_flag(name: &str) -> bool {
    SECURITY_FLAG_TERMS.iter().any(|term| name.contains(term))
}

/// The flags a report should highlight, with the terms they matched.
#[must_use]
pub fn describe_flag(name: &str) -> String {
    let matched: Vec<&str> = SECURITY_FLAG_TERMS
        .iter()
        .copied()
        .filter(|term| name.contains(term))
        .collect();
    format!("{name} ({})", matched.join(", "))
}

/// Inspect the Player binary for certificate flags and literals.
///
/// The FastFlag list comes from the ported static decoder
/// ([`fflag_static::scan_binary`]); when that decoder cannot read a build, the
/// literal search still runs and the error is reported instead of guessed away.
#[must_use]
pub fn scan(path: &Path) -> RobloxSecurityScan {
    let source = path.to_string_lossy().into_owned();
    let size = fs::metadata(path).map_or(0, |metadata| metadata.len());
    let mut scan = RobloxSecurityScan {
        source,
        size,
        records: 0,
        flags: Vec::new(),
        has_embedded_ca_flag: false,
        literals: Vec::new(),
        decoder_error: None,
    };
    if size == 0 || size > fflag_static::MAX_BINARY_SIZE {
        scan.decoder_error = Some(format!(
            "the Player binary is {size} bytes, outside the {} byte scan limit",
            fflag_static::MAX_BINARY_SIZE
        ));
        return scan;
    }

    match fs::read(path) {
        Ok(bytes) => {
            scan.literals = literal_hits(&bytes);
            match fflag_static::scan_binary(
                &ClientBinary::executable("macos", "RobloxPlayer", path),
                None,
            ) {
                Ok(catalog) => {
                    scan.records = catalog.records;
                    let mut names: BTreeSet<String> = catalog.flags.keys().cloned().collect();
                    for record in &catalog.registrations {
                        let qualified = match record.variant {
                            Some(1) => format!("FFlag{}", record.name),
                            Some(2) => format!("DFFlag{}", record.name),
                            _ => record.name.clone(),
                        };
                        names.insert(qualified);
                    }
                    scan.flags = names
                        .into_iter()
                        .filter(|name| is_security_flag(name))
                        .collect();
                }
                Err(error) => {
                    scan.decoder_error = Some(error.to_string());
                }
            }
            scan.has_embedded_ca_flag = scan
                .flags
                .iter()
                .chain(candidate_names(&bytes).iter())
                .any(|name| name.contains("EmbeddedCaCerts"));
        }
        Err(error) => {
            scan.decoder_error = Some(format!("the Player binary could not be read: {error}"));
        }
    }
    scan
}

/// `DFFlag…`/`FFlag…` identifiers present as ASCII in the raw bytes.
///
/// Used only to answer the `EmbeddedCaCerts` question when the structured
/// decoder cannot read a build.
#[must_use]
pub fn candidate_names(bytes: &[u8]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut start = None;
    for (index, byte) in bytes.iter().enumerate() {
        let is_name = byte.is_ascii_alphanumeric() || *byte == b'_';
        match (is_name, start) {
            (true, None) => start = Some(index),
            (false, Some(begin)) => {
                if let Some(name) = std::str::from_utf8(&bytes[begin..index]).ok() {
                    if (name.starts_with("DFFlag") || name.starts_with("FFlag"))
                        && name.len() >= 8
                        && name.len() <= 96
                    {
                        names.insert(name.to_owned());
                    }
                }
                start = None;
            }
            _ => {}
        }
    }
    names
}

fn literal_hits(bytes: &[u8]) -> Vec<LiteralHit> {
    let mut hits = Vec::new();
    for needle in SECURITY_LITERALS {
        let lower = needle.to_ascii_lowercase();
        let needle_bytes = lower.as_bytes();
        let mut count = 0;
        let mut samples = Vec::new();
        let mut index = 0;
        while index + needle_bytes.len() <= bytes.len() {
            let window = &bytes[index..index + needle_bytes.len()];
            let matches = window
                .iter()
                .zip(needle_bytes)
                .all(|(left, right)| left.to_ascii_lowercase() == *right);
            if matches {
                count += 1;
                if samples.len() < SAMPLES_PER_LITERAL {
                    let begin = index.saturating_sub(CONTEXT_BYTES);
                    let end = (index + needle_bytes.len() + CONTEXT_BYTES).min(bytes.len());
                    samples.push(printable(&bytes[begin..end]));
                }
                index += needle_bytes.len();
            } else {
                index += 1;
            }
        }
        if count > 0 {
            hits.push(LiteralHit {
                needle: needle.to_owned(),
                count,
                samples,
            });
        }
    }
    hits
}

fn printable(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

impl RobloxSecurityScan {
    /// One-line summary for the log.
    #[must_use]
    pub fn summary(&self) -> String {
        let literals: usize = self.literals.iter().map(|hit| hit.count).sum();
        format!(
            "{} ({} bytes): {} certificate/TLS flag(s) from {} registration record(s), {} literal hit(s)",
            self.source,
            self.size,
            self.flags.len(),
            self.records,
            literals
        )
    }

    /// Readable report block, also written to the verbose log.
    #[must_use]
    pub fn report_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!("Player: {}", self.source));
        lines.push(format!(
            "  {} bytes, {} certificate/TLS flag(s), {} registration record(s)",
            self.size,
            self.flags.len(),
            self.records
        ));
        if let Some(error) = &self.decoder_error {
            lines.push(format!("  Static FastFlag decoder: {error}"));
        }
        lines.push(format!(
            "  DFFlagHttpUseEmbeddedCaCerts: {}",
            if self.has_embedded_ca_flag {
                "present in this binary"
            } else {
                "not found in this binary"
            }
        ));
        if self.flags.is_empty() {
            lines.push("  No certificate/TLS flag names were resolved.".to_owned());
        } else {
            lines.push("  Certificate/TLS flags:".to_owned());
            for name in self.flags.iter().take(MAX_REPORTED_FLAGS) {
                lines.push(format!("    {}", describe_flag(name)));
            }
            if self.flags.len() > MAX_REPORTED_FLAGS {
                lines.push(format!(
                    "    ... {} more flag(s) not listed",
                    self.flags.len() - MAX_REPORTED_FLAGS
                ));
            }
        }
        if self.literals.is_empty() {
            lines.push("  No certificate literal was found.".to_owned());
        } else {
            lines.push("  Certificate literals:".to_owned());
            for hit in &self.literals {
                lines.push(format!("    {:?}: {} hit(s)", hit.needle, hit.count));
                for sample in &hit.samples {
                    lines.push(format!("      {sample}"));
                }
            }
        }
        lines
    }

    /// Write the scan to the support log; the flag list is verbose (`debug`).
    pub fn log(&self) {
        crate::flog!(info, Cert, "Roblox certificate scan: {}", self.summary());
        for line in self.report_lines() {
            crate::flog!(debug, Cert, "roblox-scan: {line}");
        }
        if self.has_embedded_ca_flag {
            crate::flog!(
                info,
                Cert,
                "DFFlagHttpUseEmbeddedCaCerts exists in this Player build"
            );
        } else {
            crate::flog!(
                warn,
                Cert,
                "DFFlagHttpUseEmbeddedCaCerts is absent from this Player build"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_terms_select_the_expected_flags() {
        for name in [
            "DFFlagHttpUseEmbeddedCaCerts",
            "DFIntCurlTimeout",
            "FFlagTls13",
            "DFStringSslRoots",
            "FFlagEnableCertPinning",
            "DFFlagVerifyTrustChain",
            "FFlagUseHttp2",
            "FIntPinThreshold",
        ] {
            assert!(is_security_flag(name), "{name} must be selected");
        }
        for name in ["FFlagDisableGrass", "DFIntTaskScheduler", "FFlagNewSky"] {
            assert!(!is_security_flag(name), "{name} must not be selected");
        }
        assert_eq!(
            describe_flag("DFFlagHttpUseEmbeddedCaCerts"),
            "DFFlagHttpUseEmbeddedCaCerts (Cert, Ca, Embedded, Http)"
        );
    }

    #[test]
    fn literals_are_counted_case_insensitively_with_context() {
        let bytes = b"..cacert.pem..CACert.PEM..PINNEDPUBLICKEY..pinned-key..";
        let hits = literal_hits(bytes);
        let cacert = hits
            .iter()
            .find(|hit| hit.needle == "cacert.pem")
            .expect("cacert.pem");
        assert_eq!(cacert.count, 2);
        assert_eq!(cacert.samples.len(), 2);
        assert!(cacert.samples[0].contains("cacert.pem"));
        let pinned = hits
            .iter()
            .find(|hit| hit.needle == "pinned")
            .expect("pinned");
        assert_eq!(pinned.count, 2, "PINNEDPUBLICKEY and pinned-key both count");
    }

    #[test]
    fn candidate_names_keep_only_flag_shaped_tokens() {
        let bytes = b"\x00DFFlagHttpUseEmbeddedCaCerts\x00not-a-flag\x00FFlagTls13\x00";
        let names = candidate_names(bytes);
        assert!(names.contains("DFFlagHttpUseEmbeddedCaCerts"));
        assert!(names.contains("FFlagTls13"));
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn a_missing_binary_is_reported_not_guessed() {
        let scan = scan(Path::new("/nonexistent/RobloxPlayer"));
        assert!(scan.flags.is_empty());
        assert!(scan.decoder_error.is_some());
        assert!(!scan.has_embedded_ca_flag);
        assert!(scan
            .report_lines()
            .iter()
            .any(|line| line.contains("DFFlagHttpUseEmbeddedCaCerts: not found")));
    }
}
