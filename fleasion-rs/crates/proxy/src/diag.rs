//! Helpers that turn proxy internals into greppable diagnostic lines.
//!
//! Everything here is formatting only: alert names use the TLS registry
//! spellings (`unknown_ca`, `bad_certificate`, …) so a pasted log can be
//! matched against RFC 8446 and rustls issue reports.

use std::fmt::Debug;
use std::time::Duration;

use rustls::{AlertDescription, CertificateError, ProtocolVersion, SupportedCipherSuite};

/// Registry name of a TLS alert, e.g. `unknown_ca`.
#[must_use]
pub fn tls_alert_name(alert: AlertDescription) -> String {
    match alert {
        AlertDescription::CloseNotify => "close_notify",
        AlertDescription::UnexpectedMessage => "unexpected_message",
        AlertDescription::BadRecordMac => "bad_record_mac",
        AlertDescription::DecryptionFailed => "decryption_failed",
        AlertDescription::RecordOverflow => "record_overflow",
        AlertDescription::DecompressionFailure => "decompression_failure",
        AlertDescription::HandshakeFailure => "handshake_failure",
        AlertDescription::NoCertificate => "no_certificate",
        AlertDescription::BadCertificate => "bad_certificate",
        AlertDescription::UnsupportedCertificate => "unsupported_certificate",
        AlertDescription::CertificateRevoked => "certificate_revoked",
        AlertDescription::CertificateExpired => "certificate_expired",
        AlertDescription::CertificateUnknown => "certificate_unknown",
        AlertDescription::IllegalParameter => "illegal_parameter",
        AlertDescription::UnknownCA => "unknown_ca",
        AlertDescription::AccessDenied => "access_denied",
        AlertDescription::DecodeError => "decode_error",
        AlertDescription::DecryptError => "decrypt_error",
        AlertDescription::ExportRestriction => "export_restriction",
        AlertDescription::ProtocolVersion => "protocol_version",
        AlertDescription::InsufficientSecurity => "insufficient_security",
        AlertDescription::InternalError => "internal_error",
        AlertDescription::InappropriateFallback => "inappropriate_fallback",
        AlertDescription::UserCanceled => "user_canceled",
        AlertDescription::NoRenegotiation => "no_renegotiation",
        AlertDescription::MissingExtension => "missing_extension",
        AlertDescription::UnsupportedExtension => "unsupported_extension",
        AlertDescription::CertificateUnobtainable => "certificate_unobtainable",
        AlertDescription::UnrecognisedName => "unrecognised_name",
        AlertDescription::BadCertificateStatusResponse => "bad_certificate_status_response",
        AlertDescription::BadCertificateHashValue => "bad_certificate_hash_value",
        AlertDescription::UnknownPSKIdentity => "unknown_psk_identity",
        AlertDescription::CertificateRequired => "certificate_required",
        AlertDescription::NoApplicationProtocol => "no_application_protocol",
        AlertDescription::EncryptedClientHelloRequired => "encrypted_client_hello_required",
        other => return format!("{other:?}"),
    }
    .to_owned()
}

/// Name of a certificate verification failure, e.g. `unknown_issuer`.
#[must_use]
pub fn certificate_error_name(cause: &CertificateError) -> String {
    match cause {
        CertificateError::BadEncoding => "bad_encoding",
        CertificateError::Expired => "expired",
        CertificateError::NotValidYet => "not_valid_yet",
        CertificateError::Revoked => "revoked",
        CertificateError::UnhandledCriticalExtension => "unhandled_critical_extension",
        CertificateError::UnknownIssuer => "unknown_issuer",
        CertificateError::BadSignature => "bad_signature",
        CertificateError::NotValidForName => "not_valid_for_name",
        CertificateError::InvalidPurpose => "invalid_purpose",
        CertificateError::ApplicationVerificationFailure => "application_verification_failure",
        CertificateError::UnknownRevocationStatus => "unknown_revocation_status",
        CertificateError::ExpiredRevocationList => "expired_revocation_list",
        other => return format!("{other:?}"),
    }
    .to_owned()
}

/// Describe a rustls error with the alert or certificate failure spelled out.
#[must_use]
pub fn describe_rustls_error(error: &rustls::Error) -> String {
    match error {
        rustls::Error::AlertReceived(alert) => {
            format!("peer sent alert {} ({alert:?})", tls_alert_name(*alert))
        }
        rustls::Error::InvalidCertificate(cause) => format!(
            "invalid certificate, {} ({cause:?})",
            certificate_error_name(cause)
        ),
        rustls::Error::NoCertificatesPresented => "the peer sent no certificate".to_owned(),
        rustls::Error::PeerIncompatible(reason) => {
            format!("the peer is incompatible: {reason:?}")
        }
        rustls::Error::PeerMisbehaved(reason) => format!("the peer misbehaved: {reason:?}"),
        other => other.to_string(),
    }
}

/// Describe a handshake failure, unwrapping the rustls error when present.
///
/// `tokio-rustls` reports handshake failures as [`std::io::Error`] values whose
/// inner error is the rustls error, so the raw display text alone hides the
/// alert name (`unknown_ca`, `bad_certificate`, …).
#[must_use]
pub fn describe_tls_failure(error: &std::io::Error) -> String {
    match find_rustls_error(error) {
        Some(rustls_error) => describe_rustls_error(rustls_error),
        None => error.to_string(),
    }
}

/// Registry name of the TLS alert an I/O error carries, if any.
///
/// A client that rejects our certificate answers with an alert such as
/// `bad_certificate` or `unknown_ca`; `tokio-rustls` hides it inside the
/// `std::io::Error`, so it has to be dug out by name.
#[must_use]
pub fn alert_name_from_error(error: &std::io::Error) -> Option<String> {
    match find_rustls_error(error) {
        Some(rustls::Error::AlertReceived(alert)) => Some(tls_alert_name(*alert)),
        _ => None,
    }
}

/// Search an io error's source chain for the rustls error inside it.
fn find_rustls_error(error: &std::io::Error) -> Option<&rustls::Error> {
    let inner = error.get_ref()?;
    if let Some(found) = inner.downcast_ref::<rustls::Error>() {
        return Some(found);
    }
    let mut source = inner.source();
    while let Some(current) = source {
        if let Some(found) = current.downcast_ref::<rustls::Error>() {
            return Some(found);
        }
        source = current.source();
    }
    None
}

/// Path for a log line: the query string never leaves the process.
///
/// `?token=…` and friends are covered by the logger's redaction too, but
/// dropping the whole query keeps asset and settings endpoints greppable.
#[must_use]
pub fn redacted_path(uri: &str) -> String {
    match uri.split_once('?') {
        Some((path, _)) => {
            let path = if path.is_empty() { "/" } else { path };
            format!("{path}?<redacted>")
        }
        None if uri.is_empty() => "/".to_owned(),
        None => uri.to_owned(),
    }
}

/// `TLSv1_3`, `TLSv1_2` or `unknown`.
#[must_use]
pub fn protocol_name(version: Option<ProtocolVersion>) -> String {
    version.map_or_else(|| "unknown".to_owned(), |value| format!("{value:?}"))
}

/// Cipher suite name as rustls spells it, e.g. `TLS13_AES_256_GCM_SHA384`.
#[must_use]
pub fn cipher_name(suite: Option<SupportedCipherSuite>) -> String {
    suite.map_or_else(
        || "unknown".to_owned(),
        |value| format!("{:?}", value.suite()),
    )
}

/// ALPN protocol as UTF-8, or `none`.
#[must_use]
pub fn alpn_name(protocol: Option<&[u8]>) -> String {
    protocol.map_or_else(
        || "none".to_owned(),
        |value| String::from_utf8_lossy(value).into_owned(),
    )
}

/// How many bytes of a request head are kept for the log.
pub const HEAD_LIMIT: usize = 200;

/// First [`HEAD_LIMIT`] bytes of an HTTP request head, on one line.
///
/// The query string and secret headers are redacted, because this text ends up
/// in pasted support logs.
#[must_use]
pub fn request_head(
    method: &http::Method,
    uri: &http::Uri,
    version: http::Version,
    headers: &http::HeaderMap,
) -> String {
    let mut head = format!("{method} {} {version:?}", redacted_path(&uri.to_string()));
    for (name, value) in headers {
        let value = value.to_str().unwrap_or("<non-utf8 value>");
        head.push_str(" | ");
        head.push_str(&fleasion_core::logging::redact(&format!("{name}: {value}")));
    }
    truncate_head(&head)
}

/// Collapse a head onto one line and cut it at [`HEAD_LIMIT`] bytes.
#[must_use]
pub fn truncate_head(head: &str) -> String {
    let single: String = head
        .chars()
        .map(|character| {
            if matches!(character, '\r' | '\n') {
                ' '
            } else {
                character
            }
        })
        .collect();
    if single.len() <= HEAD_LIMIT {
        return single;
    }
    let mut end = HEAD_LIMIT;
    while !single.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &single[..end])
}

/// Milliseconds with no decimals, for timings in log lines.
#[must_use]
pub fn millis(duration: Duration) -> u128 {
    duration.as_millis()
}

/// Debug formatting without leaking a giant structure into one line.
#[must_use]
pub fn short_debug<T: Debug>(value: &T) -> String {
    let text = format!("{value:?}");
    if text.chars().count() > 200 {
        format!("{}…", text.chars().take(200).collect::<String>())
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_use_the_registry_spelling() {
        assert_eq!(tls_alert_name(AlertDescription::UnknownCA), "unknown_ca");
        assert_eq!(
            tls_alert_name(AlertDescription::BadCertificate),
            "bad_certificate"
        );
        assert_eq!(
            tls_alert_name(AlertDescription::CertificateUnknown),
            "certificate_unknown"
        );
        assert_eq!(
            tls_alert_name(AlertDescription::CertificateExpired),
            "certificate_expired"
        );
        assert_eq!(
            tls_alert_name(AlertDescription::HandshakeFailure),
            "handshake_failure"
        );
        assert_eq!(
            tls_alert_name(AlertDescription::NoApplicationProtocol),
            "no_application_protocol"
        );
    }

    #[test]
    fn rustls_alerts_are_described_by_name() {
        let error = rustls::Error::AlertReceived(AlertDescription::UnknownCA);
        let text = describe_rustls_error(&error);
        assert!(text.contains("alert unknown_ca"), "got {text}");
        assert!(text.contains("UnknownCA"), "debug name kept: {text}");
    }

    #[test]
    fn certificate_failures_are_described_by_name() {
        let error = rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer);
        let text = describe_rustls_error(&error);
        assert!(text.contains("unknown_issuer"), "got {text}");
    }

    #[test]
    fn io_errors_wrapping_rustls_keep_the_alert_name() {
        let inner = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(AlertDescription::BadCertificate),
        );
        let text = describe_tls_failure(&inner);
        assert!(text.contains("bad_certificate"), "got {text}");

        let plain = std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake timed out");
        assert_eq!(describe_tls_failure(&plain), "handshake timed out");
    }

    #[test]
    fn query_strings_are_dropped_from_logged_paths() {
        assert_eq!(
            redacted_path("/v1/assets?assetId=1&token=abc"),
            "/v1/assets?<redacted>"
        );
        assert_eq!(redacted_path("/v1/assets"), "/v1/assets");
        assert_eq!(redacted_path("/v1/assets?"), "/v1/assets?<redacted>");
        assert_eq!(redacted_path("?x=1"), "/?<redacted>");
        assert_eq!(redacted_path(""), "/");
    }

    #[test]
    fn absent_tls_details_have_stable_names() {
        assert_eq!(protocol_name(None), "unknown");
        assert_eq!(cipher_name(None), "unknown");
        assert_eq!(alpn_name(None), "none");
        assert_eq!(alpn_name(Some(b"http/1.1")), "http/1.1");
        assert!(millis(Duration::from_millis(12)) == 12);
    }

    #[test]
    fn long_debug_text_is_cut() {
        let text = short_debug(&"a".repeat(400));
        assert!(text.ends_with('…'));
        assert_eq!(short_debug(&7), "7");
    }

    #[test]
    fn alerts_are_named_from_an_io_error() {
        let error = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(AlertDescription::CertificateUnknown),
        );
        assert_eq!(
            alert_name_from_error(&error),
            Some("certificate_unknown".to_owned())
        );
        let plain = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
        assert_eq!(alert_name_from_error(&plain), None);
    }

    #[test]
    fn request_heads_are_redacted_and_single_line() {
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri("/v2/settings-compressed/application/MacDesktopClient?token=abc")
            .header("host", "clientsettingscdn.roblox.com")
            .header("cookie", ".ROBLOSECURITY=secret")
            .body(())
            .expect("request");
        let head = request_head(
            request.method(),
            request.uri(),
            request.version(),
            request.headers(),
        );
        assert!(
            head.starts_with("GET /v2/settings-compressed/"),
            "got {head}"
        );
        assert!(head.contains("?<redacted>"), "the query is dropped: {head}");
        assert!(
            head.contains("host: clientsettingscdn.roblox.com"),
            "got {head}"
        );
        assert!(!head.contains("secret"), "the cookie value leaked: {head}");
        assert!(!head.contains('\n') && !head.contains('\r'));
    }

    #[test]
    fn request_heads_are_cut_at_the_limit() {
        let long = format!("GET /{} HTTP/1.1", "a".repeat(400));
        let head = truncate_head(&long);
        assert!(head.ends_with('…'));
        assert_eq!(head.len(), HEAD_LIMIT + '…'.len_utf8());
        assert_eq!(truncate_head("GET / HTTP/1.1"), "GET / HTTP/1.1");
        let multiline = truncate_head("GET / HTTP/1.1\r\nhost: x");
        assert_eq!(multiline, "GET / HTTP/1.1  host: x");
    }
}
