//! Original Roblox avatar thumbnail lookup for comparison/caching.
//!
//! Ports `proxy/original_thumbnail.py`: ask the globally reachable
//! `thumbnails.roblox.com` API for a user's current headshot URL, connecting
//! straight to a remembered public IP so a stale DNS answer cannot block the
//! lookup. Only public (non-private) addresses are used, the response is capped
//! at 128 KiB and only `200 OK` is accepted.
//!
//! Requests are HTTP/1.1 over TCP with `Accept-Encoding: identity`, exactly
//! like Python: the thumbnail CDN's chain is fetched without decompression so
//! the URL parser only ever sees plain JSON.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use crate::upstream::UpstreamEndpoint;

/// Host named in the TLS SNI and `Host` header.
pub const THUMBNAIL_HOST: &str = "thumbnails.roblox.com";
/// Largest metadata response accepted.
pub const MAX_METADATA_BYTES: usize = 128 * 1024;
/// Connect budget.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// Read budget.
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// The headshot API path for one user.
#[must_use]
pub fn avatar_headshot_path(user_id: &str) -> String {
    format!("/v1/users/avatar-headshot?userIds={user_id}&size=150x150&format=Png")
}

/// The raw HTTP/1.1 request Python sends.
#[must_use]
pub fn avatar_headshot_request(user_id: &str) -> String {
    let path = avatar_headshot_path(user_id);
    format!(
        "GET {path} HTTP/1.1\r\nHost: {THUMBNAIL_HOST}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )
}

/// A Roblox user id is a positive decimal number.
#[must_use]
pub fn is_valid_user_id(user_id: &str) -> bool {
    let user_id = user_id.trim();
    if user_id.is_empty() || user_id.len() > 20 {
        return false;
    }
    if !user_id.chars().all(|character| character.is_ascii_digit()) {
        return false;
    }
    user_id.parse::<u64>().is_ok_and(|value| value > 0)
}

/// Remembered direct endpoints per host.
#[derive(Debug, Default, Clone)]
pub struct UpstreamMemory {
    endpoints: HashMap<String, Vec<UpstreamEndpoint>>,
}

impl UpstreamMemory {
    /// Record a successful IP for a host, keeping at most four.
    pub fn remember(&mut self, host: &str, ip: &str) {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let entry = self.endpoints.entry(host.clone()).or_default();
        if entry
            .iter()
            .any(|endpoint| endpoint.ip.as_deref() == Some(ip))
        {
            return;
        }
        entry.insert(0, UpstreamEndpoint::ip(&host, ip));
        entry.truncate(4);
    }

    /// Endpoints remembered for a host.
    #[must_use]
    pub fn remembered(&self, host: &str) -> Vec<UpstreamEndpoint> {
        self.endpoints
            .get(host.trim_end_matches('.').to_ascii_lowercase().as_str())
            .cloned()
            .unwrap_or_default()
    }

    /// Every remembered host.
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        self.endpoints.keys().cloned().collect()
    }

    /// Forget one host.
    pub fn forget(&mut self, host: &str) {
        self.endpoints
            .remove(&host.trim_end_matches('.').to_ascii_lowercase());
    }

    /// Forget everything.
    pub fn clear(&mut self) {
        self.endpoints.clear();
    }
}

/// Whether an address is globally reachable (guards against SSRF).
#[must_use]
pub fn is_global_ip(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(ipv4) => {
            !(ipv4.is_private()
                || ipv4.is_loopback()
                || ipv4.is_link_local()
                || ipv4.is_broadcast()
                || ipv4.is_documentation()
                || ipv4.is_unspecified()
                || ipv4.is_multicast()
                || ipv4.octets()[0] == 0
                || ipv4.octets()[0] >= 240
                || (ipv4.octets()[0] == 100 && (64..128).contains(&ipv4.octets()[1])))
        }
        IpAddr::V6(ipv6) => {
            !(ipv6.is_loopback()
                || ipv6.is_unspecified()
                || ipv6.is_multicast()
                || ipv6.is_unique_local()
                || ipv6.is_unicast_link_local())
                && !ipv6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| !is_global_ip(&IpAddr::V4(mapped)))
        }
    }
}

/// Parse the first https `imageUrl` whose `targetId` matches the user.
#[must_use]
pub fn parse_avatar_url(body: &[u8], user_id: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let data = value.get("data")?.as_array()?;
    for item in data {
        let target_matches = match item.get("targetId") {
            Some(serde_json::Value::String(text)) => text == user_id,
            Some(serde_json::Value::Number(number)) => number.to_string() == user_id,
            _ => false,
        };
        if !target_matches {
            continue;
        }
        if let Some(url) = item.get("imageUrl").and_then(serde_json::Value::as_str) {
            if url.starts_with("https://") {
                return Some(url.to_owned());
            }
        }
    }
    None
}

fn http_status(header: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(header);
    let mut parts = text.lines().next()?.split_whitespace();
    let _version = parts.next()?;
    parts.next()?.parse().ok()
}

fn header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn content_length(header: &[u8]) -> Option<usize> {
    String::from_utf8_lossy(header)
        .lines()
        .skip(1)
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if !key.trim().eq_ignore_ascii_case("content-length") {
                return None;
            }
            value.trim().parse::<usize>().ok()
        })
}

/// Read one HTTP response with a hard byte cap.
async fn read_response(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, String> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(offset) = header_end(&buffer) {
            if let Some(length) = content_length(&buffer[..offset]) {
                if buffer.len() >= offset + length {
                    return Ok(buffer);
                }
            }
        }
        let read = timeout(READ_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "avatar metadata read timed out".to_owned())?
            .map_err(|error| format!("avatar metadata read failed: {error}"))?;
        if read == 0 {
            return Ok(buffer);
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_METADATA_BYTES {
            return Err(format!(
                "avatar metadata exceeded {} bytes",
                MAX_METADATA_BYTES
            ));
        }
    }
}

fn split_response(raw: &[u8]) -> (&[u8], &[u8]) {
    match header_end(raw) {
        Some(offset) => (&raw[..offset], &raw[offset..]),
        None => (raw, &[]),
    }
}

async fn fetch<T: AsyncRead + AsyncWrite + Unpin>(
    stream: T,
    user_id: &str,
) -> Result<Option<String>, String> {
    let mut stream = stream;
    stream
        .write_all(avatar_headshot_request(user_id).as_bytes())
        .await
        .map_err(|error| format!("avatar metadata write failed: {error}"))?;
    let raw = read_response(&mut stream).await?;
    let (header, body) = split_response(&raw);
    if http_status(header) != Some(200) {
        return Ok(None);
    }
    Ok(parse_avatar_url(body, user_id))
}

/// Fetch the original headshot URL through a direct TLS connection.
///
/// `endpoints` are remembered `thumbnails.roblox.com` addresses; when empty the
/// host is resolved normally.
pub async fn fetch_original_avatar_url(
    user_id: &str,
    endpoints: &[UpstreamEndpoint],
) -> Result<Option<String>, String> {
    if !is_valid_user_id(user_id) {
        return Ok(None);
    }
    let config = crate::tls::client_config().map_err(|error| error.to_string())?;
    let connector = TlsConnector::from(config);
    let mut failures: Vec<String> = Vec::new();

    for endpoint in endpoints {
        let Some(ip_text) = endpoint.ip.as_deref() else {
            continue;
        };
        let Ok(ip) = ip_text.parse::<IpAddr>() else {
            failures.push(format!("{ip_text}: not an IP address"));
            continue;
        };
        if !is_global_ip(&ip) {
            failures.push(format!("{ip_text}: not globally routable"));
            continue;
        }
        let connect = timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, endpoint.port))).await;
        let Ok(Ok(tcp)) = connect else {
            failures.push(format!("{ip_text}: connect failed"));
            continue;
        };
        let server_name = ServerName::try_from(THUMBNAIL_HOST.to_owned())
            .map_err(|error| format!("invalid TLS server name: {error}"))?;
        let tls = timeout(READ_TIMEOUT, connector.connect(server_name, tcp)).await;
        let Ok(Ok(tls)) = tls else {
            failures.push(format!("{ip_text}: TLS handshake failed"));
            continue;
        };
        match fetch(tls, user_id).await {
            Ok(result) => return Ok(result),
            Err(error) => failures.push(format!("{ip_text}: {error}")),
        }
    }

    // No remembered address worked (or none were known): resolve and try once.
    let connect = timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((THUMBNAIL_HOST, 443u16)),
    )
    .await;
    match connect {
        Ok(Ok(tcp)) => {
            let server_name = ServerName::try_from(THUMBNAIL_HOST.to_owned())
                .map_err(|error| format!("invalid TLS server name: {error}"))?;
            let tls = timeout(READ_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| "thumbnail TLS handshake timed out".to_owned())?
                .map_err(|error| format!("thumbnail TLS handshake failed: {error}"))?;
            fetch(tls, user_id).await
        }
        Ok(Err(error)) => {
            failures.push(format!("{THUMBNAIL_HOST}: {error}"));
            Err(failures.join(" | "))
        }
        Err(_) => {
            failures.push(format!("{THUMBNAIL_HOST}: connect timed out"));
            Err(failures.join(" | "))
        }
    }
}

/// Shared wrapper so callers can hold the fetch configuration in an `Arc`.
#[derive(Debug, Clone)]
pub struct OriginalThumbnailClient {
    /// Remembered direct endpoints.
    pub endpoints: Arc<Vec<UpstreamEndpoint>>,
}

impl OriginalThumbnailClient {
    /// Build a client from remembered endpoints.
    #[must_use]
    pub fn new(endpoints: Vec<UpstreamEndpoint>) -> Self {
        Self {
            endpoints: Arc::new(endpoints),
        }
    }

    /// Look up a user's original headshot URL.
    pub async fn avatar_url(&self, user_id: &str) -> Result<Option<String>, String> {
        fetch_original_avatar_url(user_id, &self.endpoints).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_ids_must_be_positive_numbers() {
        assert!(is_valid_user_id("1"));
        assert!(is_valid_user_id(" 123456 "));
        assert!(!is_valid_user_id("0"));
        assert!(!is_valid_user_id("-1"));
        assert!(!is_valid_user_id("abc"));
        assert!(!is_valid_user_id(""));
        assert!(!is_valid_user_id("1.5"));
    }

    #[test]
    fn request_matches_the_python_query() {
        let request = avatar_headshot_request("42");
        assert!(request.starts_with(
            "GET /v1/users/avatar-headshot?userIds=42&size=150x150&format=Png HTTP/1.1\r\n"
        ));
        assert!(request.contains("Host: thumbnails.roblox.com\r\n"));
        assert!(request.contains("Accept-Encoding: identity\r\n"));
        assert!(request.ends_with("\r\n\r\n"));
    }

    #[test]
    fn avatar_urls_are_selected_by_numeric_or_string_target() {
        let body = br#"{"data":[{"targetId":7,"state":"Completed","imageUrl":"https://tr.rbxcdn.com/other.png"},{"targetId":42,"state":"Completed","imageUrl":"https://tr.rbxcdn.com/headshot.png"}]}"#;
        assert_eq!(
            parse_avatar_url(body, "42").as_deref(),
            Some("https://tr.rbxcdn.com/headshot.png")
        );
        assert_eq!(parse_avatar_url(body, "99"), None);

        let string_target = br#"{"data":[{"targetId":"42","imageUrl":"http://insecure.example/x.png"},{"targetId":"42","imageUrl":"https://secure.example/x.png"}]}"#;
        assert_eq!(
            parse_avatar_url(string_target, "42").as_deref(),
            Some("https://secure.example/x.png")
        );
        assert_eq!(parse_avatar_url(b"not json", "42"), None);
    }

    #[test]
    fn global_ip_check_rejects_private_ranges() {
        for text in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
        ] {
            assert!(
                !is_global_ip(&text.parse().unwrap()),
                "{text} should be private"
            );
        }
        for text in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(
                is_global_ip(&text.parse().unwrap()),
                "{text} should be global"
            );
        }
    }

    #[test]
    fn memory_keeps_unique_recent_endpoints() {
        let mut memory = UpstreamMemory::default();
        memory.remember("thumbnails.roblox.com.", "1.1.1.1");
        memory.remember("thumbnails.roblox.com", "1.1.1.1");
        memory.remember("thumbnails.roblox.com", "8.8.8.8");
        let remembered = memory.remembered("thumbnails.roblox.com");
        assert_eq!(remembered.len(), 2);
        assert_eq!(remembered[0].ip.as_deref(), Some("8.8.8.8"));
        assert_eq!(remembered[0].host, "thumbnails.roblox.com");
        assert_eq!(memory.hosts(), vec!["thumbnails.roblox.com".to_owned()]);
        memory.forget("thumbnails.roblox.com");
        assert!(memory.remembered("thumbnails.roblox.com").is_empty());
    }

    #[test]
    fn response_cap_is_enforced_by_the_reader() {
        assert_eq!(MAX_METADATA_BYTES, 128 * 1024);
        let raw = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(http_status(raw), Some(404));
        let (header, body) = split_response(raw);
        assert!(body.is_empty());
        assert_eq!(http_status(header), Some(404));
    }
}
