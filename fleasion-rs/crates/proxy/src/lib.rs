//! Local HTTPS interceptor for Fleasion.
//!
//! Two routing modes exist, matching the Python implementation:
//!
//! * **Env proxy** (default): a TLS proxy on `127.0.0.1:58443`; Roblox is
//!   relaunched with the conventional proxy environment variables.
//! * **Hosts file**: `/etc/hosts` entries point the intercepted hosts at
//!   localhost and a direct TLS server listens on port 443.
//!
//! Constants below are copied verbatim from `src/fleasion/utils/paths.py` and
//! `src/fleasion/proxy/server.py`; they must not drift.

use fleasion_core::APP_NAME;

pub mod addons;
pub mod auto_replace;
pub mod body_codec;
pub mod ca;
pub mod client_settings_cache;
pub mod diag;
pub mod error;
pub mod observe;
pub mod original;
pub mod selftest;
pub mod server;
pub mod tls;
pub mod tls_policy;
pub mod traffic;
pub mod upstream;

pub use auto_replace::AutoReplaceRule;
pub use body_codec::Encoding;
pub use error::ProxyError;
pub use original::fetch_original_avatar_url;
pub use selftest::{probe_handshake_via_proxy, probe_via_proxy, ProbeError, ProbeReport};
pub use server::{
    default_bind_addr, start, ProxyConfig, ProxyLogEvent, ProxyObserver, ResponseContext,
    ResponseInterceptor, RunningProxy, UpstreamOverride,
};
pub use tls::{server_config_with_version, InterceptTlsVersion};
pub use tls_policy::{InterceptTlsState, Rejection, SWITCH_AFTER_REJECTIONS};
pub use traffic::{InterceptGate, PendingAction, Stage, TrafficEntry, TrafficLog};
pub use upstream::{AutoConnector, UpstreamEndpoint, UpstreamMode, VpnCaps};

/// Host whose asset-delivery API drives replacement decisions.
pub const PROXY_TARGET_HOST: &str = "assetdelivery.roblox.com";

/// Port used by the direct TLS server in hosts-file mode.
pub const PROXY_PORT: u16 = 443;

/// Loopback port used by the env-proxy backend (no root required).
pub const ENV_PROXY_PORT: u16 = 58443;

/// Control port of the macOS privileged helper daemon.
pub const HELPER_CONTROL_PORT: u16 = 58444;

/// Hosts whose TLS traffic is intercepted.
///
/// The two ClientSettings hosts are included because the custom-FastFlag
/// modifier is always active: Python's `INTERCEPT_HOSTS` adds them while
/// `CustomFflagModifier.is_enabled()` holds, which is always.
pub const INTERCEPTED_HOSTS: [&str; 8] = [
    "assetdelivery.roblox.com",
    "fts.rbxcdn.com",
    "contentdelivery.roblox.com",
    "gamejoin.roblox.com",
    "apis.roblox.com",
    "thumbnails.roblox.com",
    "clientsettings.roblox.com",
    "clientsettingscdn.roblox.com",
];

/// Hosts that serve Player ClientSettings documents.
pub const CLIENT_SETTINGS_HOSTS: [&str; 2] =
    ["clientsettings.roblox.com", "clientsettingscdn.roblox.com"];

/// Assets hosts used for the CDN download path.
pub const CDN_HOSTS: [&str; 2] = ["fts.rbxcdn.com", "contentdelivery.roblox.com"];

/// Asset types whose requests are stripped rather than replaced.
pub const STRIPPABLE_ASSET_TYPES: [&str; 1] = ["TexturePack"];

/// Proxy environment variables handed to a relaunched Roblox client.
pub const ENV_PROXY_VARIABLES: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

/// Hosts excluded from proxying so loopback traffic stays direct.
pub const ENV_PROXY_NO_PROXY: &str = "localhost,127.0.0.1,::1";

/// Human-readable description of the interception target.
#[must_use]
pub fn describe_target() -> String {
    format!(
        "{APP_NAME} intercepts {} hosts via {} (env proxy port {ENV_PROXY_PORT})",
        INTERCEPTED_HOSTS.len(),
        PROXY_TARGET_HOST
    )
}
