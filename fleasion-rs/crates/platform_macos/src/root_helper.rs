//! Privileged macOS proxy helper: installation, control client and daemon.
//!
//! Ported from `utils/macos_proxy_helper.py` and
//! `macos_proxy_helper_daemon.py`.
//!
//! The daemon is a root-owned LaunchDaemon that:
//!
//! * relays `127.0.0.1:443` to the unprivileged proxy backend,
//! * writes and later removes the `/etc/hosts` entries for the allowlisted
//!   Roblox hosts, clearing them automatically 20 seconds after the last
//!   heartbeat lease expires,
//! * patches `ssl/cacert.pem` in validated Roblox app bundles, and
//! * probes whether the backend is reachable.
//!
//! The control socket is loopback-only and every request must carry the
//! 64-character token from `proxy-helper.token`. Paths and ports are injectable
//! so the whole protocol can be exercised without writing to `/etc` or
//! `/Library`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fleasion_core::config_dir;
use fleasion_proxy::{ENV_PROXY_PORT, HELPER_CONTROL_PORT};
use serde_json::{json, Value};

use crate::cert_bundle;
use crate::fsutil;

/// LaunchDaemon label.
pub const HELPER_ID: &str = "com.fleasion.proxy-helper";
/// Version this app build expects from the installed helper.
pub const HELPER_VERSION: u64 = 8;
/// Capabilities the daemon advertises.
pub const HELPER_CAPABILITIES: [&str; 4] = ["hosts", "relay", "patch_ca", "probe_backend"];
/// Capabilities this app build requires from an installed helper.
pub const REQUIRED_CAPABILITIES: [&str; 3] = ["relay", "patch_ca", "probe_backend"];
/// Hosts the helper may redirect.
pub const ALLOWED_HOSTS: [&str; 8] = [
    "apis.roblox.com",
    "assetdelivery.roblox.com",
    "contentdelivery.roblox.com",
    "clientsettings.roblox.com",
    "clientsettingscdn.roblox.com",
    "fts.rbxcdn.com",
    "gamejoin.roblox.com",
    "thumbnails.roblox.com",
];
/// Lease length before active hosts entries are removed.
pub const LEASE_SECONDS: f64 = 20.0;
/// How long the client waits for a freshly installed helper.
pub const HELPER_READY_TIMEOUT: Duration = Duration::from_secs(45);
/// Control polling interval.
pub const HELPER_READY_POLL: Duration = Duration::from_millis(250);
/// Marker appended to every hosts line the helper owns.
pub const HOSTS_MARKER: &str = "# Fleasion proxy entry";
/// Largest accepted control request.
pub const MAX_CONTROL_REQUEST: u64 = 1024 * 1024;

const BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
const END_MARKER: &str = "-----END CERTIFICATE-----";

/// Paths the helper owns. Tests substitute a temporary tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperPaths {
    /// `/Library/PrivilegedHelperTools/com.fleasion.proxy-helper`.
    pub install_path: PathBuf,
    /// `/Library/LaunchDaemons/com.fleasion.proxy-helper.plist`.
    pub plist_path: PathBuf,
    /// Shared token file under the user's config directory.
    pub token_file: PathBuf,
    /// `/Library/Logs`.
    pub log_dir: PathBuf,
    /// Application log.
    pub log_path: PathBuf,
    /// launchd stdout log.
    pub stdout_log_path: PathBuf,
    /// launchd stderr log.
    pub stderr_log_path: PathBuf,
    /// `/etc/hosts`.
    pub hosts_file: PathBuf,
}

impl HelperPaths {
    /// Real system locations, with the token in `config_root`.
    #[must_use]
    pub fn system(config_root: Option<&Path>) -> Self {
        let root = config_root.map_or_else(config_dir, Path::to_path_buf);
        let log_dir = PathBuf::from("/Library/Logs");
        Self {
            install_path: PathBuf::from("/Library/PrivilegedHelperTools").join(HELPER_ID),
            plist_path: PathBuf::from("/Library/LaunchDaemons").join(format!("{HELPER_ID}.plist")),
            token_file: root.join("proxy-helper.token"),
            log_dir: log_dir.clone(),
            log_path: log_dir.join("Fleasion.proxy-helper.log"),
            stdout_log_path: log_dir.join("Fleasion.proxy-helper.stdout.log"),
            stderr_log_path: log_dir.join("Fleasion.proxy-helper.stderr.log"),
            hosts_file: PathBuf::from("/etc/hosts"),
        }
    }

    /// Every managed path rooted under `root`, for tests.
    #[must_use]
    pub fn fixture(root: &Path) -> Self {
        let logs = root.join("Library/Logs");
        Self {
            install_path: root.join("Library/PrivilegedHelperTools").join(HELPER_ID),
            plist_path: root
                .join("Library/LaunchDaemons")
                .join(format!("{HELPER_ID}.plist")),
            token_file: root.join("proxy-helper.token"),
            log_dir: logs.clone(),
            log_path: logs.join("Fleasion.proxy-helper.log"),
            stdout_log_path: logs.join("Fleasion.proxy-helper.stdout.log"),
            stderr_log_path: logs.join("Fleasion.proxy-helper.stderr.log"),
            hosts_file: root.join("hosts"),
        }
    }
}

/// Daemon configuration.
#[derive(Debug, Clone)]
pub struct HelperConfig {
    /// Files the helper manages.
    pub paths: HelperPaths,
    /// Unprivileged env-proxy backend port.
    pub backend_port: u16,
    /// Loopback control port.
    pub control_port: u16,
    /// Privileged relay port (`443` in production).
    pub relay_port: u16,
    /// Heartbeat lease length.
    pub lease_seconds: f64,
    /// Clear stale entries when the daemon starts.
    pub clear_hosts_on_start: bool,
    /// Flush the DNS cache after hosts writes (macOS only in practice).
    pub flush_dns: bool,
    /// Refuse to start unless the process is root.
    pub require_root: bool,
}

impl HelperConfig {
    /// Production configuration.
    #[must_use]
    pub fn system(config_root: Option<&Path>) -> Self {
        Self {
            paths: HelperPaths::system(config_root),
            backend_port: ENV_PROXY_PORT,
            control_port: HELPER_CONTROL_PORT,
            relay_port: 443,
            lease_seconds: LEASE_SECONDS,
            clear_hosts_on_start: true,
            flush_dns: true,
            require_root: true,
        }
    }
}

/// Whether this process is running as root.
#[must_use]
pub fn running_as_root() -> bool {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `geteuid` has no preconditions and only reads process state.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .is_some_and(|uid| uid.trim() == "0")
    }
}

/// Read or create the 64-character control token, mode 0600.
pub fn ensure_token(path: &Path) -> io::Result<String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(existing) = fs::read_to_string(path) {
        let token = existing.trim().to_owned();
        if token.len() >= 32 {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
            return Ok(token);
        }
    }

    let token = random_token()?;
    let temporary = path.with_extension("token.tmp");
    fs::write(&temporary, token.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&temporary, path)?;
    Ok(token)
}

fn random_token() -> io::Result<String> {
    let mut bytes = [0u8; 48];
    #[cfg(unix)]
    {
        let mut source = fs::File::open("/dev/urandom")?;
        source.read_exact(&mut bytes)?;
    }
    #[cfg(not(unix))]
    {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = (seed.rotate_left(u32::try_from(index).unwrap_or(0)) & 0xff) as u8;
        }
    }
    Ok(base64_url(&bytes))
}

fn base64_url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(ALPHABET[usize::from(first >> 2)] as char);
        output.push(ALPHABET[usize::from(((first & 0x03) << 4) | (second >> 4))] as char);
        if chunk.len() > 1 {
            output.push(ALPHABET[usize::from(((second & 0x0f) << 2) | (third >> 6))] as char);
        }
        if chunk.len() > 2 {
            output.push(ALPHABET[usize::from(third & 0x3f)] as char);
        }
    }
    output
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

fn read_token(path: &Path) -> io::Result<String> {
    let token = fs::read_to_string(path)?.trim().to_owned();
    if token.len() < 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helper token is missing or invalid",
        ));
    }
    Ok(token)
}

fn preface() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>".to_string()
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Build the LaunchDaemon plist, sorted like Python's `plistlib`.
#[must_use]
pub fn build_plist(paths: &HelperPaths, backend_port: u16, control_port: u16) -> String {
    let arguments = [
        paths.install_path.display().to_string(),
        "--token-file".to_owned(),
        paths.token_file.display().to_string(),
        "--backend-port".to_owned(),
        backend_port.to_string(),
        "--control-port".to_owned(),
        control_port.to_string(),
        "--log-path".to_owned(),
        paths.log_path.display().to_string(),
    ];
    let mut plist = preface();
    plist.push_str("\n\t<key>KeepAlive</key>\n\t<true/>");
    plist.push_str(&format!(
        "\n\t<key>Label</key>\n\t<string>{}</string>",
        xml_escape(HELPER_ID)
    ));
    plist.push_str("\n\t<key>ProcessType</key>\n\t<string>Background</string>");
    plist.push_str("\n\t<key>ProgramArguments</key>\n\t<array>");
    for argument in arguments {
        plist.push_str(&format!("\n\t\t<string>{}</string>", xml_escape(&argument)));
    }
    plist.push_str("\n\t</array>");
    plist.push_str("\n\t<key>RunAtLoad</key>\n\t<true/>");
    plist.push_str(&format!(
        "\n\t<key>StandardErrorPath</key>\n\t<string>{}</string>",
        xml_escape(&paths.stderr_log_path.display().to_string())
    ));
    plist.push_str(&format!(
        "\n\t<key>StandardOutPath</key>\n\t<string>{}</string>",
        xml_escape(&paths.stdout_log_path.display().to_string())
    ));
    plist.push_str("\n\t<key>ThrottleInterval</key>\n\t<integer>2</integer>");
    plist.push_str("\n</dict>\n</plist>\n");
    plist
}

/// Shell-quote one argument for the privileged installer script.
#[must_use]
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Privileged installation script handed to `osascript`.
///
/// The script stops any previous instance, refuses to kill an unrelated
/// listener on the control port, installs the helper and plist root-owned, then
/// bootstraps the service with `launchctl load -w` as the pre-Big Sur fallback.
#[must_use]
pub fn installer_script(
    source: &Path,
    staged_plist: &Path,
    paths: &HelperPaths,
    _backend_port: u16,
    control_port: u16,
) -> String {
    let install_dir = paths.install_path.parent().map_or_else(
        || PathBuf::from("/Library/PrivilegedHelperTools"),
        Path::to_path_buf,
    );
    let plist_dir = paths.plist_path.parent().map_or_else(
        || PathBuf::from("/Library/LaunchDaemons"),
        Path::to_path_buf,
    );
    let service = format!("system/{HELPER_ID}");
    format!(
        r#"set -e
bootout_output="$(/bin/launchctl bootout {service} 2>&1)" || true
/bin/launchctl bootout system {plist} >/dev/null 2>&1 || true
/bin/sleep 0.2
if /bin/launchctl print {service} >/dev/null 2>&1; then
  /bin/launchctl kill SIGKILL {service} >/dev/null 2>&1 || true
  /bin/sleep 0.2
  /bin/launchctl bootout {service} >/dev/null 2>&1 || true
  /bin/launchctl bootout system {plist} >/dev/null 2>&1 || true
  /bin/sleep 0.2
fi
if /bin/launchctl print {service} >/dev/null 2>&1; then
  /bin/echo "could not unload existing helper service: $bootout_output" >&2
  exit 41
fi
listener_pids="$(/usr/sbin/lsof -nP -t -iTCP:{control_port} -sTCP:LISTEN 2>/dev/null || true)"
if [ -n "$listener_pids" ]; then
  for listener_pid in $listener_pids; do
    listener_executable="$(/usr/sbin/lsof -a -p "$listener_pid" -d txt -Fn 2>/dev/null | /usr/bin/sed -n 's/^n//p' | /usr/bin/head -n 1)"
    listener_uid="$(/bin/ps -p "$listener_pid" -o uid= 2>/dev/null | /usr/bin/tr -d '[:space:]')"
    if [ "$listener_executable" != "{install}" ] || [ "$listener_uid" != "0" ]; then
      /bin/echo "control port {control_port} is owned by unexpected pid=$listener_pid uid=$listener_uid executable=$listener_executable" >&2
      /usr/sbin/lsof -nP -iTCP:{control_port} -sTCP:LISTEN >&2 || true
      exit 43
    fi
    /bin/kill -KILL "$listener_pid" >/dev/null 2>&1 || true
  done
  /bin/sleep 0.5
fi
/usr/bin/install -d -o root -g wheel -m 755 {install_dir}
/usr/bin/install -d -o root -g wheel -m 755 {log_dir}
/usr/bin/install -o root -g wheel -m 644 /dev/null {log}
/usr/bin/install -o root -g wheel -m 644 /dev/null {stdout_log}
/usr/bin/install -o root -g wheel -m 644 /dev/null {stderr_log}
/usr/bin/install -o root -g wheel -m 755 {staging} {install}
/usr/bin/install -d -o root -g wheel -m 755 {plist_dir}
/usr/bin/install -o root -g wheel -m 644 {staged_plist} {plist}
/usr/bin/xattr -c {install} {plist} >/dev/null 2>&1 || true
set +e
bootstrap_output="$(/bin/launchctl bootstrap system {plist} 2>&1)"
bootstrap_status=$?
if [ "$bootstrap_status" -ne 0 ]; then
  /bin/launchctl bootout {service} >/dev/null 2>&1 || true
  /bin/launchctl bootout system {plist} >/dev/null 2>&1 || true
  /bin/sleep 0.5
  bootstrap_retry_output="$(/bin/launchctl bootstrap system {plist} 2>&1)"
  bootstrap_retry_status=$?
else
  bootstrap_retry_output=""
  bootstrap_retry_status=0
fi
if [ "$bootstrap_status" -ne 0 ] && [ "$bootstrap_retry_status" -ne 0 ]; then
  load_output="$(/bin/launchctl load -w {plist} 2>&1)"
  load_status=$?
else
  load_output=""
  load_status=0
fi
/bin/launchctl enable {service} >/dev/null 2>&1 || true
if [ "$bootstrap_status" -ne 0 ]; then
  /bin/echo "bootstrap failed ($bootstrap_status): $bootstrap_output"
fi
if [ "$bootstrap_retry_status" -ne 0 ]; then
  /bin/echo "bootstrap retry failed ($bootstrap_retry_status): $bootstrap_retry_output"
fi
if [ "$load_status" -ne 0 ]; then
  /bin/echo "legacy load failed ($load_status): $load_output"
fi
if [ "$bootstrap_status" -ne 0 ] && [ "$bootstrap_retry_status" -ne 0 ] && [ "$load_status" -ne 0 ]; then
  exit 42
fi
exit 0
"#,
        service = service,
        plist = shell_quote(&paths.plist_path.display().to_string()),
        control_port = control_port,
        install = shell_quote(&paths.install_path.display().to_string()),
        install_dir = shell_quote(&install_dir.display().to_string()),
        log_dir = shell_quote(&paths.log_dir.display().to_string()),
        log = shell_quote(&paths.log_path.display().to_string()),
        stdout_log = shell_quote(&paths.stdout_log_path.display().to_string()),
        stderr_log = shell_quote(&paths.stderr_log_path.display().to_string()),
        staging = shell_quote(&source.display().to_string()),
        plist_dir = shell_quote(&plist_dir.display().to_string()),
        staged_plist = shell_quote(&staged_plist.display().to_string()),
    )
}

/// Why a helper identity is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperIdentity {
    /// Version reported by the daemon.
    pub version: u64,
    /// Backend port reported by the daemon.
    pub backend_port: u16,
    /// Capabilities reported by the daemon.
    pub capabilities: Vec<String>,
}

impl HelperIdentity {
    /// Parse a status object, returning `None` for malformed values.
    #[must_use]
    pub fn from_status(status: &Value) -> Option<Self> {
        let version = status.get("version").and_then(Value::as_u64)?;
        let backend_port = status
            .get("backend_port")
            .and_then(Value::as_u64)
            .and_then(|value| u16::try_from(value).ok())?;
        let capabilities = status
            .get("capabilities")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            version,
            backend_port,
            capabilities,
        })
    }

    /// Whether this build's required version and capabilities are present.
    #[must_use]
    pub fn matches_this_build(&self) -> bool {
        self.version == HELPER_VERSION
            && REQUIRED_CAPABILITIES
                .iter()
                .all(|required| self.capabilities.iter().any(|value| value == required))
    }
}

/// Loopback control client.
#[derive(Debug, Clone)]
pub struct HelperClient {
    token_file: PathBuf,
    control_port: u16,
    timeout: Duration,
}

impl HelperClient {
    /// Client for the production control port and token location.
    #[must_use]
    pub fn system(config_root: Option<&Path>) -> Self {
        Self::new(
            HelperPaths::system(config_root).token_file,
            HELPER_CONTROL_PORT,
        )
    }

    /// Client for explicit paths/port (tests and injected installs).
    #[must_use]
    pub fn new(token_file: PathBuf, control_port: u16) -> Self {
        Self {
            token_file,
            control_port,
            timeout: Duration::from_secs(3),
        }
    }

    /// Override the connect/read/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Send one control request and parse the JSON reply.
    pub fn request(&self, action: &str, extra: Value) -> Result<Value, String> {
        let token = ensure_token(&self.token_file).map_err(|error| error.to_string())?;
        let mut request = serde_json::Map::new();
        request.insert("token".to_owned(), Value::String(token));
        request.insert("action".to_owned(), Value::String(action.to_owned()));
        if let Value::Object(fields) = extra {
            request.extend(fields);
        }
        let payload =
            serde_json::to_vec(&Value::Object(request)).map_err(|error| error.to_string())?;

        let address = SocketAddr::from(([127, 0, 0, 1], self.control_port));
        // One request per connection. A reset that arrives before the reply
        // does is a lost reply, not a lost request: the helper answered and the
        // answer went down with the socket, so one retry recovers it. A second
        // failure is reported as it is.
        match self.connect_and_send(&address, &payload) {
            Err((error, true)) => self
                .connect_and_send(&address, &payload)
                .map_err(|_| format!("control read failed: {error}")),
            other => other.map_err(|(error, _)| error),
        }
    }

    fn connect_and_send(
        &self,
        address: &SocketAddr,
        payload: &[u8],
    ) -> Result<Value, (String, bool)> {
        let mut stream = TcpStream::connect_timeout(address, self.timeout)
            .map_err(|error| (format!("control connect failed: {error}"), false))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        stream
            .write_all(payload)
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
            .map_err(|error| (format!("control write failed: {error}"), false))?;
        let _ = stream.shutdown(Shutdown::Write);
        read_reply(stream)
    }

    /// `status` reply, or `None` when the helper is unreachable.
    #[must_use]
    pub fn status(&self) -> Option<Value> {
        self.request("status", json!({})).ok()
    }

    /// Whether the helper is reachable, on the env-proxy port and this build.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        let Some(status) = self.status() else {
            return false;
        };
        HelperIdentity::from_status(&status).is_some_and(|identity| {
            identity.backend_port == ENV_PROXY_PORT && identity.matches_this_build()
        })
    }

    /// Apply the hosts allowlist.
    pub fn apply_hosts(&self, hosts: &BTreeSet<String>) -> Result<Value, String> {
        self.request(
            "apply",
            json!({ "hosts": hosts.iter().cloned().collect::<Vec<_>>() }),
        )
    }

    /// Remove every managed hosts entry.
    pub fn clear_hosts(&self) -> Result<Value, String> {
        self.request("clear", json!({}))
    }

    /// Refresh the hosts lease.
    pub fn heartbeat(&self) -> Result<Value, String> {
        self.request("heartbeat", json!({}))
    }

    /// Ask the helper to probe the unprivileged backend.
    pub fn probe_backend(&self) -> Value {
        self.request("probe_backend", json!({}))
            .unwrap_or_else(|error| {
                json!({
                    "ok": false,
                    "reachable": false,
                    "backend_port": ENV_PROXY_PORT,
                    "error": error,
                })
            })
    }

    /// Ask the helper to patch Roblox CA bundles.
    pub fn patch_ca(&self, ca_pem: &str, installs: Value) -> Result<Value, String> {
        self.request(
            "patch_ca",
            json!({ "ca_pem": ca_pem, "installs": installs }),
        )
    }
}

/// Install the helper with one administrator approval and wait until ready.
///
/// Only macOS can run the privileged installer; elsewhere this reports the
/// unsupported platform rather than pretending to install.
pub fn install_helper(
    source: &Path,
    paths: &HelperPaths,
    backend_port: u16,
    control_port: u16,
) -> Result<(), String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (source, paths, backend_port, control_port);
        Err("The macOS proxy helper is only available on macOS.".to_owned())
    }
    #[cfg(target_os = "macos")]
    {
        if !source.is_file() {
            return Err(format!(
                "Bundled helper executable is missing: {}",
                source.display()
            ));
        }
        ensure_token(&paths.token_file).map_err(|error| error.to_string())?;

        let staging_dir = std::env::temp_dir().join(format!(
            "{HELPER_ID}.{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        ));
        fs::create_dir_all(&staging_dir).map_err(|error| error.to_string())?;
        fsutil::set_mode(&staging_dir, 0o755).map_err(|error| error.to_string())?;
        let staged_helper = staging_dir.join(HELPER_ID);
        let staged_plist = staging_dir.join(format!("{HELPER_ID}.plist"));
        fs::copy(source, &staged_helper).map_err(|error| error.to_string())?;
        fsutil::set_mode(&staged_helper, 0o644).map_err(|error| error.to_string())?;
        fs::write(
            &staged_plist,
            build_plist(paths, backend_port, control_port),
        )
        .map_err(|error| error.to_string())?;

        let script = installer_script(
            &staged_helper,
            &staged_plist,
            paths,
            backend_port,
            control_port,
        );
        let apple_script = format!(
            "do shell script {} with administrator privileges",
            serde_json::to_string(&script).map_err(|error| error.to_string())?
        );
        let mut script_command = std::process::Command::new("/usr/bin/osascript");
        script_command.arg("-e").arg(apple_script);
        let output = crate::commands::output(&mut script_command)
            .map_err(|error| format!("Could not run the helper installer: {error}"))?;
        let _ = fs::remove_dir_all(&staging_dir);
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(if detail.is_empty() {
                format!(
                    "Helper installer exited with code {:?}.",
                    output.status.code()
                )
            } else {
                detail
            });
        }

        let client = HelperClient::new(paths.token_file.clone(), control_port);
        let deadline = Instant::now() + HELPER_READY_TIMEOUT;
        while Instant::now() < deadline {
            if client.is_ready() {
                return Ok(());
            }
            std::thread::sleep(HELPER_READY_POLL);
        }
        Err(format!(
            "The helper was installed but did not become ready within {} seconds. Diagnostic logs were created at:\n  {}\n  {}",
            HELPER_READY_TIMEOUT.as_secs(),
            paths.log_path.display(),
            paths.stderr_log_path.display()
        ))
    }
}

/// Stop and remove the helper.
pub fn uninstall_helper(paths: &HelperPaths) -> Result<(), String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = paths;
        Err("The macOS proxy helper is only available on macOS.".to_owned())
    }
    #[cfg(target_os = "macos")]
    {
        let service = format!("system/{HELPER_ID}");
        let script = format!(
            r#"/bin/launchctl bootout {service} >/dev/null 2>&1 || true
/bin/launchctl bootout system {plist} >/dev/null 2>&1 || true
/bin/rm -f {install} {plist}
exit 0
"#,
            plist = shell_quote(&paths.plist_path.display().to_string()),
            install = shell_quote(&paths.install_path.display().to_string()),
        );
        let apple_script = format!(
            "do shell script {} with administrator privileges",
            serde_json::to_string(&script).map_err(|error| error.to_string())?
        );
        let mut script_command = std::process::Command::new("/usr/bin/osascript");
        script_command.arg("-e").arg(apple_script);
        let output = crate::commands::output(&mut script_command)
            .map_err(|error| format!("Could not run the helper uninstaller: {error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Err(if detail.is_empty() {
                "Helper uninstaller failed".to_owned()
            } else {
                detail
            })
        }
    }
}

/// Append-only helper log with Python's 2 MiB / two-backup rotation.
#[derive(Debug, Clone)]
pub struct HelperLog {
    path: PathBuf,
}

impl HelperLog {
    /// Log writing to `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Write one line, rotating first when the file is too large.
    pub fn log(&self, level: &str, message: &str) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::metadata(&self.path).is_ok_and(|metadata| metadata.len() >= 2 * 1024 * 1024) {
            let second = PathBuf::from(format!("{}.2", self.path.display()));
            let first = PathBuf::from(format!("{}.1", self.path.display()));
            let _ = fs::remove_file(&second);
            let _ = fs::rename(&first, &second);
            let _ = fs::rename(&self.path, &first);
        }
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        if let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{seconds} [{level}] {message}");
        }
    }
}

/// Runtime state shared by the control and lease threads.
#[derive(Debug)]
struct HelperState {
    active_hosts: BTreeSet<String>,
    last_heartbeat: Instant,
}

/// A running helper daemon; dropping it does not stop the threads.
#[derive(Debug)]
pub struct HelperServer {
    control_addr: SocketAddr,
    relay_addr: SocketAddr,
    state: Arc<Mutex<HelperState>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl HelperServer {
    /// Bind the control and relay listeners and start the daemon threads.
    pub fn start(config: HelperConfig) -> io::Result<Self> {
        if config.require_root && !running_as_root() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Fleasion proxy helper must run as root",
            ));
        }
        let token = read_token(&config.paths.token_file)?;
        if token.len() < 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "helper token is missing or invalid",
            ));
        }
        let log = HelperLog::new(config.paths.log_path.clone());
        let state = Arc::new(Mutex::new(HelperState {
            active_hosts: BTreeSet::new(),
            last_heartbeat: Instant::now(),
        }));
        let stop = Arc::new(AtomicBool::new(false));

        if config.clear_hosts_on_start {
            if let Err(error) = set_hosts(&config, &state, &log, &BTreeSet::new()) {
                log.log("ERROR", &format!("startup hosts cleanup failed: {error}"));
            }
        }

        let control_listener = TcpListener::bind(("127.0.0.1", config.control_port))?;
        control_listener.set_nonblocking(true)?;
        let control_addr = control_listener.local_addr()?;
        let relay_listener = TcpListener::bind(("127.0.0.1", config.relay_port))?;
        relay_listener.set_nonblocking(true)?;
        let relay_addr = relay_listener.local_addr()?;

        log.log(
            "INFO",
            &format!(
                "helper starting: version={HELPER_VERSION} pid={} ppid={} executable={}; control 127.0.0.1:{}, relay 127.0.0.1:{} -> 127.0.0.1:{}",
                std::process::id(),
                std::process::id(),
                std::env::current_exe().map_or_else(|_| "unknown".to_owned(), |path| path.display().to_string()),
                control_addr.port(),
                relay_addr.port(),
                config.backend_port
            ),
        );

        let mut server = Self {
            control_addr,
            relay_addr,
            state,
            stop,
            threads: Vec::new(),
        };
        server.spawn_control(control_listener, config.clone(), log.clone());
        server.spawn_relay(relay_listener, config.clone(), log.clone());
        server.spawn_lease(config, log);
        Ok(server)
    }

    /// Bound control address (useful when port 0 was requested).
    #[must_use]
    pub fn control_addr(&self) -> SocketAddr {
        self.control_addr
    }

    /// Bound relay address (useful when port 0 was requested).
    #[must_use]
    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    /// Currently active hosts entries.
    #[must_use]
    pub fn active_hosts(&self) -> BTreeSet<String> {
        self.state
            .lock()
            .map(|state| state.active_hosts.clone())
            .unwrap_or_default()
    }

    fn spawn_control(&mut self, listener: TcpListener, config: HelperConfig, log: HelperLog) {
        let state = Arc::clone(&self.state);
        let stop = Arc::clone(&self.stop);
        let token_file = config.paths.token_file.clone();
        let handle = std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let config = config.clone();
                        let state = Arc::clone(&state);
                        let log = log.clone();
                        let token_file = token_file.clone();
                        std::thread::spawn(move || {
                            let _ = handle_control(stream, &config, &state, &log, &token_file);
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => {
                        log.log("ERROR", &format!("control accept failed: {error}"));
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        });
        self.threads.push(handle);
    }

    fn spawn_relay(&mut self, listener: TcpListener, config: HelperConfig, log: HelperLog) {
        let stop = Arc::clone(&self.stop);
        let handle = std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((client, peer)) => {
                        let backend_port = config.backend_port;
                        let log = log.clone();
                        std::thread::spawn(move || {
                            relay_connection(client, peer, backend_port, &log);
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => {
                        log.log("ERROR", &format!("relay accept failed: {error}"));
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        });
        self.threads.push(handle);
    }

    fn spawn_lease(&mut self, config: HelperConfig, log: HelperLog) {
        let state = Arc::clone(&self.state);
        let stop = Arc::clone(&self.stop);
        let handle = std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
                let expired = {
                    let Ok(state) = state.lock() else {
                        continue;
                    };
                    !state.active_hosts.is_empty()
                        && state.last_heartbeat.elapsed().as_secs_f64() > config.lease_seconds
                };
                if expired {
                    log.log(
                        "WARNING",
                        "proxy heartbeat lease expired; clearing hosts entries",
                    );
                    if let Err(error) = set_hosts(&config, &state, &log, &BTreeSet::new()) {
                        log.log(
                            "ERROR",
                            &format!("failed to clear hosts after lease expiry: {error}"),
                        );
                    }
                }
            }
        });
        self.threads.push(handle);
    }

    /// Stop accepting work and join every daemon thread.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "macos")]
static TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "macos")]
extern "C" fn request_termination(_signal: libc::c_int) {
    TERMINATE_REQUESTED.store(true, Ordering::Relaxed);
}

#[cfg(target_os = "macos")]
fn termination_requested() -> bool {
    TERMINATE_REQUESTED.load(Ordering::Relaxed)
}

#[cfg(not(target_os = "macos"))]
fn termination_requested() -> bool {
    false
}

/// Run the helper until SIGTERM/SIGINT, clearing managed hosts on exit.
pub fn run_helper(config: HelperConfig) -> io::Result<()> {
    let server = HelperServer::start(config.clone())?;
    #[cfg(target_os = "macos")]
    {
        // SAFETY: the handler only stores to an atomic, which is
        // async-signal-safe, and the signal numbers are valid constants.
        unsafe {
            libc::signal(
                libc::SIGTERM,
                request_termination as *const () as libc::sighandler_t,
            );
            libc::signal(
                libc::SIGINT,
                request_termination as *const () as libc::sighandler_t,
            );
        }
    }
    while !termination_requested() {
        std::thread::sleep(Duration::from_millis(200));
    }
    let log = HelperLog::new(config.paths.log_path.clone());
    if let Err(error) = set_hosts(&config, &server.state, &log, &BTreeSet::new()) {
        log.log("ERROR", &format!("shutdown hosts cleanup failed: {error}"));
    }
    server.stop();
    Ok(())
}

/// One JSON reply line, and whether a failure is worth one retry.
///
/// The helper answers on the same connection it read the request from and then
/// closes it. A socket closed while it still held unread data resets the
/// connection, and the kernel throws away the reply with it, so a reset before
/// any byte of the reply arrives is a lost answer rather than a lost request.
fn read_reply(stream: TcpStream) -> Result<Value, (String, bool)> {
    let mut reader = BufReader::new(stream.take(MAX_CONTROL_REQUEST));
    let mut line = Vec::new();
    let text = match reader.read_until(b'\n', &mut line) {
        Ok(0) => {
            return Err((
                "control read failed: the helper closed without a reply".to_owned(),
                true,
            ));
        }
        Ok(_) => String::from_utf8(line).map_err(|error| (error.to_string(), false))?,
        Err(error) => {
            let retryable = matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            );
            return Err((format!("control read failed: {error}"), retryable));
        }
    };
    serde_json::from_str(text.trim())
        .map_err(|error| (format!("control reply is invalid: {error}"), false))
}

fn handle_control(
    stream: TcpStream,
    config: &HelperConfig,
    state: &Arc<Mutex<HelperState>>,
    log: &HelperLog,
    token_file: &Path,
) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.take(MAX_CONTROL_REQUEST));
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line)?;
    let response = match String::from_utf8(line) {
        Ok(text) => match serde_json::from_str::<Value>(text.trim()) {
            Ok(request) => dispatch(config, state, log, token_file, &request),
            Err(error) => json!({"ok": false, "error": format!("invalid request: {error}")}),
        },
        Err(error) => json!({"ok": false, "error": error.to_string()}),
    };
    let mut stream = reader.into_inner().into_inner();
    let encoded = serde_json::to_vec(&response).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    let written = stream
        .write_all(&encoded)
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush());
    // Close the reply off and drain what the client still had in flight before
    // the socket is dropped. Closing a socket that still has unread data makes
    // the kernel send a reset, and a reset discards the reply that was just
    // written: the client then reports "connection reset" instead of the
    // "unauthorized" answer this helper owes it.
    let _ = stream.shutdown(Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let mut sink = [0_u8; 512];
    while matches!(stream.read(&mut sink), Ok(read) if read > 0) {}
    written
}

fn dispatch(
    config: &HelperConfig,
    state: &Arc<Mutex<HelperState>>,
    log: &HelperLog,
    token_file: &Path,
    request: &Value,
) -> Value {
    let supplied = request
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Ok(expected) = read_token(token_file) else {
        return json!({"ok": false, "error": "helper token is missing or invalid"});
    };
    if !constant_time_eq(supplied, &expected) {
        return json!({"ok": false, "error": "unauthorized"});
    }

    match request
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or_default()
    {
        "status" => status(config, state),
        "apply" => {
            let Some(values) = request.get("hosts").and_then(Value::as_array) else {
                return json!({"ok": false, "error": "hosts must be a list"});
            };
            let hosts: BTreeSet<String> = values
                .iter()
                .filter_map(Value::as_str)
                .map(|host| host.trim().to_ascii_lowercase())
                .collect();
            match set_hosts(config, state, log, &hosts) {
                Ok(()) => status(config, state),
                Err(error) => json!({"ok": false, "error": error.to_string()}),
            }
        }
        "clear" => match set_hosts(config, state, log, &BTreeSet::new()) {
            Ok(()) => status(config, state),
            Err(error) => json!({"ok": false, "error": error.to_string()}),
        },
        "heartbeat" => {
            if let Ok(mut state) = state.lock() {
                if !state.active_hosts.is_empty() {
                    state.last_heartbeat = Instant::now();
                }
            }
            status(config, state)
        }
        "probe_backend" => probe_backend(config.backend_port),
        "patch_ca" => {
            let ca_pem = request
                .get("ca_pem")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let installs = request
                .get("installs")
                .cloned()
                .unwrap_or(Value::Array(Vec::new()));
            patch_ca(ca_pem, &installs, log)
        }
        _ => json!({"ok": false, "error": "unsupported action"}),
    }
}

fn status(config: &HelperConfig, state: &Arc<Mutex<HelperState>>) -> Value {
    let (hosts, lease_remaining) = match state.lock() {
        Ok(state) => {
            let remaining = if state.active_hosts.is_empty() {
                0.0
            } else {
                (config.lease_seconds - state.last_heartbeat.elapsed().as_secs_f64()).max(0.0)
            };
            (state.active_hosts.clone(), remaining)
        }
        Err(_) => (BTreeSet::new(), 0.0),
    };
    json!({
        "ok": true,
        "version": HELPER_VERSION,
        "capabilities": HELPER_CAPABILITIES,
        "pid": std::process::id(),
        "ppid": parent_pid(),
        "executable": std::env::current_exe().map_or_else(|_| "unknown".to_owned(), |path| path.display().to_string()),
        "active_hosts": hosts.into_iter().collect::<Vec<_>>(),
        "backend_port": config.backend_port,
        "lease_remaining": lease_remaining,
    })
}

fn parent_pid() -> u32 {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `getppid` has no preconditions.
        u32::try_from(unsafe { libc::getppid() }).unwrap_or(0)
    }
    #[cfg(not(target_os = "macos"))]
    {
        0
    }
}

fn probe_backend(backend_port: u16) -> Value {
    let started = Instant::now();
    let address = SocketAddr::from(([127, 0, 0, 1], backend_port));
    match TcpStream::connect_timeout(&address, Duration::from_secs(2)) {
        Ok(stream) => {
            drop(stream);
            json!({
                "ok": true,
                "reachable": true,
                "backend_port": backend_port,
                "elapsed_ms": started.elapsed().as_millis(),
                "error_type": "",
                "errno": null,
                "error": "",
            })
        }
        Err(error) => json!({
            "ok": true,
            "reachable": false,
            "backend_port": backend_port,
            "elapsed_ms": started.elapsed().as_millis(),
            "error_type": "OSError",
            "errno": error.raw_os_error(),
            "error": error.to_string(),
        }),
    }
}

fn relay_connection(client: TcpStream, peer: SocketAddr, backend_port: u16, log: &HelperLog) {
    let address = SocketAddr::from(([127, 0, 0, 1], backend_port));
    let backend = match TcpStream::connect_timeout(&address, Duration::from_secs(3)) {
        Ok(stream) => stream,
        Err(error) => {
            log.log(
                "WARNING",
                &format!("relay backend connection failed for client {peer}: 127.0.0.1:{backend_port}: {error}"),
            );
            return;
        }
    };
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = backend.set_read_timeout(None);
    let _ = backend.set_write_timeout(None);
    let (Ok(client_read), Ok(mut client_write)) = (client.try_clone(), client.try_clone()) else {
        return;
    };
    let (Ok(backend_read), Ok(mut backend_write)) = (backend.try_clone(), backend.try_clone())
    else {
        return;
    };
    let forward = std::thread::spawn(move || {
        pump(client_read, &mut backend_write);
        let _ = backend_write.shutdown(Shutdown::Write);
    });
    pump(backend_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    let _ = forward.join();
}

fn pump(mut source: TcpStream, destination: &mut TcpStream) {
    let mut buffer = [0u8; 65536];
    loop {
        match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                if destination.write_all(&buffer[..read]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = destination.flush();
}

fn default_hosts_content() -> String {
    "##\n# Host Database\n#\n# localhost is used to configure the loopback interface\n# when the system is booting.  Do not change this entry.\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n".to_owned()
}

fn line_targets_allowed_host(line: &str) -> bool {
    let active = line.split('#').next().unwrap_or_default().trim();
    let parts: Vec<&str> = active.split_whitespace().collect();
    if parts.len() < 2 || parts[0] != "127.0.0.1" {
        return false;
    }
    parts[1..]
        .iter()
        .any(|host| ALLOWED_HOSTS.contains(&host.to_ascii_lowercase().as_str()))
}

/// Remove Fleasion-owned and allowlisted loopback lines from hosts content.
///
/// Returns the cleaned text and the number of removed lines.
#[must_use]
pub fn strip_hosts_leftovers(content: &str) -> (String, usize) {
    let mut cleaned = String::with_capacity(content.len());
    let mut removed = 0;
    for line in content.split_inclusive('\n') {
        if line.contains(HOSTS_MARKER) || line_targets_allowed_host(line) {
            removed += 1;
        } else {
            cleaned.push_str(line);
        }
    }
    (cleaned, removed)
}

/// Number of Fleasion leftovers in hosts content.
#[must_use]
pub fn hosts_leftover_count(content: &str) -> usize {
    strip_hosts_leftovers(content).1
}

/// Remove every Fleasion hosts leftover from `/etc/hosts`.
///
/// A no-op when the file is already clean. When root is needed, macOS shows
/// its standard administrator prompt through `osascript`.
pub fn clean_hosts_leftovers() -> Result<usize, String> {
    let path = Path::new("/etc/hosts");
    let content = fs::read_to_string(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    let (cleaned, removed) = strip_hosts_leftovers(&content);
    if removed == 0 {
        return Ok(0);
    }

    if fsutil::write_atomic(path, cleaned.as_bytes()).is_ok() {
        let _ = fsutil::set_mode(path, 0o644);
        return Ok(removed);
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let temporary =
        std::env::temp_dir().join(format!("fleasion-hosts-{}-{stamp}.tmp", std::process::id()));
    fs::write(&temporary, cleaned.as_bytes())
        .map_err(|error| format!("could not stage the cleaned hosts file: {error}"))?;
    let command = format!(
        "/bin/cp {} /etc/hosts && /bin/chmod 644 /etc/hosts",
        shell_quote(&temporary.display().to_string())
    );
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        command.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let mut script_command = Command::new("/usr/bin/osascript");
    script_command.args(["-e", &script]);
    let output = crate::commands::output(&mut script_command);
    let _ = fs::remove_file(&temporary);

    match output {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(if stderr.is_empty() {
                "the administrator prompt did not allow the hosts cleanup".to_owned()
            } else {
                format!("hosts cleanup was not authorised: {stderr}")
            });
        }
        Err(error) => return Err(format!("could not request administrator access: {error}")),
    }

    let remaining = fs::read_to_string(path)
        .map(|content| hosts_leftover_count(&content))
        .map_err(|error| format!("could not verify {}: {error}", path.display()))?;
    if remaining > 0 {
        return Err(format!(
            "{} Fleasion hosts line(s) remained in {}",
            remaining,
            path.display()
        ));
    }
    Ok(removed)
}

fn parse_entries(content: &str) -> BTreeMap<String, Vec<(String, usize, String)>> {
    let mut entries: BTreeMap<String, Vec<(String, usize, String)>> = BTreeMap::new();
    for (index, raw_line) in content.lines().enumerate() {
        let active = raw_line.split('#').next().unwrap_or_default().trim();
        let parts: Vec<&str> = active.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        for host in &parts[1..] {
            entries.entry(host.to_ascii_lowercase()).or_default().push((
                parts[0].to_owned(),
                index + 1,
                raw_line.to_owned(),
            ));
        }
    }
    entries
}

fn set_hosts(
    config: &HelperConfig,
    state: &Arc<Mutex<HelperState>>,
    log: &HelperLog,
    requested: &BTreeSet<String>,
) -> io::Result<()> {
    if requested
        .iter()
        .any(|host| !ALLOWED_HOSTS.contains(&host.as_str()))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "request contains a host outside the Fleasion allowlist",
        ));
    }
    let content = match fs::read_to_string(&config.paths.hosts_file) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => default_hosts_content(),
        Err(error) => return Err(error),
    };
    let entries = parse_entries(&content);
    for host in requested {
        for (ip, line, raw_line) in entries.get(host).into_iter().flatten() {
            if ip != "127.0.0.1" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("hosts conflict for {host} at line {line}: {raw_line}"),
                ));
            }
        }
    }

    let (cleaned, _) = strip_hosts_leftovers(&content);
    let mut body = cleaned.trim_end_matches('\n').to_owned();
    if !requested.is_empty() {
        let additions = requested
            .iter()
            .map(|host| format!("127.0.0.1 {host} {HOSTS_MARKER}"))
            .collect::<Vec<_>>()
            .join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        body.push_str(&additions);
    }
    body.push('\n');
    fsutil::write_atomic(&config.paths.hosts_file, body.as_bytes())?;

    if config.flush_dns {
        flush_dns(log);
    }
    if let Ok(mut state) = state.lock() {
        state.active_hosts = requested.clone();
        state.last_heartbeat = Instant::now();
    }
    log.log(
        "INFO",
        &format!(
            "active hosts updated: {}",
            if requested.is_empty() {
                "none".to_owned()
            } else {
                requested.iter().cloned().collect::<Vec<_>>().join(", ")
            }
        ),
    );
    Ok(())
}

fn flush_dns(log: &HelperLog) {
    #[cfg(target_os = "macos")]
    {
        for (command, arguments) in [
            ("/usr/bin/dscacheutil", vec!["-flushcache"]),
            ("/usr/bin/killall", vec!["-HUP", "mDNSResponder"]),
        ] {
            let mut flush = std::process::Command::new(command);
            flush.args(arguments);
            match crate::commands::output(&mut flush) {
                Ok(_) => {}
                Err(error) => log.log("WARNING", &format!("DNS flush failed ({command}): {error}")),
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = log;
    }
}

fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn normalize_pem_block(pem: &str) -> String {
    format!("{}\n", normalize_newlines(pem).trim())
}

fn pem_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut search_from = 0;
    while let Some(found) = text[search_from..].find(BEGIN_MARKER) {
        let start = search_from + found;
        let Some(end_found) = text[start..].find(END_MARKER) else {
            break;
        };
        let end = start + end_found + END_MARKER.len();
        ranges.push((start, end));
        search_from = end;
    }
    ranges
}

fn strip_requested_pem_blocks(existing: &str, remove_pems: &[String], strip_all: bool) -> String {
    let normalized = normalize_newlines(existing);
    let remove: BTreeSet<String> = remove_pems
        .iter()
        .filter(|pem| !pem.trim().is_empty())
        .map(|pem| normalize_pem_block(pem))
        .collect();
    if remove.is_empty() && !strip_all {
        return normalized;
    }
    let mut output = String::with_capacity(normalized.len());
    let mut last_end = 0;
    for (start, end) in pem_ranges(&normalized) {
        output.push_str(&normalized[last_end..start]);
        let block = &normalized[start..end];
        if !remove.contains(&normalize_pem_block(block))
            && !(strip_all && cert_bundle::is_fleasion_ca_block(block))
        {
            output.push_str(block);
        }
        last_end = end;
    }
    output.push_str(&normalized[last_end..]);
    output
}

fn is_froststrap_player_bundle(app_root: &Path) -> bool {
    let Ok(relative) = app_root.strip_prefix("/Users") else {
        return false;
    };
    let parts: Vec<&str> = relative
        .components()
        .filter_map(|component| component.as_os_str().to_str())
        .collect();
    parts.len() == 7
        && !parts[0].is_empty()
        && parts[1..5] == ["Library", "Application Support", "Froststrap", "Versions"]
        && parts[5].starts_with("version-")
        && parts[5].len() > "version-".len()
        && parts[6] == "RobloxPlayer.app"
}

fn validate_resource_root(raw: &str) -> Result<PathBuf, String> {
    let input = PathBuf::from(raw);
    if !input.is_absolute() {
        return Err("resource_dir must be absolute".to_owned());
    }
    let resource_root = input
        .canonicalize()
        .map_err(|error| format!("resource_dir is unreadable: {error}"))?;
    let contents = resource_root
        .parent()
        .ok_or_else(|| "resource_dir has no parent".to_owned())?;
    let app_root = contents
        .parent()
        .ok_or_else(|| "resource_dir is not a Roblox app Resources directory".to_owned())?;
    if resource_root.file_name().and_then(|name| name.to_str()) != Some("Resources")
        || contents.file_name().and_then(|name| name.to_str()) != Some("Contents")
    {
        return Err("resource_dir is not a Roblox app Resources directory".to_owned());
    }
    let executable = match app_root.file_name().and_then(|name| name.to_str()) {
        Some("Roblox.app") => "RobloxPlayer",
        Some("RobloxStudio.app") => "RobloxStudio",
        Some("RobloxPlayer.app") if is_froststrap_player_bundle(app_root) => "RobloxPlayer",
        _ => return Err("resource_dir is not under a supported Roblox app bundle".to_owned()),
    };
    if !app_root
        .join("Contents")
        .join("MacOS")
        .join(executable)
        .is_file()
    {
        return Err("Roblox app executable was not found".to_owned());
    }
    Ok(resource_root)
}

fn safe_cacert_path(resource_root: &Path) -> Result<PathBuf, String> {
    let ssl_dir = resource_root.join("ssl");
    if fs::symlink_metadata(&ssl_dir).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err("Roblox ssl directory is a symlink".to_owned());
    }
    if ssl_dir.exists() {
        if !ssl_dir.is_dir() {
            return Err("Roblox ssl path is not a directory".to_owned());
        }
        let resolved = ssl_dir
            .canonicalize()
            .map_err(|error| format!("Roblox ssl directory is unreadable: {error}"))?;
        if !resolved.starts_with(resource_root) {
            return Err("Roblox ssl directory escapes the app resources root".to_owned());
        }
    } else {
        fs::create_dir_all(&ssl_dir)
            .map_err(|error| format!("Could not create Roblox ssl directory: {error}"))?;
        fsutil::set_mode(&ssl_dir, 0o755).map_err(|error| error.to_string())?;
    }

    let ca_file = ssl_dir.join("cacert.pem");
    if fs::symlink_metadata(&ca_file).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err("Roblox cacert.pem is a symlink".to_owned());
    }
    if ca_file.exists() && !ca_file.is_file() {
        return Err("Roblox cacert.pem is not a regular file".to_owned());
    }
    let parent = ca_file
        .parent()
        .ok_or_else(|| "Roblox cacert.pem has no parent".to_owned())?
        .canonicalize()
        .map_err(|error| format!("Roblox cacert.pem parent is unreadable: {error}"))?;
    if !parent.starts_with(resource_root) {
        return Err("Roblox cacert.pem parent escapes the app resources root".to_owned());
    }
    Ok(ca_file)
}

fn prepare_cacert_target(resource_root: &Path, ca_file: &Path) {
    let _ = fsutil::make_writable(resource_root);
    fsutil::clear_write_barriers(resource_root);
    if let Some(parent) = ca_file.parent() {
        let _ = fsutil::make_writable(parent);
        fsutil::clear_write_barriers(parent);
    }
    if ca_file.exists() {
        let _ = fsutil::make_writable(ca_file);
        fsutil::clear_write_barriers(ca_file);
    }
}

fn patch_ca_install(current_ca: &str, install: &Value, result: &mut Value) -> Result<bool, String> {
    let resource_dir = install
        .get("resource_dir")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let resource_root = validate_resource_root(resource_dir)?;
    let ca_file = safe_cacert_path(&resource_root)?;
    prepare_cacert_target(&resource_root, &ca_file);
    result["resource_dir"] = Value::String(resource_root.display().to_string());
    result["ca_file"] = Value::String(ca_file.display().to_string());

    let existing = if ca_file.exists() {
        fsutil::read_text_lossy(&ca_file).unwrap_or_default()
    } else {
        String::new()
    };
    let mut remove_pems: Vec<String> = install
        .get("remove_pems")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    remove_pems.push(current_ca.to_owned());
    let strip_all = install
        .get("strip_all_fleasion_ca")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cleaned = strip_requested_pem_blocks(&existing, &remove_pems, strip_all);
    let cleaned = cleaned.trim_end_matches('\n');
    let updated = if cleaned.is_empty() {
        current_ca.to_owned()
    } else {
        format!("{cleaned}\n{current_ca}")
    };
    if updated == normalize_newlines(&existing) {
        let _ = fsutil::set_mode(&ca_file, 0o644);
        result["status"] = Value::String("already_current".to_owned());
        result["changed"] = Value::Bool(false);
        return Ok(false);
    }
    fsutil::write_atomic(&ca_file, updated.as_bytes()).map_err(|error| error.to_string())?;
    let _ = fsutil::set_mode(&ca_file, 0o644);
    result["status"] = Value::String("patched".to_owned());
    result["changed"] = Value::Bool(true);
    Ok(true)
}

fn patch_ca(ca_pem: &str, installs: &Value, log: &HelperLog) -> Value {
    let current_ca = normalize_pem_block(ca_pem);
    let ranges = pem_ranges(&current_ca);
    let valid = ranges.len() == 1
        && ranges[0].0 == 0
        && ranges[0].1 == current_ca.trim_end_matches('\n').len();
    if !valid {
        return json!({"ok": false, "error": "ca_pem is not a PEM certificate block"});
    }
    let Some(installs) = installs.as_array() else {
        return json!({"ok": false, "error": "installs must be a list"});
    };

    let mut patched = Vec::new();
    let mut skipped = Vec::new();
    let mut failed = Vec::new();
    for install in installs {
        let mut result = json!({
            "resource_dir": install.get("resource_dir").and_then(Value::as_str).unwrap_or_default(),
        });
        match patch_ca_install(&current_ca, install, &mut result) {
            Ok(true) => patched.push(result),
            Ok(false) => skipped.push(result),
            Err(error) => {
                result["status"] = Value::String("failed".to_owned());
                result["error"] = Value::String(error.clone());
                log.log(
                    "WARNING",
                    &format!(
                        "CA patch failed for {}: {error}",
                        install
                            .get("resource_dir")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                    ),
                );
                failed.push(result);
            }
        }
    }
    let ok = failed.is_empty() && !(patched.is_empty() && skipped.is_empty());
    json!({
        "ok": ok,
        "version": HELPER_VERSION,
        "capabilities": HELPER_CAPABILITIES,
        "patched": patched,
        "skipped": skipped,
        "failed": failed,
        "error": if ok { "" } else { "one or more Roblox CA patches failed" },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn fixture() -> (tempfile::TempDir, HelperConfig) {
        let dir = tempfile::tempdir().unwrap();
        let paths = HelperPaths::fixture(dir.path());
        fs::create_dir_all(&paths.log_dir).unwrap();
        fs::write(&paths.hosts_file, default_hosts_content()).unwrap();
        let config = HelperConfig {
            paths,
            backend_port: 0,
            control_port: 0,
            relay_port: 0,
            lease_seconds: 20.0,
            clear_hosts_on_start: false,
            flush_dns: false,
            require_root: false,
        };
        (dir, config)
    }

    fn client(config: &HelperConfig, port: u16) -> HelperClient {
        HelperClient::new(config.paths.token_file.clone(), port)
    }

    #[test]
    fn token_is_url_safe_mode_0600_and_stable() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("nested/token");
        let token = ensure_token(&file).unwrap();
        assert_eq!(token.len(), 64);
        assert!(token
            .chars()
            .all(|character| character.is_ascii_alphanumeric()
                || character == '-'
                || character == '_'));
        assert_eq!(ensure_token(&file).unwrap(), token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn plist_matches_the_launchdaemon_shape() {
        let (_dir, config) = fixture();
        let plist = build_plist(&config.paths, 58443, 58444);
        assert!(plist.starts_with("<?xml version=\"1.0\""));
        assert!(plist.contains("<key>Label</key>\n\t<string>com.fleasion.proxy-helper</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n\t<true/>"));
        assert!(plist.contains("--backend-port"));
        assert!(plist.contains("<string>58443</string>"));
        assert!(plist.contains("--control-port"));
        assert!(plist.contains("<string>58444</string>"));
        assert!(plist.contains("--token-file"));
    }

    #[test]
    fn installer_script_quotes_paths_and_services() {
        let (_dir, config) = fixture();
        let source = config.paths.install_path.with_extension("staged");
        let plist = config.paths.plist_path.with_extension("staged");
        let script = installer_script(&source, &plist, &config.paths, 58443, 58444);
        assert!(script.contains("set -e"));
        assert!(script.contains("system/com.fleasion.proxy-helper"));
        assert!(script.contains("launchctl bootstrap system"));
        assert!(!script.contains("rm -rf"));
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn hosts_apply_and_clear_rewrite_only_managed_lines() {
        let (_dir, config) = fixture();
        let log = HelperLog::new(config.paths.log_path.clone());
        let state = Arc::new(Mutex::new(HelperState {
            active_hosts: BTreeSet::new(),
            last_heartbeat: Instant::now(),
        }));
        let mut hosts = BTreeSet::new();
        hosts.insert("assetdelivery.roblox.com".to_owned());
        hosts.insert("apis.roblox.com".to_owned());
        set_hosts(&config, &state, &log, &hosts).unwrap();

        let text = fs::read_to_string(&config.paths.hosts_file).unwrap();
        assert!(text.contains("127.0.0.1 apis.roblox.com # Fleasion proxy entry"));
        assert!(text.contains("127.0.0.1 assetdelivery.roblox.com # Fleasion proxy entry"));
        assert!(text.contains("127.0.0.1\tlocalhost"));
        assert_eq!(state.lock().unwrap().active_hosts.len(), 2);

        fs::write(
            &config.paths.hosts_file,
            format!("{text}203.0.113.9 assetdelivery.roblox.com\n"),
        )
        .unwrap();
        let error = set_hosts(&config, &state, &log, &hosts).unwrap_err();
        assert!(error.to_string().contains("hosts conflict"), "{error}");

        set_hosts(&config, &state, &log, &BTreeSet::new()).unwrap();
        let cleared = fs::read_to_string(&config.paths.hosts_file).unwrap();
        assert!(!cleared.contains(HOSTS_MARKER));
        // A foreign mapping is left untouched, exactly like Python: only lines
        // pointing at 127.0.0.1 for allowlisted hosts are managed.
        assert!(cleared.contains("203.0.113.9 assetdelivery.roblox.com"));
        assert!(state.lock().unwrap().active_hosts.is_empty());
    }

    #[test]
    fn hosts_leftovers_are_stripped_without_touching_other_lines() {
        let content = "127.0.0.1\tlocalhost\n\
                       127.0.0.1 assetdelivery.roblox.com # Fleasion proxy entry\n\
                       127.0.0.1 apis.roblox.com\n\
                       10.0.0.1 assetdelivery.roblox.com\n\
                       # keep this comment\n";
        let (cleaned, removed) = strip_hosts_leftovers(content);
        assert_eq!(removed, 2);
        assert!(cleaned.contains("127.0.0.1\tlocalhost"));
        assert!(cleaned.contains("10.0.0.1 assetdelivery.roblox.com"));
        assert!(cleaned.contains("# keep this comment"));
        assert_eq!(hosts_leftover_count(&cleaned), 0);
    }

    #[test]
    fn hosts_allowlist_rejects_unknown_hosts() {
        let (_dir, config) = fixture();
        let log = HelperLog::new(config.paths.log_path.clone());
        let state = Arc::new(Mutex::new(HelperState {
            active_hosts: BTreeSet::new(),
            last_heartbeat: Instant::now(),
        }));
        let mut hosts = BTreeSet::new();
        hosts.insert("evil.example".to_owned());
        assert!(set_hosts(&config, &state, &log, &hosts).is_err());
    }

    #[test]
    fn control_protocol_authenticates_and_reports_status() {
        let (_dir, config) = fixture();
        ensure_token(&config.paths.token_file).unwrap();
        let server = HelperServer::start(config.clone()).unwrap();
        let port = server.control_addr().port();

        let client = client(&config, port);
        let status = client.status().expect("status");
        assert_eq!(status["ok"], true);
        let identity = HelperIdentity::from_status(&status).unwrap();
        assert!(identity.matches_this_build());
        assert_eq!(identity.backend_port, 0);

        let mut hosts = BTreeSet::new();
        hosts.insert("gamejoin.roblox.com".to_owned());
        client.apply_hosts(&hosts).unwrap();
        assert_eq!(server.active_hosts().len(), 1);
        let status = client.status().unwrap();
        assert_eq!(status["active_hosts"][0], "gamejoin.roblox.com");
        assert!(status["lease_remaining"].as_f64().unwrap() > 0.0);

        client.clear_hosts().unwrap();
        assert!(server.active_hosts().is_empty());

        let unknown = client.request("nope", json!({})).unwrap();
        assert_eq!(unknown["ok"], false);
        server.stop();
    }

    #[test]
    fn control_rejects_a_wrong_token() {
        let (_dir, config) = fixture();
        ensure_token(&config.paths.token_file).unwrap();
        let server = HelperServer::start(config.clone()).unwrap();
        let port = server.control_addr().port();

        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let body = format!(r#"{{"token":"{}","action":"status"}}"#, "x".repeat(64));
        stream.write_all(body.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let response: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(response["error"], "unauthorized");
        server.stop();
    }

    #[test]
    fn control_reply_is_delivered_and_the_close_is_clean() {
        let (_dir, config) = fixture();
        ensure_token(&config.paths.token_file).unwrap();
        let server = HelperServer::start(config.clone()).unwrap();
        let port = server.control_addr().port();

        // Sixty-four wrong-token requests: the reply used to race the helper's
        // close, and a reset thrown by that close discarded the "unauthorized"
        // answer. Reading to EOF also proves the close is graceful.
        for attempt in 0..64 {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let body = format!(r#"{{"token":"{}","action":"status"}}"#, "y".repeat(64));
            stream.write_all(body.as_bytes()).unwrap();
            stream.write_all(b"\n").unwrap();
            let mut reply = String::new();
            BufReader::new(stream)
                .read_to_string(&mut reply)
                .unwrap_or_else(|error| panic!("attempt {attempt}: {error}"));
            assert!(
                reply.contains(r#""error":"unauthorized""#),
                "attempt {attempt}: {reply:?}"
            );
        }
        server.stop();
    }

    #[test]
    fn control_client_retries_a_lost_reply() {
        let dir = tempfile::tempdir().unwrap();
        let paths = HelperPaths::fixture(dir.path());
        fs::create_dir_all(&paths.log_dir).unwrap();
        ensure_token(&paths.token_file).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            // First connection: swallow the request and hang up with no reply,
            // which is what a reset on a closing helper looks like.
            let (first, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(first.try_clone().unwrap()).read_line(&mut line);
            drop(first);
            // Second connection: answer like the helper does.
            let (mut second, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(second.try_clone().unwrap()).read_line(&mut line);
            let _ = second.write_all(b"{\"ok\":true,\"retried\":true}\n");
            let _ = second.shutdown(Shutdown::Write);
        });

        let client = HelperClient::new(paths.token_file.clone(), port);
        let status = client
            .request("status", json!({}))
            .expect("a reply after one retry");
        assert_eq!(status["retried"], true);
    }

    #[test]
    fn lease_expiry_clears_hosts() {
        let (_dir, mut config) = fixture();
        config.lease_seconds = 0.3;
        ensure_token(&config.paths.token_file).unwrap();
        let server = HelperServer::start(config.clone()).unwrap();
        let port = server.control_addr().port();
        let client = client(&config, port);
        let mut hosts = BTreeSet::new();
        hosts.insert("thumbnails.roblox.com".to_owned());
        client.apply_hosts(&hosts).unwrap();
        assert!(!server.active_hosts().is_empty());
        std::thread::sleep(Duration::from_millis(900));
        assert!(server.active_hosts().is_empty());
        let text = fs::read_to_string(&config.paths.hosts_file).unwrap();
        assert!(!text.contains(HOSTS_MARKER));
        server.stop();
    }

    #[test]
    fn relay_forwards_bytes_to_the_backend() {
        let (_dir, mut config) = fixture();
        config.backend_port = 0;
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        config.backend_port = backend.local_addr().unwrap().port();
        ensure_token(&config.paths.token_file).unwrap();
        let echo = std::thread::spawn(move || {
            let (mut socket, _) = backend.accept().unwrap();
            let mut buffer = [0u8; 16];
            let read = socket.read(&mut buffer).unwrap();
            socket.write_all(&buffer[..read]).unwrap();
        });

        let server = HelperServer::start(config.clone()).unwrap();
        let mut client = TcpStream::connect(server.relay_addr()).unwrap();
        client.write_all(b"hello").unwrap();
        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"hello");
        echo.join().unwrap();
        server.stop();
    }

    #[test]
    fn probe_backend_reports_reachability() {
        let (_dir, mut config) = fixture();
        config.backend_port = 9;
        let value = probe_backend(config.backend_port);
        assert_eq!(value["ok"], true);
        assert_eq!(value["reachable"], false);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let value = probe_backend(listener.local_addr().unwrap().port());
        assert_eq!(value["reachable"], true);
    }

    #[test]
    fn patching_ca_installs_one_block_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Roblox.app/Contents");
        fs::create_dir_all(app.join("Resources/ssl")).unwrap();
        fs::create_dir_all(app.join("MacOS")).unwrap();
        fs::write(app.join("MacOS/RobloxPlayer"), b"binary").unwrap();
        let resources = app.join("Resources");
        fs::write(resources.join("ssl/cacert.pem"), "upstream\n").unwrap();

        let ca_dir = dir.path().join("ca");
        let ca = fleasion_proxy::ca::CertificateAuthority::ensure(&ca_dir).unwrap();
        let ca_pem = ca.certificate_pem().to_owned();
        let installs = json!([{ "resource_dir": resources }]);

        let log = HelperLog::new(dir.path().join("log"));
        let first = patch_ca(&ca_pem, &installs, &log);
        assert_eq!(first["ok"], true, "{first}");
        assert_eq!(first["patched"][0]["status"], "patched");
        let text = fs::read_to_string(resources.join("ssl/cacert.pem")).unwrap();
        assert!(text.contains("BEGIN CERTIFICATE"));
        assert!(text.contains(ca_pem.trim()));

        let second = patch_ca(&ca_pem, &installs, &log);
        assert_eq!(second["skipped"][0]["status"], "already_current");
    }

    #[test]
    fn patching_ca_rejects_untrusted_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let resources = dir.path().join("Resources");
        fs::create_dir_all(&resources).unwrap();
        let log = HelperLog::new(dir.path().join("log"));
        let ca_dir = dir.path().join("ca");
        let ca = fleasion_proxy::ca::CertificateAuthority::ensure(&ca_dir).unwrap();
        let ca_pem = ca.certificate_pem().to_owned();

        let not_pem = patch_ca("not a certificate", &json!([]), &log);
        assert_eq!(not_pem["ok"], false);

        let bad_shape = patch_ca(&ca_pem, &json!([{ "resource_dir": resources }]), &log);
        assert_eq!(bad_shape["ok"], false);
        assert_eq!(bad_shape["failed"][0]["status"], "failed");

        let relative = patch_ca(&ca_pem, &json!([{ "resource_dir": "Resources" }]), &log);
        assert_eq!(relative["failed"][0]["status"], "failed");
    }

    #[test]
    fn identity_requires_the_exact_version_and_capabilities() {
        let status = json!({
            "version": HELPER_VERSION,
            "backend_port": 58443,
            "capabilities": HELPER_CAPABILITIES,
        });
        assert!(HelperIdentity::from_status(&status)
            .unwrap()
            .matches_this_build());
        let old = json!({
            "version": HELPER_VERSION - 1,
            "backend_port": 58443,
            "capabilities": HELPER_CAPABILITIES,
        });
        assert!(!HelperIdentity::from_status(&old)
            .unwrap()
            .matches_this_build());
        let missing = json!({
            "version": HELPER_VERSION,
            "backend_port": 58443,
            "capabilities": ["relay"],
        });
        assert!(!HelperIdentity::from_status(&missing)
            .unwrap()
            .matches_this_build());
    }

    #[test]
    fn base64_url_matches_the_urlsafe_alphabet() {
        assert_eq!(base64_url(b"f"), "Zg");
        assert_eq!(base64_url(b"fo"), "Zm8");
        assert_eq!(base64_url(b"foo"), "Zm9v");
        assert_eq!(base64_url(&[0xff, 0xee, 0xdd]), "_-7d");
    }
}
