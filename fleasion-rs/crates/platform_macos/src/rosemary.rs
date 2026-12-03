//! Verified, per-user installation and launch of the pinned macOS Rosemary
//! runtime, plus the private TLS-secret channel handed to the guest.
//!
//! Ported from `utils/macos_rosemary_installer.py`,
//! `utils/macos_rosemary_launcher.py` and `utils/macos_rosemary_memory.py`.
//!
//! Trust model, unchanged from Python:
//!
//! * Only the explicitly pinned release `fleasion-rosemary-v1` is installed.
//! * The downloaded archive must match a pinned SHA-256 and come from
//!   `https://github.com/...`; the archive must contain exactly the six
//!   expected files and no links or device nodes.
//! * `source.json` is verified against its own pinned hash first, then checked
//!   for schema/platform/arch/commit and the hashes of the executable and
//!   MoltenVK library. Both binaries must also pass `codesign --verify`.
//! * The runtime lives under the user's config directory; nothing is installed
//!   system-wide and no privilege is requested.
//!
//! The download and archive listing use the tools macOS ships
//! (`/usr/bin/curl`, `/usr/bin/tar`, `/usr/bin/codesign`); the checks that
//! establish trust are all implemented here in Rust.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use fleasion_core::config_dir;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Upstream Rosemary revision the pinned release is built from.
pub const PINNED_UPSTREAM_BASE: &str = "04cc76cd4c73e492ac3e780903c078d3b6115a63";
/// Release tag holding the pinned assets.
pub const PINNED_RELEASE_TAG: &str = "fleasion-rosemary-v1";
/// Fleasion's own source commit for the pinned build.
pub const PINNED_SOURCE_COMMIT: &str = "7ea9941de8a0ea4435189d1f24159d707187d21f";
/// SHA-256 of the published archive per architecture.
pub const PINNED_ARCHIVE_SHA256: [(&str, &str); 2] = [
    (
        "arm64",
        "630928fe9848120fa57c1745c0e664604b8c289962c381dc9afc0ca105e65b49",
    ),
    (
        "x86_64",
        "e1c3ce9b317f8cbede02b4af624bfce21286347b9e86905b3eb4a938ae97adb1",
    ),
];
/// SHA-256 of the release `source.json` per architecture.
pub const PINNED_MANIFEST_SHA256: [(&str, &str); 2] = [
    (
        "arm64",
        "3140c65340d8e74c309d6ff5e669acb129be858726810fd4a4c6290692343c99",
    ),
    (
        "x86_64",
        "ef2c6a3ec8711bf4ea087a101779a5b795f8f2727e56acef60920735ec9949f2",
    ),
];

/// Files the pinned archive must contain, relative to the archive root.
pub const REQUIRED_FILES: [&str; 6] = [
    "Rosemary/bin/rosemary",
    "Rosemary/lib/libMoltenVK.dylib",
    "Rosemary/source.json",
    "Rosemary/LICENSE",
    "Rosemary/LICENSE-MoltenVK",
    "Rosemary/usage.md",
];

const RELEASE_BASE: &str = "https://github.com/Spencer0187/rosemary/releases/download";
const MAX_ARCHIVE_BYTES: u64 = 160 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 90 * 1024 * 1024;
const READ_CHUNK: usize = 1024 * 1024;
/// Local proxy exclusions handed to the guest.
pub const LOCAL_EXCLUSIONS: &str = "localhost,127.0.0.1,::1";
/// TLS secrets the guest exposes for one connection.
pub const KEY_LABELS: [&str; 5] = [
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET",
];

/// Why a pinned runtime operation failed.
#[derive(Debug)]
pub enum RosemaryError {
    /// The pinned release is incomplete or the platform is unsupported.
    Pin(String),
    /// A filesystem operation failed.
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
    /// A bundled tool failed or is missing.
    Tool {
        /// Tool path or name.
        tool: String,
        /// Captured diagnostics.
        detail: String,
    },
    /// Integrity verification rejected a file.
    Verification(String),
    /// The launch request is invalid.
    Launch(String),
    /// The private key channel failed.
    Channel(String),
}

impl std::fmt::Display for RosemaryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pin(detail) | Self::Verification(detail) | Self::Launch(detail) => {
                f.write_str(detail)
            }
            Self::Channel(detail) => f.write_str(detail),
            Self::Io { path, source } => write!(f, "failed to access {}: {source}", path.display()),
            Self::Tool { tool, detail } => write!(f, "{tool}: {detail}"),
        }
    }
}

impl std::error::Error for RosemaryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl RosemaryError {
    fn io(path: &Path, source: io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

/// The pinned build description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedBuild {
    /// Fleasion source commit.
    pub source_commit: String,
    /// Upstream Rosemary commit.
    pub upstream_base: String,
    /// Release tag.
    pub release_tag: String,
    /// Archive hashes by architecture.
    pub archive_sha256: BTreeMap<String, String>,
    /// Manifest hashes by architecture.
    pub manifest_sha256: BTreeMap<String, String>,
}

impl PinnedBuild {
    /// The release Fleasion ships against.
    #[must_use]
    pub fn fleasion() -> Self {
        Self {
            source_commit: PINNED_SOURCE_COMMIT.to_owned(),
            upstream_base: PINNED_UPSTREAM_BASE.to_owned(),
            release_tag: PINNED_RELEASE_TAG.to_owned(),
            archive_sha256: PINNED_ARCHIVE_SHA256
                .iter()
                .map(|(arch, hash)| ((*arch).to_owned(), (*hash).to_owned()))
                .collect(),
            manifest_sha256: PINNED_MANIFEST_SHA256
                .iter()
                .map(|(arch, hash)| ((*arch).to_owned(), (*hash).to_owned()))
                .collect(),
        }
    }

    /// Whether every required digest and identifier is present.
    #[must_use]
    pub fn available(&self) -> bool {
        self.source_commit.len() == 40
            && self.upstream_base.len() == 40
            && !self.release_tag.is_empty()
            && self
                .archive_sha256
                .values()
                .all(|digest| digest.len() == 64)
            && self
                .manifest_sha256
                .values()
                .all(|digest| digest.len() == 64)
            && ["arm64", "x86_64"]
                .iter()
                .all(|arch| self.archive_sha256.contains_key(*arch))
            && ["arm64", "x86_64"]
                .iter()
                .all(|arch| self.manifest_sha256.contains_key(*arch))
    }
}

/// The architecture the release names are built for.
pub fn host_arch() -> Result<&'static str, RosemaryError> {
    match std::env::consts::ARCH {
        "aarch64" => Ok("arm64"),
        "x86_64" => Ok("x86_64"),
        other => Err(RosemaryError::Pin(format!(
            "Unsupported macOS architecture: {other}"
        ))),
    }
}

/// Directory the pinned build is unpacked into.
#[must_use]
pub fn install_root(pin: &PinnedBuild, config_root: Option<&Path>) -> PathBuf {
    let root = config_root.map_or_else(config_dir, Path::to_path_buf);
    root.join("runtimes")
        .join("rosemary")
        .join(&pin.source_commit[..pin.source_commit.len().min(12)])
}

/// SHA-256 of a file, streaming in 1 MiB chunks.
pub fn sha256_file(path: &Path) -> Result<String, RosemaryError> {
    let mut file = fs::File::open(path).map_err(|error| RosemaryError::io(path, error))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; READ_CHUNK];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| RosemaryError::io(path, error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

/// Validate an installed (or staged) runtime tree and return its executable.
pub fn validated_manifest(
    root: &Path,
    pin: &PinnedBuild,
    arch: &str,
) -> Result<PathBuf, RosemaryError> {
    let binary = root.join("bin").join("rosemary");
    let graphics = root.join("lib").join("libMoltenVK.dylib");
    let source_path = root.join("source.json");

    if is_symlink(root)
        || is_symlink(&binary)
        || is_symlink(&graphics)
        || is_symlink(&source_path)
        || !binary.is_file()
        || !graphics.is_file()
    {
        return Err(RosemaryError::Verification(
            "Pinned Rosemary executable is missing or is a symlink".to_owned(),
        ));
    }

    let expected_manifest = pin
        .manifest_sha256
        .get(arch)
        .ok_or_else(|| RosemaryError::Pin(format!("no pinned manifest for {arch}")))?;
    if sha256_file(&source_path)?.to_lowercase() != expected_manifest.to_lowercase() {
        return Err(RosemaryError::Verification(
            "Pinned Rosemary source manifest checksum mismatch".to_owned(),
        ));
    }

    let text = fs::read_to_string(&source_path).map_err(|_| {
        RosemaryError::Verification("Pinned Rosemary source manifest is unreadable".to_owned())
    })?;
    let manifest: Value = serde_json::from_str(&text).map_err(|_| {
        RosemaryError::Verification(
            "Pinned Rosemary source manifest is not a JSON object".to_owned(),
        )
    })?;
    let object = manifest.as_object().ok_or_else(|| {
        RosemaryError::Verification(
            "Pinned Rosemary source manifest is not a JSON object".to_owned(),
        )
    })?;

    let schema_ok = object.get("schema_version").and_then(Value::as_u64) == Some(1);
    let platform_ok = object.get("platform").and_then(Value::as_str) == Some("macos");
    let arch_ok = object.get("arch").and_then(Value::as_str) == Some(arch);
    let commit_ok =
        object.get("source_commit").and_then(Value::as_str) == Some(pin.source_commit.as_str());
    let upstream_ok =
        object.get("upstream_base").and_then(Value::as_str) == Some(pin.upstream_base.as_str());
    if !(schema_ok && platform_ok && arch_ok && commit_ok && upstream_ok) {
        return Err(RosemaryError::Verification(
            "Pinned Rosemary source revision or architecture differs from the expected build"
                .to_owned(),
        ));
    }

    let binary_hash = object
        .get("binary_sha256")
        .and_then(Value::as_str)
        .filter(|hash| hash.len() == 64)
        .ok_or_else(|| {
            RosemaryError::Verification("Pinned Rosemary executable hash is missing".to_owned())
        })?;
    let binary_size = fs::metadata(&binary)
        .map_err(|error| RosemaryError::io(&binary, error))?
        .len();
    if binary_size > MAX_BINARY_BYTES
        || sha256_file(&binary)?.to_lowercase() != binary_hash.to_lowercase()
    {
        return Err(RosemaryError::Verification(
            "Pinned Rosemary executable checksum mismatch".to_owned(),
        ));
    }

    let graphics_hash = object
        .get("vulkan_library_sha256")
        .and_then(Value::as_str)
        .filter(|hash| hash.len() == 64)
        .ok_or_else(|| {
            RosemaryError::Verification("Pinned Rosemary Vulkan library hash is missing".to_owned())
        })?;
    let graphics_size = fs::metadata(&graphics)
        .map_err(|error| RosemaryError::io(&graphics, error))?
        .len();
    let vulkan_ok = object.get("vulkan_library").and_then(Value::as_str) == Some("MoltenVK")
        && object.get("vulkan_version").and_then(Value::as_str) == Some("1.4.2");
    if !vulkan_ok
        || graphics_size > MAX_BINARY_BYTES
        || sha256_file(&graphics)?.to_lowercase() != graphics_hash.to_lowercase()
    {
        return Err(RosemaryError::Verification(
            "Pinned Rosemary Vulkan library failed integrity verification".to_owned(),
        ));
    }
    Ok(binary)
}

/// An installed, verified executable, when one exists.
#[must_use]
pub fn installed_binary(
    pin: &PinnedBuild,
    arch: Option<&str>,
    config_root: Option<&Path>,
) -> Option<PathBuf> {
    if !pin.available() {
        return None;
    }
    let arch = arch.map_or_else(|| host_arch().ok(), |value| Some(value))?;
    let root = install_root(pin, config_root);
    validated_manifest(&root, pin, arch).ok()
}

/// Archive file name for an architecture.
#[must_use]
pub fn archive_name(pin: &PinnedBuild, arch: &str) -> String {
    let short = &pin.source_commit[..pin.source_commit.len().min(12)];
    format!("Rosemary-Fleasion-{short}-macos-{arch}.tar.gz")
}

/// Release download URL for an architecture.
pub fn release_url(pin: &PinnedBuild, arch: &str) -> Result<String, RosemaryError> {
    if !pin.available() || !pin.archive_sha256.contains_key(arch) {
        return Err(RosemaryError::Pin(
            "The pinned Fleasion Rosemary release has not been published and verified yet"
                .to_owned(),
        ));
    }
    Ok(format!(
        "{RELEASE_BASE}/{}/{}",
        pin.release_tag,
        archive_name(pin, arch)
    ))
}

fn run_tool(tool: &Path, arguments: &[&str]) -> Result<std::process::Output, RosemaryError> {
    Command::new(tool)
        .args(arguments)
        .output()
        .map_err(|error| RosemaryError::Tool {
            tool: tool.display().to_string(),
            detail: error.to_string(),
        })
}

fn tool_failure(tool: &Path, output: &std::process::Output) -> RosemaryError {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = stderr.trim();
    let detail = if detail.is_empty() {
        stdout.trim()
    } else {
        detail
    };
    RosemaryError::Tool {
        tool: tool.display().to_string(),
        detail: detail
            .chars()
            .rev()
            .take(500)
            .collect::<String>()
            .chars()
            .rev()
            .collect(),
    }
}

/// Download the pinned archive, enforcing HTTPS, size and SHA-256.
///
/// `curl` is used for transport only; the checksum accepted here is the
/// release pin, not anything the server reports.
pub fn download_archive(
    curl: &Path,
    url: &str,
    destination: &Path,
    expected_sha256: &str,
) -> Result<(), RosemaryError> {
    if !url.starts_with("https://github.com/") {
        return Err(RosemaryError::Pin(
            "Pinned Rosemary downloads must originate from GitHub HTTPS releases".to_owned(),
        ));
    }
    if destination.exists() {
        return Err(RosemaryError::Verification(
            "Pinned Rosemary download destination already exists".to_owned(),
        ));
    }
    let size_limit = MAX_ARCHIVE_BYTES.to_string();
    let output = Command::new(curl)
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            "45",
            "--max-filesize",
            &size_limit,
            "-A",
            "Fleasion-macOS-Rosemary",
            "-o",
            &destination.to_string_lossy(),
            url,
        ])
        .output()
        .map_err(|error| RosemaryError::Tool {
            tool: curl.display().to_string(),
            detail: error.to_string(),
        })?;
    if !output.status.success() {
        let _ = fs::remove_file(destination);
        return Err(tool_failure(curl, &output));
    }

    let size = fs::metadata(destination)
        .map_err(|error| RosemaryError::io(destination, error))?
        .len();
    if size == 0 || size > MAX_ARCHIVE_BYTES {
        let _ = fs::remove_file(destination);
        return Err(RosemaryError::Verification(
            "Pinned Rosemary download exceeded its size limit".to_owned(),
        ));
    }
    if sha256_file(destination)?.to_lowercase() != expected_sha256.to_lowercase() {
        let _ = fs::remove_file(destination);
        return Err(RosemaryError::Verification(
            "Pinned Rosemary download checksum does not match Fleasion’s release pin".to_owned(),
        ));
    }
    Ok(())
}

fn safe_member_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name
            .split('/')
            .any(|component| component == ".." || component == ".")
}

/// Validate and extract the pinned archive.
///
/// The archive listing is checked before extraction: only regular files and
/// directories, only the six required files plus their three directories, no
/// links, no devices, no absolute or parent-relative names. The archive checksum
/// is already verified, so this is defence in depth, as in Python.
pub fn extract_archive(
    tar: &Path,
    archive: &Path,
    destination: &Path,
) -> Result<(), RosemaryError> {
    let listing = run_tool(tar, &["-tvzf", &archive.to_string_lossy()])?;
    if !listing.status.success() {
        return Err(tool_failure(tar, &listing));
    }
    let stdout = String::from_utf8_lossy(&listing.stdout);
    let mut files: Vec<String> = Vec::new();
    let mut directories: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        let Some(kind) = line.chars().next() else {
            continue;
        };
        if line.contains(" -> ") {
            return Err(RosemaryError::Verification(
                "Pinned Rosemary archive contains unsupported links or device files".to_owned(),
            ));
        }
        let name = line
            .split_whitespace()
            .last()
            .unwrap_or_default()
            .trim_end_matches('/');
        if !safe_member_name(name) {
            return Err(RosemaryError::Verification(
                "Pinned Rosemary archive contains an unsafe path".to_owned(),
            ));
        }
        match kind {
            '-' => files.push(name.to_owned()),
            'd' => directories.push(name.to_owned()),
            _ => {
                return Err(RosemaryError::Verification(
                    "Pinned Rosemary archive contains unsupported links or device files".to_owned(),
                ))
            }
        }
    }

    let expected_files: Vec<&str> = REQUIRED_FILES.to_vec();
    let expected_directories = ["Rosemary", "Rosemary/bin", "Rosemary/lib"];
    let mut sorted_files = files.clone();
    sorted_files.sort();
    if sorted_files != expected_files {
        return Err(RosemaryError::Verification(
            "Pinned Rosemary archive has unexpected files".to_owned(),
        ));
    }
    if directories
        .iter()
        .any(|name| !expected_directories.contains(&name.as_str()))
    {
        return Err(RosemaryError::Verification(
            "Pinned Rosemary archive has unexpected directories".to_owned(),
        ));
    }

    fs::create_dir_all(destination).map_err(|error| RosemaryError::io(destination, error))?;
    let output = run_tool(
        tar,
        &[
            "-xzf",
            &archive.to_string_lossy(),
            "-C",
            &destination.to_string_lossy(),
            "--no-same-owner",
            "--no-same-permissions",
        ],
    )?;
    if !output.status.success() {
        return Err(tool_failure(tar, &output));
    }

    for relative in REQUIRED_FILES {
        let path = destination.join(relative);
        let metadata = fs::symlink_metadata(&path).map_err(|_| {
            RosemaryError::Verification(
                "Pinned Rosemary archive is missing a file payload".to_owned(),
            )
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(RosemaryError::Verification(
                "Pinned Rosemary archive contains unsupported links or device files".to_owned(),
            ));
        }
        if metadata.len() > MAX_BINARY_BYTES {
            return Err(RosemaryError::Verification(
                "Pinned Rosemary archive member exceeds the extraction limit".to_owned(),
            ));
        }
    }
    let executable = destination.join("bin").join("rosemary");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
            .map_err(|error| RosemaryError::io(&executable, error))?;
    }
    Ok(())
}

/// Verify one binary's code signature with `codesign --verify --strict`.
pub fn verify_signature(codesign: &Path, binary: &Path) -> Result<(), RosemaryError> {
    let output = run_tool(
        codesign,
        &["--verify", "--strict", &binary.to_string_lossy()],
    )?;
    if !output.status.success() {
        return Err(RosemaryError::Verification(
            "Pinned Rosemary macOS code-signature validation failed".to_owned(),
        ));
    }
    Ok(())
}

/// Tool paths used by the installer; injectable so tests never touch the real
/// install locations or the network.
#[derive(Debug, Clone)]
pub struct InstallerTools {
    /// `curl`.
    pub curl: PathBuf,
    /// `tar`.
    pub tar: PathBuf,
    /// `codesign`.
    pub codesign: PathBuf,
}

impl Default for InstallerTools {
    fn default() -> Self {
        Self {
            curl: PathBuf::from("/usr/bin/curl"),
            tar: PathBuf::from("/usr/bin/tar"),
            codesign: PathBuf::from("/usr/bin/codesign"),
        }
    }
}

/// Install the pinned runtime into user storage.
pub fn install_pinned_runtime(
    pin: &PinnedBuild,
    arch: Option<&str>,
    config_root: Option<&Path>,
    tools: &InstallerTools,
) -> Result<PathBuf, RosemaryError> {
    let arch = match arch {
        Some(value) => value,
        None => host_arch()?,
    };
    if let Some(existing) = installed_binary(pin, Some(arch), config_root) {
        return Ok(existing);
    }
    let url = release_url(pin, arch)?;
    let root = install_root(pin, config_root);
    let parent = root
        .parent()
        .ok_or_else(|| RosemaryError::Pin("invalid Rosemary install root".to_owned()))?;
    fs::create_dir_all(parent).map_err(|error| RosemaryError::io(parent, error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let staging = parent.join(format!(
        ".rosemary-install-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos())
    ));
    fs::create_dir(&staging).map_err(|error| RosemaryError::io(&staging, error))?;
    let result: Result<PathBuf, RosemaryError> = (|| {
        let archive = staging.join(archive_name(pin, arch));
        let expected = pin
            .archive_sha256
            .get(arch)
            .ok_or_else(|| RosemaryError::Pin(format!("no pinned archive checksum for {arch}")))?;
        download_archive(&tools.curl, &url, &archive, expected)?;
        let staged = staging.join("payload");
        extract_archive(&tools.tar, &archive, &staged)?;
        let binary = validated_manifest(&staged, pin, arch)?;
        verify_signature(&tools.codesign, &binary)?;
        verify_signature(
            &tools.codesign,
            &staged.join("lib").join("libMoltenVK.dylib"),
        )?;
        if root.exists() {
            return installed_binary(pin, Some(arch), config_root).ok_or_else(|| {
                RosemaryError::Pin(
                    "Pinned Rosemary installation directory is already occupied".to_owned(),
                )
            });
        }
        fs::rename(&staged, &root).map_err(|error| RosemaryError::io(&root, error))?;
        Ok(root.join("bin").join("rosemary"))
    })();
    let _ = fs::remove_dir_all(&staging);
    result
}

/// The isolated guest prefix directory.
#[must_use]
pub fn managed_prefix_directory(config_root: Option<&Path>) -> PathBuf {
    config_root
        .map_or_else(config_dir, Path::to_path_buf)
        .join("runtimes")
        .join("rosemary")
        .join("prefix")
}

fn base_environment() -> Vec<(String, String)> {
    std::env::vars().collect()
}

/// Proxy variables handed to a Rosemary guest.
#[must_use]
pub fn proxy_environment(proxy_url: &str) -> Vec<(String, String)> {
    [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ]
    .into_iter()
    .map(|name| (name.to_owned(), proxy_url.to_owned()))
    .chain(
        ["NO_PROXY", "no_proxy"]
            .into_iter()
            .map(|name| (name.to_owned(), LOCAL_EXCLUSIONS.to_owned())),
    )
    .collect()
}

/// Full environment for a managed launch.
#[must_use]
pub fn rosemary_environment(
    proxy_url: &str,
    runtime_executable: &Path,
    prefix: &Path,
) -> Vec<(String, String)> {
    let mut environment: BTreeMap<String, String> = base_environment().into_iter().collect();
    environment.extend(proxy_environment(proxy_url));
    let graphics = runtime_executable
        .parent()
        .and_then(Path::parent)
        .map_or_else(|| PathBuf::from("lib"), |root| root.join("lib"))
        .join("libMoltenVK.dylib");
    let environ = proxy_environment(proxy_url)
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("\n");
    environment.insert("ROSEMARY_OBJC".to_owned(), "builtin".to_owned());
    environment.insert("ROSEMARY_LIBC".to_owned(), "builtin".to_owned());
    environment.insert("ROSEMARY_PREFIX".to_owned(), prefix.display().to_string());
    environment.insert("ROSEMARY_PREFIX_HOME".to_owned(), "host".to_owned());
    environment.insert("ROSEMARY_PREFIX_SETUP".to_owned(), "download".to_owned());
    environment.insert("ROSEMARY_BUNDLED".to_owned(), "1".to_owned());
    environment.insert("FLEASION_MANAGED_ROSEMARY".to_owned(), "1".to_owned());
    environment.insert(
        "ROSEMARY_VULKAN_LIBRARY".to_owned(),
        graphics.display().to_string(),
    );
    environment.insert("ROSEMARY_ENVIRON".to_owned(), environ);
    environment.into_iter().collect()
}

/// Validate a launch payload: only Roblox protocol URLs, no control characters.
pub fn validate_launch_uri(uri: Option<&str>) -> Result<(), RosemaryError> {
    if let Some(uri) = uri {
        let valid_scheme = uri.starts_with("roblox://") || uri.starts_with("roblox-player:1+");
        let clean = !uri.contains(['\r', '\n', '\0']);
        if !valid_scheme || !clean {
            return Err(RosemaryError::Launch(
                "Managed Roblox accepts only Roblox launch protocol payloads".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Prepare the guest prefix and verified MiniDarwin base.
///
/// `runner` executes `runtime prefix create <prefix>` with the provisioning
/// environment; tests inject a recorder instead of a real runtime.
pub fn ensure_managed_prefix(
    runtime_executable: &Path,
    prefix: &Path,
    runner: &mut dyn FnMut(&Path, &Path) -> Result<(), RosemaryError>,
) -> Result<(), RosemaryError> {
    if let Some(parent) = prefix.parent() {
        fs::create_dir_all(parent).map_err(|error| RosemaryError::io(parent, error))?;
    }
    runner(runtime_executable, prefix)
}

/// Run the real runtime's prefix provisioning command.
pub fn run_prefix_create(runtime_executable: &Path, prefix: &Path) -> Result<(), RosemaryError> {
    let output = Command::new(runtime_executable)
        .arg("prefix")
        .arg("create")
        .arg(prefix)
        .env("ROSEMARY_PREFIX_SETUP", "download")
        .env("ROSEMARY_OBJC", "builtin")
        .env("ROSEMARY_LIBC", "builtin")
        .output()
        .map_err(|error| RosemaryError::Tool {
            tool: runtime_executable.display().to_string(),
            detail: error.to_string(),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail: String = stderr
            .chars()
            .rev()
            .take(500)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        return Err(RosemaryError::Launch(format!(
            "Rosemary prefix preparation failed: {}",
            detail.trim()
        )));
    }
    Ok(())
}

/// Command and environment to launch Roblox through Rosemary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedLaunchPlan {
    /// Executable and arguments.
    pub command: Vec<String>,
    /// Complete child environment.
    pub environment: Vec<(String, String)>,
}

/// Build the managed launch command, including a validated launch payload.
pub fn managed_launch_plan(
    runtime_executable: &Path,
    app: &Path,
    launch_uri: Option<&str>,
    proxy_url: &str,
    prefix: &Path,
) -> Result<ManagedLaunchPlan, RosemaryError> {
    validate_launch_uri(launch_uri)?;
    let mut command = vec![
        runtime_executable.display().to_string(),
        "run".to_owned(),
        "--native".to_owned(),
        app.display().to_string(),
    ];
    if let Some(uri) = launch_uri {
        command.push("-protocolString".to_owned());
        command.push(uri.to_owned());
    }
    Ok(ManagedLaunchPlan {
        command,
        environment: rosemary_environment(proxy_url, runtime_executable, prefix),
    })
}

/// The native `open` relaunch commands used when a managed launch is declined.
#[must_use]
pub fn native_open_command(app: &Path) -> Vec<String> {
    vec![
        "/usr/bin/open".to_owned(),
        "-a".to_owned(),
        app.display().to_string(),
    ]
}

/// Native `open --env` fallback: relaunch the untouched app with the proxy
/// environment injected, exactly like the non-Rosemary env-proxy path.
#[must_use]
pub fn native_proxy_open_command(app: &Path, proxy_url: &str, target: Option<&str>) -> Vec<String> {
    crate::env_proxy::open_arguments(app, proxy_url, target)
}

struct Reply {
    status: u8,
    payload: Vec<u8>,
}

/// Private, capability-bound channel for TLS secrets and IPC pings.
#[derive(Debug)]
pub struct MemoryChannel {
    #[cfg(unix)]
    socket: std::os::unix::net::UnixStream,
    closed: bool,
}

impl MemoryChannel {
    /// Wrap a connected socket.
    #[cfg(unix)]
    #[must_use]
    pub fn new(socket: std::os::unix::net::UnixStream) -> Self {
        let _ = socket.set_read_timeout(Some(std::time::Duration::from_secs(15)));
        let _ = socket.set_write_timeout(Some(std::time::Duration::from_secs(15)));
        Self {
            socket,
            closed: false,
        }
    }

    /// Close the channel; later requests fail.
    pub fn close(&mut self) {
        self.closed = true;
        #[cfg(unix)]
        {
            let _ = self.socket.shutdown(std::net::Shutdown::Both);
        }
    }

    #[cfg(unix)]
    fn read_exact(&mut self, length: usize) -> Result<Vec<u8>, RosemaryError> {
        let mut buffer = vec![0u8; length];
        let mut offset = 0;
        while offset < length {
            match self.socket.read(&mut buffer[offset..]) {
                Ok(0) => {
                    self.close();
                    return Err(RosemaryError::Channel(
                        "Rosemary closed its private TLS key channel".to_owned(),
                    ));
                }
                Ok(read) => offset += read,
                Err(error) => {
                    self.close();
                    return Err(RosemaryError::Channel(format!(
                        "Rosemary private TLS key channel failed: {error}"
                    )));
                }
            }
        }
        Ok(buffer)
    }

    #[cfg(unix)]
    fn request(&mut self, kind: u8, payload: &[u8]) -> Result<Reply, RosemaryError> {
        if self.closed {
            return Err(RosemaryError::Channel(
                "Rosemary key channel is closed".to_owned(),
            ));
        }
        let mut header = Vec::with_capacity(13);
        header.push(kind);
        header.extend_from_slice(&0u64.to_le_bytes());
        header.extend_from_slice(&u32::try_from(payload.len()).unwrap_or(0).to_le_bytes());
        header.extend_from_slice(payload);
        self.socket.write_all(&header).map_err(|error| {
            RosemaryError::Channel(format!("Rosemary IPC write failed: {error}"))
        })?;
        let reply = self.read_exact(5)?;
        Ok(Reply {
            status: reply[0],
            payload: reply[1..].to_vec(),
        })
    }

    /// Verify the owned guest's IPC service without touching memory.
    pub fn ping(&mut self) -> Result<(), RosemaryError> {
        #[cfg(unix)]
        {
            let reply = self.request(b'P', &[])?;
            let length = u32::from_le_bytes([
                reply.payload[0],
                reply.payload[1],
                reply.payload[2],
                reply.payload[3],
            ]);
            if reply.status != 0 || length != 0 {
                self.close();
                return Err(RosemaryError::Channel(
                    "Rosemary key-only IPC is unavailable".to_owned(),
                ));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(RosemaryError::Channel(
                "Rosemary IPC requires a Unix socket".to_owned(),
            ))
        }
    }

    /// Request the TLS key set for one client random.
    pub fn secrets_for(
        &mut self,
        client_random_hex: &str,
    ) -> Result<BTreeMap<String, BTreeMap<String, Vec<u8>>>, RosemaryError> {
        if client_random_hex.len() != 64 {
            return Err(RosemaryError::Channel(
                "TLS client random must be 32 bytes".to_owned(),
            ));
        }
        let random = hex_decode(client_random_hex).ok_or_else(|| {
            RosemaryError::Channel("TLS client random must be hexadecimal".to_owned())
        })?;
        #[cfg(unix)]
        {
            let reply = self.request(b'K', &random)?;
            if reply.status > 1 {
                self.close();
                return Err(RosemaryError::Channel(
                    "Malformed Rosemary TLS key reply".to_owned(),
                ));
            }
            let length = u32::from_le_bytes([
                reply.payload[0],
                reply.payload[1],
                reply.payload[2],
                reply.payload[3],
            ]) as usize;
            if length > 3 + 5 * 48 || (reply.status == 1 && length != 0) {
                self.close();
                return Err(RosemaryError::Channel(
                    "Malformed Rosemary TLS key reply".to_owned(),
                ));
            }
            let payload = self.read_exact(length)?;
            if reply.status == 1 {
                return Err(RosemaryError::Channel(
                    "Rosemary TLS key scanner unavailable".to_owned(),
                ));
            }
            if payload.is_empty() {
                return Ok(BTreeMap::new());
            }
            if payload.len() < 3 || payload[0] != 1 {
                return Err(RosemaryError::Channel(
                    "Unsupported Rosemary TLS key protocol".to_owned(),
                ));
            }
            let kind = payload[1];
            let secret_length = payload[2] as usize;
            if kind == 1
                && (secret_length == 32 || secret_length == 48)
                && payload.len() == 3 + 5 * secret_length
            {
                let mut secrets = BTreeMap::new();
                for (index, label) in KEY_LABELS.iter().enumerate() {
                    let start = 3 + index * secret_length;
                    secrets.insert(
                        (*label).to_owned(),
                        payload[start..start + secret_length].to_vec(),
                    );
                }
                let mut outer = BTreeMap::new();
                outer.insert(client_random_hex.to_lowercase(), secrets);
                return Ok(outer);
            }
            if kind == 2 && secret_length == 48 && payload.len() == 51 {
                let mut secrets = BTreeMap::new();
                secrets.insert("CLIENT_RANDOM".to_owned(), payload[3..].to_vec());
                let mut outer = BTreeMap::new();
                outer.insert(client_random_hex.to_lowercase(), secrets);
                return Ok(outer);
            }
            Err(RosemaryError::Channel(
                "Malformed Rosemary TLS key payload".to_owned(),
            ))
        }
        #[cfg(not(unix))]
        {
            let _ = random;
            Err(RosemaryError::Channel(
                "Rosemary IPC requires a Unix socket".to_owned(),
            ))
        }
    }
}

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut output = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        output.push(u8::try_from(high * 16 + low).ok()?);
    }
    Some(output)
}

/// A running, owned Rosemary launch.
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct RosemarySession {
    /// Child process.
    pub child: std::process::Child,
    /// Private key channel.
    pub channel: MemoryChannel,
}

#[cfg(target_os = "macos")]
impl RosemarySession {
    /// Process id of the owned launch.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Whether the owned process is still running.
    pub fn running(&mut self) -> bool {
        self.child.try_wait().ok().flatten().is_none()
    }

    /// Close the channel without terminating the child.
    pub fn close(&mut self) {
        self.channel.close();
    }
}

/// Spawn Rosemary with one inherited `AF_UNIX` capability for secret handover.
///
/// The child never receives a listening socket: the pair is private to this
/// process and the guest, exactly like Python's `socketpair`/`pass_fds`.
#[cfg(target_os = "macos")]
pub fn launch_with_private_memory(
    command: &[String],
    environment: &[(String, String)],
    stdout: Option<std::process::Stdio>,
) -> Result<RosemarySession, RosemaryError> {
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt as _;

    let (parent, child) = UnixStream::pair().map_err(|error| {
        RosemaryError::Launch(format!(
            "Could not create the Rosemary IPC socket pair: {error}"
        ))
    })?;
    let child_fd = std::os::unix::io::AsRawFd::as_raw_fd(&child);
    let mut command = {
        let mut process = Command::new(&command[0]);
        process.args(&command[1..]);
        process
    };
    for (name, value) in environment {
        command.env(name, value);
    }
    command.env("FLEASION_ROSEMARY_IPC_FD", child_fd.to_string());
    command.env(
        "FLEASION_ROSEMARY_LAUNCHER_PID",
        std::process::id().to_string(),
    );
    command.stdin(std::process::Stdio::null());
    command.stdout(stdout.unwrap_or_else(std::process::Stdio::null));
    command.stderr(std::process::Stdio::null());
    command.process_group(0);
    // SAFETY: the closure only clears FD_CLOEXEC on the already-created socket
    // and runs between fork and exec, where only async-signal-safe calls are
    // permitted.
    unsafe {
        command.pre_exec(move || {
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            // Match Python's `start_new_session=True` so the guest and its
            // helpers form a dedicated group with no controlling terminal.
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command
        .spawn()
        .map_err(|error| RosemaryError::Launch(format!("Could not launch Rosemary: {error}")))?;
    Ok(RosemarySession {
        child,
        channel: MemoryChannel::new(parent),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture_pin() -> PinnedBuild {
        let mut pin = PinnedBuild::fleasion();
        pin.source_commit = "a".repeat(40);
        pin.upstream_base = "b".repeat(40);
        pin
    }

    fn write_runtime(root: &Path, pin: &PinnedBuild, arch: &str, corrupt: bool) -> String {
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("lib")).unwrap();
        let binary = root.join("bin").join("rosemary");
        let graphics = root.join("lib").join("libMoltenVK.dylib");
        fs::write(&binary, b"binary-payload").unwrap();
        fs::write(&graphics, b"vulkan-payload").unwrap();
        let manifest = serde_json::json!({
            "schema_version": 1,
            "platform": "macos",
            "arch": arch,
            "source_commit": pin.source_commit,
            "upstream_base": pin.upstream_base,
            "binary_sha256": if corrupt { "0".repeat(64) } else { sha256_file(&binary).unwrap() },
            "vulkan_library": "MoltenVK",
            "vulkan_version": "1.4.2",
            "vulkan_library_sha256": sha256_file(&graphics).unwrap(),
        });
        let text = serde_json::to_string_pretty(&manifest).unwrap();
        fs::write(root.join("source.json"), &text).unwrap();
        sha256_file(&root.join("source.json")).unwrap()
    }

    #[test]
    fn pinned_build_is_complete_and_urls_are_stable() {
        let pin = PinnedBuild::fleasion();
        assert!(pin.available());
        assert_eq!(
            archive_name(&pin, "x86_64"),
            "Rosemary-Fleasion-7ea9941de8a0-macos-x86_64.tar.gz"
        );
        let url = release_url(&pin, "x86_64").unwrap();
        assert!(url.starts_with(
            "https://github.com/Spencer0187/rosemary/releases/download/fleasion-rosemary-v1/"
        ));
        assert!(release_url(&pin, "ppc").is_err());
    }

    #[test]
    fn host_arch_maps_the_compiled_target() {
        let arch = host_arch().unwrap();
        assert!(arch == "arm64" || arch == "x86_64");
    }

    #[test]
    fn manifest_requires_the_pinned_hashes_and_fields() {
        let pin = fixture_pin();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("runtime");
        let manifest_hash = write_runtime(&root, &pin, "x86_64", false);
        let mut pinned = pin.clone();
        pinned
            .manifest_sha256
            .insert("x86_64".to_owned(), manifest_hash.clone());

        let binary = validated_manifest(&root, &pinned, "x86_64").expect("valid runtime");
        assert!(binary.ends_with("bin/rosemary"));

        let mut wrong = pinned.clone();
        wrong
            .manifest_sha256
            .insert("x86_64".to_owned(), "f".repeat(64));
        assert!(matches!(
            validated_manifest(&root, &wrong, "x86_64"),
            Err(RosemaryError::Verification(_))
        ));

        let corrupt_root = dir.path().join("corrupt");
        let corrupt_hash = write_runtime(&corrupt_root, &pin, "x86_64", true);
        let mut corrupt_pin = pin.clone();
        corrupt_pin
            .manifest_sha256
            .insert("x86_64".to_owned(), corrupt_hash);
        assert!(matches!(
            validated_manifest(&corrupt_root, &corrupt_pin, "x86_64"),
            Err(RosemaryError::Verification(message)) if message.contains("executable checksum")
        ));
    }

    #[test]
    fn installed_binary_is_none_for_a_bad_or_missing_tree() {
        let pin = fixture_pin();
        let dir = tempfile::tempdir().unwrap();
        assert!(installed_binary(&pin, Some("x86_64"), Some(dir.path())).is_none());
    }

    #[test]
    fn environment_carries_proxy_and_rosemary_settings() {
        let proxy = "http://127.0.0.1:58443";
        let env: BTreeMap<_, _> = rosemary_environment(
            proxy,
            &PathBuf::from("/config/runtimes/rosemary/abc/bin/rosemary"),
            &PathBuf::from("/config/runtimes/rosemary/prefix"),
        )
        .into_iter()
        .collect();
        assert_eq!(env["HTTP_PROXY"], proxy);
        assert_eq!(env["NO_PROXY"], LOCAL_EXCLUSIONS);
        assert_eq!(env["ROSEMARY_PREFIX_HOME"], "host");
        assert_eq!(env["ROSEMARY_BUNDLED"], "1");
        assert_eq!(env["FLEASION_MANAGED_ROSEMARY"], "1");
        assert_eq!(
            env["ROSEMARY_VULKAN_LIBRARY"],
            "/config/runtimes/rosemary/abc/lib/libMoltenVK.dylib"
        );
        assert!(env["ROSEMARY_ENVIRON"].contains("HTTPS_PROXY=http://127.0.0.1:58443"));
    }

    #[test]
    fn launch_plan_passes_protocol_payloads_without_a_shell() {
        let plan = managed_launch_plan(
            Path::new("/r/rosemary"),
            Path::new("/Applications/Roblox.app"),
            Some("roblox://placeId=1"),
            "http://127.0.0.1:58443",
            Path::new("/p"),
        )
        .expect("plan");
        assert_eq!(
            plan.command,
            vec![
                "/r/rosemary",
                "run",
                "--native",
                "/Applications/Roblox.app",
                "-protocolString",
                "roblox://placeId=1"
            ]
        );
        assert!(managed_launch_plan(
            Path::new("/r/rosemary"),
            Path::new("/Applications/Roblox.app"),
            Some("https://evil.example"),
            "http://127.0.0.1:58443",
            Path::new("/p"),
        )
        .is_err());
        assert!(validate_launch_uri(Some("roblox-player:1+launchmode:play")).is_ok());
        assert!(validate_launch_uri(Some("roblox://x\nInjected")).is_err());

        let fallback = native_proxy_open_command(
            Path::new("/Applications/Roblox.app"),
            "http://127.0.0.1:58443",
            Some("roblox://placeId=1"),
        );
        assert_eq!(fallback[0], "open");
        assert!(fallback.contains(&"HTTPS_PROXY=http://127.0.0.1:58443".to_owned()));
        assert_eq!(
            fallback.last().map(String::as_str),
            Some("roblox://placeId=1")
        );
    }

    #[test]
    fn prefix_provisioning_runs_even_when_the_directory_exists() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("prefix");
        fs::create_dir(&prefix).unwrap();
        let mut calls = 0;
        ensure_managed_prefix(Path::new("/r"), &prefix, &mut |_, _| {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 1);

        let missing = dir.path().join("new-prefix");
        ensure_managed_prefix(Path::new("/r"), &missing, &mut |runtime, target| {
            calls += 1;
            assert_eq!(runtime, Path::new("/r"));
            assert_eq!(target, missing);
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 2);
    }

    #[test]
    fn archive_member_names_reject_traversal() {
        assert!(safe_member_name("Rosemary/bin/rosemary"));
        assert!(!safe_member_name("/etc/passwd"));
        assert!(!safe_member_name("Rosemary/../../etc/passwd"));
        assert!(!safe_member_name("./Rosemary/bin/rosemary"));
    }

    #[cfg(unix)]
    #[test]
    fn memory_channel_ping_and_key_parsing() {
        use std::os::unix::net::UnixStream;

        let (mut host, mut guest) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            let mut header = [0u8; 13];
            guest.read_exact(&mut header).unwrap();
            assert_eq!(header[0], b'P');
            guest.write_all(&[0, 0u8, 0, 0, 0]).unwrap();

            let mut header = [0u8; 13];
            guest.read_exact(&mut header).unwrap();
            assert_eq!(header[0], b'K');
            let mut random = [0u8; 32];
            guest.read_exact(&mut random).unwrap();
            let secret = [7u8; 48];
            let mut payload = vec![1, 1, 48];
            for _ in 0..5 {
                payload.extend_from_slice(&secret);
            }
            let mut reply = vec![0u8];
            reply.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
            guest.write_all(&reply).unwrap();
            guest.write_all(&payload).unwrap();
            guest.flush().unwrap();
        });

        let mut channel = MemoryChannel::new(host.try_clone().unwrap());
        channel.ping().expect("ping");
        let random = "ab".repeat(32);
        let secrets = channel.secrets_for(&random).expect("secrets");
        assert_eq!(secrets[&random]["CLIENT_TRAFFIC_SECRET_0"], vec![7u8; 48]);
        worker.join().unwrap();
        let _ = host.write_all(&[]);
    }

    #[test]
    fn invalid_client_random_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("socket");
        let _ = file;
        assert!(hex_decode("abc").is_none());
        assert_eq!(hex_decode("00ff").unwrap(), vec![0, 255]);
    }
}
