//! Managed `~/Applications/Fleasion.app` launcher bundle.
//!
//! Ported from the macOS branch of `utils/desktop_integration.py`. The bundle
//! is a shell-script launcher inside a normal `.app` wrapper, marked with
//! `Contents/.fleasion-managed-launcher` so Fleasion never overwrites or
//! deletes an app the user created. Roblox keeps its own `roblox://` handler
//! association; this bundle only provides a Dock/Launchpad entry.
//!
//! The bundle is refreshed on every launch when desktop integration is enabled,
//! which keeps it pointing at the current build while moving between packaged
//! builds and development runs.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

use fleasion_core::{user_home, APP_NAME, APP_VERSION};

/// Marker proving Fleasion owns the bundle.
pub const MANAGED_MARKER: &str = ".fleasion-managed-launcher";

/// Bundle identifier written into `Info.plist`.
pub const BUNDLE_IDENTIFIER: &str = "com.fleasion.launcher";

/// Bundle description written into `Info.plist`.
pub const BUNDLE_DESCRIPTION: &str = "Roblox asset interceptor and replacer";

/// Default managed launcher path (`~/Applications/Fleasion.app`).
#[must_use]
pub fn launcher_app_path() -> PathBuf {
    user_home()
        .join("Applications")
        .join(format!("{APP_NAME}.app"))
}

/// The command the bundle's script runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LauncherCommand {
    /// Executable or interpreter.
    pub program: PathBuf,
    /// Arguments after the executable.
    pub args: Vec<String>,
    /// Working directory, when it must be set.
    pub working_dir: Option<PathBuf>,
    /// Environment entries exported by the script.
    pub environment: Vec<(String, String)>,
}

impl LauncherCommand {
    /// Packaged executable launch.
    #[must_use]
    pub fn packaged(executable: impl Into<PathBuf>) -> Self {
        Self {
            program: executable.into(),
            args: Vec::new(),
            working_dir: None,
            environment: Vec::new(),
        }
    }

    /// Development launch through a Python interpreter and project root.
    #[must_use]
    pub fn python(interpreter: impl Into<PathBuf>, project: impl Into<PathBuf>) -> Self {
        let project = project.into();
        Self {
            program: interpreter.into(),
            args: vec!["-m".to_owned(), "fleasion".to_owned()],
            working_dir: Some(project.clone()),
            environment: vec![(
                "PYTHONPATH".to_owned(),
                project.join("src").to_string_lossy().into_owned(),
            )],
        }
    }

    /// The command for this binary.
    #[must_use]
    pub fn current() -> Self {
        let executable = std::env::current_exe().unwrap_or_else(|_| PathBuf::from(APP_NAME));
        Self::packaged(executable)
    }

    fn shell_line(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push(shell_quote(&self.program.to_string_lossy()));
        parts.extend(self.args.iter().map(|arg| shell_quote(arg)));
        format!("exec {} \"$@\"", parts.join(" "))
    }
}

/// POSIX shell quoting matching `shlex.quote`.
#[must_use]
pub fn shell_quote(value: &str) -> String {
    let safe = !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(
                    character,
                    '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-'
                )
        });
    if safe {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Script contents for one launcher command.
#[must_use]
pub fn launcher_script(command: &LauncherCommand) -> String {
    let mut lines = vec!["#!/bin/sh".to_owned(), "set -eu".to_owned()];
    if let Some(working_dir) = &command.working_dir {
        lines.push(format!(
            "cd {}",
            shell_quote(&working_dir.to_string_lossy())
        ));
    }
    for (name, value) in &command.environment {
        let mut line = String::from("export ");
        line.push_str(name);
        line.push('=');
        line.push_str(&shell_quote(value));
        line.push_str("${");
        line.push_str(name);
        line.push_str(":+:$");
        line.push_str(name);
        line.push('}');
        lines.push(line);
    }
    lines.push(command.shell_line());
    lines.push(String::new());
    lines.join("\n")
}

/// Normalise an application version for `CFBundleVersion`.
///
/// Apple accepts at most three numeric components; pre-release suffixes are
/// dropped (`2.4.2b1` becomes `2.4.2`).
pub fn bundle_version(version: &str) -> Result<String, String> {
    let version = version.trim();
    let version = version
        .strip_prefix('v')
        .or_else(|| version.strip_prefix('V'))
        .unwrap_or(version);
    let numeric: String = version
        .chars()
        .take_while(|character| character.is_ascii_digit() || *character == '.')
        .collect();
    let components: Vec<&str> = numeric.split('.').filter(|part| !part.is_empty()).collect();
    if components.is_empty() || components.len() > 3 {
        return Err(format!(
            "macOS bundle versions support at most three release components: {version}"
        ));
    }
    let mut parts: Vec<String> = components.iter().map(|part| (*part).to_owned()).collect();
    while parts.len() < 3 {
        parts.push("0".to_owned());
    }
    Ok(parts.join("."))
}

/// `Info.plist` contents for the managed bundle.
#[must_use]
pub fn info_plist(version: &str, icon_name: Option<&str>) -> String {
    let mut entries = vec![
        ("CFBundleDevelopmentRegion", "en".to_owned()),
        ("CFBundleDisplayName", APP_NAME.to_owned()),
        ("CFBundleExecutable", APP_NAME.to_owned()),
        ("CFBundleIdentifier", BUNDLE_IDENTIFIER.to_owned()),
        ("CFBundleInfoDictionaryVersion", "6.0".to_owned()),
        ("CFBundleName", APP_NAME.to_owned()),
        ("CFBundlePackageType", "APPL".to_owned()),
        ("CFBundleShortVersionString", version.to_owned()),
        ("CFBundleVersion", version.to_owned()),
        (
            "LSApplicationCategoryType",
            "public.app-category.utilities".to_owned(),
        ),
        ("LSUIElement", "true".to_owned()),
        ("NSHumanReadableCopyright", BUNDLE_DESCRIPTION.to_owned()),
    ];
    if let Some(icon) = icon_name {
        entries.push(("CFBundleIconFile", icon.to_owned()));
    }
    let mut output = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n<dict>\n",
    );
    for (key, value) in entries {
        output.push_str(&format!("  <key>{key}</key>\n"));
        if value == "true" {
            output.push_str("  <true/>\n");
        } else {
            output.push_str(&format!("  <string>{}</string>\n", escape_xml(&value)));
        }
    }
    output.push_str("</dict>\n</plist>\n");
    output
}

fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Result of a bundle write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleOutcome {
    /// A new bundle was created.
    Created,
    /// The managed bundle was refreshed.
    Updated,
    /// The bundle already points at the running executable.
    AlreadyInstalled,
    /// An unmarked bundle exists; Fleasion refuses to touch it.
    RefusedUnmarked,
}

impl BundleOutcome {
    /// Whether the requested state is satisfied.
    #[must_use]
    pub fn is_success(self) -> bool {
        matches!(self, Self::Created | Self::Updated | Self::AlreadyInstalled)
    }
}

/// Create or refresh the default bundle.
pub fn create_launcher_app(
    command: &LauncherCommand,
    icon: Option<&Path>,
    version: &str,
) -> io::Result<BundleOutcome> {
    create_launcher_app_at(&launcher_app_path(), command, icon, version)
}

/// Create or refresh an explicit bundle path.
///
/// Writes the launcher script (0755), optional `.icns` icon, `Info.plist` and
/// the ownership marker. An existing bundle without the marker is never
/// modified, matching Python's refusal to overwrite user apps.
pub fn create_launcher_app_at(
    app_path: &Path,
    command: &LauncherCommand,
    icon: Option<&Path>,
    version: &str,
) -> io::Result<BundleOutcome> {
    let contents = app_path.join("Contents");
    let marker = contents.join(MANAGED_MARKER);
    let existed = app_path.exists();

    if existed && !marker.exists() {
        if command.program.starts_with(app_path) {
            return Ok(BundleOutcome::AlreadyInstalled);
        }
        return Ok(BundleOutcome::RefusedUnmarked);
    }

    let macos_dir = contents.join("MacOS");
    let resources = contents.join("Resources");
    fs::create_dir_all(&macos_dir)?;
    fs::create_dir_all(&resources)?;

    let executable = macos_dir.join(APP_NAME);
    fs::write(&executable, launcher_script(command))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))?;
    }

    let mut icon_name = None;
    if let Some(icon) = icon {
        if icon
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("icns"))
        {
            if let Some(stem) = icon.file_stem().and_then(|stem| stem.to_str()) {
                icon_name = Some(stem.to_owned());
                fs::copy(icon, resources.join(icon.file_name().unwrap_or_default()))?;
            }
        }
    }

    let normalized = bundle_version(version)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    fs::write(
        contents.join("Info.plist"),
        info_plist(&normalized, icon_name.as_deref()),
    )?;
    register_with_launch_services(app_path);
    fs::write(&marker, "Managed by Fleasion desktop integration.\n")?;

    Ok(if existed {
        BundleOutcome::Updated
    } else {
        BundleOutcome::Created
    })
}

/// Remove the default managed bundle.
pub fn remove_launcher_app() -> io::Result<bool> {
    remove_launcher_app_at(&launcher_app_path())
}

/// Remove an explicit managed bundle.
///
/// An app without the marker is left untouched but reported as done, matching
/// Python's refusal-with-success in `_remove_macos_app`.
pub fn remove_launcher_app_at(app_path: &Path) -> io::Result<bool> {
    if !app_path.exists() {
        return Ok(true);
    }
    if !app_path.join("Contents").join(MANAGED_MARKER).exists() {
        return Ok(true);
    }
    fs::remove_dir_all(app_path)?;
    Ok(true)
}

/// Ensure desktop integration matches the desired state.
pub fn sync_desktop_integration(
    enabled: bool,
    command: &LauncherCommand,
    icon: Option<&Path>,
    version: &str,
) -> bool {
    sync_desktop_integration_at(&launcher_app_path(), enabled, command, icon, version)
}

/// Sync an explicit bundle path.
pub fn sync_desktop_integration_at(
    app_path: &Path,
    enabled: bool,
    command: &LauncherCommand,
    icon: Option<&Path>,
    version: &str,
) -> bool {
    if enabled {
        create_launcher_app_at(app_path, command, icon, version)
            .is_ok_and(BundleOutcome::is_success)
    } else {
        remove_launcher_app_at(app_path).unwrap_or(false)
    }
}

/// Register the bundle with Launch Services so Dock/Launchpad see it.
fn register_with_launch_services(app_path: &Path) {
    #[cfg(target_os = "macos")]
    {
        let lsregister = Path::new(
            "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
        );
        if lsregister.is_file() {
            let _ = Command::new(lsregister).arg("-f").arg(app_path).output();
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = app_path;
    }
}

/// The icon Fleasion ships, when present next to the executable or in
/// `Contents/Resources`.
#[must_use]
pub fn bundled_icon() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    let mut candidates = Vec::new();
    if let Some(parent) = executable.parent() {
        candidates.push(parent.join("fleasionlogoHR.icns"));
        candidates.push(parent.join("Resources").join("fleasionlogoHR.icns"));
    }
    if let Some(bundle_root) = executable
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
    {
        candidates.push(bundle_root.join("Resources").join("fleasionlogoHR.icns"));
    }
    candidates.into_iter().find(|path| path.is_file())
}

/// Bundle version for this build.
#[must_use]
pub fn current_bundle_version() -> String {
    bundle_version(APP_VERSION).unwrap_or_else(|_| "0.0.0".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoting_matches_shlex() {
        assert_eq!(shell_quote("simple/path"), "simple/path");
        assert_eq!(shell_quote("with space"), "'with space'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("$HOME"), "'$HOME'");
    }

    #[test]
    fn script_sets_cwd_environment_and_execs_with_arguments() {
        let command = LauncherCommand {
            program: PathBuf::from("/Applications/Fleasion App/Fleasion"),
            args: vec!["--no-dashboard".to_owned()],
            working_dir: Some(PathBuf::from("/tmp/work dir")),
            environment: vec![("PYTHONPATH".to_owned(), "/tmp/src".to_owned())],
        };
        let script = launcher_script(&command);
        assert!(script.starts_with("#!/bin/sh\nset -eu\n"));
        assert!(script.contains("cd '/tmp/work dir'\n"));
        assert!(script.contains("export PYTHONPATH=/tmp/src${PYTHONPATH:+:$PYTHONPATH}\n"));
        assert!(
            script.contains("exec '/Applications/Fleasion App/Fleasion' --no-dashboard \"$@\"\n")
        );
        assert!(script.ends_with('\n'));
    }

    #[test]
    fn bundle_versions_are_three_numeric_components() {
        assert_eq!(bundle_version("2.4.2").unwrap(), "2.4.2");
        assert_eq!(bundle_version("2.4.2b1").unwrap(), "2.4.2");
        assert_eq!(bundle_version("v2.5").unwrap(), "2.5.0");
        assert_eq!(bundle_version("1").unwrap(), "1.0.0");
        assert!(bundle_version("1.2.3.4").is_err());
        assert!(bundle_version("beta").is_err());
    }

    #[test]
    fn info_plist_has_python_keys_and_optional_icon() {
        let text = info_plist("2.4.2", Some("fleasionlogoHR"));
        assert!(text.contains("<key>CFBundleIdentifier</key>"));
        assert!(text.contains("<string>com.fleasion.launcher</string>"));
        assert!(text.contains("<key>CFBundleExecutable</key>"));
        assert!(text.contains("<string>Fleasion</string>"));
        assert!(text.contains("<key>LSUIElement</key>"));
        assert!(text.contains("<true/>"));
        assert!(text.contains("<key>CFBundleIconFile</key>"));
        assert!(text.contains("<string>fleasionlogoHR</string>"));
        assert!(!info_plist("2.4.2", None).contains("CFBundleIconFile"));
    }

    #[test]
    fn bundle_create_remove_and_refusal_are_idempotent() {
        let dir = tempfile::tempdir().expect("temp");
        let app = dir.path().join("Fleasion.app");
        let command = LauncherCommand::packaged("/bin/true");

        assert_eq!(
            create_launcher_app_at(&app, &command, None, "2.4.2").expect("create"),
            BundleOutcome::Created
        );
        assert!(app.join("Contents/MacOS/Fleasion").is_file());
        assert!(app.join("Contents/Info.plist").is_file());
        assert!(app.join("Contents").join(MANAGED_MARKER).is_file());
        assert_eq!(
            create_launcher_app_at(&app, &command, None, "2.4.2").expect("update"),
            BundleOutcome::Updated
        );
        assert!(remove_launcher_app_at(&app).expect("remove"));
        assert!(!app.exists());
        assert!(remove_launcher_app_at(&app).expect("absent"));

        fs::create_dir_all(app.join("Contents")).expect("unmarked");
        assert_eq!(
            create_launcher_app_at(&app, &command, None, "2.4.2").expect("refuse"),
            BundleOutcome::RefusedUnmarked
        );
        assert!(remove_launcher_app_at(&app).expect("keep unmarked"));
        assert!(app.exists(), "the unmarked app is not deleted");
        assert!(!app.join("Contents").join(MANAGED_MARKER).exists());
    }

    #[test]
    fn executable_inside_an_unmarked_bundle_counts_as_installed() {
        let dir = tempfile::tempdir().expect("temp");
        let app = dir.path().join("Fleasion.app");
        let executable = app.join("Contents/MacOS/Fleasion");
        fs::create_dir_all(executable.parent().unwrap()).expect("bundle");
        let command = LauncherCommand::packaged(&executable);
        assert_eq!(
            create_launcher_app_at(&app, &command, None, "2.4.2").expect("installed"),
            BundleOutcome::AlreadyInstalled
        );
    }

    #[test]
    fn icon_is_copied_only_for_icns_files() {
        let dir = tempfile::tempdir().expect("temp");
        let app = dir.path().join("Fleasion.app");
        let icon = dir.path().join("fleasionlogoHR.icns");
        fs::write(&icon, b"icns").expect("icon");
        create_launcher_app_at(
            &app,
            &LauncherCommand::packaged("/bin/true"),
            Some(&icon),
            "2.4.2",
        )
        .expect("create");
        assert!(app.join("Contents/Resources/fleasionlogoHR.icns").is_file());
        assert!(fs::read_to_string(app.join("Contents/Info.plist"))
            .unwrap()
            .contains("<key>CFBundleIconFile</key>"));

        let other = dir.path().join("Other.app");
        let png = dir.path().join("icon.png");
        fs::write(&png, b"png").expect("png");
        create_launcher_app_at(
            &other,
            &LauncherCommand::packaged("/bin/true"),
            Some(&png),
            "2.4.2",
        )
        .expect("create without icon");
        assert!(!fs::read_to_string(other.join("Contents/Info.plist"))
            .unwrap()
            .contains("CFBundleIconFile"));
    }

    #[test]
    fn sync_honours_the_enabled_flag() {
        let dir = tempfile::tempdir().expect("temp");
        let app = dir.path().join("Fleasion.app");
        let command = LauncherCommand::packaged("/bin/true");
        assert!(sync_desktop_integration_at(
            &app, true, &command, None, "2.4.2"
        ));
        assert!(app.exists());
        assert!(sync_desktop_integration_at(
            &app, false, &command, None, "2.4.2"
        ));
        assert!(!app.exists());
    }
}
