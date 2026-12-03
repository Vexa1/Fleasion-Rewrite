//! macOS login autostart via a per-user LaunchAgent.
//!
//! Ported from the macOS branches of `utils/autostart.py`: the
//! `com.fleasion.autostart` plist, the `autostart_info.json` record used to
//! detect a changed launch method, and the enable/disable/query behaviour.
//!
//! Python deliberately writes the plist without loading it into the current
//! login session: `RunAtLoad` would start a second Fleasion while the first is
//! still starting up. macOS picks the agent up at the next login, and disabling
//! unloads any copy that is currently loaded.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use fleasion_core::{user_home, APP_NAME};

/// LaunchAgent label.
pub const LAUNCH_AGENT_ID: &str = "com.fleasion.autostart";

/// Bumped whenever the autostart format changes, forcing reconciliation.
pub const TASK_FORMAT_VERSION: i64 = 9;

/// Autostart record file next to `settings.json`.
pub const AUTOSTART_INFO_FILE: &str = "autostart_info.json";

/// How Fleasion is launched from the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    /// A packaged executable (`Fleasion`).
    Packaged,
    /// A Python development checkout (`python -m fleasion`).
    Python,
}

impl LaunchMode {
    /// Stored name (`exe` / `python`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Packaged => "exe",
            Self::Python => "python",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "exe" => Some(Self::Packaged),
            "python" => Some(Self::Python),
            _ => None,
        }
    }
}

/// Description of the launch the agent should perform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchInfo {
    /// Packaged or Python launch.
    pub mode: LaunchMode,
    /// Executable (or interpreter) path.
    pub path: PathBuf,
    /// Project root for a Python launch.
    pub project: Option<PathBuf>,
    /// Log file for a development launch.
    pub log: Option<PathBuf>,
    /// Proxy mode at the time the agent was written.
    pub proxy_mode: Option<String>,
}

impl LaunchInfo {
    /// Packaged launch of an executable.
    #[must_use]
    pub fn packaged(path: impl Into<PathBuf>) -> Self {
        Self {
            mode: LaunchMode::Packaged,
            path: path.into(),
            project: None,
            log: None,
            proxy_mode: None,
        }
    }

    /// Python development launch (`python -m fleasion`).
    #[must_use]
    pub fn python(interpreter: impl Into<PathBuf>, project: impl Into<PathBuf>) -> Self {
        Self {
            mode: LaunchMode::Python,
            path: interpreter.into(),
            project: Some(project.into()),
            log: None,
            proxy_mode: None,
        }
    }

    /// Launch info for this binary.
    #[must_use]
    pub fn current() -> Self {
        let executable = std::env::current_exe().unwrap_or_else(|_| PathBuf::from(APP_NAME));
        Self::packaged(executable)
    }

    /// Program arguments stored in the plist.
    #[must_use]
    pub fn program_arguments(&self) -> Vec<String> {
        match self.mode {
            LaunchMode::Packaged => vec![
                self.path.to_string_lossy().into_owned(),
                "--no-dashboard".to_owned(),
            ],
            LaunchMode::Python => vec![
                self.path.to_string_lossy().into_owned(),
                "-m".to_owned(),
                "fleasion".to_owned(),
                "--no-dashboard".to_owned(),
            ],
        }
    }

    /// Working directory stored in the plist.
    #[must_use]
    pub fn working_directory(&self) -> PathBuf {
        match self.mode {
            LaunchMode::Packaged => self
                .path
                .parent()
                .map_or_else(|| PathBuf::from("/"), Path::to_path_buf),
            LaunchMode::Python => self
                .project
                .clone()
                .or_else(|| self.path.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| PathBuf::from("/")),
        }
    }

    /// Extra environment stored in the plist.
    #[must_use]
    pub fn environment(&self) -> Vec<(String, String)> {
        match self.mode {
            LaunchMode::Packaged => Vec::new(),
            LaunchMode::Python => self
                .project
                .as_ref()
                .map(|project| {
                    vec![(
                        "PYTHONPATH".to_owned(),
                        project.join("src").to_string_lossy().into_owned(),
                    )]
                })
                .unwrap_or_default(),
        }
    }
}

/// Default LaunchAgent path (`~/Library/LaunchAgents/com.fleasion.autostart.plist`).
#[must_use]
pub fn launch_agent_path() -> PathBuf {
    user_home()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCH_AGENT_ID}.plist"))
}

/// Agent stdout log.
#[must_use]
pub fn launch_agent_stdout_path() -> PathBuf {
    user_home()
        .join("Library")
        .join("Logs")
        .join("Fleasion.autostart.out.log")
}

/// Agent stderr log.
#[must_use]
pub fn launch_agent_stderr_path() -> PathBuf {
    user_home()
        .join("Library")
        .join("Logs")
        .join("Fleasion.autostart.err.log")
}

/// A plist value the LaunchAgent payload needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlistValue {
    /// XML string.
    String(String),
    /// Ordered string array.
    Array(Vec<String>),
    /// Boolean.
    Bool(bool),
    /// Integer.
    Integer(i64),
    /// Ordered dictionary.
    Dict(Vec<(String, PlistValue)>),
}

impl PlistValue {
    fn render(&self, indent: usize, output: &mut String) {
        let pad = "  ".repeat(indent);
        match self {
            Self::String(value) => {
                output.push_str(&format!("{pad}<string>{}</string>\n", escape_xml(value)));
            }
            Self::Array(items) => {
                output.push_str(&format!("{pad}<array>\n"));
                for item in items {
                    output.push_str(&format!("{pad}  <string>{}</string>\n", escape_xml(item)));
                }
                output.push_str(&format!("{pad}</array>\n"));
            }
            Self::Bool(value) => {
                let tag = if *value { "true" } else { "false" };
                output.push_str(&format!("{pad}<{tag}/>\n"));
            }
            Self::Integer(value) => {
                output.push_str(&format!("{pad}<integer>{value}</integer>\n"));
            }
            Self::Dict(entries) => {
                output.push_str(&format!("{pad}<dict>\n"));
                for (key, value) in entries {
                    output.push_str(&format!("{pad}  <key>{}</key>\n", escape_xml(key)));
                    value.render(indent + 1, output);
                }
                output.push_str(&format!("{pad}</dict>\n"));
            }
        }
    }
}

fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Render a plist the way `plistlib.dump` writes one (XML, UTF-8).
#[must_use]
pub fn render_plist(value: &PlistValue) -> String {
    let mut output = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n",
    );
    value.render(0, &mut output);
    output.push_str("</plist>\n");
    output
}

/// LaunchAgent payload for one launch description.
#[must_use]
pub fn launch_agent_payload(info: &LaunchInfo) -> PlistValue {
    let mut entries = vec![
        (
            "Label".to_owned(),
            PlistValue::String(LAUNCH_AGENT_ID.to_owned()),
        ),
        (
            "ProgramArguments".to_owned(),
            PlistValue::Array(info.program_arguments()),
        ),
        ("RunAtLoad".to_owned(), PlistValue::Bool(true)),
        (
            "WorkingDirectory".to_owned(),
            PlistValue::String(info.working_directory().to_string_lossy().into_owned()),
        ),
        (
            "StandardOutPath".to_owned(),
            PlistValue::String(launch_agent_stdout_path().to_string_lossy().into_owned()),
        ),
        (
            "StandardErrorPath".to_owned(),
            PlistValue::String(launch_agent_stderr_path().to_string_lossy().into_owned()),
        ),
    ];
    let environment = info.environment();
    if !environment.is_empty() {
        entries.push((
            "EnvironmentVariables".to_owned(),
            PlistValue::Dict(
                environment
                    .into_iter()
                    .map(|(name, value)| (name, PlistValue::String(value)))
                    .collect(),
            ),
        ));
    }
    PlistValue::Dict(entries)
}

fn info_record(info: &LaunchInfo) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    object.insert("mode".to_owned(), info.mode.as_str().into());
    object.insert(
        "path".to_owned(),
        info.path.to_string_lossy().into_owned().into(),
    );
    object.insert("_fmt".to_owned(), TASK_FORMAT_VERSION.into());
    if let Some(project) = &info.project {
        object.insert(
            "project".to_owned(),
            project.to_string_lossy().into_owned().into(),
        );
    }
    if let Some(log) = &info.log {
        object.insert("log".to_owned(), log.to_string_lossy().into_owned().into());
    }
    if let Some(proxy_mode) = &info.proxy_mode {
        object.insert("proxy_mode".to_owned(), proxy_mode.clone().into());
    }
    serde_json::Value::Object(object)
}

/// Read the stored autostart record; malformed files read as absent.
#[must_use]
pub fn read_stored_launch_info(config_dir: &Path) -> Option<LaunchInfo> {
    let text = fs::read_to_string(config_dir.join(AUTOSTART_INFO_FILE)).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let object = value.as_object()?;
    let mode = LaunchMode::parse(object.get("mode")?.as_str()?)?;
    let path = PathBuf::from(object.get("path")?.as_str()?);
    let format = object.get("_fmt")?.as_i64()?;
    if format != TASK_FORMAT_VERSION {
        return None;
    }
    Some(LaunchInfo {
        mode,
        path,
        project: object
            .get("project")
            .and_then(serde_json::Value::as_str)
            .map(PathBuf::from),
        log: object
            .get("log")
            .and_then(serde_json::Value::as_str)
            .map(PathBuf::from),
        proxy_mode: object
            .get("proxy_mode")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    })
}

fn write_stored_launch_info(config_dir: &Path, info: &LaunchInfo) {
    let _ = fs::create_dir_all(config_dir);
    if let Ok(text) = serde_json::to_string(&info_record(info)) {
        let _ = fs::write(config_dir.join(AUTOSTART_INFO_FILE), text);
    }
}

/// Whether the LaunchAgent is installed.
#[must_use]
pub fn autostart_status() -> bool {
    autostart_status_at(&launch_agent_path())
}

/// Whether a specific LaunchAgent path exists.
#[must_use]
pub fn autostart_status_at(plist_path: &Path) -> bool {
    plist_path.is_file()
}

/// Install or refresh the LaunchAgent without loading it in this session.
pub fn enable_autostart(info: &LaunchInfo) -> bool {
    enable_autostart_at(&launch_agent_path(), info)
}

/// Install or refresh an explicit LaunchAgent path.
pub fn enable_autostart_at(plist_path: &Path, info: &LaunchInfo) -> bool {
    let payload = launch_agent_payload(info);
    let text = render_plist(&payload);
    if let Some(parent) = plist_path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    let result = fs::write(plist_path, text);
    if result.is_err() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(plist_path, fs::Permissions::from_mode(0o644));
    }
    true
}

/// Unload and remove the LaunchAgent.
pub fn disable_autostart() -> bool {
    disable_autostart_at(&launch_agent_path())
}

/// Unload and remove an explicit LaunchAgent path.
pub fn disable_autostart_at(plist_path: &Path) -> bool {
    if plist_path.exists() {
        let mut command = Command::new("launchctl");
        command.arg("unload").arg(plist_path);
        let _ = crate::commands::output(&mut command);
        let _ = fs::remove_file(plist_path);
    }
    !plist_path.exists()
}

/// Ensure the agent matches the desired state.
///
/// The agent is rewritten when it is missing or when the recorded launch
/// description differs (moved binary, different project, proxy-mode change).
pub fn sync_autostart(enabled: bool, config_dir: &Path, info: &LaunchInfo) -> bool {
    sync_autostart_at(enabled, &launch_agent_path(), config_dir, info)
}

/// Sync an explicit LaunchAgent path.
pub fn sync_autostart_at(
    enabled: bool,
    plist_path: &Path,
    config_dir: &Path,
    info: &LaunchInfo,
) -> bool {
    if !enabled {
        return disable_autostart_at(plist_path);
    }
    let stored = read_stored_launch_info(config_dir);
    let current = info_record(info);
    let stored_matches = stored
        .as_ref()
        .is_some_and(|stored| info_record(stored) == current);
    if plist_path.is_file() && stored_matches {
        return true;
    }
    if !enable_autostart_at(plist_path, info) {
        return false;
    }
    write_stored_launch_info(config_dir, info);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_agent_has_python_arguments_and_paths() {
        let info = LaunchInfo::packaged("/Applications/Fleasion.app/Contents/MacOS/Fleasion");
        assert_eq!(
            info.program_arguments(),
            vec![
                "/Applications/Fleasion.app/Contents/MacOS/Fleasion".to_owned(),
                "--no-dashboard".to_owned()
            ]
        );
        assert_eq!(
            info.working_directory(),
            PathBuf::from("/Applications/Fleasion.app/Contents/MacOS")
        );
        assert!(info.environment().is_empty());
        assert_eq!(info.mode.as_str(), "exe");

        let payload = launch_agent_payload(&info);
        let text = render_plist(&payload);
        assert!(text.starts_with("<?xml version=\"1.0\""));
        assert!(text.contains("<key>Label</key>"));
        assert!(text.contains("<string>com.fleasion.autostart</string>"));
        assert!(text.contains("<key>RunAtLoad</key>"));
        assert!(text.contains("<true/>"));
        assert!(!text.contains("EnvironmentVariables"));
        assert!(text.contains("Fleasion.autostart.out.log"));
    }

    #[test]
    fn python_agent_sets_pythonpath_and_project_cwd() {
        let info = LaunchInfo::python("/usr/bin/python3", "/Users/me/Fleasion");
        assert_eq!(
            info.program_arguments(),
            vec![
                "/usr/bin/python3".to_owned(),
                "-m".to_owned(),
                "fleasion".to_owned(),
                "--no-dashboard".to_owned()
            ]
        );
        assert_eq!(
            info.working_directory(),
            PathBuf::from("/Users/me/Fleasion")
        );
        assert_eq!(
            info.environment(),
            vec![("PYTHONPATH".to_owned(), "/Users/me/Fleasion/src".to_owned())]
        );
        let text = render_plist(&launch_agent_payload(&info));
        assert!(text.contains("<key>EnvironmentVariables</key>"));
        assert!(text.contains("<key>PYTHONPATH</key>"));
    }

    #[test]
    fn plist_values_are_escaped() {
        let value = PlistValue::Dict(vec![(
            "A&B".to_owned(),
            PlistValue::String("<x>".to_owned()),
        )]);
        let text = render_plist(&value);
        assert!(text.contains("<key>A&amp;B</key>"));
        assert!(text.contains("<string>&lt;x&gt;</string>"));
    }

    #[test]
    fn sync_installs_updates_and_removes_the_agent() {
        let dir = tempfile::tempdir().expect("temp");
        let plist = dir.path().join("LaunchAgents").join("agent.plist");
        let config = dir.path().join("config");
        let info = LaunchInfo::packaged("/old/Fleasion");

        assert!(sync_autostart_at(true, &plist, &config, &info));
        assert!(autostart_status_at(&plist));
        let first = fs::read_to_string(&plist).expect("plist");
        assert!(first.contains("/old/Fleasion"));

        assert!(sync_autostart_at(true, &plist, &config, &info));
        assert_eq!(fs::read_to_string(&plist).expect("idempotent"), first);

        let moved = LaunchInfo::packaged("/new/Fleasion");
        assert!(sync_autostart_at(true, &plist, &config, &moved));
        let second = fs::read_to_string(&plist).expect("updated plist");
        assert!(second.contains("/new/Fleasion"));
        assert_eq!(
            read_stored_launch_info(&config),
            Some(LaunchInfo::packaged("/new/Fleasion"))
        );

        assert!(sync_autostart_at(false, &plist, &config, &moved));
        assert!(!plist.exists());
        assert!(!autostart_status_at(&plist));
    }

    #[test]
    fn stored_records_missing_or_stale_force_a_rewrite() {
        let dir = tempfile::tempdir().expect("temp");
        let config = dir.path().join("config");
        fs::create_dir_all(&config).expect("config");
        fs::write(
            config.join(AUTOSTART_INFO_FILE),
            r#"{"mode":"exe","path":"/x","_fmt":1}"#,
        )
        .expect("stale record");
        assert!(read_stored_launch_info(&config).is_none());
        assert!(read_stored_launch_info(&dir.path().join("missing")).is_none());
        fs::write(
            config.join(AUTOSTART_INFO_FILE),
            r#"{"mode":"exe","path":"/x"}"#,
        )
        .expect("invalid record");
        assert!(read_stored_launch_info(&config).is_none());
    }

    #[test]
    fn launch_info_round_trips_through_the_record() {
        let dir = tempfile::tempdir().expect("temp");
        let config = dir.path().join("config");
        let mut info = LaunchInfo::python("/usr/bin/python3", "/src/Fleasion");
        info.log = Some(PathBuf::from("/src/Fleasion/log.txt"));
        info.proxy_mode = Some("env".to_owned());
        write_stored_launch_info(&config, &info);
        assert_eq!(read_stored_launch_info(&config), Some(info));
    }
}
