//! `GlobalBasicSettings_13.xml` framerate-cap management.
//!
//! Ports `modifications/global_settings_manager.py`. Roblox rewrites this file
//! every time an in-game setting changes, so Fleasion never copies a whole
//! stashed file back: it only restores the `FramerateCap` value it wrote, and
//! only while that value is still the one it wrote. A cap the user changed in
//! Roblox afterwards is kept.
//!
//! Writing keeps every other byte of the document intact (including comments,
//! indentation and unrelated settings) by splicing the new value into the
//! existing element instead of re-serialising the tree. The element is only
//! touched when it sits at Python's exact path:
//! `./Item[@class='UserGameSettings']/Properties/int[@name='FramerateCap']`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::modifications::resource_stash_dir;

/// File name Roblox stores its global settings in.
pub const GLOBAL_SETTINGS_FILENAME: &str = "GlobalBasicSettings_13.xml";
/// Roblox's explicit default framerate cap.
pub const DEFAULT_FRAMERATE_CAP: i64 = 60;
/// Suffix of the sidecar recording the value Fleasion actually wrote.
pub const WRITTEN_CAP_SUFFIX: &str = ".fleasion-cap";

const USER_GAME_SETTINGS_CLASS: &str = "UserGameSettings";
const FRAMERATE_ELEMENT_NAME: &str = "FramerateCap";

/// Location of Python's managed settings stash for a user Roblox data dir.
///
/// macOS stashes by the parent directory name (`Library`); every other
/// platform uses the per-install resource stash key so two Flatpaks cannot
/// collide.
#[must_use]
pub fn settings_stash_path(stash_dir: &Path, roblox_dir: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        macos_settings_stash_path(stash_dir, roblox_dir)
    }
    #[cfg(not(target_os = "macos"))]
    {
        linux_settings_stash_path(stash_dir, roblox_dir)
    }
}

/// The macOS stash layout (`<stash>/<parent name>/GlobalBasicSettings_13.xml`).
#[must_use]
pub fn macos_settings_stash_path(stash_dir: &Path, roblox_dir: &Path) -> PathBuf {
    let parent = roblox_dir
        .parent()
        .and_then(Path::file_name)
        .map_or_else(|| roblox_dir.to_path_buf(), PathBuf::from);
    stash_dir.join(parent).join(GLOBAL_SETTINGS_FILENAME)
}

/// The per-install stash layout used outside macOS.
#[must_use]
pub fn linux_settings_stash_path(stash_dir: &Path, roblox_dir: &Path) -> PathBuf {
    resource_stash_dir(stash_dir, roblox_dir).join(GLOBAL_SETTINGS_FILENAME)
}

/// Path of the sidecar that records the managed value.
#[must_use]
pub fn written_cap_path(stash: &Path) -> PathBuf {
    let name = stash
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| GLOBAL_SETTINGS_FILENAME.to_owned());
    stash.with_file_name(format!("{name}{WRITTEN_CAP_SUFFIX}"))
}

/// Count-aware `N Roblox dirs` label, matching `utils.plural.format_count`.
fn format_count(count: usize, singular: &str) -> String {
    let noun = if count == 1 {
        singular.to_owned()
    } else if singular.ends_with('y')
        && singular.len() > 1
        && !matches!(
            singular[singular.len() - 2..].to_ascii_lowercase().as_str(),
            "a" | "e" | "i" | "o" | "u"
        )
    {
        format!("{}ies", &singular[..singular.len() - 1])
    } else {
        format!("{singular}s")
    };
    format!("{count} {noun}")
}

// ---------------------------------------------------------------------------
// Read-only helpers
// ---------------------------------------------------------------------------

fn is_read_only(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o200 == 0
    }
    #[cfg(not(unix))]
    {
        metadata.permissions().readonly()
    }
}

fn remove_read_only(path: &Path) {
    if !path.exists() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            let mode = metadata.permissions().mode();
            if mode & 0o200 == 0 {
                let mut permissions = metadata.permissions();
                permissions.set_mode(mode | 0o200);
                let _ = fs::set_permissions(path, permissions);
            }
        }
    }
    #[cfg(not(unix))]
    {
        if let Ok(metadata) = fs::metadata(path) {
            let mut permissions = metadata.permissions();
            if permissions.readonly() {
                permissions.set_readonly(false);
                let _ = fs::set_permissions(path, permissions);
            }
        }
    }
}

fn set_read_only(path: &Path, read_only: bool) {
    if !path.exists() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            let mode = if read_only {
                0o444
            } else {
                metadata.permissions().mode() | 0o200
            };
            let mut permissions = metadata.permissions();
            permissions.set_mode(mode);
            let _ = fs::set_permissions(path, permissions);
        }
    }
    #[cfg(not(unix))]
    {
        if let Ok(metadata) = fs::metadata(path) {
            let mut permissions = metadata.permissions();
            permissions.set_readonly(read_only);
            let _ = fs::set_permissions(path, permissions);
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal XML element locator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Tag {
    name: String,
    attributes: Vec<(String, String)>,
    closing: bool,
    self_closing: bool,
    start: usize,
    end: usize,
}

impl Tag {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

fn find_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > haystack.len() || needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| from + offset)
}

/// Split start/end tags, skipping comments, CDATA, declarations and doctypes.
fn scan_tags(xml: &str) -> Vec<Tag> {
    let bytes = xml.as_bytes();
    let mut tags = Vec::new();
    let mut cursor = 0usize;
    while let Some(offset) = find_from(bytes, b"<", cursor) {
        let start = offset;
        let rest = &xml[start..];
        let (end, skip) = if rest.starts_with("<!--") {
            match rest.find("-->") {
                Some(index) => (start + index + 3, true),
                None => break,
            }
        } else if rest.starts_with("<![CDATA[") {
            match rest.find("]]>") {
                Some(index) => (start + index + 3, true),
                None => break,
            }
        } else if rest.starts_with("<?") {
            match rest.find("?>") {
                Some(index) => (start + index + 2, true),
                None => break,
            }
        } else if rest.starts_with("<!") {
            match rest.find('>') {
                Some(index) => (start + index + 1, true),
                None => break,
            }
        } else {
            let mut index = 1usize;
            let mut quote: Option<char> = None;
            let mut found = None;
            while index < rest.len() {
                let character = rest[index..].chars().next().unwrap_or_default();
                match quote {
                    Some(active) if character == active => quote = None,
                    Some(_) => {}
                    None if character == '"' || character == '\'' => quote = Some(character),
                    None if character == '>' => {
                        found = Some(index);
                        break;
                    }
                    None => {}
                }
                index += character.len_utf8();
            }
            match found {
                Some(index) => (start + index + 1, false),
                None => break,
            }
        };
        cursor = end;
        if skip {
            continue;
        }
        let body = &xml[start + 1..end - 1];
        let trimmed = body.trim();
        let closing = trimmed.starts_with('/');
        let self_closing = trimmed.ends_with('/');
        let name_start = if closing { 1 } else { 0 };
        let name: String = trimmed[name_start..]
            .chars()
            .take_while(|character| {
                character.is_ascii_alphanumeric() || matches!(character, ':' | '_' | '-' | '.')
            })
            .collect();
        if name.is_empty() {
            continue;
        }
        tags.push(Tag {
            name,
            attributes: if closing {
                Vec::new()
            } else {
                parse_attributes(trimmed)
            },
            closing,
            self_closing,
            start,
            end,
        });
    }
    tags
}

fn parse_attributes(body: &str) -> Vec<(String, String)> {
    let mut attributes = Vec::new();
    let mut chars = body.chars().peekable();
    // Skip the tag name.
    while let Some(character) = chars.peek().copied() {
        if character.is_whitespace() {
            break;
        }
        chars.next();
    }
    loop {
        while chars
            .peek()
            .is_some_and(|character| character.is_whitespace())
        {
            chars.next();
        }
        let Some(first) = chars.peek().copied() else {
            break;
        };
        if first == '/' || first == '>' {
            break;
        }
        let mut key = String::new();
        while let Some(character) = chars.peek().copied() {
            if character.is_whitespace() || character == '=' {
                break;
            }
            key.push(character);
            chars.next();
        }
        while chars
            .peek()
            .is_some_and(|character| character.is_whitespace())
        {
            chars.next();
        }
        if chars.peek() != Some(&'=') {
            if key.is_empty() {
                chars.next();
            }
            continue;
        }
        chars.next();
        while chars
            .peek()
            .is_some_and(|character| character.is_whitespace())
        {
            chars.next();
        }
        let Some(quote) = chars
            .peek()
            .copied()
            .filter(|quote| *quote == '"' || *quote == '\'')
        else {
            continue;
        };
        chars.next();
        let mut value = String::new();
        while let Some(character) = chars.next() {
            if character == quote {
                break;
            }
            value.push(character);
        }
        if !key.is_empty() {
            attributes.push((key, value));
        }
    }
    attributes
}

#[derive(Debug, Clone, Copy)]
struct FramerateLocation {
    open_start: usize,
    open_end: usize,
    text_start: usize,
    text_end: usize,
    self_closing: bool,
}

fn find_framerate(xml: &str) -> Option<FramerateLocation> {
    let tags = scan_tags(xml);
    // Stack of (name, class attribute) for open elements.
    let mut stack: Vec<(String, Option<String>)> = Vec::new();
    for (index, tag) in tags.iter().enumerate() {
        if tag.closing {
            if !stack.is_empty() {
                stack.pop();
            }
            continue;
        }
        let on_path = stack.len() == 3
            && stack[0].0 != "Item"
            && stack[1].0 == "Item"
            && stack[1].1.as_deref() == Some(USER_GAME_SETTINGS_CLASS)
            && stack[2].0 == "Properties";
        if on_path && tag.name == "int" && tag.attribute("name") == Some(FRAMERATE_ELEMENT_NAME) {
            if tag.self_closing {
                return Some(FramerateLocation {
                    open_start: tag.start,
                    open_end: tag.end,
                    text_start: tag.end,
                    text_end: tag.end,
                    self_closing: true,
                });
            }
            // Find the matching close tag at this depth.
            let mut depth = 0usize;
            for closer in &tags[index + 1..] {
                if closer.closing {
                    if depth == 0 && closer.name == "int" {
                        return Some(FramerateLocation {
                            open_start: tag.start,
                            open_end: tag.end,
                            text_start: tag.end,
                            text_end: closer.start,
                            self_closing: false,
                        });
                    }
                    depth = depth.saturating_sub(1);
                } else if !closer.self_closing {
                    depth += 1;
                }
            }
            return None;
        }
        if !tag.self_closing {
            stack.push((tag.name.clone(), tag.attribute("class").map(str::to_owned)));
        }
    }
    None
}

fn parse_cap_text(text: &str) -> Option<i64> {
    if text.contains('<') {
        return None;
    }
    text.trim().parse::<i64>().ok()
}

/// Read the `FramerateCap` from one settings file.
pub fn read_framerate_cap_from(path: &Path) -> Result<Option<i64>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let xml = fs::read_to_string(path).map_err(|error| format!("Error reading XML: {error}"))?;
    let Some(location) = find_framerate(&xml) else {
        return Ok(None);
    };
    Ok(parse_cap_text(&xml[location.text_start..location.text_end]))
}

/// Write the `FramerateCap` into one settings file, preserving everything else.
///
/// The read-only attribute is cleared for the write and restored afterwards,
/// as Python does.
pub fn write_framerate_cap_to(path: &Path, framerate: i64) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("XML file not found: {}", path.display()));
    }
    let was_read_only = is_read_only(path);
    if was_read_only {
        remove_read_only(path);
    }

    let result = (|| {
        let xml = fs::read_to_string(path)
            .map_err(|error| format!("Error reading framerate cap: {error}"))?;
        let location = find_framerate(&xml)
            .ok_or_else(|| "FramerateCap element not found in XML".to_owned())?;
        let value = framerate.to_string();
        let updated = if location.self_closing {
            let open = xml[location.open_start..location.open_end].trim_end();
            let bare = open
                .strip_suffix("/>")
                .map(str::trim_end)
                .ok_or_else(|| "FramerateCap element not found in XML".to_owned())?;
            format!(
                "{}{bare}>{value}</int>{}",
                &xml[..location.open_start],
                &xml[location.open_end..]
            )
        } else {
            format!(
                "{}{}{}",
                &xml[..location.text_start],
                value,
                &xml[location.text_end..]
            )
        };
        fs::write(path, updated).map_err(|error| format!("Error writing framerate cap: {error}"))
    })();

    if was_read_only {
        set_read_only(path, true);
    }
    result
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

/// Owns the settings-file locations and the managed-cap stash.
#[derive(Debug, Clone)]
pub struct GlobalSettingsManager {
    stash_dir: PathBuf,
    roblox_dirs: Vec<PathBuf>,
}

impl GlobalSettingsManager {
    /// Discover the current platform's user Roblox data directories.
    #[must_use]
    pub fn new(stash_dir: PathBuf) -> Self {
        Self {
            stash_dir,
            roblox_dirs: find_all_user_roblox_dirs(),
        }
    }

    /// Use explicit Roblox data directories (tests, Linux client selection).
    #[must_use]
    pub fn with_dirs(stash_dir: PathBuf, roblox_dirs: Vec<PathBuf>) -> Self {
        Self {
            stash_dir,
            roblox_dirs,
        }
    }

    /// Re-discover the directories after a platform client change.
    pub fn refresh_roblox_dirs(&mut self) {
        self.roblox_dirs = find_all_user_roblox_dirs();
    }

    /// Directories this manager writes to.
    #[must_use]
    pub fn roblox_dirs(&self) -> &[PathBuf] {
        &self.roblox_dirs
    }

    /// Replace the directory list.
    pub fn set_roblox_dirs(&mut self, roblox_dirs: Vec<PathBuf>) {
        self.roblox_dirs = roblox_dirs;
    }

    /// First persisted cap Roblox has, if any.
    #[must_use]
    pub fn read_framerate_cap(&self) -> Option<i64> {
        self.roblox_dirs.iter().find_map(|roblox_dir| {
            read_framerate_cap_from(&roblox_dir.join(GLOBAL_SETTINGS_FILENAME)).ok()?
        })
    }

    fn stash_for(&self, roblox_dir: &Path) -> PathBuf {
        settings_stash_path(&self.stash_dir, roblox_dir)
    }

    /// Write `FramerateCap` into every directory, stashing originals first.
    ///
    /// `None` or `0` clears the value by restoring stashed originals.
    pub fn write(&self, framerate: Option<i64>) -> Vec<String> {
        let Some(framerate) = framerate.filter(|value| *value != 0) else {
            return self.restore();
        };
        let mut messages = Vec::new();
        for roblox_dir in &self.roblox_dirs {
            let destination = roblox_dir.join(GLOBAL_SETTINGS_FILENAME);
            let stash = self.stash_for(roblox_dir);

            if destination.exists() && !stash.exists() {
                if let Some(parent) = stash.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::copy(&destination, &stash);
                if is_read_only(&destination) {
                    set_read_only(&stash, true);
                }
            }

            if destination.exists() {
                match write_framerate_cap_to(&destination, framerate) {
                    Ok(()) => {
                        if stash.exists() {
                            let written_path = written_cap_path(&stash);
                            if let Err(error) = fs::write(&written_path, framerate.to_string()) {
                                messages.push(format!("Could not record managed cap: {error}"));
                                let _ = fs::remove_file(&written_path);
                            }
                        }
                        messages.push(format!(
                            "Updated FramerateCap to {framerate} in {}",
                            destination
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_else(|| GLOBAL_SETTINGS_FILENAME.to_owned())
                        ));
                    }
                    Err(error) => messages.push(error),
                }
            }
        }
        messages.push(format!(
            "Wrote FramerateCap={framerate} to {}",
            format_count(self.roblox_dirs.len(), "Roblox dir")
        ));
        messages
    }

    /// Set Roblox's explicit 60 FPS default, discarding the managed stash.
    pub fn reset_framerate_cap(&self) -> Vec<String> {
        let mut reset = 0usize;
        let mut messages = Vec::new();
        for roblox_dir in &self.roblox_dirs {
            let destination = roblox_dir.join(GLOBAL_SETTINGS_FILENAME);
            let stash = self.stash_for(roblox_dir);
            if stash.exists() {
                remove_read_only(&stash);
                let _ = fs::remove_file(&stash);
            }
            let _ = fs::remove_file(written_cap_path(&stash));
            if destination.exists() {
                if let Err(error) = write_framerate_cap_to(&destination, DEFAULT_FRAMERATE_CAP) {
                    messages.push(error);
                }
                reset += 1;
            }
        }
        messages.push(format!(
            "Reset FramerateCap={DEFAULT_FRAMERATE_CAP} in {}",
            format_count(reset, "Roblox dir")
        ));
        messages
    }

    /// Put back only the cap Fleasion replaced.
    pub fn restore(&self) -> Vec<String> {
        let mut messages = Vec::new();
        for roblox_dir in &self.roblox_dirs {
            let destination = roblox_dir.join(GLOBAL_SETTINGS_FILENAME);
            let stash = self.stash_for(roblox_dir);
            let written_path = written_cap_path(&stash);
            if !stash.exists() {
                let _ = fs::remove_file(&written_path);
                continue;
            }

            let original = read_framerate_cap_from(&stash).ok().flatten();
            let written = read_int_file(&written_path);
            let current = read_framerate_cap_from(&destination).ok().flatten();
            match (current, original, written) {
                (Some(current), Some(original), Some(written)) if current == written => {
                    if current != original
                        && write_framerate_cap_to(&destination, original).is_err()
                    {
                        // Preserve the stash and ownership marker so a later
                        // restore can retry.
                        continue;
                    }
                }
                (Some(current), Some(original), Some(_)) => {
                    messages.push(format!(
                        "Kept FramerateCap={current} set in Roblox instead of restoring {original}"
                    ));
                }
                (Some(current), _, None) => {
                    messages.push(format!(
                        "Kept FramerateCap={current}; managed value was not recorded"
                    ));
                }
                _ => {}
            }

            remove_read_only(&stash);
            let _ = fs::remove_file(&stash);
            let _ = fs::remove_file(&written_path);
        }
        messages.push("Restored GlobalBasicSettings_13.xml".to_owned());
        messages
    }
}

fn read_int_file(path: &Path) -> Option<i64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Discover the user Roblox data directories for the current platform.
#[must_use]
pub fn find_all_user_roblox_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let roblox = crate::user_home().join("Library").join("Roblox");
        if roblox.exists() {
            return vec![roblox];
        }
        return Vec::new();
    }
    #[cfg(target_os = "windows")]
    {
        let mut found = Vec::new();
        if let Ok(entries) = fs::read_dir("C:/Users") {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let local = path.join("AppData").join("Local").join("Roblox");
                if local.exists() {
                    found.push(local);
                }
            }
        }
        return found;
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        // Linux client roots are discovered by the Linux platform layer; the
        // caller injects them with `set_roblox_dirs`.
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const SAMPLE: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<roblox version=\"4\">\n  <!-- keep me -->\n  <Item class=\"UserGameSettings\">\n    <Properties>\n      <int name=\"FramerateCap\">30</int>\n      <token name=\"Something\">abc</token>\n    </Properties>\n  </Item>\n  <Item class=\"Other\">\n    <Properties><int name=\"FramerateCap\">999</int></Properties>\n  </Item>\n</roblox>\n";

    #[test]
    fn reads_only_the_user_game_settings_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(GLOBAL_SETTINGS_FILENAME);
        fs::write(&path, SAMPLE).unwrap();
        assert_eq!(read_framerate_cap_from(&path).unwrap(), Some(30));
        assert_eq!(
            read_framerate_cap_from(&dir.path().join("missing.xml")).unwrap(),
            None
        );
    }

    #[test]
    fn write_preserves_every_other_byte() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(GLOBAL_SETTINGS_FILENAME);
        fs::write(&path, SAMPLE).unwrap();
        write_framerate_cap_to(&path, 144).unwrap();
        let updated = fs::read_to_string(&path).unwrap();
        assert_eq!(
            updated,
            SAMPLE.replace(
                "<int name=\"FramerateCap\">30</int>",
                "<int name=\"FramerateCap\">144</int>"
            )
        );
        assert_eq!(read_framerate_cap_from(&path).unwrap(), Some(144));
    }

    #[test]
    fn missing_or_malformed_documents_report_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(GLOBAL_SETTINGS_FILENAME);
        fs::write(&path, "<roblox><Item class=\"Other\"/></roblox>").unwrap();
        let error = write_framerate_cap_to(&path, 60).unwrap_err();
        assert!(error.contains("FramerateCap element not found"));

        let missing = dir.path().join("none.xml");
        assert!(write_framerate_cap_to(&missing, 60)
            .unwrap_err()
            .contains("XML file not found"));
        assert_eq!(read_framerate_cap_from(&path).unwrap(), None);
    }

    #[test]
    fn self_closing_element_is_expanded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(GLOBAL_SETTINGS_FILENAME);
        fs::write(
            &path,
            "<roblox><Item class=\"UserGameSettings\"><Properties><int name=\"FramerateCap\" /></Properties></Item></roblox>",
        )
        .unwrap();
        write_framerate_cap_to(&path, 75).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "<roblox><Item class=\"UserGameSettings\"><Properties><int name=\"FramerateCap\">75</int></Properties></Item></roblox>"
        );
    }

    #[test]
    fn read_only_state_is_restored_after_writing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(GLOBAL_SETTINGS_FILENAME);
        fs::write(&path, SAMPLE).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(is_read_only(&path));
        write_framerate_cap_to(&path, 90).unwrap();
        assert!(is_read_only(&path));
        assert_eq!(read_framerate_cap_from(&path).unwrap(), Some(90));
    }

    fn manager_for(dir: &Path) -> GlobalSettingsManager {
        let roblox = dir.join("Library").join("Roblox");
        fs::create_dir_all(&roblox).unwrap();
        GlobalSettingsManager::with_dirs(dir.join("ModOriginals"), vec![roblox])
    }

    #[test]
    fn write_stashes_once_and_restore_puts_the_original_back() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_for(dir.path());
        let roblox_dir = &manager.roblox_dirs()[0];
        let settings = roblox_dir.join(GLOBAL_SETTINGS_FILENAME);
        fs::write(&settings, SAMPLE).unwrap();

        let messages = manager.write(Some(120));
        assert!(messages.last().unwrap().contains("FramerateCap=120"));
        assert_eq!(read_framerate_cap_from(&settings).unwrap(), Some(120));

        let stash = settings_stash_path(&dir.path().join("ModOriginals"), roblox_dir);
        assert!(stash.exists());
        let written_path = written_cap_path(&stash);
        assert_eq!(fs::read_to_string(&written_path).unwrap(), "120");

        manager.write(Some(144));
        assert_eq!(read_framerate_cap_from(&stash).unwrap(), Some(30));
        assert_eq!(fs::read_to_string(&written_path).unwrap(), "144");

        // Roblox saved another setting without changing the cap.
        let current = fs::read_to_string(&settings).unwrap().replace(
            "<token name=\"Something\">abc</token>",
            "<token name=\"Something\">changed</token>",
        );
        fs::write(&settings, current).unwrap();

        manager.restore();
        let restored = fs::read_to_string(&settings).unwrap();
        assert!(restored.contains("<int name=\"FramerateCap\">30</int>"));
        assert!(restored.contains("<token name=\"Something\">changed</token>"));
        assert!(!stash.exists());
        assert!(!written_path.exists());
    }

    #[test]
    fn restore_keeps_a_user_changed_cap() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_for(dir.path());
        let roblox_dir = &manager.roblox_dirs()[0];
        let settings = roblox_dir.join(GLOBAL_SETTINGS_FILENAME);
        fs::write(&settings, SAMPLE).unwrap();
        manager.write(Some(120));

        fs::write(&settings, SAMPLE.replace(">30<", ">240<")).unwrap();
        let messages = manager.restore();
        assert!(messages
            .iter()
            .any(|message| message.contains("Kept FramerateCap=240")));
        assert_eq!(read_framerate_cap_from(&settings).unwrap(), Some(240));
        assert!(!settings_stash_path(&dir.path().join("ModOriginals"), roblox_dir).exists());
    }

    #[test]
    fn reset_discards_the_stash_and_uses_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_for(dir.path());
        let roblox_dir = &manager.roblox_dirs()[0];
        let settings = roblox_dir.join(GLOBAL_SETTINGS_FILENAME);
        fs::write(&settings, SAMPLE).unwrap();
        manager.write(Some(120));
        let stash = settings_stash_path(&dir.path().join("ModOriginals"), roblox_dir);
        assert!(stash.exists());

        let messages = manager.reset_framerate_cap();
        assert_eq!(
            read_framerate_cap_from(&settings).unwrap(),
            Some(DEFAULT_FRAMERATE_CAP)
        );
        assert!(!stash.exists());
        assert!(messages.last().unwrap().contains("Reset FramerateCap=60"));
    }

    #[test]
    fn macos_stash_uses_the_parent_directory_name() {
        let stash = Path::new("/tmp/ModOriginals");
        let roblox = Path::new("/Users/me/Library/Roblox");
        assert_eq!(
            macos_settings_stash_path(stash, roblox),
            stash.join("Library").join(GLOBAL_SETTINGS_FILENAME)
        );
        assert_eq!(
            written_cap_path(Path::new(
                "/tmp/ModOriginals/Library/GlobalBasicSettings_13.xml"
            )),
            Path::new("/tmp/ModOriginals/Library/GlobalBasicSettings_13.xml.fleasion-cap")
        );
    }
}
