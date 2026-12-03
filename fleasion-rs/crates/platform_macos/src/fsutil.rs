//! Small filesystem helpers shared by the Roblox patchers.
//!
//! Every write Fleasion performs on a Roblox file must work while the file is
//! held read-only by the guard, and must put the owner-write bit back exactly
//! as it found it. The macOS-specific `chflags` barriers (`UF_IMMUTABLE`,
//! `UF_APPEND`, `SF_*`) are cleared too, matching
//! `_clear_cacert_write_barriers` in the Python proxy.

use std::fs;
use std::io;
use std::path::Path;

/// Permission bits of an existing path.
pub fn mode_of(path: &Path) -> io::Result<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        Ok(fs::metadata(path)?.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(0o644)
    }
}

/// Apply permission bits to a path.
pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Clear the owner-write bit, keeping every other bit.
pub fn make_read_only(path: &Path) -> io::Result<bool> {
    let mode = mode_of(path)?;
    if mode & 0o200 == 0 {
        return Ok(false);
    }
    set_mode(path, mode & !0o200)?;
    Ok(true)
}

/// Add the owner-write bit, keeping every other bit.
pub fn make_writable(path: &Path) -> io::Result<bool> {
    let mode = mode_of(path)?;
    if mode & 0o200 != 0 {
        return Ok(false);
    }
    set_mode(path, mode | 0o200)?;
    Ok(true)
}

/// Clear macOS immutable/append flags that block rewriting a file.
pub fn clear_write_barriers(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::macos::fs::MetadataExt as _;
        use std::os::unix::ffi::OsStrExt as _;

        let Ok(metadata) = fs::metadata(path) else {
            return;
        };
        let flags = metadata.st_flags();
        let immutable = libc::UF_IMMUTABLE | libc::UF_APPEND | libc::SF_IMMUTABLE | libc::SF_APPEND;
        if flags & immutable == 0 {
            return;
        }
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        // SAFETY: `c_path` is a valid NUL-terminated path to an existing file
        // and `chflags` only touches that file's flags.
        unsafe {
            libc::chflags(c_path.as_ptr(), flags & !immutable);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
    }
}

/// Replace a file's contents, temporarily restoring the owner-write bit when
/// the file was read-only. The previous mode is always put back.
pub fn write_preserving_mode(path: &Path, contents: &[u8]) -> io::Result<()> {
    let previous = mode_of(path).ok();
    clear_write_barriers(path);
    if path.exists() {
        make_writable(path)?;
    }
    let result = fs::write(path, contents);
    if let Some(mode) = previous {
        let _ = set_mode(path, mode);
    }
    result
}

/// Write `contents` next to `path` and rename it into place.
pub fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_file_name(format!(
        ".{}.fleasion-{}.tmp",
        path.file_name().map_or_else(
            || "file".to_owned(),
            |name| name.to_string_lossy().into_owned()
        ),
        std::process::id()
    ));
    fs::write(&temporary, contents)?;
    let result = fs::rename(&temporary, path);
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Read a file as lossy UTF-8, the way Python's `errors='replace'` reads do.
pub fn read_text_lossy(path: &Path) -> io::Result<String> {
    let bytes = fs::read(path)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_round_trip_keeps_other_bits() {
        let dir = tempfile::tempdir().expect("temp");
        let file = dir.path().join("file");
        fs::write(&file, "x").expect("write");
        set_mode(&file, 0o644).expect("mode");

        assert!(make_read_only(&file).expect("read only"));
        assert_eq!(mode_of(&file).expect("mode") & 0o777, 0o444);
        assert!(!make_read_only(&file).expect("already read only"));

        assert!(make_writable(&file).expect("writable"));
        assert_eq!(mode_of(&file).expect("mode") & 0o777, 0o644);
    }

    #[test]
    fn write_preserving_mode_restores_read_only() {
        let dir = tempfile::tempdir().expect("temp");
        let file = dir.path().join("file");
        fs::write(&file, "old").expect("write");
        make_read_only(&file).expect("read only");

        write_preserving_mode(&file, b"new").expect("write");
        assert_eq!(fs::read_to_string(&file).expect("read"), "new");
        assert_eq!(mode_of(&file).expect("mode") & 0o200, 0);
    }

    #[test]
    fn atomic_write_replaces_content() {
        let dir = tempfile::tempdir().expect("temp");
        let file = dir.path().join("nested").join("file");
        write_atomic(&file, b"one").expect("first");
        write_atomic(&file, b"two").expect("second");
        assert_eq!(fs::read_to_string(&file).expect("read"), "two");
    }
}
