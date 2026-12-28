//! Cross-platform filesystem metadata and path helpers.
//! Unix keeps original inode / uid / gid / timestamps; Windows uses portable equivalents.

use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

#[cfg(unix)]
pub(crate) fn meta_mtime(md: &fs::Metadata) -> i64 { md.mtime() }
#[cfg(unix)]
pub(crate) fn meta_atime(md: &fs::Metadata) -> i64 { md.atime() }
#[cfg(unix)]
pub(crate) fn meta_ctime(md: &fs::Metadata) -> i64 { md.ctime() }
#[cfg(unix)]
pub(crate) fn meta_mode(md: &fs::Metadata) -> u32 { md.mode() }
#[cfg(unix)]
pub(crate) fn meta_uid(md: &fs::Metadata) -> u32 { md.uid() }
#[cfg(unix)]
pub(crate) fn meta_gid(md: &fs::Metadata) -> u32 { md.gid() }
#[cfg(unix)]
pub(crate) fn meta_ino(md: &fs::Metadata) -> u64 { md.ino() }
#[cfg(unix)]
pub(crate) fn meta_nlink(md: &fs::Metadata) -> u64 { md.nlink() }
#[cfg(unix)]
pub(crate) fn path_display(p: &Path) -> String { p.to_string_lossy().into_owned() }

#[cfg(windows)]
fn modified_secs(md: &fs::Metadata) -> i64 {
    md.modified().ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(windows)]
pub(crate) fn meta_mtime(md: &fs::Metadata) -> i64 { modified_secs(md) }
#[cfg(windows)]
pub(crate) fn meta_atime(md: &fs::Metadata) -> i64 { md.accessed().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0) }
#[cfg(windows)]
pub(crate) fn meta_ctime(md: &fs::Metadata) -> i64 { modified_secs(md) }
#[cfg(windows)]
pub(crate) fn meta_mode(md: &fs::Metadata) -> u32 {
    if md.permissions().readonly() { 0o444 } else if md.is_dir() { 0o777 } else { 0o666 }
}
#[cfg(windows)]
pub(crate) fn meta_uid(_md: &fs::Metadata) -> u32 { 0 }
#[cfg(windows)]
pub(crate) fn meta_gid(_md: &fs::Metadata) -> u32 { 0 }
#[cfg(windows)]
pub(crate) fn meta_ino(_md: &fs::Metadata) -> u64 { 0 }
#[cfg(windows)]
pub(crate) fn meta_nlink(_md: &fs::Metadata) -> u64 { 1 }

/// Canonicalize strips the `\\?\` verbatim prefix on Windows and normalizes separators
/// to `/` so the browser's path-prefix comparisons work on every platform.
#[cfg(windows)]
pub(crate) fn path_display(p: &Path) -> String {
    let s = p.to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    s.replace('\\', "/")
}
