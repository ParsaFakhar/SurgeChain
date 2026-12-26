//! Filesystem helpers that the rest of the program relies on for safety.
//!
//! Two invariants matter:
//!   1. A file that can contain a secret is created with mode 0600 *at creation
//!      time* — never written world-readable and chmod-ed afterwards.
//!   2. Updates are atomic: write a sibling temp file, fsync it, rename over the
//!      target, fsync the directory. A crash leaves either the old or the new
//!      file, never a truncated one.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::{Error, Result};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// 0600 — owner read/write only.
pub const MODE_SECRET: u32 = 0o600;
/// 0644 — normal profile file.
pub const MODE_PUBLIC: u32 = 0o644;

/// Create `path` (and parents) and force it to mode 0700.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o700);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

/// Create the parent directory of `path`, if any, with default permissions.
pub fn ensure_parent(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

/// Atomically replace `path` with `contents`, creating it with `mode`.
pub fn write_atomic(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    ensure_parent(path)
        .map_err(|e| Error::with_source(format!("creating {}", path.display()), e))?;
    let tmp = temp_sibling(path);

    let result = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(mode);
        let mut file = opts
            .open(&tmp)
            .map_err(|e| Error::with_source(format!("creating {}", tmp.display()), e))?;
        file.write_all(contents)
            .map_err(|e| Error::with_source(format!("writing {}", tmp.display()), e))?;
        file.sync_all()
            .map_err(|e| Error::with_source(format!("syncing {}", tmp.display()), e))?;
        #[cfg(unix)]
        {
            // `mode` is masked by the umask; clamp the bits back afterwards so a
            // 0644 file requested while umask is 022 keeps 0644 and a 0600 file is
            // never widened.
            let _ = file.set_permissions(fs::Permissions::from_mode(mode));
        }
        drop(file);

        fs::rename(&tmp, path)
            .map_err(|e| Error::with_source(format!("replacing {}", path.display()), e))?;
        sync_dir(path);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn temp_sibling(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    path.with_file_name(format!(".{name}.tmp-{pid}-{nanos}"))
}

/// fsync a directory so a rename survives a crash. Best effort.
fn sync_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
}

/// Read a text file, refusing anything implausibly large (a corrupted state file
/// or a device node should not be able to exhaust memory).
pub fn read_text(path: &Path, max_bytes: u64) -> Result<String> {
    let meta = fs::metadata(path)
        .map_err(|e| Error::with_source(format!("reading {}", path.display()), e))?;
    if meta.len() > max_bytes {
        return Err(Error::user(format!(
            "{} is {} bytes, refusing to read more than {}",
            path.display(),
            meta.len(),
            max_bytes
        )));
    }
    let mut file = File::open(path)
        .map_err(|e| Error::with_source(format!("opening {}", path.display()), e))?;
    let mut buf = String::new();
    file.read_to_string(&mut buf)
        .map_err(|e| Error::with_source(format!("reading {}", path.display()), e))?;
    Ok(buf)
}

/// Copy `path` to `path.bak-<stamp>[-N]`, creating the backup with `mode`.
/// Returns the backup path.
pub fn backup_with_stamp(path: &Path, stamp: &str, mode: u32) -> Result<PathBuf> {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut candidate = path.with_file_name(format!("{name}.bak-{stamp}"));
    let mut n = 1;
    while candidate.exists() {
        n += 1;
        candidate = path.with_file_name(format!("{name}.bak-{stamp}-{n}"));
    }
    let contents =
        fs::read(path).map_err(|e| Error::with_source(format!("reading {}", path.display()), e))?;
    write_atomic(&candidate, &contents, mode)?;
    Ok(candidate)
}

/// A best-effort umask-independent permission check used by `state` and tests.
pub fn mode_of(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        fs::metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_sets_mode_and_content() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("secret.txt");
        write_atomic(&p, b"hello", MODE_SECRET).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"hello");
        assert_eq!(mode_of(&p), Some(0o600));
    }

    #[test]
    fn replacing_a_wider_file_narrows_the_mode() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("secret.txt");
        fs::write(&p, b"old").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        write_atomic(&p, b"new", MODE_SECRET).unwrap();
        assert_eq!(mode_of(&p), Some(0o600));
        assert_eq!(fs::read(&p).unwrap(), b"new");
    }

    #[test]
    fn no_temp_files_are_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("state.json");
        write_atomic(&p, b"{}", MODE_SECRET).unwrap();
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "temp file leaked: {leftovers:?}");
    }

    #[test]
    fn read_text_refuses_huge_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big");
        fs::write(&p, vec![b'x'; 4096]).unwrap();
        assert!(read_text(&p, 1024).is_err());
        assert!(read_text(&p, 8192).is_ok());
    }

    #[test]
    fn backups_never_overwrite_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("Test.conf");
        fs::write(&p, b"one").unwrap();
        let a = backup_with_stamp(&p, "20260101-000000", MODE_PUBLIC).unwrap();
        let b = backup_with_stamp(&p, "20260101-000000", MODE_PUBLIC).unwrap();
        assert_ne!(a, b);
        assert_eq!(fs::read(&a).unwrap(), b"one");
    }
}
