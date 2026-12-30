//! `surgechain install`: put this binary where the shell and launchd find it.
//!
//! Two field annoyances, one command. The first is `zsh: command not found:
//! surgechain` when the binary lives in `~/bin` and `~/bin` is not on `PATH`;
//! the second is a LaunchAgent that still points at the copy from the previous
//! run. `install` copies itself to the directory the plist already uses (or a
//! writable directory that is already on `PATH`, or `~/bin`), adds a marked
//! `PATH` line to the shell's rc file when it has to, repoints the agent at the
//! installed copy and lets `service::ensure` bring the shim up.
//!
//! It is idempotent: running it twice writes nothing the second time, and it
//! never deletes anything except its own write probe.

use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::InstallArgs;
use crate::service;
use crate::state;
use crate::util::fs as ufs;
use crate::{log, Error, Result, VERSION};

/// Where the shell should look. `None` when `$SHELL` is not zsh/bash.
fn shell_rc() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let shell = std::env::var("SHELL").unwrap_or_default();
    let name = if shell.ends_with("zsh") {
        ".zshrc"
    } else if shell.ends_with("bash") {
        // macOS login shells read .bash_profile; interactive non-login .bashrc.
        ".bash_profile"
    } else {
        return None;
    };
    Some(home.join(name))
}

fn on_path_in(entries: &[PathBuf], dir: &Path) -> bool {
    let want = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    entries.iter().any(|d| {
        let d = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
        d == want
    })
}

/// Is `dir` already on the `PATH` of the shell that started us?
pub fn on_path(dir: &Path) -> bool {
    match std::env::var_os("PATH") {
        Some(v) => on_path_in(&std::env::split_paths(&v).collect::<Vec<_>>(), dir),
        None => false,
    }
}

fn is_symlink(p: &Path) -> bool {
    fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// A regular file the shell could exec (unix: any execute bit set).
fn is_executable_file(p: &Path) -> bool {
    let Ok(m) = fs::metadata(p) else {
        return false;
    };
    if !m.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// The first executable `surgechain` the shell would run, scanning `entries`
/// in order. This is the copy that wins when the user types plain
/// `surgechain` — which may NOT be the one `install` just wrote (field report
/// 2026-12-28: an older `~/bin` copy shadowed the fresh `~/.local/bin`
/// install, so every "fixed" command still ran the old code).
pub fn first_on_path_in(entries: &[PathBuf]) -> Option<PathBuf> {
    for d in entries {
        let cand = d.join("surgechain");
        if is_executable_file(&cand) {
            return Some(fs::canonicalize(&cand).unwrap_or(cand));
        }
    }
    None
}

/// [`first_on_path_in`] over the `PATH` of the shell that started us.
pub fn first_on_path() -> Option<PathBuf> {
    let v = std::env::var_os("PATH")?;
    first_on_path_in(&std::env::split_paths(&v).collect::<Vec<_>>())
}

fn writable_dir(dir: &Path) -> bool {
    let probe = dir.join(".surgechain-write-probe");
    match fs::write(&probe, b"x") {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// Choose the destination directory.
///
/// 1. `--dir`, verbatim.
/// 2. The directory the LaunchAgent already runs (do not churn the install).
/// 3. A writable directory that is already on `PATH` (`/usr/local/bin`,
///    `/opt/homebrew/bin`, `~/.local/bin`) - no dotfile edit needed.
/// 4. `~/bin`, plus a `PATH` line.
pub fn pick_dir(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(d) = explicit {
        return Ok(state::expand_tilde(d));
    }
    if let Ok(plist) = service::plist_path() {
        if let Ok(text) = fs::read_to_string(&plist) {
            if let Some(prog) = crate::deploy::parse(&text).program {
                let p = PathBuf::from(prog);
                if p.file_name().and_then(|s| s.to_str()) == Some("surgechain") {
                    if let Some(parent) = p.parent() {
                        if writable_dir(parent) {
                            return Ok(parent.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    let mut candidates = vec![PathBuf::from("/usr/local/bin")];
    if let Some(h) = home() {
        candidates.push(h.join(".local/bin"));
    }
    for c in candidates {
        if on_path(&c) && writable_dir(&c) {
            return Ok(c);
        }
    }
    let h = home().ok_or_else(|| Error::context("HOME is not set"))?;
    Ok(h.join("bin"))
}

/// Result of editing a shell rc file.
#[derive(Debug, PartialEq, Eq)]
pub enum PathEdit {
    /// The block was appended; `backup` is set when the file already existed.
    Added { backup: Option<PathBuf> },
    /// The directory is already on `PATH` in that file.
    Already,
}

/// Append the marked `PATH` block to `rc`.
pub fn append_path_block(rc: &Path, dir: &Path, stamp: &str) -> Result<PathEdit> {
    let contents = if rc.exists() {
        fs::read_to_string(rc)
            .map_err(|e| Error::with_source(format!("reading {}", rc.display()), e))?
    } else {
        String::new()
    };
    let dir_str = dir.to_string_lossy().to_string();
    let short = dir
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let already = contents.lines().any(|line| {
        line.contains("PATH")
            && (line.contains(&dir_str)
                || (!short.is_empty() && line.contains(&format!("$HOME/{short}"))))
    });
    if already {
        return Ok(PathEdit::Already);
    }

    let mode = ufs::mode_of(rc).unwrap_or(0o644);
    let backup = if rc.exists() {
        Some(ufs::backup_with_stamp(rc, stamp, mode)?)
    } else {
        None
    };
    let mut text = contents;
    if !text.is_empty() {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push('\n');
    }
    text.push_str("# >>> surgechain >>>\n");
    text.push_str(&format!("export PATH=\"{dir_str}:$PATH\"\n"));
    text.push_str("# <<< surgechain <<<\n");
    ufs::write_atomic(rc, text.as_bytes(), mode)?;
    Ok(PathEdit::Added { backup })
}

/// The `install` command.
pub fn run(a: &InstallArgs) -> Result<i32> {
    let state_dir = state::expand_tilde(&a.state_dir);
    let me = std::env::current_exe()
        .map_err(|e| Error::with_source("locating the current binary", e))?;
    let me = fs::canonicalize(&me).unwrap_or(me);
    log::step(format!("install: {} ({VERSION})", me.display()));

    let mut dir = pick_dir(a.dir.as_deref())?;

    // The copy the shell actually runs is the FIRST `surgechain` on PATH,
    // which may sit in a directory that sorts before `dir`. Installing into
    // `dir` would leave plain `surgechain` running that stale copy — the
    // 2026-12-28 field report ("still the same old issue" with the fixes
    // built but never executed). When we can write the winning directory,
    // install THERE (atomic overwrite of the old copy) so the shell picks up
    // this build with no manual step; an explicit --dir is always respected.
    let winner = first_on_path();
    let mut shadow: Option<PathBuf> = None;
    if let Some(w) = &winner {
        let dest0 = dir.join("surgechain");
        let shadows = match (fs::canonicalize(w), fs::canonicalize(&dest0)) {
            (Ok(a), Ok(b)) => a != b,
            _ => true,
        };
        if shadows {
            let wdir = w.parent().unwrap_or(Path::new(".")).to_path_buf();
            if a.dir.is_none() && writable_dir(&wdir) && !is_symlink(w) {
                log::info(format!(
                    "  plain `surgechain` currently runs {} (earlier on PATH); \
                     installing there so the shell picks up this build",
                    w.display()
                ));
                dir = wdir;
            } else {
                shadow = Some(w.clone());
            }
        }
    }

    let dest = dir.join("surgechain");
    let already = fs::canonicalize(&dest).map(|p| p == me).unwrap_or(false);
    let on_path = on_path(&dir);
    let rc = shell_rc();
    let has_state = state::state_path(&state_dir).exists();

    if a.dry_run {
        log::info(format!(
            "  would copy {} -> {}",
            me.display(),
            dest.display()
        ));
        if let Some(w) = &shadow {
            log::warn(format!(
                "  plain `surgechain` would still run {} (earlier on PATH, not writable here)",
                w.display()
            ));
        }
        if on_path {
            log::info(format!("  {} is on PATH", dir.display()));
        } else if let Some(rc) = &rc {
            log::info(format!(
                "  would add {} to PATH in {}",
                dir.display(),
                rc.display()
            ));
        } else {
            log::info(format!("  {} is not on PATH", dir.display()));
        }
        if has_state && !a.no_service {
            log::info(format!(
                "  would point the LaunchAgent at {} and make sure the shim runs",
                dest.display()
            ));
        }
        log::info("  dry run: nothing was written");
        return Ok(0);
    }

    fs::create_dir_all(&dir)
        .map_err(|e| Error::with_source(format!("creating {}", dir.display()), e))?;
    if already {
        log::ok(format!("  already installed at {}", dest.display()));
    } else {
        crate::deploy::install_binary(&me, &dest)?;
        log::ok(format!("  copied to {} (0755)", dest.display()));
    }

    if on_path {
        log::ok(format!("  {} is already on PATH", dir.display()));
    } else if a.no_path {
        log::info(format!(
            "  · {} is not on PATH; add:  export PATH=\"{}:$PATH\"",
            dir.display(),
            dir.display()
        ));
    } else if let Some(rc) = &rc {
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
        match append_path_block(rc, &dir, &stamp)? {
            PathEdit::Added { backup } => {
                log::ok(format!(
                    "  PATH: added {} to {}",
                    dir.display(),
                    rc.display()
                ));
                if let Some(bak) = backup {
                    log::info(format!("  backup: {}", bak.display()));
                }
            }
            PathEdit::Already => log::ok(format!(
                "  PATH: {} is already in {}",
                dir.display(),
                rc.display()
            )),
        }
        log::info(format!("  use it in this shell:  source {}", rc.display()));
    } else {
        log::warn(format!(
            "  {} is not on PATH and $SHELL is not zsh/bash; add it yourself",
            dir.display()
        ));
    }

    if a.no_service {
        log::info("  · LaunchAgent untouched (--no-service)");
    } else if !has_state {
        log::info(
            "  · no state.json yet: `surgechain setup …` registers a device and installs the agent",
        );
    } else {
        let current = fs::read_to_string(service::plist_path()?)
            .ok()
            .and_then(|t| crate::deploy::parse(&t).program);
        let same = current
            .as_deref()
            .map(|p| fs::canonicalize(p).map(|x| x == dest).unwrap_or(false))
            .unwrap_or(false);
        if !same {
            // Repoint + bootstrap: launchd execs the new path.
            service::point_at(&dest, &state_dir)?;
            log::ok(format!("  LaunchAgent now runs {}", dest.display()));
        } else if !already {
            // Same path, new bytes: the running process still has the old
            // image mapped, so it must be restarted to exec the copy.
            service::restart_if_installed(&state_dir)?;
        }
        service::ensure(&state_dir)?;
    }

    if let Some(w) = &shadow {
        log::warn(format!(
            "  an older `surgechain` at {} is earlier on PATH and cannot be replaced here;",
            w.display()
        ));
        log::warn("  plain `surgechain` will KEEP running it. Remove it, or put this dir first:");
        log::info(format!(
            "    rm {}        # or:  export PATH=\"{}:$PATH\"",
            w.display(),
            dir.display()
        ));
    }

    let will_be_on_path = on_path || (rc.is_some() && !a.no_path);
    if !on_path && will_be_on_path && shadow.is_none() {
        log::info("");
        log::info("  open a new terminal (or source the file above), then:");
    }
    let next = if has_state {
        "verify".to_string()
    } else {
        "setup --location 'UK' --isp bt --mullvad-location 'Norway/Oslo' --conf <profile>"
            .to_string()
    };
    if will_be_on_path && shadow.is_none() {
        log::info(format!("  next:  surgechain {next}"));
    } else {
        log::info(format!("  next:  {} {next}", dest.display()));
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_membership_is_canonical() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("bin");
        fs::create_dir_all(&dir).unwrap();
        let entries = vec![PathBuf::from("/usr/bin"), dir.clone()];
        assert!(on_path_in(&entries, &dir));
        assert!(!on_path_in(&entries, &tmp.path().join("nope")));
    }

    #[cfg(unix)]
    fn exe_file(dir: &Path, bytes: &[u8]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(dir).unwrap();
        let p = dir.join("surgechain");
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    #[cfg(unix)]
    fn first_on_path_picks_the_earliest_executable_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path().join("empty");
        fs::create_dir_all(&empty).unwrap();
        let old = tmp.path().join("old");
        let new = tmp.path().join("new");
        let old_p = exe_file(&old, b"old build");
        exe_file(&new, b"new build");
        // `old` sorts first: it is what plain `surgechain` runs. The winner
        // is canonicalized (symlinks resolved), so compare canonical paths:
        // on macOS the tempdir lives under /var/folders, a symlink to
        // /private/var/folders (field report 2026-12-30: left=/private/var…,
        // right=/var… failed only on macOS).
        let canon = |p: PathBuf| fs::canonicalize(&p).unwrap_or(p);
        let entries = vec![empty.clone(), old.clone(), new.clone()];
        assert_eq!(first_on_path_in(&entries), Some(canon(old_p)));
        // Without the earlier dir, the later copy wins.
        assert_eq!(
            first_on_path_in(&[empty, new.clone()]),
            Some(canon(new.join("surgechain")))
        );
        assert_eq!(first_on_path_in(&[]), None);
    }

    #[test]
    #[cfg(unix)]
    fn a_non_executable_file_is_not_a_winner() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("bin");
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("surgechain");
        fs::write(&p, b"not executable").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(first_on_path_in(&[dir]), None);
    }

    #[test]
    fn the_path_block_is_written_once_and_backed_up() {
        let tmp = tempfile::tempdir().unwrap();
        let rc = tmp.path().join(".zshrc");
        fs::write(&rc, "export EDITOR=vim\n").unwrap();
        let dir = tmp.path().join("bin");

        let edit = append_path_block(&rc, &dir, "20261224-120000").unwrap();
        let PathEdit::Added { backup } = edit else {
            panic!("expected the block to be added, got {edit:?}");
        };
        let backup = backup.expect("first run backs an existing file up");
        assert!(backup.exists());
        let text = fs::read_to_string(&rc).unwrap();
        assert!(text.starts_with("export EDITOR=vim\n"), "{text}");
        assert_eq!(text.matches("# >>> surgechain >>>").count(), 1);
        assert!(text.contains(&format!("export PATH=\"{}:$PATH\"", dir.display())));

        // Second run: no new block, no new backup.
        assert_eq!(
            append_path_block(&rc, &dir, "20261224-120001").unwrap(),
            PathEdit::Already
        );
        assert_eq!(
            fs::read_to_string(&rc)
                .unwrap()
                .matches("# >>> surgechain >>>")
                .count(),
            1
        );
    }

    #[test]
    fn a_hand_written_home_bin_line_counts_as_present() {
        let tmp = tempfile::tempdir().unwrap();
        let rc = tmp.path().join(".zshrc");
        fs::write(&rc, "export PATH=\"$HOME/bin:$PATH\"\n").unwrap();
        let dir = tmp.path().join("bin");
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            append_path_block(&rc, &dir, "s").unwrap(),
            PathEdit::Already
        );
    }

    #[test]
    fn a_missing_rc_is_created_not_backed_up() {
        let tmp = tempfile::tempdir().unwrap();
        let rc = tmp.path().join(".zshrc");
        let dir = tmp.path().join("bin");
        let edit = append_path_block(&rc, &dir, "s").unwrap();
        assert_eq!(edit, PathEdit::Added { backup: None });
        assert!(fs::read_to_string(&rc)
            .unwrap()
            .contains(">>> surgechain >>>"));
    }
}
