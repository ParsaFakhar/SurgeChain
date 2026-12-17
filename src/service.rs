//! macOS LaunchAgent management for the udp2tcp shim.
//!
//! Audit fixes vs Python:
//! * A6: `stop` uses `launchctl bootout` — Python sent `kill TERM` under
//!   `KeepAlive=true`, so launchd immediately restarted the job ("stop"
//!   never stopped anything).
//! * D15: `ProcessType=Background` (Python: Interactive, which claims UI
//!   priority for a background daemon).
//! * `ThrottleInterval=10` caps crash-loop frequency (C5).
//! * The plist runs THIS binary (`current_exe`), not python + script path.
//! * Path strings are XML-escaped (Python interpolated raw).
//! * A failed `bootstrap` is an error, not a warning (Python continued).
//!
//! Everything launchctl-related is "probable" until run on a Mac
//! (HANDOFF/TEST_PLAN.md B1); the argv planner and plist rendering are
//! unit-tested here.

use std::path::{Path, PathBuf};

use crate::util::fs::{write_atomic, MODE_PUBLIC};
use crate::{log, Error, Result, PLIST_LABEL};

pub fn plist_path() -> Result<PathBuf> {
    let home = std::env::var("HOME").map_err(|_| Error::context("HOME is not set"))?;
    Ok(Path::new(&home)
        .join("Library/LaunchAgents")
        .join(format!("{PLIST_LABEL}.plist")))
}

fn uid() -> Result<u32> {
    let out = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map_err(|e| Error::with_source("running `id -u`", e))?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|_| Error::context("`id -u` did not return a uid"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn render_plist(exe: &str, state_dir: &str, log_path: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>bridge</string>
    <string>--state-dir</string>
    <string>{state_dir}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>{log_path}</string>
  <key>StandardErrorPath</key><string>{log_path}</string>
</dict>
</plist>
"#,
        label = PLIST_LABEL,
        exe = xml_escape(exe),
        state_dir = xml_escape(state_dir),
        log_path = xml_escape(log_path),
    )
}

/// Pure argv planner — the A6 fix is visible (and unit-tested) here:
/// stop/uninstall use `bootout`, never `kill TERM`.
fn argv_for(action: &str, uid: u32, plist: &Path) -> Result<Vec<String>> {
    let target = format!("gui/{uid}/{PLIST_LABEL}");
    let domain = format!("gui/{uid}");
    let p = plist.to_string_lossy().into_owned();
    Ok(match action {
        "install" => vec!["bootstrap".into(), domain, p],
        "uninstall" | "stop" => vec!["bootout".into(), target],
        "start" => vec!["kickstart".into(), target],
        "restart" => vec!["kickstart".into(), "-k".into(), target],
        "status" => vec!["print".into(), target],
        other => return Err(Error::user(format!("unknown service action: {other}"))),
    })
}

/// launchctl's "service is not loaded" stderr variants (bootout on an
/// already-stopped job is success for our purposes).
fn is_not_loaded(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("no such process") || s.contains("could not find service") || s.contains("not found")
}

fn run_launchctl(args: &[String]) -> Result<(bool, String, String)> {
    let out = std::process::Command::new("launchctl")
        .args(args)
        .output()
        .map_err(|e| Error::with_source("running launchctl (is this macOS?)", e))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn install(uid: u32, plist: &Path, state_dir: &Path) -> Result<()> {
    let exe = std::env::current_exe()
        .map_err(|e| Error::with_source("locating the current binary", e))?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let log_path = state_dir.join("bridge.log");
    let content = render_plist(
        &exe.to_string_lossy(),
        &state_dir.to_string_lossy(),
        &log_path.to_string_lossy(),
    );
    write_atomic(plist, content.as_bytes(), MODE_PUBLIC)?;
    // Unload any previous instance first (ignored: usually "not loaded").
    let _ = run_launchctl(&argv_for("uninstall", uid, plist)?);
    let (ok, _, err) = run_launchctl(&argv_for("install", uid, plist)?)?;
    if !ok {
        return Err(Error::user(format!("launchctl bootstrap: {}", err.trim())));
    }
    log::info(format!(
        "LaunchAgent installed and started: {}",
        plist.display()
    ));
    Ok(())
}

pub fn ctl(action: &str, state_dir: &Path) -> Result<()> {
    if cfg!(not(target_os = "macos")) {
        if action == "install" {
            log::info("  (not macOS — skipping LaunchAgent; run `surgechain bridge` yourself)");
            return Ok(());
        }
        return Err(Error::user(
            "service control is macOS-only; use `surgechain bridge`",
        ));
    }
    let uid = uid()?;
    let plist = plist_path()?;
    match action {
        "install" => install(uid, &plist, state_dir),
        "uninstall" => {
            let _ = run_launchctl(&argv_for("uninstall", uid, &plist)?);
            match std::fs::remove_file(&plist) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(Error::with_source(
                        format!("removing {}", plist.display()),
                        e,
                    ))
                }
            }
            log::info("service removed");
            Ok(())
        }
        "start" => {
            if !plist.exists() {
                return install(uid, &plist, state_dir);
            }
            // bootstrap loads a bootout'd job; if it is already loaded,
            // kickstart pokes it instead.
            let (ok, _, _) = run_launchctl(&argv_for("install", uid, &plist)?)?;
            if ok {
                log::info("started");
                return Ok(());
            }
            let (ok2, _, err2) = run_launchctl(&argv_for("start", uid, &plist)?)?;
            if ok2 {
                log::info("started");
                Ok(())
            } else {
                Err(Error::user(format!(
                    "launchctl start failed: {}",
                    err2.trim()
                )))
            }
        }
        "stop" => {
            let (ok, _, err) = run_launchctl(&argv_for("stop", uid, &plist)?)?;
            if ok {
                log::info("stopped (bootout — stays stopped despite KeepAlive)");
                Ok(())
            } else if is_not_loaded(&err) {
                log::info("not loaded (already stopped)");
                Ok(())
            } else {
                Err(Error::user(format!("launchctl bootout: {}", err.trim())))
            }
        }
        "restart" => {
            if !plist.exists() {
                return install(uid, &plist, state_dir);
            }
            let (ok, _, err) = run_launchctl(&argv_for("restart", uid, &plist)?)?;
            if ok {
                log::info("restarted");
                Ok(())
            } else {
                Err(Error::user(format!(
                    "launchctl kickstart -k: {}",
                    err.trim()
                )))
            }
        }
        "status" => {
            let (ok, out, _) = run_launchctl(&argv_for("status", uid, &plist)?)?;
            if !ok {
                log::info("not loaded");
                return Ok(());
            }
            for line in out.lines() {
                if line.contains("state")
                    || line.contains("pid")
                    || line.contains("last exit")
                    || line.contains("program =")
                {
                    log::info(line.trim());
                }
            }
            Ok(())
        }
        other => Err(Error::user(format!("unknown service action: {other}"))),
    }
}

/// Restart the agent only if one is installed (Python's macOS-only
/// auto-restart in setup/relay). No-op elsewhere.
pub fn restart_if_installed(state_dir: &Path) -> Result<()> {
    if cfg!(target_os = "macos") {
        if let Ok(p) = plist_path() {
            if p.exists() {
                return ctl("restart", state_dir);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_uses_bootout_not_kill_term() {
        // A6: KeepAlive=true made `kill TERM` a no-op restart loop.
        let a = argv_for("stop", 501, Path::new("/tmp/x.plist")).unwrap();
        assert_eq!(a, vec!["bootout", "gui/501/net.surgechain.udp2tcp"]);
        assert!(!a.iter().any(|s| s == "kill" || s == "TERM"));
        let u = argv_for("uninstall", 501, Path::new("/tmp/x.plist")).unwrap();
        assert_eq!(u[0], "bootout");
    }

    #[test]
    fn restart_kickstarts_with_k() {
        let a = argv_for("restart", 501, Path::new("/tmp/x.plist")).unwrap();
        assert_eq!(a, vec!["kickstart", "-k", "gui/501/net.surgechain.udp2tcp"]);
    }

    #[test]
    fn install_bootstraps_into_the_gui_domain() {
        let a = argv_for("install", 501, Path::new("/tmp/x.plist")).unwrap();
        assert_eq!(a, vec!["bootstrap", "gui/501", "/tmp/x.plist"]);
        let s = argv_for("status", 501, Path::new("/tmp/x.plist")).unwrap();
        assert_eq!(s, vec!["print", "gui/501/net.surgechain.udp2tcp"]);
    }

    #[test]
    fn unknown_action_is_a_user_error() {
        let e = argv_for("bogus", 501, Path::new("/tmp/x.plist")).unwrap_err();
        assert!(e.is_user_error());
    }

    #[test]
    fn plist_has_the_daemon_keys() {
        let p = render_plist(
            "/usr/local/bin/surgechain",
            "/Users/u/.surgechain",
            "/Users/u/.surgechain/bridge.log",
        );
        assert!(p.contains("<key>Label</key><string>net.surgechain.udp2tcp</string>"));
        assert!(p.contains("<string>/usr/local/bin/surgechain</string>"));
        assert!(p.contains("<string>bridge</string>"));
        assert!(p.contains("<string>--state-dir</string>"));
        assert!(p.contains("<string>/Users/u/.surgechain</string>"));
        assert!(p.contains("<key>RunAtLoad</key><true/>"));
        assert!(p.contains("<key>KeepAlive</key><true/>"));
        assert!(p.contains("<key>ProcessType</key><string>Background</string>"));
        assert!(p.contains("<key>ThrottleInterval</key><integer>10</integer>"));
        assert!(p.contains(
            "<key>StandardOutPath</key><string>/Users/u/.surgechain/bridge.log</string>"
        ));
        assert!(!p.contains("python"), "the agent runs the Rust binary");
    }

    #[test]
    fn plist_escapes_xml_in_paths() {
        let p = render_plist("/tmp/a&b/surgechain", "/tmp/<state>", "/tmp/log\"1");
        assert!(p.contains("/tmp/a&amp;b/surgechain"));
        assert!(p.contains("/tmp/&lt;state&gt;"));
        assert!(p.contains("/tmp/log&quot;1"));
        assert!(!p.contains("a&b/"));
    }

    #[test]
    fn xml_escape_covers_all_five() {
        assert_eq!(xml_escape("&<>\"'"), "&amp;&lt;&gt;&quot;&apos;");
    }

    #[test]
    fn not_loaded_stderr_is_recognized() {
        assert!(is_not_loaded("Boot-out failed: 5: No such process"));
        assert!(is_not_loaded(
            "Could not find service \"net.surgechain.udp2tcp\" in domain"
        ));
        assert!(!is_not_loaded("Bootstrap failed: 5: Input/output error"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_install_skips_and_ctl_errors() {
        assert!(ctl("install", Path::new("/tmp")).is_ok());
        let e = ctl("stop", Path::new("/tmp")).unwrap_err();
        assert!(e.is_user_error());
        assert!(e.to_string().contains("macOS-only"));
    }
}
