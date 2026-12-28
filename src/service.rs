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
//! (HANDOFF/TEST_PLAN.md A–C); the argv planner and plist rendering are
//! unit-tested here.

use std::path::{Path, PathBuf};

use crate::util::fs::{write_atomic, MODE_PUBLIC};
use crate::{log, state, Error, Result, PLIST_LABEL};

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

/// Render the LaunchAgent. Public so `deploy` can rewrite the plist for a
/// *different* binary than the running one (`doctor --fix --from`).
pub fn render_plist(exe: &str, state_dir: &str, log_path: &str) -> String {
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

/// Who holds the shim's UDP port, if anyone - `lsof` output as `name (pid N)`.
///
/// `launchctl print` says a job is *loaded*, not that the process inside it
/// survived. The bridge can exit at once (no state.json yet, port already
/// taken) while KeepAlive quietly respawns it every 10 s; Surge then shows a
/// dead handshake and nothing explains why. This is the question that matters.
pub fn shim_listening(port: u16) -> Option<String> {
    let out = std::process::Command::new("lsof")
        .args(["-nP", &format!("-iUDP:{port}")])
        .output()
        .ok()?;
    if !out.status.success() {
        return None; // lsof exits 1 when nothing matches
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 2 {
        return None;
    }
    Some(format!("{} pid {}", cols[0], cols[1]))
}

/// The pid inside an `lsof` summary such as `surgechai pid 6847`.
pub fn listener_pid(who: &str) -> Option<u32> {
    let mut it = who.split_whitespace();
    while let Some(tok) = it.next() {
        if tok == "pid" {
            return it.next()?.parse().ok();
        }
    }
    None
}

/// Is `pid` a process whose command name contains `name`?
///
/// Used before `kill`: a stale plist could point the "shim" at anything, and
/// doctor must never signal a process it cannot identify.
pub fn process_named(pid: u32, name: &str) -> bool {
    let out = std::process::Command::new("ps")
        .args(["-o", "comm=", "-p", &pid.to_string()])
        .output();
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .trim()
            .to_ascii_lowercase()
            .contains(&name.to_ascii_lowercase()),
        _ => false,
    }
}

/// What `launchctl print` says about the job, parsed into fields.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct JobFacts {
    /// False when `launchctl print` failed: the job does not exist at all.
    pub loaded: bool,
    pub state: Option<String>,
    pub pid: Option<u32>,
    pub last_exit: Option<i32>,
    pub runs: Option<u32>,
}

/// Parse `launchctl print gui/<uid>/<label>`. Tolerant of format changes:
/// unknown lines are ignored, and a missing field stays `None`.
pub fn parse_job_output(text: &str) -> JobFacts {
    let mut j = JobFacts {
        loaded: true,
        ..Default::default()
    };
    for line in text.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "state" => j.state = Some(value.to_string()),
            "pid" => j.pid = value.parse().ok(),
            "last exit code" => j.last_exit = value.parse().ok(),
            "runs" => j.runs = value.parse().ok(),
            _ => {}
        }
    }
    j
}

/// Ask launchd about the job. `None` = launchctl is absent (not macOS, or a
/// restricted sandbox); `loaded: false` = the job is not bootstrapped.
pub fn job_facts() -> Option<JobFacts> {
    let uid = uid().ok()?;
    let plist = plist_path().ok()?;
    let args = argv_for("status", uid, &plist).ok()?;
    let (ok, out, _) = run_launchctl(&args).ok()?;
    if ok {
        Some(parse_job_output(&out))
    } else {
        Some(JobFacts::default())
    }
}

/// How long `report_shim` waits for the shim's UDP port to appear after a
/// launchctl start/restart, and how often it looks while waiting.
const SHIM_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
const SHIM_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Give launchd a moment, then report whether the shim is really bound.
///
/// Field report 2026-12-26 (HANDOFF/LAST_RUN.md): `install` printed "shim:
/// udp/51820 is NOT listening - the bridge did not stay up", and the very
/// next `service status` — which restarts a dead shim — found it listening
/// with a new pid. The old code slept a fixed 700 ms and then looked ONCE,
/// so a shim that comes up a moment later was reported as dead. One check
/// cannot tell "not yet" from "never": this polls up to 5 s.
fn report_shim(state_dir: &Path) {
    let port = state::load(state_dir)
        .map(|s| s.bridge.listen_port)
        .unwrap_or(crate::DEFAULT_LOCAL_UDP);
    match poll_until(|| shim_listening(port), SHIM_WAIT, SHIM_POLL) {
        Some((who, took)) => {
            let slow = if took >= std::time::Duration::from_secs(1) {
                format!(", took {:.1} s to bind", took.as_secs_f32())
            } else {
                String::new()
            };
            log::ok(format!("  shim: udp/{port} listening ({who}){slow}"))
        }
        None => {
            log::warn(format!(
                "  shim: udp/{port} is NOT listening after {:.0} s - the bridge did not stay up.",
                SHIM_WAIT.as_secs_f32()
            ));
            log::info(format!(
                "  next: `surgechain service status`, then read {}",
                state_dir.join("bridge.log").display()
            ));
        }
    }
}

/// Poll `probe` until it answers, or `budget` runs out. Returns the answer
/// and how long it took. Pulled out of `report_shim` so a test can drive it
/// with a probe that answers late (and one that never does).
pub fn poll_until<T>(
    mut probe: impl FnMut() -> Option<T>,
    budget: std::time::Duration,
    every: std::time::Duration,
) -> Option<(T, std::time::Duration)> {
    let started = std::time::Instant::now();
    loop {
        if let Some(v) = probe() {
            return Some((v, started.elapsed()));
        }
        let left = budget.saturating_sub(started.elapsed());
        if left.is_zero() {
            return None;
        }
        std::thread::sleep(every.min(left));
    }
}

fn install(uid: u32, plist: &Path, state_dir: &Path) -> Result<()> {
    let exe = std::env::current_exe()
        .map_err(|e| Error::with_source("locating the current binary", e))?;
    install_at(&exe, uid, plist, state_dir)
}

/// Install (or repoint) the agent at an explicit binary. `install` is the
/// `current_exe` wrapper; `install` *command* uses this after copying itself
/// to a PATH directory.
pub fn install_at(exe: &Path, uid: u32, plist: &Path, state_dir: &Path) -> Result<()> {
    let exe = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    if exe.to_string_lossy().contains("/target/") {
        log::warn(
            "this is a build artifact (target/...): `cargo clean` would delete the agent's \
             binary. Copy it to ~/bin/surgechain and run `service install` from there.",
        );
    }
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
    report_shim(state_dir);
    Ok(())
}

pub fn ctl(action: &str, state_dir: &Path) -> Result<()> {
    // A root-owned plist is unreadable by the user's launchd, so installing one
    // as root produces a job that silently never starts.
    if cfg!(target_os = "macos")
        && matches!(uid(), Ok(0))
        && std::env::var_os("SURGECHAIN_ALLOW_ROOT").is_none()
    {
        return Err(Error::user(
            "refusing to manage a LaunchAgent for uid 0: launchd runs it as root and \
             the plist/state it writes cannot be read by your own user. Run without sudo, \
             then `surgechain doctor`.",
        ));
    }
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
            // Refresh the installed copy + plist before launchd is poked, so a
            // `cargo build` followed by `service start` cannot run stale code.
            let synced = crate::deploy::sync(&plist, state_dir);
            for change in &synced.changes {
                log::info(format!("  {change}"));
            }
            if synced.plist_rewritten {
                return install(uid, &plist, state_dir);
            }
            // bootstrap loads a bootout'd job; if it is already loaded,
            // kickstart pokes it instead.
            let (ok, _, _) = run_launchctl(&argv_for("install", uid, &plist)?)?;
            if ok {
                log::info("started");
                report_shim(state_dir);
                return Ok(());
            }
            let (ok2, _, err2) = run_launchctl(&argv_for("start", uid, &plist)?)?;
            if ok2 {
                log::info("started");
                report_shim(state_dir);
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
            let synced = crate::deploy::sync(&plist, state_dir);
            for change in &synced.changes {
                log::info(format!("  {change}"));
            }
            if synced.plist_rewritten {
                return install(uid, &plist, state_dir);
            }
            let (ok, _, err) = run_launchctl(&argv_for("restart", uid, &plist)?)?;
            if ok {
                log::info("restarted");
                report_shim(state_dir);
                return Ok(());
            }
            // "Could not find service" here means the job is not bootstrapped
            // (a reboot after `launchctl bootout`, a deleted-then-restored
            // plist). Bootstrap instead of reporting a failure the user would
            // have to translate into `service install` themselves.
            if is_not_loaded(&err) {
                log::info("  the job was not loaded; bootstrapping it");
                return install(uid, &plist, state_dir);
            }
            Err(Error::user(format!(
                "launchctl kickstart -k: {}",
                err.trim()
            )))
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
            // The launchctl lines above describe the JOB; this describes the
            // PROCESS the job is supposed to keep alive.
            let port = state::load(state_dir)
                .map(|s| s.bridge.listen_port)
                .unwrap_or(crate::DEFAULT_LOCAL_UDP);
            match shim_listening(port) {
                Some(who) => log::ok(format!("shim: udp/{port} listening ({who})")),
                None => log::warn(format!(
                    "shim: udp/{port} NOT listening (bridge log: {})",
                    state_dir.join("bridge.log").display()
                )),
            }
            Ok(())
        }
        other => Err(Error::user(format!("unknown service action: {other}"))),
    }
}

/// Make sure a state that exists is actually being served: install the agent
/// if it is missing, bootstrap it if it was booted out, restart it if the
/// bridge inside it is dead, and clear a shim left over from an earlier run.
///
/// This is what `verify` and `setup` call, because "the shim is not running"
/// was the only failure mode that needed a second command from the user.
pub fn ensure(state_dir: &Path) -> Result<()> {
    if cfg!(not(target_os = "macos")) {
        return Ok(());
    }
    if !state::state_path(state_dir).exists() {
        return Ok(());
    }
    let plist = plist_path()?;
    let exe = std::env::current_exe()
        .map_err(|e| Error::with_source("locating the current binary", e))?;

    if !plist.exists() {
        log::step("service: no LaunchAgent yet - installing one");
        return point_at(&exe, state_dir);
    }
    // Refresh a stale installed copy or a drifted plist first; otherwise the
    // job would be restarted around old paths and report success.
    let synced = crate::deploy::sync(&plist, state_dir);
    for change in &synced.changes {
        log::info(format!("  {change}"));
    }
    if synced.plist_rewritten {
        return point_at(&exe, state_dir);
    }

    let port = state::load(state_dir)
        .map(|s| s.bridge.listen_port)
        .unwrap_or(crate::DEFAULT_LOCAL_UDP);
    let Some(job) = job_facts() else {
        return Ok(()); // launchctl unavailable; nothing this can do
    };
    if !job.loaded {
        log::step("service: the agent is not loaded - bootstrapping it");
        return point_at(&exe, state_dir);
    }
    let Some(jpid) = job.pid else {
        log::step("service: loaded but not running - restarting it");
        return ctl("restart", state_dir);
    };
    match shim_listening(port) {
        Some(who) => {
            if let Some(lpid) = listener_pid(&who) {
                if lpid != jpid {
                    log::warn(format!(
                        "  udp/{port} is held by pid {lpid}, not the agent's pid {jpid}"
                    ));
                    crate::deploy::stop_stale(lpid)?;
                    log::step("service: restarting the agent after the stale shim");
                    return ctl("restart", state_dir);
                }
            }
            log::ok(format!("  shim: udp/{port} listening ({who})"));
            Ok(())
        }
        None => {
            log::step(format!(
                "service: nothing is bound to udp/{port} - restarting the agent"
            ));
            ctl("restart", state_dir)
        }
    }
}

/// Point the agent at `exe` (used by the `install` command and by `ensure`).
pub fn point_at(exe: &Path, state_dir: &Path) -> Result<()> {
    if cfg!(not(target_os = "macos")) {
        return Ok(());
    }
    let uid = uid()?;
    let plist = plist_path()?;
    install_at(exe, uid, &plist, state_dir)
}

/// Load (or reload) the job from the plist **as it is on disk**.
///
/// `install` re-renders the plist around `current_exe`; `doctor --fix --from`
/// points it at a different binary, so re-rendering would undo that choice.
pub fn reload_plist(state_dir: &Path) -> Result<()> {
    if cfg!(not(target_os = "macos")) {
        return Ok(());
    }
    let uid = uid()?;
    let plist = plist_path()?;
    let _ = run_launchctl(&argv_for("uninstall", uid, &plist)?);
    let (ok, _, err) = run_launchctl(&argv_for("install", uid, &plist)?)?;
    if !ok {
        return Err(Error::user(format!("launchctl bootstrap: {}", err.trim())));
    }
    report_shim(state_dir);
    Ok(())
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

    /// Field report 2026-12-26: "the bridge did not stay up" right after a
    /// restart, then a second look found it listening. The check must wait
    /// for a late listener instead of failing on the first look.
    #[test]
    fn the_shim_check_waits_for_a_late_listener() {
        let mut looks = 0;
        let got = poll_until(
            || {
                looks += 1;
                if looks >= 3 {
                    Some("surgechai pid 1")
                } else {
                    None
                }
            },
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(10),
        );
        let (who, took) = got.expect("a listener on the third look must be found");
        assert_eq!(who, "surgechai pid 1");
        assert_eq!(looks, 3, "it must not give up on the first miss");
        assert!(took < std::time::Duration::from_secs(2));
    }

    #[test]
    fn the_shim_check_gives_up_only_after_the_budget() {
        let started = std::time::Instant::now();
        let got: Option<(&str, std::time::Duration)> = poll_until(
            || None,
            std::time::Duration::from_millis(150),
            std::time::Duration::from_millis(20),
        );
        assert!(got.is_none());
        let took = started.elapsed();
        assert!(took >= std::time::Duration::from_millis(150), "{took:?}");
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn a_listener_that_is_already_up_is_reported_at_once() {
        let (who, took) = poll_until(
            || Some("surgechai pid 2"),
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(100),
        )
        .unwrap();
        assert_eq!(who, "surgechai pid 2");
        assert!(took < std::time::Duration::from_millis(500), "{took:?}");
    }

    #[test]
    fn the_shim_budgets_are_sane() {
        // Long enough for launchd to load a job again, short enough that a
        // dead bridge is still reported in the same command.
        assert!(SHIM_WAIT >= std::time::Duration::from_secs(3));
        assert!(SHIM_WAIT <= std::time::Duration::from_secs(10));
        assert!(SHIM_POLL <= SHIM_WAIT / 4);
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
